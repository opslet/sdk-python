# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Optional MQTT bridge that mounts MQTT-connected opslet nodes into a ConsoleHub."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import ssl
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from ._tls import build_ssl_context
from .console import ConsoleHub
from .protocol import (
    FRAME_HDR_SIZE,
    MAX_FRAME_PAYLOAD,
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    ProtocolError,
)
from .sec import (
    SEC_MAGIC,
    SEC_OVERHEAD,
    SEC_STATUS_MAX_SIZE,
    SEC_STATUS_MIN_SIZE,
    SEC_VER_ALG_AEAD,
    RecType,
    SecSession,
    is_valid_ctrl_id,
    is_valid_mqtt_prefix,
    is_valid_node_id,
    mono_ms,
    open_mqtt_status,
    peek_record,
)
from .xfer import _consume_future_exc

_MAX_MQTT_CTRL_BYTES = 2 * 1024 * 1024
_MAX_MQTT_STREAM_BYTES = SEC_OVERHEAD + FRAME_HDR_SIZE + MAX_FRAME_PAYLOAD
_HANDSHAKE_TIMEOUT_MS = 5_000
_HANDSHAKE_RETRY_MS = 1_500
_INIT_INFO_TIMEOUT_SEC = 5.0
_LIVENESS_PROBE_MIN_INTERVAL_MS = 3_000
_LIVENESS_PROBE_TIMEOUT_SEC = 5.0
_AUTH_RESET_MIN_INTERVAL_MS = 1_000
_MQTT_PUBLISH_TIMEOUT_SEC = 5.0
_MAX_NODE_QUEUE_SIZE = 256
_MAX_RATE_LIMIT_ENTRIES = 4096
_STATUS_MODE_MISMATCH_LOG_MS = 60_000

_CTRL_UP = "ctrl_up"
_STREAM_UP = "stream_up"
_STATUS = "status"
_logger = logging.getLogger("opslet_sdk.mqtt")


class MqttBridge:
    """Bridges ``c/{ctrl_id}`` MQTT topics into a ConsoleHub.

    Each instance owns one ``ctrl_id`` and runs a controller-initiated handshake
    (``AUTH_INIT`` -> ``AUTH_RESP`` -> internal ``sys.info``) per managed node, so
    multiple bridges can share one broker and one node without interfering.
    """

    def __init__(
        self,
        hub: ConsoleHub,
        broker_url: str,
        *,
        prefix: str = "opslet",
        username: str | None = None,
        password: str | None = None,
        client_id: str | None = None,
        controller_id: str | None = None,
        qos: int = 1,
        keepalive: int = 30,
        tls_ca: str | os.PathLike[str] | None = None,
        tls_cert: str | os.PathLike[str] | None = None,
        tls_key: str | os.PathLike[str] | None = None,
        tls_key_password: str | bytes | Callable[[], str | bytes] | None = None,
        tls_insecure: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not is_valid_mqtt_prefix(prefix):
            raise ValueError(f"invalid MQTT prefix: {prefix!r}")
        if controller_id is not None:
            if not is_valid_ctrl_id(controller_id):
                raise ValueError(f"invalid MQTT controller_id: {controller_id!r}")
            self._controller_id = controller_id
        else:
            self._controller_id = f"c-{secrets.token_hex(12)}"
        self.hub = hub
        self.broker_url = broker_url
        self.prefix = prefix
        self.username = username
        self.password = password
        self.client_id = client_id or f"opslet-hub-{secrets.token_hex(4)}"
        self.qos = 0 if int(qos) == 0 else 1
        self.keepalive = int(keepalive)
        self._ssl_context = build_ssl_context(
            tls_ca=tls_ca,
            tls_cert=tls_cert,
            tls_key=tls_key,
            tls_key_password=tls_key_password,
            tls_insecure=tls_insecure,
            ssl_context=ssl_context,
        )

        self._client: Any = None
        self._started: bool = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopping: bool = False
        self._node_queues: dict[str, asyncio.Queue[tuple[str, str, bytes] | None]] = {}
        self._node_workers: dict[str, asyncio.Task[None]] = {}
        self._disconnect_tasks: set[asyncio.Task[None]] = set()
        self._connect_future: asyncio.Future[None] | None = None
        self._pending_publishes: dict[int, asyncio.Future[None]] = {}
        self._registered_nodes: set[str] = set()
        self._pending_offline_nodes: set[str] = set()
        self._node_sec: dict[str, SecSession] = {}
        self._last_reset_ms: dict[str, int] = {}
        self._last_probe_ms: dict[str, int] = {}
        self._last_status_mismatch_log_ms: int = 0
        self._status_mismatch_suppressed: int = 0
        self._probe_tasks: dict[str, asyncio.Task[None]] = {}
        self._delayed_probe_timers: dict[str, asyncio.TimerHandle] = {}
        # Nodes that announced online:true while a liveness probe was already in flight.
        self._online_during_probe: set[str] = set()
        self._activation_tasks: dict[str, asyncio.Task[None]] = {}
        self._pending_reactivation: set[str] = set()
        self._auth_waiters: dict[str, asyncio.Future[bool]] = {}
        self._info_waiters: dict[str, tuple[str, asyncio.Future[Envelope]]] = {}
        self._init_request_seq = 0
        # Bumped on every broker drop/stop so stale activations cannot re-register.
        self._connection_epoch = 0

    @property
    def controller_id(self) -> str:
        return self._controller_id

    # ------------------------------------------------------------------
    # Topic / AAD helpers
    # ------------------------------------------------------------------

    def _topic_ctrl_down(self, node_id: str) -> str:
        return f"{self.prefix}/{node_id}/c/{self._controller_id}/ctrl/down"

    def _topic_stream_down(self, node_id: str) -> str:
        return f"{self.prefix}/{node_id}/c/{self._controller_id}/stream/down"

    def _channel_id(self, node_id: str) -> str:
        return f"mqtt:{self.prefix}/{node_id}/c/{self._controller_id}"

    def _aad_ctrl_down(self, node_id: str) -> str:
        return f"mqtt:c2a:{self._topic_ctrl_down(node_id)}"

    def _aad_ctrl_up(self, node_id: str) -> str:
        return f"mqtt:a2c:{self.prefix}/{node_id}/c/{self._controller_id}/ctrl/up"

    def _aad_stream_down(self, node_id: str) -> str:
        return f"mqtt:c2a:{self._topic_stream_down(node_id)}"

    def _aad_stream_up(self, node_id: str) -> str:
        return f"mqtt:a2c:{self.prefix}/{node_id}/c/{self._controller_id}/stream/up"

    def _parse_topic(self, topic: str) -> tuple[str, str] | None:
        prefix_slash = f"{self.prefix}/"
        if not topic.startswith(prefix_slash):
            return None
        rest = topic[len(prefix_slash) :]
        slash = rest.find("/")
        if slash <= 0:
            return None
        node_id = rest[:slash]
        if not is_valid_node_id(node_id):
            return None
        sub = rest[slash + 1 :]
        if sub == "status":
            return node_id, _STATUS
        ctrl_prefix = f"c/{self._controller_id}/"
        if not sub.startswith(ctrl_prefix):
            return None
        tail = sub[len(ctrl_prefix) :]
        if tail == "ctrl/up":
            return node_id, _CTRL_UP
        if tail == "stream/up":
            return node_id, _STREAM_UP
        return None

    # ------------------------------------------------------------------
    # Broker plumbing
    # ------------------------------------------------------------------

    def _parse_broker(self) -> tuple[str, int, bool, str, str, str | None, str | None]:
        if not isinstance(self.broker_url, str) or not self.broker_url.strip():
            raise ValueError("invalid MQTT broker URL: must be a non-empty URL with scheme and host")
        parsed = urlsplit(self.broker_url)
        if not parsed.scheme:
            raise ValueError("invalid MQTT broker URL: missing scheme")
        scheme = parsed.scheme.lower()
        if scheme not in ("mqtt", "tcp", "mqtts", "ssl", "tls", "tcps", "ws", "wss"):
            raise ValueError(f"unsupported MQTT broker scheme: {scheme}")
        host = parsed.hostname
        if not host:
            raise ValueError("invalid MQTT broker URL: missing hostname")
        is_ws = scheme in ("ws", "wss")
        transport = "websockets" if is_ws else "tcp"
        use_tls = scheme in ("mqtts", "ssl", "tls", "tcps", "wss")
        default_port = (443 if use_tls else 80) if is_ws else (8883 if use_tls else 1883)
        try:
            raw_port = parsed.port
        except ValueError:
            raise ValueError("invalid MQTT broker port") from None
        if raw_port is not None:
            if raw_port <= 0 or raw_port > 65535:
                raise ValueError("invalid MQTT broker port")
            port = raw_port
        else:
            port = default_port
        ws_path = parsed.path or "/mqtt"
        if parsed.query:
            ws_path = f"{ws_path}?{parsed.query}"
        url_username = unquote(parsed.username) if parsed.username is not None else None
        url_password = unquote(parsed.password) if parsed.password is not None else None
        return host, port, use_tls, transport, ws_path, url_username, url_password

    def _fail_pending_publishes(self, reason: str) -> None:
        err = OpsletError(ErrorCode.INTERNAL_ERROR, reason)
        for fut in list(self._pending_publishes.values()):
            if not fut.done():
                fut.set_exception(err)
        self._pending_publishes.clear()

    async def _publish_and_wait(
        self,
        topic: str,
        payload: bytes,
        kind: str,
        *,
        timeout: float = _MQTT_PUBLISH_TIMEOUT_SEC,
    ) -> None:
        if self._client is None or self._loop is None:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge not started")
        info = self._client.publish(topic, payload, qos=self.qos, retain=False)
        if getattr(info, "rc", 0) != 0:
            raise OpsletError(
                ErrorCode.INTERNAL_ERROR, f"MQTT {kind} publish failed (rc={info.rc})"
            )
        mid = getattr(info, "mid", None)
        if mid is None or not hasattr(info, "is_published"):
            if hasattr(info, "wait_for_publish"):
                try:
                    await asyncio.wait_for(asyncio.to_thread(info.wait_for_publish), timeout=timeout)
                except asyncio.TimeoutError as exc:
                    raise OpsletError(
                        ErrorCode.TIMEOUT, f"MQTT {kind} publish timed out"
                    ) from exc
                except Exception as exc:
                    raise OpsletError(
                        ErrorCode.INTERNAL_ERROR, f"MQTT {kind} publish failed: {exc}"
                    ) from exc
            return
        mid_int = int(mid)
        fut: asyncio.Future[None] = self._loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        self._pending_publishes[mid_int] = fut
        try:
            try:
                already = info.is_published()
            except Exception as exc:
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR, f"MQTT {kind} publish failed: {exc}"
                ) from exc
            if already:
                return
            try:
                await asyncio.wait_for(fut, timeout=timeout)
            except asyncio.TimeoutError as exc:
                raise OpsletError(
                    ErrorCode.TIMEOUT, f"MQTT {kind} publish timed out"
                ) from exc
        finally:
            if self._pending_publishes.get(mid_int) is fut:
                self._pending_publishes.pop(mid_int, None)

    # ------------------------------------------------------------------
    # Activation state machine
    # ------------------------------------------------------------------

    def _ensure_sec_session(self, node_id: str, encrypt: bool) -> SecSession:
        existing = self._node_sec.get(node_id)
        if existing is not None:
            if existing.encrypt == encrypt:
                return existing
            self._node_sec.pop(node_id, None)
        if len(self._node_sec) >= _MAX_RATE_LIMIT_ENTRIES:
            now = mono_ms()
            for nid, sec in list(self._node_sec.items()):
                if (
                    not sec.is_ready
                    and not sec.hs_in_flight
                    and not sec.has_live_pending(now)
                    and nid not in self._activation_tasks
                ):
                    self._node_sec.pop(nid, None)
            if len(self._node_sec) >= _MAX_RATE_LIMIT_ENTRIES:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT session table is full")
        created = SecSession(is_agent=False, encrypt=encrypt)
        self._node_sec[node_id] = created
        return created

    def _abort_info_waiter(self, node_id: str, reason: str = "MQTT activation aborted") -> None:
        entry = self._info_waiters.pop(node_id, None)
        if entry is not None and not entry[1].done():
            entry[1].set_exception(OpsletError(ErrorCode.INTERNAL_ERROR, reason))

    def _start_activation(self, node_id: str, *, restart: bool = False) -> None:
        """Start (or join) a per-node activation task.

        Intentionally fire-and-forget: awaiting a handshake from inside a node
        dispatch worker would deadlock because AUTH_RESP / sys.info replies are
        queued on that same worker.
        """
        if self._client is None or self._stopping:
            return
        existing = self._activation_tasks.get(node_id)
        if existing is not None and not existing.done():
            if restart or node_id in self._pending_offline_nodes:
                self._pending_reactivation.add(node_id)
                if restart:
                    self._abort_info_waiter(node_id, "MQTT session reset by agent")
            return
        epoch = self._connection_epoch
        task = asyncio.create_task(self._run_activation(node_id, epoch))
        self._activation_tasks[node_id] = task

        def _done(t: asyncio.Task[None], nid: str = node_id, ep: int = epoch) -> None:
            if self._activation_tasks.get(nid) is t:
                self._activation_tasks.pop(nid, None)
            _consume_future_exc(t)
            if (
                nid in self._pending_reactivation
                and self._client is not None
                and not self._stopping
                and ep == self._connection_epoch
            ):
                self._pending_reactivation.discard(nid)
                self._start_activation(nid)

        task.add_done_callback(_done)

    async def _run_activation(self, node_id: str, epoch: int) -> None:
        if self._client is None or self._loop is None:
            return
        succeeded = False
        try:
            sk = await self.hub.resolve_secret(node_id)
            if not sk or epoch != self._connection_epoch:
                return
            try:
                encrypt = await self.hub.resolve_encrypt(node_id)
            except Exception as exc:
                _logger.error("resolve_encrypt failed for MQTT node %s: %s", node_id, exc)
                return
            if epoch != self._connection_epoch:
                return
            sec = self._ensure_sec_session(node_id, encrypt)
            self._pending_reactivation.discard(node_id)
            if not await self._perform_handshake(node_id, sec, sk, epoch):
                return
            if epoch != self._connection_epoch or self._node_sec.get(node_id) is not sec:
                return
            succeeded = await self._request_node_info(node_id, sec, epoch=epoch)
        finally:
            if (
                not succeeded
                and epoch == self._connection_epoch
                and not self._stopping
                and node_id not in self._pending_reactivation
            ):
                cur_sec = self._node_sec.get(node_id)
                if (
                    cur_sec is not None
                    and not cur_sec.is_ready
                    and not cur_sec.hs_in_flight
                    and not cur_sec.has_live_pending()
                ):
                    self._node_sec.pop(node_id, None)
                if node_id in self._registered_nodes and (cur_sec is None or not cur_sec.is_ready):
                    self._registered_nodes.discard(node_id)
                    self._node_sec.pop(node_id, None)
                    self._cancel_liveness_probe(node_id)
                    self._pending_offline_nodes.add(node_id)
                    try:
                        await self.hub.set_mqtt_node_offline(node_id)
                    except Exception:
                        pass
                    finally:
                        self._pending_offline_nodes.discard(node_id)

    def _register_auth_waiter(self, node_id: str) -> asyncio.Future[bool]:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        self._auth_waiters[node_id] = fut
        return fut

    async def _await_auth_waiter(
        self, node_id: str, fut: asyncio.Future[bool], timeout: float
    ) -> bool:
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            return False
        finally:
            if self._auth_waiters.get(node_id) is fut:
                self._auth_waiters.pop(node_id, None)
            if not fut.done():
                fut.cancel()

    async def _perform_handshake(
        self, node_id: str, sec: SecSession, sk: str, epoch: int
    ) -> bool:
        completed = False
        try:
            deadline = mono_ms() + _HANDSHAKE_TIMEOUT_MS
            while mono_ms() < deadline:
                if epoch != self._connection_epoch or self._node_sec.get(node_id) is not sec:
                    return False
                remaining_ms = deadline - mono_ms()
                if remaining_ms <= 0:
                    break
                fut = self._register_auth_waiter(node_id)
                try:
                    pkt = sec.build_init(sk, self._aad_ctrl_down(node_id), node_id)
                    await self._publish_and_wait(
                        self._topic_ctrl_down(node_id), pkt, "auth_init"
                    )
                except BaseException:
                    if not fut.done():
                        fut.cancel()
                    if self._auth_waiters.get(node_id) is fut:
                        self._auth_waiters.pop(node_id, None)
                    raise
                if epoch != self._connection_epoch or self._node_sec.get(node_id) is not sec:
                    if not fut.done():
                        fut.cancel()
                    if self._auth_waiters.get(node_id) is fut:
                        self._auth_waiters.pop(node_id, None)
                    return False
                if await self._await_auth_waiter(
                    node_id, fut, min(_HANDSHAKE_RETRY_MS, remaining_ms) / 1000.0
                ):
                    if epoch != self._connection_epoch or self._node_sec.get(node_id) is not sec:
                        return False
                    completed = True
                    return True
            return False
        finally:
            if not completed:
                sec.cancel_handshake()

    async def _request_node_info(
        self, node_id: str, sec: SecSession, *, epoch: int
    ) -> bool:
        if epoch != self._connection_epoch:
            return False
        self._init_request_seq += 1
        request_id = f"mqtt-init-{self._init_request_seq:x}"
        text = Envelope.req("sys.info", {}, msg_id=request_id).to_json()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Envelope] = loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        self._info_waiters[node_id] = (request_id, fut)
        try:
            if not sec.is_ready or self._node_sec.get(node_id) is not sec:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED,
                    f"MQTT node session not authenticated: {node_id}",
                )
            raw, _ = sec.wrap_data(RecType.DATA_CTRL, self._aad_ctrl_down(node_id), text.encode("utf-8"))
            await self._publish_and_wait(self._topic_ctrl_down(node_id), raw, "sys.info")
            if epoch != self._connection_epoch:
                return False
            try:
                resp = await asyncio.wait_for(fut, timeout=_INIT_INFO_TIMEOUT_SEC)
            except asyncio.TimeoutError as exc:
                raise OpsletError(
                    ErrorCode.TIMEOUT, "MQTT sys.info timed out", op="sys.info"
                ) from exc
            if epoch != self._connection_epoch:
                return False
            if (
                not sec.is_ready
                or self._node_sec.get(node_id) is not sec
                or node_id in self._pending_reactivation
            ):
                return False
            if resp.err:
                raise OpsletError(
                    int(resp.err["code"]), str(resp.err.get("msg", "")), op="sys.info"
                )
            data = resp.data if isinstance(resp.data, dict) else {}
            if data.get("node_id") != node_id:
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    f"MQTT sys.info node_id mismatch: expected {node_id}, "
                    f"got {data.get('node_id')!r}",
                    op="sys.info",
                )
            send_ctrl, send_frame = self._make_send_callbacks(node_id)
            was_registered = node_id in self._registered_nodes
            self._pending_offline_nodes.discard(node_id)
            self._registered_nodes.add(node_id)
            try:
                await self.hub.register_mqtt_node(node_id, send_ctrl, send_frame, data)
            except BaseException:
                if epoch == self._connection_epoch and not was_registered:
                    self._registered_nodes.discard(node_id)
                raise
            if epoch != self._connection_epoch:
                return False
            if (
                not sec.is_ready
                or self._node_sec.get(node_id) is not sec
                or node_id in self._pending_reactivation
            ):
                return False
            self._cancel_liveness_probe(node_id)
            return True
        finally:
            entry = self._info_waiters.get(node_id)
            if entry is not None and entry[1] is fut:
                self._info_waiters.pop(node_id, None)
            if not fut.done():
                fut.cancel()

    def _deliver_info_response(self, node_id: str, raw: bytes | str) -> bool:
        entry = self._info_waiters.get(node_id)
        if entry is None:
            return False
        request_id, fut = entry
        try:
            env = Envelope.from_json(raw)
        except ProtocolError:
            return False
        if env.type != "resp" or env.id != request_id:
            return False
        if not fut.done():
            fut.set_result(env)
        return True

    # ------------------------------------------------------------------
    # Outbound callbacks (registered into ConsoleHub)
    # ------------------------------------------------------------------

    def _make_send_callbacks(self, node_id: str):
        ctrl_topic = self._topic_ctrl_down(node_id)
        stream_topic = self._topic_stream_down(node_id)
        aad_ctrl = self._aad_ctrl_down(node_id)
        aad_stream = self._aad_stream_down(node_id)

        async def _send_ctrl(text: str) -> None:
            sec = self._node_sec.get(node_id)
            if sec is None or not sec.is_ready:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, f"MQTT node session not authenticated: {node_id}"
                )
            raw, need_rekey = sec.wrap_data(RecType.DATA_CTRL, aad_ctrl, text.encode("utf-8"))
            if need_rekey and not sec.hs_in_flight:
                self._start_activation(node_id)
            await self._publish_and_wait(ctrl_topic, raw, "ctrl")

        async def _send_frame(frame: Frame) -> None:
            sec = self._node_sec.get(node_id)
            if sec is None or not sec.is_ready:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, f"MQTT node session not authenticated: {node_id}"
                )
            raw, need_rekey = sec.wrap_data(RecType.DATA_FRAME, aad_stream, frame.encode())
            if need_rekey and not sec.hs_in_flight:
                self._start_activation(node_id)
            await self._publish_and_wait(stream_topic, raw, "frame")

        return _send_ctrl, _send_frame

    # ------------------------------------------------------------------
    # Liveness probing
    # ------------------------------------------------------------------

    def _cancel_delayed_probe(self, node_id: str) -> None:
        handle = self._delayed_probe_timers.pop(node_id, None)
        if handle is not None:
            handle.cancel()

    def _cancel_all_delayed_probes(self) -> None:
        for handle in list(self._delayed_probe_timers.values()):
            handle.cancel()
        self._delayed_probe_timers.clear()

    def _cancel_liveness_probe(self, node_id: str) -> None:
        self._cancel_delayed_probe(node_id)
        self._online_during_probe.discard(node_id)
        task = self._probe_tasks.pop(node_id, None)
        if task is not None and not task.done():
            task.cancel()

    def _trigger_liveness_probe(self, node_id: str) -> None:
        if self._client is None or self._stopping:
            return
        if node_id not in self._registered_nodes:
            return
        sec = self._node_sec.get(node_id)
        expected_sid = sec.active_sid if sec is not None else 0
        if expected_sid == 0:
            return
        existing = self._probe_tasks.get(node_id)
        if existing is not None and not existing.done():
            return
        now = mono_ms()
        last = self._last_probe_ms.get(node_id, 0)
        if last and (now - last) < _LIVENESS_PROBE_MIN_INTERVAL_MS:
            if node_id not in self._delayed_probe_timers and self._loop is not None:
                delay_sec = max(1, _LIVENESS_PROBE_MIN_INTERVAL_MS - (now - last)) / 1000.0
                epoch = self._connection_epoch
                handle_ref: list[asyncio.TimerHandle | None] = [None]

                def _fire() -> None:
                    if self._delayed_probe_timers.get(node_id) is handle_ref[0]:
                        self._delayed_probe_timers.pop(node_id, None)
                    if self._client is None or self._stopping or epoch != self._connection_epoch:
                        return
                    self._trigger_liveness_probe(node_id)

                handle = self._loop.call_later(delay_sec, _fire)
                handle_ref[0] = handle
                self._delayed_probe_timers[node_id] = handle
            return
        self._cancel_delayed_probe(node_id)
        if len(self._last_probe_ms) >= _MAX_RATE_LIMIT_ENTRIES and node_id not in self._last_probe_ms:
            self._last_probe_ms.pop(next(iter(self._last_probe_ms)), None)
        self._last_probe_ms[node_id] = now
        epoch = self._connection_epoch

        async def _probe() -> None:
            try:
                node = self.hub.get_node(node_id)
                await node.rpc("sys.ping", {}, timeout=_LIVENESS_PROBE_TIMEOUT_SEC)
                if (
                    epoch == self._connection_epoch
                    and self._probe_tasks.get(node_id) is asyncio.current_task()
                ):
                    self._online_during_probe.discard(node_id)
            except asyncio.CancelledError:
                self._online_during_probe.discard(node_id)
                return
            except Exception:
                if (
                    self._client is None
                    or self._stopping
                    or epoch != self._connection_epoch
                    or self._probe_tasks.get(node_id) is not asyncio.current_task()
                ):
                    return
                cur_sec = self._node_sec.get(node_id)
                cur_sid = cur_sec.active_sid if cur_sec is not None else 0
                if cur_sid != expected_sid:
                    return
                self._registered_nodes.discard(node_id)
                self._node_sec.pop(node_id, None)
                self._cancel_delayed_probe(node_id)
                saw_online = node_id in self._online_during_probe
                self._online_during_probe.discard(node_id)
                self._pending_offline_nodes.add(node_id)
                try:
                    await self.hub.set_mqtt_node_offline(node_id)
                except Exception:
                    pass
                finally:
                    self._pending_offline_nodes.discard(node_id)
                if (
                    saw_online
                    and self._client is not None
                    and not self._stopping
                    and epoch == self._connection_epoch
                ):
                    # The agent announced it is back while our probe was in flight.
                    self._start_activation(node_id)
            finally:
                if self._probe_tasks.get(node_id) is asyncio.current_task():
                    self._probe_tasks.pop(node_id, None)

        self._probe_tasks[node_id] = asyncio.create_task(_probe())

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def start(self, *, connect_timeout: float = 10.0) -> None:
        if self._started and self._client is not None:
            return
        if self._connect_future is not None:
            await asyncio.wait_for(asyncio.shield(self._connect_future), timeout=connect_timeout)
            return
        try:
            import paho.mqtt.client as mqtt  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                "paho-mqtt is required for MqttBridge; install with 'opslet-sdk[mqtt]'"
            ) from exc

        host, port, use_tls, transport, ws_path, url_user, url_pass = self._parse_broker()

        loop = asyncio.get_running_loop()
        connect_fut: asyncio.Future[None] = loop.create_future()
        connect_fut.add_done_callback(_consume_future_exc)
        client: Any = None
        try:
            self._stopping = False
            self._started = False
            self._loop = loop
            self._connect_future = connect_fut
            pending_sub_mid: int | None = None
            topics = [
                f"{self.prefix}/+/status",
                f"{self.prefix}/+/c/{self._controller_id}/ctrl/up",
                f"{self.prefix}/+/c/{self._controller_id}/stream/up",
            ]

            def _resolve_connect() -> None:
                if self._client is not client or self._stopping:
                    return
                self._started = True
                if not connect_fut.done():
                    connect_fut.set_result(None)

            def _reject_connect(exc: Exception) -> None:
                if self._client is not client:
                    return
                if not connect_fut.done():
                    connect_fut.set_exception(exc)

            def _fail_reconnect_sub(cl: Any) -> None:
                try:
                    loop.call_soon_threadsafe(self._on_broker_disconnect, cl)
                except RuntimeError:
                    pass
                sock = cl.socket() if hasattr(cl, "socket") else None
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
                elif hasattr(cl, "disconnect"):
                    try:
                        cl.disconnect()
                    except Exception:
                        pass

            def _handle_connect(cl: Any, rc: int) -> None:
                nonlocal pending_sub_mid
                if rc != 0:
                    code = (
                        ErrorCode.UNAUTHORIZED
                        if rc in (4, 5, 134, 135)
                        else ErrorCode.INTERNAL_ERROR
                    )
                    err = OpsletError(code, f"MQTT broker rejected connection (CONNACK rc={rc})")
                    try:
                        loop.call_soon_threadsafe(_reject_connect, err)
                    except RuntimeError:
                        pass
                    return
                sub_rc, mid = cl.subscribe([(topic, 1) for topic in topics])
                if sub_rc != 0:
                    err = OpsletError(
                        ErrorCode.INTERNAL_ERROR, f"MQTT subscribe failed (rc={sub_rc})"
                    )
                    if not connect_fut.done():
                        try:
                            loop.call_soon_threadsafe(_reject_connect, err)
                        except RuntimeError:
                            pass
                    else:
                        _fail_reconnect_sub(cl)
                    return
                pending_sub_mid = mid

            def _handle_subscribe(
                cl: Any, mid: int, total_granted: int, failed_codes: list[int]
            ) -> None:
                nonlocal pending_sub_mid
                if pending_sub_mid is None or mid != pending_sub_mid:
                    return
                pending_sub_mid = None
                err: OpsletError | None = None
                if failed_codes:
                    err = OpsletError(
                        ErrorCode.INTERNAL_ERROR,
                        f"MQTT subscription rejected by broker (codes={failed_codes})",
                    )
                elif total_granted != len(topics):
                    err = OpsletError(
                        ErrorCode.INTERNAL_ERROR,
                        f"MQTT subscription count mismatch: expected {len(topics)}, "
                        f"got {total_granted}",
                    )
                if err is not None:
                    if not connect_fut.done():
                        try:
                            loop.call_soon_threadsafe(_reject_connect, err)
                        except RuntimeError:
                            pass
                    else:
                        _fail_reconnect_sub(cl)
                    return
                try:
                    loop.call_soon_threadsafe(_resolve_connect)
                except RuntimeError:
                    pass

            def _resolve_publish(mid: int, failed: bool = False) -> None:
                if self._client is not client:
                    return
                fut = self._pending_publishes.pop(mid, None)
                if fut is None or fut.done():
                    return
                if failed:
                    fut.set_exception(
                        OpsletError(ErrorCode.INTERNAL_ERROR, f"MQTT publish rejected (mid={mid})")
                    )
                else:
                    fut.set_result(None)

            def _handle_publish(mid: int, failed: bool = False) -> None:
                try:
                    loop.call_soon_threadsafe(_resolve_publish, mid, failed)
                except RuntimeError:
                    pass

            def _handle_disconnect(cl: Any) -> None:
                try:
                    loop.call_soon_threadsafe(self._on_broker_disconnect, cl)
                except RuntimeError:
                    pass

            if hasattr(mqtt, "CallbackAPIVersion"):
                client = mqtt.Client(
                    callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
                    client_id=self.client_id,
                    protocol=mqtt.MQTTv311,
                    clean_session=True,
                    transport=transport,
                )

                def _on_connect(cl: Any, userdata: Any, flags: Any, reason_code: Any, props: Any = None) -> None:
                    rc = int(getattr(reason_code, "value", reason_code))
                    _handle_connect(cl, rc)

                def _on_subscribe(cl: Any, userdata: Any, mid: Any, reason_code_list: Any, props: Any = None) -> None:
                    codes = list(reason_code_list)
                    failed = [
                        int(getattr(r, "value", r))
                        for r in codes
                        if getattr(r, "is_failure", False)
                        or int(getattr(r, "value", r)) >= 0x80
                        or int(getattr(r, "value", r)) > 2
                        or int(getattr(r, "value", r)) < 0
                    ]
                    _handle_subscribe(cl, int(mid), len(codes), failed)

                def _on_publish(cl: Any, userdata: Any, mid: Any, reason_code: Any = None, props: Any = None) -> None:
                    failed = bool(getattr(reason_code, "is_failure", False))
                    _handle_publish(int(mid), failed)

                def _on_disconnect(cl: Any, userdata: Any, flags: Any, reason_code: Any, props: Any = None) -> None:
                    _handle_disconnect(cl)
            else:
                client = mqtt.Client(
                    client_id=self.client_id,
                    protocol=mqtt.MQTTv311,
                    clean_session=True,
                    transport=transport,
                )

                def _on_connect(cl: Any, userdata: Any, flags: Any, rc: Any) -> None:  # type: ignore[misc]
                    _handle_connect(cl, int(rc))

                def _on_subscribe(cl: Any, userdata: Any, mid: Any, granted_qos: Any) -> None:  # type: ignore[misc]
                    codes = [int(q) for q in granted_qos]
                    failed = [q for q in codes if q >= 0x80 or q > 2 or q < 0]
                    _handle_subscribe(cl, int(mid), len(codes), failed)

                def _on_publish(cl: Any, userdata: Any, mid: Any) -> None:  # type: ignore[misc]
                    _handle_publish(int(mid), False)

                def _on_disconnect(cl: Any, userdata: Any, rc: Any) -> None:  # type: ignore[misc]
                    _handle_disconnect(cl)

            def _on_message(cl: Any, userdata: Any, msg: Any) -> None:
                if self._loop is not None:
                    try:
                        loop.call_soon_threadsafe(
                            self._enqueue_node_message, str(msg.topic), bytes(msg.payload), cl
                        )
                    except RuntimeError:
                        pass

            client.on_connect = _on_connect
            client.on_subscribe = _on_subscribe
            client.on_publish = _on_publish
            client.on_disconnect = _on_disconnect
            client.on_message = _on_message

            eff_username = self.username if self.username is not None else url_user
            eff_password = (
                self.password
                if self.password is not None
                else (url_pass if self.username is None else None)
            )
            if eff_username is not None:
                client.username_pw_set(eff_username, eff_password)

            if transport == "websockets":
                client.ws_set_options(path=ws_path)
            if use_tls:
                if self._ssl_context is not None:
                    client.tls_set_context(self._ssl_context)
                else:
                    client.tls_set(cert_reqs=ssl.CERT_REQUIRED)

            self._client = client
            client.connect_async(host, port, keepalive=self.keepalive)
            client.loop_start()

            await asyncio.wait_for(asyncio.shield(connect_fut), timeout=connect_timeout)
        except BaseException as exc:
            if isinstance(exc, asyncio.TimeoutError) and not connect_fut.done():
                connect_fut.set_exception(exc)
            if client is not None and self._client is client:
                await self.stop()
            elif self._connect_future is connect_fut:
                if not connect_fut.done():
                    connect_fut.set_exception(
                        exc
                        if isinstance(exc, Exception)
                        else OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge stopped")
                    )
                self._connect_future = None
                self._loop = None
            raise
        finally:
            if self._connect_future is connect_fut:
                self._connect_future = None

    def _cancel_activations(self) -> list[asyncio.Task[None]]:
        tasks = list(self._activation_tasks.values())
        self._activation_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        return tasks

    def _abort_waiters(self) -> None:
        for fut in list(self._auth_waiters.values()):
            if not fut.done():
                fut.cancel()
        self._auth_waiters.clear()
        for _, fut in list(self._info_waiters.values()):
            if not fut.done():
                fut.cancel()
        self._info_waiters.clear()

    async def stop(self) -> None:
        self._stopping = True
        self._started = False
        self._connection_epoch += 1
        if self._connect_future is not None:
            if not self._connect_future.done():
                self._connect_future.set_exception(
                    OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge stopped")
                )
            self._connect_future = None
        activations = self._cancel_activations()
        self._abort_waiters()
        self._cancel_all_delayed_probes()
        self._pending_reactivation.clear()
        self._fail_pending_publishes("MQTT bridge stopped")
        for node_id in list(self._registered_nodes | self._pending_offline_nodes):
            try:
                self.hub.reset_mqtt_node_session(node_id, "MQTT bridge stopped")
            except Exception:
                pass
        if self._client is not None:
            client = self._client
            self._client = None
            try:
                client.disconnect()
            except Exception as exc:
                _logger.debug("MQTT client disconnect failed: %s", exc)
            try:
                await asyncio.to_thread(client.loop_stop)
            except Exception as exc:
                _logger.debug("MQTT client loop_stop failed: %s", exc)

        if activations:
            await asyncio.gather(*activations, return_exceptions=True)

        if self._client is not None or self._connect_future is not None:
            return
        workers = list(self._node_workers.values())
        for nid, q in list(self._node_queues.items()):
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                w = self._node_workers.get(nid)
                if w is not None and not w.done():
                    w.cancel()
        if workers:
            await asyncio.gather(*workers, return_exceptions=True)
        if self._client is not None or self._connect_future is not None:
            return
        self._node_queues.clear()
        self._node_workers.clear()

        for t in list(self._disconnect_tasks):
            if not t.done():
                t.cancel()
        if self._disconnect_tasks:
            await asyncio.gather(*list(self._disconnect_tasks), return_exceptions=True)
        if self._client is not None or self._connect_future is not None:
            return
        self._disconnect_tasks.clear()

        for t in list(self._probe_tasks.values()):
            if not t.done():
                t.cancel()
        if self._probe_tasks:
            await asyncio.gather(*list(self._probe_tasks.values()), return_exceptions=True)
        if self._client is not None or self._connect_future is not None:
            return
        self._probe_tasks.clear()
        self._cancel_all_delayed_probes()
        self._online_during_probe.clear()
        self._pending_reactivation.clear()
        self._node_sec.clear()
        self._last_reset_ms.clear()
        self._last_probe_ms.clear()
        nodes = list(self._registered_nodes | self._pending_offline_nodes)
        self._registered_nodes.clear()
        self._pending_offline_nodes.clear()
        for node_id in nodes:
            try:
                await self.hub.set_mqtt_node_offline(node_id)
            except Exception:
                pass
        self._loop = None

    async def __aenter__(self) -> MqttBridge:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    # ------------------------------------------------------------------
    # Inbound dispatch
    # ------------------------------------------------------------------

    def _on_broker_disconnect(self, client: Any = None) -> None:
        if self._stopping:
            return
        if client is not None and self._client is not client:
            return
        epoch = self._connection_epoch + 1
        self._connection_epoch = epoch
        self._fail_pending_publishes("MQTT broker disconnected")
        old_tasks: list[asyncio.Task[None]] = []
        old_tasks.extend(self._cancel_activations())
        self._abort_waiters()
        self._cancel_all_delayed_probes()
        self._pending_reactivation.clear()
        for t in list(self._probe_tasks.values()):
            if not t.done():
                t.cancel()
            old_tasks.append(t)
        self._probe_tasks.clear()
        self._online_during_probe.clear()
        for w in list(self._node_workers.values()):
            if not w.done():
                w.cancel()
            old_tasks.append(w)
        self._node_queues.clear()
        self._node_workers.clear()
        self._node_sec.clear()
        self._last_reset_ms.clear()
        self._last_probe_ms.clear()
        nodes_to_reset = list(self._registered_nodes)
        self._pending_offline_nodes.update(nodes_to_reset)
        self._registered_nodes.clear()
        for nid in nodes_to_reset:
            try:
                self.hub.reset_mqtt_node_session(nid, "MQTT broker disconnected")
            except Exception:
                pass
        if not self._pending_offline_nodes and not old_tasks:
            return

        async def _mark_offline() -> None:
            if old_tasks:
                await asyncio.gather(*old_tasks, return_exceptions=True)
            if self._stopping or self._connection_epoch != epoch:
                return
            for nid in list(self._pending_offline_nodes):
                if self._stopping or self._connection_epoch != epoch:
                    return
                if nid in self._registered_nodes:
                    self._pending_offline_nodes.discard(nid)
                    continue
                self._pending_offline_nodes.discard(nid)
                try:
                    await self.hub.set_mqtt_node_offline(nid)
                except Exception:
                    pass

        task = asyncio.create_task(_mark_offline())
        self._disconnect_tasks.add(task)
        task.add_done_callback(self._disconnect_tasks.discard)

    def _enqueue_node_message(self, topic: str, payload: bytes, client: Any = None) -> None:
        if self._stopping:
            return
        if client is not None and self._client is not client:
            return
        parsed = self._parse_topic(topic)
        if parsed is None:
            return
        node_id, kind = parsed
        if kind == _STREAM_UP and len(payload) > _MAX_MQTT_STREAM_BYTES:
            return
        if kind in (_STATUS, _CTRL_UP) and len(payload) > _MAX_MQTT_CTRL_BYTES:
            return
        q = self._node_queues.get(node_id)
        if q is None:
            if len(self._node_queues) >= _MAX_RATE_LIMIT_ENTRIES:
                _logger.warning("MQTT dispatch queue table full; dropping packet for %s", node_id)
                return
            q = asyncio.Queue(maxsize=_MAX_NODE_QUEUE_SIZE)
            self._node_queues[node_id] = q
            self._node_workers[node_id] = asyncio.create_task(
                self._node_dispatch_loop(node_id, q)
            )
        try:
            q.put_nowait((topic, kind, payload))
        except asyncio.QueueFull:
            _logger.warning("MQTT per-node dispatch queue full; dropping packet for %s", node_id)

    async def _node_dispatch_loop(
        self, node_id: str, q: asyncio.Queue[tuple[str, str, bytes] | None]
    ) -> None:
        try:
            while True:
                try:
                    item = q.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if item is None:
                    break
                _topic, kind, payload = item
                try:
                    await self._handle_node_message(node_id, kind, payload)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    # Never crash dispatch loop on malformed MQTT packets
                    _logger.debug(
                        "ignored malformed MQTT packet for %s (%s): %s", node_id, kind, exc
                    )
                    continue
        except asyncio.CancelledError:
            return
        finally:
            if self._node_queues.get(node_id) is q:
                self._node_queues.pop(node_id, None)
            if self._node_workers.get(node_id) is asyncio.current_task():
                self._node_workers.pop(node_id, None)

    async def _handle_node_message(self, node_id: str, kind: str, payload: bytes) -> None:
        if kind == _STATUS:
            await self._handle_status(node_id, payload)
        elif kind == _CTRL_UP:
            await self._handle_ctrl_up(node_id, payload)
        else:
            await self._handle_stream_up(node_id, payload)

    def _log_status_mode_mismatch(self, node_id: str, expected_encrypt: bool) -> None:
        now = mono_ms()
        if (
            self._last_status_mismatch_log_ms == 0
            or now - self._last_status_mismatch_log_ms >= _STATUS_MODE_MISMATCH_LOG_MS
        ):
            _logger.warning(
                "MQTT status encryption mode mismatch for node %s expected_encrypt=%s suppressed=%d",
                node_id,
                expected_encrypt,
                self._status_mismatch_suppressed,
            )
            self._last_status_mismatch_log_ms = now
            self._status_mismatch_suppressed = 0
        else:
            self._status_mismatch_suppressed += 1

    @staticmethod
    def _looks_like_plain_status_json(payload: bytes) -> bool:
        if len(payload) < 2 or len(payload) > SEC_STATUS_MAX_SIZE or payload[0] != 0x7B:
            return False
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return isinstance(parsed, dict) and isinstance(parsed.get("online"), bool)

    async def _handle_status(self, node_id: str, payload: bytes) -> None:
        if len(payload) > _MAX_MQTT_CTRL_BYTES:
            return
        try:
            encrypt = await self.hub.resolve_encrypt(node_id)
        except Exception as exc:
            _logger.error("resolve_encrypt failed for MQTT status node %s: %s", node_id, exc)
            return
        if encrypt:
            if len(payload) < SEC_STATUS_MIN_SIZE or len(payload) > SEC_STATUS_MAX_SIZE:
                if self._looks_like_plain_status_json(payload):
                    self._log_status_mode_mismatch(node_id, True)
                return
            sk = await self.hub.resolve_secret(node_id)
            if not sk:
                return
            status_topic = f"{self.prefix}/{node_id}/status"
            pt = open_mqtt_status(sk, status_topic, payload)
            if pt is None:
                if self._looks_like_plain_status_json(payload):
                    self._log_status_mode_mismatch(node_id, True)
                return
            try:
                info = json.loads(pt.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
            if not isinstance(info, dict) or info.get("node_id") != node_id:
                return
        else:
            if (
                SEC_STATUS_MIN_SIZE <= len(payload) <= SEC_STATUS_MAX_SIZE
                and payload[:2] == SEC_MAGIC
                and payload[2] == SEC_VER_ALG_AEAD
                and payload[3] == RecType.STATUS
            ):
                self._log_status_mode_mismatch(node_id, False)
                return
            try:
                info = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
            if not isinstance(info, dict):
                return
        if info.get("online") is True:
            sec = self._node_sec.get(node_id)
            if node_id not in self._registered_nodes or sec is None or not sec.is_ready:
                self._start_activation(node_id)
                return
            # Existing live session: probe instead of resetting on an unsigned broadcast.
            # Trigger probe first so the newly created probe/timer records this online signal.
            self._trigger_liveness_probe(node_id)
            if node_id in self._probe_tasks or node_id in self._delayed_probe_timers:
                self._online_during_probe.add(node_id)
        elif info.get("online") is False:
            self._trigger_liveness_probe(node_id)

    async def _handle_ctrl_up(self, node_id: str, payload: bytes) -> None:
        if len(payload) > _MAX_MQTT_CTRL_BYTES:
            return
        epoch = self._connection_epoch

        rec = peek_record(payload)
        if rec is None:
            return

        if rec.flags == RecType.AUTH_RESP:
            sec = self._node_sec.get(node_id)
            fut = self._auth_waiters.get(node_id)
            if sec is None or fut is None or not sec.hs_in_flight:
                return
            sk = await self.hub.resolve_secret(node_id)
            if not sk or epoch != self._connection_epoch:
                return
            if (
                self._node_sec.get(node_id) is not sec
                or self._auth_waiters.get(node_id) is not fut
                or not sec.hs_in_flight
            ):
                return
            if sec.handle_resp(sk, self._aad_ctrl_up(node_id), self._channel_id(node_id), payload):
                if not fut.done():
                    fut.set_result(True)
            return

        if rec.flags == RecType.AUTH_RESET:
            sec = self._node_sec.get(node_id)
            if sec is None or not sec.is_ready or sec.hs_in_flight:
                return
            now = mono_ms()
            last = self._last_reset_ms.get(node_id, 0)
            if last and (now - last) < _AUTH_RESET_MIN_INTERVAL_MS:
                return
            sk = await self.hub.resolve_secret(node_id)
            if not sk or epoch != self._connection_epoch:
                return
            if self._node_sec.get(node_id) is not sec or not sec.is_ready or sec.hs_in_flight:
                return
            if not sec.verify_reset(sk, self._aad_ctrl_up(node_id), payload):
                return
            if len(self._last_reset_ms) >= _MAX_RATE_LIMIT_ENTRIES and node_id not in self._last_reset_ms:
                self._last_reset_ms.pop(next(iter(self._last_reset_ms)), None)
            self._last_reset_ms[node_id] = mono_ms()
            sec.clear_active()
            self._cancel_liveness_probe(node_id)
            self.hub.reset_mqtt_node_session(node_id)
            self._start_activation(node_id, restart=True)
            return

        if rec.flags != RecType.DATA_CTRL:
            return
        sec = self._node_sec.get(node_id)
        if sec is None:
            return
        ustatus, rec_type, inner, _sid = sec.unwrap_data(self._aad_ctrl_up(node_id), payload)
        if ustatus != "ok" or rec_type != RecType.DATA_CTRL:
            return
        self._cancel_liveness_probe(node_id)
        if self._deliver_info_response(node_id, inner):
            return
        if node_id not in self._registered_nodes:
            return
        await self.hub.handle_mqtt_ctrl(node_id, inner)

    async def _handle_stream_up(self, node_id: str, payload: bytes) -> None:
        if len(payload) > _MAX_MQTT_STREAM_BYTES:
            return

        rec = peek_record(payload)
        if rec is None or rec.flags != RecType.DATA_FRAME:
            return
        sec = self._node_sec.get(node_id)
        if sec is None:
            return
        ustatus, rec_type, inner, _sid = sec.unwrap_data(self._aad_stream_up(node_id), payload)
        if ustatus != "ok" or rec_type != RecType.DATA_FRAME:
            return
        self._cancel_liveness_probe(node_id)
        if node_id not in self._registered_nodes:
            return
        await self.hub.handle_mqtt_frame(node_id, inner)