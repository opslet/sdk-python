# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""DirectClient (forward HTTP & forward WebSocket) and unified RemoteTask abstractions."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import ssl
from typing import Any, Callable, Literal
from urllib.parse import urlsplit, urlunsplit

import websockets

from ._http_transport import _DirectHttpTransport, _build_http_base, _validate_task_id
from ._mux import _PendingRpc, _StreamMux
from ._task import (
    ExecResult,
    OutputCallback,
    OutputChunk,
    RemoteTask,
    _build_exec_run_payload,
    _format_byte_range,
    _normalize_exec_log_args,
    _resolve_timeout_sec,
    _spawn_stream_task,
)
from ._tls import build_ssl_context
from .protocol import (
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    ProtocolError,
    _safe_int,
    new_msg_id,
)
from .sec import (
    HANDSHAKE_TIMEOUT_MS,
    RecType,
    SecSession,
    ensure_crypto_available,
    mono_ms,
    peek_record,
)
from .xfer import (
    DEFAULT_STREAM_CHUNK_SIZE,
    DEFAULT_STREAM_SEGMENT_SIZE,
    DEFAULT_STREAM_WINDOW,
    FileSource,
    FileTarget,
    FileTransferResult,
    ProgressCallback,
    _consume_future_exc,
    _get_file_via_stream,
    _normalize_chunk_size,
    _put_file_via_stream,
)

__all__ = [
    "DirectClient",
    "ExecResult",
    "OutputCallback",
    "OutputChunk",
    "RemoteTask",
]

_logger = logging.getLogger("opslet_sdk.client")


def _build_ws_url(base_url: str) -> str:
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    if scheme == "http":
        ws_scheme = "ws"
    elif scheme == "https":
        ws_scheme = "wss"
    elif scheme in ("ws", "wss"):
        ws_scheme = scheme
    else:
        raise ValueError(f"unsupported URL scheme: {base_url}")
    path = parts.path.rstrip("/")
    if not path.endswith("/v1/ws"):
        path = f"{path}/v1/ws" if path else "/v1/ws"
    return urlunsplit((ws_scheme, parts.netloc, path, parts.query, ""))


def _ws_connect_kwargs(
    headers: dict[str, str],
    open_timeout: float,
    ssl_context: ssl.SSLContext | None = None,
    ws_ping_interval: float | None = None,
) -> dict[str, Any]:
    sig = inspect.signature(websockets.connect)
    kwargs: dict[str, Any] = {"open_timeout": open_timeout, "max_size": 2 * 1024 * 1024}
    if headers:
        if "additional_headers" in sig.parameters:
            kwargs["additional_headers"] = headers
        else:
            kwargs["extra_headers"] = headers
    if ssl_context is not None:
        kwargs["ssl"] = ssl_context
    if ws_ping_interval is not None:
        if ws_ping_interval <= 0:
            kwargs["ping_interval"] = None
            kwargs["ping_timeout"] = None
        else:
            kwargs["ping_interval"] = float(ws_ping_interval)
            kwargs["ping_timeout"] = float(ws_ping_interval)
    return kwargs


class DirectClient:
    """Direct client for connecting to forward HTTP or forward WebSocket opslet agents."""

    def __init__(
        self,
        url: str,
        token: str,
        *,
        transport: Literal["auto", "http", "ws"] = "auto",
        timeout: float = 30.0,
        tls_ca: str | os.PathLike[str] | None = None,
        tls_cert: str | os.PathLike[str] | None = None,
        tls_key: str | os.PathLike[str] | None = None,
        tls_key_password: str | bytes | Callable[[], str | bytes] | None = None,
        tls_insecure: bool = False,
        ssl_context: ssl.SSLContext | None = None,
        encrypt: bool = False,
        ws_ping_interval: float | None = None,
        on_disconnect: Callable[[str], Any] | None = None,
    ) -> None:
        if not token:
            raise OpsletError(ErrorCode.BAD_REQUEST, "authentication token is required")
        if not isinstance(transport, str) or transport not in ("auto", "http", "ws"):
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                f"invalid transport: {transport!r} (expected 'auto', 'http', or 'ws')",
                op="client.init",
            )
        if not isinstance(encrypt, bool):
            raise OpsletError(ErrorCode.BAD_REQUEST, "encrypt must be a boolean")
        if encrypt:
            ensure_crypto_available()
        self.url = url
        self._token = token
        self._encrypt = encrypt
        self.requested_transport = transport
        self.timeout = timeout
        self._ws_ping_interval = ws_ping_interval
        self._on_disconnect = on_disconnect
        self._ssl_context = build_ssl_context(
            tls_ca=tls_ca,
            tls_cert=tls_cert,
            tls_key=tls_key,
            tls_key_password=tls_key_password,
            tls_insecure=tls_insecure,
            ssl_context=ssl_context,
        )

        self._active_transport: Literal["http", "ws"] | None = None
        self._connect_lock = asyncio.Lock()
        self._connect_gen = 0
        self._http_transport = _DirectHttpTransport(
            get_token=lambda: self._token,
            default_timeout=self.timeout,
            ssl_context=self._ssl_context,
            encrypt=self._encrypt,
        )
        self._ws: Any = None
        self._connecting_task: asyncio.Task[Any] | None = None
        self._connecting_ws: Any = None
        self._ws_sec: SecSession | None = None
        self._ws_reader: asyncio.Task[None] | None = None
        self._ws_send_lock = asyncio.Lock()

        self._http_tasks: set[RemoteTask] = set()
        self._mux = _StreamMux(on_fail_all=self._fail_http_tasks)
        self._pending_rpcs = self._mux.pending_rpcs
        self._stream_tasks = self._mux.stream_tasks
        self._stream_senders = self._mux.stream_senders
        self._stream_receivers = self._mux.stream_receivers
        self._early_frames = self._mux.early_frames
        self._early_events = self._mux.early_events

    def __repr__(self) -> str:
        return (
            f"DirectClient(url={self.url!r}, transport={self.requested_transport!r}, "
            f"active_transport={self._active_transport!r})"
        )

    @property
    def active_transport(self) -> Literal["http", "ws"] | None:
        return self._active_transport

    async def __aenter__(self) -> DirectClient:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def _notify_disconnect(self, reason: str) -> None:
        cb = self._on_disconnect
        if cb is None:
            return
        try:
            res = cb(reason)
            if inspect.isawaitable(res):
                await res
        except Exception as exc:
            _logger.warning("DirectClient on_disconnect callback failed: %s", exc)

    async def _ws_handshake(self, ws: Any) -> SecSession:
        sec = SecSession(is_agent=False, encrypt=self._encrypt)
        try:
            init_pkt = sec.build_init(self._token, "ws-dir:c2a", "")
            hs_timeout = min(self.timeout, HANDSHAKE_TIMEOUT_MS / 1000.0)
            if not (hs_timeout > 0):
                raise OpsletError(ErrorCode.TIMEOUT, "websocket auth handshake timeout")
            loop = asyncio.get_running_loop()
            deadline = loop.time() + hs_timeout
            try:
                await asyncio.wait_for(ws.send(init_pkt), timeout=hs_timeout)
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                resp_msg = await asyncio.wait_for(ws.recv(), timeout=remaining)
            except (asyncio.TimeoutError, TimeoutError) as exc:
                raise OpsletError(ErrorCode.TIMEOUT, "websocket auth handshake timeout") from exc
            except Exception as exc:
                if hasattr(exc, "rcvd"):
                    code = getattr(exc.rcvd, "code", None)
                else:
                    code = getattr(exc, "code", None)
                if code == 4401:
                    raise OpsletError(
                        ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)"
                    ) from exc
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR, f"websocket handshake failed: {exc}"
                ) from exc
            if not isinstance(resp_msg, (bytes, bytearray)):
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, "WS handshake rejected non-binary frame"
                )
            resp_bytes = bytes(resp_msg)
            rec = peek_record(resp_bytes)
            if (
                rec is not None
                and rec.flags == RecType.AUTH_RESP
                and rec.sid != 0
                and rec.seq == 0
                and rec.ver_alg != sec.expected_ver_alg
            ):
                raise OpsletError(ErrorCode.UNAUTHORIZED, "encryption mode mismatch")
            if not sec.handle_resp(self._token, "ws-dir:a2c", "ws-dir", resp_bytes):
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)"
                )
            return sec
        except BaseException:
            sec.reset()
            raise

    async def connect(self, *, force_ws: bool = False) -> None:
        if self._active_transport is not None and (
            not force_ws or self._active_transport == "ws"
        ):
            return
        gen = self._connect_gen
        async with self._connect_lock:
            if self._connect_gen != gen:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
            if self._active_transport is not None and (
                not force_ws or self._active_transport == "ws"
            ):
                return
            scheme = urlsplit(self.url).scheme.lower()
            want = "ws" if force_ws else self.requested_transport
            if want == "auto":
                want = "ws" if scheme in ("ws", "wss") else "auto"

            if want in ("ws", "auto"):
                ws_url = _build_ws_url(self.url)
                ws_ssl = self._ssl_context if urlsplit(ws_url).scheme.lower() == "wss" else None
                ws: Any = None
                conn_task: asyncio.Task[Any] | None = None
                try:
                    async def _open_ws() -> Any:
                        return await websockets.connect(
                            ws_url,
                            **_ws_connect_kwargs(
                                {}, min(self.timeout, 10.0), ws_ssl, self._ws_ping_interval
                            ),
                        )

                    conn_task = asyncio.create_task(_open_ws())
                    self._connecting_task = conn_task
                    ws = await conn_task
                    if self._connecting_task is conn_task:
                        self._connecting_task = None
                    self._connecting_ws = ws
                    if self._connect_gen != gen:
                        raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
                    ws_sec = await self._ws_handshake(ws)
                    if self._connect_gen != gen:
                        ws_sec.reset()
                        raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
                    if self._connecting_ws is ws:
                        self._connecting_ws = None
                    self._ws = ws
                    self._ws_sec = ws_sec
                    self._active_transport = "ws"
                    self._ws_reader = asyncio.create_task(self._ws_read_loop(ws, ws_sec))
                    return
                except BaseException as exc:
                    if conn_task is not None:
                        if self._connecting_task is conn_task:
                            self._connecting_task = None
                        if not conn_task.done():
                            conn_task.cancel()
                            try:
                                await conn_task
                            except BaseException:
                                pass
                        if ws is None and conn_task.done() and not conn_task.cancelled():
                            try:
                                ws = conn_task.result()
                            except BaseException:
                                pass
                    if ws is not None and self._connecting_ws is ws:
                        self._connecting_ws = None
                    if ws is not None and self._ws is not ws:
                        abort_transport = False
                        try:
                            await asyncio.wait_for(ws.close(), timeout=0.2)
                        except Exception:
                            abort_transport = True
                        except BaseException:
                            abort_transport = True
                            raise
                        finally:
                            if abort_transport:
                                transport = getattr(ws, "transport", None)
                                if transport is not None:
                                    abort_fn = getattr(transport, "abort", None) or getattr(
                                        transport, "close", None
                                    )
                                    if callable(abort_fn):
                                        try:
                                            abort_fn()
                                        except Exception:
                                            pass
                    if isinstance(exc, BaseException) and not isinstance(
                        exc, (Exception, asyncio.CancelledError)
                    ):
                        raise
                    if isinstance(exc, asyncio.CancelledError):
                        cur_task = asyncio.current_task()
                        externally_cancelled = (
                            cur_task is not None
                            and getattr(cur_task, "cancelling", lambda: 0)() > 0
                        )
                        if externally_cancelled or self._connect_gen == gen:
                            raise
                        raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed") from exc
                    if self._connect_gen != gen:
                        if (
                            isinstance(exc, OpsletError)
                            and exc.code == ErrorCode.INTERNAL_ERROR
                            and exc.msg == "client closed"
                        ):
                            raise
                        raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed") from exc
                    if isinstance(exc, OpsletError) and exc.code == ErrorCode.UNAUTHORIZED:
                        raise
                    if want == "ws":
                        status = getattr(getattr(exc, "response", None), "status_code", None)
                        if status is None:
                            status = getattr(exc, "status_code", None)
                        if status == 401:
                            raise OpsletError(
                                ErrorCode.UNAUTHORIZED,
                                "unauthorized (check token and encrypt mode)",
                            ) from exc
                        raise
                    _logger.debug(
                        "WS auto-connect failed for %s (%s), falling back to HTTP",
                        self.url,
                        exc,
                    )

            if self._connect_gen != gen:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
            await self._http_transport.open(self.url)
            if self._connect_gen != gen:
                await self._http_transport.close()
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
            self._active_transport = "http"

    async def close(self) -> None:
        self._connect_gen += 1
        conn_task = self._connecting_task
        self._connecting_task = None
        pending_ws = self._connecting_ws
        self._connecting_ws = None
        ws = self._ws
        reader = self._ws_reader
        self._ws = None
        self._ws_sec = None
        self._ws_reader = None
        self._active_transport = None
        self._fail_all_pending("client closed")
        if conn_task is not None and not conn_task.done():
            conn_task.cancel()
        if pending_ws is not None and pending_ws is not ws:
            transport = getattr(pending_ws, "transport", None)
            abort_fn = getattr(transport, "abort", None) or getattr(transport, "close", None)
            if callable(abort_fn):
                try:
                    abort_fn()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(pending_ws.close(), timeout=0.2)
            except Exception:
                pass
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass
        if reader is not None and reader is not asyncio.current_task():
            reader.cancel()
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass
        await self._http_transport.close()

    def _fail_http_tasks(self, _err: OpsletError, reason: str) -> None:
        for task in list(self._http_tasks):
            task.on_disconnect(reason)
        self._http_tasks.clear()

    def _fail_all_pending(self, reason: str) -> None:
        self._mux.fail_all(reason)

    @staticmethod
    def _maybe_expire_ws_rekey(ws_sec: SecSession) -> None:
        if ws_sec.hs_in_flight and mono_ms() >= ws_sec.hs_started_ms + HANDSHAKE_TIMEOUT_MS:
            ws_sec.hs_in_flight = False
            ws_sec.hs_nonce_init = b""

    async def _ws_send_text(self, text: str) -> None:
        async with self._ws_send_lock:
            ws = self._ws
            ws_sec = self._ws_sec
            if ws is None or ws_sec is None:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected")
            pkt, need_rekey = ws_sec.wrap_data(
                RecType.DATA_CTRL, "ws-dir:c2a", text.encode("utf-8")
            )
            await ws.send(pkt)
            self._maybe_expire_ws_rekey(ws_sec)
            if (
                need_rekey
                and not ws_sec.hs_in_flight
                and self._ws is ws
                and self._ws_sec is ws_sec
            ):
                init_pkt = ws_sec.build_init(self._token, "ws-dir:c2a", "")
                try:
                    await ws.send(init_pkt)
                except asyncio.CancelledError:
                    ws_sec.hs_in_flight = False
                    ws_sec.hs_nonce_init = b""
                    raise
                except Exception:
                    ws_sec.hs_in_flight = False
                    ws_sec.hs_nonce_init = b""

    async def _ws_send_frame(self, frame: Frame) -> None:
        raw = frame.encode()
        async with self._ws_send_lock:
            ws = self._ws
            ws_sec = self._ws_sec
            if ws is None or ws_sec is None:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected")
            pkt, need_rekey = ws_sec.wrap_data(RecType.DATA_FRAME, "ws-dir:c2a", raw)
            await ws.send(pkt)
            self._maybe_expire_ws_rekey(ws_sec)
            if (
                need_rekey
                and not ws_sec.hs_in_flight
                and self._ws is ws
                and self._ws_sec is ws_sec
            ):
                init_pkt = ws_sec.build_init(self._token, "ws-dir:c2a", "")
                try:
                    await ws.send(init_pkt)
                except asyncio.CancelledError:
                    ws_sec.hs_in_flight = False
                    ws_sec.hs_nonce_init = b""
                    raise
                except Exception:
                    ws_sec.hs_in_flight = False
                    ws_sec.hs_nonce_init = b""

    async def _send_control_event(self, op: str, data: dict[str, Any]) -> None:
        if self._ws is None:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "WebSocket not connected", op=op)
        env = Envelope.event(op, data)
        await self._ws_send_text(env.to_json())

    async def _ensure_ws_connected(self, expected_gen: int | None = None) -> None:
        if expected_gen is not None and self._connect_gen != expected_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
        await self.connect(force_ws=True)
        if expected_gen is not None and self._connect_gen != expected_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed")
        if self._active_transport != "ws" or self._ws is None:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "WebSocket not connected")

    async def _send_file_abort(
        self,
        xfer_id: str,
        stream_id: int,
        reason: str,
        resume_id: str | None = None,
    ) -> None:
        if self._ws is None:
            return
        payload: dict[str, Any] = {
            "xfer_id": xfer_id,
            "stream_id": int(stream_id),
            "reason": (reason or "transfer aborted")[:200],
        }
        if resume_id:
            payload["resume_id"] = resume_id
        env = Envelope.event("file.abort", payload)
        try:
            await asyncio.wait_for(self._ws_send_text(env.to_json()), timeout=2.0)
        except BaseException:
            pass

    async def _ws_read_loop(self, ws: Any, ws_sec: SecSession) -> None:
        reason = "websocket closed by peer"
        close_code: int | None = None
        try:
            async for message in ws:
                if self._ws is not ws:
                    break
                if not isinstance(message, (bytes, bytearray)):
                    reason = "unexpected text frame on authenticated websocket"
                    close_code = 4401
                    break
                raw = bytes(message)
                rec = peek_record(raw)
                if rec is None or rec.flags == RecType.STATUS:
                    _logger.debug("dropped non-record WS payload (%d bytes)", len(raw))
                    continue
                self._maybe_expire_ws_rekey(ws_sec)
                if rec.flags == RecType.AUTH_RESP and ws_sec.hs_in_flight:
                    if rec.sid != 0 and rec.seq == 0 and rec.ver_alg != ws_sec.expected_ver_alg:
                        reason = "websocket protocol mode mismatch"
                        close_code = 4401
                        break
                    if not ws_sec.handle_resp(self._token, "ws-dir:a2c", "ws-dir", raw):
                        reason = "invalid websocket rekey response"
                        close_code = 4401
                        break
                    continue
                status, rec_type, payload, _ = ws_sec.unwrap_data("ws-dir:a2c", raw)
                if status == "ver_mismatch":
                    reason = "websocket protocol mode mismatch"
                    close_code = 4401
                    break
                if status != "ok":
                    _logger.debug("dropped WS security record with status=%s", status)
                    continue
                if rec_type == RecType.DATA_CTRL:
                    try:
                        text = payload.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        _logger.debug("ignored non-UTF8 WS control payload")
                        continue
                    await self._handle_ws_text(text)
                    if self._ws is not ws:
                        break
                elif rec_type == RecType.DATA_FRAME:
                    await self._handle_ws_binary(payload)
                    if self._ws is not ws:
                        break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reason = f"websocket closed: {exc}"
            _logger.warning("WS read loop error for %s: %s", self.url, exc)
        finally:
            try:
                if close_code is not None:
                    await ws.close(code=close_code)
                else:
                    await ws.close()
            except Exception:
                pass
        if self._ws is ws:
            self._ws = None
            self._ws_sec = None
            self._ws_reader = None
            if self._active_transport == "ws":
                self._active_transport = None
            self._fail_all_pending(reason)
            await self._notify_disconnect(reason)

    async def _handle_ws_text(self, text: str) -> None:
        try:
            env = Envelope.from_json(text)
        except ProtocolError as exc:
            _logger.debug("ignored malformed WS JSON envelope: %s", exc)
            return
        await self._mux.handle_envelope(env)

    async def _handle_ws_binary(self, data: bytes) -> None:
        try:
            frame = Frame.decode_one(data)
        except ProtocolError as exc:
            _logger.debug("ignored malformed WS binary frame: %s", exc)
            return
        await self._mux.dispatch_frame(frame)

    async def _flush_early(self, stream_id: int) -> None:
        await self._mux.flush_early(stream_id)

    async def rpc(
        self,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        await self.connect()
        eff_timeout = self.timeout if timeout is None else timeout
        env = Envelope.req(op, data or {}, msg_id=new_msg_id("py"))
        wire = env.to_json()
        if not (eff_timeout > 0):
            raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op)

        if self._active_transport == "http":
            try:
                resp = await asyncio.wait_for(
                    self._http_transport.signed_request(
                        "POST",
                        "/v1/rpc",
                        "",
                        wire.encode("utf-8"),
                        content_type="application/json",
                        timeout=eff_timeout,
                        op=op,
                    ),
                    timeout=eff_timeout,
                )
            except (asyncio.TimeoutError, TimeoutError) as exc:
                raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op) from exc
            try:
                resp_env = Envelope.from_json(resp.text)
            except ProtocolError:
                if resp.status_code == 401:
                    raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized", op=op)
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    f"HTTP {resp.status_code}: {resp.text[:200]}",
                    op=op,
                )
            resp_env.raise_for_error()
            out = resp_env.data or {}
            if on_reply is not None:
                on_reply(out)
            return out

        return await self._ws_rpc(op, data, timeout=eff_timeout, on_reply=on_reply)

    async def _ws_rpc(
        self,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        eff_timeout = self.timeout if timeout is None else timeout
        env = Envelope.req(op, data or {}, msg_id=new_msg_id("py"))
        wire = env.to_json()
        if not (eff_timeout > 0):
            raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + eff_timeout
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        self._pending_rpcs[env.id] = _PendingRpc(fut, on_reply)
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            await asyncio.wait_for(self._ws_send_text(wire), timeout=remaining)
            if fut.done():
                return fut.result()
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            return await asyncio.wait_for(fut, timeout=remaining)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            if fut.done() and not fut.cancelled():
                return fut.result()
            raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op) from exc
        finally:
            self._pending_rpcs.pop(env.id, None)

    async def _ws_rpc_for_gen(
        self,
        expected_gen: int,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        if self._connect_gen != expected_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op=op)
        if self._active_transport != "ws" or self._ws is None:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected", op=op)
        return await self._ws_rpc(op, data, timeout=timeout, on_reply=on_reply)

    async def info(self) -> dict[str, Any]:
        return await self.rpc("sys.info", {})

    async def ping(self) -> dict[str, Any]:
        return await self.rpc("sys.ping", {})

    async def reload(
        self,
        *,
        force: bool = False,
        confirm_timeout_sec: int = 60,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if (
            isinstance(confirm_timeout_sec, bool)
            or not isinstance(confirm_timeout_sec, int)
            or confirm_timeout_sec < 0
            or confirm_timeout_sec > 3600
        ):
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                "confirm_timeout_sec must be an integer in 0..3600",
                op="sys.reload",
            )
        return await self.rpc(
            "sys.reload",
            {"force": bool(force), "confirm_timeout_sec": confirm_timeout_sec},
            timeout=timeout,
        )

    async def confirm_reload(
        self,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        return await self.rpc("sys.reload.confirm", {}, timeout=timeout)

    async def restart(
        self,
        *,
        force: bool = False,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        return await self.rpc("sys.restart", {"force": bool(force)}, timeout=timeout)

    async def exec_log(
        self,
        task_id: str,
        *,
        offset: int = 0,
        limit: int = 32768,
    ) -> dict[str, Any]:
        valid_task_id = _validate_task_id(task_id, op="exec.log")
        offset, limit = _normalize_exec_log_args(offset, limit)
        await self.connect()
        if self._active_transport == "http":
            return await self._http_transport.fetch_log(valid_task_id, offset, limit)
        return await self.rpc(
            "exec.log",
            {"task_id": valid_task_id, "offset": offset, "limit": limit},
        )

    async def exec(
        self,
        cmd: str | None = None,
        *,
        script: str | None = None,
        shell: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        stdin_eof: bool = True,
        timeout_ms: int | None = None,
        on_stdout: OutputCallback | None = None,
        on_stderr: OutputCallback | None = None,
        capture_output: bool = True,
        max_output_bytes: int | None = None,
    ) -> ExecResult:
        await self.connect()
        if not cmd and not script:
            raise OpsletError(ErrorCode.BAD_REQUEST, "cmd or script is required", op="exec.run")

        if self._active_transport == "http" and on_stdout is None and on_stderr is None:
            payload = _build_exec_run_payload(
                cmd=cmd,
                script=script,
                shell=shell,
                cwd=cwd,
                env=env,
                stdin=stdin,
                stdin_eof=stdin_eof,
                timeout_ms=timeout_ms,
                stream=False,
            )
            eff_cmd_ms = 60000 if timeout_ms is None else timeout_ms
            rpc_timeout = max(self.timeout, (eff_cmd_ms / 1000.0) + 10.0)
            data = await self.rpc("exec.run", payload, timeout=rpc_timeout)
            raw_dur = data.get("duration_ms")
            duration_ms = _safe_int(raw_dur, -1) if raw_dur is not None else None
            if duration_ms is not None and duration_ms < 0:
                duration_ms = None
            stdout = str(data.get("stdout", "")) if capture_output else ""
            stderr = str(data.get("stderr", "")) if capture_output else ""
            truncated = bool(data.get("truncated", False))
            if capture_output and max_output_bytes is not None:
                cap = max(0, int(max_output_bytes))
                out_b = stdout.encode("utf-8")
                err_b = stderr.encode("utf-8")
                if len(out_b) + len(err_b) > cap:
                    truncated = True
                    out_take = min(len(out_b), cap)
                    err_take = min(len(err_b), cap - out_take)
                    stdout = out_b[:out_take].decode("utf-8", errors="replace")
                    stderr = err_b[:err_take].decode("utf-8", errors="replace")
            return ExecResult(
                task_id=str(data.get("task_id", "")),
                exit_code=_safe_int(data.get("exit_code"), -1),
                reason=str(data.get("reason", "ok")),
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                duration_ms=duration_ms,
            )

        task = await self.spawn(
            cmd,
            script=script,
            shell=shell,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdin_eof=stdin_eof,
            timeout_ms=timeout_ms,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            capture_output=capture_output,
            max_output_bytes=max_output_bytes,
        )
        return await task.wait()

    async def spawn(
        self,
        cmd: str | None = None,
        *,
        script: str | None = None,
        shell: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        stdin_eof: bool = False,
        timeout_ms: int | None = None,
        on_stdout: OutputCallback | None = None,
        on_stderr: OutputCallback | None = None,
        capture_output: bool = True,
        max_output_bytes: int | None = None,
    ) -> RemoteTask:
        await self.connect()
        if not cmd and not script:
            raise OpsletError(ErrorCode.BAD_REQUEST, "cmd or script is required", op="exec.run")

        payload = _build_exec_run_payload(
            cmd=cmd,
            script=script,
            shell=shell,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdin_eof=stdin_eof,
            timeout_ms=timeout_ms,
            stream=True,
        )

        if self._active_transport == "http":
            data = await self.rpc("exec.run", payload)
            task_holder: dict[str, RemoteTask] = {}

            def _cleanup_http() -> None:
                t = task_holder.get("task")
                if t is not None:
                    self._http_tasks.discard(t)

            valid_task_id = _validate_task_id(data.get("task_id"), op="exec.run")
            task = RemoteTask(
                task_id=valid_task_id,
                stream_id=int(data["stream_id"]),
                rpc_fn=self.rpc,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                expect_eof_frame=False,
                capture_output=capture_output,
                max_output_bytes=max_output_bytes,
                on_cleanup=_cleanup_http,
            )
            task_holder["task"] = task
            self._http_tasks.add(task)
            task._start_http_log_poller(self._http_transport.fetch_log)
            return task

        return await _spawn_stream_task(
            payload=payload,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            mux=self._mux,
            rpc_fn=self.rpc,
            send_stdin_frame_fn=self._ws_send_frame,
            capture_output=capture_output,
            max_output_bytes=max_output_bytes,
        )

    async def put_file(
        self,
        local_src: FileSource,
        remote_path: str,
        *,
        mode: int | None = None,
        overwrite: bool = True,
        chunk_size: int = DEFAULT_STREAM_CHUNK_SIZE,
        segment_size: int | None = None,
        window: int = DEFAULT_STREAM_WINDOW,
        resume_id: str | None = None,
        timeout: float | None = None,
        timeout_ms: int | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> FileTransferResult:
        eff_timeout = _resolve_timeout_sec(
            timeout, timeout_ms, max(self.timeout, 30.0), op="file.put"
        )
        start_gen = self._connect_gen
        await self.connect()
        if self._connect_gen != start_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op="file.put")
        eff_chunk_size = _normalize_chunk_size(chunk_size)
        if self._active_transport == "http":
            return await self._http_transport.put_file(
                local_src,
                remote_path,
                mode=mode,
                overwrite=overwrite,
                segment_size=segment_size,
                resume_id=resume_id,
                timeout_sec=eff_timeout,
                on_progress=on_progress,
            )
        return await _put_file_via_stream(
            local_src,
            remote_path,
            mode=mode,
            overwrite=overwrite,
            chunk_size=eff_chunk_size,
            segment_size=DEFAULT_STREAM_SEGMENT_SIZE if segment_size is None else segment_size,
            window=window,
            resume_id=resume_id,
            ack_timeout=eff_timeout,
            on_progress=on_progress,
            mux=self._mux,
            rpc_fn=lambda op, d=None, *, timeout=None, on_reply=None: self._ws_rpc_for_gen(
                start_gen, op, d, timeout=timeout, on_reply=on_reply
            ),
            send_frame_fn=self._ws_send_frame,
            send_event_fn=self._send_control_event,
            send_file_abort_fn=self._send_file_abort,
            ensure_connected_fn=lambda: self._ensure_ws_connected(start_gen),
            should_retry_fn=lambda: self._connect_gen == start_gen,
        )

    async def get_file(
        self,
        remote_path: str,
        local_dst: FileTarget,
        *,
        chunk_size: int = DEFAULT_STREAM_CHUNK_SIZE,
        segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
        window: int = DEFAULT_STREAM_WINDOW,
        timeout: float | None = None,
        timeout_ms: int | None = None,
        on_progress: ProgressCallback | None = None,
        byte_range: str | tuple[int | None, int | None] | None = None,
    ) -> FileTransferResult:
        eff_timeout = _resolve_timeout_sec(
            timeout, timeout_ms, max(self.timeout, 30.0), op="file.get"
        )
        range_header = _format_byte_range(byte_range) if byte_range is not None else None
        start_gen = self._connect_gen
        await self.connect()
        if self._connect_gen != start_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op="file.get")
        eff_chunk_size = _normalize_chunk_size(chunk_size)
        if self._active_transport == "http":
            return await self._http_transport.get_file(
                remote_path,
                local_dst,
                timeout_sec=eff_timeout,
                on_progress=on_progress,
                range_header=range_header,
            )
        if range_header is not None:
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "byte range download is only supported over HTTP transport",
                op="file.get",
            )
        return await _get_file_via_stream(
            remote_path,
            local_dst,
            chunk_size=eff_chunk_size,
            segment_size=segment_size,
            window=window,
            idle_timeout=eff_timeout,
            on_progress=on_progress,
            mux=self._mux,
            rpc_fn=lambda op, d=None, *, timeout=None, on_reply=None: self._ws_rpc_for_gen(
                start_gen, op, d, timeout=timeout, on_reply=on_reply
            ),
            send_ack_fn=self._ws_send_frame,
            send_event_fn=self._send_control_event,
            send_file_abort_fn=self._send_file_abort,
            ensure_connected_fn=lambda: self._ensure_ws_connected(start_gen),
            should_retry_fn=lambda: self._connect_gen == start_gen,
        )
