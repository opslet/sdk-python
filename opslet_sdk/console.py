# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""ConsoleHub and NodeHandle: manage reverse HTTP, reverse WS, and MQTT opslet nodes."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterator, Literal

from ._http_transport import _validate_task_id
from ._mux import _PendingRpc, _StreamMux
from .client import (
    ExecResult,
    OutputCallback,
    RemoteTask,
    _build_exec_run_payload,
    _normalize_exec_log_args,
    _resolve_timeout_sec,
    _spawn_stream_task,
)
from .protocol import (
    Envelope,
    ErrorCode,
    Frame,
    FrameDecoder,
    OpsletError,
    ProtocolError,
    _safe_int,
    new_msg_id,
    now_ms,
)
from .sec import HttpNonceCache, ensure_crypto_available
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
    _invoke_progress,
    _normalize_chunk_size,
    _put_file_via_stream,
    _stage_stream_to_temp,
    _stat_local_source,
)

TransportType = Literal["http", "ws", "mqtt"]
SecretProvider = Callable[[str], str | None | Awaitable[str | None]]
EncryptProvider = Callable[[str], bool | Awaitable[bool]]
NodeEventCallback = Callable[["NodeHandle"], Any]

_MAX_PENDING_HTTP_MSGS = 256
MAX_METADATA_KEYS = 64
_logger = logging.getLogger("opslet_sdk.console")


def _merge_metadata(
    target: dict[str, Any],
    source: dict[str, Any],
    canonical_node_id: str,
) -> None:
    target["node_id"] = canonical_node_id
    for key, val in source.items():
        if key == "node_id":
            continue
        if key in target:
            target[key] = val
        elif len(target) < MAX_METADATA_KEYS:
            target[key] = val
    target["node_id"] = canonical_node_id


@dataclass(slots=True)
class StagedFile:
    """Server-side file source staged for reverse HTTP GET /v1/agent/file/{xfer_id}."""

    node_id: str
    xfer_id: str
    stream_id: int
    total_size: int
    mtime_ms: int = 0
    file_path: Path | None = None
    raw_bytes: bytes | None = None
    temp_file_owned: bool = False
    on_progress: ProgressCallback | None = None
    activity_event: asyncio.Event | None = None
    bytes_served: int = 0
    done_future: asyncio.Future[dict[str, Any]] | None = None
    remote_done: bool = False
    remote_aborted: bool = False
    active_downloads: int = 0
    _cleanup_pending: bool = False
    activity_interval_sec: float = 0.0

    def check_source_fresh(self) -> tuple[bool, int]:
        if self.file_path is None or self.temp_file_owned:
            return True, self.mtime_ms
        try:
            st = os.stat(self.file_path)
            cur_mtime = int(st.st_mtime_ns // 1_000_000)
            ok = int(st.st_size) == self.total_size and (
                self.mtime_ms <= 0 or cur_mtime == self.mtime_ms
            )
            return ok, cur_mtime
        except OSError:
            return False, 0

    def acquire_download(self) -> bool:
        if self._cleanup_pending:
            return False
        self.active_downloads += 1
        return True

    def release_download(self) -> None:
        if self.active_downloads > 0:
            self.active_downloads -= 1
        if self.active_downloads == 0 and self._cleanup_pending:
            self._do_cleanup()

    def _do_cleanup(self) -> None:
        if self.temp_file_owned and self.file_path is not None:
            try:
                self.file_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.temp_file_owned = False

    def iter_range(self, start: int, end: int, chunk_size: int = 65536) -> Iterator[bytes]:
        remaining = end - start + 1
        if remaining <= 0:
            return
        if self.raw_bytes is not None:
            pos = start
            while pos <= end:
                chunk_end = min(pos + chunk_size, end + 1)
                yield self.raw_bytes[pos:chunk_end]
                pos = chunk_end
            return
        assert self.file_path is not None
        with open(self.file_path, "rb") as fp:
            fp.seek(start)
            while remaining > 0:
                data = fp.read(min(chunk_size, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data

    def cleanup(self) -> None:
        self._cleanup_pending = True
        if self.active_downloads == 0:
            self._do_cleanup()


class _NodeSession:
    """Internal per-node session shared across reverse HTTP, reverse WS, and MQTT."""

    def __init__(self, hub: ConsoleHub, node_id: str, transport_type: TransportType) -> None:
        self.hub = hub
        self.node_id = node_id
        self.transport_type: TransportType = transport_type
        self.online: bool = True
        self.last_seen_ms: int = now_ms()
        self.offline_since_ms: int = 0
        self.metadata: dict[str, Any] = {"node_id": node_id}
        self.active_tasks: int = 0
        self.active_xfers: int = 0

        # Reverse HTTP queue + long-poll wakeup
        self.pending_msgs: list[dict[str, Any]] = []
        self.poll_wakeup = asyncio.Event()
        self._active_poll_cancel: asyncio.Event | None = None
        self.poll_seq = 0
        self.online_notified = False

        # Active streaming send callbacks (WS / MQTT)
        self.send_ctrl_fn: Callable[[str], Awaitable[None]] | None = None
        self.send_frame_fn: Callable[[Frame], Awaitable[None]] | None = None
        self.ws_session_token: object | None = None
        self.ws_auth_node_id: str | None = None
        self.close_ws_fn: Callable[[], Any] | None = None

        # Pending RPCs & active stream consumers
        self.staged_by_xfer: dict[str, StagedFile] = {}
        self.staged_by_stream: dict[int, StagedFile] = {}
        self.mux = _StreamMux(
            has_extra_consumer=lambda sid: sid in self.staged_by_stream,
            deliver_extra_event=self._deliver_staged_event,
            fail_extra_stream=self._fail_staged_stream,
            on_fail_all=self._fail_staged,
        )
        self.pending_rpcs = self.mux.pending_rpcs
        self.stream_tasks = self.mux.stream_tasks
        self.stream_senders = self.mux.stream_senders
        self.stream_receivers = self.mux.stream_receivers
        self.early_frames = self.mux.early_frames
        self.early_events = self.mux.early_events

    def _deliver_staged_event(self, env: Envelope) -> bool:
        data = env.data or {}
        sid = _safe_int(data.get("stream_id"), 0)
        xfer_id = str(data.get("xfer_id") or "")
        staged = self.staged_by_xfer.get(xfer_id) or self.staged_by_stream.get(sid)
        if staged is None or staged.done_future is None:
            return False
        if env.op == "file.done":
            staged.remote_done = True
            if not staged.done_future.done():
                staged.done_future.set_result(data)
            return True
        if env.op == "file.abort":
            staged.remote_aborted = True
            if not staged.done_future.done():
                code = _safe_int(data.get("code"), ErrorCode.INTERNAL_ERROR)
                reason = str(data.get("reason", "transfer aborted"))
                staged.done_future.set_exception(OpsletError(code, reason, op="file.abort"))
            return True
        return False

    def _fail_staged_stream(self, sid: int, reason: str) -> bool:
        staged = self.staged_by_stream.get(sid)
        if staged is None:
            return False
        if self.staged_by_stream.get(sid) is staged:
            self.staged_by_stream.pop(sid, None)
        if self.staged_by_xfer.get(staged.xfer_id) is staged:
            self.staged_by_xfer.pop(staged.xfer_id, None)
        if staged.done_future is not None and not staged.done_future.done():
            staged.done_future.set_exception(OpsletError(ErrorCode.INTERNAL_ERROR, reason))
        staged.cleanup()
        return True

    def _fail_staged(self, err: OpsletError, _reason: str) -> None:
        for staged in list(self.staged_by_xfer.values()):
            if staged.done_future is not None and not staged.done_future.done():
                staged.done_future.set_exception(err)
            staged.cleanup()
        self.staged_by_xfer.clear()
        self.staged_by_stream.clear()

    def touch(self) -> None:
        self.last_seen_ms = now_ms()
        self.online = True
        self.offline_since_ms = 0

    def mark_offline(self) -> None:
        self.online = False
        self.online_notified = False
        if self.offline_since_ms == 0:
            self.offline_since_ms = now_ms()

    def enqueue_http_msg(self, env_dict: dict[str, Any]) -> None:
        if len(self.pending_msgs) >= _MAX_PENDING_HTTP_MSGS:
            raise OpsletError(
                ErrorCode.BUSY,
                f"pending reverse HTTP queue full for node {self.node_id}",
            )
        self.pending_msgs.append(env_dict)
        self.poll_wakeup.set()

    def remove_http_msg(self, msg_id: str) -> None:
        if not self.pending_msgs:
            return
        self.pending_msgs = [m for m in self.pending_msgs if m.get("id") != msg_id]
        if not self.pending_msgs:
            self.poll_wakeup.clear()

    def cancel_poll_waiter(self) -> None:
        if self._active_poll_cancel is not None:
            self._active_poll_cancel.set()
            self._active_poll_cancel = None

    def pop_http_msgs(self) -> list[dict[str, Any]]:
        if not self.pending_msgs:
            return []
        out = self.pending_msgs
        self.pending_msgs = []
        self.poll_wakeup.clear()
        return out

    def fail_active(self, reason: str) -> None:
        self.pending_msgs.clear()
        self.poll_wakeup.clear()
        self.mux.fail_all(reason)


class NodeHandle:
    """Unified handle for operating a reverse-connected opslet node."""

    def __init__(self, hub: ConsoleHub, session: _NodeSession) -> None:
        self._hub = hub
        self._session = session

    @property
    def node_id(self) -> str:
        return self._session.node_id

    @property
    def transport_type(self) -> TransportType:
        return self._session.transport_type

    @property
    def online(self) -> bool:
        return self._session.online

    @property
    def last_seen_ms(self) -> int:
        return self._session.last_seen_ms

    @property
    def metadata(self) -> dict[str, Any]:
        return dict(self._session.metadata)

    async def rpc(
        self,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return await self._hub._send_rpc(
            self._session, op, data or {}, timeout=timeout, on_reply=on_reply
        )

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
        s = self._session
        return await _spawn_stream_task(
            payload=payload,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            mux=s.mux,
            rpc_fn=self.rpc,
            send_stdin_frame_fn=s.send_frame_fn if s.transport_type != "http" else None,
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
        segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
        window: int = DEFAULT_STREAM_WINDOW,
        resume_id: str | None = None,
        timeout: float | None = None,
        timeout_ms: int | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> FileTransferResult:
        s = self._session
        eff_chunk_size = _normalize_chunk_size(chunk_size)
        if s.transport_type == "http":
            explicit_timeout = (
                _resolve_timeout_sec(timeout, timeout_ms, 0.0, op="file.put")
                if (timeout is not None or timeout_ms is not None)
                else None
            )
            return await self._put_file_reverse_http(
                local_src,
                remote_path,
                mode=mode,
                overwrite=overwrite,
                chunk_size=eff_chunk_size,
                resume_id=resume_id,
                timeout_sec=explicit_timeout,
                on_progress=on_progress,
            )
        ack_timeout = _resolve_timeout_sec(
            timeout, timeout_ms, self._hub.xfer_timeout, op="file.put"
        )
        return await self._put_file_stream(
            local_src,
            remote_path,
            mode=mode,
            overwrite=overwrite,
            chunk_size=eff_chunk_size,
            segment_size=segment_size,
            window=window,
            resume_id=resume_id,
            ack_timeout=ack_timeout,
            on_progress=on_progress,
        )

    async def _put_file_reverse_http(
        self,
        local_src: FileSource,
        remote_path: str,
        *,
        mode: int | None,
        overwrite: bool,
        chunk_size: int,
        resume_id: str | None,
        timeout_sec: float | None,
        on_progress: ProgressCallback | None,
    ) -> FileTransferResult:
        s = self._session
        file_path: Path | None = None
        raw_bytes: bytes | None = None
        temp_owned = False
        total_size = 0
        mtime_ms = 0
        holder: dict[str, StagedFile] = {}
        resp_resume_id = resume_id

        rpc_timeout = timeout_sec
        idle_sec = timeout_sec if timeout_sec is not None else max(self._hub.xfer_timeout, 60.0)
        try:
            if isinstance(local_src, (str, os.PathLike)):
                file_path = Path(local_src)
                total_size_opt, mtime_ms = await _stat_local_source(file_path)
                total_size = total_size_opt or 0
            elif isinstance(local_src, (bytes, bytearray)):
                raw_bytes = bytes(local_src)
                total_size = len(raw_bytes)
            else:
                file_path, total_size, mtime_ms = await _stage_stream_to_temp(
                    local_src, ".opslet_stage_"
                )
                temp_owned = True

            init_req: dict[str, Any] = {
                "path": remote_path,
                "size": total_size,
                "chunk_size": int(chunk_size),
                "overwrite": bool(overwrite),
            }
            if mtime_ms > 0:
                init_req["mtime_ms"] = mtime_ms
            if mode is not None:
                init_req["mode"] = int(mode)
            if resume_id:
                init_req["resume_id"] = resume_id

            loop = asyncio.get_running_loop()
            done_fut: asyncio.Future[dict[str, Any]] = loop.create_future()
            done_fut.add_done_callback(_consume_future_exc)
            activity_ev = asyncio.Event()

            def _attach(data: dict[str, Any]) -> None:
                nonlocal resp_resume_id
                raw_xfer_id = data.get("xfer_id")
                if not isinstance(raw_xfer_id, str) or not raw_xfer_id or "/" in raw_xfer_id:
                    raise OpsletError(
                        ErrorCode.BAD_REQUEST,
                        "invalid xfer_id in file.put.init reply",
                        op="file.put.init",
                    )
                raw_sid = data.get("stream_id")
                if (
                    isinstance(raw_sid, bool)
                    or not isinstance(raw_sid, int)
                    or raw_sid <= 0
                    or raw_sid > 0xFFFFFFFF
                ):
                    raise OpsletError(
                        ErrorCode.BAD_REQUEST,
                        "invalid stream_id in file.put.init reply",
                        op="file.put.init",
                    )
                if raw_xfer_id in s.staged_by_xfer:
                    raise OpsletError(
                        ErrorCode.CONFLICT,
                        f"duplicate staged xfer_id: {raw_xfer_id}",
                        op="file.put.init",
                    )
                if raw_sid in s.staged_by_stream or s.mux.has_stream_consumer(raw_sid):
                    raise OpsletError(
                        ErrorCode.CONFLICT,
                        f"duplicate stream_id: {raw_sid}",
                        op="file.put.init",
                    )
                xfer_id = raw_xfer_id
                sid = raw_sid
                rid = data.get("resume_id")
                if isinstance(rid, str) and rid:
                    resp_resume_id = rid
                staged = StagedFile(
                    node_id=s.node_id,
                    xfer_id=xfer_id,
                    stream_id=sid,
                    total_size=total_size,
                    mtime_ms=mtime_ms,
                    file_path=file_path,
                    raw_bytes=raw_bytes,
                    temp_file_owned=temp_owned,
                    on_progress=on_progress,
                    activity_event=activity_ev,
                    done_future=done_fut,
                    activity_interval_sec=min(1.0, idle_sec / 4.0),
                )
                s.staged_by_xfer[xfer_id] = staged
                s.staged_by_stream[sid] = staged
                s.mux.register_extra(sid)
                holder["staged"] = staged

            await self.rpc("file.put.init", init_req, timeout=rpc_timeout, on_reply=_attach)
            staged = holder["staged"]
            await self._hub._flush_early(s, staged.stream_id)
            while not done_fut.done():
                activity_ev.clear()
                act_task = asyncio.create_task(activity_ev.wait())
                try:
                    done, _ = await asyncio.wait(
                        {done_fut, act_task},
                        timeout=idle_sec,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not act_task.done():
                        act_task.cancel()
                        try:
                            await act_task
                        except asyncio.CancelledError:
                            pass
                if not done and not done_fut.done():
                    raise OpsletError(ErrorCode.TIMEOUT, "reverse HTTP put_file idle timeout")
            done_data = await done_fut
        except BaseException as exc:
            if "staged" in holder:
                st = holder["staged"]
                if not st.remote_aborted and not st.remote_done:
                    await self._hub._send_file_abort(
                        s,
                        st.xfer_id,
                        st.stream_id,
                        str(exc) or type(exc).__name__,
                        resp_resume_id,
                    )
            raise
        finally:
            if "staged" in holder:
                st = holder["staged"]
                st.activity_event = None
                if s.staged_by_xfer.get(st.xfer_id) is st:
                    s.staged_by_xfer.pop(st.xfer_id, None)
                if s.staged_by_stream.get(st.stream_id) is st:
                    s.staged_by_stream.pop(st.stream_id, None)
                    s.mux.unregister_extra(st.stream_id)
                st.cleanup()
            elif temp_owned and file_path is not None:
                file_path.unlink(missing_ok=True)

        if file_path is not None and not temp_owned and mtime_ms > 0:
            st_end = await asyncio.to_thread(os.stat, file_path)
            if int(st_end.st_size) != total_size or int(st_end.st_mtime_ns // 1_000_000) != mtime_ms:
                raise OpsletError(
                    ErrorCode.CONFLICT,
                    "local source file modified during reverse HTTP upload",
                    op="file.put",
                )
        raw_size = done_data.get("size")
        if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                f"invalid file.done size: {raw_size!r}",
                op="file.put",
            )
        remote_size = raw_size
        if remote_size != total_size:
            raise OpsletError(
                ErrorCode.CHECKSUM_MISMATCH,
                f"remote size mismatch: expected {total_size}, got {remote_size}",
                op="file.put",
            )
        return FileTransferResult(
            size=remote_size,
            xfer_id=staged.xfer_id,
            resume_id=resp_resume_id,
        )

    async def _ensure_stream_connected(self, timeout_sec: float, op: str) -> None:
        active_before = self._hub._get_session(self._session.node_id)
        if active_before is not self._session:
            if (
                active_before is not None
                and active_before.online
                and active_before.transport_type == "http"
            ):
                raise OpsletError(
                    ErrorCode.NOT_SUPPORTED,
                    "stream file transfer cannot resume after switching to reverse HTTP transport",
                    op=op,
                )
            raise OpsletError(
                ErrorCode.NOT_FOUND,
                f"node session no longer active: {self._session.node_id}",
                op=op,
            )
        if self._session.online and self._session.transport_type == "http":
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "stream file transfer cannot resume after switching to reverse HTTP transport",
                op=op,
            )

        current: NodeHandle | None = None
        if not self._session.online or self._session.send_frame_fn is None:
            current = await self._hub.wait_for_node(
                self._session.node_id, timeout=min(30.0, timeout_sec)
            )

        active_after = self._hub._get_session(self._session.node_id)
        resolved = current._session if current is not None else active_after
        if (
            resolved is not None and resolved.transport_type == "http"
        ) or (
            active_after is self._session and self._session.transport_type == "http"
        ):
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "stream file transfer cannot resume after switching to reverse HTTP transport",
                op=op,
            )
        if resolved is not self._session or active_after is not self._session:
            raise OpsletError(
                ErrorCode.NOT_FOUND,
                f"node session no longer active: {self._session.node_id}",
                op=op,
            )
        if not self._session.online or self._session.send_frame_fn is None:
            raise OpsletError(
                ErrorCode.INTERNAL_ERROR,
                "node transport disconnected before stream transfer resumed",
                op=op,
            )

    async def _ensure_reverse_http_connected(self, timeout_sec: float, op: str) -> None:
        active_before = self._hub._get_session(self._session.node_id)
        if active_before is not self._session:
            if (
                active_before is not None
                and active_before.online
                and active_before.transport_type != "http"
            ):
                raise OpsletError(
                    ErrorCode.NOT_SUPPORTED,
                    "reverse HTTP file download cannot resume after switching to stream transport",
                    op=op,
                )
            raise OpsletError(
                ErrorCode.NOT_FOUND,
                f"node session no longer active: {self._session.node_id}",
                op=op,
            )
        if self._session.online and self._session.transport_type != "http":
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "reverse HTTP file download cannot resume after switching to stream transport",
                op=op,
            )

        current: NodeHandle | None = None
        if not self._session.online:
            current = await self._hub.wait_for_node(
                self._session.node_id, timeout=min(30.0, timeout_sec)
            )

        active_after = self._hub._get_session(self._session.node_id)
        resolved = current._session if current is not None else active_after
        if (
            resolved is not None and resolved.transport_type != "http"
        ) or (
            active_after is self._session and self._session.transport_type != "http"
        ):
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "reverse HTTP file download cannot resume after switching to stream transport",
                op=op,
            )
        if resolved is not self._session or active_after is not self._session:
            raise OpsletError(
                ErrorCode.NOT_FOUND,
                f"node session no longer active: {self._session.node_id}",
                op=op,
            )
        if not self._session.online:
            raise OpsletError(
                ErrorCode.INTERNAL_ERROR,
                "node transport disconnected before reverse HTTP transfer resumed",
                op=op,
            )

    async def _put_file_stream(
        self,
        local_src: FileSource,
        remote_path: str,
        *,
        mode: int | None,
        overwrite: bool,
        chunk_size: int,
        segment_size: int,
        window: int,
        resume_id: str | None,
        ack_timeout: float,
        on_progress: ProgressCallback | None,
    ) -> FileTransferResult:
        s = self._session
        if s.send_frame_fn is None:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected")

        async def _send_frame(frame: Frame) -> None:
            fn = self._session.send_frame_fn
            if fn is None:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected")
            await fn(frame)

        async def _ensure_connected() -> None:
            await self._ensure_stream_connected(ack_timeout, "file.put")

        return await _put_file_via_stream(
            local_src,
            remote_path,
            mode=mode,
            overwrite=overwrite,
            chunk_size=chunk_size,
            segment_size=segment_size,
            window=window,
            resume_id=resume_id,
            ack_timeout=ack_timeout,
            on_progress=on_progress,
            mux=s.mux,
            rpc_fn=self.rpc,
            send_frame_fn=_send_frame,
            send_event_fn=lambda op, d: self._hub._send_event(self._session, op, d),
            send_file_abort_fn=lambda xid, sid, reason, rid=None: self._hub._send_file_abort(
                self._session, xid, sid, reason, rid
            ),
            ensure_connected_fn=_ensure_connected,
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
        if byte_range is not None:
            raise OpsletError(
                ErrorCode.NOT_SUPPORTED,
                "byte range download is not supported on reverse console transport",
                op="file.get",
            )
        s = self._session
        eff_chunk_size = _normalize_chunk_size(chunk_size)
        is_stream = s.transport_type != "http"
        idle_timeout = _resolve_timeout_sec(
            timeout, timeout_ms, self._hub.xfer_timeout, op="file.get"
        )

        async def _send_ack(frame: Frame) -> None:
            fn = self._session.send_frame_fn
            if fn is None:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected")
            await fn(frame)

        async def _ensure_connected() -> None:
            if is_stream:
                await self._ensure_stream_connected(idle_timeout, "file.get")
            else:
                await self._ensure_reverse_http_connected(idle_timeout, "file.get")

        send_ack = _send_ack if is_stream else None
        send_ev = (
            (lambda op, d: self._hub._send_event(self._session, op, d))
            if is_stream
            else None
        )
        return await _get_file_via_stream(
            remote_path,
            local_dst,
            chunk_size=eff_chunk_size,
            segment_size=segment_size,
            window=window,
            idle_timeout=idle_timeout,
            on_progress=on_progress,
            mux=s.mux,
            rpc_fn=self.rpc,
            send_ack_fn=send_ack,
            send_event_fn=send_ev,
            send_file_abort_fn=lambda xid, sid, reason, rid=None: self._hub._send_file_abort(
                self._session, xid, sid, reason, rid
            ),
            ensure_connected_fn=_ensure_connected,
        )


class ConsoleHub:
    """Central hub managing reverse HTTP, reverse WS, and MQTT opslet nodes."""

    def __init__(
        self,
        token: str | None = None,
        *,
        secret_provider: SecretProvider | None = None,
        encrypt: bool = False,
        encrypt_provider: EncryptProvider | None = None,
        poll_interval_ms: int = 5000,
        long_poll_ms: int = 0,
        rpc_timeout: float = 30.0,
        xfer_timeout: float = 30.0,
        http_offline_timeout: float | None = None,
        offline_session_ttl: float = 0.0,
        max_sessions: int = 0,
    ) -> None:
        if secret_provider is None and not token:
            raise OpsletError(
                ErrorCode.BAD_REQUEST, "ConsoleHub requires token or secret_provider"
            )
        if not isinstance(encrypt, bool):
            raise OpsletError(ErrorCode.BAD_REQUEST, "encrypt must be a boolean")
        if encrypt:
            ensure_crypto_available()
        self._token = token
        self._secret_provider = secret_provider
        self._encrypt = encrypt
        self._encrypt_provider = encrypt_provider
        self.http_nonce_cache = HttpNonceCache()
        self.poll_interval_ms = max(100, int(poll_interval_ms))
        self.long_poll_ms = max(0, min(25000, int(long_poll_ms)))
        self.rpc_timeout = float(rpc_timeout)
        self.xfer_timeout = float(xfer_timeout)
        if http_offline_timeout is None:
            default_ms = max(self.poll_interval_ms * 3, self.long_poll_ms + self.poll_interval_ms * 2)
            self.http_offline_timeout_ms = default_ms
        else:
            self.http_offline_timeout_ms = max(0, int(float(http_offline_timeout) * 1000))
        self.offline_session_ttl_ms = max(0, int(float(offline_session_ttl) * 1000))
        self.max_sessions = max(0, int(max_sessions))

        self._sessions: dict[str, _NodeSession] = {}
        self._node_waiters: list[tuple[str | None, asyncio.Future[NodeHandle]]] = []
        self._online_callbacks: list[NodeEventCallback] = []
        self._offline_callbacks: list[NodeEventCallback] = []
        self._callback_tasks: set[asyncio.Task[None]] = set()
        self._close_ws_tasks: set[asyncio.Task[None]] = set()
        self._http_reaper_task: asyncio.Task[None] | None = None
        self._closed: bool = False

    def __repr__(self) -> str:
        return (
            f"ConsoleHub(sessions={len(self._sessions)}, "
            f"poll_interval_ms={self.poll_interval_ms}, long_poll_ms={self.long_poll_ms})"
        )

    def on_node_online(self, cb: NodeEventCallback) -> Callable[[], None]:
        self._online_callbacks.append(cb)
        active = True

        def _unsub() -> None:
            nonlocal active
            if not active:
                return
            active = False
            self.off_node_online(cb)

        return _unsub

    def off_node_online(self, cb: NodeEventCallback) -> None:
        try:
            self._online_callbacks.remove(cb)
        except ValueError:
            pass

    def on_node_offline(self, cb: NodeEventCallback) -> Callable[[], None]:
        self._offline_callbacks.append(cb)
        active = True

        def _unsub() -> None:
            nonlocal active
            if not active:
                return
            active = False
            self.off_node_offline(cb)

        return _unsub

    def off_node_offline(self, cb: NodeEventCallback) -> None:
        try:
            self._offline_callbacks.remove(cb)
        except ValueError:
            pass

    def prune_offline_sessions(self, now: int | None = None) -> list[str]:
        if self.offline_session_ttl_ms <= 0:
            return []
        cur = now_ms() if now is None else int(now)
        removed: list[str] = []
        for nid, s in list(self._sessions.items()):
            if (
                not s.online
                and s.offline_since_ms > 0
                and (cur - s.offline_since_ms) >= self.offline_session_ttl_ms
            ):
                self._sessions.pop(nid, None)
                removed.append(nid)
        return removed

    def list_nodes(self) -> list[NodeHandle]:
        return [NodeHandle(self, s) for s in self._sessions.values()]

    def _get_session(self, node_id: str) -> _NodeSession | None:
        return self._sessions.get(node_id)

    def get_node(self, node_id: str) -> NodeHandle:
        s = self._sessions.get(node_id)
        if s is None:
            raise OpsletError(ErrorCode.NOT_FOUND, f"node not connected: {node_id}")
        return NodeHandle(self, s)

    def _invoke_close_ws(
        self, close_fn: Callable[[], Any] | None, reason: str = ""
    ) -> None:
        if close_fn is None:
            return
        try:
            res = close_fn()
        except Exception as exc:
            _logger.warning("close_ws callback failed (%s): %s", reason, exc)
            return
        if inspect.isawaitable(res):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError as exc:
                if inspect.iscoroutine(res):
                    res.close()
                _logger.warning("close_ws callback failed (%s): %s", reason, exc)
                return

            async def _run_close() -> None:
                try:
                    await res
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    _logger.warning("close_ws callback failed (%s): %s", reason, exc)

            task = loop.create_task(_run_close())
            self._close_ws_tasks.add(task)
            task.add_done_callback(self._on_close_ws_task_done)

    def _on_close_ws_task_done(self, task: asyncio.Task[None]) -> None:
        self._close_ws_tasks.discard(task)
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                _logger.warning("close_ws callback task failed: %s", exc)

    def _is_active_ws_token(
        self, session: _NodeSession, token: object | None = None
    ) -> bool:
        if self._closed:
            return False
        if session.transport_type != "ws" or session.ws_session_token is None:
            return False
        if self._sessions.get(session.node_id) is not session:
            return False
        if token is not None and session.ws_session_token is not token:
            return False
        return True

    async def remove_node(self, node_id: str) -> bool:
        s = self._sessions.pop(node_id, None)
        if s is None:
            return False
        was_notified = s.online_notified
        old_close_ws = s.close_ws_fn
        s.online = False
        s.online_notified = False
        s.send_ctrl_fn = None
        s.send_frame_fn = None
        s.ws_session_token = None
        s.close_ws_fn = None
        s.cancel_poll_waiter()
        s.fail_active("node removed from console hub")
        self._invoke_close_ws(old_close_ws, "node removed from console hub")
        if was_notified and not self._closed:
            self._notify_offline(s)
        return True

    def _ensure_http_reaper(self) -> None:
        if self._closed or (
            self.http_offline_timeout_ms <= 0 and self.offline_session_ttl_ms <= 0
        ):
            return
        if self._http_reaper_task is not None and not self._http_reaper_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._http_reaper_task = loop.create_task(self._http_reaper_loop())

    async def _http_reaper_loop(self) -> None:
        base_ms = min(
            v for v in (self.http_offline_timeout_ms, self.offline_session_ttl_ms) if v > 0
        )
        interval_sec = min(max(base_ms / 3000.0, 0.05), 5.0)
        try:
            while True:
                has_work = any(
                    (self.http_offline_timeout_ms > 0 and s.transport_type == "http" and s.online)
                    or (self.offline_session_ttl_ms > 0 and not s.online)
                    for s in self._sessions.values()
                )
                if not has_work:
                    return
                await asyncio.sleep(interval_sec)
                try:
                    await self.check_http_timeouts()
                except Exception as exc:
                    _logger.warning("HTTP timeout reaper failed: %s", exc)
        except asyncio.CancelledError:
            return

    async def check_http_timeouts(self) -> list[str]:
        if self._closed:
            return []
        now = now_ms()
        self.prune_offline_sessions(now)
        if self.http_offline_timeout_ms <= 0:
            return []
        expired: list[_NodeSession] = []
        for s in list(self._sessions.values()):
            if (
                s.transport_type == "http"
                and s.online
                and s._active_poll_cancel is None
                and (now - s.last_seen_ms) >= self.http_offline_timeout_ms
            ):
                expired.append(s)
        offline_ids: list[str] = []
        for s in expired:
            if not s.online or s.transport_type != "http" or s._active_poll_cancel is not None:
                continue
            was_notified = s.online_notified
            s.mark_offline()
            s.cancel_poll_waiter()
            s.fail_active("reverse HTTP node heartbeat timeout")
            offline_ids.append(s.node_id)
            if was_notified:
                self._notify_offline(s)
        return offline_ids

    async def wait_for_node(
        self, node_id: str | None = None, *, timeout: float = 10.0
    ) -> NodeHandle:
        if self._closed:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed")
        if node_id is not None:
            s = self._sessions.get(node_id)
            if s is not None and s.online:
                return NodeHandle(self, s)
        else:
            for s in self._sessions.values():
                if s.online:
                    return NodeHandle(self, s)

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[NodeHandle] = loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        entry = (node_id, fut)
        self._node_waiters.append(entry)
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError as exc:
            msg = (
                f"timed out waiting for node {node_id}"
                if node_id is not None
                else "timed out waiting for any node"
            )
            raise OpsletError(ErrorCode.TIMEOUT, msg) from exc
        finally:
            if entry in self._node_waiters:
                self._node_waiters.remove(entry)

    async def resolve_secret(self, node_id: str) -> str | None:
        if not node_id:
            return None
        if self._secret_provider is not None:
            res = self._secret_provider(node_id)
            if inspect.isawaitable(res):
                res = await res
            if not isinstance(res, str) or not res:
                return None
            return res
        if self._token:
            return self._token
        return None

    async def resolve_encrypt(self, node_id: str) -> bool:
        if self._encrypt_provider is not None:
            res = self._encrypt_provider(node_id)
            if inspect.isawaitable(res):
                res = await res
            if not isinstance(res, bool):
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    f"encrypt_provider must return bool for node {node_id!r}",
                )
            if res:
                ensure_crypto_available()
            return res
        if self._encrypt:
            ensure_crypto_available()
        return self._encrypt

    def _get_or_create_session(
        self, node_id: str, transport_type: TransportType
    ) -> tuple[_NodeSession, bool]:
        if self._closed:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed")
        self.prune_offline_sessions()
        s = self._sessions.get(node_id)
        created = False
        if s is None:
            if self.max_sessions > 0 and len(self._sessions) >= self.max_sessions:
                victim_id: str | None = None
                oldest_offline: int | None = None
                for nid, cand in self._sessions.items():
                    if not cand.online:
                        ts = cand.offline_since_ms or cand.last_seen_ms
                        if oldest_offline is None or ts < oldest_offline:
                            oldest_offline = ts
                            victim_id = nid
                if victim_id is not None:
                    self._sessions.pop(victim_id, None)
                else:
                    raise OpsletError(
                        ErrorCode.BUSY,
                        f"console hub session limit reached ({self.max_sessions})",
                    )
            s = _NodeSession(self, node_id, transport_type)
            self._sessions[node_id] = s
            created = True
        else:
            prev_transport = s.transport_type
            was_offline = not s.online
            old_close_ws: Callable[[], Any] | None = None
            if prev_transport != transport_type:
                old_close_ws = s.close_ws_fn
                s.ws_session_token = None
                s.close_ws_fn = None
                s.send_ctrl_fn = None
                s.send_frame_fn = None
                s.cancel_poll_waiter()
                s.fail_active(f"agent switched transport to {transport_type}")
            s.transport_type = transport_type
            s.touch()
            self._invoke_close_ws(
                old_close_ws, f"agent switched transport to {transport_type}"
            )
            created = was_offline
        return s, created

    def _on_callback_task_done(self, task: asyncio.Task[None]) -> None:
        self._callback_tasks.discard(task)
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                _logger.warning("node event callback task failed: %s", exc)

    async def _run_event_callback(
        self, event_name: str, node_id: str, awaitable: Awaitable[Any]
    ) -> None:
        try:
            await awaitable
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _logger.warning("%s callback failed for %s: %s", event_name, node_id, exc)

    def _dispatch_callbacks(
        self,
        event_name: str,
        callbacks: list[NodeEventCallback],
        node_id: str,
        handle: NodeHandle,
    ) -> None:
        if self._closed:
            return
        for cb in list(callbacks):
            if self._closed:
                break
            try:
                res = cb(handle)
            except Exception as exc:
                _logger.warning("%s callback failed for %s: %s", event_name, node_id, exc)
                continue
            if inspect.isawaitable(res):
                if self._closed:
                    if inspect.iscoroutine(res):
                        res.close()
                    break
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError as exc:
                    if inspect.iscoroutine(res):
                        res.close()
                    _logger.warning("%s callback failed for %s: %s", event_name, node_id, exc)
                    continue
                task = loop.create_task(self._run_event_callback(event_name, node_id, res))
                self._callback_tasks.add(task)
                task.add_done_callback(self._on_callback_task_done)

    def _notify_online(self, s: _NodeSession) -> None:
        handle = NodeHandle(self, s)
        remaining: list[tuple[str | None, asyncio.Future[NodeHandle]]] = []
        for wanted_id, fut in self._node_waiters:
            if not fut.done() and (wanted_id is None or wanted_id == s.node_id):
                fut.set_result(handle)
            elif not fut.done():
                remaining.append((wanted_id, fut))
        self._node_waiters = remaining

        self._dispatch_callbacks("on_node_online", self._online_callbacks, s.node_id, handle)

    def _notify_offline(self, s: _NodeSession) -> None:
        handle = NodeHandle(self, s)
        self._dispatch_callbacks("on_node_offline", self._offline_callbacks, s.node_id, handle)

    # ------------------------------------------------------------------
    # Reverse HTTP handlers (called by ASGI adapter)
    # ------------------------------------------------------------------

    async def handle_http_poll(
        self,
        node_id: str,
        payload: dict[str, Any],
        *,
        disconnect_event: asyncio.Event | None = None,
    ) -> dict[str, Any]:
        node_meta = payload.get("node")
        raw_node_id = node_meta.get("node_id") if isinstance(node_meta, dict) else None
        body_node_id = raw_node_id.strip() if isinstance(raw_node_id, str) else ""
        if node_id and body_node_id and body_node_id != node_id:
            raise OpsletError(ErrorCode.FORBIDDEN, "node_id mismatch", op="agent.poll")
        if not node_id and body_node_id:
            node_id = body_node_id
        if not node_id:
            raise ProtocolError("missing node_id")

        s, _became_online = self._get_or_create_session(node_id, "http")
        if isinstance(node_meta, dict):
            _merge_metadata(s.metadata, node_meta, s.node_id)
        s.active_tasks = _safe_int(payload.get("active_tasks"), 0)
        s.active_xfers = _safe_int(payload.get("active_xfers"), 0)
        s.touch()
        self._ensure_http_reaper()

        s.poll_seq += 1
        my_seq = s.poll_seq
        # Cancel any previous waiting long-poll so it never pops newly enqueued RPCs
        s.cancel_poll_waiter()

        if not s.online_notified:
            s.online_notified = True
            self._notify_online(s)

        if (
            my_seq != s.poll_seq
            or (disconnect_event is not None and disconnect_event.is_set())
            or not s.online
        ):
            return {"interval_ms": self.poll_interval_ms, "messages": []}

        msgs = s.pop_http_msgs()
        if not msgs and self.long_poll_ms > 0:
            s.cancel_poll_waiter()
            cancel_ev = asyncio.Event()
            s._active_poll_cancel = cancel_ev
            wait_tasks: list[asyncio.Task[Any]] = [
                asyncio.create_task(s.poll_wakeup.wait()),
                asyncio.create_task(cancel_ev.wait()),
            ]
            if disconnect_event is not None:
                wait_tasks.append(asyncio.create_task(disconnect_event.wait()))
            try:
                await asyncio.wait(
                    wait_tasks,
                    timeout=self.long_poll_ms / 1000.0,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                if s._active_poll_cancel is cancel_ev:
                    s._active_poll_cancel = None
                for t in wait_tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*wait_tasks, return_exceptions=True)
            cancelled = (
                cancel_ev.is_set()
                or (disconnect_event is not None and disconnect_event.is_set())
                or my_seq != s.poll_seq
                or not s.online
            )
            if cancelled:
                return {"interval_ms": self.poll_interval_ms, "messages": []}
            msgs = s.pop_http_msgs()

        s.touch()
        return {"interval_ms": self.poll_interval_ms, "messages": msgs}

    def _touch_http_activity(self, node_id: str) -> tuple[_NodeSession, bool]:
        s = self._sessions.get(node_id)
        if s is None:
            s, _ = self._get_or_create_session(node_id, "http")
        elif s.transport_type == "http":
            s.touch()
        else:
            s.last_seen_ms = now_ms()
        if s.transport_type == "http" and s.online:
            self._ensure_http_reaper()
        should_notify = s.online and not s.online_notified
        if should_notify:
            s.online_notified = True
        return s, should_notify

    async def handle_http_reply(self, node_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        body_node_id = str(payload["node_id"]).strip() if payload.get("node_id") else ""
        if node_id and body_node_id and body_node_id != node_id:
            raise OpsletError(ErrorCode.FORBIDDEN, "node_id mismatch", op="agent.reply")
        if not node_id and body_node_id:
            node_id = body_node_id
        if not node_id:
            raise ProtocolError("missing node_id")

        messages = payload.get("messages")
        if not isinstance(messages, list):
            raise ProtocolError("reply payload must include a 'messages' list")
        envs = [Envelope.from_dict(item) for item in messages]

        s, should_notify = self._touch_http_activity(node_id)
        if should_notify:
            self._notify_online(s)

        for env in envs:
            await self._handle_envelope(s, env)
        return {"ok": True}

    async def handle_http_frames(self, node_id: str, raw_bytes: bytes) -> None:
        if not node_id:
            raise ProtocolError("missing node_id")

        decoder = FrameDecoder()
        frames = decoder.feed(raw_bytes)
        if decoder.pending_bytes != 0:
            raise ProtocolError(
                f"truncated trailing binary frame ({decoder.pending_bytes} bytes)"
            )

        s, should_notify = self._touch_http_activity(node_id)
        if should_notify:
            self._notify_online(s)

        for frame in frames:
            await self._dispatch_frame(s, frame)

    def get_staged_file(self, node_id: str, xfer_id: str) -> StagedFile | None:
        if not node_id:
            raise OpsletError(ErrorCode.FORBIDDEN, "missing node_id", op="file.put")
        s = self._sessions.get(node_id)
        if s is not None:
            staged = s.staged_by_xfer.get(xfer_id)
            if staged is not None:
                if staged.node_id != node_id:
                    raise OpsletError(
                        ErrorCode.FORBIDDEN, "xfer_id belongs to another node", op="file.put"
                    )
                s.touch()
                return staged
        for other_id, other in self._sessions.items():
            if other_id != node_id and xfer_id in other.staged_by_xfer:
                raise OpsletError(
                    ErrorCode.FORBIDDEN, "xfer_id belongs to another node", op="file.put"
                )
        return None

    async def notify_staged_progress(self, staged: StagedFile, served_end: int) -> None:
        if staged.activity_event is not None:
            staged.activity_event.set()
        if served_end > staged.bytes_served:
            staged.bytes_served = served_end
            try:
                await _invoke_progress(staged.on_progress, staged.bytes_served, staged.total_size)
            except Exception as exc:
                _logger.warning(
                    "staged on_progress callback failed for %s/%s: %s",
                    staged.node_id,
                    staged.xfer_id,
                    exc,
                )

    # ------------------------------------------------------------------
    # Reverse WS handlers (called by ASGI adapter)
    # ------------------------------------------------------------------

    async def register_ws_connection(
        self,
        node_id: str,
        send_text: Callable[[str], Awaitable[None]],
        send_binary: Callable[[bytes], Awaitable[None]],
        *,
        auth_node_id: str | None = None,
        defer_online_notify: bool = False,
        close_ws: Callable[[], Any] | None = None,
    ) -> tuple[_NodeSession, object]:
        if self._closed:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed")
        token = object()

        async def _send_frame(frame: Frame) -> None:
            await send_binary(frame.encode())

        existing = self._sessions.get(node_id)
        old_close_ws = existing.close_ws_fn if existing is not None else None
        if existing is not None and (
            existing.ws_session_token is not None or existing.online
        ):
            existing.ws_session_token = None
            existing.close_ws_fn = None
            existing.send_ctrl_fn = None
            existing.send_frame_fn = None
            existing.cancel_poll_waiter()
            existing.fail_active("websocket agent reconnected")
        elif existing is not None:
            existing.close_ws_fn = None

        s, _became_online = self._get_or_create_session(node_id, "ws")
        s.ws_session_token = token
        s.ws_auth_node_id = auth_node_id or None
        s.send_ctrl_fn = send_text
        s.send_frame_fn = _send_frame
        s.close_ws_fn = close_ws
        s.touch()
        self._invoke_close_ws(old_close_ws, "websocket agent reconnected")
        if (
            not defer_online_notify
            and node_id
            and not s.online_notified
            and self._is_active_ws_token(s, token)
        ):
            s.online_notified = True
            self._notify_online(s)
        return s, token

    async def ensure_ws_online_notified(
        self, session: _NodeSession, token: object | None = None
    ) -> bool:
        if not self._is_active_ws_token(session, token):
            return False
        if session.online and session.node_id and not session.online_notified:
            session.online_notified = True
            self._notify_online(session)
        return True

    async def handle_ws_text(
        self, session: _NodeSession, text: str, token: object | None = None
    ) -> bool:
        if not self._is_active_ws_token(session, token):
            return False
        session.touch()
        env = Envelope.from_json(text)
        if env.type == "event" and env.op == "sys.hello":
            data = env.data or {}
            raw_node_id = data.get("node_id")
            real_id = (
                raw_node_id.strip()
                if isinstance(raw_node_id, str) and raw_node_id.strip()
                else session.node_id
            )
            prev_to_notify_offline: _NodeSession | None = None
            prev_close_ws: Callable[[], Any] | None = None
            if real_id and real_id != session.node_id:
                if session.ws_auth_node_id is not None and real_id != session.ws_auth_node_id:
                    raise OpsletError(
                        ErrorCode.FORBIDDEN,
                        "sys.hello node_id does not match authenticated node_id",
                        op="sys.hello",
                    )
                prev = self._sessions.get(real_id)
                if prev is not None and prev is not session:
                    prev_was_notified = prev.online_notified
                    prev_close_ws = prev.close_ws_fn
                    prev.online = False
                    prev.online_notified = False
                    prev.ws_session_token = None
                    prev.close_ws_fn = None
                    prev.send_ctrl_fn = None
                    prev.send_frame_fn = None
                    prev.cancel_poll_waiter()
                    prev.fail_active("websocket agent reconnected")
                    if prev_was_notified:
                        prev_to_notify_offline = prev
                old_id = session.node_id
                self._sessions.pop(old_id, None)
                session.node_id = real_id
                self._sessions[real_id] = session
            if session.ws_auth_node_id is None and session.node_id:
                session.ws_auth_node_id = session.node_id
            _merge_metadata(session.metadata, data, session.node_id)
            self._invoke_close_ws(prev_close_ws, "websocket agent reconnected")
            if prev_to_notify_offline is not None and not self._closed:
                self._notify_offline(prev_to_notify_offline)
            if (
                self._is_active_ws_token(session, token)
                and session.online
                and not session.online_notified
            ):
                session.online_notified = True
                self._notify_online(session)
            return True
        await self._handle_envelope(session, env)
        return True

    async def handle_ws_binary(
        self, session: _NodeSession, data: bytes, token: object | None = None
    ) -> bool:
        if not self._is_active_ws_token(session, token):
            return False
        session.touch()
        frame = Frame.decode_one(data)
        await self._dispatch_frame(session, frame)
        return True

    async def unregister_ws_connection(
        self, session: _NodeSession, token: object
    ) -> None:
        if self._closed or session.ws_session_token is not token:
            return
        was_notified = session.online_notified
        session.mark_offline()
        session.send_ctrl_fn = None
        session.send_frame_fn = None
        session.ws_session_token = None
        session.close_ws_fn = None
        session.fail_active("websocket agent disconnected")
        if self.offline_session_ttl_ms > 0:
            self._ensure_http_reaper()
        if was_notified:
            self._notify_offline(session)

    # ------------------------------------------------------------------
    # MQTT bridge hooks
    # ------------------------------------------------------------------

    async def register_mqtt_node(
        self,
        node_id: str,
        send_ctrl: Callable[[str], Awaitable[None]],
        send_frame: Callable[[Frame], Awaitable[None]],
        metadata: dict[str, Any] | None = None,
    ) -> NodeHandle:
        s, _became_online = self._get_or_create_session(node_id, "mqtt")
        s.send_ctrl_fn = send_ctrl
        s.send_frame_fn = send_frame
        if metadata:
            _merge_metadata(s.metadata, metadata, s.node_id)
        s.touch()
        if not s.online_notified:
            s.online_notified = True
            self._notify_online(s)
        return NodeHandle(self, s)

    async def handle_mqtt_ctrl(self, node_id: str, raw_json: str | bytes) -> None:
        s = self._sessions.get(node_id)
        if s is None:
            return
        s.touch()
        env = Envelope.from_json(raw_json)
        if env.type == "event" and env.op == "sys.hello":
            data = env.data if isinstance(env.data, dict) else {}
            raw_node_id = data.get("node_id")
            body_node_id = raw_node_id.strip() if isinstance(raw_node_id, str) else ""
            if body_node_id and body_node_id != node_id:
                return
            _merge_metadata(s.metadata, data, s.node_id)
            if not s.online_notified:
                s.online_notified = True
                self._notify_online(s)
            return
        await self._handle_envelope(s, env)

    async def handle_mqtt_frame(self, node_id: str, raw_bytes: bytes) -> None:
        s = self._sessions.get(node_id)
        if s is None:
            return
        s.touch()
        frame = Frame.decode_one(raw_bytes)
        await self._dispatch_frame(s, frame)

    async def set_mqtt_node_offline(self, node_id: str) -> None:
        if self._closed:
            return
        s = self._sessions.get(node_id)
        if s is None or s.transport_type != "mqtt":
            return
        was_online = s.online
        s.mark_offline()
        s.send_ctrl_fn = None
        s.send_frame_fn = None
        s.fail_active("mqtt node went offline")
        if self.offline_session_ttl_ms > 0:
            self._ensure_http_reaper()
        if was_online:
            self._notify_offline(s)

    def reset_mqtt_node_session(
        self, node_id: str, reason: str = "MQTT session reset by agent"
    ) -> None:
        """Fail pending RPCs/streams bound to a lost MQTT session.

        The node stays registered and online: the bridge re-handshakes
        transparently after an agent-issued AUTH_RESET.
        """
        s = self._sessions.get(node_id)
        if s is None or s.transport_type != "mqtt":
            return
        s.fail_active(reason)

    # ------------------------------------------------------------------
    # Shared RPC / Frame / Event dispatch
    # ------------------------------------------------------------------

    async def _send_event(
        self, s: _NodeSession, op: str, data: dict[str, Any]
    ) -> None:
        if not s.online:
            raise OpsletError(ErrorCode.NOT_FOUND, f"node offline: {s.node_id}", op=op)
        env = Envelope.event(op, data, msg_id=new_msg_id("hub"))
        if s.transport_type == "http":
            s.enqueue_http_msg(env.to_dict())
        elif s.send_ctrl_fn is not None:
            await s.send_ctrl_fn(env.to_json())

    async def _send_file_abort(
        self,
        s: _NodeSession,
        xfer_id: str,
        stream_id: int,
        reason: str,
        resume_id: str | None = None,
    ) -> None:
        if not s.online:
            return
        payload: dict[str, Any] = {
            "xfer_id": xfer_id,
            "stream_id": int(stream_id),
            "reason": (reason or "transfer aborted")[:200],
        }
        if resume_id:
            payload["resume_id"] = resume_id
        env = Envelope.event(
            "file.abort",
            payload,
            msg_id=new_msg_id("hub"),
        )
        try:
            if s.transport_type == "http":
                s.enqueue_http_msg(env.to_dict())
            elif s.send_ctrl_fn is not None:
                await asyncio.wait_for(s.send_ctrl_fn(env.to_json()), timeout=2.0)
        except BaseException:
            pass

    async def _send_rpc(
        self,
        s: _NodeSession,
        op: str,
        data: dict[str, Any],
        *,
        timeout: float | None = None,
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        if not s.online:
            raise OpsletError(ErrorCode.NOT_FOUND, f"node offline: {s.node_id}", op=op)
        env = Envelope.req(op, data, msg_id=new_msg_id("hub"))
        eff_timeout = self.rpc_timeout if timeout is None else timeout
        is_http = s.transport_type == "http"
        send_ctrl: Callable[[str], Awaitable[None]] | None = None
        wire: str | None = None
        if not is_http:
            send_ctrl = s.send_ctrl_fn
            if send_ctrl is None:
                raise OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    f"node transport not ready: {s.node_id}",
                    op=op,
                )
            wire = env.to_json()
        if not (eff_timeout > 0):
            raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + eff_timeout
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        fut.add_done_callback(_consume_future_exc)
        s.pending_rpcs[env.id] = _PendingRpc(fut, on_reply)
        try:
            if is_http:
                s.enqueue_http_msg(env.to_dict())
            else:
                assert send_ctrl is not None and wire is not None
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                await asyncio.wait_for(send_ctrl(wire), timeout=remaining)
            if fut.done():
                return fut.result()
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            return await asyncio.wait_for(fut, timeout=remaining)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            if is_http:
                s.remove_http_msg(env.id)
            if fut.done() and not fut.cancelled():
                return fut.result()
            raise OpsletError(ErrorCode.TIMEOUT, f"RPC '{op}' timed out", op=op) from exc
        except BaseException:
            if is_http:
                s.remove_http_msg(env.id)
            raise
        finally:
            s.pending_rpcs.pop(env.id, None)

    async def _handle_envelope(self, s: _NodeSession, env: Envelope) -> None:
        await s.mux.handle_envelope(env)

    async def _dispatch_frame(self, s: _NodeSession, frame: Frame) -> None:
        await s.mux.dispatch_frame(frame)

    async def _dispatch_event(self, s: _NodeSession, env: Envelope) -> None:
        await s.mux.dispatch_event(env)

    async def _flush_early(self, s: _NodeSession, stream_id: int) -> None:
        await s.mux.flush_early(stream_id)

    async def __aenter__(self) -> ConsoleHub:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def close(self) -> None:
        self._closed = True
        reaper_task = self._http_reaper_task
        self._http_reaper_task = None
        if reaper_task is not None and not reaper_task.done():
            reaper_task.cancel()
        sessions = list(self._sessions.values())
        self._sessions.clear()
        for s in sessions:
            old_close_ws = s.close_ws_fn
            s.mark_offline()
            s.ws_session_token = None
            s.send_ctrl_fn = None
            s.send_frame_fn = None
            s.close_ws_fn = None
            s.cancel_poll_waiter()
            s.fail_active("console hub closed")
            self._invoke_close_ws(old_close_ws, "console hub closed")
        close_err = OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed")
        for _, fut in self._node_waiters:
            if not fut.done():
                fut.set_exception(close_err)
        self._node_waiters.clear()
        if reaper_task is not None and not reaper_task.done():
            try:
                await reaper_task
            except asyncio.CancelledError:
                pass
        current = asyncio.current_task()
        cb_tasks = [t for t in self._callback_tasks if t is not current]
        self._callback_tasks.clear()
        for t in cb_tasks:
            if not t.done():
                t.cancel()
        if cb_tasks:
            await asyncio.gather(*cb_tasks, return_exceptions=True)
        close_ws_tasks = [t for t in self._close_ws_tasks if t is not current]
        self._close_ws_tasks.clear()
        if close_ws_tasks:
            try:
                await asyncio.gather(*close_ws_tasks, return_exceptions=True)
            except asyncio.CancelledError:
                for t in close_ws_tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*close_ws_tasks, return_exceptions=True)
                raise
