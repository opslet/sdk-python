# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""RemoteTask, ExecResult, OutputChunk, and shared task/exec helpers."""

from __future__ import annotations

import asyncio
import codecs
import inspect
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, AsyncIterator, Awaitable, Callable, Literal

from .protocol import (
    ErrorCode,
    FLAG_EOF,
    Frame,
    MAX_FRAME_PAYLOAD,
    OpsletError,
    StreamKind,
)

if TYPE_CHECKING:
    from ._mux import _StreamMux
    from .xfer import SendFrameFn

OutputCallback = Callable[[bytes], Any]


@dataclass(slots=True)
class OutputChunk:
    """Single stdout or stderr output chunk from a remote task."""

    stream: Literal["stdout", "stderr"]
    data: bytes
    _decoded_text: str | None = field(default=None, repr=False, compare=False)

    @property
    def text(self) -> str:
        if self._decoded_text is not None:
            return self._decoded_text
        return self.data.decode("utf-8", errors="replace")


@dataclass(slots=True)
class ExecResult:
    """Final execution result of a remote command or script."""

    task_id: str
    exit_code: int
    reason: str
    stdout: str
    stderr: str
    truncated: bool = False
    duration_ms: int | None = None


async def _invoke_output(cb: OutputCallback | None, data: bytes) -> None:
    if cb is None or not data:
        return
    res = cb(data)
    if inspect.isawaitable(res):
        await res


def _resolve_timeout_sec(
    timeout: float | None,
    timeout_ms: int | None,
    default_sec: float,
    *,
    op: str,
) -> float:
    if timeout is not None and timeout_ms is not None:
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "cannot specify both timeout (seconds) and timeout_ms (milliseconds)",
            op=op,
        )
    if timeout is not None:
        return float(timeout)
    if timeout_ms is not None:
        return float(timeout_ms) / 1000.0
    return float(default_sec)


def _normalize_exec_log_args(offset: int = 0, limit: int = 32768) -> tuple[int, int]:
    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < 0
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit <= 0
    ):
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "offset must be an integer >= 0 and limit must be an integer > 0",
            op="exec.log",
        )
    return int(offset), int(limit)


def _build_exec_run_payload(
    *,
    cmd: str | None,
    script: str | None,
    shell: str | None,
    cwd: str | None,
    env: dict[str, str] | None,
    stdin: str | None,
    stdin_eof: bool,
    timeout_ms: int | None,
    stream: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"stream": stream, "stdin_eof": bool(stdin_eof)}
    if cmd is not None:
        payload["cmd"] = cmd
    if script is not None:
        payload["script"] = script
    if shell is not None:
        payload["shell"] = shell
    if cwd is not None:
        payload["cwd"] = cwd
    if env is not None:
        payload["env"] = env
    if stdin is not None:
        payload["stdin"] = stdin
    if timeout_ms is not None:
        payload["timeout_ms"] = int(timeout_ms)
    return payload


_HTTP_RANGE_RE = re.compile(r"^bytes=(?:(\d+)-(\d*)|-(\d+))$", re.IGNORECASE)


def _format_byte_range(byte_range: str | tuple[int | None, int | None]) -> str:
    if isinstance(byte_range, str):
        s = byte_range.strip()
        m = _HTTP_RANGE_RE.match(s)
        if not m:
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                "invalid byte_range: expected 'bytes=start-end', 'bytes=start-', or 'bytes=-suffix'",
                op="file.get",
            )
        start_s, end_s, suffix_s = m.groups()
        if suffix_s is not None:
            if int(suffix_s) <= 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST, "invalid byte_range suffix length", op="file.get"
                )
            return f"bytes=-{int(suffix_s)}"
        start = int(start_s)
        if end_s:
            end = int(end_s)
            if end < start:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST, "invalid byte_range: end < start", op="file.get"
                )
            return f"bytes={start}-{end}"
        return f"bytes={start}-"

    if isinstance(byte_range, tuple) and len(byte_range) == 2:
        start, end = byte_range
        if start is None and end is None:
            raise OpsletError(
                ErrorCode.BAD_REQUEST, "byte_range tuple cannot be (None, None)", op="file.get"
            )
        if start is None:
            if isinstance(end, bool) or not isinstance(end, int) or end <= 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    "byte_range suffix length must be a positive int",
                    op="file.get",
                )
            return f"bytes=-{end}"
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise OpsletError(
                ErrorCode.BAD_REQUEST, "byte_range start must be a non-negative int", op="file.get"
            )
        if end is None:
            return f"bytes={start}-"
        if isinstance(end, bool) or not isinstance(end, int) or end < start:
            raise OpsletError(
                ErrorCode.BAD_REQUEST, "byte_range end must be an int >= start", op="file.get"
            )
        return f"bytes={start}-{end}"

    raise OpsletError(
        ErrorCode.BAD_REQUEST,
        "byte_range must be a 'bytes=...' string or (start, end) tuple",
        op="file.get",
    )


async def _spawn_stream_task(
    *,
    payload: dict[str, Any],
    on_stdout: OutputCallback | None,
    on_stderr: OutputCallback | None,
    mux: _StreamMux,
    rpc_fn: Callable[..., Awaitable[dict[str, Any]]],
    send_stdin_frame_fn: SendFrameFn | None,
    capture_output: bool = True,
    max_output_bytes: int | None = None,
) -> RemoteTask:
    holder: dict[str, RemoteTask] = {}

    def _attach(data: dict[str, Any]) -> None:
        sid = int(data["stream_id"])

        def _cleanup() -> None:
            mux.stream_tasks.pop(sid, None)
            mux.clear_early(sid)

        task = RemoteTask(
            task_id=str(data["task_id"]),
            stream_id=sid,
            rpc_fn=rpc_fn,
            send_stdin_frame_fn=send_stdin_frame_fn,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            expect_eof_frame=True,
            capture_output=capture_output,
            max_output_bytes=max_output_bytes,
            on_cleanup=_cleanup,
        )
        mux.stream_tasks[sid] = task
        holder["task"] = task

    try:
        await rpc_fn("exec.run", payload, on_reply=_attach)
        task = holder["task"]
        await mux.flush_early(task.stream_id)
        return task
    except BaseException:
        if "task" in holder:
            sid = holder["task"].stream_id
            mux.stream_tasks.pop(sid, None)
            mux.clear_early(sid)
        raise


class RemoteTask:
    """Controller for a running remote process (streaming or HTTP log-polled)."""

    def __init__(
        self,
        task_id: str,
        stream_id: int,
        *,
        rpc_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
        send_stdin_frame_fn: Callable[[Frame], Awaitable[None]] | None = None,
        on_stdout: OutputCallback | None = None,
        on_stderr: OutputCallback | None = None,
        expect_eof_frame: bool = True,
        capture_output: bool = True,
        max_output_bytes: int | None = None,
        on_cleanup: Callable[[], None] | None = None,
    ) -> None:
        self.task_id = task_id
        self.stream_id = stream_id
        self._rpc = rpc_fn
        self._send_stdin_frame = send_stdin_frame_fn
        self._on_stdout = on_stdout
        self._on_stderr = on_stderr
        self._expect_eof_frame = expect_eof_frame
        self._capture_output = bool(capture_output)
        self._max_output_bytes = (
            max(0, int(max_output_bytes)) if max_output_bytes is not None else None
        )
        self._on_cleanup = on_cleanup
        self._stdin_seq = 0
        self._stdin_lock = asyncio.Lock()

        self._output_chunks: list[tuple[Literal["stdout", "stderr"], bytes]] = []
        self._captured_bytes = 0
        self._output_truncated = False
        self._output_subscribers: set[
            asyncio.Queue[tuple[Literal["stdout", "stderr"], bytes] | None]
        ] = set()
        self._eof_event = asyncio.Event()
        self._exit_event = asyncio.Event()
        self._exit_data: dict[str, Any] | None = None
        self._error: OpsletError | None = None
        self._closed_queue = False
        self._poller_task: asyncio.Task[None] | None = None
        self._result: ExecResult | None = None

    def _run_cleanup(self) -> None:
        if self._on_cleanup is not None:
            fn = self._on_cleanup
            self._on_cleanup = None
            fn()

    def _close_output_queue(self) -> None:
        if not self._closed_queue:
            self._closed_queue = True
            for q in self._output_subscribers:
                q.put_nowait(None)
            self._output_subscribers.clear()

    def _record_output(self, stream: Literal["stdout", "stderr"], data: bytes) -> None:
        if self._closed_queue:
            return
        if self._capture_output:
            if self._max_output_bytes is None:
                self._output_chunks.append((stream, data))
                self._captured_bytes += len(data)
            else:
                remaining = self._max_output_bytes - self._captured_bytes
                if remaining > 0:
                    take = min(remaining, len(data))
                    self._output_chunks.append((stream, data[:take]))
                    self._captured_bytes += take
                    if take < len(data):
                        self._output_truncated = True
                else:
                    self._output_truncated = True
        if self._output_subscribers:
            item = (stream, data)
            for q in self._output_subscribers:
                q.put_nowait(item)

    def _fail_task(self, err: OpsletError) -> None:
        if self._poller_task is not None and not self._poller_task.done():
            self._poller_task.cancel()
        if self._error is None:
            self._error = err
        self._eof_event.set()
        self._exit_event.set()
        self._close_output_queue()
        self._run_cleanup()

    async def on_frame(self, frame: Frame) -> None:
        if self._error is not None or self._closed_queue:
            return
        if frame.kind not in (StreamKind.STDOUT, StreamKind.STDERR):
            return
        if frame.is_err:
            msg = frame.payload.decode("utf-8", errors="replace") or "stream error"
            self._fail_task(OpsletError(ErrorCode.INTERNAL_ERROR, msg))
            return
        if frame.kind == StreamKind.STDOUT:
            if frame.payload:
                self._record_output("stdout", frame.payload)
                try:
                    await _invoke_output(self._on_stdout, frame.payload)
                except Exception as exc:
                    err = (
                        exc
                        if isinstance(exc, OpsletError)
                        else OpsletError(ErrorCode.INTERNAL_ERROR, f"on_stdout error: {exc}")
                    )
                    self._fail_task(err)
                    return
            if frame.is_eof:
                self._eof_event.set()
                if self._exit_event.is_set():
                    self._close_output_queue()
                    self._run_cleanup()
        elif frame.kind == StreamKind.STDERR:
            if frame.payload:
                self._record_output("stderr", frame.payload)
                try:
                    await _invoke_output(self._on_stderr, frame.payload)
                except Exception as exc:
                    err = (
                        exc
                        if isinstance(exc, OpsletError)
                        else OpsletError(ErrorCode.INTERNAL_ERROR, f"on_stderr error: {exc}")
                    )
                    self._fail_task(err)
                    return
            if frame.is_eof:
                self._eof_event.set()
                if self._exit_event.is_set():
                    self._close_output_queue()
                    self._run_cleanup()

    def on_exit(self, data: dict[str, Any]) -> None:
        if self._exit_data is None:
            self._exit_data = data
            self._exit_event.set()
            if not self._expect_eof_frame or self._eof_event.is_set():
                self._close_output_queue()
                self._run_cleanup()

    def on_disconnect(self, reason: str = "connection closed while task running") -> None:
        if self._poller_task is not None and not self._poller_task.done():
            self._poller_task.cancel()
        if self._exit_data is None and self._error is None:
            self._error = OpsletError(ErrorCode.INTERNAL_ERROR, reason)
        self._eof_event.set()
        self._exit_event.set()
        self._close_output_queue()
        self._run_cleanup()

    def _start_http_log_poller(
        self,
        fetch_log: Callable[[str, int, int], Awaitable[dict[str, Any]]],
    ) -> None:
        async def _poll() -> None:
            offset = 0
            try:
                while True:
                    log_data = await fetch_log(self.task_id, offset, 32768)
                    chunk_str = str(log_data.get("data") or "")
                    if chunk_str:
                        raw = chunk_str.encode("utf-8")
                        self._record_output("stdout", raw)
                        await _invoke_output(self._on_stdout, raw)
                    offset = int(log_data.get("next_offset", offset))
                    if bool(log_data.get("eof")):
                        reason = "ok"
                        exit_code = log_data.get("exit_code")
                        try:
                            st = await self._rpc("exec.status", {"task_id": self.task_id})
                            reason = str(st.get("reason") or "ok")
                            if st.get("exit_code") is not None:
                                exit_code = st["exit_code"]
                        except Exception:
                            pass
                        self._eof_event.set()
                        self.on_exit(
                            {
                                "task_id": self.task_id,
                                "stream_id": self.stream_id,
                                "exit_code": int(exit_code) if exit_code is not None else -1,
                                "reason": reason,
                            }
                        )
                        return
                    await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                self._close_output_queue()
                raise
            except Exception as exc:
                if self._error is None:
                    if isinstance(exc, OpsletError):
                        self._error = exc
                    else:
                        self._error = OpsletError(ErrorCode.INTERNAL_ERROR, str(exc))
                self._eof_event.set()
                self._exit_event.set()
                self._close_output_queue()
                self._run_cleanup()

        self._poller_task = asyncio.create_task(_poll())

    async def write_stdin(self, data: str | bytes | bytearray = "", eof: bool = False) -> None:
        async with self._stdin_lock:
            raw: bytes
            if isinstance(data, (bytes, bytearray)):
                raw = bytes(data)
                if b"\x00" not in raw:
                    try:
                        text = raw.decode("utf-8")
                        await self._rpc(
                            "exec.stdin",
                            {"task_id": self.task_id, "data": text, "eof": bool(eof)},
                        )
                        return
                    except UnicodeDecodeError:
                        pass
            else:
                text = str(data)
                if "\x00" not in text:
                    await self._rpc(
                        "exec.stdin",
                        {"task_id": self.task_id, "data": text, "eof": bool(eof)},
                    )
                    return
                raw = text.encode("utf-8")

            if self._send_stdin_frame is None:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    "binary or NUL stdin requires a streaming transport",
                )
            if not raw:
                if eof:
                    frame = Frame(
                        kind=StreamKind.STDIN,
                        stream_id=self.stream_id,
                        seq=self._stdin_seq,
                        payload=b"",
                        flags=FLAG_EOF,
                    )
                    self._stdin_seq += 1
                    await self._send_stdin_frame(frame)
                return
            for offset in range(0, len(raw), MAX_FRAME_PAYLOAD):
                chunk = raw[offset : offset + MAX_FRAME_PAYLOAD]
                is_last = (offset + len(chunk)) >= len(raw)
                frame = Frame(
                    kind=StreamKind.STDIN,
                    stream_id=self.stream_id,
                    seq=self._stdin_seq,
                    payload=chunk,
                    flags=FLAG_EOF if (is_last and eof) else 0,
                )
                self._stdin_seq += 1
                await self._send_stdin_frame(frame)

    async def kill(self) -> dict[str, Any]:
        return await self._rpc("exec.kill", {"task_id": self.task_id})

    async def status(self) -> dict[str, Any]:
        return await self._rpc("exec.status", {"task_id": self.task_id})

    async def log(self, *, offset: int = 0, limit: int = 32768) -> dict[str, Any]:
        offset, limit = _normalize_exec_log_args(offset, limit)
        return await self._rpc(
            "exec.log",
            {"task_id": self.task_id, "offset": offset, "limit": limit},
        )

    async def output(self) -> AsyncIterator[OutputChunk]:
        stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        snapshot = list(self._output_chunks)
        snapshot_truncated = self._output_truncated
        q: asyncio.Queue[tuple[Literal["stdout", "stderr"], bytes] | None] | None = None
        if not self._closed_queue:
            q = asyncio.Queue()
            self._output_subscribers.add(q)

        try:
            for stream, data in snapshot:
                dec = stdout_decoder if stream == "stdout" else stderr_decoder
                yield OutputChunk(stream, data, dec.decode(data, final=False))

            if q is not None and snapshot_truncated:
                rem_out = stdout_decoder.decode(b"", final=True)
                stdout_decoder.reset()
                if rem_out:
                    yield OutputChunk("stdout", b"", rem_out)
                rem_err = stderr_decoder.decode(b"", final=True)
                stderr_decoder.reset()
                if rem_err:
                    yield OutputChunk("stderr", b"", rem_err)

            if q is not None:
                while True:
                    if self._closed_queue and q.empty():
                        break
                    item = await q.get()
                    if item is None:
                        break
                    stream, data = item
                    dec = stdout_decoder if stream == "stdout" else stderr_decoder
                    yield OutputChunk(stream, data, dec.decode(data, final=False))

            rem_out = stdout_decoder.decode(b"", final=True)
            if rem_out:
                yield OutputChunk("stdout", b"", rem_out)
            rem_err = stderr_decoder.decode(b"", final=True)
            if rem_err:
                yield OutputChunk("stderr", b"", rem_err)
        finally:
            if q is not None:
                self._output_subscribers.discard(q)

    async def wait(self, *, timeout: float | None = None) -> ExecResult:
        if self._result is not None:
            return self._result
        try:
            if timeout is not None:
                await asyncio.wait_for(self._exit_event.wait(), timeout=timeout)
            else:
                await self._exit_event.wait()
        except asyncio.TimeoutError as exc:
            raise OpsletError(ErrorCode.TIMEOUT, "timed out waiting for task exit") from exc

        try:
            if self._expect_eof_frame and not self._eof_event.is_set() and self._error is None:
                try:
                    await asyncio.wait_for(self._eof_event.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
            self._close_output_queue()
            if self._poller_task is not None:
                poller = self._poller_task
                try:
                    await poller
                except asyncio.CancelledError:
                    if not poller.cancelled():
                        raise
                except Exception:
                    pass
                self._poller_task = None
            if self._error is not None:
                raise self._error
            assert self._exit_data is not None
            stdout = b"".join(d for s, d in self._output_chunks if s == "stdout").decode(
                "utf-8", errors="replace"
            )
            stderr = b"".join(d for s, d in self._output_chunks if s == "stderr").decode(
                "utf-8", errors="replace"
            )
            self._result = ExecResult(
                task_id=self.task_id,
                exit_code=int(self._exit_data.get("exit_code", -1)),
                reason=str(self._exit_data.get("reason", "ok")),
                stdout=stdout,
                stderr=stderr,
                truncated=self._output_truncated,
                duration_ms=(
                    int(self._exit_data["duration_ms"])
                    if self._exit_data.get("duration_ms") is not None
                    else None
                ),
            )
            return self._result
        finally:
            self._close_output_queue()
            self._run_cleanup()
