# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Streaming file transfer helpers: per-segment SHA-256, cumulative ACK, resume, and atomic .tmp commit."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import inspect
import os
import socket
import ssl
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterable, Awaitable, BinaryIO, Callable
from websockets.exceptions import InvalidURI, WebSocketException

from .protocol import (
    ErrorCode,
    FLAG_ACK,
    FLAG_EOF,
    FLAG_ERR,
    Frame,
    OpsletError,
    StreamKind,
    _safe_int,
)

if TYPE_CHECKING:
    from ._mux import _StreamMux

FileSource = str | os.PathLike[str] | bytes | bytearray | BinaryIO | AsyncIterable[bytes]
FileTarget = str | os.PathLike[str] | BinaryIO
ProgressCallback = Callable[[int, int | None], Any]
SendFrameFn = Callable[[Frame], Awaitable[None]]
SendEventFn = Callable[[str, dict[str, Any]], Awaitable[None]]

DEFAULT_STREAM_CHUNK_SIZE = 65536
DEFAULT_STREAM_SEGMENT_SIZE = 4 * 1024 * 1024
DEFAULT_STREAM_WINDOW = 16
STREAM_ACK_DELAY_SEC = 0.2
_STREAM_MAX_CONSECUTIVE_FAILURES = 10
_MAX_PENDING_SEG_HASHES = 8


def is_async_byte_source(src: Any) -> bool:
    return hasattr(src, "__aiter__") or hasattr(src, "__anext__")


def _consume_future_exc(fut: asyncio.Future[Any]) -> None:
    if fut.done() and not fut.cancelled():
        fut.exception()


@dataclass(slots=True)
class FileTransferResult:
    size: int
    sha256: str = ""
    xfer_id: str | None = None
    resume_id: str | None = None


async def _invoke_progress(
    cb: ProgressCallback | None, transferred: int, total: int | None
) -> None:
    if cb is None:
        return
    res = cb(transferred, total)
    if inspect.isawaitable(res):
        await res


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _normalize_chunk_size(chunk_size: int) -> int:
    return max(4096, min(65536, int(chunk_size)))


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_segment_size(raw: Any, fallback: int = DEFAULT_STREAM_SEGMENT_SIZE) -> int:
    if raw is None:
        return fallback
    if not _is_strict_int(raw) or raw <= 0:
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "invalid segment_size: expected positive integer",
        )
    return max(65536, raw)


def _validate_ack_interval(raw: Any, fallback: int = 1) -> int:
    if raw is None:
        return fallback
    if not _is_strict_int(raw) or raw <= 0:
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "invalid ack_interval: expected positive integer",
        )
    return raw


def _validate_start_offset(raw: Any) -> int:
    if raw is None:
        return 0
    if not _is_strict_int(raw) or raw < 0:
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "invalid start_offset: expected non-negative integer",
        )
    return raw


def _validate_xfer_id(raw: Any, op: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise OpsletError(ErrorCode.BAD_REQUEST, f"invalid xfer_id in {op} reply", op=op)
    return raw


def _validate_stream_id(raw: Any, mux: _StreamMux, op: str) -> int:
    if not _is_strict_int(raw) or raw <= 0 or raw > 0xFFFFFFFF:
        raise OpsletError(ErrorCode.BAD_REQUEST, f"invalid stream_id in {op} reply", op=op)
    if mux.has_stream_consumer(raw):
        raise OpsletError(ErrorCode.CONFLICT, f"duplicate stream_id: {raw}", op=op)
    return raw


def _parse_positive_int_field(data: dict[str, Any], key: str, fallback: int, op: str) -> int:
    if key not in data:
        return fallback
    val = data[key]
    if not _is_strict_int(val) or val <= 0:
        raise OpsletError(ErrorCode.BAD_REQUEST, f"invalid {key} in {op} reply", op=op)
    return val


def _parse_non_negative_int_field(data: dict[str, Any], key: str, fallback: int, op: str) -> int:
    if key not in data:
        return fallback
    val = data[key]
    if not _is_strict_int(val) or val < 0:
        raise OpsletError(ErrorCode.BAD_REQUEST, f"invalid {key} in {op} reply", op=op)
    return val


def _parse_optional_non_negative_int_field(data: dict[str, Any], key: str, op: str) -> int | None:
    if key not in data:
        return None
    val = data[key]
    if not _is_strict_int(val) or val < 0:
        raise OpsletError(ErrorCode.BAD_REQUEST, f"invalid {key} in {op} reply", op=op)
    return val


def validate_sha256_hex(value: str) -> str:
    """Validate and normalize a 64-char hex SHA256 digest."""
    s = value.strip().lower()
    if len(s) != 64:
        raise OpsletError(ErrorCode.BAD_REQUEST, "invalid sha256: expected 64 hex chars")
    try:
        bytes.fromhex(s)
    except ValueError as exc:
        raise OpsletError(ErrorCode.BAD_REQUEST, "invalid sha256: expected 64 hex chars") from exc
    return s


def hash_file_streaming(path: str | os.PathLike[str], chunk_size: int = 65536) -> tuple[int, str]:
    """Compute file size and SHA256 hex digest in streaming chunks."""
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fp:
        while True:
            buf = fp.read(chunk_size)
            if not buf:
                break
            h.update(buf)
            total += len(buf)
    return total, h.hexdigest()


async def _stat_local_source(local_src: FileSource) -> tuple[int | None, int]:
    if isinstance(local_src, (str, os.PathLike)):
        def _do_stat() -> tuple[int, int]:
            st = os.stat(local_src)
            if not os.path.isfile(local_src):
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    "local source path is not a regular file",
                    op="file.put",
                )
            return int(st.st_size), int(st.st_mtime_ns // 1_000_000)

        return await asyncio.to_thread(_do_stat)
    if isinstance(local_src, (bytes, bytearray)):
        return len(local_src), 0
    return None, 0


def make_tmp_path(final_path: Path) -> Path:
    tag = uuid.uuid4().hex[:10]
    return final_path.parent / f".{final_path.name}.opslet.{tag}.tmp"


def _open_stage_temp(prefix: str) -> tuple[Path, BinaryIO]:
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp")
    path = Path(tmp_name)
    try:
        return path, os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _stage_sync_stream_to_temp(
    src: BinaryIO,
    prefix: str,
    path_holder: list[Path] | None = None,
    cancel_ev: threading.Event | None = None,
) -> tuple[Path, int, int]:
    if cancel_ev is not None and cancel_ev.is_set():
        raise asyncio.CancelledError()
    path, fp = _open_stage_temp(prefix)
    if path_holder is not None:
        path_holder.append(path)
    total = 0
    try:
        with fp:
            if cancel_ev is not None and cancel_ev.is_set():
                raise asyncio.CancelledError()
            while True:
                buf = src.read(65536)
                if cancel_ev is not None and cancel_ev.is_set():
                    raise asyncio.CancelledError()
                if not buf:
                    break
                fp.write(buf)
                total += len(buf)
        if cancel_ev is not None and cancel_ev.is_set():
            raise asyncio.CancelledError()
        st = os.stat(path)
    except BaseException:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path, total, int(st.st_mtime_ns // 1_000_000)


async def _stage_stream_to_temp(src: Any, prefix: str) -> tuple[Path, int, int]:
    if not is_async_byte_source(src):
        path_holder: list[Path] = []
        cancel_ev = threading.Event()
        try:
            return await asyncio.to_thread(
                _stage_sync_stream_to_temp, src, prefix, path_holder, cancel_ev
            )
        except BaseException:
            cancel_ev.set()
            for tmp_path in list(path_holder):
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    opened_holder: list[tuple[Path, BinaryIO]] = []
    open_cancel_ev = threading.Event()

    def _open_tracked() -> tuple[Path, BinaryIO]:
        if open_cancel_ev.is_set():
            raise asyncio.CancelledError()
        p, f = _open_stage_temp(prefix)
        opened_holder.append((p, f))
        if open_cancel_ev.is_set():
            try:
                f.close()
            except (OSError, RuntimeError):
                pass
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
            raise asyncio.CancelledError()
        return p, f

    try:
        path, fp = await asyncio.to_thread(_open_tracked)
    except BaseException:
        open_cancel_ev.set()
        for tmp_path, tmp_fp in list(opened_holder):
            try:
                tmp_fp.close()
            except (OSError, RuntimeError):
                pass
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    total = 0
    try:
        async for raw_part in src:
            if not raw_part:
                continue
            if not isinstance(raw_part, (bytes, bytearray, memoryview)):
                raise OpsletError(ErrorCode.BAD_REQUEST, "async source must yield bytes")
            buf = bytes(raw_part)
            await asyncio.to_thread(fp.write, buf)
            total += len(buf)
        await asyncio.to_thread(fp.close)
        st = await asyncio.to_thread(os.stat, path)
    except BaseException:
        try:
            await asyncio.to_thread(fp.close)
        except BaseException:
            try:
                fp.close()
            except (OSError, RuntimeError):
                pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path, total, int(st.st_mtime_ns // 1_000_000)


class AtomicFileWriter:
    """Streams incoming bytes into a same-directory .tmp file (or writable stream) with rollback support."""

    def __init__(
        self,
        target: str | os.PathLike[str] | BinaryIO,
        *,
        deferred: bool = False,
    ) -> None:
        self.bytes_written = 0
        self._closed = False
        self._committed = False
        self._final_path: Path | None = None
        self._tmp_path: Path | None = None
        self._fp: BinaryIO | None = None
        self._owns_fp = False
        self._io_lock = threading.Lock()

        if isinstance(target, (str, os.PathLike)):
            self._final_path = Path(target)
            self._owns_fp = True
            if not deferred:
                self._ensure_open()
        else:
            self._fp = target
            self._owns_fp = False

    @classmethod
    def deferred(cls, target: str | os.PathLike[str] | BinaryIO) -> AtomicFileWriter:
        return cls(target, deferred=True)

    @property
    def is_seekable(self) -> bool:
        return self._final_path is not None

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._final_path is None or self._fp is not None:
            return
        self._final_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = make_tmp_path(self._final_path)
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY  # pragma: no cover
        fd = os.open(tmp_path, flags, 0o600)
        try:
            fp = os.fdopen(fd, "r+b")
        except Exception:
            os.close(fd)
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        self._tmp_path = tmp_path
        self._fp = fp

    @property
    def tmp_path(self) -> Path | None:
        return self._tmp_path

    def truncate_and_seek(self, offset: int) -> None:
        with self._io_lock:
            if self._closed:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed")
            if self._final_path is None:
                raise OpsletError(ErrorCode.NOT_SUPPORTED, "writable stream target is not seekable")
            if self._fp is None:
                if offset == 0:
                    self.bytes_written = 0
                    return
                self._ensure_open()
            assert self._fp is not None
            self._fp.flush()
            self._fp.truncate(offset)
            self._fp.seek(offset)
            self.bytes_written = offset

    def write(self, data: bytes) -> None:
        with self._io_lock:
            if self._closed:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed")
            if not data:
                return
            if self._fp is None:
                self._ensure_open()
            if self._fp is None:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed")
            self._fp.write(data)
            self.bytes_written += len(data)

    def flush(self) -> None:
        with self._io_lock:
            if self._fp is not None and not self._closed:
                self._fp.flush()

    def commit(self) -> FileTransferResult:
        with self._io_lock:
            if self._closed:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed")
            try:
                if self._final_path is not None and self._fp is None:
                    self._ensure_open()
                if self._fp is not None:
                    self._fp.flush()
                    if self._owns_fp:
                        self._fp.close()
                        self._fp = None
                self._closed = True
                if self._tmp_path is not None and self._final_path is not None:
                    os.replace(self._tmp_path, self._final_path)
                    self._committed = True
                return FileTransferResult(size=self.bytes_written)
            except Exception:
                self._abort_locked()
                raise

    def _remove_tmp(self) -> None:
        if self._tmp_path is not None and not self._committed:
            tmp = self._tmp_path
            self._tmp_path = None
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def _abort_locked(self) -> None:
        if self._fp is not None and self._owns_fp:
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
        self._closed = True
        self._remove_tmp()

    def abort(self) -> None:
        with self._io_lock:
            self._abort_locked()


class SlidingWindowSender:
    """Async sliding-window FILE_CHUNK sender with per-segment SHA-256 verification."""

    def __init__(
        self,
        stream_id: int,
        xfer_id: str,
        chunk_size: int,
        window: int,
        *,
        segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
        start_offset: int = 0,
        send_event: SendEventFn | None = None,
        ack_timeout: float = 30.0,
    ) -> None:
        self.stream_id = stream_id
        self.xfer_id = xfer_id
        self.chunk_size = _normalize_chunk_size(chunk_size)
        self.segment_size = _validate_segment_size(segment_size, DEFAULT_STREAM_SEGMENT_SIZE)
        self.window = max(1, int(window))
        self.start_offset = _validate_start_offset(start_offset)
        self.confirmed_offset = self.start_offset
        self._send_event = send_event
        self.ack_timeout = ack_timeout

        self._next_seq = 0
        self._last_acked_seq = -1
        self._last_acked_seg_idx = (self.start_offset // self.segment_size) - 1
        self._ack_event = asyncio.Event()
        self._loop = asyncio.get_running_loop()
        self._done_future: asyncio.Future[dict[str, Any]] = self._loop.create_future()
        self._done_future.add_done_callback(_consume_future_exc)
        self._error: OpsletError | None = None
        self._non_recoverable = False
        self.remote_done = False
        self.remote_aborted = False

    def on_ack(self, frame: Frame) -> None:
        if frame.is_err:
            self._fail(OpsletError(ErrorCode.INTERNAL_ERROR, "remote peer rejected file chunk"))
            return
        if frame.seq > self._last_acked_seq:
            self._last_acked_seq = frame.seq
        self._ack_event.set()

    def on_seg_ack(self, data: dict[str, Any]) -> None:
        coff = _safe_int(data.get("confirmed_offset"), -1)
        if coff > self.confirmed_offset:
            self.confirmed_offset = coff
        sidx = _safe_int(data.get("seg_idx"), -1)
        if sidx > self._last_acked_seg_idx:
            self._last_acked_seg_idx = sidx
        self._ack_event.set()

    def on_done(self, data: dict[str, Any]) -> None:
        self.remote_done = True
        if not self._done_future.done():
            self._done_future.set_result(data)
        self._ack_event.set()

    def on_abort(self, data: dict[str, Any]) -> None:
        self.remote_aborted = True
        code = _safe_int(data.get("code"), ErrorCode.INTERNAL_ERROR)
        reason = str(data.get("reason", "transfer aborted"))
        self._fail(OpsletError(code, reason, op="file.abort"))

    def on_disconnect(self, reason: str = "connection closed during file transfer") -> None:
        self._fail(OpsletError(ErrorCode.INTERNAL_ERROR, reason))

    def _fail(self, err: OpsletError) -> None:
        if self._error is None:
            self._error = err
        if not self._done_future.done():
            self._done_future.set_exception(err)
        self._ack_event.set()

    async def _wait_window(self, cur_seg_idx: int) -> None:
        deadline = self._loop.time() + self.ack_timeout
        prev_acked_seq = self._last_acked_seq
        prev_acked_seg = self._last_acked_seg_idx
        while (self._next_seq - self._last_acked_seq > self.window) or (
            self._send_event is not None and (cur_seg_idx - self._last_acked_seg_idx > 2)
        ):
            if self._error is not None:
                raise self._error
            if self._done_future.done():
                exc = self._done_future.exception()
                if exc is not None:
                    raise exc
                break
            if self._last_acked_seq > prev_acked_seq or self._last_acked_seg_idx > prev_acked_seg:
                prev_acked_seq = self._last_acked_seq
                prev_acked_seg = self._last_acked_seg_idx
                deadline = self._loop.time() + self.ack_timeout
            self._ack_event.clear()
            if (self._next_seq - self._last_acked_seq <= self.window) and (
                self._send_event is None or (cur_seg_idx - self._last_acked_seg_idx <= 2)
            ):
                break
            remaining = deadline - self._loop.time()
            if remaining <= 0:
                err = OpsletError(ErrorCode.TIMEOUT, "timed out waiting for FILE_ACK")
                self._fail(err)
                raise err
            try:
                await asyncio.wait_for(self._ack_event.wait(), timeout=remaining)
            except asyncio.TimeoutError as exc:
                err = OpsletError(ErrorCode.TIMEOUT, "timed out waiting for FILE_ACK")
                self._fail(err)
                raise err from exc

    async def send(
        self,
        local_src: FileSource,
        send_frame: SendFrameFn,
        *,
        total_size: int | None = None,
        source_mtime_ms: int = 0,
        on_progress: ProgressCallback | None = None,
    ) -> FileTransferResult:
        self._non_recoverable = False
        if self._error is not None:
            raise self._error

        async def _run_local_io(fn: Callable[..., Any], *args: Any) -> Any:
            try:
                return await asyncio.to_thread(fn, *args)
            except BaseException:
                self._non_recoverable = True
                raise

        sent_bytes = self.start_offset
        seg_idx = self.start_offset // self.segment_size
        seg_start = self.start_offset
        seg_bytes = 0
        seg_hash = hashlib.sha256()

        async def _emit_chunk(chunk: bytes, is_eof: bool) -> None:
            nonlocal sent_bytes, seg_idx, seg_start, seg_bytes, seg_hash
            await self._wait_window(seg_idx)
            if self._error is not None:
                raise self._error
            flags = FLAG_EOF if is_eof else 0
            frame = Frame(
                kind=StreamKind.FILE_CHUNK,
                stream_id=self.stream_id,
                seq=self._next_seq,
                payload=chunk,
                flags=flags,
            )
            self._next_seq += 1
            if chunk:
                seg_hash.update(chunk)
                sent_bytes += len(chunk)
                seg_bytes += len(chunk)
            await send_frame(frame)
            if self._send_event is not None and (seg_bytes >= self.segment_size or is_eof):
                sha_hex = seg_hash.hexdigest()
                await self._send_event(
                    "file.seg.hash",
                    {
                        "xfer_id": self.xfer_id,
                        "stream_id": self.stream_id,
                        "seg_idx": seg_idx,
                        "offset": seg_start,
                        "len": seg_bytes,
                        "sha256": sha_hex,
                        "eof": is_eof,
                    },
                )
                if not is_eof:
                    seg_idx += 1
                    seg_start = sent_bytes
                    seg_bytes = 0
                    seg_hash = hashlib.sha256()
            if chunk or is_eof:
                try:
                    await _invoke_progress(on_progress, sent_bytes, total_size)
                except BaseException:
                    self._non_recoverable = True
                    raise

        if isinstance(local_src, (bytes, bytearray)):
            raw = bytes(local_src)
            total_size = len(raw) if total_size is None else total_size
            if self.start_offset > len(raw):
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"resume offset {self.start_offset} exceeds source size {len(raw)}",
                    op="file.put",
                )
            if not raw or self.start_offset >= len(raw):
                await _emit_chunk(b"", True)
            else:
                pos = self.start_offset
                n = len(raw)
                while pos < n:
                    step = min(self.chunk_size, self.segment_size - seg_bytes, n - pos)
                    end = pos + step
                    await _emit_chunk(raw[pos:end], end >= n)
                    pos = end
        elif is_async_byte_source(local_src):
            if self.start_offset > 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"cannot resume non-seekable upload source at offset {self.start_offset}",
                    op="file.put",
                )
            pending = bytearray()
            emitted_any = False
            async for raw_part in local_src:  # type: ignore[union-attr]
                if not raw_part:
                    continue
                if isinstance(raw_part, (bytes, bytearray, memoryview)):
                    pending.extend(raw_part)
                else:
                    raise OpsletError(ErrorCode.BAD_REQUEST, "async source must yield bytes")
                while len(pending) > 0:
                    step = min(self.chunk_size, self.segment_size - seg_bytes)
                    if len(pending) <= step:
                        break
                    piece = bytes(pending[:step])
                    del pending[:step]
                    emitted_any = True
                    await _emit_chunk(piece, False)
            if pending or not emitted_any:
                while len(pending) > 0:
                    step = min(self.chunk_size, self.segment_size - seg_bytes)
                    if len(pending) <= step:
                        await _emit_chunk(bytes(pending), True)
                        pending.clear()
                    else:
                        piece = bytes(pending[:step])
                        del pending[:step]
                        await _emit_chunk(piece, False)
                if not emitted_any and seg_bytes == 0 and sent_bytes == self.start_offset:
                    await _emit_chunk(b"", True)
        elif isinstance(local_src, (str, os.PathLike)):
            fp: BinaryIO = await _run_local_io(open, local_src, "rb")
            try:
                st0 = await _run_local_io(os.fstat, fp.fileno())
                file_len = total_size if total_size is not None else int(st0.st_size)
                total_size = file_len
                if self.start_offset > file_len:
                    raise OpsletError(
                        ErrorCode.BAD_REQUEST,
                        f"resume offset {self.start_offset} exceeds source size {file_len}",
                        op="file.put",
                    )
                if file_len == 0 or self.start_offset >= file_len:
                    if int(st0.st_size) != file_len or (
                        source_mtime_ms > 0
                        and int(st0.st_mtime_ns // 1_000_000) != source_mtime_ms
                    ):
                        raise OpsletError(
                            ErrorCode.CONFLICT,
                            "local source file modified during upload",
                            op="file.put",
                        )
                    await _emit_chunk(b"", True)
                else:
                    if self.start_offset > 0:
                        await _run_local_io(fp.seek, self.start_offset)
                    file_pos = self.start_offset
                    while file_pos < file_len:
                        want = min(self.chunk_size, self.segment_size - seg_bytes, file_len - file_pos)
                        part = await _run_local_io(fp.read, want)
                        if not part:
                            raise OpsletError(
                                ErrorCode.CONFLICT,
                                "local source file truncated during upload",
                                op="file.put",
                            )
                        file_pos += len(part)
                        is_eof = file_pos >= file_len
                        if is_eof:
                            st_end = await _run_local_io(os.fstat, fp.fileno())
                            if int(st_end.st_size) != file_len or (
                                source_mtime_ms > 0
                                and int(st_end.st_mtime_ns // 1_000_000) != source_mtime_ms
                            ):
                                raise OpsletError(
                                    ErrorCode.CONFLICT,
                                    "local source file modified during upload",
                                    op="file.put",
                                )
                        await _emit_chunk(part, is_eof)
            finally:
                try:
                    await asyncio.to_thread(fp.close)
                except BaseException:
                    try:
                        fp.close()
                    except (OSError, RuntimeError):
                        pass
        else:
            if self.start_offset > 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"cannot resume non-seekable upload source at offset {self.start_offset}",
                    op="file.put",
                )
            fp_obj: BinaryIO = local_src  # type: ignore[assignment]
            cur = await asyncio.to_thread(fp_obj.read, min(self.chunk_size, self.segment_size))
            if not cur:
                await _emit_chunk(b"", True)
            else:
                while True:
                    next_seg_rem = self.segment_size - ((seg_bytes + len(cur)) % self.segment_size)
                    if next_seg_rem == 0:
                        next_seg_rem = self.segment_size
                    nxt = await asyncio.to_thread(fp_obj.read, min(self.chunk_size, next_seg_rem))
                    is_eof = not nxt
                    await _emit_chunk(cur, is_eof)
                    if is_eof:
                        break
                    cur = nxt

        try:
            done_data = await asyncio.wait_for(self._done_future, timeout=self.ack_timeout)
        except asyncio.TimeoutError as exc:
            raise OpsletError(ErrorCode.TIMEOUT, "timed out waiting for file.done") from exc

        remote_size = done_data.get("size")
        if not _is_strict_int(remote_size) or remote_size < 0:
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                "invalid or missing size in file.done event",
            )
        if remote_size != sent_bytes:
            raise OpsletError(
                ErrorCode.CHECKSUM_MISMATCH,
                f"remote size mismatch: expected {sent_bytes}, got {remote_size}",
            )
        return FileTransferResult(size=sent_bytes, xfer_id=self.xfer_id)


@dataclass(slots=True)
class _PendingSegHash:
    seg_idx: int
    offset: int
    length: int
    sha256: str
    eof: bool


@dataclass(slots=True)
class _CompletedSeg:
    offset: int
    length: int
    sha256: str
    eof: bool


class StreamFileReceiver:
    """Receives FILE_CHUNK frames with per-segment SHA-256 verification and cumulative ACK."""

    def __init__(
        self,
        stream_id: int,
        xfer_id: str,
        local_dst: str | os.PathLike[str] | BinaryIO | AtomicFileWriter,
        *,
        expected_size: int | None = None,
        expected_mtime_ms: int | None = None,
        start_offset: int = 0,
        segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
        ack_interval: int = 1,
        send_ack: SendFrameFn | None = None,
        send_event: SendEventFn | None = None,
        on_progress: ProgressCallback | None = None,
        idle_timeout: float = 30.0,
        deferred: bool = True,
        auto_abort_writer: bool = True,
    ) -> None:
        self.stream_id = stream_id
        self.xfer_id = xfer_id
        self.expected_size = expected_size
        self.expected_mtime_ms = expected_mtime_ms
        self.segment_size = _validate_segment_size(segment_size, DEFAULT_STREAM_SEGMENT_SIZE)
        self.ack_interval = _validate_ack_interval(ack_interval, 1)
        self.confirmed_offset = _validate_start_offset(start_offset)
        self._send_ack = send_ack
        self._send_event = send_event
        self._on_progress = on_progress
        self._idle_timeout = idle_timeout
        self._auto_abort_writer = auto_abort_writer

        self._writer = (
            local_dst
            if isinstance(local_dst, AtomicFileWriter)
            else AtomicFileWriter(local_dst, deferred=deferred)
        )
        self._expected_seq = 0
        self._seg_idx = self.confirmed_offset // self.segment_size
        self._rx_seg_idx = self._seg_idx
        self._rx_seg_start_offset = self.confirmed_offset
        self._rx_seg_bytes = 0
        self._seg_hash = hashlib.sha256()
        self._completed_segs: dict[int, _CompletedSeg] = {}
        self._pending_seg_hashes: dict[int, _PendingSegHash] = {}

        self._unacked_chunks = 0
        self._last_rx_seq = -1
        self._ack_timer: asyncio.TimerHandle | None = None
        self._eof_ack_sent = False

        self._eof_received = False
        self._done_data: dict[str, Any] | None = None
        self.remote_done = False
        self.remote_aborted = False
        self._loop = asyncio.get_running_loop()
        self._lock = asyncio.Lock()
        self._activity = asyncio.Event()
        self._finished: asyncio.Future[FileTransferResult] = self._loop.create_future()
        self._finished.add_done_callback(_consume_future_exc)
        self._committing = False
        self._aborting_err: BaseException | None = None
        self._non_recoverable = False
        self._pending_tasks: set[asyncio.Task[None]] = set()
        self._fail_task: asyncio.Task[None] | None = None
        self._commit_task: asyncio.Task[FileTransferResult] | None = None

    def _cancel_ack_timer(self) -> None:
        if self._ack_timer is not None:
            self._ack_timer.cancel()
            self._ack_timer = None

    def _spawn_task(self, coro: Awaitable[None]) -> None:
        task = self._loop.create_task(coro)  # type: ignore[arg-type]
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    def _cancel_pending_tasks(self) -> None:
        try:
            current = asyncio.current_task(self._loop)
        except RuntimeError:
            current = None
        for t in list(self._pending_tasks):
            if t is not current and not t.done():
                t.cancel()

    async def _fail_locked(self, err: BaseException) -> None:
        if self._finished.done():
            return
        commit_task = self._commit_task
        if commit_task is not None:
            try:
                res = await asyncio.shield(commit_task)
            except Exception as commit_exc:
                self._commit_task = None
                self._non_recoverable = True
                err = commit_exc
            else:
                self._commit_task = None
                res.xfer_id = self.xfer_id
                if not self._finished.done():
                    self._finished.set_result(res)
                self._activity.set()
                return
        if self._aborting_err is None:
            self._aborting_err = err
        self._cancel_ack_timer()
        try:
            current = asyncio.current_task(self._loop)
        except RuntimeError:
            current = None
        if current is not None:
            self._pending_tasks.discard(current)
        self._cancel_pending_tasks()
        try:
            if self._auto_abort_writer:
                await asyncio.to_thread(self._writer.abort)
        except Exception:
            pass
        finally:
            if not self._finished.done():
                self._finished.set_exception(err)
            self._activity.set()

    def _fail_external(self, err: BaseException) -> None:
        if self._finished.done() or self._aborting_err is not None:
            return
        self._aborting_err = err
        self._cancel_ack_timer()
        self._cancel_pending_tasks()
        self._activity.set()
        if self._loop.is_closed() or not self._loop.is_running():
            if self._auto_abort_writer:
                self._writer.abort()
            if not self._finished.done():
                self._finished.set_exception(err)
            return

        async def _run_fail() -> None:
            try:
                if self._finished.done():
                    return
                async with self._lock:
                    await self._fail_locked(err)
            finally:
                if self._fail_task is asyncio.current_task():
                    self._fail_task = None

        self._fail_task = self._loop.create_task(_run_fail())
        self._fail_task.add_done_callback(_consume_future_exc)

    async def _flush_ack_locked(self, is_eof: bool) -> None:
        self._cancel_ack_timer()
        if self._send_ack is None or self._last_rx_seq < 0 or self._unacked_chunks == 0:
            return
        seq = self._last_rx_seq
        self._unacked_chunks = 0
        await self._send_ack(
            Frame(
                kind=StreamKind.FILE_ACK,
                stream_id=self.stream_id,
                seq=seq,
                flags=FLAG_ACK | (FLAG_EOF if is_eof else 0),
            )
        )

    def _on_ack_timer(self) -> None:
        self._ack_timer = None
        if self._finished.done() or self._aborting_err is not None:
            return

        async def _flush() -> None:
            async with self._lock:
                if not self._finished.done() and self._aborting_err is None:
                    try:
                        await self._flush_ack_locked(False)
                    except Exception as exc:
                        if self._aborting_err is None:
                            await self._fail_locked(
                                OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    f"failed to flush FILE_ACK: {exc}",
                                )
                            )

        self._spawn_task(_flush())

    async def _send_eof_ack_locked(self) -> None:
        self._cancel_ack_timer()
        if self._send_ack is None or self._eof_ack_sent or self._last_rx_seq < 0:
            return
        self._eof_ack_sent = True
        self._unacked_chunks = 0
        await self._send_ack(
            Frame(
                kind=StreamKind.FILE_ACK,
                stream_id=self.stream_id,
                seq=self._last_rx_seq,
                flags=FLAG_ACK | FLAG_EOF,
            )
        )

    async def _try_verify_segment_locked(self) -> None:
        while not self._finished.done() and self._aborting_err is None:
            comp = self._completed_segs.get(self._seg_idx)
            pend = self._pending_seg_hashes.get(self._seg_idx)
            if comp is None or pend is None:
                break
            if (
                pend.offset != comp.offset
                or pend.length != comp.length
                or pend.eof != comp.eof
                or not hmac.compare_digest(comp.sha256, pend.sha256.lower())
            ):
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.CHECKSUM_MISMATCH,
                        f"segment {self._seg_idx} SHA-256 mismatch",
                    )
                )
                return

            try:
                await asyncio.to_thread(self._writer.flush)
            except Exception as exc:
                self._non_recoverable = True
                await self._fail_locked(exc)
                return

            if self._finished.done() or self._aborting_err is not None:
                return

            self._completed_segs.pop(self._seg_idx, None)
            self._pending_seg_hashes.pop(self._seg_idx, None)
            self.confirmed_offset = comp.offset + comp.length
            if comp.eof and self.expected_size is not None and self.confirmed_offset != self.expected_size:
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.CHECKSUM_MISMATCH,
                        f"size mismatch: expected {self.expected_size}, got {self.confirmed_offset}",
                    )
                )
                return
            if self._send_event is not None:
                try:
                    await self._send_event(
                        "file.seg.ack",
                        {
                            "xfer_id": self.xfer_id,
                            "stream_id": self.stream_id,
                            "seg_idx": self._seg_idx,
                            "confirmed_offset": self.confirmed_offset,
                        },
                    )
                except Exception:
                    pass

            if self._finished.done() or self._aborting_err is not None:
                return

            self._seg_idx += 1
            if comp.eof:
                try:
                    await self._send_eof_ack_locked()
                except Exception as exc:
                    if self._aborting_err is None:
                        await self._fail_locked(
                            OpsletError(
                                ErrorCode.INTERNAL_ERROR,
                                f"failed to send final FILE_ACK: {exc}",
                            )
                        )
                    return
        await self._complete_locked()

    async def _complete_locked(self) -> None:
        if (
            self._finished.done()
            or self._aborting_err is not None
            or self._committing
            or not self._eof_received
            or self._done_data is None
            or len(self._completed_segs) > 0
            or self._rx_seg_bytes > 0
            or self.confirmed_offset != self._writer.bytes_written
        ):
            return
        if self.expected_size is not None and self._writer.bytes_written != self.expected_size:
            await self._fail_locked(
                OpsletError(
                    ErrorCode.CHECKSUM_MISMATCH,
                    f"size mismatch: expected {self.expected_size}, got {self._writer.bytes_written}",
                )
            )
            return
        done_mtime = _safe_int(self._done_data.get("mtime_ms"), 0)
        if (
            self.expected_mtime_ms is not None
            and self.expected_mtime_ms > 0
            and done_mtime > 0
            and done_mtime != self.expected_mtime_ms
        ):
            await self._fail_locked(
                OpsletError(
                    ErrorCode.CONFLICT,
                    "remote file modified during transfer",
                )
            )
            return
        self._committing = True
        self._cancel_ack_timer()
        self._activity.set()
        commit_task = self._loop.create_task(asyncio.to_thread(self._writer.commit))
        commit_task.add_done_callback(_consume_future_exc)
        self._commit_task = commit_task
        try:
            res = await asyncio.shield(commit_task)
            self._commit_task = None
            res.xfer_id = self.xfer_id
            if not self._finished.done():
                self._finished.set_result(res)
            self._activity.set()
        except asyncio.CancelledError:
            self._fail_external(OpsletError(ErrorCode.INTERNAL_ERROR, "transfer cancelled"))
            raise
        except Exception as exc:
            self._commit_task = None
            self._non_recoverable = True
            await self._fail_locked(exc)

    async def on_chunk(self, frame: Frame) -> None:
        async with self._lock:
            if self._finished.done() or self._aborting_err is not None:
                return
            self._activity.set()
            if frame.kind != StreamKind.FILE_CHUNK:
                if self._send_ack is not None:
                    try:
                        await self._send_ack(
                            Frame(
                                kind=StreamKind.FILE_ACK,
                                stream_id=self.stream_id,
                                seq=frame.seq,
                                flags=FLAG_ERR,
                            )
                        )
                    except Exception:
                        pass
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.BAD_REQUEST,
                        f"unexpected frame kind: expected FILE_CHUNK, got {frame.kind}",
                    )
                )
                return
            if frame.is_err:
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.INTERNAL_ERROR,
                        frame.payload.decode("utf-8", errors="replace") or "stream error",
                    )
                )
                return
            if self._eof_received:
                if self._send_ack is not None:
                    try:
                        await self._send_ack(
                            Frame(
                                kind=StreamKind.FILE_ACK,
                                stream_id=self.stream_id,
                                seq=frame.seq,
                                flags=FLAG_ERR,
                            )
                        )
                    except Exception:
                        pass
                await self._fail_locked(
                    OpsletError(ErrorCode.BAD_REQUEST, "chunk received after EOF")
                )
                return
            if frame.seq != self._expected_seq:
                if self._send_ack is not None:
                    try:
                        await self._send_ack(
                            Frame(
                                kind=StreamKind.FILE_ACK,
                                stream_id=self.stream_id,
                                seq=frame.seq,
                                flags=FLAG_ERR,
                            )
                        )
                    except Exception:
                        pass
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.BAD_REQUEST,
                        f"out-of-order chunk seq: expected {self._expected_seq}, got {frame.seq}",
                    )
                )
                return
            if len(self._completed_segs) >= _MAX_PENDING_SEG_HASHES:
                await self._fail_locked(
                    OpsletError(
                        ErrorCode.BAD_REQUEST,
                        "too many unverified completed segments pending hash",
                    )
                )
                return
            if frame.payload and self._rx_seg_bytes + len(frame.payload) > self.segment_size:
                await self._fail_locked(
                    OpsletError(ErrorCode.BAD_REQUEST, "chunk crosses segment boundary")
                )
                return

            if frame.payload:
                if (
                    self.expected_size is not None
                    and self._writer.bytes_written + len(frame.payload) > self.expected_size
                ):
                    await self._fail_locked(
                        OpsletError(
                            ErrorCode.CHECKSUM_MISMATCH,
                            f"size exceeded: expected {self.expected_size}, got {self._writer.bytes_written + len(frame.payload)}",
                        )
                    )
                    return
                try:
                    await asyncio.to_thread(self._writer.write, frame.payload)
                except Exception as exc:
                    self._non_recoverable = True
                    await self._fail_locked(exc)
                    return
                if self._finished.done() or self._aborting_err is not None:
                    return
                self._seg_hash.update(frame.payload)
                self._rx_seg_bytes += len(frame.payload)

            self._expected_seq += 1
            try:
                await _invoke_progress(
                    self._on_progress, self._writer.bytes_written, self.expected_size
                )
            except Exception as exc:
                self._non_recoverable = True
                await self._fail_locked(exc)
                return

            if self._finished.done() or self._aborting_err is not None:
                return

            seg_completed = self._rx_seg_bytes >= self.segment_size or frame.is_eof
            if seg_completed:
                self._completed_segs[self._rx_seg_idx] = _CompletedSeg(
                    offset=self._rx_seg_start_offset,
                    length=self._rx_seg_bytes,
                    sha256=self._seg_hash.hexdigest(),
                    eof=frame.is_eof,
                )
                self._rx_seg_idx += 1
                self._rx_seg_start_offset = self._writer.bytes_written
                self._rx_seg_bytes = 0
                self._seg_hash = hashlib.sha256()

            self._last_rx_seq = frame.seq
            self._unacked_chunks += 1
            if self._send_ack is not None:
                try:
                    if frame.is_eof or seg_completed or self._unacked_chunks >= self.ack_interval:
                        await self._flush_ack_locked(False)
                    elif self._ack_timer is None:
                        self._ack_timer = self._loop.call_later(
                            STREAM_ACK_DELAY_SEC, self._on_ack_timer
                        )
                except Exception as exc:
                    if self._aborting_err is None:
                        await self._fail_locked(
                            OpsletError(
                                ErrorCode.INTERNAL_ERROR,
                                f"failed to send FILE_ACK: {exc}",
                            )
                        )
                    return

            if self._finished.done() or self._aborting_err is not None:
                return

            if frame.is_eof:
                self._eof_received = True
            if seg_completed:
                await self._try_verify_segment_locked()

    async def on_seg_hash(self, data: dict[str, Any]) -> None:
        if self._finished.done() or self._aborting_err is not None:
            return
        self._activity.set()
        async with self._lock:
            if self._finished.done() or self._aborting_err is not None:
                return
            raw_seg_idx = data.get("seg_idx")
            raw_offset = data.get("offset")
            raw_len = data.get("len")
            raw_sha = data.get("sha256")
            has_eof = "eof" in data
            raw_eof = data.get("eof")
            if (
                not _is_strict_int(raw_seg_idx)
                or raw_seg_idx < 0
                or not _is_strict_int(raw_offset)
                or raw_offset < 0
                or not _is_strict_int(raw_len)
                or raw_len < 0
                or not isinstance(raw_sha, str)
                or len(raw_sha) != 64
                or not all(c in _HEX_DIGITS for c in raw_sha)
                or (has_eof and not isinstance(raw_eof, bool))
            ):
                await self._fail_locked(
                    OpsletError(ErrorCode.BAD_REQUEST, "malformed file.seg.hash event")
                )
                return
            seg_idx = raw_seg_idx
            offset = raw_offset
            length = raw_len
            sha = raw_sha
            eof = raw_eof if has_eof else False
            if length > self.segment_size or (
                self.expected_size is not None
                and (offset > self.expected_size or length > self.expected_size - offset)
            ):
                await self._fail_locked(
                    OpsletError(ErrorCode.BAD_REQUEST, "malformed file.seg.hash event")
                )
                return
            if seg_idx < self._seg_idx:
                return
            if (
                seg_idx not in self._pending_seg_hashes
                and len(self._pending_seg_hashes) >= _MAX_PENDING_SEG_HASHES
            ):
                await self._fail_locked(
                    OpsletError(ErrorCode.BAD_REQUEST, "too many pending segment hashes")
                )
                return
            self._pending_seg_hashes[seg_idx] = _PendingSegHash(
                seg_idx=seg_idx, offset=offset, length=length, sha256=sha, eof=eof
            )
            await self._try_verify_segment_locked()

    async def on_done(self, data: dict[str, Any]) -> None:
        self.remote_done = True
        if self._finished.done() or self._aborting_err is not None:
            return
        self._activity.set()
        async with self._lock:
            if self._finished.done() or self._aborting_err is not None:
                return
            self._done_data = data
            await self._complete_locked()

    async def drain(self) -> None:
        self._cancel_ack_timer()
        tasks = list(self._pending_tasks)
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        fail_task = self._fail_task
        if fail_task is not None and not fail_task.done():
            await asyncio.gather(fail_task, return_exceptions=True)
        async with self._lock:
            pass

    def on_abort(self, data: dict[str, Any]) -> None:
        self.remote_aborted = True
        code = _safe_int(data.get("code"), ErrorCode.INTERNAL_ERROR)
        reason = str(data.get("reason", "transfer aborted"))
        self._fail_external(OpsletError(code, reason, op="file.abort"))

    def on_disconnect(self, reason: str = "connection closed during file transfer") -> None:
        self._fail_external(OpsletError(ErrorCode.INTERNAL_ERROR, reason))

    def abort(self, reason: str = "transfer cancelled") -> None:
        self._fail_external(OpsletError(ErrorCode.INTERNAL_ERROR, reason))

    async def wait(self) -> FileTransferResult:
        try:
            while not self._finished.done():
                if self._committing or self._aborting_err is not None:
                    break
                self._activity.clear()
                if self._finished.done() or self._committing or self._aborting_err is not None:
                    break
                wait_task = asyncio.create_task(self._activity.wait())
                try:
                    done, _ = await asyncio.wait(
                        {self._finished, wait_task},
                        timeout=self._idle_timeout,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not wait_task.done():
                        wait_task.cancel()
                        try:
                            await wait_task
                        except asyncio.CancelledError:
                            pass
                if not done and not self._finished.done():
                    if self._committing:
                        break
                    self._fail_external(
                        OpsletError(ErrorCode.TIMEOUT, "file transfer idle timeout")
                    )
                    break
            return await asyncio.shield(self._finished)
        except asyncio.CancelledError:
            self._fail_external(OpsletError(ErrorCode.INTERNAL_ERROR, "transfer cancelled"))
            raise


_TRANSIENT_NET_ERRNOS: frozenset[int] = frozenset(
    code
    for name in (
        "ECONNRESET",
        "ECONNREFUSED",
        "ECONNABORTED",
        "ETIMEDOUT",
        "EPIPE",
        "ENETUNREACH",
        "EHOSTUNREACH",
        "ENETDOWN",
        "EHOSTDOWN",
        "ENETRESET",
        "ESHUTDOWN",
    )
    if (code := getattr(errno, name, None)) is not None
)


def _is_recoverable_stream_error(exc: BaseException) -> bool:
    if isinstance(exc, OpsletError):
        if exc.code in (
            ErrorCode.TIMEOUT,
            ErrorCode.CHECKSUM_MISMATCH,
            ErrorCode.INTERNAL_ERROR,
        ):
            return True
        if exc.code == ErrorCode.BAD_REQUEST:
            if exc.op in ("file.put.init", "file.get.init"):
                return False
            low = exc.msg.lower()
            if (
                "out-of-order" in low
                or "crosses segment boundary" in low
                or "too many unverified" in low
                or "too many pending segment" in low
            ):
                return True
        return False
    if isinstance(exc, InvalidURI):
        return False
    if isinstance(
        exc,
        (
            ConnectionError,
            TimeoutError,
            asyncio.TimeoutError,
            socket.gaierror,
            socket.herror,
            WebSocketException,
            ssl.SSLEOFError,
            ssl.SSLWantReadError,
            ssl.SSLWantWriteError,
        ),
    ):
        return True
    if isinstance(exc, OSError) and exc.errno in _TRANSIENT_NET_ERRNOS:
        return True
    return False


async def _put_file_via_stream(
    local_src: FileSource,
    remote_path: str,
    *,
    mode: int | None,
    overwrite: bool,
    chunk_size: int,
    segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
    window: int = DEFAULT_STREAM_WINDOW,
    resume_id: str | None = None,
    ack_timeout: float,
    on_progress: ProgressCallback | None,
    mux: _StreamMux,
    rpc_fn: Callable[..., Awaitable[dict[str, Any]]],
    send_frame_fn: SendFrameFn,
    send_event_fn: SendEventFn,
    send_file_abort_fn: Callable[..., Awaitable[None]],
    ensure_connected_fn: Callable[[], Awaitable[None]] | None = None,
    should_retry_fn: Callable[[], bool] | None = None,
) -> FileTransferResult:
    total_size, mtime_ms = await _stat_local_source(local_src)
    req_segment_size = _validate_segment_size(segment_size, DEFAULT_STREAM_SEGMENT_SIZE)
    seekable = isinstance(local_src, (str, os.PathLike, bytes, bytearray))
    cur_resume_id = resume_id
    negotiated_segment_size: int | None = None
    consecutive_failures = 0
    best_confirmed = 0
    last_exc: BaseException | None = None

    while True:
        eff_max_fails = (_STREAM_MAX_CONSECUTIVE_FAILURES if best_confirmed > 0 else 3) if seekable else 1
        if consecutive_failures > 0:
            base_delay = min(30.0, 1.0 * (1 << min(consecutive_failures - 1, 5)))
            delay = max(0.05, min(base_delay, ack_timeout))
            await asyncio.sleep(delay)
            if should_retry_fn is not None and not should_retry_fn():
                closed_exc = OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op="file.put")
                if cur_resume_id:
                    await send_file_abort_fn("", 0, str(closed_exc), cur_resume_id)
                raise closed_exc
            if ensure_connected_fn is not None:
                try:
                    await ensure_connected_fn()
                except BaseException as conn_exc:
                    last_exc = conn_exc
                    consecutive_failures += 1
                    if (
                        (should_retry_fn is not None and not should_retry_fn())
                        or not _is_recoverable_stream_error(conn_exc)
                        or consecutive_failures >= eff_max_fails
                    ):
                        if cur_resume_id:
                            await send_file_abort_fn(
                                "",
                                0,
                                str(conn_exc) or type(conn_exc).__name__,
                                cur_resume_id,
                            )
                        raise
                    continue

        init_req: dict[str, Any] = {
            "path": remote_path,
            "chunk_size": int(chunk_size),
            "segment_size": int(negotiated_segment_size if negotiated_segment_size is not None else req_segment_size),
            "window": int(window),
            "overwrite": bool(overwrite),
        }
        if total_size is not None:
            init_req["size"] = total_size
        if mtime_ms > 0:
            init_req["mtime_ms"] = mtime_ms
        if mode is not None:
            init_req["mode"] = int(mode)
        if cur_resume_id:
            init_req["resume_id"] = cur_resume_id

        holder: dict[str, SlidingWindowSender] = {}

        def _attach(data: dict[str, Any]) -> None:
            nonlocal cur_resume_id, negotiated_segment_size
            xfer_id = _validate_xfer_id(data.get("xfer_id"), "file.put.init")
            sid = _validate_stream_id(data.get("stream_id"), mux, "file.put.init")
            resp_chunk_size = _parse_positive_int_field(
                data, "chunk_size", int(chunk_size), "file.put.init"
            )
            resp_window = _parse_positive_int_field(
                data, "window", int(window), "file.put.init"
            )
            default_seg = negotiated_segment_size if negotiated_segment_size is not None else req_segment_size
            raw_seg_size = _parse_positive_int_field(
                data, "segment_size", default_seg, "file.put.init"
            )
            eff_seg_size = max(65536, raw_seg_size)
            if negotiated_segment_size is not None and eff_seg_size != negotiated_segment_size:
                raise OpsletError(
                    ErrorCode.CONFLICT,
                    f"segment_size changed during resume: expected {negotiated_segment_size}, got {eff_seg_size}",
                    op="file.put.init",
                )
            start_off = _parse_non_negative_int_field(data, "offset", 0, "file.put.init")
            if not seekable and start_off > 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"cannot resume non-seekable upload source at offset {start_off}",
                    op="file.put.init",
                )
            if total_size is not None and start_off > total_size:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"resume offset {start_off} exceeds source size {total_size}",
                    op="file.put.init",
                )
            if (
                start_off > 0
                and (total_size is None or start_off < total_size)
                and start_off % eff_seg_size != 0
            ):
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"resume offset {start_off} is not aligned to segment_size {eff_seg_size}",
                    op="file.put.init",
                )
            rid = data.get("resume_id")
            if isinstance(rid, str) and rid:
                cur_resume_id = rid
            negotiated_segment_size = eff_seg_size
            sender = SlidingWindowSender(
                stream_id=sid,
                xfer_id=xfer_id,
                chunk_size=resp_chunk_size,
                window=resp_window,
                segment_size=eff_seg_size,
                start_offset=start_off,
                send_event=send_event_fn,
                ack_timeout=ack_timeout,
            )
            mux.register_sender(sid, sender)
            holder["sender"] = sender

        try:
            await rpc_fn("file.put.init", init_req, timeout=ack_timeout, on_reply=_attach)
            sender = holder["sender"]
            await mux.flush_early(sender.stream_id)
            res = await sender.send(
                local_src,
                send_frame_fn,
                total_size=total_size,
                source_mtime_ms=mtime_ms,
                on_progress=on_progress,
            )
            res.resume_id = cur_resume_id
            return res
        except BaseException as exc:
            last_exc = exc
            if "sender" in holder:
                snd = holder["sender"]
                if snd.confirmed_offset > best_confirmed:
                    best_confirmed = snd.confirmed_offset
                    consecutive_failures = 0
            consecutive_failures += 1
            max_fails = _STREAM_MAX_CONSECUTIVE_FAILURES if best_confirmed > 0 else 3
            snd = holder.get("sender")
            can_retry = (
                seekable
                and bool(cur_resume_id)
                and (should_retry_fn is None or should_retry_fn())
                and not (snd is not None and snd._non_recoverable)
                and consecutive_failures < max_fails
                and _is_recoverable_stream_error(exc)
                and not (isinstance(exc, OpsletError) and exc.code == ErrorCode.CONFLICT)
            )
            if not can_retry:
                if (snd is not None and not snd.remote_aborted and not snd.remote_done) or cur_resume_id:
                    await send_file_abort_fn(
                        snd.xfer_id if snd is not None else "",
                        snd.stream_id if snd is not None else 0,
                        str(exc) or type(exc).__name__,
                        cur_resume_id,
                    )
                raise
        finally:
            if "sender" in holder:
                snd = holder["sender"]
                mux.unregister_sender(snd.stream_id, snd)

    assert last_exc is not None
    raise last_exc


async def _get_file_via_stream(
    remote_path: str,
    local_dst: FileTarget,
    *,
    chunk_size: int,
    segment_size: int = DEFAULT_STREAM_SEGMENT_SIZE,
    window: int = DEFAULT_STREAM_WINDOW,
    idle_timeout: float,
    on_progress: ProgressCallback | None,
    mux: _StreamMux,
    rpc_fn: Callable[..., Awaitable[dict[str, Any]]],
    send_ack_fn: SendFrameFn | None,
    send_event_fn: SendEventFn | None,
    send_file_abort_fn: Callable[..., Awaitable[None]],
    ensure_connected_fn: Callable[[], Awaitable[None]] | None = None,
    should_retry_fn: Callable[[], bool] | None = None,
) -> FileTransferResult:
    req_segment_size = _validate_segment_size(segment_size, DEFAULT_STREAM_SEGMENT_SIZE)
    writer = AtomicFileWriter.deferred(local_dst)
    confirmed_offset = 0
    expected_size: int | None = None
    expected_mtime_ms: int | None = None
    negotiated_segment_size: int | None = None
    consecutive_failures = 0
    last_exc: BaseException | None = None

    try:
        while True:
            eff_max_fails = (
                (_STREAM_MAX_CONSECUTIVE_FAILURES if confirmed_offset > 0 else 3)
                if writer.is_seekable
                else 1
            )
            if consecutive_failures > 0:
                base_delay = min(30.0, 1.0 * (1 << min(consecutive_failures - 1, 5)))
                delay = max(0.05, min(base_delay, idle_timeout))
                await asyncio.sleep(delay)
                if should_retry_fn is not None and not should_retry_fn():
                    raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op="file.get")
                if ensure_connected_fn is not None:
                    try:
                        await ensure_connected_fn()
                    except BaseException as conn_exc:
                        last_exc = conn_exc
                        consecutive_failures += 1
                        if (
                            (should_retry_fn is not None and not should_retry_fn())
                            or not _is_recoverable_stream_error(conn_exc)
                            or consecutive_failures >= eff_max_fails
                        ):
                            raise
                        continue
                if confirmed_offset == 0:
                    expected_size = None
                    expected_mtime_ms = None
                    negotiated_segment_size = None
                await asyncio.to_thread(writer.truncate_and_seek, confirmed_offset)
                if should_retry_fn is not None and not should_retry_fn():
                    raise OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op="file.get")

            init_req: dict[str, Any] = {
                "path": remote_path,
                "offset": confirmed_offset,
                "chunk_size": int(chunk_size),
                "segment_size": int(
                    negotiated_segment_size if negotiated_segment_size is not None else req_segment_size
                ),
                "window": int(window),
            }
            if confirmed_offset > 0 and expected_size is not None:
                init_req["expected_size"] = expected_size
            if confirmed_offset > 0 and expected_mtime_ms is not None:
                init_req["expected_mtime_ms"] = expected_mtime_ms

            holder: dict[str, StreamFileReceiver] = {}

            def _attach(data: dict[str, Any]) -> None:
                nonlocal expected_size, expected_mtime_ms, negotiated_segment_size
                xfer_id = _validate_xfer_id(data.get("xfer_id"), "file.get.init")
                sid = _validate_stream_id(data.get("stream_id"), mux, "file.get.init")
                resp_off = _parse_non_negative_int_field(
                    data, "offset", confirmed_offset, "file.get.init"
                )
                if resp_off != confirmed_offset:
                    raise OpsletError(
                        ErrorCode.BAD_REQUEST,
                        f"unexpected resume offset: expected {confirmed_offset}, got {resp_off}",
                        op="file.get.init",
                    )
                default_seg = (
                    negotiated_segment_size
                    if negotiated_segment_size is not None
                    else req_segment_size
                )
                raw_seg_size = _parse_positive_int_field(
                    data, "segment_size", default_seg, "file.get.init"
                )
                eff_seg_size = max(65536, raw_seg_size)
                if (
                    confirmed_offset > 0
                    and negotiated_segment_size is not None
                    and eff_seg_size != negotiated_segment_size
                ):
                    raise OpsletError(
                        ErrorCode.CONFLICT,
                        f"segment_size changed before resume: expected {negotiated_segment_size}, got {eff_seg_size}",
                        op="file.get.init",
                    )
                ack_interval = _parse_positive_int_field(
                    data, "ack_interval", 1, "file.get.init"
                )
                resp_size = _parse_optional_non_negative_int_field(data, "size", "file.get.init")
                next_expected_size = expected_size
                if resp_size is not None:
                    if (
                        confirmed_offset > 0
                        and expected_size is not None
                        and resp_size != expected_size
                    ):
                        raise OpsletError(
                            ErrorCode.CONFLICT,
                            "remote file size changed before resume",
                            op="file.get.init",
                        )
                    if resp_off > resp_size:
                        raise OpsletError(
                            ErrorCode.BAD_REQUEST,
                            f"resume offset {resp_off} exceeds remote file size {resp_size}",
                            op="file.get.init",
                        )
                    next_expected_size = resp_size
                resp_mtime = _parse_optional_non_negative_int_field(
                    data, "mtime_ms", "file.get.init"
                )
                next_expected_mtime_ms = expected_mtime_ms
                if resp_mtime is not None:
                    if (
                        confirmed_offset > 0
                        and expected_mtime_ms is not None
                        and expected_mtime_ms > 0
                        and resp_mtime != expected_mtime_ms
                    ):
                        raise OpsletError(
                            ErrorCode.CONFLICT,
                            "remote file modified before resume",
                            op="file.get.init",
                        )
                    next_expected_mtime_ms = resp_mtime
                expected_size = next_expected_size
                expected_mtime_ms = next_expected_mtime_ms
                negotiated_segment_size = eff_seg_size
                receiver = StreamFileReceiver(
                    stream_id=sid,
                    xfer_id=xfer_id,
                    local_dst=writer,
                    expected_size=expected_size,
                    expected_mtime_ms=expected_mtime_ms,
                    start_offset=resp_off,
                    segment_size=eff_seg_size,
                    ack_interval=ack_interval,
                    send_ack=send_ack_fn,
                    send_event=send_event_fn,
                    on_progress=on_progress,
                    idle_timeout=idle_timeout,
                    auto_abort_writer=False,
                )
                mux.register_receiver(sid, receiver)
                holder["receiver"] = receiver

            prev_confirmed = confirmed_offset
            try:
                await rpc_fn("file.get.init", init_req, timeout=idle_timeout, on_reply=_attach)
                receiver = holder["receiver"]
                await mux.flush_early(receiver.stream_id)
                return await receiver.wait()
            except BaseException as exc:
                last_exc = exc
                if "receiver" in holder:
                    rcv = holder["receiver"]
                    rcv.abort("get_file attempt failed")
                    await rcv.drain()
                    confirmed_offset = rcv.confirmed_offset
                    if not rcv.remote_aborted and not rcv.remote_done:
                        await send_file_abort_fn(
                            rcv.xfer_id,
                            rcv.stream_id,
                            str(exc) or type(exc).__name__,
                            None,
                        )
                if confirmed_offset > prev_confirmed:
                    consecutive_failures = 0
                consecutive_failures += 1
                max_fails = _STREAM_MAX_CONSECUTIVE_FAILURES if confirmed_offset > 0 else 3
                rcv = holder.get("receiver")
                can_retry = (
                    writer.is_seekable
                    and not writer.is_closed
                    and (should_retry_fn is None or should_retry_fn())
                    and not (rcv is not None and rcv._non_recoverable)
                    and consecutive_failures < max_fails
                    and _is_recoverable_stream_error(exc)
                    and not (isinstance(exc, OpsletError) and exc.code == ErrorCode.CONFLICT)
                )
                if not can_retry:
                    raise
            finally:
                if "receiver" in holder:
                    rcv = holder["receiver"]
                    mux.unregister_receiver(rcv.stream_id, rcv)
        assert last_exc is not None
        raise last_exc
    except BaseException:
        try:
            await asyncio.to_thread(writer.abort)
        except BaseException:
            writer.abort()
        raise
