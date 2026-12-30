# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Standard ASGI 3.0 adapter mounting ConsoleHub reverse HTTP and reverse WS endpoints."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import threading
import time
from typing import Any, Awaitable, BinaryIO, Callable

from ..console import ConsoleHub, StagedFile
from ..protocol import Envelope, ErrorCode, OpsletError
from ..sec import (
    EMPTY_SHA256_HEX,
    HANDSHAKE_TIMEOUT_MS,
    ChaCha20Stream,
    HttpReqContext,
    HttpVerifyStatus,
    RecType,
    SecSession,
    build_http_resp_headers,
    chacha20_xor,
    derive_http_req_key,
    derive_http_resp_key,
    gen_nonce_hex,
    is_valid_node_id,
    parse_auth_sig_ex,
    peek_record,
    sha256_hex,
    verify_http_req,
    verify_record_mac,
)

ASGIScope = dict[str, Any]
ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]

DEFAULT_MAX_CTRL_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FRAMES_BODY_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_WS_MESSAGE_BYTES = 2 * 1024 * 1024
_MAX_INT_HEADER_DIGITS = 20

_logger = logging.getLogger("opslet_sdk.asgi")


class _PayloadTooLarge(Exception):
    pass


class _ClientDisconnected(Exception):
    pass


class _DuplicateHeaderError(Exception):
    pass


class _BadRequest(Exception):
    pass


class _RangeFileReader:
    """Thread-safe chunked reader for StagedFile byte ranges."""

    def __init__(
        self, staged: StagedFile, start: int, end: int, chunk_size: int = 65536
    ) -> None:
        self._staged = staged
        self._start = start
        self._pos = start
        self._remaining = max(0, end - start + 1)
        self._chunk_size = chunk_size
        self._fp: BinaryIO | None = None
        self._closed = False
        self._lock = threading.Lock()

    def read_chunk(self) -> bytes | None:
        with self._lock:
            if self._closed or self._remaining <= 0:
                return None
            if self._staged.raw_bytes is not None:
                take = min(self._chunk_size, self._remaining)
                data = self._staged.raw_bytes[self._pos : self._pos + take]
                if not data:
                    self._remaining = 0
                    return None
                self._pos += len(data)
                self._remaining -= len(data)
                return data
            if self._fp is None:
                assert self._staged.file_path is not None
                self._fp = open(self._staged.file_path, "rb")
                self._fp.seek(self._start)
            data = self._fp.read(min(self._chunk_size, self._remaining))
            if not data:
                self._remaining = 0
                self._close_locked()
                return None
            self._pos += len(data)
            self._remaining -= len(data)
            if self._remaining <= 0:
                self._close_locked()
            return data

    def _close_locked(self) -> None:
        self._closed = True
        if self._fp is not None:
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None

    def close(self) -> None:
        with self._lock:
            self._close_locked()


def _get_header(scope: ASGIScope, name: bytes) -> str | None:
    target = name.lower()
    found: str | None = None
    for k, v in scope.get("headers") or ():
        if isinstance(k, (bytes, bytearray)) and isinstance(v, (bytes, bytearray)):
            if bytes(k).lower() == target:
                if found is not None:
                    raise _DuplicateHeaderError(target.decode("ascii", errors="replace"))
                found = bytes(v).decode("latin-1")
    return found


def _parse_range_int(raw: str) -> int | None:
    if not raw or len(raw) > _MAX_INT_HEADER_DIGITS or not raw.isascii() or not raw.isdigit():
        return None
    try:
        return int(raw)
    except ValueError:
        return None


async def _read_http_body(scope: ASGIScope, receive: ASGIReceive, max_bytes: int) -> bytes:
    try:
        cl_hdr = _get_header(scope, b"content-length")
    except _DuplicateHeaderError as exc:
        raise _BadRequest("duplicate content-length header") from exc
    if cl_hdr is not None:
        cl_str = cl_hdr.strip()
        if not cl_str or not cl_str.isascii() or not cl_str.isdigit():
            raise _BadRequest("invalid content-length header")
        cl_norm = cl_str.lstrip("0") or "0"
        if len(cl_norm) > _MAX_INT_HEADER_DIGITS:
            raise _PayloadTooLarge()
        try:
            cl_val = int(cl_norm)
        except ValueError as exc:
            raise _PayloadTooLarge() from exc
        if cl_val > max_bytes:
            raise _PayloadTooLarge()
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        if msg["type"] == "http.disconnect":
            raise _ClientDisconnected()
        body = msg.get("body")
        if body:
            total += len(body)
            if total > max_bytes:
                raise _PayloadTooLarge()
            chunks.append(body)
        if not msg.get("more_body", False):
            break
    return b"".join(chunks)


def _sig_header_pairs(
    req_ctx: HttpReqContext | None,
    status: int,
    content_sha256_hex: str,
    *,
    resp_nonce_hex: str | None = None,
    include_server_ts: bool = False,
) -> list[tuple[bytes, bytes]]:
    if req_ctx is None:
        return []
    hdrs = build_http_resp_headers(
        req_ctx,
        status,
        content_sha256_hex,
        resp_nonce_hex=resp_nonce_hex,
        include_server_ts=include_server_ts,
    )
    return [(k.lower().encode("ascii"), v.encode("ascii")) for k, v in hdrs.items()]


async def _send_json(
    send: ASGISend,
    status: int,
    payload: Any,
    *,
    req_ctx: HttpReqContext | None = None,
    include_server_ts: bool = False,
) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    wire_body = body
    resp_nonce: str | None = None
    content_type = b"application/json"
    if req_ctx is not None and req_ctx.encrypted:
        resp_nonce = gen_nonce_hex()
        if body:
            key, nonce12 = derive_http_resp_key(
                req_ctx.sk, req_ctx.node_id, req_ctx.req_nonce, resp_nonce
            )
            wire_body = chacha20_xor(key, nonce12, body)
            content_type = b"application/octet-stream"
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", content_type),
        (b"content-length", str(len(wire_body)).encode("ascii")),
    ]
    headers.extend(
        _sig_header_pairs(
            req_ctx,
            status,
            sha256_hex(wire_body),
            resp_nonce_hex=resp_nonce,
            include_server_ts=include_server_ts,
        )
    )
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": wire_body, "more_body": False})


async def _send_error(
    send: ASGISend,
    status: int,
    code: int,
    msg: str,
    op: str = "http.route",
    *,
    req_ctx: HttpReqContext | None = None,
    include_server_ts: bool = False,
) -> None:
    env = Envelope.resp_err("-", op, code, msg)
    await _send_json(
        send, status, env.to_dict(), req_ctx=req_ctx, include_server_ts=include_server_ts
    )


def _parse_range_header(range_hdr: str, total_size: int) -> tuple[int, int] | None:
    raw = range_hdr.strip()
    if not raw.lower().startswith("bytes=") or total_size <= 0:
        return None
    spec = raw[6:].strip()
    if "," in spec or "-" not in spec:
        return None
    left, right = spec.split("-", 1)
    left = left.strip()
    right = right.strip()
    if left == "":
        suffix = _parse_range_int(right)
        if suffix is None or suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
        return start, end
    start = _parse_range_int(left)
    if start is None or start < 0 or start >= total_size:
        return None
    if right == "":
        end = total_size - 1
    else:
        end = _parse_range_int(right)
        if end is None or end < start:
            return None
        if end >= total_size:
            end = total_size - 1
    return start, end


def _http_status_for_error_code(code: int) -> int:
    if code == ErrorCode.FORBIDDEN:
        return 403
    if code == ErrorCode.BUSY:
        return 503
    if code == ErrorCode.INTERNAL_ERROR:
        return 500
    return 400


def _normalize_request_path(raw: str) -> str | None:
    target = raw.split("?", 1)[0]
    if not target:
        return None
    if target.startswith("/"):
        return target
    lower = target.lower()
    if lower.startswith("http://"):
        rest = target[7:]
    elif lower.startswith("https://"):
        rest = target[8:]
    else:
        return None
    slash_idx = rest.find("/")
    if slash_idx >= 0:
        authority = rest[:slash_idx]
        path_part = rest[slash_idx:]
    else:
        authority = rest
        path_part = "/"
    if not authority or any(ch.isspace() or ch in "#\\" for ch in authority):
        return None
    return path_part


def create_asgi_app(
    hub: ConsoleHub,
    *,
    prefix: str = "/v1/agent",
    max_ctrl_body_bytes: int = DEFAULT_MAX_CTRL_BODY_BYTES,
    max_frames_body_bytes: int = DEFAULT_MAX_FRAMES_BODY_BYTES,
    max_ws_message_bytes: int = DEFAULT_MAX_WS_MESSAGE_BYTES,
) -> ASGIApp:
    """Create a framework-agnostic ASGI 3.0 app hosting all reverse agent endpoints.

    Mounts:
      - POST {prefix}/poll
      - POST {prefix}/reply
      - POST {prefix}/frames
      - GET  {prefix}/file/{xfer_id}
      - WS   {prefix}/ws
    """
    norm_prefix = prefix.rstrip("/")

    def _extract_paths(scope: ASGIScope) -> tuple[str | None, str]:
        root_path = str(scope.get("root_path") or "").rstrip("/")
        raw_path_bytes = scope.get("raw_path")
        if isinstance(raw_path_bytes, (bytes, bytearray)) and raw_path_bytes:
            norm_path = _normalize_request_path(bytes(raw_path_bytes).decode("latin-1"))
        else:
            norm_path = _normalize_request_path(str(scope.get("path") or "/"))
        if norm_path is None:
            return None, "/"

        if root_path and norm_path != root_path and not norm_path.startswith(root_path + "/"):
            full_path = f"{root_path}{norm_path}"
        else:
            full_path = norm_path

        route_path = norm_path
        if root_path and (route_path == root_path or route_path.startswith(root_path + "/")):
            route_path = route_path[len(root_path) :] or "/"
        if norm_prefix:
            if not route_path.startswith(norm_prefix + "/") and route_path != norm_prefix:
                return None, full_path
            return route_path[len(norm_prefix) :] or "/", full_path
        return route_path, full_path

    def _extract_subpath(scope: ASGIScope) -> str | None:
        subpath, _ = _extract_paths(scope)
        return subpath

    async def _handle_http(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        subpath, full_path = _extract_paths(scope)
        if subpath is None or (
            subpath not in ("/poll", "/reply", "/frames")
            and not subpath.startswith("/file/")
        ):
            await _send_error(send, 404, ErrorCode.NOT_FOUND, "not found")
            return

        method = str(scope.get("method") or "GET").upper()
        qs_raw = scope.get("query_string")
        raw_query = bytes(qs_raw).decode("latin-1") if isinstance(qs_raw, (bytes, bytearray)) else ""
        try:
            node_id = (_get_header(scope, b"x-node-id") or "").strip()
            hdr_auth = _get_header(scope, b"authorization")
            hdr_ts = _get_header(scope, b"x-opslet-ts")
            hdr_nonce = _get_header(scope, b"x-opslet-nonce")
            hdr_content_sha256 = _get_header(scope, b"x-opslet-content-sha256")
        except _DuplicateHeaderError:
            await _send_error(send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth")
            return

        if not node_id or not is_valid_node_id(node_id):
            await _send_error(send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth")
            return
        try:
            sk = await hub.resolve_secret(node_id)
        except Exception as exc:
            _logger.warning("resolve_secret failed for HTTP node %s: %s", node_id, exc)
            await _send_error(send, 500, ErrorCode.INTERNAL_ERROR, "internal error", op="sys.auth")
            return
        if not sk:
            await _send_error(send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth")
            return

        # Pre-verify auth header format and HMAC before resolve_encrypt so
        # unauthenticated callers cannot probe node encryption config or missing deps.
        parsed_sig = parse_auth_sig_ex(hdr_auth)
        if parsed_sig is None:
            await _send_error(send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth")
            return
        pre_status, _ = verify_http_req(
            sk,
            method,
            full_path,
            raw_query,
            node_id,
            hdr_auth,
            hdr_ts,
            hdr_nonce,
            hdr_content_sha256,
            expected_encrypt=parsed_sig[0],
            actual_body_sha256_hex=None,
            nonce_cache=None,
            scope_key=node_id,
        )
        if pre_status not in (HttpVerifyStatus.OK, HttpVerifyStatus.ERR_SKEW):
            await _send_error(send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth")
            return

        try:
            expected_encrypt = await hub.resolve_encrypt(node_id)
        except Exception as exc:
            _logger.error("resolve_encrypt failed for HTTP node %s: %s", node_id, exc)
            await _send_error(send, 500, ErrorCode.INTERNAL_ERROR, "internal error", op="sys.auth")
            return

        # Strict spec order: verify format, HMAC, window, and nonce BEFORE reading POST body
        vstatus, req_ctx = verify_http_req(
            sk,
            method,
            full_path,
            raw_query,
            node_id,
            hdr_auth,
            hdr_ts,
            hdr_nonce,
            hdr_content_sha256,
            expected_encrypt=expected_encrypt,
            actual_body_sha256_hex=None if method == "POST" else EMPTY_SHA256_HEX,
            nonce_cache=hub.http_nonce_cache,
            scope_key=node_id,
        )
        if vstatus != HttpVerifyStatus.OK:
            if vstatus == HttpVerifyStatus.ERR_SKEW:
                await _send_error(
                    send,
                    401,
                    ErrorCode.UNAUTHORIZED,
                    "clock skew",
                    op="sys.auth",
                    req_ctx=req_ctx,
                    include_server_ts=True,
                )
            elif vstatus in (HttpVerifyStatus.ERR_REPLAY, HttpVerifyStatus.ERR_BODY_HASH):
                emsg = (
                    "replayed nonce"
                    if vstatus == HttpVerifyStatus.ERR_REPLAY
                    else "content sha256 mismatch"
                )
                await _send_error(
                    send, 401, ErrorCode.UNAUTHORIZED, emsg, op="sys.auth", req_ctx=req_ctx
                )
            else:
                if vstatus == HttpVerifyStatus.ERR_MODE:
                    _logger.warning(
                        "reverse HTTP encryption mode mismatch for node %s path=%s expected_encrypt=%s",
                        node_id,
                        subpath,
                        expected_encrypt,
                    )
                await _send_error(
                    send, 401, ErrorCode.UNAUTHORIZED, "unauthorized", op="sys.auth"
                )
            return

        raw_body: bytes | None = None
        if method == "POST":
            max_sz = (
                max_frames_body_bytes
                if subpath == "/frames"
                else max_ctrl_body_bytes
            )
            try:
                raw_body = await _read_http_body(scope, receive, max_sz)
            except _ClientDisconnected:
                return
            except _BadRequest as exc:
                await _send_error(
                    send,
                    400,
                    ErrorCode.BAD_REQUEST,
                    str(exc),
                    req_ctx=req_ctx,
                )
                return
            except _PayloadTooLarge:
                await _send_error(
                    send,
                    413,
                    ErrorCode.BAD_REQUEST,
                    "payload too large",
                    req_ctx=req_ctx,
                )
                return
            assert req_ctx is not None
            if not hmac.compare_digest(sha256_hex(raw_body), req_ctx.req_content_sha256):
                await _send_error(
                    send,
                    401,
                    ErrorCode.UNAUTHORIZED,
                    "content sha256 mismatch",
                    op="sys.auth",
                    req_ctx=req_ctx,
                )
                return
            if req_ctx.encrypted and raw_body:
                rk, rn = derive_http_req_key(req_ctx.sk, req_ctx.node_id, req_ctx.req_nonce)
                raw_body = chacha20_xor(rk, rn, raw_body)
        else:
            try:
                cl_hdr = _get_header(scope, b"content-length")
            except _DuplicateHeaderError:
                await _send_error(
                    send,
                    400,
                    ErrorCode.BAD_REQUEST,
                    "duplicate content-length header",
                    req_ctx=req_ctx,
                )
                return
            if cl_hdr is not None:
                cl_str = cl_hdr.strip()
                if not cl_str or not cl_str.isascii() or not cl_str.isdigit():
                    await _send_error(
                        send,
                        400,
                        ErrorCode.BAD_REQUEST,
                        "invalid content-length header",
                        req_ctx=req_ctx,
                    )
                    return

        if method == "POST" and subpath == "/poll":
            assert raw_body is not None
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                if not isinstance(body, dict):
                    raise ValueError("poll body must be a JSON object")
                disconnect_ev = asyncio.Event()
                watch_task: asyncio.Task[None] | None = None
                if hub.long_poll_ms > 0:
                    async def _watch_disconnect() -> None:
                        try:
                            msg = await receive()
                            if msg.get("type") == "http.disconnect":
                                disconnect_ev.set()
                        except asyncio.CancelledError:
                            return
                        except Exception:
                            return

                    watch_task = asyncio.create_task(_watch_disconnect())
                try:
                    res = await hub.handle_http_poll(
                        node_id, body, disconnect_event=disconnect_ev
                    )
                finally:
                    if watch_task is not None:
                        watch_task.cancel()
                        try:
                            await watch_task
                        except asyncio.CancelledError:
                            pass
                if not disconnect_ev.is_set():
                    await _send_json(send, 200, res, req_ctx=req_ctx)
            except OpsletError as exc:
                status = _http_status_for_error_code(exc.code)
                await _send_error(send, status, exc.code, exc.msg, op="agent.poll", req_ctx=req_ctx)
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                await _send_error(
                    send, 400, ErrorCode.BAD_REQUEST, str(exc), op="agent.poll", req_ctx=req_ctx
                )
            return

        if method == "POST" and subpath == "/reply":
            assert raw_body is not None
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                if not isinstance(body, dict):
                    raise ValueError("reply body must be a JSON object")
                res = await hub.handle_http_reply(node_id, body)
                await _send_json(send, 200, res, req_ctx=req_ctx)
            except OpsletError as exc:
                status = _http_status_for_error_code(exc.code)
                await _send_error(
                    send, status, exc.code, exc.msg, op="agent.reply", req_ctx=req_ctx
                )
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                await _send_error(
                    send, 400, ErrorCode.BAD_REQUEST, str(exc), op="agent.reply", req_ctx=req_ctx
                )
            return

        if method == "POST" and subpath == "/frames":
            assert raw_body is not None
            try:
                await hub.handle_http_frames(node_id, raw_body)
                await _send_json(send, 200, {"ok": True}, req_ctx=req_ctx)
            except OpsletError as exc:
                status = _http_status_for_error_code(exc.code)
                await _send_error(
                    send, status, exc.code, exc.msg, op="agent.frames", req_ctx=req_ctx
                )
            except (ValueError, TypeError) as exc:
                await _send_error(
                    send, 400, ErrorCode.BAD_REQUEST, str(exc), op="agent.frames", req_ctx=req_ctx
                )
            return

        if method == "GET" and subpath.startswith("/file/"):
            xfer_id = subpath[len("/file/") :]
            if not xfer_id or "/" in xfer_id:
                await _send_error(
                    send, 404, ErrorCode.NOT_FOUND, "invalid xfer_id", op="file.put", req_ctx=req_ctx
                )
                return
            try:
                staged = hub.get_staged_file(node_id, xfer_id)
            except OpsletError as exc:
                status = 403 if exc.code == ErrorCode.FORBIDDEN else 404
                await _send_error(send, status, exc.code, exc.msg, op="file.put", req_ctx=req_ctx)
                return
            if staged is None or not staged.acquire_download():
                await _send_error(
                    send,
                    404,
                    ErrorCode.NOT_FOUND,
                    "transfer not found",
                    op="file.put",
                    req_ctx=req_ctx,
                )
                return

            try:
                loop = asyncio.get_running_loop()
                activity_interval = max(0.0, staged.activity_interval_sec)
                last_activity = time.monotonic()

                def _signal_activity() -> None:
                    ev = staged.activity_event
                    if ev is not None:
                        ev.set()

                def _touch_activity() -> None:
                    nonlocal last_activity
                    if staged.activity_event is None:
                        return
                    now = time.monotonic()
                    if now - last_activity >= activity_interval:
                        last_activity = now
                        _signal_activity()

                _signal_activity()
                fresh_pre_ok, live_mtime_ms = await asyncio.to_thread(staged.check_source_fresh)
                if not fresh_pre_ok:
                    await _send_error(
                        send,
                        409,
                        ErrorCode.CONFLICT,
                        "source file modified during transfer",
                        op="file.put",
                        req_ctx=req_ctx,
                    )
                    return
                if live_mtime_ms <= 0:
                    live_mtime_ms = staged.mtime_ms
                total = staged.total_size
                try:
                    range_hdr = _get_header(scope, b"range")
                except _DuplicateHeaderError:
                    hdrs = [
                        (b"content-range", f"bytes */{total}".encode("ascii")),
                        (b"content-length", b"0"),
                    ] + _sig_header_pairs(req_ctx, 416, EMPTY_SHA256_HEX)
                    await send({"type": "http.response.start", "status": 416, "headers": hdrs})
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    return
                if total == 0:
                    if range_hdr:
                        hdrs = [
                            (b"content-range", b"bytes */0"),
                            (b"content-length", b"0"),
                        ] + _sig_header_pairs(req_ctx, 416, EMPTY_SHA256_HEX)
                        await send({"type": "http.response.start", "status": 416, "headers": hdrs})
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                        return
                    hdrs = [
                        (b"content-type", b"application/octet-stream"),
                        (b"accept-ranges", b"bytes"),
                        (b"content-length", b"0"),
                    ]
                    if live_mtime_ms > 0:
                        hdrs.append((b"x-file-mtime", str(live_mtime_ms).encode("ascii")))
                    hdrs.extend(_sig_header_pairs(req_ctx, 200, EMPTY_SHA256_HEX))
                    await send({"type": "http.response.start", "status": 200, "headers": hdrs})
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    await hub.notify_staged_progress(staged, 0)
                    return

                if range_hdr:
                    parsed = _parse_range_header(range_hdr, total)
                    if parsed is None:
                        hdrs = [
                            (b"content-range", f"bytes */{total}".encode("ascii")),
                            (b"content-length", b"0"),
                        ] + _sig_header_pairs(req_ctx, 416, EMPTY_SHA256_HEX)
                        await send({"type": "http.response.start", "status": 416, "headers": hdrs})
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                        return
                    start, end = parsed
                    length = end - start + 1
                    resp_status = 206
                    base_hdrs = [
                        (b"content-type", b"application/octet-stream"),
                        (b"accept-ranges", b"bytes"),
                        (b"content-range", f"bytes {start}-{end}/{total}".encode("ascii")),
                        (b"content-length", str(length).encode("ascii")),
                    ]
                else:
                    start, end = 0, total - 1
                    length = total
                    resp_status = 200
                    base_hdrs = [
                        (b"content-type", b"application/octet-stream"),
                        (b"accept-ranges", b"bytes"),
                        (b"content-length", str(length).encode("ascii")),
                    ]

                file_resp_nonce: str | None = None
                file_enc_key: bytes | None = None
                file_enc_nonce: bytes | None = None
                if req_ctx is not None and req_ctx.encrypted:
                    file_resp_nonce = gen_nonce_hex()
                    file_enc_key, file_enc_nonce = derive_http_resp_key(
                        req_ctx.sk, req_ctx.node_id, req_ctx.req_nonce, file_resp_nonce
                    )

                def _read_range_bytes() -> bytes:
                    data = b"".join(staged.iter_range(start, end, 65536))
                    if file_enc_key is not None and file_enc_nonce is not None and data:
                        return chacha20_xor(file_enc_key, file_enc_nonce, data)
                    return data

                def _hash_range() -> tuple[str, int, float]:
                    h = hashlib.sha256()
                    enc1 = (
                        ChaCha20Stream(file_enc_key, file_enc_nonce, 0)
                        if (file_enc_key is not None and file_enc_nonce is not None)
                        else None
                    )
                    n = 0
                    hash_last_act = last_activity
                    for part in staged.iter_range(start, end, 65536):
                        h.update(enc1.update(part) if enc1 is not None else part)
                        n += len(part)
                        if staged.activity_event is not None:
                            now = time.monotonic()
                            if now - hash_last_act >= activity_interval:
                                hash_last_act = now
                                try:
                                    loop.call_soon_threadsafe(_signal_activity)
                                except RuntimeError:
                                    pass
                    return h.hexdigest(), n, hash_last_act

                buffered_chunk: bytes | None = None
                try:
                    if length <= 1024 * 1024:
                        buffered_chunk = await asyncio.to_thread(_read_range_bytes)
                        if len(buffered_chunk) < length:
                            await _send_error(
                                send,
                                409,
                                ErrorCode.CONFLICT,
                                "staged file truncated",
                                op="file.put",
                                req_ctx=req_ctx,
                            )
                            return
                        chunk_sha = sha256_hex(buffered_chunk)
                    else:
                        chunk_sha, hashed_len, last_activity = await asyncio.to_thread(_hash_range)
                        if hashed_len < length:
                            await _send_error(
                                send,
                                409,
                                ErrorCode.CONFLICT,
                                "staged file truncated",
                                op="file.put",
                                req_ctx=req_ctx,
                            )
                            return
                    fresh_post_ok, post_mtime_ms = await asyncio.to_thread(
                        staged.check_source_fresh
                    )
                except OSError as exc:
                    _logger.warning(
                        "staged file read failed for node %s xfer_id=%s: %s",
                        node_id,
                        xfer_id,
                        exc,
                    )
                    await _send_error(
                        send,
                        500,
                        ErrorCode.INTERNAL_ERROR,
                        "internal error",
                        op="file.put",
                        req_ctx=req_ctx,
                    )
                    return
                if not fresh_post_ok:
                    await _send_error(
                        send,
                        409,
                        ErrorCode.CONFLICT,
                        "source file modified during transfer",
                        op="file.put",
                        req_ctx=req_ctx,
                    )
                    return
                if post_mtime_ms > 0:
                    live_mtime_ms = post_mtime_ms
                if live_mtime_ms > 0:
                    base_hdrs.append((b"x-file-mtime", str(live_mtime_ms).encode("ascii")))
                base_hdrs.extend(
                    _sig_header_pairs(
                        req_ctx, resp_status, chunk_sha, resp_nonce_hex=file_resp_nonce
                    )
                )

                await send({"type": "http.response.start", "status": resp_status, "headers": base_hdrs})

                if buffered_chunk is not None:
                    await send({"type": "http.response.body", "body": buffered_chunk, "more_body": False})
                    sent_bytes = len(buffered_chunk)
                else:
                    sent_bytes = 0
                    enc2 = (
                        ChaCha20Stream(file_enc_key, file_enc_nonce, 0)
                        if (file_enc_key is not None and file_enc_nonce is not None)
                        else None
                    )
                    reader = _RangeFileReader(staged, start, end, 65536)
                    try:
                        while True:
                            chunk = await asyncio.to_thread(reader.read_chunk)
                            if chunk is None:
                                break
                            _touch_activity()
                            sent_bytes += len(chunk)
                            wire_chunk = enc2.update(chunk) if enc2 is not None else chunk
                            more = sent_bytes < length
                            await send({"type": "http.response.body", "body": wire_chunk, "more_body": more})
                            _touch_activity()
                        if sent_bytes < length:
                            raise OSError(
                                f"staged file truncated during transfer: expected {length} bytes, read {sent_bytes}"
                            )
                    finally:
                        reader.close()
                await hub.notify_staged_progress(staged, start + sent_bytes)
            finally:
                staged.release_download()
            return

        await _send_error(send, 404, ErrorCode.NOT_FOUND, "not found", req_ctx=req_ctx)

    async def _handle_websocket(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        subpath = _extract_subpath(scope)
        if subpath != "/ws":
            try:
                await send({"type": "websocket.close", "code": 4404})
            except Exception:
                pass
            return

        dup_node_id_header = False
        try:
            header_node_id = (_get_header(scope, b"x-node-id") or "").strip()
        except _DuplicateHeaderError:
            header_node_id = ""
            dup_node_id_header = True

        msg = await receive()
        if msg["type"] != "websocket.connect":
            return

        try:
            await send({"type": "websocket.accept"})
        except Exception:
            return
        send_lock = asyncio.Lock()
        close_sent = False
        close_event = asyncio.Event()
        forced_close_code = 1000

        async def _send_close(code: int) -> None:
            nonlocal close_sent
            async with send_lock:
                if close_sent:
                    return
                close_sent = True
                try:
                    await send({"type": "websocket.close", "code": code})
                except Exception:
                    pass

        async def _send_handshake_bytes(pkt: bytes) -> bool:
            nonlocal close_sent
            async with send_lock:
                if close_sent:
                    return False
                try:
                    await send({"type": "websocket.send", "bytes": pkt})
                    return True
                except Exception:
                    close_sent = True
                    return False

        def _request_close(code: int = 1000) -> None:
            nonlocal forced_close_code
            if not close_event.is_set():
                forced_close_code = code
                close_event.set()

        if dup_node_id_header:
            await _send_close(4401)
            return

        # Authenticated reverse WS: Binary-only 2-step handshake + outer security record layer
        loop = asyncio.get_running_loop()
        hs_deadline = loop.time() + HANDSHAKE_TIMEOUT_MS / 1000.0
        try:
            first_ev = await asyncio.wait_for(receive(), timeout=HANDSHAKE_TIMEOUT_MS / 1000.0)
        except asyncio.TimeoutError:
            await _send_close(4401)
            return

        if first_ev["type"] == "websocket.disconnect":
            return
        first_bytes = first_ev.get("bytes")
        if first_ev["type"] != "websocket.receive" or not isinstance(
            first_bytes, (bytes, bytearray)
        ):
            await _send_close(4401)
            return

        init_raw: bytes = bytes(first_bytes)
        if len(init_raw) > max_ws_message_bytes:
            await _send_close(1009)
            return

        nid = SecSession.parse_init_node_id(init_raw)
        if not nid or (header_node_id and nid != header_node_id):
            await _send_close(4401)
            return

        try:
            sk = await hub.resolve_secret(nid)
        except Exception as exc:
            _logger.warning("resolve_secret failed for WS node %s: %s", nid, exc)
            await _send_close(1011)
            return
        if not sk:
            await _send_close(4401)
            return

        rx_aad = f"ws-rev:a2c:{nid}"
        tx_aad = f"ws-rev:c2a:{nid}"
        channel_id = f"ws-rev:{nid}"

        # Pre-verify AUTH_INIT MAC before resolve_encrypt so unauthenticated
        # callers cannot trigger encrypt_provider or probe encryption config.
        if not verify_record_mac(init_raw, sk.encode("utf-8"), rx_aad):
            await _send_close(4401)
            return

        try:
            expected_encrypt = await hub.resolve_encrypt(nid)
        except Exception as exc:
            _logger.error("resolve_encrypt failed for WS node %s: %s", nid, exc)
            await _send_close(1011)
            return

        sec = SecSession(is_agent=False, encrypt=expected_encrypt)
        init_rec = peek_record(init_raw)
        if init_rec is not None and init_rec.ver_alg != sec.expected_ver_alg:
            _logger.warning(
                "reverse WS protocol mode mismatch for node %s got=0x%02x expected=0x%02x",
                nid,
                init_rec.ver_alg,
                sec.expected_ver_alg,
            )
            await _send_close(4401)
            return
        hs_res = sec.handle_init(
            sk,
            rx_aad,
            tx_aad,
            channel_id,
            init_raw,
            expected_node_id=nid,
            activate_if_idle=False,
        )
        if hs_res is None:
            await _send_close(4401)
            return

        resp_pkt, _ = hs_res
        if not await _send_handshake_bytes(resp_pkt):
            return

        async def _send_sec_text(text: str) -> None:
            async with send_lock:
                if close_sent:
                    raise ConnectionError("websocket closed")
                pkt, _ = sec.wrap_data(RecType.DATA_CTRL, tx_aad, text.encode("utf-8"))
                await send({"type": "websocket.send", "bytes": pkt})

        async def _send_sec_binary(data: bytes) -> None:
            async with send_lock:
                if close_sent:
                    raise ConnectionError("websocket closed")
                pkt, _ = sec.wrap_data(RecType.DATA_FRAME, tx_aad, data)
                await send({"type": "websocket.send", "bytes": pkt})

        session = None
        token = None
        try:
            while True:
                if close_event.is_set():
                    await _send_close(forced_close_code)
                    break

                if session is None:
                    rem = hs_deadline - loop.time()
                    if rem <= 0:
                        await _send_close(4401)
                        break
                    try:
                        event = await asyncio.wait_for(receive(), timeout=rem)
                    except asyncio.TimeoutError:
                        await _send_close(4401)
                        break
                else:
                    recv_task = asyncio.create_task(receive())
                    close_task = asyncio.create_task(close_event.wait())
                    try:
                        done, pending = await asyncio.wait(
                            {recv_task, close_task},
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    except BaseException:
                        recv_task.cancel()
                        close_task.cancel()
                        await asyncio.gather(recv_task, close_task, return_exceptions=True)
                        raise
                    for p in pending:
                        p.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    if close_event.is_set():
                        if recv_task in done and not recv_task.cancelled():
                            try:
                                recv_task.result()
                            except Exception:
                                pass
                        await _send_close(forced_close_code)
                        break
                    event = recv_task.result()

                ev_type = event["type"]
                if ev_type == "websocket.disconnect":
                    break
                if ev_type != "websocket.receive":
                    continue
                raw_ev = event.get("bytes")
                if event.get("text") is not None or not isinstance(raw_ev, (bytes, bytearray)):
                    await _send_close(4401)
                    break

                raw = bytes(raw_ev)
                if len(raw) > max_ws_message_bytes:
                    await _send_close(1009)
                    break

                rec = peek_record(raw)
                if rec is None or rec.flags == RecType.STATUS:
                    if session is None:
                        await _send_close(4401)
                        break
                    continue

                if rec.flags == RecType.AUTH_INIT:
                    if rec.sid == 0 and rec.seq == 0 and rec.ver_alg != sec.expected_ver_alg:
                        _logger.warning(
                            "reverse WS protocol mode mismatch for node %s got=0x%02x expected=0x%02x",
                            nid,
                            rec.ver_alg,
                            sec.expected_ver_alg,
                        )
                        await _send_close(4401)
                        break
                    try:
                        rekey_sk = await hub.resolve_secret(nid)
                    except Exception as exc:
                        _logger.warning(
                            "resolve_secret failed during WS %s for node %s: %s",
                            "rekey" if session is not None else "handshake",
                            nid,
                            exc,
                        )
                        if session is None:
                            await _send_close(1011)
                            break
                        continue
                    rekey_res = (
                        sec.handle_init(
                            rekey_sk,
                            rx_aad,
                            tx_aad,
                            channel_id,
                            raw,
                            expected_node_id=nid,
                            activate_if_idle=False,
                        )
                        if rekey_sk
                        else None
                    )
                    if rekey_res is not None:
                        if not await _send_handshake_bytes(rekey_res[0]):
                            break
                    elif session is None:
                        await _send_close(4401)
                        break
                    continue

                ustatus, rec_type, payload, _ = sec.unwrap_data(rx_aad, raw)
                if ustatus == "ver_mismatch":
                    _logger.warning(
                        "reverse WS protocol mode mismatch for node %s got=0x%02x expected=0x%02x",
                        nid,
                        rec.ver_alg,
                        sec.expected_ver_alg,
                    )
                    await _send_close(4401)
                    break
                if ustatus != "ok":
                    if session is None:
                        await _send_close(4401)
                        break
                    continue

                try:
                    newly_registered = False
                    if session is None:
                        session, token = await hub.register_ws_connection(
                            nid,
                            _send_sec_text,
                            _send_sec_binary,
                            auth_node_id=nid,
                            defer_online_notify=True,
                            close_ws=_request_close,
                        )
                        newly_registered = True

                    if rec_type == RecType.DATA_CTRL:
                        accepted = await hub.handle_ws_text(
                            session, payload.decode("utf-8", errors="strict"), token=token
                        )
                        if not accepted:
                            await _send_close(forced_close_code)
                            break
                    elif rec_type == RecType.DATA_FRAME:
                        accepted = await hub.handle_ws_binary(session, payload, token=token)
                        if not accepted:
                            await _send_close(forced_close_code)
                            break
                    if newly_registered:
                        accepted = await hub.ensure_ws_online_notified(session, token=token)
                        if not accepted:
                            await _send_close(forced_close_code)
                            break
                except (OpsletError, UnicodeDecodeError, ValueError, TypeError) as exc:
                    close_code = (
                        4403
                        if isinstance(exc, OpsletError) and exc.code == ErrorCode.FORBIDDEN
                        else 4401
                        if isinstance(exc, OpsletError) and exc.code == ErrorCode.UNAUTHORIZED
                        else 1013
                        if isinstance(exc, OpsletError) and exc.code == ErrorCode.BUSY
                        else 1011
                        if isinstance(exc, OpsletError) and exc.code == ErrorCode.INTERNAL_ERROR
                        else 1002
                    )
                    await _send_close(close_code)
                    break
        finally:
            if session is not None and token is not None:
                await hub.unregister_ws_connection(session, token)

    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        scope_type = scope["type"]
        if scope_type == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await hub.close()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif scope_type == "http":
            await _handle_http(scope, receive, send)
        elif scope_type == "websocket":
            await _handle_websocket(scope, receive, send)

    return app
