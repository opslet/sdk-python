# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Internal direct HTTP transport: HMAC signing, segmented uploads, and ranged downloads."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import ssl
import threading
from typing import Any, AsyncIterator, Awaitable, BinaryIO, Callable
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

import httpx

from .protocol import (
    MAX_ID_LEN,
    Envelope,
    ErrorCode,
    OpsletError,
    ProtocolError,
    _is_strict_int,
    is_valid_id,
)
from .sec import (
    EMPTY_SHA256_HEX,
    ChaCha20Stream,
    adjusted_wall_ms,
    build_http_req_headers,
    chacha20_xor,
    derive_http_req_key,
    derive_http_resp_key,
    gen_nonce_hex,
    parse_u64_strict,
    sha256_hex,
    verify_http_resp,
    wall_ms,
)
from .xfer import (
    AtomicFileWriter,
    FileSource,
    FileTarget,
    FileTransferResult,
    ProgressCallback,
    _invoke_progress,
    _stat_local_source,
    is_async_byte_source,
)

_MAX_ERR_BODY_BYTES = 65536
_MAX_PUT_RESP_BODY_BYTES = 2 * 1024 * 1024
_MAX_RPC_RESP_BODY_BYTES = 8 * 1024 * 1024
_SAFE_UPLOAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_upload_id(raw: Any) -> str:
    if (
        not isinstance(raw, str)
        or not (1 <= len(raw) <= MAX_ID_LEN)
        or raw == "init"
        or not _SAFE_UPLOAD_ID_RE.fullmatch(raw)
    ):
        raise OpsletError(
            ErrorCode.BAD_REQUEST,
            "invalid upload_id from server",
            op="file.put",
        )
    return raw


def _validate_task_id(task_id: Any, *, op: str = "exec.log") -> str:
    if not isinstance(task_id, str) or not task_id:
        raise OpsletError(ErrorCode.BAD_REQUEST, "task_id is required", op=op)
    if (
        not is_valid_id(task_id)
        or task_id in (".", "..")
        or not _SAFE_TASK_ID_RE.fullmatch(task_id)
    ):
        raise OpsletError(ErrorCode.BAD_REQUEST, "invalid task_id", op=op)
    return task_id


def _build_http_base(base_url: str) -> str:
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    if scheme == "ws":
        http_scheme = "http"
    elif scheme == "wss":
        http_scheme = "https"
    elif scheme in ("http", "https"):
        http_scheme = scheme
    else:
        raise ValueError(f"unsupported URL scheme: {base_url}")
    path = parts.path.rstrip("/")
    if path.endswith("/v1/ws"):
        path = path[: -len("/v1/ws")]
    return urlunsplit((http_scheme, parts.netloc, path, "", ""))


class _DirectHttpTransport:
    """Handles signed direct HTTP RPC, log polling, segmented upload, and ranged download."""

    def __init__(
        self,
        *,
        get_token: Callable[[], str],
        default_timeout: float,
        ssl_context: ssl.SSLContext | None,
        encrypt: bool = False,
    ) -> None:
        self._get_token = get_token
        self._default_timeout = default_timeout
        self._ssl_context = ssl_context
        self._encrypt = bool(encrypt)
        self._http: httpx.AsyncClient | None = None
        self._http_base_path: str = ""
        self._clock_offset_ms: int = 0
        self._close_gen: int = 0

    async def open(self, base_url: str) -> None:
        base_http = _build_http_base(base_url)
        parts = urlsplit(base_http)
        base_path = parts.path.rstrip("/")
        base_origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        close_gen = self._close_gen
        while self._http is not None and self._close_gen == close_gen:
            prev = self._http
            self._http = None
            try:
                await prev.aclose()
            except Exception:
                pass
        if self._close_gen != close_gen:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed")
        self._http_base_path = base_path
        self._http = httpx.AsyncClient(
            base_url=base_origin,
            timeout=httpx.Timeout(self._default_timeout),
            verify=self._ssl_context if self._ssl_context is not None else True,
        )

    async def close(self) -> None:
        self._close_gen += 1
        client = self._http
        self._http = None
        if client is not None:
            await client.aclose()

    def _require_client(self, op: str, *, close_gen: int | None = None) -> httpx.AsyncClient:
        client = self._http
        if (
            client is None
            or client.is_closed
            or (close_gen is not None and self._close_gen != close_gen)
        ):
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op=op)
        return client

    def _sign_http_headers(
        self,
        method: str,
        path: str,
        raw_query: str,
        content_sha256_hex: str,
        *,
        req_nonce_hex: str | None = None,
    ) -> tuple[dict[str, str], str]:
        full_path = f"{self._http_base_path}{path}" if self._http_base_path else path
        req_ts = adjusted_wall_ms(self._clock_offset_ms)
        return build_http_req_headers(
            self._get_token(),
            method,
            full_path,
            raw_query,
            "",
            content_sha256_hex,
            req_ts,
            req_nonce_hex=req_nonce_hex,
            encrypt=self._encrypt,
        )

    def _encrypt_req_body(self, body: bytes) -> tuple[bytes, str | None, str]:
        if not self._encrypt or not body:
            return body, None, sha256_hex(body)
        req_nonce = gen_nonce_hex()
        key, nonce12 = derive_http_req_key(self._get_token(), "", req_nonce)
        wire = chacha20_xor(key, nonce12, body)
        return wire, req_nonce, sha256_hex(wire)

    def _decrypt_resp_body(self, req_nonce: str, resp_nonce: str | None, wire: bytes) -> bytes:
        if not self._encrypt or not wire:
            return wire
        if not resp_nonce:
            raise OpsletError(ErrorCode.UNAUTHORIZED, "missing X-Opslet-Nonce in encrypted response")
        key, nonce12 = derive_http_resp_key(self._get_token(), "", req_nonce, resp_nonce)
        return chacha20_xor(key, nonce12, wire)

    def _verify_http_response(
        self,
        resp: httpx.Response,
        method: str,
        path: str,
        raw_query: str,
        req_nonce: str,
        *,
        body_sha256_hex: str | None = None,
    ) -> tuple[bool, bool, str | None, str | None]:
        full_path = f"{self._http_base_path}{path}" if self._http_base_path else path
        ok, resp_ts, expected_sha, verified_nonce = verify_http_resp(
            self._get_token(),
            resp.status_code,
            method,
            full_path,
            raw_query,
            "",
            req_nonce,
            resp.headers.get("X-Opslet-Sig"),
            resp.headers.get("X-Opslet-Ts"),
            resp.headers.get("X-Opslet-Nonce"),
            resp.headers.get("X-Opslet-Content-Sha256"),
            expected_encrypt=self._encrypt,
            actual_body_sha256_hex=body_sha256_hex,
        )
        if not ok:
            return False, False, None, None
        calibrated = False
        if resp.status_code == 401 and resp_ts is not None:
            srv_ts = parse_u64_strict(resp.headers.get("X-Opslet-Server-Ts"))
            if srv_ts is not None and srv_ts == resp_ts:
                self._clock_offset_ms = srv_ts - wall_ms()
                calibrated = True
        return True, calibrated, expected_sha, verified_nonce

    async def _stream_bounded_response(
        self,
        method: str,
        url: str,
        *,
        content: Any,
        headers: dict[str, str],
        timeout: float | None,
        max_bytes: int,
        op: str,
        timeout_msg: str,
        close_gen: int | None = None,
    ) -> httpx.Response:
        client = self._require_client(op, close_gen=close_gen)
        try:
            async with client.stream(
                method,
                url,
                content=content,
                headers=headers,
                timeout=httpx.USE_CLIENT_DEFAULT if timeout is None else timeout,
            ) as raw_resp:
                chunks: list[bytes] = []
                total_bytes = 0
                async for chunk in raw_resp.aiter_bytes(chunk_size=16384):
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise OpsletError(
                            ErrorCode.INTERNAL_ERROR,
                            f"HTTP response exceeds max size ({max_bytes} bytes)",
                            op=op,
                        )
                    chunks.append(chunk)
                # aiter_bytes() already decodes Content-Encoding; strip it so httpx.Response
                # does not attempt a second decompression pass.
                resp_headers = httpx.Headers(raw_resp.headers)
                resp_headers.pop("content-encoding", None)
                return httpx.Response(
                    status_code=raw_resp.status_code,
                    headers=resp_headers,
                    content=b"".join(chunks),
                )
        except httpx.TimeoutException as exc:
            raise OpsletError(ErrorCode.TIMEOUT, timeout_msg, op=op) from exc
        except (RuntimeError, httpx.HTTPError) as exc:
            if self._http is not client or client.is_closed:
                raise OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op=op) from exc
            raise

    async def signed_request(
        self,
        method: str,
        path: str,
        raw_query: str,
        body: bytes,
        *,
        content_type: str | None = None,
        timeout: float | None = None,
        op: str = "http",
    ) -> httpx.Response:
        full_path = f"{self._http_base_path}{path}" if self._http_base_path else path
        rel_url = f"{full_path}?{raw_query}" if raw_query else full_path
        close_gen = self._close_gen
        for attempt in range(2):
            wire_body, preset_nonce, body_sha = self._encrypt_req_body(body)
            headers, req_nonce = self._sign_http_headers(
                method, path, raw_query, body_sha, req_nonce_hex=preset_nonce
            )
            if self._encrypt and wire_body:
                headers["Content-Type"] = "application/octet-stream"
            elif content_type is not None:
                headers["Content-Type"] = content_type
            resp = await self._stream_bounded_response(
                method,
                rel_url,
                content=wire_body if wire_body else None,
                headers=headers,
                timeout=timeout,
                max_bytes=_MAX_RPC_RESP_BODY_BYTES,
                op=op,
                timeout_msg=f"RPC '{op}' timed out",
                close_gen=close_gen,
            )
            sig_ok, calibrated, _, resp_nonce = self._verify_http_response(
                resp, method, path, raw_query, req_nonce, body_sha256_hex=sha256_hex(resp.content)
            )
            if resp.status_code == 401 and sig_ok and calibrated and attempt == 0:
                continue
            if resp.status_code == 401:
                raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op=op)
            if not sig_ok:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, "invalid HTTP response signature", op=op
                )
            if self._encrypt and resp.content:
                plain_content = self._decrypt_resp_body(req_nonce, resp_nonce, resp.content)
                return httpx.Response(
                    status_code=resp.status_code,
                    headers=resp.headers,
                    content=plain_content,
                )
            return resp
        raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op=op)

    async def fetch_log(self, task_id: str, offset: int, limit: int) -> dict[str, Any]:
        valid_task_id = _validate_task_id(task_id, op="exec.log")
        path = f"/v1/tasks/{quote(valid_task_id, safe='')}/log"
        raw_query = urlencode({"offset": offset, "limit": limit})
        resp = await self.signed_request("GET", path, raw_query, b"", op="exec.log")
        try:
            env = Envelope.from_json(resp.text)
        except ProtocolError as exc:
            if resp.status_code == 401:
                raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="exec.log") from exc
            raise OpsletError(
                ErrorCode.INTERNAL_ERROR,
                f"HTTP {resp.status_code}: {resp.text[:200]}",
                op="exec.log",
            ) from exc
        env.raise_for_error()
        return env.data or {}

    async def _http_json_call(
        self,
        method: str,
        rel_path: str,
        payload: dict[str, Any] | None,
        timeout_sec: float,
        op: str,
        *,
        close_gen: int | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        body_bytes = (
            json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if payload is not None
            else b""
        )
        full_url = f"{self._http_base_path}{rel_path}" if self._http_base_path else rel_path
        eff_close_gen = self._close_gen if close_gen is None else close_gen
        for attempt in range(2):
            wire_body, preset_nonce, body_sha = self._encrypt_req_body(body_bytes)
            auth_hdrs, req_nonce = self._sign_http_headers(
                method, rel_path, "", body_sha, req_nonce_hex=preset_nonce
            )
            headers = dict(auth_hdrs)
            if self._encrypt and wire_body:
                headers["Content-Type"] = "application/octet-stream"
            elif payload is not None:
                headers["Content-Type"] = "application/json"
            resp = await self._stream_bounded_response(
                method,
                full_url,
                content=wire_body if wire_body else None,
                headers=headers,
                timeout=timeout_sec,
                max_bytes=_MAX_PUT_RESP_BODY_BYTES,
                op=op,
                timeout_msg=f"{method} {rel_path} timed out",
                close_gen=eff_close_gen,
            )
            sig_ok, calibrated, _, resp_nonce = self._verify_http_response(
                resp, method, rel_path, "", req_nonce, body_sha256_hex=sha256_hex(resp.content)
            )
            if resp.status_code == 401 and sig_ok and calibrated and attempt == 0:
                continue
            if resp.status_code == 401:
                raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op=op)
            if not sig_ok:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, f"invalid {method} response signature", op=op
                )
            plain_bytes = self._decrypt_resp_body(req_nonce, resp_nonce, resp.content)
            plain_text = plain_bytes.decode("utf-8", errors="replace")
            parsed: dict[str, Any] = {}
            try:
                j = json.loads(plain_bytes.decode("utf-8"))
                if isinstance(j, dict):
                    parsed = j
            except Exception:
                pass
            return resp.status_code, parsed, plain_text
        raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op=op)

    async def _put_http_segment(
        self,
        upload_id: str,
        offset: int,
        seg_len: int,
        seg_sha: str | None,
        hash_with_stream: Callable[[ChaCha20Stream | None], Awaitable[str]] | None,
        body_iter: Callable[[], AsyncIterator[bytes]],
        timeout_sec: float,
        *,
        close_gen: int | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        rel_path = f"/v1/file/upload/{quote(upload_id, safe='')}"
        raw_query = f"offset={offset}"
        full_url = (
            f"{self._http_base_path}{rel_path}?{raw_query}"
            if self._http_base_path
            else f"{rel_path}?{raw_query}"
        )
        eff_close_gen = self._close_gen if close_gen is None else close_gen
        for attempt in range(2):
            self._require_client("file.put", close_gen=eff_close_gen)
            preset_nonce: str | None = None
            send_content: Any
            if self._encrypt and seg_len > 0:
                preset_nonce = gen_nonce_hex()
                key, nonce12 = derive_http_req_key(self._get_token(), "", preset_nonce)
                assert hash_with_stream is not None
                eff_sha = await hash_with_stream(ChaCha20Stream(key, nonce12, 0))
                self._require_client("file.put", close_gen=eff_close_gen)

                async def _enc_body_iter(
                    k: bytes = key, n12: bytes = nonce12
                ) -> AsyncIterator[bytes]:
                    enc = ChaCha20Stream(k, n12, 0)
                    async for chunk in body_iter():
                        yield enc.update(chunk)

                send_content = _enc_body_iter()
            else:
                eff_sha = seg_sha if seg_sha is not None else EMPTY_SHA256_HEX
                send_content = b"" if seg_len == 0 else body_iter()

            auth_hdrs, req_nonce = self._sign_http_headers(
                "PUT", rel_path, raw_query, eff_sha, req_nonce_hex=preset_nonce
            )
            headers: dict[str, str] = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(seg_len),
                **auth_hdrs,
            }
            resp = await self._stream_bounded_response(
                "PUT",
                full_url,
                content=send_content,
                headers=headers,
                timeout=timeout_sec,
                max_bytes=_MAX_PUT_RESP_BODY_BYTES,
                op="file.put",
                timeout_msg="HTTP segment upload timed out",
                close_gen=eff_close_gen,
            )
            sig_ok, calibrated, _, resp_nonce = self._verify_http_response(
                resp, "PUT", rel_path, raw_query, req_nonce, body_sha256_hex=sha256_hex(resp.content)
            )
            if resp.status_code == 401 and sig_ok and calibrated and attempt == 0:
                continue
            if resp.status_code == 401:
                raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="file.put")
            if not sig_ok:
                raise OpsletError(
                    ErrorCode.UNAUTHORIZED, "invalid PUT response signature", op="file.put"
                )
            plain_bytes = self._decrypt_resp_body(req_nonce, resp_nonce, resp.content)
            plain_text = plain_bytes.decode("utf-8", errors="replace")
            parsed: dict[str, Any] = {}
            try:
                j = json.loads(plain_bytes.decode("utf-8"))
                if isinstance(j, dict):
                    parsed = j
            except Exception:
                pass
            return resp.status_code, parsed, plain_text
        raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="file.put")

    async def put_file(
        self,
        local_src: FileSource,
        remote_path: str,
        *,
        mode: int | None,
        overwrite: bool,
        segment_size: int | None,
        resume_id: str | None,
        timeout_sec: float,
        on_progress: ProgressCallback | None,
    ) -> FileTransferResult:
        close_gen = self._close_gen
        eff_timeout = timeout_sec
        seekable = isinstance(local_src, (str, os.PathLike, bytes, bytearray))
        if not seekable and resume_id:
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                "resume_id is not supported for non-seekable streams",
                op="file.put",
            )
        if segment_size is None:
            req_seg_size = 16 * 1024 * 1024
        else:
            if not _is_strict_int(segment_size) or segment_size <= 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    "invalid segment_size: expected positive integer",
                    op="file.put",
                )
            req_seg_size = segment_size
        if not seekable and req_seg_size > 16 * 1024 * 1024:
            req_seg_size = 16 * 1024 * 1024
        total_size, mtime_ms = await _stat_local_source(local_src)

        init_body: dict[str, Any] = {
            "path": remote_path,
            "overwrite": bool(overwrite),
            "segment_size": int(req_seg_size),
        }
        if total_size is not None:
            init_body["size"] = total_size
        if mtime_ms > 0:
            init_body["mtime_ms"] = mtime_ms
        if mode is not None:
            init_body["mode"] = int(mode)
        if resume_id:
            init_body["resume_id"] = resume_id

        st_code, parsed, raw_txt = await self._http_json_call(
            "POST", "/v1/file/upload/init", init_body, eff_timeout, "file.put", close_gen=close_gen
        )
        if st_code != 200 or parsed.get("err"):
            err = parsed.get("err") or {}
            raise OpsletError(
                int(
                    err.get(
                        "code",
                        ErrorCode.UNAUTHORIZED if st_code == 401 else ErrorCode.INTERNAL_ERROR,
                    )
                ),
                str(err.get("msg", f"HTTP {st_code}: {raw_txt[:120]}")),
                op="file.put",
            )

        upload_id = _validate_upload_id(parsed.get("upload_id"))
        raw_resume_id = parsed.get("resume_id")
        resp_resume_id = (
            raw_resume_id if isinstance(raw_resume_id, str) and raw_resume_id else upload_id
        )
        raw_offset = parsed.get("offset", 0)
        if (
            not _is_strict_int(raw_offset)
            or raw_offset < 0
            or (total_size is not None and raw_offset > total_size)
        ):
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                f"invalid initial upload offset from server: {raw_offset!r}",
                op="file.put",
            )
        offset = raw_offset
        if "segment_size" not in parsed:
            seg_size = req_seg_size
        else:
            raw_srv_seg_size = parsed["segment_size"]
            if not _is_strict_int(raw_srv_seg_size) or raw_srv_seg_size <= 0:
                raise OpsletError(
                    ErrorCode.BAD_REQUEST,
                    f"invalid segment_size from server: {raw_srv_seg_size!r}",
                    op="file.put",
                )
            seg_size = raw_srv_seg_size
        if not seekable and seg_size > 16 * 1024 * 1024:
            seg_size = 16 * 1024 * 1024

        async def _abort_best_effort() -> None:
            if not upload_id or self._http is None or self._close_gen != close_gen:
                return
            try:
                await self._http_json_call(
                    "DELETE",
                    f"/v1/file/upload/{quote(upload_id, safe='')}",
                    None,
                    5.0,
                    "file.put",
                    close_gen=close_gen,
                )
            except Exception:
                pass

        if not seekable and offset > 0:
            await _abort_best_effort()
            raise OpsletError(
                ErrorCode.BAD_REQUEST,
                "non-seekable stream cannot resume from non-zero offset",
                op="file.put",
            )

        non_retryable_seg_err = False

        async def _invoke_progress_non_retryable(
            transferred: int, total: int | None
        ) -> None:
            nonlocal non_retryable_seg_err
            try:
                await _invoke_progress(on_progress, transferred, total)
            except BaseException:
                non_retryable_seg_err = True
                raise

        async def _upload_seg_retry(
            seg_off: int,
            seg_len: int,
            seg_sha: str | None,
            hash_with_stream: Callable[[ChaCha20Stream | None], Awaitable[str]] | None,
            make_iter: Callable[[], AsyncIterator[bytes]],
            *,
            allow_forward_resync: bool,
            max_total: int | None,
        ) -> int:
            nonlocal non_retryable_seg_err
            last_err: BaseException | None = None
            for attempt in range(3):
                if self._http is None or self._close_gen != close_gen:
                    raise OpsletError(
                        ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.put"
                    )
                if attempt > 0:
                    await asyncio.sleep(min(4.0, 0.5 * (1 << (attempt - 1))))
                self._require_client("file.put", close_gen=close_gen)
                non_retryable_seg_err = False
                try:
                    sc, p, rt = await self._put_http_segment(
                        upload_id,
                        seg_off,
                        seg_len,
                        seg_sha,
                        hash_with_stream,
                        make_iter,
                        eff_timeout,
                        close_gen=close_gen,
                    )
                except (OpsletError, httpx.HTTPError) as exc:
                    last_err = exc
                    if self._http is None or self._close_gen != close_gen:
                        if isinstance(exc, OpsletError) and exc.code == ErrorCode.INTERNAL_ERROR:
                            raise
                        raise OpsletError(
                            ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.put"
                        ) from exc
                    if non_retryable_seg_err:
                        raise
                    if isinstance(exc, OpsletError) and exc.code not in (
                        ErrorCode.TIMEOUT,
                        ErrorCode.CHECKSUM_MISMATCH,
                        ErrorCode.INTERNAL_ERROR,
                    ):
                        raise
                    if attempt + 1 >= 3:
                        raise
                    continue
                if sc == 200 and not p.get("err"):
                    raw_new_off = p.get("offset", seg_off + seg_len)
                    if not _is_strict_int(raw_new_off) or raw_new_off != seg_off + seg_len:
                        raise OpsletError(
                            ErrorCode.INTERNAL_ERROR,
                            f"unexpected upload offset: expected {seg_off + seg_len}, got {raw_new_off!r}",
                            op="file.put",
                        )
                    return raw_new_off
                if sc == 409 and _is_strict_int(p.get("offset")):
                    srv_off = p["offset"]
                    if srv_off == seg_off + seg_len:
                        return srv_off
                    if (
                        allow_forward_resync
                        and srv_off > seg_off
                        and (max_total is None or srv_off <= max_total)
                    ):
                        return srv_off
                    last_err = OpsletError(
                        ErrorCode.CONFLICT,
                        f"upload offset conflict: expected {seg_off}, server at {srv_off}",
                        op="file.put",
                    )
                    if attempt + 1 < 3:
                        continue
                    raise last_err
                err = p.get("err") or {}
                code = int(
                    err.get(
                        "code",
                        ErrorCode.CHECKSUM_MISMATCH
                        if sc == 422
                        else ErrorCode.UNAUTHORIZED
                        if sc == 401
                        else ErrorCode.INTERNAL_ERROR,
                    )
                )
                msg = str(err.get("msg", f"HTTP {sc}: {rt[:120]}"))
                oerr = OpsletError(code, msg, op="file.put")
                if sc in (408, 422, 429) or sc >= 500:
                    last_err = oerr
                    if attempt + 1 < 3:
                        continue
                raise oerr
            assert last_err is not None
            raise last_err

        final_size = 0
        try:
            if isinstance(local_src, (str, os.PathLike)):
                fp = await asyncio.to_thread(open, local_src, "rb")
                fp_lock = threading.Lock()
                try:
                    def _fstat_locked() -> os.stat_result:
                        with fp_lock:
                            return os.fstat(fp.fileno())

                    st0 = await asyncio.to_thread(_fstat_locked)
                    expected_size = total_size if total_size is not None else int(st0.st_size)
                    while offset < expected_size:
                        seg_len = min(seg_size, expected_size - offset)

                        def _hash_range(
                            enc: ChaCha20Stream | None = None,
                            s_off: int = offset,
                            s_len: int = seg_len,
                        ) -> str:
                            with fp_lock:
                                fp.seek(s_off)
                                h = hashlib.sha256()
                                rem = s_len
                                while rem > 0:
                                    b = fp.read(min(65536, rem))
                                    if not b:
                                        raise OpsletError(
                                            ErrorCode.CONFLICT,
                                            "local source file truncated during upload",
                                            op="file.put",
                                        )
                                    h.update(enc.update(b) if enc is not None else b)
                                    rem -= len(b)
                                return h.hexdigest()

                        seg_sha = (
                            None if self._encrypt else await asyncio.to_thread(_hash_range, None)
                        )

                        async def _hash_file_seg(
                            enc: ChaCha20Stream | None,
                            fn: Callable[[ChaCha20Stream | None], str] = _hash_range,
                        ) -> str:
                            nonlocal non_retryable_seg_err
                            try:
                                return await asyncio.to_thread(fn, enc)
                            except BaseException:
                                non_retryable_seg_err = True
                                raise

                        cur_start = offset

                        async def _file_seg_iter(
                            s_off: int = cur_start, s_len: int = seg_len
                        ) -> AsyncIterator[bytes]:
                            nonlocal non_retryable_seg_err

                            def _read_at(pos: int, n: int) -> bytes:
                                with fp_lock:
                                    fp.seek(pos)
                                    return fp.read(n)

                            rem = s_len
                            sent_local = 0
                            while rem > 0:
                                try:
                                    part = await asyncio.to_thread(
                                        _read_at, s_off + sent_local, min(65536, rem)
                                    )
                                except BaseException:
                                    non_retryable_seg_err = True
                                    raise
                                if not part:
                                    raise OpsletError(
                                        ErrorCode.CONFLICT,
                                        "local source file truncated during upload",
                                        op="file.put",
                                    )
                                rem -= len(part)
                                sent_local += len(part)
                                await _invoke_progress_non_retryable(
                                    s_off + sent_local, expected_size
                                )
                                yield part

                        offset = await _upload_seg_retry(
                            cur_start,
                            seg_len,
                            seg_sha,
                            _hash_file_seg if self._encrypt else None,
                            _file_seg_iter,
                            allow_forward_resync=True,
                            max_total=expected_size,
                        )
                    st_end = await asyncio.to_thread(_fstat_locked)
                    if int(st_end.st_size) != expected_size or (
                        mtime_ms > 0 and int(st_end.st_mtime_ns // 1_000_000) != mtime_ms
                    ):
                        raise OpsletError(
                            ErrorCode.CONFLICT,
                            "local source file modified during upload",
                            op="file.put",
                        )
                    final_size = expected_size
                    if expected_size == 0:
                        await _invoke_progress(on_progress, 0, 0)
                finally:
                    def _close_locked() -> None:
                        with fp_lock:
                            fp.close()

                    try:
                        await asyncio.to_thread(_close_locked)
                    except BaseException:
                        try:
                            with fp_lock:
                                fp.close()
                        except (OSError, RuntimeError):
                            pass
            elif isinstance(local_src, (bytes, bytearray)):
                raw = bytes(local_src)
                expected_size = len(raw)
                while offset < expected_size:
                    seg_len = min(seg_size, expected_size - offset)
                    seg_bytes = raw[offset : offset + seg_len]
                    seg_sha = None if self._encrypt else sha256_hex(seg_bytes)
                    cur_start = offset

                    async def _hash_bytes_seg(
                        enc: ChaCha20Stream | None, buf: bytes = seg_bytes
                    ) -> str:
                        def _compute() -> str:
                            h = hashlib.sha256()
                            for p in range(0, len(buf), 65536):
                                piece = buf[p : p + 65536]
                                h.update(enc.update(piece) if enc is not None else piece)
                            return h.hexdigest()

                        return await asyncio.to_thread(_compute)

                    async def _bytes_seg_iter(
                        buf: bytes = seg_bytes, s_off: int = cur_start
                    ) -> AsyncIterator[bytes]:
                        for p in range(0, len(buf), 65536):
                            piece = buf[p : p + 65536]
                            await _invoke_progress_non_retryable(
                                s_off + p + len(piece), expected_size
                            )
                            yield piece

                    offset = await _upload_seg_retry(
                        cur_start,
                        seg_len,
                        seg_sha,
                        _hash_bytes_seg if self._encrypt else None,
                        _bytes_seg_iter,
                        allow_forward_resync=True,
                        max_total=expected_size,
                    )
                final_size = expected_size
                if expected_size == 0:
                    await _invoke_progress(on_progress, 0, 0)
            else:
                buf = bytearray()

                async def _flush_stream_seg(seg_data: bytes) -> None:
                    nonlocal offset
                    seg_sha = None if self._encrypt else sha256_hex(seg_data)
                    cur_start = offset

                    async def _hash_mem_seg(
                        enc: ChaCha20Stream | None, data: bytes = seg_data
                    ) -> str:
                        def _compute() -> str:
                            h = hashlib.sha256()
                            for p in range(0, len(data), 65536):
                                piece = data[p : p + 65536]
                                h.update(enc.update(piece) if enc is not None else piece)
                            return h.hexdigest()

                        return await asyncio.to_thread(_compute)

                    async def _mem_iter(
                        data: bytes = seg_data, s_off: int = cur_start
                    ) -> AsyncIterator[bytes]:
                        for p in range(0, len(data), 65536):
                            piece = data[p : p + 65536]
                            await _invoke_progress_non_retryable(
                                s_off + p + len(piece), total_size
                            )
                            yield piece

                    offset = await _upload_seg_retry(
                        cur_start,
                        len(seg_data),
                        seg_sha,
                        _hash_mem_seg if self._encrypt else None,
                        _mem_iter,
                        allow_forward_resync=False,
                        max_total=total_size,
                    )

                if is_async_byte_source(local_src):
                    async for raw_part in local_src:  # type: ignore[union-attr]
                        if not raw_part:
                            continue
                        if not isinstance(raw_part, (bytes, bytearray, memoryview)):
                            raise OpsletError(ErrorCode.BAD_REQUEST, "async source must yield bytes")
                        buf.extend(raw_part)
                        while len(buf) >= seg_size:
                            piece = bytes(buf[:seg_size])
                            del buf[:seg_size]
                            await _flush_stream_seg(piece)
                else:
                    fp_obj: BinaryIO = local_src  # type: ignore[assignment]
                    while True:
                        part = await asyncio.to_thread(fp_obj.read, 65536)
                        if not part:
                            break
                        buf.extend(part)
                        while len(buf) >= seg_size:
                            piece = bytes(buf[:seg_size])
                            del buf[:seg_size]
                            await _flush_stream_seg(piece)
                if buf:
                    await _flush_stream_seg(bytes(buf))
                elif offset == 0:
                    await _invoke_progress(on_progress, 0, 0)
                final_size = offset

            commit_body: dict[str, Any] = {"size": final_size}
            if mtime_ms > 0:
                commit_body["mtime_ms"] = mtime_ms
            cst, cparsed, craw = await self._http_json_call(
                "POST",
                f"/v1/file/upload/{quote(upload_id, safe='')}/commit",
                commit_body,
                eff_timeout,
                "file.put",
                close_gen=close_gen,
            )
            if cst != 200 or cparsed.get("err"):
                err = cparsed.get("err") or {}
                raise OpsletError(
                    int(err.get("code", ErrorCode.INTERNAL_ERROR)),
                    str(err.get("msg", f"HTTP {cst}: {craw[:120]}")),
                    op="file.put",
                )
            raw_commit_size = cparsed.get("size")
            commit_size = (
                raw_commit_size
                if _is_strict_int(raw_commit_size) and raw_commit_size >= 0
                else final_size
            )
            return FileTransferResult(size=commit_size, resume_id=resp_resume_id)
        except BaseException as exc:
            if not resume_id or (isinstance(exc, OpsletError) and exc.code == ErrorCode.CONFLICT):
                await _abort_best_effort()
            raise

    async def _fetch_http_get_once(
        self,
        url: str,
        raw_query: str,
        writer: AtomicFileWriter,
        *,
        range_header: str | None,
        progress_base: int,
        progress_total: int | None,
        eff_timeout: float,
        on_progress: ProgressCallback | None,
        expected_offset: int | None = None,
        expected_total: int | None = None,
        expected_mtime_ms: int | None = None,
        close_gen: int | None = None,
        non_retryable_flag: list[bool] | None = None,
    ) -> tuple[int, int, int | None, int | None]:
        expected_status = 206 if range_header is not None else 200
        eff_close_gen = self._close_gen if close_gen is None else close_gen
        for attempt in range(2):
            client = self._require_client("file.get", close_gen=eff_close_gen)
            auth_hdrs, req_nonce = self._sign_http_headers(
                "GET", "/v1/file", raw_query, EMPTY_SHA256_HEX
            )
            req_headers = dict(auth_hdrs)
            if range_header is not None:
                req_headers["Range"] = range_header
            retry_skew = False
            local_or_callback_err = False
            try:
                async with client.stream(
                    "GET", url, headers=req_headers, timeout=eff_timeout
                ) as resp:
                    if resp.status_code != expected_status:
                        err_chunks: list[bytes] = []
                        err_len = 0
                        err_truncated = False
                        async for chunk in resp.aiter_bytes(chunk_size=4096):
                            if not chunk:
                                continue
                            take = min(len(chunk), _MAX_ERR_BODY_BYTES - err_len)
                            if take > 0:
                                err_chunks.append(chunk[:take])
                                err_len += take
                            if err_len >= _MAX_ERR_BODY_BYTES and len(chunk) > take:
                                err_truncated = True
                                break
                        if err_truncated:
                            raise OpsletError(
                                ErrorCode.INTERNAL_ERROR,
                                f"GET /v1/file error response exceeds max size (HTTP {resp.status_code})",
                                op="file.get",
                            )
                        raw_err = b"".join(err_chunks)
                        sig_ok, calibrated, _, resp_nonce = self._verify_http_response(
                            resp,
                            "GET",
                            "/v1/file",
                            raw_query,
                            req_nonce,
                            body_sha256_hex=sha256_hex(raw_err),
                        )
                        if resp.status_code == 401 and sig_ok and calibrated and attempt == 0:
                            retry_skew = True
                        else:
                            if resp.status_code == 401:
                                raise OpsletError(
                                    ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="file.get"
                                )
                            if not sig_ok:
                                raise OpsletError(
                                    ErrorCode.UNAUTHORIZED,
                                    "invalid GET /v1/file response signature",
                                    op="file.get",
                                )
                            if resp.status_code == 413 and range_header is None:
                                return 413, 0, None, None
                            if range_header is not None and resp.status_code == 416:
                                raise OpsletError(
                                    ErrorCode.BAD_REQUEST,
                                    "range not satisfiable",
                                    op="file.get",
                                )
                            plain_err = self._decrypt_resp_body(req_nonce, resp_nonce, raw_err)
                            try:
                                body = json.loads(plain_err.decode("utf-8"))
                                err = body.get("err") or {}
                                raise OpsletError(
                                    int(
                                        err.get(
                                            "code",
                                            ErrorCode.UNAUTHORIZED
                                            if resp.status_code == 401
                                            else ErrorCode.INTERNAL_ERROR,
                                        )
                                    ),
                                    str(err.get("msg", f"HTTP {resp.status_code}")),
                                    op="file.get",
                                )
                            except OpsletError:
                                raise
                            except Exception as exc:
                                if resp.status_code == 401:
                                    raise OpsletError(
                                        ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="file.get"
                                    ) from exc
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    f"GET /v1/file HTTP {resp.status_code}",
                                    op="file.get",
                                ) from exc

                    if not retry_skew:
                        sig_ok, _, signed_sha, resp_nonce = self._verify_http_response(
                            resp,
                            "GET",
                            "/v1/file",
                            raw_query,
                            req_nonce,
                            body_sha256_hex=None,
                        )
                        if not sig_ok:
                            raise OpsletError(
                                ErrorCode.UNAUTHORIZED,
                                "invalid GET /v1/file response signature",
                                op="file.get",
                            )
                        dec_stream: ChaCha20Stream | None = None
                        if self._encrypt:
                            if not resp_nonce:
                                raise OpsletError(
                                    ErrorCode.UNAUTHORIZED,
                                    "missing X-Opslet-Nonce in encrypted response",
                                    op="file.get",
                                )
                            dk, dn = derive_http_resp_key(
                                self._get_token(), "", req_nonce, resp_nonce
                            )
                            dec_stream = ChaCha20Stream(dk, dn, 0)
                        cl = resp.headers.get("Content-Length")
                        expected_len = int(cl) if cl and cl.isascii() and cl.isdigit() else None
                        total_size = expected_len
                        expected_range_len: int | None = None
                        if range_header is not None:
                            cr = resp.headers.get("Content-Range") or ""
                            m = re.match(
                                r"^bytes\s+(\d+)-(\d+)/(\d+)$", cr.strip(), re.IGNORECASE
                            )
                            if not m:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    "invalid Content-Range in HTTP 206 response",
                                    op="file.get",
                                )
                            cr_start = int(m.group(1))
                            cr_end = int(m.group(2))
                            cr_total = int(m.group(3))
                            if cr_end < cr_start or cr_end >= cr_total:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    "invalid Content-Range bounds in HTTP 206 response",
                                    op="file.get",
                                )
                            if expected_offset is not None and cr_start != expected_offset:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    f"unexpected Content-Range start: expected {expected_offset}, got {cr_start}",
                                    op="file.get",
                                )
                            expected_range_len = cr_end - cr_start + 1
                            if expected_len is not None and expected_len != expected_range_len:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR,
                                    "Content-Length does not match Content-Range",
                                    op="file.get",
                                )
                            total_size = cr_total
                        if (
                            expected_total is not None
                            and total_size is not None
                            and total_size != expected_total
                        ):
                            raise OpsletError(
                                ErrorCode.CONFLICT,
                                "remote file size changed during ranged download",
                                op="file.get",
                            )

                        mtime_hdr = resp.headers.get("X-File-Mtime") or ""
                        file_mtime_ms = (
                            int(mtime_hdr.strip())
                            if mtime_hdr.strip().isascii() and mtime_hdr.strip().isdigit()
                            else None
                        )
                        if (
                            expected_mtime_ms is not None
                            and file_mtime_ms is not None
                            and file_mtime_ms != expected_mtime_ms
                        ):
                            raise OpsletError(
                                ErrorCode.CONFLICT,
                                "remote file modified during ranged download",
                                op="file.get",
                            )
                        expected_chunk_sha = signed_sha

                        max_expected_len = (
                            expected_len if expected_len is not None else expected_range_len
                        )
                        body_hash = hashlib.sha256() if expected_chunk_sha else None
                        received = 0
                        try:
                            async for chunk in resp.aiter_bytes(chunk_size=65536):
                                if chunk:
                                    if (
                                        max_expected_len is not None
                                        and received + len(chunk) > max_expected_len
                                    ):
                                        raise OpsletError(
                                            ErrorCode.CHECKSUM_MISMATCH,
                                            f"HTTP download exceeded expected length: expected {max_expected_len} bytes",
                                            op="file.get",
                                        )
                                    if body_hash is not None:
                                        body_hash.update(chunk)
                                    out_chunk = (
                                        dec_stream.update(chunk)
                                        if dec_stream is not None
                                        else chunk
                                    )
                                    try:
                                        await asyncio.to_thread(writer.write, out_chunk)
                                    except BaseException:
                                        local_or_callback_err = True
                                        if non_retryable_flag is not None:
                                            non_retryable_flag[0] = True
                                        raise
                                    received += len(chunk)
                                    try:
                                        await _invoke_progress(
                                            on_progress,
                                            progress_base + received,
                                            progress_total if progress_total is not None else total_size,
                                        )
                                    except BaseException:
                                        local_or_callback_err = True
                                        if non_retryable_flag is not None:
                                            non_retryable_flag[0] = True
                                        raise
                        except httpx.TimeoutException as exc:
                            if local_or_callback_err:
                                raise
                            raise OpsletError(
                                ErrorCode.TIMEOUT, "GET /v1/file timed out", op="file.get"
                            ) from exc
                        except httpx.RemoteProtocolError as exc:
                            if local_or_callback_err:
                                raise
                            if self._http is not client or client.is_closed:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                                ) from exc
                            raise OpsletError(
                                ErrorCode.CHECKSUM_MISMATCH,
                                f"truncated HTTP download: {exc}",
                                op="file.get",
                            ) from exc
                        if expected_len is not None and received != expected_len:
                            if self._http is not client or client.is_closed:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                                )
                            raise OpsletError(
                                ErrorCode.CHECKSUM_MISMATCH,
                                f"truncated HTTP download: expected {expected_len} bytes, got {received}",
                                op="file.get",
                            )
                        if expected_range_len is not None and received != expected_range_len:
                            if self._http is not client or client.is_closed:
                                raise OpsletError(
                                    ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                                )
                            raise OpsletError(
                                ErrorCode.CHECKSUM_MISMATCH,
                                f"ranged HTTP download length mismatch: expected {expected_range_len} bytes, got {received}",
                                op="file.get",
                            )
                        if body_hash is not None and expected_chunk_sha:
                            if not hmac.compare_digest(body_hash.hexdigest(), expected_chunk_sha):
                                raise OpsletError(
                                    ErrorCode.CHECKSUM_MISMATCH,
                                    "GET /v1/file chunk SHA-256 mismatch",
                                    op="file.get",
                                )
                        return resp.status_code, received, total_size, file_mtime_ms
            except httpx.TimeoutException as exc:
                if local_or_callback_err:
                    raise
                raise OpsletError(
                    ErrorCode.TIMEOUT, "GET /v1/file timed out", op="file.get"
                ) from exc
            except (RuntimeError, httpx.HTTPError) as exc:
                if local_or_callback_err:
                    raise
                if self._http is not client or client.is_closed:
                    raise OpsletError(
                        ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                    ) from exc
                raise
            if retry_skew:
                continue
        raise OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op="file.get")

    async def get_file(
        self,
        remote_path: str,
        local_dst: FileTarget,
        *,
        timeout_sec: float,
        on_progress: ProgressCallback | None,
        range_header: str | None = None,
    ) -> FileTransferResult:
        close_gen = self._close_gen
        raw_query = f"path={quote(remote_path, safe='')}"
        full_path = f"{self._http_base_path}/v1/file" if self._http_base_path else "/v1/file"
        url = f"{full_path}?{raw_query}"
        eff_timeout = timeout_sec
        writer = AtomicFileWriter(local_dst, deferred=True)
        range_chunk_bytes = 16 * 1024 * 1024

        try:
            status, got_bytes, total_size, _ = await self._fetch_http_get_once(
                url,
                raw_query,
                writer,
                range_header=range_header,
                progress_base=0,
                progress_total=None,
                eff_timeout=eff_timeout,
                on_progress=on_progress,
                close_gen=close_gen,
            )
            if status != 413:
                if got_bytes == 0:
                    await _invoke_progress(on_progress, 0, total_size or 0)
                return await asyncio.to_thread(writer.commit)

            offset = 0
            total_file_size: int | None = None
            expected_mtime_ms: int | None = None
            max_attempts = 3 if writer.is_seekable else 1
            while total_file_size is None or offset < total_file_size:
                req_end = (
                    min(offset + range_chunk_bytes - 1, total_file_size - 1)
                    if total_file_size is not None
                    else offset + range_chunk_bytes - 1
                )
                rng_hdr = f"bytes={offset}-{req_end}"
                got_len = 0
                got_total: int | None = None
                got_mtime: int | None = None
                for attempt in range(max_attempts):
                    if self._http is None or self._close_gen != close_gen:
                        raise OpsletError(
                            ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                        )
                    if attempt > 0:
                        await asyncio.sleep(min(4.0, 0.5 * (1 << (attempt - 1))))
                        self._require_client("file.get", close_gen=close_gen)
                        if writer.is_seekable:
                            await asyncio.to_thread(writer.truncate_and_seek, offset)
                    else:
                        self._require_client("file.get", close_gen=close_gen)
                    non_retryable_get = [False]
                    try:
                        _, got_len, got_total, got_mtime = await self._fetch_http_get_once(
                            url,
                            raw_query,
                            writer,
                            range_header=rng_hdr,
                            progress_base=offset,
                            progress_total=total_file_size,
                            eff_timeout=eff_timeout,
                            on_progress=on_progress,
                            expected_offset=offset,
                            expected_total=total_file_size,
                            expected_mtime_ms=expected_mtime_ms,
                            close_gen=close_gen,
                            non_retryable_flag=non_retryable_get,
                        )
                        break
                    except (OpsletError, httpx.HTTPError) as exc:
                        if self._http is None or self._close_gen != close_gen:
                            if isinstance(exc, OpsletError) and exc.code == ErrorCode.INTERNAL_ERROR:
                                raise
                            raise OpsletError(
                                ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op="file.get"
                            ) from exc
                        if (
                            non_retryable_get[0]
                            or writer.is_closed
                            or attempt + 1 >= max_attempts
                            or (
                                isinstance(exc, OpsletError)
                                and exc.code
                                not in (
                                    ErrorCode.TIMEOUT,
                                    ErrorCode.CHECKSUM_MISMATCH,
                                    ErrorCode.INTERNAL_ERROR,
                                )
                            )
                        ):
                            raise
                if total_file_size is None:
                    total_file_size = got_total
                elif got_total is not None and got_total != total_file_size:
                    raise OpsletError(
                        ErrorCode.CONFLICT,
                        "remote file size changed during ranged download",
                        op="file.get",
                    )
                if got_mtime is not None:
                    if expected_mtime_ms is None:
                        expected_mtime_ms = got_mtime
                    elif got_mtime != expected_mtime_ms:
                        raise OpsletError(
                            ErrorCode.CONFLICT,
                            "remote file modified during ranged download",
                            op="file.get",
                        )
                offset += got_len
                if got_len == 0:
                    if total_file_size is not None and offset < total_file_size:
                        raise OpsletError(
                            ErrorCode.CHECKSUM_MISMATCH,
                            f"ranged HTTP download stalled at {offset}/{total_file_size}",
                            op="file.get",
                        )
                    break
            return await asyncio.to_thread(writer.commit)
        except BaseException:
            writer.abort()
            raise
