# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import struct
import threading
import time
from pathlib import Path
from typing import Any
import httpx
import pytest
from opslet_sdk import (
    DirectClient,
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    StreamKind,
)
from opslet_sdk._mux import _StreamMux
from opslet_sdk._task import RemoteTask
from opslet_sdk.protocol import FLAG_EOF
from opslet_sdk.xfer import (
    AtomicFileWriter,
    SlidingWindowSender,
    StreamFileReceiver,
    _get_file_via_stream,
    _put_file_via_stream,
)
from opslet_sdk.sec import (
    EMPTY_SHA256_HEX,
    HttpReqContext,
    HttpVerifyStatus,
    RecType,
    SEC_OVERHEAD,
    SEC_VER_ALG,
    SecSession,
    build_http_resp_headers,
    sha256_hex,
    verify_http_req,
    wall_ms,
)
from _resilience_helpers import TOKEN


async def test_http_download_truncation_and_sha_mismatch_clean_tmp(tmp_path: Path) -> None:
    # Raw TCP server simulating premature EOF and mismatched X-File-Sha256
    mode = {"kind": "truncate"}

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("latin-1").split("\r\n")
            req_line = lines[0].split(" ")
            method = req_line[0]
            uri = req_line[1]
            path, _, raw_query = uri.partition("?")
            req_hdrs: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    req_hdrs[k.strip().lower()] = v.strip()
            req_ctx = HttpReqContext(
                method=method,
                path=path,
                raw_query=raw_query,
                node_id="",
                req_nonce=req_hdrs.get("x-opslet-nonce", "0" * 32),
                req_content_sha256=req_hdrs.get("x-opslet-content-sha256", EMPTY_SHA256_HEX),
                req_ts=wall_ms(),
                sk=TOKEN,
            )
            if mode["kind"] == "truncate":
                # Advertise Content-Length: 1024, send only 100 bytes, then drop TCP
                sig_hdrs = build_http_resp_headers(req_ctx, 200, sha256_hex(b"X" * 1024))
                sig_raw = "".join(f"{k}: {v}\r\n" for k, v in sig_hdrs.items()).encode("ascii")
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    + sig_raw
                    + b"Content-Type: application/octet-stream\r\n"
                    + b"Content-Length: 1024\r\n"
                    + b"Connection: close\r\n\r\n"
                    + (b"X" * 100)
                )
                await writer.drain()
            else:
                body = b"hello-corrupted"
                sig_hdrs = build_http_resp_headers(req_ctx, 200, "0" * 64)
                sig_raw = "".join(f"{k}: {v}\r\n" for k, v in sig_hdrs.items()).encode("ascii")
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    + sig_raw
                    + b"Content-Type: application/octet-stream\r\n"
                    + b"X-File-Sha256: " + (b"0" * 64) + b"\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = int(srv.sockets[0].getsockname()[1])
    try:
        async with DirectClient(f"http://127.0.0.1:{port}", TOKEN, transport="http") as client:
            dst1 = tmp_path / "trunc.bin"
            with pytest.raises(OpsletError) as ei1:
                await client.get_file("/tmp/a.bin", dst1)
            assert ei1.value.code == ErrorCode.CHECKSUM_MISMATCH
            assert not dst1.exists()
            assert list(tmp_path.glob("*.tmp")) == []

            mode["kind"] = "bad_sha"
            dst2 = tmp_path / "badsha.bin"
            with pytest.raises(OpsletError) as ei2:
                await client.get_file("/tmp/b.bin", dst2)
            assert ei2.value.code == ErrorCode.CHECKSUM_MISMATCH
            assert not dst2.exists()
            assert list(tmp_path.glob("*.tmp")) == []
    finally:
        srv.close()
        await srv.wait_closed()


async def test_direct_client_rpc_send_shares_timeout_deadline_and_releases_lock() -> None:
    client = DirectClient("ws://127.0.0.1:1/v1/ws", TOKEN, transport="ws", timeout=0.5)
    client._active_transport = "ws"
    loop = asyncio.get_running_loop()

    # 1. Hung _ws_send_text times out cleanly and cleans _pending_rpcs
    original_send = client._ws_send_text
    send_cancelled = False

    async def _hung_send_text(_text: str) -> None:
        nonlocal send_cancelled
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            send_cancelled = True
            raise

    client._ws_send_text = _hung_send_text  # type: ignore[method-assign]
    t0 = loop.time()
    with pytest.raises(OpsletError) as ei:
        await client.rpc("sys.ping", {}, timeout=0.08)
    elapsed = loop.time() - t0
    assert ei.value.code == ErrorCode.TIMEOUT
    assert ei.value.op == "sys.ping"
    assert elapsed < 0.4
    assert send_cancelled is True
    assert len(client._pending_rpcs) == 0

    # 2. Slow _ws_send_text + no reply shares the single deadline budget
    async def _slow_send_text(_text: str) -> None:
        await asyncio.sleep(0.08)

    client._ws_send_text = _slow_send_text  # type: ignore[method-assign]
    t1 = loop.time()
    with pytest.raises(OpsletError) as ei_slow:
        await client.rpc("sys.info", {}, timeout=0.14)
    elapsed_slow = loop.time() - t1
    assert ei_slow.value.code == ErrorCode.TIMEOUT
    assert ei_slow.value.op == "sys.info"
    assert 0.12 <= elapsed_slow < 0.21
    assert len(client._pending_rpcs) == 0

    # 3. Real _ws_send_text with hung ws.send releases _ws_send_lock for concurrent/subsequent RPCs
    client._ws_send_text = original_send  # type: ignore[method-assign]
    c_sec = SecSession(is_agent=False, encrypt=False)
    a_sec = SecSession(is_agent=True, encrypt=False)
    init_pkt = c_sec.build_init(TOKEN, "ws-dir:c2a", "")
    hs_res = a_sec.handle_init(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init_pkt)
    assert hs_res is not None
    assert c_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs_res[0]) is True

    class _SwitchableWs:
        def __init__(self) -> None:
            self.hang = True
            self.entered = asyncio.Event()

        async def send(self, pkt: bytes) -> None:
            self.entered.set()
            if self.hang:
                await asyncio.Future()
            status, _rtype, payload, _sid = a_sec.unwrap_data("ws-dir:c2a", pkt)
            assert status == "ok"
            req = Envelope.from_json(payload.decode("utf-8"))
            await client._mux.handle_envelope(
                Envelope.resp_ok(req.id, req.op, {"pong": True})
            )

        async def close(self) -> None:
            return None

    fake_ws = _SwitchableWs()
    client._ws = fake_ws
    client._ws_sec = c_sec

    # RPC A holds _ws_send_lock inside ws.send; RPC B waits on _ws_send_lock with shorter timeout
    rpc_a = asyncio.create_task(client.rpc("sys.ping", {}, timeout=0.16))
    await asyncio.wait_for(fake_ws.entered.wait(), timeout=1.0)

    t2 = loop.time()
    with pytest.raises(OpsletError) as ei_b:
        await client.rpc("sys.info", {}, timeout=0.06)
    assert ei_b.value.code == ErrorCode.TIMEOUT
    assert ei_b.value.op == "sys.info"
    assert (loop.time() - t2) < 0.14

    with pytest.raises(OpsletError) as ei_a:
        await rpc_a
    assert ei_a.value.code == ErrorCode.TIMEOUT
    assert ei_a.value.op == "sys.ping"
    assert len(client._pending_rpcs) == 0
    assert not client._ws_send_lock.locked()

    # Subsequent RPC succeeds cleanly once transport recovers
    fake_ws.hang = False
    ok = await client.rpc("sys.ping", {}, timeout=0.5)
    assert ok == {"pong": True}
    assert len(client._pending_rpcs) == 0

    # 4. HTTP path also enforces total timeout and non-positive timeout guard
    http_client = DirectClient("http://127.0.0.1:1", TOKEN, transport="http", timeout=0.5)
    http_client._active_transport = "http"

    async def _hung_signed_request(*_args: Any, **_kwargs: Any) -> httpx.Response:
        await asyncio.Future()
        raise AssertionError("unreachable")

    http_client._http_transport.signed_request = _hung_signed_request  # type: ignore[method-assign]
    with pytest.raises(OpsletError) as ei_http:
        await http_client.rpc("sys.ping", {}, timeout=0.08)
    assert ei_http.value.code == ErrorCode.TIMEOUT
    assert ei_http.value.op == "sys.ping"

    with pytest.raises(OpsletError) as ei_http_zero:
        await http_client.rpc("sys.ping", {}, timeout=0.0)
    assert ei_http_zero.value.code == ErrorCode.TIMEOUT

    await client.close()
    await http_client.close()


async def test_direct_client_close_inside_ws_on_stdout_callback_completes_cleanly() -> None:
    client = DirectClient("ws://127.0.0.1:1/v1/ws", TOKEN, transport="ws", timeout=1.0)
    c_sec = SecSession(is_agent=False, encrypt=False)
    a_sec = SecSession(is_agent=True, encrypt=False)
    init_pkt = c_sec.build_init(TOKEN, "ws-dir:c2a", "")
    hs_res = a_sec.handle_init(
        TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init_pkt, activate_if_idle=True
    )
    assert hs_res is not None
    assert c_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs_res[0]) is True

    pkt1, _ = a_sec.wrap_data(
        RecType.DATA_FRAME,
        "ws-dir:a2c",
        Frame(stream_id=7, kind=StreamKind.STDOUT, seq=1, flags=0, payload=b"chunk-1").encode(),
    )
    pkt2, _ = a_sec.wrap_data(
        RecType.DATA_FRAME,
        "ws-dir:a2c",
        Frame(stream_id=7, kind=StreamKind.STDOUT, seq=2, flags=0, payload=b"chunk-2").encode(),
    )

    ws_closed = False
    http_closed = False
    close_returned = False
    seen_chunks: list[bytes] = []

    class _FakeWs:
        def __init__(self, messages: list[bytes]) -> None:
            self._messages = list(messages)

        def __aiter__(self) -> _FakeWs:
            return self

        async def __anext__(self) -> bytes:
            if not self._messages:
                raise StopAsyncIteration
            await asyncio.sleep(0)
            return self._messages.pop(0)

        async def close(self, code: int = 1000) -> None:
            nonlocal ws_closed
            ws_closed = True
            await asyncio.sleep(0)

    orig_http_close = client._http_transport.close

    async def _tracked_http_close() -> None:
        nonlocal http_closed
        # Yield so any pending self-cancellation on the reader task would raise CancelledError here
        await asyncio.sleep(0)
        await orig_http_close()
        http_closed = True

    client._http_transport.close = _tracked_http_close  # type: ignore[method-assign]

    async def _on_stdout(chunk: bytes) -> None:
        nonlocal close_returned
        seen_chunks.append(chunk)
        await client.close()
        close_returned = True

    task = RemoteTask(
        task_id="t-close-in-cb",
        stream_id=7,
        rpc_fn=client.rpc,
        on_stdout=_on_stdout,
    )
    client._mux.stream_tasks[7] = task

    fake_ws = _FakeWs([pkt1, pkt2])
    client._ws = fake_ws
    client._ws_sec = c_sec
    client._active_transport = "ws"
    reader = asyncio.create_task(client._ws_read_loop(fake_ws, c_sec))
    client._ws_reader = reader

    await asyncio.wait_for(reader, timeout=2.0)

    assert seen_chunks == [b"chunk-1"]
    assert close_returned is True
    assert ws_closed is True
    assert http_closed is True
    assert client._ws is None
    assert client._ws_reader is None
    assert client._active_transport is None

    # External close() outside _ws_reader must still cancel and await the reader task cleanly.
    reader_cancelled = False

    class _BlockingWs:
        def __aiter__(self) -> _BlockingWs:
            return self

        async def __anext__(self) -> bytes:
            nonlocal reader_cancelled
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                reader_cancelled = True
                raise
            raise StopAsyncIteration

        async def close(self, code: int = 1000) -> None:
            return None

    http_closed = False
    blocking_ws = _BlockingWs()
    client._ws = blocking_ws
    client._ws_sec = c_sec
    client._active_transport = "ws"
    ext_reader = asyncio.create_task(client._ws_read_loop(blocking_ws, c_sec))
    client._ws_reader = ext_reader
    await asyncio.sleep(0)

    await client.close()
    assert reader_cancelled is True
    assert ext_reader.done()
    assert http_closed is True


async def test_direct_client_ws_handshake_error_classification_and_auto_http_fallback() -> None:
    ws_mode = "hang"
    http_rpc_calls = 0

    def _ws_frame(opcode: int, payload: bytes) -> bytes:
        n = len(payload)
        if n < 126:
            hdr = bytes([0x80 | opcode, n])
        elif n < 65536:
            hdr = struct.pack("!BBH", 0x80 | opcode, 126, n)
        else:
            hdr = struct.pack("!BBQ", 0x80 | opcode, 127, n)
        return hdr + payload

    async def _read_client_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
        b1, b2 = await reader.readexactly(2)
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", await reader.readexactly(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", await reader.readexactly(8))
        mask_key = await reader.readexactly(4) if masked else b""
        data = bytearray(await reader.readexactly(length))
        if masked:
            for i in range(length):
                data[i] ^= mask_key[i & 3]
        return opcode, bytes(data)

    async def _handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal http_rpc_calls
        try:
            raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            lines = raw_hdr.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if method == "POST" and path == "/v1/rpc":
                http_rpc_calls += 1
                cl = int(headers.get("content-length", "0"))
                body = await reader.readexactly(cl) if cl > 0 else b""
                st, ctx = verify_http_req(
                    TOKEN,
                    "POST",
                    "/v1/rpc",
                    "",
                    "",
                    headers.get("authorization"),
                    headers.get("x-opslet-ts"),
                    headers.get("x-opslet-nonce"),
                    headers.get("x-opslet-content-sha256"),
                    actual_body_sha256_hex=sha256_hex(body),
                )
                if st != HttpVerifyStatus.OK or ctx is None:
                    writer.write(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized"
                    )
                    await writer.drain()
                    return
                env = Envelope.from_json(body.decode("utf-8"))
                resp_bytes = Envelope.resp_ok(
                    env.id, env.op, {"pong": "http-fallback"}
                ).to_json().encode("utf-8")
                resp_hdrs = build_http_resp_headers(ctx, 200, sha256_hex(resp_bytes))
                hdr_lines = [
                    "HTTP/1.1 200 OK",
                    "Content-Type: application/json",
                    f"Content-Length: {len(resp_bytes)}",
                    "Connection: close",
                ] + [f"{k}: {v}" for k, v in resp_hdrs.items()]
                writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + resp_bytes)
                await writer.drain()
                return

            if method == "GET" and path == "/v1/ws":
                if ws_mode.startswith("http_"):
                    code = int(ws_mode[len("http_") :])
                    writer.write(
                        f"HTTP/1.1 {code} Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode(
                            "latin-1"
                        )
                    )
                    await writer.drain()
                    return

                ws_key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1(
                        (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
                    ).digest()
                ).decode("ascii")
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("latin-1")
                )
                await writer.drain()

                _op, init_pkt = await asyncio.wait_for(_read_client_ws_frame(reader), timeout=2.0)
                if ws_mode == "hang":
                    await asyncio.sleep(5.0)
                    return
                if ws_mode == "drop_1006":
                    writer.transport.abort()
                    return
                if ws_mode in ("close_1000", "close_1011", "close_4401"):
                    code = int(ws_mode.split("_")[1])
                    writer.write(_ws_frame(0x8, struct.pack("!H", code)))
                    await writer.drain()
                    return
                if ws_mode == "text_frame":
                    writer.write(_ws_frame(0x1, b"not-binary"))
                    await writer.drain()
                    await asyncio.sleep(0.2)
                    return
                if ws_mode in ("bad_mac", "bad_mac_encrypt"):
                    encrypt = ws_mode == "bad_mac_encrypt"
                    agent_sec = SecSession(is_agent=True, encrypt=encrypt)
                    hs = agent_sec.handle_init(
                        TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init_pkt, activate_if_idle=True
                    )
                    assert hs is not None
                    tampered = bytearray(hs[0])
                    tampered[-1] ^= 0xFF
                    writer.write(_ws_frame(0x2, bytes(tampered)))
                    await writer.drain()
                    await asyncio.sleep(0.2)
                    return
                if ws_mode == "ver_mismatch":
                    fake_resp = bytearray(SEC_OVERHEAD + 32)
                    fake_resp[0] = 0x4F
                    fake_resp[1] = 0x53
                    fake_resp[2] = SEC_VER_ALG
                    fake_resp[3] = int(RecType.AUTH_RESP)
                    struct.pack_into(">Q", fake_resp, 4, 1)
                    writer.write(_ws_frame(0x2, bytes(fake_resp)))
                    await writer.drain()
                    await asyncio.sleep(0.2)
                    return

            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(_handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1. Post-upgrade non-auth failures: ws returns TIMEOUT / INTERNAL_ERROR, auto falls back to HTTP.
        for mode, expected_code in (
            ("hang", ErrorCode.TIMEOUT),
            ("drop_1006", ErrorCode.INTERNAL_ERROR),
            ("close_1000", ErrorCode.INTERNAL_ERROR),
            ("close_1011", ErrorCode.INTERNAL_ERROR),
        ):
            ws_mode = mode
            ws_client = DirectClient(base_url, TOKEN, transport="ws", timeout=0.12)
            try:
                with pytest.raises(OpsletError) as ei:
                    await ws_client.connect()
                assert ei.value.code == expected_code, f"mode={mode} expected {expected_code}"
            finally:
                await ws_client.close()

            http_rpc_calls = 0
            auto_client = DirectClient(base_url, TOKEN, transport="auto", timeout=0.15)
            try:
                res = await auto_client.ping()
                assert res == {"pong": "http-fallback"}
                assert auto_client.active_transport == "http"
                assert http_rpc_calls == 1
            finally:
                await auto_client.close()

        # 2. Pre-upgrade HTTP non-auth errors (403/404/500/502/503): not UNAUTHORIZED in ws, fallback in auto.
        for status in (403, 404, 500, 502, 503):
            ws_mode = f"http_{status}"
            ws_client = DirectClient(base_url, TOKEN, transport="ws", timeout=0.5)
            try:
                with pytest.raises(Exception) as ei_pre:
                    await ws_client.connect()
                assert not (
                    isinstance(ei_pre.value, OpsletError)
                    and ei_pre.value.code == ErrorCode.UNAUTHORIZED
                )
            finally:
                await ws_client.close()

            http_rpc_calls = 0
            auto_client = DirectClient(base_url, TOKEN, transport="auto", timeout=0.5)
            try:
                res = await auto_client.ping()
                assert res == {"pong": "http-fallback"}
                assert auto_client.active_transport == "http"
                assert http_rpc_calls == 1
            finally:
                await auto_client.close()

        # 3. Pre-upgrade HTTP 401: UNAUTHORIZED in transport=ws; falls back to signed HTTP in auto.
        ws_mode = "http_401"
        ws_401 = DirectClient(base_url, TOKEN, transport="ws", timeout=0.5)
        try:
            with pytest.raises(OpsletError) as ei_401:
                await ws_401.connect()
            assert ei_401.value.code == ErrorCode.UNAUTHORIZED
        finally:
            await ws_401.close()

        http_rpc_calls = 0
        auto_401 = DirectClient(base_url, TOKEN, transport="auto", timeout=0.5)
        try:
            res = await auto_401.ping()
            assert res == {"pong": "http-fallback"}
            assert auto_401.active_transport == "http"
            assert http_rpc_calls == 1
        finally:
            await auto_401.close()

        # 4. Explicit WS auth failures (4401, tampered MAC/tag, encrypt mismatch, non-binary frame):
        #    must raise UNAUTHORIZED in BOTH ws and auto without falling back to HTTP.
        for mode, encrypt in (
            ("close_4401", False),
            ("bad_mac", False),
            ("bad_mac_encrypt", True),
            ("ver_mismatch", True),
            ("text_frame", False),
        ):
            ws_mode = mode
            for transport in ("ws", "auto"):
                http_rpc_calls = 0
                client = DirectClient(
                    base_url,
                    TOKEN,
                    transport=transport,  # type: ignore[arg-type]
                    encrypt=encrypt,
                    timeout=0.5,
                )
                try:
                    with pytest.raises(OpsletError) as ei_auth:
                        await client.ping()
                    assert ei_auth.value.code == ErrorCode.UNAUTHORIZED
                    assert http_rpc_calls == 0
                finally:
                    await client.close()

        # 5. Direct _ws_handshake unit checks: send I/O error, send timeout, send 4401, recv I/O error, <=0 timeout.
        unit_client = DirectClient(base_url, TOKEN, transport="ws", timeout=0.1)
        try:
            class _FailSendWs:
                async def send(self, _data: bytes) -> None:
                    raise OSError("broken pipe")

                async def recv(self) -> bytes:
                    raise AssertionError("unreachable")

            with pytest.raises(OpsletError) as ei_send:
                await unit_client._ws_handshake(_FailSendWs())
            assert ei_send.value.code == ErrorCode.INTERNAL_ERROR

            class _HangSendWs:
                async def send(self, _data: bytes) -> None:
                    await asyncio.Future()

                async def recv(self) -> bytes:
                    raise AssertionError("unreachable")

            with pytest.raises(OpsletError) as ei_send_to:
                await unit_client._ws_handshake(_HangSendWs())
            assert ei_send_to.value.code == ErrorCode.TIMEOUT

            class _Close4401SendWs:
                async def send(self, _data: bytes) -> None:
                    err = RuntimeError("closed")
                    err.rcvd = type("_Close", (), {"code": 4401})()  # type: ignore[attr-defined]
                    raise err

                async def recv(self) -> bytes:
                    raise AssertionError("unreachable")

            with pytest.raises(OpsletError) as ei_send_4401:
                await unit_client._ws_handshake(_Close4401SendWs())
            assert ei_send_4401.value.code == ErrorCode.UNAUTHORIZED

            class _FailRecvWs:
                async def send(self, _data: bytes) -> None:
                    return None

                async def recv(self) -> bytes:
                    raise ConnectionResetError("connection reset by peer")

            with pytest.raises(OpsletError) as ei_recv:
                await unit_client._ws_handshake(_FailRecvWs())
            assert ei_recv.value.code == ErrorCode.INTERNAL_ERROR

            for bad_timeout in (0.0, float("nan")):
                bad_timeout_client = DirectClient(
                    base_url, TOKEN, transport="ws", timeout=bad_timeout
                )
                try:
                    with pytest.raises(OpsletError) as ei_bad_to:
                        await bad_timeout_client._ws_handshake(_FailSendWs())
                    assert ei_bad_to.value.code == ErrorCode.TIMEOUT
                finally:
                    await bad_timeout_client.close()

            class _ExhaustDeadlineSendWs:
                async def send(self, _data: bytes) -> None:
                    time.sleep(0.03)

                async def recv(self) -> bytes:
                    raise AssertionError("recv must not be called when deadline is exhausted")

            tight_client = DirectClient(base_url, TOKEN, transport="ws", timeout=0.02)
            try:
                with pytest.raises(OpsletError) as ei_exhausted:
                    await tight_client._ws_handshake(_ExhaustDeadlineSendWs())
                assert ei_exhausted.value.code == ErrorCode.TIMEOUT
            finally:
                await tight_client.close()

            class _CancelRecvWs:
                async def send(self, _data: bytes) -> None:
                    return None

                async def recv(self) -> bytes:
                    raise asyncio.CancelledError

            with pytest.raises(asyncio.CancelledError):
                await unit_client._ws_handshake(_CancelRecvWs())

            class _LegacyCode4401Ws:
                async def send(self, _data: bytes) -> None:
                    return None

                async def recv(self) -> bytes:
                    err = RuntimeError("legacy close")
                    err.code = 4401  # type: ignore[attr-defined]
                    raise err

            with pytest.raises(OpsletError) as ei_legacy_4401:
                await unit_client._ws_handshake(_LegacyCode4401Ws())
            assert ei_legacy_4401.value.code == ErrorCode.UNAUTHORIZED
        finally:
            await unit_client.close()
    finally:
        server.close()
        await server.wait_closed()


async def test_http_206_chunked_range_length_validation(tmp_path: Path) -> None:
    mode = {"kind": "chunked_short"}
    active_writers: list[asyncio.StreamWriter] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        active_writers.append(writer)
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("latin-1").split("\r\n")
            req_line = lines[0].split(" ")
            method = req_line[0]
            uri = req_line[1]
            req_path, _, raw_query = uri.partition("?")
            req_hdrs: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    req_hdrs[k.strip().lower()] = v.strip()
            req_ctx = HttpReqContext(
                method=method,
                path=req_path,
                raw_query=raw_query,
                node_id="",
                req_nonce=req_hdrs.get("x-opslet-nonce", "0" * 32),
                req_content_sha256=req_hdrs.get("x-opslet-content-sha256", EMPTY_SHA256_HEX),
                req_ts=wall_ms(),
                sk=TOKEN,
            )

            def _sig_raw(content_sha: str) -> bytes:
                sig_hdrs = build_http_resp_headers(req_ctx, 206, content_sha)
                return "".join(f"{k}: {v}\r\n" for k, v in sig_hdrs.items()).encode("ascii")

            kind = mode["kind"]
            if kind == "chunked_short":
                body = b"hello"
                writer.write(
                    b"HTTP/1.1 206 Partial Content\r\n"
                    + b"Content-Range: bytes 0-9/10\r\n"
                    + b"Transfer-Encoding: chunked\r\n"
                    + _sig_raw(sha256_hex(body))
                    + b"Connection: close\r\n\r\n"
                    + f"{len(body):x}\r\n".encode("ascii")
                    + body
                    + b"\r\n0\r\n\r\n"
                )
                await writer.drain()
            elif kind == "chunked_long_eof":
                body = b"12345678ABCDEFGH"
                writer.write(
                    b"HTTP/1.1 206 Partial Content\r\n"
                    + b"Content-Range: bytes 0-9/10\r\n"
                    + b"Transfer-Encoding: chunked\r\n"
                    + _sig_raw(sha256_hex(body))
                    + b"Connection: close\r\n\r\n"
                    + f"{len(body):x}\r\n".encode("ascii")
                    + body
                    + b"\r\n0\r\n\r\n"
                )
                await writer.drain()
            elif kind == "chunked_long":
                # Stream >64KB (past httpx chunk_size buffer) and hold socket open (no 0\r\n\r\n)
                # to verify immediate mid-stream abort without unbounded disk writes or timeout.
                big_chunk = b"A" * 70000
                writer.write(
                    b"HTTP/1.1 206 Partial Content\r\n"
                    + b"Content-Range: bytes 0-9/10\r\n"
                    + b"Transfer-Encoding: chunked\r\n"
                    + _sig_raw(sha256_hex(big_chunk))
                    + b"Connection: close\r\n\r\n"
                    + f"{len(big_chunk):x}\r\n".encode("ascii")
                    + big_chunk
                    + b"\r\n"
                )
                await writer.drain()
                await asyncio.sleep(5.0)
            elif kind == "cl_mismatch":
                # Content-Length (20) disagrees with Content-Range (10); hold socket open to verify header-time rejection.
                writer.write(
                    b"HTTP/1.1 206 Partial Content\r\n"
                    + b"Content-Range: bytes 0-9/10\r\n"
                    + b"Content-Length: 20\r\n"
                    + _sig_raw(sha256_hex(b"A" * 20))
                    + b"Connection: close\r\n\r\n"
                )
                await writer.drain()
                await asyncio.sleep(5.0)
            elif kind == "chunked_ok":
                body = b"0123456789"
                writer.write(
                    b"HTTP/1.1 206 Partial Content\r\n"
                    + b"Content-Range: bytes 0-9/10\r\n"
                    + b"Transfer-Encoding: chunked\r\n"
                    + _sig_raw(sha256_hex(body))
                    + b"Connection: close\r\n\r\n"
                    + b"4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n"
                )
                await writer.drain()
        except (asyncio.CancelledError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = int(srv.sockets[0].getsockname()[1])
    try:
        async with DirectClient(f"http://127.0.0.1:{port}", TOKEN, transport="http") as client:
            # 1. Chunked 206 shorter than Content-Range is rejected at EOF.
            mode["kind"] = "chunked_short"
            dst_short = tmp_path / "short.bin"
            with pytest.raises(OpsletError) as ei_short:
                await client.get_file("/tmp/r.bin", dst_short, byte_range="bytes=0-9", timeout=2.0)
            assert ei_short.value.code == ErrorCode.CHECKSUM_MISMATCH
            assert not dst_short.exists()
            assert list(tmp_path.glob("*.tmp")) == []

            # 2a. Small oversized chunked 206 (with EOF) is rejected before writing past Content-Range.
            mode["kind"] = "chunked_long_eof"
            dst_long_eof = tmp_path / "long_eof.bin"
            with pytest.raises(OpsletError) as ei_long_eof:
                await client.get_file(
                    "/tmp/r.bin", dst_long_eof, byte_range="bytes=0-9", timeout=2.0
                )
            assert ei_long_eof.value.code == ErrorCode.CHECKSUM_MISMATCH
            assert not dst_long_eof.exists()
            assert list(tmp_path.glob("*.tmp")) == []

            # 2b. Streaming oversized chunked 206 (no EOF) aborts immediately mid-stream without unbounded write.
            mode["kind"] = "chunked_long"
            dst_long = tmp_path / "long.bin"
            max_written = 0

            def _on_prog(written: int, _total: int | None) -> None:
                nonlocal max_written
                max_written = max(max_written, written)

            t0 = time.monotonic()
            with pytest.raises(OpsletError) as ei_long:
                await client.get_file(
                    "/tmp/r.bin",
                    dst_long,
                    byte_range="bytes=0-9",
                    timeout=2.0,
                    on_progress=_on_prog,
                )
            assert ei_long.value.code == ErrorCode.CHECKSUM_MISMATCH
            assert time.monotonic() - t0 < 1.0
            assert max_written <= 10
            assert not dst_long.exists()
            assert list(tmp_path.glob("*.tmp")) == []

            # 3. Content-Length mismatching Content-Range is rejected immediately on headers.
            mode["kind"] = "cl_mismatch"
            dst_cl = tmp_path / "cl.bin"
            t1 = time.monotonic()
            with pytest.raises(OpsletError) as ei_cl:
                await client.get_file("/tmp/r.bin", dst_cl, byte_range="bytes=0-9", timeout=2.0)
            assert ei_cl.value.code == ErrorCode.INTERNAL_ERROR
            assert time.monotonic() - t1 < 1.0
            assert not dst_cl.exists()
            assert list(tmp_path.glob("*.tmp")) == []

            # 4. Valid chunked 206 matching Content-Range succeeds.
            mode["kind"] = "chunked_ok"
            dst_ok = tmp_path / "ok.bin"
            res = await client.get_file("/tmp/r.bin", dst_ok, byte_range="bytes=0-9", timeout=2.0)
            assert res.size == 10
            assert dst_ok.read_bytes() == b"0123456789"
    finally:
        for w in active_writers:
            w.close()
        srv.close()
        await srv.wait_closed()


async def test_http_transport_close_races_and_pool_leaks(tmp_path: Path) -> None:
    delete_requests = 0
    put_requests = 0
    range_requests = 0
    put_seg2_started = asyncio.Event()
    range2_started = asyncio.Event()
    hold_put_seg2 = False
    hold_range2 = False
    active_writers: list[asyncio.StreamWriter] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal delete_requests, put_requests, range_requests
        active_writers.append(writer)
        try:
            while True:
                try:
                    raw_head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                lines = raw_head.decode("latin-1").split("\r\n")
                req_line = lines[0].split(" ")
                method = req_line[0]
                uri = req_line[1]
                req_path, _, raw_query = uri.partition("?")
                req_hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        req_hdrs[k.strip().lower()] = v.strip()
                cl = int(req_hdrs.get("content-length", "0"))
                req_body = await reader.readexactly(cl) if cl > 0 else b""
                req_ctx = HttpReqContext(
                    method=method,
                    path=req_path,
                    raw_query=raw_query,
                    node_id="",
                    req_nonce=req_hdrs.get("x-opslet-nonce", "0" * 32),
                    req_content_sha256=req_hdrs.get("x-opslet-content-sha256", EMPTY_SHA256_HEX),
                    req_ts=wall_ms(),
                    sk=TOKEN,
                )

                def _send_resp(
                    status: int,
                    reason: str,
                    body: bytes,
                    extra_headers: dict[str, str] | None = None,
                ) -> None:
                    sig_hdrs = build_http_resp_headers(req_ctx, status, sha256_hex(body))
                    hdrs = {
                        "Content-Length": str(len(body)),
                        "Connection": "keep-alive",
                        **sig_hdrs,
                        **(extra_headers or {}),
                    }
                    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(
                        f"{k}: {v}\r\n" for k, v in hdrs.items()
                    )
                    writer.write(head.encode("ascii") + b"\r\n" + body)

                if method == "POST" and req_path == "/v1/rpc":
                    req_env = Envelope.from_json(req_body.decode("utf-8"))
                    resp_body = Envelope.resp_ok(req_env.id, req_env.op, {"pong": True}).to_json().encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                    await writer.drain()
                elif method == "POST" and req_path == "/v1/file/upload/init":
                    resp_body = json.dumps(
                        {"upload_id": "up-close-1", "resume_id": "up-close-1", "offset": 0, "segment_size": 4}
                    ).encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                    await writer.drain()
                elif method == "PUT" and req_path == "/v1/file/upload/up-close-1":
                    put_requests += 1
                    off = int(raw_query.split("=", 1)[1]) if "offset=" in raw_query else 0
                    if hold_put_seg2 and off >= 4:
                        put_seg2_started.set()
                        await asyncio.sleep(5.0)
                        break
                    resp_body = json.dumps({"offset": off + len(req_body)}).encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                    await writer.drain()
                elif method == "DELETE" and req_path.startswith("/v1/file/upload/"):
                    delete_requests += 1
                    _send_resp(200, "OK", b"{}", {"Content-Type": "application/json"})
                    await writer.drain()
                elif method == "GET" and req_path == "/v1/file":
                    rng = req_hdrs.get("range")
                    if not rng:
                        _send_resp(413, "Payload Too Large", b"")
                        await writer.drain()
                    else:
                        range_requests += 1
                        if rng.startswith("bytes=0-"):
                            body = b"abcd"
                            _send_resp(
                                206,
                                "Partial Content",
                                body,
                                {"Content-Range": "bytes 0-3/8"},
                            )
                            await writer.drain()
                        else:
                            if hold_range2:
                                range2_started.set()
                                await asyncio.sleep(5.0)
                                break
                            body = b"efgh"
                            _send_resp(
                                206,
                                "Partial Content",
                                body,
                                {"Content-Range": "bytes 4-7/8"},
                            )
                            await writer.drain()
                else:
                    _send_resp(404, "Not Found", b"{}")
                    await writer.drain()
        except (asyncio.CancelledError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = int(srv.sockets[0].getsockname()[1])
    base_url = f"http://127.0.0.1:{port}"
    try:
        # 1. Concurrent close() between segments during put_file raises OpsletError (never AssertionError),
        #    exits promptly without retry backoff, and sends no DELETE abort request.
        client = DirectClient(base_url, TOKEN, transport="http", timeout=2.0)
        await client.connect()
        closed_once = False

        async def _close_on_put_progress(sent: int, _total: int | None) -> None:
            nonlocal closed_once
            if not closed_once and sent >= 4:
                closed_once = True
                await client.close()

        t0 = time.monotonic()
        with pytest.raises(OpsletError) as ei_put:
            await client.put_file(
                b"abcdefgh",
                "/tmp/close-race.bin",
                segment_size=4,
                timeout=2.0,
                on_progress=_close_on_put_progress,
            )
        assert ei_put.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t0 < 1.0
        assert delete_requests == 0

        # 2. Direct calls on a closed transport raise OpsletError instead of AssertionError.
        with pytest.raises(OpsletError) as ei_rpc:
            await client._http_transport.signed_request("POST", "/v1/rpc", "", b"{}", op="sys.ping")
        assert ei_rpc.value.code == ErrorCode.INTERNAL_ERROR
        with pytest.raises(OpsletError) as ei_log:
            await client._http_transport.fetch_log("t1", 0, 1024)
        assert ei_log.value.code == ErrorCode.INTERNAL_ERROR

        # 3. Concurrent close() while an HTTP PUT segment request is in flight raises OpsletError promptly.
        hold_put_seg2 = True
        put_seg2_started.clear()
        await client.connect()
        t1 = time.monotonic()
        put_task = asyncio.create_task(
            client.put_file(b"abcdefgh", "/tmp/close-inflight.bin", segment_size=4, timeout=2.0)
        )
        await asyncio.wait_for(put_seg2_started.wait(), timeout=2.0)
        await client.close()
        with pytest.raises(OpsletError) as ei_put_inflight:
            await put_task
        assert ei_put_inflight.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t1 < 1.0
        assert delete_requests == 0
        hold_put_seg2 = False

        # 4. Concurrent close() during ranged get_file (between ranges and mid-flight) raises OpsletError
        #    promptly without misclassifying as CHECKSUM_MISMATCH or leaking .tmp files.
        await client.connect()
        closed_get = False

        async def _close_on_get_progress(got: int, _total: int | None) -> None:
            nonlocal closed_get
            if not closed_get and got >= 4:
                closed_get = True
                await client.close()

        dst_between = tmp_path / "between.bin"
        t2 = time.monotonic()
        with pytest.raises(OpsletError) as ei_get_between:
            await client.get_file("/tmp/r.bin", dst_between, timeout=2.0, on_progress=_close_on_get_progress)
        assert ei_get_between.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t2 < 1.0
        assert not dst_between.exists()
        assert list(tmp_path.glob("*.tmp")) == []

        hold_range2 = True
        range2_started.clear()
        await client.connect()
        dst_inflight = tmp_path / "inflight.bin"
        t3 = time.monotonic()
        get_task = asyncio.create_task(client.get_file("/tmp/r.bin", dst_inflight, timeout=2.0))
        await asyncio.wait_for(range2_started.wait(), timeout=2.0)
        await client.close()
        with pytest.raises(OpsletError) as ei_get_inflight:
            await get_task
        assert ei_get_inflight.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t3 < 1.0
        assert not dst_inflight.exists()
        assert list(tmp_path.glob("*.tmp")) == []
        hold_range2 = False

        # 4b. close() + immediate connect() while put_file / get_file are in flight must fail
        #     the stale transfer promptly with INTERNAL_ERROR (no retry, no DELETE, .tmp cleaned),
        #     and leave the new connection healthy.
        hold_put_seg2 = True
        put_seg2_started.clear()
        put_before = put_requests
        del_before = delete_requests
        await client.connect()
        t3b = time.monotonic()
        put_reopen_task = asyncio.create_task(
            client.put_file(b"abcdefgh", "/tmp/close-reopen-put.bin", segment_size=4, timeout=2.0)
        )
        await asyncio.wait_for(put_seg2_started.wait(), timeout=2.0)
        await client.close()
        await client.connect()
        with pytest.raises(OpsletError) as ei_put_reopen:
            await put_reopen_task
        assert ei_put_reopen.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t3b < 1.0
        assert put_requests - put_before == 2
        assert delete_requests == del_before
        assert await client.ping() == {"pong": True}
        hold_put_seg2 = False

        hold_range2 = True
        range2_started.clear()
        range_before = range_requests
        dst_reopen = tmp_path / "reopen.bin"
        t3c = time.monotonic()
        get_reopen_task = asyncio.create_task(
            client.get_file("/tmp/r.bin", dst_reopen, timeout=2.0)
        )
        await asyncio.wait_for(range2_started.wait(), timeout=2.0)
        await client.close()
        await client.connect()
        with pytest.raises(OpsletError) as ei_get_reopen:
            await get_reopen_task
        assert ei_get_reopen.value.code == ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - t3c < 1.0
        assert range_requests - range_before == 2
        assert not dst_reopen.exists()
        assert list(tmp_path.glob("*.tmp")) == []
        assert await client.ping() == {"pong": True}
        hold_range2 = False
        await client.close()

        # 5. Repeated open() (e.g. HTTP -> WS -> HTTP fallback) closes previous httpx.AsyncClient
        #    instead of leaking its connection pool, and reconnect after close() still works.
        auto_client = DirectClient(base_url, TOKEN, transport="auto", timeout=2.0)
        try:
            await auto_client.connect()
            assert auto_client.active_transport == "http"
            first_http = auto_client._http_transport._http
            assert first_http is not None and not first_http.is_closed

            # Simulate switching away and falling back to HTTP again.
            auto_client._active_transport = None
            await auto_client.connect()
            second_http = auto_client._http_transport._http
            assert first_http.is_closed
            assert second_http is not None and second_http is not first_http and not second_http.is_closed
            assert await auto_client.ping() == {"pong": True}

            # 6. Concurrent close() while open() is awaiting prev.aclose() must not leak a newly opened client.
            aclose_entered = asyncio.Event()
            allow_aclose_finish = asyncio.Event()
            orig_aclose = second_http.aclose

            async def _slow_aclose() -> None:
                aclose_entered.set()
                await allow_aclose_finish.wait()
                await orig_aclose()

            second_http.aclose = _slow_aclose  # type: ignore[method-assign]
            reopen_task = asyncio.create_task(auto_client._http_transport.open(base_url))
            await asyncio.wait_for(aclose_entered.wait(), timeout=2.0)
            await auto_client.close()
            allow_aclose_finish.set()
            with pytest.raises(OpsletError) as ei_reopen:
                await reopen_task
            assert ei_reopen.value.code == ErrorCode.INTERNAL_ERROR
            assert auto_client._http_transport._http is None

            # Explicit reconnect after close() still succeeds.
            await auto_client.connect()
            assert await auto_client.ping() == {"pong": True}

            # 7. Concurrent close() + immediate connect() while open() is awaiting prev.aclose()
            #    must not close the newly opened client of the next generation, and a normal
            #    Exception from prev.aclose() must not block opening a new client.
            third_http = auto_client._http_transport._http
            assert third_http is not None and not third_http.is_closed
            aclose2_entered = asyncio.Event()
            allow_aclose2_finish = asyncio.Event()
            orig_aclose3 = third_http.aclose

            async def _slow_aclose3() -> None:
                aclose2_entered.set()
                await allow_aclose2_finish.wait()
                await orig_aclose3()

            third_http.aclose = _slow_aclose3  # type: ignore[method-assign]
            stale_open_task = asyncio.create_task(auto_client._http_transport.open(base_url))
            await asyncio.wait_for(aclose2_entered.wait(), timeout=2.0)
            await auto_client.close()
            await auto_client.connect()
            fourth_http = auto_client._http_transport._http
            assert fourth_http is not None and fourth_http is not third_http and not fourth_http.is_closed
            allow_aclose2_finish.set()
            with pytest.raises(OpsletError) as ei_stale_open:
                await stale_open_task
            assert ei_stale_open.value.code == ErrorCode.INTERNAL_ERROR
            assert auto_client._http_transport._http is fourth_http
            assert not fourth_http.is_closed
            assert await auto_client.ping() == {"pong": True}

            orig_aclose4 = fourth_http.aclose

            async def _failing_aclose4() -> None:
                await orig_aclose4()
                raise RuntimeError("simulated prev aclose failure")

            fourth_http.aclose = _failing_aclose4  # type: ignore[method-assign]
            await auto_client._http_transport.open(base_url)
            fifth_http = auto_client._http_transport._http
            assert fifth_http is not None and fifth_http is not fourth_http and not fifth_http.is_closed
            assert await auto_client.ping() == {"pong": True}
        finally:
            await auto_client.close()
    finally:
        for w in active_writers:
            w.close()
        srv.close()
        await srv.wait_closed()


@pytest.mark.asyncio
async def test_stream_xfer_does_not_retry_local_io_commit_or_callback_errors(
    tmp_path: Path,
) -> None:
    payload = b"hello-python-stream-deterministic"
    payload_sha = hashlib.sha256(payload).hexdigest()

    # 1. _get_file_via_stream: local_dst is an existing directory -> commit() raises IsADirectoryError
    #    immediately (0 retries, never masked by "file writer already closed", no .tmp left behind).
    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()
    mux1 = _StreamMux()
    init_calls = 0
    reconnect_calls = 0
    abort_calls = 0

    async def _rpc_dir(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal init_calls
        assert op == "file.get.init"
        init_calls += 1
        sid = init_calls
        xfer_id = f"py-dir-{sid}"
        reply = {"stream_id": sid, "xfer_id": xfer_id, "offset": 0, "size": len(payload)}
        if on_reply is not None:
            on_reply(reply)

        async def _feed() -> None:
            await mux1.dispatch_frame(
                Frame(kind=StreamKind.FILE_CHUNK, stream_id=sid, seq=0, payload=payload, flags=FLAG_EOF)
            )
            await mux1.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "stream_id": sid,
                        "xfer_id": xfer_id,
                        "seg_idx": 0,
                        "offset": 0,
                        "len": len(payload),
                        "sha256": payload_sha,
                        "eof": True,
                    },
                )
            )
            await mux1.dispatch_event(
                Envelope.event("file.done", {"stream_id": sid, "xfer_id": xfer_id, "size": len(payload)})
            )

        asyncio.create_task(_feed())
        return reply

    async def _abort1(*_args: Any) -> None:
        nonlocal abort_calls
        abort_calls += 1

    async def _reconn1() -> None:
        nonlocal reconnect_calls
        reconnect_calls += 1

    t0 = time.monotonic()
    with pytest.raises((IsADirectoryError, PermissionError)) as ei_dir:
        await _get_file_via_stream(
            "/remote/file.bin",
            existing_dir,
            chunk_size=65536,
            idle_timeout=2.0,
            on_progress=None,
            mux=mux1,
            rpc_fn=_rpc_dir,
            send_ack_fn=None,
            send_event_fn=None,
            send_file_abort_fn=_abort1,
            ensure_connected_fn=_reconn1,
        )
    assert not isinstance(ei_dir.value, OpsletError)
    assert time.monotonic() - t0 < 0.5
    assert init_calls == 1
    assert reconnect_calls == 0
    assert abort_calls == 0
    assert list(tmp_path.glob("*.tmp")) == []

    # 2. _get_file_via_stream: writer.write() fails with NotADirectoryError -> immediate OS error, 0 retries.
    blocker = tmp_path / "not_a_dir"
    blocker.write_bytes(b"x")
    mux2 = _StreamMux()
    init_calls = 0
    reconnect_calls = 0
    abort_calls = 0

    async def _rpc_write_err(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal init_calls
        init_calls += 1
        sid = 10 + init_calls
        reply = {"stream_id": sid, "xfer_id": f"py-werr-{sid}", "offset": 0, "size": len(payload)}
        if on_reply is not None:
            on_reply(reply)
        asyncio.create_task(
            mux2.dispatch_frame(
                Frame(kind=StreamKind.FILE_CHUNK, stream_id=sid, seq=0, payload=payload, flags=FLAG_EOF)
            )
        )
        return reply

    t0 = time.monotonic()
    with pytest.raises((NotADirectoryError, FileExistsError)):
        await _get_file_via_stream(
            "/remote/file.bin",
            blocker / "child.bin",
            chunk_size=65536,
            idle_timeout=2.0,
            on_progress=None,
            mux=mux2,
            rpc_fn=_rpc_write_err,
            send_ack_fn=None,
            send_event_fn=None,
            send_file_abort_fn=_abort1,
            ensure_connected_fn=_reconn1,
        )
    assert time.monotonic() - t0 < 0.5
    assert init_calls == 1
    assert reconnect_calls == 0
    assert abort_calls == 1

    # 3. _get_file_via_stream: on_progress raises (RuntimeError & OpsletError(INTERNAL_ERROR))
    #    -> immediate abort with exact exception, 0 retries, .tmp cleaned.
    for cb_exc in (
        RuntimeError("user cancelled download"),
        OpsletError(ErrorCode.INTERNAL_ERROR, "user stop download"),
    ):
        mux3 = _StreamMux()
        init_calls = 0
        reconnect_calls = 0
        abort_calls = 0

        async def _rpc_cb(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
            nonlocal init_calls
            init_calls += 1
            sid = 20 + init_calls
            reply = {"stream_id": sid, "xfer_id": f"py-cb-{sid}", "offset": 0, "size": len(payload)}
            if on_reply is not None:
                on_reply(reply)
            asyncio.create_task(
                mux3.dispatch_frame(
                    Frame(kind=StreamKind.FILE_CHUNK, stream_id=sid, seq=0, payload=payload, flags=FLAG_EOF)
                )
            )
            return reply

        def _raise_cb(_done: int, _total: int | None, exc: BaseException = cb_exc) -> None:
            raise exc

        t0 = time.monotonic()
        with pytest.raises(type(cb_exc)) as ei_cb:
            await _get_file_via_stream(
                "/remote/file.bin",
                tmp_path / f"cb_get_{id(cb_exc)}.bin",
                chunk_size=65536,
                idle_timeout=2.0,
                on_progress=_raise_cb,
                mux=mux3,
                rpc_fn=_rpc_cb,
                send_ack_fn=None,
                send_event_fn=None,
                send_file_abort_fn=_abort1,
                ensure_connected_fn=_reconn1,
            )
        assert ei_cb.value is cb_exc
        assert time.monotonic() - t0 < 0.5
        assert init_calls == 1
        assert reconnect_calls == 0
        assert abort_calls == 1
        assert list(tmp_path.glob("*.tmp")) == []

    # 4. _put_file_via_stream: on_progress raises (RuntimeError & OpsletError(INTERNAL_ERROR)) and
    #    local source file open failure -> immediate abort with exact exception, 0 retries.
    async def _noop_send_frame(_frame: Frame) -> None:
        return None

    async def _noop_send_event(_op: str, _data: dict[str, Any]) -> None:
        return None

    for cb_exc in (
        RuntimeError("user cancelled upload"),
        OpsletError(ErrorCode.INTERNAL_ERROR, "user stop upload"),
    ):
        mux4 = _StreamMux()
        init_calls = 0
        reconnect_calls = 0
        abort_calls = 0

        async def _rpc_put(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
            nonlocal init_calls
            init_calls += 1
            reply = {
                "stream_id": 30 + init_calls,
                "xfer_id": f"py-put-{init_calls}",
                "resume_id": "res-py-cb-1",
                "offset": 0,
            }
            if on_reply is not None:
                on_reply(reply)
            return reply

        def _raise_put_cb(_done: int, _total: int | None, exc: BaseException = cb_exc) -> None:
            raise exc

        t0 = time.monotonic()
        with pytest.raises(type(cb_exc)) as ei_put_cb:
            await _put_file_via_stream(
                payload,
                "/remote/up.bin",
                mode=None,
                overwrite=True,
                chunk_size=65536,
                ack_timeout=2.0,
                on_progress=_raise_put_cb,
                mux=mux4,
                rpc_fn=_rpc_put,
                send_frame_fn=_noop_send_frame,
                send_event_fn=_noop_send_event,
                send_file_abort_fn=_abort1,
                ensure_connected_fn=_reconn1,
            )
        assert ei_put_cb.value is cb_exc
        assert time.monotonic() - t0 < 0.5
        assert init_calls == 1
        assert reconnect_calls == 0
        assert abort_calls == 1

    # Local source file disappears between _stat_local_source and open() -> FileNotFoundError, 0 retries.
    src_file = tmp_path / "vanish_src.bin"
    src_file.write_bytes(payload)
    mux5 = _StreamMux()
    init_calls = 0
    reconnect_calls = 0
    abort_calls = 0

    async def _rpc_put_vanish(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal init_calls
        init_calls += 1
        src_file.unlink()
        reply = {
            "stream_id": 40 + init_calls,
            "xfer_id": f"py-vanish-{init_calls}",
            "resume_id": "res-py-fs-1",
            "offset": 0,
        }
        if on_reply is not None:
            on_reply(reply)
        return reply

    t0 = time.monotonic()
    with pytest.raises(FileNotFoundError):
        await _put_file_via_stream(
            src_file,
            "/remote/vanish.bin",
            mode=None,
            overwrite=True,
            chunk_size=65536,
            ack_timeout=2.0,
            on_progress=None,
            mux=mux5,
            rpc_fn=_rpc_put_vanish,
            send_frame_fn=_noop_send_frame,
            send_event_fn=_noop_send_event,
            send_file_abort_fn=_abort1,
            ensure_connected_fn=_reconn1,
        )
    assert time.monotonic() - t0 < 0.5
    assert init_calls == 1
    assert reconnect_calls == 0
    assert abort_calls == 1

    # 5. StreamFileReceiver disk flush failure preserves original OSError and sets _non_recoverable.
    class _FailFlushWriter(AtomicFileWriter):
        def flush(self) -> None:
            raise OSError(28, "No space left on device")

    flush_dst = tmp_path / "flush_fail.bin"
    flush_writer = _FailFlushWriter(flush_dst, deferred=True)
    rcv_flush = StreamFileReceiver(
        stream_id=99,
        xfer_id="x-flush",
        local_dst=flush_writer,
        expected_size=len(payload),
        idle_timeout=2.0,
    )
    await rcv_flush.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=99, seq=0, payload=payload, flags=FLAG_EOF)
    )
    await rcv_flush.on_seg_hash(
        {
            "stream_id": 99,
            "xfer_id": "x-flush",
            "seg_idx": 0,
            "offset": 0,
            "len": len(payload),
            "sha256": payload_sha,
            "eof": True,
        }
    )
    with pytest.raises(OSError) as ei_flush:
        await rcv_flush.wait()
    assert not isinstance(ei_flush.value, OpsletError)
    assert ei_flush.value.errno == 28
    assert rcv_flush._non_recoverable is True
    assert flush_writer.is_closed is True

    # 6. Genuine transient disconnect still retries and succeeds.
    rec_dst = tmp_path / "recovered.bin"
    mux6 = _StreamMux()
    init_calls = 0
    reconnect_calls = 0

    async def _rpc_recover(op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal init_calls
        init_calls += 1
        sid = 50 + init_calls
        xfer_id = f"py-rec-{sid}"
        reply = {"stream_id": sid, "xfer_id": xfer_id, "offset": 0, "size": len(payload)}
        if on_reply is not None:
            on_reply(reply)
        if init_calls == 1:
            asyncio.get_running_loop().call_soon(mux6.fail_all, "transient disconnect")
        else:
            async def _feed_ok() -> None:
                await mux6.dispatch_frame(
                    Frame(kind=StreamKind.FILE_CHUNK, stream_id=sid, seq=0, payload=payload, flags=FLAG_EOF)
                )
                await mux6.dispatch_event(
                    Envelope.event(
                        "file.seg.hash",
                        {
                            "stream_id": sid,
                            "xfer_id": xfer_id,
                            "seg_idx": 0,
                            "offset": 0,
                            "len": len(payload),
                            "sha256": payload_sha,
                            "eof": True,
                        },
                    )
                )
                await mux6.dispatch_event(
                    Envelope.event(
                        "file.done", {"stream_id": sid, "xfer_id": xfer_id, "size": len(payload)}
                    )
                )

            asyncio.create_task(_feed_ok())
        return reply

    res_ok = await _get_file_via_stream(
        "/remote/recover.bin",
        rec_dst,
        chunk_size=65536,
        idle_timeout=0.1,
        on_progress=None,
        mux=mux6,
        rpc_fn=_rpc_recover,
        send_ack_fn=None,
        send_event_fn=None,
        send_file_abort_fn=_abort1,
        ensure_connected_fn=_reconn1,
    )
    assert res_ok.size == len(payload)
    assert init_calls == 2
    assert reconnect_calls == 1
    assert rec_dst.read_bytes() == payload


@pytest.mark.asyncio
async def test_http_transport_does_not_retry_local_io_or_callback_errors(
    tmp_path: Path,
) -> None:
    put_requests = 0
    range_requests = 0

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal put_requests, range_requests
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin1").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0"))
                body = await reader.readexactly(cl) if cl > 0 else b""
                if "?" in target:
                    req_path, raw_query = target.split("?", 1)
                else:
                    req_path, raw_query = target, ""
                req_nonce = hdrs.get("x-opslet-nonce", "")
                req_sha = hashlib.sha256(body).hexdigest()

                def _build_resp(
                    status: int, resp_body: bytes, extra: dict[str, str] | None = None
                ) -> bytes:
                    resp_hdrs = build_http_resp_headers(
                        HttpReqContext(
                            method=method,
                            path=req_path,
                            raw_query=raw_query,
                            node_id="",
                            req_nonce=req_nonce,
                            req_content_sha256=req_sha,
                            req_ts=int(time.time() * 1000),
                            sk=TOKEN,
                        ),
                        status,
                        hashlib.sha256(resp_body).hexdigest(),
                    )
                    out_hdrs = {
                        "Content-Length": str(len(resp_body)),
                        "Connection": "keep-alive",
                        **resp_hdrs,
                        **(extra or {}),
                    }
                    head_txt = (
                        f"HTTP/1.1 {status} OK\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in out_hdrs.items())
                        + "\r\n"
                    )
                    return head_txt.encode("latin1") + resp_body

                if method == "POST" and req_path == "/v1/file/upload/init":
                    resp_body = json.dumps(
                        {"upload_id": "up-py-det-1", "resume_id": "up-py-det-1", "offset": 0, "segment_size": 4}
                    ).encode("utf-8")
                    writer.write(_build_resp(200, resp_body, {"Content-Type": "application/json"}))
                    await writer.drain()
                elif method == "PUT" and req_path == "/v1/file/upload/up-py-det-1":
                    put_requests += 1
                    off = int(raw_query.split("=", 1)[1]) if "offset=" in raw_query else 0
                    resp_body = json.dumps({"offset": off + len(body)}).encode("utf-8")
                    writer.write(_build_resp(200, resp_body, {"Content-Type": "application/json"}))
                    await writer.drain()
                elif method == "DELETE" and req_path.startswith("/v1/file/upload/"):
                    writer.write(_build_resp(200, b"{}", {"Content-Type": "application/json"}))
                    await writer.drain()
                elif method == "GET" and req_path == "/v1/file":
                    rng = hdrs.get("range")
                    if "direct200" in raw_query:
                        writer.write(_build_resp(200, b"abcdefgh"))
                        await writer.drain()
                    elif not rng:
                        writer.write(_build_resp(413, b""))
                        await writer.drain()
                    else:
                        range_requests += 1
                        writer.write(_build_resp(206, b"abcdefgh", {"Content-Range": "bytes 0-7/8"}))
                        await writer.drain()
                else:
                    writer.write(_build_resp(404, b"{}"))
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"
    client = DirectClient(base_url, TOKEN, transport="http", timeout=2.0)
    try:
        await client.connect()

        # 1. put_file: on_progress raising RuntimeError or OpsletError(INTERNAL_ERROR) aborts immediately.
        for cb_exc in (
            RuntimeError("user aborted http upload"),
            OpsletError(ErrorCode.INTERNAL_ERROR, "user stop http upload"),
        ):
            put_requests = 0

            def _raise_put(_sent: int, _total: int | None, exc: BaseException = cb_exc) -> None:
                raise exc

            t0 = time.monotonic()
            with pytest.raises(type(cb_exc)) as ei_put:
                await client.put_file(
                    b"abcdefgh",
                    "/tmp/up.bin",
                    segment_size=4,
                    timeout=2.0,
                    on_progress=_raise_put,
                )
            assert ei_put.value is cb_exc
            assert time.monotonic() - t0 < 0.5
            assert put_requests == 0

        # 2. get_file (413 -> ranged 206): on_progress raising RuntimeError or OpsletError(INTERNAL_ERROR)
        #    aborts immediately without retrying and cleans up .tmp.
        for cb_exc in (
            RuntimeError("user aborted http download"),
            OpsletError(ErrorCode.INTERNAL_ERROR, "user stop http download"),
        ):
            range_requests = 0

            def _raise_get(_got: int, _total: int | None, exc: BaseException = cb_exc) -> None:
                raise exc

            t0 = time.monotonic()
            with pytest.raises(type(cb_exc)) as ei_get:
                await client.get_file(
                    "/tmp/r.bin",
                    tmp_path / f"http_cb_{id(cb_exc)}.bin",
                    timeout=2.0,
                    on_progress=_raise_get,
                )
            assert ei_get.value is cb_exc
            assert time.monotonic() - t0 < 0.5
            assert range_requests == 1
            assert list(tmp_path.glob("*.tmp")) == []

        # 3. get_file (413 -> ranged 206): localDst is an existing directory -> IsADirectoryError, 0 retries.
        existing_dir = tmp_path / "http_existing_dir"
        existing_dir.mkdir()
        range_requests = 0
        t0 = time.monotonic()
        with pytest.raises((IsADirectoryError, PermissionError)) as ei_dir:
            await client.get_file("/tmp/r.bin", existing_dir, timeout=2.0)
        assert not isinstance(ei_dir.value, OpsletError)
        assert time.monotonic() - t0 < 0.5
        assert range_requests == 1
        assert list(tmp_path.glob("*.tmp")) == []

        # 4. get_file (plain 200): on_progress raising httpx.TimeoutException / httpx.RemoteProtocolError
        #    / RuntimeError must propagate verbatim without being rewritten to OpsletError(TIMEOUT) or
        #    CHECKSUM_MISMATCH, and must clean up .tmp.
        for cb_exc in (
            httpx.TimeoutException("callback timeout"),
            httpx.RemoteProtocolError("callback protocol error"),
            RuntimeError("callback runtime error"),
        ):
            def _raise_get_200(_got: int, _total: int | None, exc: BaseException = cb_exc) -> None:
                raise exc

            t0 = time.monotonic()
            with pytest.raises(type(cb_exc)) as ei_200:
                await client.get_file(
                    "/tmp/direct200.bin",
                    tmp_path / f"http_200_cb_{id(cb_exc)}.bin",
                    timeout=2.0,
                    on_progress=_raise_get_200,
                )
            assert ei_200.value is cb_exc
            assert not isinstance(ei_200.value, OpsletError)
            assert time.monotonic() - t0 < 0.5
            assert list(tmp_path.glob("*.tmp")) == []
    finally:
        await client.close()
        srv.close()
        await srv.wait_closed()


@pytest.mark.asyncio
async def test_xfer_protocol_and_frame_state_machine_validation(tmp_path: Path) -> None:
    async def _noop_frame(_frame: Frame) -> None:
        return None

    async def _noop_event(_op: str, _data: dict[str, Any]) -> None:
        return None

    async def _noop_abort(*_args: Any) -> None:
        return None

    # 1. Direct constructor validation rejects invalid segment_size, start_offset, ack_interval.
    for bad_seg in (0, -65536, True, 65536.5, "65536"):
        with pytest.raises(OpsletError) as ei:
            SlidingWindowSender(1, "x-1", 65536, 4, segment_size=bad_seg)  # type: ignore[arg-type]
        assert ei.value.code == ErrorCode.BAD_REQUEST
        with pytest.raises(OpsletError) as ei2:
            StreamFileReceiver(1, "x-1", tmp_path / "c.bin", segment_size=bad_seg)  # type: ignore[arg-type]
        assert ei2.value.code == ErrorCode.BAD_REQUEST

    for bad_off in (-1, True, 1.5, "0"):
        with pytest.raises(OpsletError) as ei:
            SlidingWindowSender(1, "x-1", 65536, 4, start_offset=bad_off)  # type: ignore[arg-type]
        assert ei.value.code == ErrorCode.BAD_REQUEST
        with pytest.raises(OpsletError) as ei2:
            StreamFileReceiver(1, "x-1", tmp_path / "c.bin", start_offset=bad_off)  # type: ignore[arg-type]
        assert ei2.value.code == ErrorCode.BAD_REQUEST

    for bad_ack in (0, -2, True, 1.5, "1"):
        with pytest.raises(OpsletError) as ei:
            StreamFileReceiver(1, "x-1", tmp_path / "c.bin", ack_interval=bad_ack)  # type: ignore[arg-type]
        assert ei.value.code == ErrorCode.BAD_REQUEST

    # 2. _put_file_via_stream rejects non-seekable offset > 0 without retrying.
    mux_ns = _StreamMux()
    ns_calls = 0

    async def _rpc_ns(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal ns_calls
        ns_calls += 1
        reply = {"xfer_id": "x-ns", "stream_id": 10, "offset": 65536, "segment_size": 65536}
        if on_reply is not None:
            on_reply(reply)
        return reply

    with pytest.raises(OpsletError) as ei_ns:
        await _put_file_via_stream(
            io.BytesIO(b"stream-data"),
            "/tmp/nonseek.bin",
            mode=None,
            overwrite=True,
            chunk_size=4096,
            ack_timeout=1.0,
            on_progress=None,
            mux=mux_ns,
            rpc_fn=_rpc_ns,
            send_frame_fn=_noop_frame,
            send_event_fn=_noop_event,
            send_file_abort_fn=_noop_abort,
        )
    assert ei_ns.value.code == ErrorCode.BAD_REQUEST
    assert ns_calls == 1
    assert len(mux_ns.stream_senders) == 0

    # 3. _put_file_via_stream rejects invalid offset, segment_size, and stream_id with 0 retries.
    for bad_reply in (
        {"xfer_id": "x-1", "stream_id": 11, "offset": 70001, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": -1, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": True, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": 1.5, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": "0", "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": 100, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 11, "offset": 0, "segment_size": 0},
        {"xfer_id": "x-1", "stream_id": 11, "offset": 0, "segment_size": 65536.5},
        {"xfer_id": "x-1", "stream_id": 0, "offset": 0, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": -5, "offset": 0, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": 0x100000000, "offset": 0, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": True, "offset": 0, "segment_size": 65536},
        {"xfer_id": "x-1", "stream_id": "11", "offset": 0, "segment_size": 65536},
    ):
        mux_bad = _StreamMux()
        calls = 0

        async def _rpc_bad(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            rep: dict[str, Any] = bad_reply,
        ) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            if on_reply is not None:
                on_reply(rep)
            return rep

        t0 = time.monotonic()
        with pytest.raises(OpsletError) as ei_bad:
            await _put_file_via_stream(
                b"a" * 70000,
                "/tmp/bad-put.bin",
                mode=None,
                overwrite=True,
                chunk_size=4096,
                resume_id="r-existing",
                ack_timeout=1.0,
                on_progress=None,
                mux=mux_bad,
                rpc_fn=_rpc_bad,
                send_frame_fn=_noop_frame,
                send_event_fn=_noop_event,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_bad.value.code == ErrorCode.BAD_REQUEST
        assert calls == 1
        assert time.monotonic() - t0 < 0.5
        assert len(mux_bad.stream_senders) == 0

    # 4. Duplicate stream_id conflict in put & get preserves existing active consumer in _StreamMux.
    mux_dup = _StreamMux()
    existing_sender = SlidingWindowSender(77, "x-active", 65536, 4)
    mux_dup.register_sender(77, existing_sender)
    dup_put_calls = 0

    async def _rpc_dup_put(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal dup_put_calls
        dup_put_calls += 1
        rep = {"xfer_id": "x-dup-put", "stream_id": 77, "offset": 0, "segment_size": 65536}
        if on_reply is not None:
            on_reply(rep)
        return rep

    with pytest.raises(OpsletError) as ei_dup_put:
        await _put_file_via_stream(
            b"hello",
            "/tmp/dup-put.bin",
            mode=None,
            overwrite=True,
            chunk_size=4096,
            resume_id="r-dup",
            ack_timeout=1.0,
            on_progress=None,
            mux=mux_dup,
            rpc_fn=_rpc_dup_put,
            send_frame_fn=_noop_frame,
            send_event_fn=_noop_event,
            send_file_abort_fn=_noop_abort,
        )
    assert ei_dup_put.value.code == ErrorCode.CONFLICT
    assert dup_put_calls == 1
    assert mux_dup.stream_senders.get(77) is existing_sender

    dup_get_calls = 0

    async def _rpc_dup_get(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal dup_get_calls
        dup_get_calls += 1
        rep = {"xfer_id": "x-dup-get", "stream_id": 77, "offset": 0, "size": 5, "segment_size": 65536}
        if on_reply is not None:
            on_reply(rep)
        return rep

    with pytest.raises(OpsletError) as ei_dup_get:
        await _get_file_via_stream(
            "/tmp/dup-get.bin",
            tmp_path / "dup_get.bin",
            chunk_size=4096,
            idle_timeout=1.0,
            on_progress=None,
            mux=mux_dup,
            rpc_fn=_rpc_dup_get,
            send_ack_fn=None,
            send_event_fn=None,
            send_file_abort_fn=_noop_abort,
        )
    assert ei_dup_get.value.code == ErrorCode.CONFLICT
    assert dup_get_calls == 1
    assert mux_dup.stream_senders.get(77) is existing_sender
    assert len(mux_dup.stream_receivers) == 0
    mux_dup.unregister_sender(77, existing_sender)

    # 5. Resume segment_size change rejected with CONFLICT on both upload and download.
    mux_sc_put = _StreamMux()
    sc_put_attempts = 0

    async def _rpc_sc_put(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal sc_put_attempts
        sc_put_attempts += 1
        rep = (
            {"xfer_id": "x-sc-1", "stream_id": 101, "resume_id": "r-sc-1", "offset": 0, "segment_size": 65536}
            if sc_put_attempts == 1
            else {"xfer_id": "x-sc-2", "stream_id": 102, "resume_id": "r-sc-1", "offset": 65536, "segment_size": 131072}
        )
        if on_reply is not None:
            on_reply(rep)
        return rep

    async def _ev_sc_put(_op: str, data: dict[str, Any]) -> None:
        if sc_put_attempts == 1 and data.get("seg_idx") == 0:
            snd = mux_sc_put.stream_senders.get(101)
            if snd is not None:
                snd.on_seg_ack({"seg_idx": 0, "confirmed_offset": 65536})
                snd.on_disconnect("simulated drop after seg 0")

    with pytest.raises(OpsletError) as ei_sc_put:
        await _put_file_via_stream(
            b"B" * 131072,
            "/tmp/seg-change-put.bin",
            mode=None,
            overwrite=True,
            chunk_size=65536,
            segment_size=65536,
            ack_timeout=0.2,
            on_progress=None,
            mux=mux_sc_put,
            rpc_fn=_rpc_sc_put,
            send_frame_fn=_noop_frame,
            send_event_fn=_ev_sc_put,
            send_file_abort_fn=_noop_abort,
        )
    assert ei_sc_put.value.code == ErrorCode.CONFLICT
    assert sc_put_attempts == 2

    mux_sc_get = _StreamMux()
    sc_get_attempts = 0
    seg0 = b"C" * 65536
    seg0_sha = hashlib.sha256(seg0).hexdigest()

    async def _rpc_sc_get(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        nonlocal sc_get_attempts
        sc_get_attempts += 1
        rep = (
            {"xfer_id": "x-gsc-1", "stream_id": 111, "offset": 0, "size": 131072, "segment_size": 65536}
            if sc_get_attempts == 1
            else {"xfer_id": "x-gsc-2", "stream_id": 112, "offset": 65536, "size": 131072, "segment_size": 131072}
        )
        if on_reply is not None:
            on_reply(rep)
        if sc_get_attempts == 1:
            async def _drive() -> None:
                await mux_sc_get.dispatch_frame(
                    Frame(kind=StreamKind.FILE_CHUNK, stream_id=111, seq=0, payload=seg0, flags=0)
                )
                await mux_sc_get.dispatch_event(
                    Envelope.event(
                        "file.seg.hash",
                        {
                            "stream_id": 111,
                            "xfer_id": "x-gsc-1",
                            "seg_idx": 0,
                            "offset": 0,
                            "len": 65536,
                            "sha256": seg0_sha,
                            "eof": False,
                        },
                    )
                )
                rcv = mux_sc_get.stream_receivers.get(111)
                if rcv is not None:
                    rcv.on_disconnect("simulated drop after seg 0")

            asyncio.create_task(_drive())
        return rep

    with pytest.raises(OpsletError) as ei_sc_get:
        await _get_file_via_stream(
            "/tmp/seg-change-get.bin",
            tmp_path / "seg_change_get.bin",
            chunk_size=65536,
            segment_size=65536,
            idle_timeout=0.2,
            on_progress=None,
            mux=mux_sc_get,
            rpc_fn=_rpc_sc_get,
            send_ack_fn=None,
            send_event_fn=None,
            send_file_abort_fn=_noop_abort,
        )
    assert ei_sc_get.value.code == ErrorCode.CONFLICT
    assert sc_get_attempts == 2

    # 6. _get_file_via_stream rejects invalid stream_id, segment_size, ack_interval without retrying.
    for bad_get_rep in (
        {"xfer_id": "x-g1", "stream_id": 0, "offset": 0, "size": 10},
        {"xfer_id": "x-g1", "stream_id": 0x100000000, "offset": 0, "size": 10},
        {"xfer_id": "x-g1", "stream_id": 120, "offset": 0, "size": 10, "ack_interval": 0},
        {"xfer_id": "x-g1", "stream_id": 120, "offset": 0, "size": 10, "ack_interval": True},
        {"xfer_id": "x-g1", "stream_id": 120, "offset": 0, "size": 10, "segment_size": -1},
    ):
        mux_bg = _StreamMux()
        bg_calls = 0

        async def _rpc_bg(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            rep: dict[str, Any] = bad_get_rep,
        ) -> dict[str, Any]:
            nonlocal bg_calls
            bg_calls += 1
            if on_reply is not None:
                on_reply(rep)
            return rep

        with pytest.raises(OpsletError) as ei_bg:
            await _get_file_via_stream(
                "/tmp/bad-get.bin",
                tmp_path / f"bad_get_{id(bad_get_rep)}.bin",
                chunk_size=4096,
                idle_timeout=1.0,
                on_progress=None,
                mux=mux_bg,
                rpc_fn=_rpc_bg,
                send_ack_fn=None,
                send_event_fn=None,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_bg.value.code == ErrorCode.BAD_REQUEST
        assert bg_calls == 1

    # 7. StreamFileReceiver rejects trailing frame after EOF and non-FILE_CHUNK frames.
    acks: list[Frame] = []

    async def _cap_ack(frame: Frame) -> None:
        acks.append(frame)

    writer_eof = AtomicFileWriter.deferred(tmp_path / "after_eof.bin")
    rcv_eof = StreamFileReceiver(
        stream_id=201,
        xfer_id="x-eof",
        local_dst=writer_eof,
        idle_timeout=5.0,
        send_ack=_cap_ack,
    )
    await rcv_eof.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=201, seq=0, payload=b"abc", flags=FLAG_EOF)
    )
    assert writer_eof.bytes_written == 3
    await rcv_eof.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=201, seq=1, payload=b"extra", flags=0)
    )
    with pytest.raises(OpsletError) as ei_eof:
        await rcv_eof.wait()
    assert ei_eof.value.code == ErrorCode.BAD_REQUEST
    assert "after eof" in ei_eof.value.msg.lower()
    assert writer_eof.bytes_written == 3
    assert any(f.is_err and f.seq == 1 for f in acks)

    writer_kind = AtomicFileWriter.deferred(tmp_path / "wrong_kind.bin")
    rcv_kind = StreamFileReceiver(
        stream_id=202,
        xfer_id="x-kind",
        local_dst=writer_kind,
        idle_timeout=5.0,
    )
    await rcv_kind.on_chunk(
        Frame(kind=StreamKind.STDOUT, stream_id=202, seq=0, payload=b"not-a-chunk", flags=FLAG_EOF)
    )
    with pytest.raises(OpsletError) as ei_kind:
        await rcv_kind.wait()
    assert ei_kind.value.code == ErrorCode.BAD_REQUEST
    assert "frame kind" in ei_kind.value.msg.lower()
    assert writer_kind.bytes_written == 0

    # 8. StreamFileReceiver fails immediately on malformed file.seg.hash instead of idling.
    for bad_hash in (
        {"seg_idx": 0, "offset": 0, "len": 3, "sha256": "short", "eof": True},
        {"seg_idx": 0, "offset": 0, "len": 3, "sha256": "g" * 64, "eof": True},
        {"seg_idx": 0, "offset": 0, "len": 3, "sha256": "00 " * 21 + "0", "eof": True},
        {"seg_idx": -1, "offset": 0, "len": 3, "sha256": "a" * 64, "eof": True},
        {"seg_idx": 0, "offset": -1, "len": 3, "sha256": "a" * 64, "eof": True},
        {"seg_idx": 0, "offset": 0, "len": -1, "sha256": "a" * 64, "eof": True},
        {"seg_idx": 0, "offset": 1.5, "len": 3, "sha256": "a" * 64, "eof": True},
        {"seg_idx": 0, "offset": 0, "len": 3, "sha256": "a" * 64, "eof": "yes"},
    ):
        rcv_h = StreamFileReceiver(
            stream_id=203,
            xfer_id="x-hash",
            local_dst=tmp_path / f"bad_hash_{id(bad_hash)}.bin",
            idle_timeout=5.0,
        )
        t0 = time.monotonic()
        await rcv_h.on_seg_hash(bad_hash)
        with pytest.raises(OpsletError) as ei_h:
            await rcv_h.wait()
        assert ei_h.value.code == ErrorCode.BAD_REQUEST
        assert time.monotonic() - t0 < 0.5

    # 9. SlidingWindowSender requires valid non-negative integer file.done.size without retrying.
    for bad_done in (
        {"xfer_id": "x-done", "stream_id": 210},
        {"xfer_id": "x-done", "stream_id": 210, "size": None},
        {"xfer_id": "x-done", "stream_id": 210, "size": "5"},
        {"xfer_id": "x-done", "stream_id": 210, "size": "not-a-num"},
        {"xfer_id": "x-done", "stream_id": 210, "size": True},
        {"xfer_id": "x-done", "stream_id": 210, "size": -1},
        {"xfer_id": "x-done", "stream_id": 210, "size": 5.5},
    ):
        mux_done = _StreamMux()
        done_calls = 0

        async def _rpc_done(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
            nonlocal done_calls
            done_calls += 1
            rep = {"xfer_id": "x-done", "stream_id": 210, "resume_id": "r-done", "offset": 0, "segment_size": 65536}
            if on_reply is not None:
                on_reply(rep)
            return rep

        async def _ev_done(_op: str, _data: dict[str, Any], done_ev: dict[str, Any] = bad_done) -> None:
            snd = mux_done.stream_senders.get(210)
            if snd is not None:
                snd.on_done(done_ev)

        t0 = time.monotonic()
        with pytest.raises(OpsletError) as ei_done:
            await _put_file_via_stream(
                b"hello",
                "/tmp/bad-done.bin",
                mode=None,
                overwrite=True,
                chunk_size=4096,
                resume_id="r-done",
                ack_timeout=1.0,
                on_progress=None,
                mux=mux_done,
                rpc_fn=_rpc_done,
                send_frame_fn=_noop_frame,
                send_event_fn=_ev_done,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_done.value.code == ErrorCode.BAD_REQUEST
        assert done_calls == 1
        assert time.monotonic() - t0 < 0.5

    # 10. Valid mismatched file.done.size still raises CHECKSUM_MISMATCH; direct sender guards
    #     non-seekable/out-of-bounds start_offset; valid redelivered file.seg.hash is ignored cleanly.
    snd_mm = SlidingWindowSender(211, "x-mm", 65536, 4)
    snd_mm.on_done({"xfer_id": "x-mm", "stream_id": 211, "size": 999})
    with pytest.raises(OpsletError) as ei_mm:
        await snd_mm.send(b"hello", _noop_frame)
    assert ei_mm.value.code == ErrorCode.CHECKSUM_MISMATCH

    snd_dns = SlidingWindowSender(212, "x-dns", 65536, 4, start_offset=65536)
    with pytest.raises(OpsletError) as ei_dns:
        await snd_dns.send(io.BytesIO(b"abc"), _noop_frame)
    assert ei_dns.value.code == ErrorCode.BAD_REQUEST

    snd_doob = SlidingWindowSender(213, "x-doob", 65536, 4, start_offset=65536)
    with pytest.raises(OpsletError) as ei_doob:
        await snd_doob.send(b"abc", _noop_frame)
    assert ei_doob.value.code == ErrorCode.BAD_REQUEST

    seg0_data = b"U" * 65536
    seg1_data = b"tail"
    seg0_hash = hashlib.sha256(seg0_data).hexdigest()
    seg1_hash = hashlib.sha256(seg1_data).hexdigest()
    dup_dst = tmp_path / "dup_seghash_ok.bin"
    rcv_dup_h = StreamFileReceiver(
        stream_id=214,
        xfer_id="x-duph",
        local_dst=dup_dst,
        expected_size=len(seg0_data) + len(seg1_data),
        segment_size=65536,
        idle_timeout=2.0,
    )
    await rcv_dup_h.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=214, seq=0, payload=seg0_data, flags=0)
    )
    await rcv_dup_h.on_seg_hash(
        {"seg_idx": 0, "offset": 0, "len": len(seg0_data), "sha256": seg0_hash, "eof": False}
    )
    await rcv_dup_h.on_seg_hash(
        {"seg_idx": 0, "offset": 0, "len": len(seg0_data), "sha256": seg0_hash, "eof": False}
    )
    await rcv_dup_h.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=214, seq=1, payload=seg1_data, flags=FLAG_EOF)
    )
    await rcv_dup_h.on_seg_hash(
        {
            "seg_idx": 1,
            "offset": len(seg0_data),
            "len": len(seg1_data),
            "sha256": seg1_hash,
            "eof": True,
        }
    )
    await rcv_dup_h.on_done(
        {"stream_id": 214, "xfer_id": "x-duph", "size": len(seg0_data) + len(seg1_data)}
    )
    dup_res = await rcv_dup_h.wait()
    assert dup_res.size == len(seg0_data) + len(seg1_data)

    # 11. Optional integer fields in file.put.init / file.get.init reject explicit None,
    #     while omitting them falls back to defaults; file.seg.hash rejects eof: None and defaults when omitted.
    for bad_null_put in (
        {"xfer_id": "x-np", "stream_id": 220, "offset": None},
        {"xfer_id": "x-np", "stream_id": 220, "segment_size": None},
        {"xfer_id": "x-np", "stream_id": 220, "chunk_size": None},
        {"xfer_id": "x-np", "stream_id": 220, "window": None},
    ):
        mux_np = _StreamMux()
        np_calls = 0

        async def _rpc_np(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            rep: dict[str, Any] = bad_null_put,
        ) -> dict[str, Any]:
            nonlocal np_calls
            np_calls += 1
            if on_reply is not None:
                on_reply(rep)
            return rep

        with pytest.raises(OpsletError) as ei_np:
            await _put_file_via_stream(
                b"hello",
                "/tmp/null-put.bin",
                mode=None,
                overwrite=True,
                chunk_size=4096,
                resume_id="r-np",
                ack_timeout=1.0,
                on_progress=None,
                mux=mux_np,
                rpc_fn=_rpc_np,
                send_frame_fn=_noop_frame,
                send_event_fn=_noop_event,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_np.value.code == ErrorCode.BAD_REQUEST
        assert np_calls == 1

    for bad_null_get in (
        {"xfer_id": "x-ng", "stream_id": 221, "offset": None},
        {"xfer_id": "x-ng", "stream_id": 221, "segment_size": None},
        {"xfer_id": "x-ng", "stream_id": 221, "ack_interval": None},
        {"xfer_id": "x-ng", "stream_id": 221, "size": None},
        {"xfer_id": "x-ng", "stream_id": 221, "mtime_ms": None},
    ):
        mux_ng = _StreamMux()
        ng_calls = 0

        async def _rpc_ng(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            rep: dict[str, Any] = bad_null_get,
        ) -> dict[str, Any]:
            nonlocal ng_calls
            ng_calls += 1
            if on_reply is not None:
                on_reply(rep)
            return rep

        with pytest.raises(OpsletError) as ei_ng:
            await _get_file_via_stream(
                "/tmp/null-get.bin",
                tmp_path / f"null_get_{id(bad_null_get)}.bin",
                chunk_size=4096,
                idle_timeout=1.0,
                on_progress=None,
                mux=mux_ng,
                rpc_fn=_rpc_ng,
                send_ack_fn=None,
                send_event_fn=None,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_ng.value.code == ErrorCode.BAD_REQUEST
        assert ng_calls == 1

    # Omitted optional fields in file.put.init fall back to defaults and succeed.
    mux_op = _StreamMux()

    async def _rpc_op(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        rep = {"xfer_id": "x-op", "stream_id": 222}
        if on_reply is not None:
            on_reply(rep)
        return rep

    async def _ev_op(_op: str, _data: dict[str, Any]) -> None:
        snd = mux_op.stream_senders.get(222)
        if snd is not None:
            snd.on_done({"xfer_id": "x-op", "stream_id": 222, "size": 5})

    op_res = await _put_file_via_stream(
        b"hello",
        "/tmp/omit-put.bin",
        mode=None,
        overwrite=True,
        chunk_size=4096,
        ack_timeout=1.0,
        on_progress=None,
        mux=mux_op,
        rpc_fn=_rpc_op,
        send_frame_fn=_noop_frame,
        send_event_fn=_ev_op,
        send_file_abort_fn=_noop_abort,
    )
    assert op_res.size == 5

    # Omitted optional fields in file.get.init and omitted eof in file.seg.hash fall back to defaults.
    mux_og = _StreamMux()
    og_seg0 = b"1" * 65536
    og_seg1 = b"end"
    og_seg0_sha = hashlib.sha256(og_seg0).hexdigest()
    og_seg1_sha = hashlib.sha256(og_seg1).hexdigest()

    async def _rpc_og(_op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None) -> dict[str, Any]:
        rep = {"xfer_id": "x-og", "stream_id": 223}
        if on_reply is not None:
            on_reply(rep)

        async def _drive_og() -> None:
            await mux_og.dispatch_frame(
                Frame(kind=StreamKind.FILE_CHUNK, stream_id=223, seq=0, payload=og_seg0, flags=0)
            )
            await mux_og.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "stream_id": 223,
                        "xfer_id": "x-og",
                        "seg_idx": 0,
                        "offset": 0,
                        "len": len(og_seg0),
                        "sha256": og_seg0_sha,
                    },
                )
            )
            await mux_og.dispatch_frame(
                Frame(kind=StreamKind.FILE_CHUNK, stream_id=223, seq=1, payload=og_seg1, flags=FLAG_EOF)
            )
            await mux_og.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "stream_id": 223,
                        "xfer_id": "x-og",
                        "seg_idx": 1,
                        "offset": len(og_seg0),
                        "len": len(og_seg1),
                        "sha256": og_seg1_sha,
                        "eof": True,
                    },
                )
            )
            await mux_og.dispatch_event(
                Envelope.event(
                    "file.done",
                    {"stream_id": 223, "xfer_id": "x-og", "size": len(og_seg0) + len(og_seg1)},
                )
            )

        asyncio.create_task(_drive_og())
        return rep

    og_res = await _get_file_via_stream(
        "/tmp/omit-get.bin",
        tmp_path / "omit_get.bin",
        chunk_size=65536,
        segment_size=65536,
        idle_timeout=2.0,
        on_progress=None,
        mux=mux_og,
        rpc_fn=_rpc_og,
        send_ack_fn=None,
        send_event_fn=None,
        send_file_abort_fn=_noop_abort,
    )
    assert og_res.size == len(og_seg0) + len(og_seg1)

    # Explicit eof: None in file.seg.hash fails immediately with BAD_REQUEST.
    rcv_null_eof = StreamFileReceiver(
        stream_id=224,
        xfer_id="x-neh",
        local_dst=tmp_path / "null_eof_hash.bin",
        idle_timeout=5.0,
    )
    t0 = time.monotonic()
    await rcv_null_eof.on_seg_hash(
        {"seg_idx": 0, "offset": 0, "len": 3, "sha256": "a" * 64, "eof": None}
    )
    with pytest.raises(OpsletError) as ei_neh:
        await rcv_null_eof.wait()
    assert ei_neh.value.code == ErrorCode.BAD_REQUEST
    assert time.monotonic() - t0 < 0.5

    # 12. Positive boundaries: empty file (total_size == 0) and offset == total_size (non-multiple of segment_size).
    for src_bytes, start_off, sid in (
        (b"", 0, 225),
        (b"b" * 70000, 70000, 226),
    ):
        mux_pb = _StreamMux()
        pb_frames: list[Frame] = []
        pb_events: list[tuple[str, dict[str, Any]]] = []

        async def _rpc_pb(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            s_id: int = sid,
            off: int = start_off,
        ) -> dict[str, Any]:
            rep = {
                "xfer_id": f"x-pb-{s_id}",
                "stream_id": s_id,
                "resume_id": f"r-pb-{s_id}",
                "offset": off,
                "segment_size": 65536,
            }
            if on_reply is not None:
                on_reply(rep)
            return rep

        async def _send_pb_frame(f: Frame, out: list[Frame] = pb_frames) -> None:
            out.append(f)

        async def _send_pb_event(
            op: str,
            ev: dict[str, Any],
            out: list[tuple[str, dict[str, Any]]] = pb_events,
            mux_ref: _StreamMux = mux_pb,
            s_id: int = sid,
            total: int = len(src_bytes),
        ) -> None:
            out.append((op, ev))
            snd = mux_ref.stream_senders.get(s_id)
            if snd is not None:
                snd.on_done({"xfer_id": f"x-pb-{s_id}", "stream_id": s_id, "size": total})

        pb_res = await _put_file_via_stream(
            src_bytes,
            f"/tmp/pos-boundary-{sid}.bin",
            mode=None,
            overwrite=True,
            chunk_size=4096,
            segment_size=65536,
            resume_id=f"r-pb-{sid}",
            ack_timeout=1.0,
            on_progress=None,
            mux=mux_pb,
            rpc_fn=_rpc_pb,
            send_frame_fn=_send_pb_frame,
            send_event_fn=_send_pb_event,
            send_file_abort_fn=_noop_abort,
        )
        assert pb_res.size == len(src_bytes)
        assert len(pb_frames) == 1
        assert pb_frames[0].payload == b""
        assert pb_frames[0].is_eof
        assert len(pb_events) == 1
        assert pb_events[0][1]["offset"] == start_off
        assert pb_events[0][1]["len"] == 0
        assert pb_events[0][1]["eof"] is True

    # 13. file.seg.hash bounds checks: len > segment_size, offset > expected_size, offset + len > expected_size.
    for oob_hash in (
        {"seg_idx": 0, "offset": 0, "len": 65537, "sha256": "a" * 64, "eof": False},
        {"seg_idx": 1, "offset": 70001, "len": 0, "sha256": "a" * 64, "eof": True},
        {"seg_idx": 1, "offset": 65536, "len": 4465, "sha256": "a" * 64, "eof": True},
    ):
        rcv_oob = StreamFileReceiver(
            stream_id=227,
            xfer_id="x-oob",
            local_dst=tmp_path / f"oob_hash_{id(oob_hash)}.bin",
            expected_size=70000,
            segment_size=65536,
            idle_timeout=5.0,
        )
        t0 = time.monotonic()
        await rcv_oob.on_seg_hash(oob_hash)
        with pytest.raises(OpsletError) as ei_oob:
            await rcv_oob.wait()
        assert ei_oob.value.code == ErrorCode.BAD_REQUEST
        assert time.monotonic() - t0 < 0.5

    # 14. _get_file_via_stream does 0 retries on trailing frame after EOF, non-FILE_CHUNK frame
    #     (with FLAG_ERR ACK), and malformed file.seg.hash.
    for scenario in ("after-eof", "non-file-chunk", "malformed-seg-hash"):
        mux_nr = _StreamMux()
        nr_acks: list[Frame] = []
        nr_calls = 0
        nr_sid = 230

        async def _cap_nr_ack(f: Frame, out: list[Frame] = nr_acks) -> None:
            out.append(f)

        async def _rpc_nr(
            _op: str,
            _data: dict[str, Any],
            *,
            timeout: float,
            on_reply: Any = None,
            sc: str = scenario,
            mux_ref: _StreamMux = mux_nr,
        ) -> dict[str, Any]:
            nonlocal nr_calls
            nr_calls += 1
            rep = {
                "xfer_id": f"x-nr-{sc}",
                "stream_id": nr_sid,
                "offset": 0,
                "size": 10,
                "segment_size": 65536,
            }
            if on_reply is not None:
                on_reply(rep)

            async def _drive_nr() -> None:
                if sc == "after-eof":
                    await mux_ref.dispatch_frame(
                        Frame(
                            kind=StreamKind.FILE_CHUNK,
                            stream_id=nr_sid,
                            seq=0,
                            payload=b"0123456789",
                            flags=FLAG_EOF,
                        )
                    )
                    await mux_ref.dispatch_frame(
                        Frame(
                            kind=StreamKind.FILE_CHUNK,
                            stream_id=nr_sid,
                            seq=1,
                            payload=b"x",
                            flags=0,
                        )
                    )
                elif sc == "non-file-chunk":
                    await mux_ref.dispatch_frame(
                        Frame(
                            kind=StreamKind.STDOUT,
                            stream_id=nr_sid,
                            seq=0,
                            payload=b"bad",
                            flags=0,
                        )
                    )
                else:
                    await mux_ref.dispatch_event(
                        Envelope.event(
                            "file.seg.hash",
                            {
                                "stream_id": nr_sid,
                                "xfer_id": f"x-nr-{sc}",
                                "seg_idx": 0,
                                "offset": 0,
                                "len": 65537,
                                "sha256": "a" * 64,
                                "eof": True,
                            },
                        )
                    )

            asyncio.create_task(_drive_nr())
            return rep

        with pytest.raises(OpsletError) as ei_nr:
            await _get_file_via_stream(
                f"/tmp/{scenario}.bin",
                tmp_path / f"get_noretry_{scenario}.bin",
                chunk_size=4096,
                segment_size=65536,
                idle_timeout=2.0,
                on_progress=None,
                mux=mux_nr,
                rpc_fn=_rpc_nr,
                send_ack_fn=_cap_nr_ack,
                send_event_fn=None,
                send_file_abort_fn=_noop_abort,
            )
        assert ei_nr.value.code == ErrorCode.BAD_REQUEST
        assert nr_calls == 1
        if scenario == "after-eof":
            assert any(f.is_err and f.seq == 1 for f in nr_acks)
        elif scenario == "non-file-chunk":
            assert any(f.is_err and f.seq == 0 for f in nr_acks)


@pytest.mark.asyncio
async def test_stream_file_receiver_fail_serialized_with_lock_and_non_blocking_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"hello serialized commit world!"
    payload_sha = hashlib.sha256(payload).hexdigest()

    async def _noop_abort(_x: str, _s: int, _r: str, _rid: str | None) -> None:
        return None

    class _GatedCommitWriter(AtomicFileWriter):
        def __init__(
            self,
            target: Path,
            entered: threading.Event,
            release: threading.Event,
            *,
            fail_exc: Exception | None = None,
        ) -> None:
            super().__init__(target, deferred=True)
            self._entered = entered
            self._release = release
            self._fail_exc = fail_exc

        def commit(self) -> Any:
            with self._io_lock:
                self._entered.set()
                assert self._release.wait(timeout=5.0)
                if self._fail_exc is not None:
                    self._abort_locked()
                    raise self._fail_exc
            return super().commit()

    # 1. on_disconnect / on_abort / abort during in-flight commit() must not block the event loop
    #    and must resolve wait() consistently with the committed file on disk.
    for trigger in ("disconnect", "abort_event", "abort_method"):
        dst = tmp_path / f"commit_race_{trigger}.bin"
        entered = threading.Event()
        release = threading.Event()
        writer = _GatedCommitWriter(dst, entered, release)
        rcv = StreamFileReceiver(
            stream_id=301,
            xfer_id=f"x-cr-{trigger}",
            local_dst=writer,
            expected_size=len(payload),
            idle_timeout=2.0,
            auto_abort_writer=True,
        )
        await rcv.on_chunk(
            Frame(kind=StreamKind.FILE_CHUNK, stream_id=301, seq=0, payload=payload, flags=FLAG_EOF)
        )
        await rcv.on_seg_hash(
            {
                "seg_idx": 0,
                "offset": 0,
                "len": len(payload),
                "sha256": payload_sha,
                "eof": True,
            }
        )
        done_task = asyncio.create_task(
            rcv.on_done({"xfer_id": rcv.xfer_id, "stream_id": 301, "size": len(payload)})
        )
        wait_task = asyncio.create_task(rcv.wait())
        await asyncio.to_thread(entered.wait, 2.0)
        assert entered.is_set()

        t0 = time.monotonic()
        if trigger == "disconnect":
            rcv.on_disconnect("dropped mid-commit")
        elif trigger == "abort_event":
            rcv.on_abort({"code": ErrorCode.INTERNAL_ERROR, "reason": "aborted mid-commit"})
        else:
            rcv.abort("cancelled mid-commit")
        # Event loop must stay responsive while commit() holds _io_lock.
        canary_ticks = 0
        for _ in range(3):
            await asyncio.sleep(0.005)
            canary_ticks += 1
        elapsed = time.monotonic() - t0
        assert canary_ticks == 3
        assert elapsed < 0.5
        assert not wait_task.done()

        release.set()
        await done_task
        res = await wait_task
        await rcv.drain()
        assert res.size == len(payload)
        assert res.xfer_id == rcv.xfer_id
        assert dst.read_bytes() == payload
        assert not list(tmp_path.glob(f".{dst.name}.opslet.*.tmp"))
        assert rcv._fail_task is None
        assert not rcv._pending_tasks

    # 2. Slow commit() exceeding idle_timeout must not trigger spurious idle timeout.
    dst_slow = tmp_path / "commit_slow_idle.bin"
    entered_slow = threading.Event()
    release_slow = threading.Event()
    writer_slow = _GatedCommitWriter(dst_slow, entered_slow, release_slow)
    rcv_slow = StreamFileReceiver(
        stream_id=302,
        xfer_id="x-slow-idle",
        local_dst=writer_slow,
        expected_size=len(payload),
        idle_timeout=0.05,
        auto_abort_writer=True,
    )
    wait_slow = asyncio.create_task(rcv_slow.wait())
    await rcv_slow.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=302, seq=0, payload=payload, flags=FLAG_EOF)
    )
    await rcv_slow.on_seg_hash(
        {
            "seg_idx": 0,
            "offset": 0,
            "len": len(payload),
            "sha256": payload_sha,
            "eof": True,
        }
    )
    done_slow = asyncio.create_task(
        rcv_slow.on_done({"xfer_id": "x-slow-idle", "stream_id": 302, "size": len(payload)})
    )
    await asyncio.to_thread(entered_slow.wait, 2.0)
    await asyncio.sleep(0.12)
    assert not wait_slow.done()
    release_slow.set()
    await done_slow
    res_slow = await wait_slow
    assert res_slow.size == len(payload)
    assert dst_slow.read_bytes() == payload

    # 3. on_disconnect() during in-flight write() (auto_abort_writer=True) must not block event loop,
    #    must prevent commit(), clean up .tmp off-loop, and reject wait() with the disconnect error.
    class _GatedWriteWriter(AtomicFileWriter):
        def __init__(self, target: Path, entered: threading.Event, release: threading.Event) -> None:
            super().__init__(target, deferred=True)
            self._entered = entered
            self._release = release
            self.commit_called = False

        def write(self, data: bytes) -> None:
            with self._io_lock:
                self._ensure_open()
                self._entered.set()
                assert self._release.wait(timeout=5.0)
            super().write(data)

        def commit(self) -> Any:
            self.commit_called = True
            return super().commit()

    dst_wr = tmp_path / "write_race.bin"
    wr_entered = threading.Event()
    wr_release = threading.Event()
    writer_wr = _GatedWriteWriter(dst_wr, wr_entered, wr_release)
    rcv_wr = StreamFileReceiver(
        stream_id=303,
        xfer_id="x-wr",
        local_dst=writer_wr,
        expected_size=len(payload),
        idle_timeout=2.0,
        auto_abort_writer=True,
    )
    chunk_task = asyncio.create_task(
        rcv_wr.on_chunk(
            Frame(kind=StreamKind.FILE_CHUNK, stream_id=303, seq=0, payload=payload, flags=FLAG_EOF)
        )
    )
    await asyncio.to_thread(wr_entered.wait, 2.0)
    assert wr_entered.is_set()
    assert writer_wr.tmp_path is not None and writer_wr.tmp_path.exists()
    tmp_wr_path = writer_wr.tmp_path

    t0 = time.monotonic()
    rcv_wr.on_disconnect("dropped mid-write")
    # Event loop must stay responsive while write() still holds _io_lock.
    await asyncio.sleep(0.01)
    assert time.monotonic() - t0 < 0.5
    assert not rcv_wr._finished.done()

    wr_release.set()
    await chunk_task
    await rcv_wr.on_seg_hash(
        {
            "seg_idx": 0,
            "offset": 0,
            "len": len(payload),
            "sha256": payload_sha,
            "eof": True,
        }
    )
    await rcv_wr.on_done({"xfer_id": "x-wr", "stream_id": 303, "size": len(payload)})
    with pytest.raises(OpsletError) as ei_wr:
        await rcv_wr.wait()
    await rcv_wr.drain()
    assert ei_wr.value.code == ErrorCode.INTERNAL_ERROR
    assert "dropped mid-write" in str(ei_wr.value)
    assert not writer_wr.commit_called
    assert not dst_wr.exists()
    assert not tmp_wr_path.exists()
    assert writer_wr.is_closed

    # 4. Cancelling on_done() while commit() is running must not block event loop and must settle
    #    wait() according to the real commit outcome (both success and disk error).
    for fail_exc in (None, OSError("simulated disk full during commit")):
        dst_can = tmp_path / f"commit_cancel_{'err' if fail_exc else 'ok'}.bin"
        can_entered = threading.Event()
        can_release = threading.Event()
        writer_can = _GatedCommitWriter(dst_can, can_entered, can_release, fail_exc=fail_exc)
        rcv_can = StreamFileReceiver(
            stream_id=304,
            xfer_id="x-can",
            local_dst=writer_can,
            expected_size=len(payload),
            idle_timeout=2.0,
            auto_abort_writer=True,
        )
        await rcv_can.on_chunk(
            Frame(kind=StreamKind.FILE_CHUNK, stream_id=304, seq=0, payload=payload, flags=FLAG_EOF)
        )
        await rcv_can.on_seg_hash(
            {
                "seg_idx": 0,
                "offset": 0,
                "len": len(payload),
                "sha256": payload_sha,
                "eof": True,
            }
        )
        done_can = asyncio.create_task(
            rcv_can.on_done({"xfer_id": "x-can", "stream_id": 304, "size": len(payload)})
        )
        await asyncio.to_thread(can_entered.wait, 2.0)

        t0 = time.monotonic()
        done_can.cancel()
        with pytest.raises(asyncio.CancelledError):
            await done_can
        await asyncio.sleep(0.01)
        assert time.monotonic() - t0 < 0.5

        can_release.set()
        if fail_exc is None:
            res_can = await rcv_can.wait()
            assert res_can.size == len(payload)
            assert dst_can.read_bytes() == payload
        else:
            with pytest.raises(OSError, match="simulated disk full during commit"):
                await rcv_can.wait()
            assert rcv_can._non_recoverable is True
            assert not dst_can.exists()
        await rcv_can.drain()

    # 5. _get_file_via_stream() with StreamMux.fail_all() during commit() returns success
    #    consistently with the committed file on disk (no spurious error or retry).
    dst_mux = tmp_path / "get_file_commit_fail_all.bin"
    mux_entered = threading.Event()
    mux_release = threading.Event()
    orig_commit = AtomicFileWriter.commit

    def _gated_commit(self: AtomicFileWriter) -> Any:
        if self._final_path == dst_mux:
            with self._io_lock:
                mux_entered.set()
                assert mux_release.wait(timeout=5.0)
        return orig_commit(self)

    monkeypatch.setattr(AtomicFileWriter, "commit", _gated_commit)
    mux_cr = _StreamMux()
    rpc_calls = 0

    async def _rpc_cr(
        _op: str, _data: dict[str, Any], *, timeout: float, on_reply: Any = None
    ) -> dict[str, Any]:
        nonlocal rpc_calls
        rpc_calls += 1
        rep = {
            "xfer_id": "x-mux-cr",
            "stream_id": 305,
            "offset": 0,
            "size": len(payload),
            "segment_size": 65536,
        }
        if on_reply is not None:
            on_reply(rep)

        async def _drive_cr() -> None:
            await mux_cr.dispatch_frame(
                Frame(
                    kind=StreamKind.FILE_CHUNK,
                    stream_id=305,
                    seq=0,
                    payload=payload,
                    flags=FLAG_EOF,
                )
            )
            await mux_cr.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "stream_id": 305,
                        "xfer_id": "x-mux-cr",
                        "seg_idx": 0,
                        "offset": 0,
                        "len": len(payload),
                        "sha256": payload_sha,
                        "eof": True,
                    },
                )
            )
            await mux_cr.dispatch_event(
                Envelope.event(
                    "file.done",
                    {"stream_id": 305, "xfer_id": "x-mux-cr", "size": len(payload)},
                )
            )

        asyncio.create_task(_drive_cr())
        return rep

    get_task = asyncio.create_task(
        _get_file_via_stream(
            "/tmp/commit-race.bin",
            dst_mux,
            chunk_size=4096,
            segment_size=65536,
            idle_timeout=2.0,
            on_progress=None,
            mux=mux_cr,
            rpc_fn=_rpc_cr,
            send_ack_fn=None,
            send_event_fn=None,
            send_file_abort_fn=_noop_abort,
        )
    )
    await asyncio.to_thread(mux_entered.wait, 2.0)
    t0 = time.monotonic()
    mux_cr.fail_all("ws disconnected during commit")
    await asyncio.sleep(0.01)
    assert time.monotonic() - t0 < 0.5
    assert not get_task.done()

    mux_release.set()
    res_mux = await get_task
    assert rpc_calls == 1
    assert res_mux.size == len(payload)
    assert dst_mux.read_bytes() == payload

    # 6. Ack-timer flush failure must not self-cancel before aborting writer and settling _finished.
    dst_ack = tmp_path / "ack_timer_fail.bin"

    async def _boom_ack(_f: Frame) -> None:
        raise RuntimeError("ack send boom")

    rcv_ack = StreamFileReceiver(
        stream_id=306,
        xfer_id="x-ack-fail",
        local_dst=dst_ack,
        expected_size=100,
        ack_interval=10,
        send_ack=_boom_ack,
        idle_timeout=2.0,
        auto_abort_writer=True,
    )
    await rcv_ack.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=306, seq=0, payload=b"part", flags=0)
    )
    assert rcv_ack._writer.tmp_path is not None and rcv_ack._writer.tmp_path.exists()
    tmp_ack_path = rcv_ack._writer.tmp_path
    rcv_ack._on_ack_timer()
    with pytest.raises(OpsletError) as ei_ack:
        await rcv_ack.wait()
    await rcv_ack.drain()
    assert ei_ack.value.code == ErrorCode.INTERNAL_ERROR
    assert "ack send boom" in str(ei_ack.value)
    assert not tmp_ack_path.exists()
    assert rcv_ack._writer.is_closed

    # 7. Cancelling wait() after on_disconnect() or idle_timeout while write() holds _lock must
    #    not cancel _finished, must not block event loop, and must still abort writer & clean .tmp.
    for trigger in ("disconnect", "idle_timeout"):
        dst_wc = tmp_path / f"write_wait_cancel_{trigger}.bin"
        wc_entered = threading.Event()
        wc_release = threading.Event()
        writer_wc = _GatedWriteWriter(dst_wc, wc_entered, wc_release)
        rcv_wc = StreamFileReceiver(
            stream_id=307,
            xfer_id=f"x-wc-{trigger}",
            local_dst=writer_wc,
            expected_size=len(payload),
            idle_timeout=0.05 if trigger == "idle_timeout" else 2.0,
            auto_abort_writer=True,
        )
        wait_wc = asyncio.create_task(rcv_wc.wait())
        chunk_wc = asyncio.create_task(
            rcv_wc.on_chunk(
                Frame(
                    kind=StreamKind.FILE_CHUNK,
                    stream_id=307,
                    seq=0,
                    payload=payload,
                    flags=FLAG_EOF,
                )
            )
        )
        await asyncio.to_thread(wc_entered.wait, 2.0)
        assert writer_wc.tmp_path is not None and writer_wc.tmp_path.exists()
        tmp_wc_path = writer_wc.tmp_path

        if trigger == "disconnect":
            rcv_wc.on_disconnect("dropped before wait cancel")
            await asyncio.sleep(0.01)
        else:
            for _ in range(50):
                if rcv_wc._aborting_err is not None:
                    break
                await asyncio.sleep(0.01)
            assert rcv_wc._aborting_err is not None
            await asyncio.sleep(0)

        t0 = time.monotonic()
        wait_wc.cancel()
        with pytest.raises(asyncio.CancelledError):
            await wait_wc
        await asyncio.sleep(0.01)
        assert time.monotonic() - t0 < 0.5
        assert not rcv_wc._finished.cancelled()
        assert not rcv_wc._finished.done()

        wc_release.set()
        await chunk_wc
        await rcv_wc.drain()
        assert not rcv_wc._finished.cancelled()
        assert rcv_wc._finished.done()
        exc_wc = rcv_wc._finished.exception()
        assert isinstance(exc_wc, OpsletError)
        if trigger == "disconnect":
            assert "dropped before wait cancel" in str(exc_wc)
        else:
            assert exc_wc.code == ErrorCode.TIMEOUT
        assert writer_wc.is_closed
        assert not tmp_wc_path.exists()
        assert not dst_wc.exists()
        assert rcv_wc._fail_task is None
        assert not rcv_wc._pending_tasks

    # 8. Cancelling wait() (and optionally on_done()) during in-flight commit() must not block
    #    event loop or cancel _finished, and must settle according to the real commit() outcome.
    for idx, (cancel_done, fail_exc) in enumerate(
        (
            (False, None),
            (True, None),
            (True, OSError("simulated disk error on wait+done cancel")),
        )
    ):
        dst_cw = tmp_path / f"commit_wait_cancel_{idx}.bin"
        cw_entered = threading.Event()
        cw_release = threading.Event()
        writer_cw = _GatedCommitWriter(dst_cw, cw_entered, cw_release, fail_exc=fail_exc)
        rcv_cw = StreamFileReceiver(
            stream_id=308,
            xfer_id=f"x-cw-{idx}",
            local_dst=writer_cw,
            expected_size=len(payload),
            idle_timeout=2.0,
            auto_abort_writer=True,
        )
        await rcv_cw.on_chunk(
            Frame(kind=StreamKind.FILE_CHUNK, stream_id=308, seq=0, payload=payload, flags=FLAG_EOF)
        )
        await rcv_cw.on_seg_hash(
            {
                "seg_idx": 0,
                "offset": 0,
                "len": len(payload),
                "sha256": payload_sha,
                "eof": True,
            }
        )
        done_cw = asyncio.create_task(
            rcv_cw.on_done({"xfer_id": rcv_cw.xfer_id, "stream_id": 308, "size": len(payload)})
        )
        wait_cw = asyncio.create_task(rcv_cw.wait())
        await asyncio.to_thread(cw_entered.wait, 2.0)
        await asyncio.sleep(0.01)

        t0 = time.monotonic()
        wait_cw.cancel()
        with pytest.raises(asyncio.CancelledError):
            await wait_cw
        assert not rcv_cw._finished.cancelled()
        if cancel_done:
            done_cw.cancel()
            with pytest.raises(asyncio.CancelledError):
                await done_cw
            assert not rcv_cw._finished.cancelled()
        await asyncio.sleep(0.01)
        assert time.monotonic() - t0 < 0.5

        cw_release.set()
        if not cancel_done:
            await done_cw
        await rcv_cw.drain()
        assert not rcv_cw._finished.cancelled()
        assert rcv_cw._finished.done()
        if fail_exc is None:
            res_cw = await rcv_cw.wait()
            assert res_cw.size == len(payload)
            assert res_cw.xfer_id == rcv_cw.xfer_id
            assert dst_cw.read_bytes() == payload
        else:
            with pytest.raises(OSError, match="simulated disk error on wait\\+done cancel"):
                await rcv_cw.wait()
            assert rcv_cw._non_recoverable is True
            assert not dst_cw.exists()
        assert not list(tmp_path.glob(f".{dst_cw.name}.opslet.*.tmp"))
        assert rcv_cw._fail_task is None
        assert not rcv_cw._pending_tasks

    # 9. Concurrent abort() + drain() while _on_ack_timer._flush() is executing async writer.abort()
    #    inside _fail_locked() must wait for writer.abort() to finish without cancelling _flush().
    class _GatedAbortWriter(AtomicFileWriter):
        def __init__(self, target: Path, entered: threading.Event, release: threading.Event) -> None:
            super().__init__(target, deferred=True)
            self._entered = entered
            self._release = release
            self.abort_finished = False

        def abort(self) -> None:
            self._entered.set()
            assert self._release.wait(timeout=5.0)
            super().abort()
            self.abort_finished = True

    dst_ab = tmp_path / "ack_timer_abort_drain.bin"
    ab_entered = threading.Event()
    ab_release = threading.Event()
    writer_ab = _GatedAbortWriter(dst_ab, ab_entered, ab_release)
    rcv_ab = StreamFileReceiver(
        stream_id=309,
        xfer_id="x-ack-drain",
        local_dst=writer_ab,
        expected_size=100,
        ack_interval=10,
        send_ack=_boom_ack,
        idle_timeout=2.0,
        auto_abort_writer=True,
    )
    await rcv_ab.on_chunk(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=309, seq=0, payload=b"part", flags=0)
    )
    assert writer_ab.tmp_path is not None and writer_ab.tmp_path.exists()
    tmp_ab_path = writer_ab.tmp_path

    rcv_ab._on_ack_timer()
    await asyncio.to_thread(ab_entered.wait, 2.0)
    assert ab_entered.is_set()
    assert not rcv_ab._pending_tasks

    rcv_ab.abort("concurrent abort during flush fail")
    drain_ab = asyncio.create_task(rcv_ab.drain())
    await asyncio.sleep(0.02)
    assert not drain_ab.done()
    assert not writer_ab.abort_finished
    assert not rcv_ab._finished.done()

    ab_release.set()
    await drain_ab
    assert writer_ab.abort_finished
    assert writer_ab.is_closed
    assert not tmp_ab_path.exists()
    assert not dst_ab.exists()
    assert rcv_ab._fail_task is None
    assert not rcv_ab._pending_tasks
    with pytest.raises(OpsletError) as ei_ab:
        await rcv_ab.wait()
    assert ei_ab.value.code == ErrorCode.INTERNAL_ERROR
    assert "ack send boom" in str(ei_ab.value)


@pytest.mark.asyncio
async def test_http_url_upload_param_and_task_id_validation() -> None:
    from opslet_sdk._http_transport import _build_http_base
    from opslet_sdk.client import _build_ws_url

    # 1. URL builders strip #fragment cleanly.
    assert (
        _build_http_base("http://127.0.0.1:8080/prefix?a=1#frag")
        == "http://127.0.0.1:8080/prefix"
    )
    assert (
        _build_http_base("ws://127.0.0.1:8080/prefix/v1/ws?x=2#section")
        == "http://127.0.0.1:8080/prefix"
    )
    assert (
        _build_ws_url("http://127.0.0.1:8080/prefix?k=v#frag")
        == "ws://127.0.0.1:8080/prefix/v1/ws?k=v"
    )

    state: dict[str, Any] = {
        "init_resp": {
            "upload_id": "0123456789abcdef0123456789abcdef",
            "resume_id": "0123456789abcdef0123456789abcdef",
            "offset": 0,
            "segment_size": 4,
        },
        "spawn_task_id": "t-1",
        "init_calls": 0,
        "follow_up_upload_calls": 0,
        "log_calls": 0,
        "seen_paths": [],
    }

    async def _handle_conn(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                head_raw = await reader.readuntil(b"\r\n\r\n")
                head_lines = head_raw.decode("latin1").split("\r\n")
                req_line = head_lines[0].split(" ")
                method = req_line[0]
                target = req_line[1]
                if "?" in target:
                    req_path, raw_query = target.split("?", 1)
                else:
                    req_path, raw_query = target, ""
                req_hdrs: dict[str, str] = {}
                for line in head_lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        req_hdrs[k.strip().lower()] = v.strip()
                cl = int(req_hdrs.get("content-length", "0"))
                req_body = await reader.readexactly(cl) if cl > 0 else b""
                state["seen_paths"].append(f"{method} {req_path}")

                req_ctx = HttpReqContext(
                    method=method,
                    path=req_path,
                    raw_query=raw_query,
                    node_id="",
                    req_nonce=req_hdrs.get("x-opslet-nonce", ""),
                    req_content_sha256=sha256_hex(req_body),
                    req_ts=wall_ms(),
                    sk=TOKEN,
                )

                def _send_resp(
                    status: int,
                    reason: str,
                    body: bytes,
                    extra_headers: dict[str, str] | None = None,
                ) -> None:
                    sig_hdrs = build_http_resp_headers(req_ctx, status, sha256_hex(body))
                    hdrs = {
                        "Content-Length": str(len(body)),
                        "Connection": "keep-alive",
                        **sig_hdrs,
                        **(extra_headers or {}),
                    }
                    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(
                        f"{k}: {v}\r\n" for k, v in hdrs.items()
                    )
                    writer.write(head.encode("ascii") + b"\r\n" + body)

                if method == "POST" and req_path == "/v1/file/upload/init":
                    state["init_calls"] += 1
                    resp_body = json.dumps(state["init_resp"]).encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                elif method == "PUT" and req_path.startswith("/v1/file/upload/"):
                    state["follow_up_upload_calls"] += 1
                    off = int(raw_query.split("=", 1)[1]) if "offset=" in raw_query else 0
                    resp_body = json.dumps({"offset": off + len(req_body)}).encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                elif (
                    method == "POST"
                    and req_path.startswith("/v1/file/upload/")
                    and req_path.endswith("/commit")
                ):
                    state["follow_up_upload_calls"] += 1
                    parsed = json.loads(req_body.decode("utf-8"))
                    resp_body = json.dumps({"size": parsed["size"]}).encode("utf-8")
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                elif method == "DELETE" and req_path.startswith("/v1/file/upload/"):
                    state["follow_up_upload_calls"] += 1
                    _send_resp(200, "OK", b"{}", {"Content-Type": "application/json"})
                elif (
                    method == "GET"
                    and req_path.startswith("/v1/tasks/")
                    and req_path.endswith("/log")
                ):
                    state["log_calls"] += 1
                    resp_body = (
                        Envelope.resp_ok(
                            "log-1",
                            "exec.log",
                            {"data": "ok\n", "next_offset": 3, "finished": True},
                        )
                        .to_json()
                        .encode("utf-8")
                    )
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                elif method == "POST" and req_path == "/v1/rpc":
                    req_env = Envelope.from_json(req_body.decode("utf-8"))
                    resp_body = (
                        Envelope.resp_ok(
                            req_env.id,
                            req_env.op,
                            {"task_id": state["spawn_task_id"], "stream_id": 1},
                        )
                        .to_json()
                        .encode("utf-8")
                    )
                    _send_resp(200, "OK", resp_body, {"Content-Type": "application/json"})
                else:
                    _send_resp(404, "Not Found", b"{}")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = DirectClient(
        f"http://127.0.0.1:{port}/#frag-must-be-stripped",
        TOKEN,
        transport="http",
        timeout=3.0,
    )
    try:
        # 2. Caller invalid segment_size fails fast before sending /v1/file/upload/init.
        for bad_seg in (0, -1, -65536, True, False, 1.5, float("nan"), float("inf"), "16"):
            with pytest.raises(OpsletError) as ei_seek:
                await client.put_file(b"hello", "/tmp/a.bin", segment_size=bad_seg)  # type: ignore[arg-type]
            assert ei_seek.value.code == ErrorCode.BAD_REQUEST
            with pytest.raises(OpsletError) as ei_stream:
                await client.put_file(io.BytesIO(b"hello"), "/tmp/a.bin", segment_size=bad_seg)  # type: ignore[arg-type]
            assert ei_stream.value.code == ErrorCode.BAD_REQUEST
        assert state["init_calls"] == 0

        # 3. Server invalid segment_size is rejected (including non-seekable streams, no infinite loop).
        for bad_srv_seg in (0, -1, -4096, True, False, 1.5, "16", None):
            state["init_resp"] = {
                "upload_id": "up-valid-1",
                "resume_id": "up-valid-1",
                "offset": 0,
                "segment_size": bad_srv_seg,
            }
            with pytest.raises(OpsletError) as ei:
                await client.put_file(io.BytesIO(b"hello"), "/tmp/b.bin")
            assert ei.value.code == ErrorCode.BAD_REQUEST
        assert state["follow_up_upload_calls"] == 0

        # 4. Server invalid upload_id is rejected without follow-up requests.
        for bad_uid in (
            None,
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a?x=1",
            "a#frag",
            "init",
            "a\nb",
            "x" * 64,
            123,
        ):
            payload: dict[str, Any] = {"offset": 0, "segment_size": 4}
            if bad_uid is not None:
                payload["upload_id"] = bad_uid
            state["init_resp"] = payload
            with pytest.raises(OpsletError) as ei:
                await client.put_file(b"hello", "/tmp/c.bin")
            assert ei.value.code == ErrorCode.BAD_REQUEST
        assert state["follow_up_upload_calls"] == 0

        # 5. Server invalid initial offset is rejected without follow-up requests.
        for bad_off in (-1, True, False, 1.5, "0", None, 999):
            state["init_resp"] = {
                "upload_id": "up-valid-2",
                "offset": bad_off,
                "segment_size": 4,
            }
            with pytest.raises(OpsletError) as ei:
                await client.put_file(b"hello", "/tmp/d.bin")
            assert ei.value.code == ErrorCode.BAD_REQUEST
        assert state["follow_up_upload_calls"] == 0

        # 6. Missing server segment_size falls back to requested valid segment_size and succeeds.
        state["init_resp"] = {
            "upload_id": "0123456789abcdef0123456789abcdef",
            "offset": 0,
        }
        put_res = await client.put_file(b"hello!", "/tmp/ok.bin", segment_size=4)
        assert put_res.size == 6
        assert put_res.resume_id == "0123456789abcdef0123456789abcdef"

        # 7. task_id path-traversal and malformed ID checks on exec_log, fetch_log, and spawn(HTTP).
        for bad_tid in (
            "",
            ".",
            "..",
            "../rpc",
            "a/b",
            "a\\b",
            "a?x=1",
            "a#frag",
            "%2e%2e",
            "a\nb",
            "a b",
            "t" * 64,
        ):
            with pytest.raises(OpsletError) as ei1:
                await client.exec_log(bad_tid)
            assert ei1.value.code == ErrorCode.BAD_REQUEST
            with pytest.raises(OpsletError) as ei2:
                await client._http_transport.fetch_log(bad_tid, 0, 1024)
            assert ei2.value.code == ErrorCode.BAD_REQUEST
        assert state["log_calls"] == 0

        for good_tid in ("t-1", "task_1", "task.1"):
            log_res = await client.exec_log(good_tid)
            assert log_res["data"] == "ok\n"
            assert f"GET /v1/tasks/{good_tid}/log" in state["seen_paths"]
        assert state["log_calls"] == 3

        # Malicious server returning task_id=".." from exec.run in HTTP mode is rejected before polling.
        state["spawn_task_id"] = ".."
        with pytest.raises(OpsletError) as ei_spawn:
            await client.spawn("echo hi")
        assert ei_spawn.value.code == ErrorCode.BAD_REQUEST
        assert state["log_calls"] == 3
    finally:
        await client.close()
        server.close()
        await server.wait_closed()


def test_direct_client_validates_transport_argument() -> None:
    for bad in ("https", "websocket", "", None, 123, ["ws"]):
        with pytest.raises(OpsletError) as ei:
            DirectClient("http://127.0.0.1:1", TOKEN, transport=bad)  # type: ignore[arg-type]
        assert ei.value.code == ErrorCode.BAD_REQUEST
        assert ei.value.op == "client.init"

    default_client = DirectClient("http://127.0.0.1:1", TOKEN)
    assert default_client.requested_transport == "auto"
    for good in ("auto", "http", "ws"):
        c = DirectClient("http://127.0.0.1:1", TOKEN, transport=good)
        assert c.requested_transport == good
