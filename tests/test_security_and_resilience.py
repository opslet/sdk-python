# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import hashlib
import io
import socket
from pathlib import Path

import httpx
import pytest
import uvicorn
import websockets

from opslet_sdk import (
    ConsoleHub,
    DirectClient,
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    StreamKind,
)
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.console import StagedFile
from opslet_sdk.sec import (
    EMPTY_SHA256_HEX,
    RecType,
    SecSession,
    build_http_req_headers,
    build_http_resp_headers,
    HttpReqContext,
    sha256_hex,
    wall_ms,
)

TOKEN = "sec-test-token-999"


def _signed_headers(method: str, path: str, node_id: str, body: bytes = b"") -> dict[str, str]:
    hdrs, _ = build_http_req_headers(
        TOKEN, method, path, "", node_id, sha256_hex(body), wall_ms()
    )
    return hdrs


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _UvicornRunner:
    def __init__(self, app, port: int) -> None:
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            ws="websockets-sansio",
        )
        self.server = uvicorn.Server(config)
        self.server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> _UvicornRunner:
        self._task = asyncio.create_task(self.server.serve())
        while not self.server.started:
            await asyncio.sleep(0.02)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self.server.should_exit = True
        if self._task is not None:
            await asyncio.wait_for(self._task, timeout=5.0)


async def test_cross_node_xfer_hijack_and_range_boundaries(tmp_path: Path) -> None:
    port = _free_port()
    hub = ConsoleHub(token=TOKEN)
    app = create_asgi_app(hub)

    # Register two reverse HTTP nodes
    await hub.handle_http_poll("node-a", {"node": {"node_id": "node-a"}})
    await hub.handle_http_poll("node-b", {"node": {"node_id": "node-b"}})

    secret_file = tmp_path / "secret-b.bin"
    secret_bytes = b"0123456789abcdefghijklmnopqrstuvwxyz"
    secret_file.write_bytes(secret_bytes)

    empty_file = tmp_path / "empty-b.bin"
    empty_file.write_bytes(b"")

    sess_b = hub._sessions["node-b"]
    staged_b = StagedFile(
        node_id="node-b",
        xfer_id="xfer-secret-b",
        stream_id=101,
        total_size=len(secret_bytes),
        file_path=secret_file,
    )
    staged_empty = StagedFile(
        node_id="node-b",
        xfer_id="xfer-empty-b",
        stream_id=102,
        total_size=0,
        file_path=empty_file,
    )
    sess_b.staged_by_xfer["xfer-secret-b"] = staged_b
    sess_b.staged_by_xfer["xfer-empty-b"] = staged_empty

    async with _UvicornRunner(app, port):
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            def _signed(method: str, path: str, node_id: str, extra: dict[str, str] | None = None) -> dict[str, str]:
                hdrs, _ = build_http_req_headers(
                    TOKEN, method, path, "", node_id, EMPTY_SHA256_HEX, wall_ms()
                )
                if extra:
                    hdrs.update(extra)
                return hdrs

            # Legacy plaintext Bearer must be rejected with 401
            r_bearer = await client.get(
                "/v1/agent/file/xfer-secret-b",
                headers={"Authorization": f"Bearer {TOKEN}", "X-Node-Id": "node-b"},
            )
            assert r_bearer.status_code == 401

            # Non-matching route returns 404
            r_404 = await client.get("/other/route")
            assert r_404.status_code == 404

            # Cross-node xfer_id hijack attempt: node-a requests node-b's xfer_id -> 403 Forbidden
            r_hijack = await client.get(
                "/v1/agent/file/xfer-secret-b",
                headers=_signed("GET", "/v1/agent/file/xfer-secret-b", "node-a"),
            )
            assert r_hijack.status_code == 403

            # Missing X-Node-Id -> 401 Unauthorized
            r_no_node = await client.get(
                "/v1/agent/file/xfer-secret-b",
                headers=_signed("GET", "/v1/agent/file/xfer-secret-b", ""),
            )
            assert r_no_node.status_code == 401

            # Non-existent xfer_id -> 404 Not Found
            r_missing = await client.get(
                "/v1/agent/file/does-not-exist",
                headers=_signed("GET", "/v1/agent/file/does-not-exist", "node-a"),
            )
            assert r_missing.status_code == 404

            # Legitimate owner node-b -> 200 OK
            r_ok = await client.get(
                "/v1/agent/file/xfer-secret-b",
                headers=_signed("GET", "/v1/agent/file/xfer-secret-b", "node-b"),
            )
            assert r_ok.status_code == 200
            assert r_ok.content == secret_bytes

            # Valid Range request -> 206
            r_206 = await client.get(
                "/v1/agent/file/xfer-secret-b",
                headers=_signed(
                    "GET", "/v1/agent/file/xfer-secret-b", "node-b", {"Range": "bytes=10-19"}
                ),
            )
            assert r_206.status_code == 206
            assert r_206.headers["content-range"] == f"bytes 10-19/{len(secret_bytes)}"
            assert r_206.content == secret_bytes[10:20]

            # Invalid Range formats -> 416
            for bad_rng in (
                "bytes=20-10",       # start > end
                "bytes=999-1000",    # start >= total
                "bytes=abc-def",     # non-numeric
                "bytes=+0-+5",       # leading plus sign
                "bytes=0-1,2-3",     # multi-range
            ):
                r_bad = await client.get(
                    "/v1/agent/file/xfer-secret-b",
                    headers=_signed(
                        "GET", "/v1/agent/file/xfer-secret-b", "node-b", {"Range": bad_rng}
                    ),
                )
                assert r_bad.status_code == 416, f"expected 416 for {bad_rng}, got {r_bad.status_code}"

            # Range on 0-byte file -> 416
            r_empty_rng = await client.get(
                "/v1/agent/file/xfer-empty-b",
                headers=_signed(
                    "GET", "/v1/agent/file/xfer-empty-b", "node-b", {"Range": "bytes=0-0"}
                ),
            )
            assert r_empty_rng.status_code == 416
            assert r_empty_rng.headers["content-range"] == "bytes */0"

            # Reverse WS sys.hello node_id spoofing rejected after valid handshake
            ws_uri = f"ws://127.0.0.1:{port}/v1/agent/ws"
            async with websockets.connect(
                ws_uri,
                additional_headers={"X-Node-Id": "node-a"},
            ) as ws:
                sec = SecSession(is_agent=True)
                await ws.send(sec.build_init(TOKEN, "ws-rev:a2c:node-a", "node-a"))
                resp_pkt = await ws.recv()
                assert isinstance(resp_pkt, bytes)
                assert sec.handle_resp(TOKEN, "ws-rev:c2a:node-a", "ws-rev:node-a", resp_pkt)
                spoof = Envelope.event("sys.hello", {"node_id": "node-b"}).to_json().encode("utf-8")
                wrapped, _ = sec.wrap_data(RecType.DATA_CTRL, "ws-rev:a2c:node-a", spoof)
                await ws.send(wrapped)
                with pytest.raises(websockets.exceptions.ConnectionClosed) as ce:
                    await ws.recv()
                assert ce.value.rcvd is not None and ce.value.rcvd.code == 4403

    await hub.close()


async def test_asgi_oversized_payload_413() -> None:
    port = _free_port()
    hub = ConsoleHub(token=TOKEN)
    app = create_asgi_app(
        hub,
        max_ctrl_body_bytes=1024,
        max_frames_body_bytes=2048,
    )

    async with _UvicornRunner(app, port):
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            # Unauthenticated / legacy Bearer oversized POST must be rejected with 401 before body buffering
            legacy_hdrs = {"Authorization": f"Bearer {TOKEN}", "X-Node-Id": "n1"}
            r_unauth = await client.post("/v1/agent/poll", headers=legacy_hdrs, content=b"{" + b"a" * 1500 + b"}")
            assert r_unauth.status_code == 401

            # Signed Content-Length exceeding limit on /poll -> signed 413
            poll_body = b"{" + b"a" * 1500 + b"}"
            r_poll = await client.post(
                "/v1/agent/poll",
                headers=_signed_headers("POST", "/v1/agent/poll", "n1", poll_body),
                content=poll_body,
            )
            assert r_poll.status_code == 413
            assert r_poll.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

            # Signed Content-Length exceeding limit on /reply -> signed 413
            reply_body = b"{" + b"b" * 1500 + b"}"
            r_reply = await client.post(
                "/v1/agent/reply",
                headers=_signed_headers("POST", "/v1/agent/reply", "n1", reply_body),
                content=reply_body,
            )
            assert r_reply.status_code == 413
            assert r_reply.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

            # Signed Content-Length exceeding limit on /frames -> signed 413
            frames_body = b"\x00" * 3000
            r_frames = await client.post(
                "/v1/agent/frames",
                headers=_signed_headers("POST", "/v1/agent/frames", "n1", frames_body),
                content=frames_body,
            )
            assert r_frames.status_code == 413
            assert r_frames.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

            # Signed chunked streaming body exceeding limit on /frames -> signed 413
            async def _oversized_stream():
                for _ in range(4):
                    yield b"\x00" * 1024

            r_chunked = await client.post(
                "/v1/agent/frames",
                headers=_signed_headers("POST", "/v1/agent/frames", "n1", b"\x00" * 4096),
                content=_oversized_stream(),
            )
            assert r_chunked.status_code == 413
            assert r_chunked.headers.get("x-opslet-sig", "").startswith("OPSLET-HMAC-SHA256 ")

    await hub.close()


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


async def test_timeout_and_early_buffer_cleanup_zero_leaks(tmp_path: Path) -> None:
    hub = ConsoleHub(token=TOKEN, rpc_timeout=0.15, xfer_timeout=0.15)
    await hub.handle_http_poll("node-t", {"node": {"node_id": "node-t"}})
    node = hub.get_node("node-t")
    sess = hub._sessions["node-t"]

    # 1. RPC timeout removes both pending_rpcs and queued pending_msgs
    with pytest.raises(OpsletError) as ei:
        await node.ping()
    assert ei.value.code == ErrorCode.TIMEOUT
    assert len(sess.pending_rpcs) == 0
    assert len(sess.pending_msgs) == 0

    # 2. Reverse HTTP put_file timeout cleans staged maps + temp staging file
    async def _reply_put_init_only() -> None:
        while not sess.pending_msgs:
            await asyncio.sleep(0.01)
        req = sess.pop_http_msgs()[0]
        await hub.handle_http_reply(
            "node-t",
            {
                "node_id": "node-t",
                "messages": [
                    Envelope.resp_ok(
                        req["id"],
                        "file.put.init",
                        {"xfer_id": "x-to-1", "stream_id": 501, "chunk_size": 32768, "window": 4},
                    ).to_dict()
                ],
            },
        )

    bg = asyncio.create_task(_reply_put_init_only())
    with pytest.raises(OpsletError) as ei_put:
        await node.put_file(io.BytesIO(b"hello-timeout"), "/tmp/t.bin", timeout_ms=150)
    await bg
    assert ei_put.value.code == ErrorCode.TIMEOUT
    assert len(sess.pending_rpcs) == 0
    assert len(sess.staged_by_xfer) == 0
    assert len(sess.staged_by_stream) == 0
    assert len(sess.early_frames) == 0
    assert len(sess.early_events) == 0

    # 3. get_file timeout cleans stream_receivers + deletes local .tmp
    async def _reply_get_init_only() -> None:
        while not sess.pending_msgs:
            await asyncio.sleep(0.01)
        req = sess.pop_http_msgs()[0]
        await hub.handle_http_reply(
            "node-t",
            {
                "node_id": "node-t",
                "messages": [
                    Envelope.resp_ok(
                        req["id"],
                        "file.get.init",
                        {
                            "xfer_id": "x-to-2",
                            "stream_id": 502,
                            "size": 100,
                            "sha256": "0" * 64,
                            "chunk_size": 32768,
                            "window": 4,
                        },
                    ).to_dict()
                ],
            },
        )

    bg2 = asyncio.create_task(_reply_get_init_only())
    dst = tmp_path / "never_finished.bin"
    with pytest.raises(OpsletError) as ei_get:
        await node.get_file("/tmp/t.bin", dst, timeout_ms=150)
    await bg2
    assert ei_get.value.code == ErrorCode.TIMEOUT
    assert not dst.exists()
    assert list(tmp_path.glob("*.tmp")) == []
    assert len(sess.stream_receivers) == 0
    assert len(sess.early_frames) == 0
    assert len(sess.early_events) == 0

    # 4. Early frame/event buffers are bounded (<= 64 stream keys) even under flood
    for sid in range(1, 201):
        await hub._dispatch_frame(
            sess, Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"x")
        )
        await hub._dispatch_event(
            sess, Envelope.event("exec.exit", {"task_id": f"t-{sid}", "stream_id": sid, "exit_code": 0})
        )
    assert len(sess.early_frames) <= 64
    assert len(sess.early_events) <= 64

    await hub.close()
    assert len(sess.early_frames) == 0
    assert len(sess.early_events) == 0
