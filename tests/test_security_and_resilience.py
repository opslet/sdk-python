# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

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
from opslet_sdk._mux import (
    _MAX_CLOSED_STREAMS,
    _MAX_EARLY_EVENTS_PER_STREAM,
    _MAX_EARLY_FRAMES_PER_STREAM,
    _MAX_EARLY_STREAMS,
    _StreamMux,
)
from opslet_sdk._task import RemoteTask
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.console import StagedFile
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
    build_http_req_headers,
    build_http_resp_headers,
    sha256_hex,
    verify_http_req,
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


async def _noop_mux_rpc(_op: str, _data: dict[str, Any]) -> dict[str, Any]:
    return {}


async def test_stream_mux_closed_tombstones_drop_late_traffic_and_evict_fifo() -> None:
    mux = _StreamMux()
    task = RemoteTask("t-10", 10, rpc_fn=_noop_mux_rpc)
    mux.register_task(10, task)
    mux.unregister_task(10, task)

    # Late frames/events for a closed stream must be dropped rather than leaking into early buffers.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=10, seq=0, payload=b"late"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-10", "stream_id": 10, "exit_code": 0})
    )
    assert 10 not in mux.early_frames
    assert 10 not in mux.early_events

    # Registering and closing _MAX_CLOSED_STREAMS additional streams evicts sid=10 in FIFO order.
    for sid in range(11, 11 + _MAX_CLOSED_STREAMS):
        t = RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc)
        mux.register_task(sid, t)
        mux.unregister_task(sid, t)

    assert len(mux._closed_streams) == _MAX_CLOSED_STREAMS
    assert 10 not in mux._closed_streams
    newest_sid = 10 + _MAX_CLOSED_STREAMS
    assert newest_sid in mux._closed_streams

    # Newest closed stream still drops late traffic; evicted sid=10 can buffer again.
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=newest_sid, seq=0, payload=b"late")
    )
    assert newest_sid not in mux.early_frames
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=10, seq=0, payload=b"new"))
    assert len(mux.early_frames[10]) == 1


async def test_stream_mux_reregister_and_fail_all_clear_tombstones() -> None:
    mux = _StreamMux()
    old_task = RemoteTask("t-old", 20, rpc_fn=_noop_mux_rpc)
    mux.register_task(20, old_task)
    mux.unregister_task(20, old_task)
    assert 20 in mux._closed_streams

    # Re-registering the same stream_id clears its tombstone and restores delivery.
    received: list[bytes] = []
    new_task = RemoteTask(
        "t-new",
        20,
        rpc_fn=_noop_mux_rpc,
        on_stdout=lambda data: received.append(data),
    )
    mux.register_task(20, new_task)
    assert 20 not in mux._closed_streams
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=20, seq=0, payload=b"ok", flags=FLAG_EOF)
    )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-new", "stream_id": 20, "exit_code": 0})
    )
    res = await new_task.wait()
    assert res.exit_code == 0
    assert received == [b"ok"]

    # fail_all() clears all tombstones so stream IDs reset after reconnect can buffer early traffic.
    t21 = RemoteTask("t-21", 21, rpc_fn=_noop_mux_rpc)
    mux.register_task(21, t21)
    mux.unregister_task(21, t21)
    t22 = RemoteTask("t-22", 22, rpc_fn=_noop_mux_rpc)
    mux.register_task(22, t22)
    assert 21 in mux._closed_streams

    mux.fail_all("connection reset")
    assert len(mux._closed_streams) == 0

    # Stale unregister for a consumer already cleared by fail_all() must not re-tombstone its sid.
    mux.unregister_task(22, t22)
    assert 22 not in mux._closed_streams

    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=21, seq=0, payload=b"early"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-21b", "stream_id": 21, "exit_code": 0})
    )
    assert len(mux.early_frames[21]) == 1
    assert len(mux.early_events[21]) == 1


async def test_stream_mux_early_overflow_fails_stream_explicitly(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    mux = _StreamMux()

    # 1. Early frame overflow (>64) logs once and fails RemoteTask explicitly on flush_early
    #    even when EOF and exec.exit(0) were sent before registration.
    with caplog.at_level(logging.WARNING, logger="opslet_sdk.mux"):
        for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 3):
            flags = FLAG_EOF if seq == _MAX_EARLY_FRAMES_PER_STREAM + 2 else 0
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=30, seq=seq, payload=b"x", flags=flags)
            )
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-30", "stream_id": 30, "exit_code": 0})
        )
    frame_warnings = [r for r in caplog.records if "stream 30" in r.getMessage()]
    assert len(frame_warnings) == 1
    assert len(mux.early_frames[30]) == _MAX_EARLY_FRAMES_PER_STREAM

    task = RemoteTask(
        "t-30",
        30,
        rpc_fn=_noop_mux_rpc,
        on_cleanup=lambda: mux.unregister_task(30, task),
    )
    mux.register_task(30, task)
    await mux.flush_early(30)

    with pytest.raises(OpsletError) as ei_task:
        await task.wait()
    assert ei_task.value.code == ErrorCode.INTERNAL_ERROR
    assert "early frame buffer exceeded limit" in str(ei_task.value)
    assert 30 not in mux.early_frames
    assert 30 not in mux.early_events
    assert 30 not in mux._overflowed_streams
    assert 30 in mux._closed_streams

    # 2. Early event overflow (>32) logs once and fails StreamFileReceiver explicitly on flush_early.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="opslet_sdk.mux"):
        for idx in range(_MAX_EARLY_EVENTS_PER_STREAM + 3):
            await mux.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "xfer_id": "x-31",
                        "stream_id": 31,
                        "seg_idx": idx,
                        "offset": 0,
                        "len": 0,
                        "sha256": EMPTY_SHA256_HEX,
                        "eof": False,
                    },
                )
            )
    event_warnings = [r for r in caplog.records if "stream 31" in r.getMessage()]
    assert len(event_warnings) == 1
    assert len(mux.early_events[31]) == _MAX_EARLY_EVENTS_PER_STREAM

    receiver = StreamFileReceiver(
        stream_id=31,
        xfer_id="x-31",
        local_dst=tmp_path / "overflow.bin",
        idle_timeout=1.0,
    )
    mux.register_receiver(31, receiver)
    await mux.flush_early(31)

    # Overflow must immediately unregister receiver, record tombstone, and drop late traffic.
    assert 31 not in mux.stream_receivers
    assert 31 in mux._closed_streams
    assert 31 not in mux.early_events
    assert 31 not in mux._overflowed_streams
    await mux.dispatch_frame(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=31, seq=0, payload=b"late")
    )
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-31", "stream_id": 31, "size": 0})
    )
    assert 31 not in mux.early_frames
    assert 31 not in mux.early_events
    with pytest.raises(OpsletError) as ei_rcv:
        await receiver.wait()
    assert ei_rcv.value.code == ErrorCode.INTERNAL_ERROR
    assert "early event buffer exceeded limit" in str(ei_rcv.value)

    # 3. SlidingWindowSender overflow immediately unregisters, tombstones, drops late traffic,
    #    and fails send() before consuming the source iterator.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 2):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.FILE_ACK, stream_id=32, seq=seq, payload=b"")
        )
    sender = SlidingWindowSender(stream_id=32, xfer_id="x-32", chunk_size=65536, window=4)
    mux.register_sender(32, sender)
    # Packets arriving between register and flush_early for an overflowed stream must be dropped.
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-32", "stream_id": 32, "size": 0})
    )
    assert sender.remote_done is False
    assert 32 not in mux.early_events
    await mux.flush_early(32)
    assert 32 not in mux.stream_senders
    assert 32 in mux._closed_streams
    await mux.dispatch_frame(Frame(kind=StreamKind.FILE_ACK, stream_id=32, seq=99, payload=b""))
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-32", "stream_id": 32, "size": 0})
    )
    assert 32 not in mux.early_frames
    assert 32 not in mux.early_events

    consumed = False

    async def _never_consumed_source():
        nonlocal consumed
        consumed = True
        yield b"data"

    async def _noop_send_frame(_frame: Frame) -> None:
        return None

    with pytest.raises(OpsletError) as ei_snd:
        await sender.send(_never_consumed_source(), _noop_send_frame)
    assert ei_snd.value.code == ErrorCode.INTERNAL_ERROR
    assert "early frame buffer exceeded limit" in str(ei_snd.value)
    assert consumed is False

    # 4. StagedFile extra consumer overflow removes staged maps, tombstones, cleans up temp file,
    #    fails done_future, and drops late frames/events.
    hub = ConsoleHub(token=TOKEN)
    await hub.handle_http_poll("node-ovf", {"node": {"node_id": "node-ovf"}})
    sess = hub._sessions["node-ovf"]
    for idx in range(_MAX_EARLY_EVENTS_PER_STREAM + 2):
        await sess.mux.dispatch_event(
            Envelope.event("file.done", {"xfer_id": "x-33", "stream_id": 33, "size": idx})
        )
    staged_tmp = tmp_path / "staged_overflow.tmp"
    staged_tmp.write_bytes(b"stage")
    done_fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    staged = StagedFile(
        node_id="node-ovf",
        xfer_id="x-33",
        stream_id=33,
        total_size=5,
        mtime_ms=0,
        file_path=staged_tmp,
        raw_bytes=None,
        temp_file_owned=True,
        done_future=done_fut,
    )
    sess.staged_by_xfer["x-33"] = staged
    sess.staged_by_stream[33] = staged
    sess.mux.register_extra(33)
    await sess.mux.flush_early(33)

    assert "x-33" not in sess.staged_by_xfer
    assert 33 not in sess.staged_by_stream
    assert 33 in sess.mux._closed_streams
    assert not staged_tmp.exists()
    await sess.mux.dispatch_frame(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=33, seq=0, payload=b"late")
    )
    await sess.mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-33", "stream_id": 33, "size": 5})
    )
    assert 33 not in sess.mux.early_frames
    assert 33 not in sess.mux.early_events
    with pytest.raises(OpsletError) as ei_st:
        await done_fut
    assert ei_st.value.code == ErrorCode.INTERNAL_ERROR
    assert "early event buffer exceeded limit" in str(ei_st.value)
    await hub.close()

    # 5. Overflow tracking stays bounded under unregistered stream flood.
    for sid in range(100, 100 + _MAX_EARLY_STREAMS + 20):
        for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 1):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=seq, payload=b"f")
            )
    assert len(mux.early_frames) <= _MAX_EARLY_STREAMS
    assert len(mux._overflowed_streams) <= _MAX_EARLY_STREAMS


async def test_stream_mux_flush_early_stops_when_unregistered_mid_flush() -> None:
    mux = _StreamMux()
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=40, seq=seq, payload=f"p{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-40", "stream_id": 40, "exit_code": 0})
    )

    seen: list[bytes] = []

    def _on_stdout(chunk: bytes) -> None:
        seen.append(chunk)
        # Unregister mid-flush after the first frame.
        mux.unregister_task(40, task)

    task = RemoteTask("t-40", 40, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout)
    mux.register_task(40, task)
    await mux.flush_early(40)

    assert seen == [b"p0"]
    assert 40 not in mux.early_frames
    assert 40 not in mux.early_events
    assert 40 in mux._closed_streams
    assert task._exit_data is None


async def test_stream_mux_flush_early_error_cancel_concurrent_order_and_reset_gen() -> None:
    mux = _StreamMux()

    # 1. Exception during flush_early clears residual early queues so subsequent dispatch never deadlocks.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=60, seq=seq, payload=f"f{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-60", "stream_id": 60, "exit_code": 0})
    )

    fail_first = True
    seen60: list[bytes] = []

    class _ThrowingTask:
        async def on_frame(self, frame: Frame) -> None:
            nonlocal fail_first
            if fail_first:
                fail_first = False
                raise RuntimeError("boom-in-flush")
            seen60.append(frame.payload)

        def on_exit(self, _data: dict[str, Any]) -> None:
            pass

        def on_disconnect(self, _reason: str) -> None:
            pass

    task60 = _ThrowingTask()
    mux.register_task(60, task60)  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="boom-in-flush"):
        await mux.flush_early(60)
    assert 60 not in mux.early_frames
    assert 60 not in mux.early_events

    async def _post_error_dispatch() -> None:
        for seq in range(10, 10 + _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=60, seq=seq, payload=b"ok")
            )

    await asyncio.wait_for(_post_error_dispatch(), timeout=1.0)
    assert len(seen60) == _MAX_EARLY_FRAMES_PER_STREAM + 5
    mux.unregister_task(60, task60)

    # 2. Cancelled flush_early clears residual early queues so subsequent dispatch never deadlocks.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=61, seq=seq, payload=f"c{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-61", "stream_id": 61, "exit_code": 0})
    )
    started61 = asyncio.Event()
    gate61 = asyncio.Event()

    async def _on_stdout_61(_chunk: bytes) -> None:
        started61.set()
        await gate61.wait()

    task61 = RemoteTask("t-61", 61, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_61)
    mux.register_task(61, task61)
    flush_task = asyncio.create_task(mux.flush_early(61))
    await started61.wait()
    flush_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await flush_task
    assert 61 not in mux.early_frames
    assert 61 not in mux.early_events

    gate61.set()

    async def _post_cancel_dispatch() -> None:
        for seq in range(10, 10 + _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=61, seq=seq, payload=b"ok")
            )

    await asyncio.wait_for(_post_cancel_dispatch(), timeout=1.0)
    mux.unregister_task(61, task61)

    # 3. Concurrent flush_early calls on the same stream_id serialize and preserve strict FIFO order.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(
                kind=StreamKind.STDOUT,
                stream_id=62,
                seq=seq,
                payload=f"p{seq}".encode(),
                flags=FLAG_EOF if seq == 2 else 0,
            )
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-62", "stream_id": 62, "exit_code": 0})
    )
    order62: list[str] = []

    async def _on_stdout_62(chunk: bytes) -> None:
        await asyncio.sleep(0)
        order62.append(chunk.decode())

    task62 = RemoteTask("t-62", 62, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_62)
    orig_on_exit = task62.on_exit

    def _wrapped_on_exit(data: dict[str, Any]) -> None:
        order62.append("exit")
        orig_on_exit(data)

    task62.on_exit = _wrapped_on_exit  # type: ignore[method-assign]
    mux.register_task(62, task62)

    await asyncio.gather(mux.flush_early(62), mux.flush_early(62))
    res62 = await task62.wait()
    assert res62.exit_code == 0
    assert order62 == ["p0", "p1", "p2", "exit"]
    mux.unregister_task(62, task62)

    # 4. Registered stream with early queue and no active flusher stays bounded instead of deadlocking.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=63, seq=0, payload=b"e0"))
    task63 = RemoteTask("t-63", 63, rpc_fn=_noop_mux_rpc)
    mux.register_task(63, task63)

    async def _no_flusher_flood() -> None:
        for seq in range(1, _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=63, seq=seq, payload=b"x")
            )

    await asyncio.wait_for(_no_flusher_flood(), timeout=1.0)
    assert len(mux.early_frames[63]) == _MAX_EARLY_FRAMES_PER_STREAM
    await mux.flush_early(63)
    with pytest.raises(OpsletError, match="early frame buffer exceeded limit"):
        await task63.wait()

    # 5. Old flush_early suspended across fail_all does not clobber new-generation early buffers.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, payload=b"old0"))
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=1, seq=1, payload=b"old1"))
    old_started = asyncio.Event()
    old_gate = asyncio.Event()

    async def _on_old_stdout(_chunk: bytes) -> None:
        old_started.set()
        await old_gate.wait()

    old_task = RemoteTask("t-old-1", 1, rpc_fn=_noop_mux_rpc, on_stdout=_on_old_stdout)
    mux.register_task(1, old_task)
    old_flush = asyncio.create_task(mux.flush_early(1))
    await old_started.wait()

    mux.fail_all("reconnecting")
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, payload=b"new0", flags=FLAG_EOF)
    )
    old_gate.set()
    await old_flush
    assert len(mux.early_frames[1]) == 1

    new_task = RemoteTask("t-new-1", 1, rpc_fn=_noop_mux_rpc)
    mux.register_task(1, new_task)
    await mux.flush_early(1)
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-new-1", "stream_id": 1, "exit_code": 0})
    )
    new_res = await new_task.wait()
    assert new_res.exit_code == 0
    assert new_res.stdout == "new0"


async def test_stream_mux_fifo_eviction_preserves_active_streams_and_wakes_waiters() -> None:
    mux = _StreamMux()

    # 1. Active stream 70 is oldest in both early maps while paused mid-flush.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=70, seq=0, payload=b"a0"))
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=70, seq=1, payload=b"a1", flags=FLAG_EOF)
    )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-70", "stream_id": 70, "exit_code": 0})
    )
    started70 = asyncio.Event()
    gate70 = asyncio.Event()
    chunks70: list[bytes] = []

    async def _on_stdout_70(chunk: bytes) -> None:
        chunks70.append(chunk)
        if len(chunks70) == 1:
            started70.set()
            await gate70.wait()

    task70 = RemoteTask("t-70", 70, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_70)
    mux.register_task(70, task70)
    flush70 = asyncio.create_task(mux.flush_early(70))
    await started70.wait()

    # Add an unclaimed stream with an explicit drain waiter to verify eviction wakes it.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=199, seq=0, payload=b"u"))
    unclaimed_waiter = asyncio.Event()
    mux._early_drain_events[199] = unclaimed_waiter

    for sid in range(200, 200 + _MAX_EARLY_STREAMS + 20):
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"x"))
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": f"u-{sid}", "stream_id": sid, "exit_code": 1})
        )

    assert 70 in mux.early_frames
    assert 70 in mux.early_events
    assert unclaimed_waiter.is_set()
    assert len(mux.early_frames) == _MAX_EARLY_STREAMS
    assert len(mux.early_events) == _MAX_EARLY_STREAMS

    gate70.set()
    await flush70
    res70 = await task70.wait()
    assert res70.exit_code == 0
    assert chunks70 == [b"a0", b"a1"]
    mux.fail_all("reset")

    # 2. When all _MAX_EARLY_STREAMS slots are occupied by active streams, unknown packets drop.
    for i in range(_MAX_EARLY_STREAMS):
        sid = 300 + i
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"a"))
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": f"t-{sid}", "stream_id": sid, "exit_code": 0})
        )
        mux.register_task(sid, RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc))

    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=999, seq=0, payload=b"drop"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-999", "stream_id": 999, "exit_code": 0})
    )
    assert 999 not in mux.early_frames
    assert 999 not in mux.early_events
    assert 300 in mux.early_frames
    assert 300 in mux.early_events


async def test_stream_mux_fail_all_snapshots_upfront_and_isolates_callback_errors() -> None:
    loop = asyncio.get_running_loop()
    state_cleared_before_first_cb = False
    second_task_disconnected = False
    receiver_disconnected = False
    on_fail_all_called = False

    def _on_fail_all(_err: OpsletError, _reason: str) -> None:
        nonlocal on_fail_all_called
        on_fail_all_called = True
        raise RuntimeError("on_fail_all-boom")

    mux = _StreamMux(on_fail_all=_on_fail_all)
    fut1: asyncio.Future[dict[str, Any]] = loop.create_future()
    fut2: asyncio.Future[dict[str, Any]] = loop.create_future()
    from opslet_sdk._mux import _PendingRpc

    mux.pending_rpcs["rpc-1"] = _PendingRpc(fut1)
    mux.pending_rpcs["rpc-2"] = _PendingRpc(fut2)

    class _BoomTask:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal state_cleared_before_first_cb
            state_cleared_before_first_cb = (
                not mux.pending_rpcs
                and not mux.stream_tasks
                and not mux.stream_senders
                and not mux.stream_receivers
                and not mux.early_frames
                and not mux.early_events
            )
            raise RuntimeError("task-1-boom")

    class _OkTask:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal second_task_disconnected
            second_task_disconnected = True

    class _BoomSender:
        def on_disconnect(self, _reason: str) -> None:
            raise RuntimeError("sender-boom")

    class _OkReceiver:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal receiver_disconnected
            receiver_disconnected = True

    mux.stream_tasks[1] = _BoomTask()  # type: ignore[assignment]
    mux.stream_tasks[2] = _OkTask()  # type: ignore[assignment]
    mux.stream_senders[3] = _BoomSender()  # type: ignore[assignment]
    mux.stream_receivers[4] = _OkReceiver()  # type: ignore[assignment]
    drain_ev = asyncio.Event()
    mux._early_drain_events[5] = drain_ev
    mux.early_frames[5] = []  # type: ignore[assignment]

    mux.fail_all("disconnect-test")

    assert state_cleared_before_first_cb is True
    assert fut1.done() and isinstance(fut1.exception(), OpsletError)
    assert fut2.done() and isinstance(fut2.exception(), OpsletError)
    assert second_task_disconnected is True
    assert receiver_disconnected is True
    assert drain_ev.is_set() is True
    assert on_fail_all_called is True
    assert not mux.pending_rpcs
    assert not mux.stream_tasks
    assert not mux.stream_senders
    assert not mux.stream_receivers


async def test_stream_mux_multi_turn_on_reply_flush_stale_waiters_and_active_overflow_protection() -> None:
    from opslet_sdk._mux import _PendingRpc

    mux = _StreamMux()
    loop = asyncio.get_running_loop()

    # 1. Buffer exactly _MAX_EARLY_FRAMES_PER_STREAM frames before RPC reply; simulate multi-turn
    #    asyncio.wait_for wake-up between on_reply and flush_early with an immediate 65th frame.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=65, seq=seq, payload=f"c{seq},".encode())
        )

    holder: dict[str, RemoteTask] = {}

    async def _simulated_exec() -> RemoteTask:
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()

        def _attach(data: dict[str, Any]) -> None:
            sid = int(data["stream_id"])
            task = RemoteTask(str(data["task_id"]), sid, rpc_fn=_noop_mux_rpc)
            mux.register_task(sid, task)
            holder["task"] = task

        mux.pending_rpcs["rpc-65"] = _PendingRpc(fut, on_reply=_attach)
        # Double wait_for + sleep(0) simulates >=3 loop turns between future.set_result and flush_early.
        await asyncio.wait_for(asyncio.wait_for(fut, timeout=5.0), timeout=5.0)
        await asyncio.sleep(0)
        task = holder["task"]
        await mux.flush_early(task.stream_id)
        return task

    exec_task = asyncio.create_task(_simulated_exec())
    await asyncio.sleep(0)
    await mux.handle_envelope(
        Envelope.resp_ok("rpc-65", "exec.run", {"task_id": "t-65", "stream_id": 65})
    )
    # Immediately dispatch the 65th frame before _simulated_exec reaches flush_early.
    await mux.dispatch_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=65,
            seq=_MAX_EARLY_FRAMES_PER_STREAM,
            payload=b"last",
            flags=FLAG_EOF,
        )
    )
    task65 = await exec_task
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-65", "stream_id": 65, "exit_code": 0})
    )
    res65 = await task65.wait()
    assert res65.exit_code == 0
    assert res65.stdout.endswith("last")
    assert 65 not in mux._overflowed_streams
    mux.fail_all("reset")

    # 2. Frames/events suspended in drain waiters across fail_all must not pollute new-gen early buffers.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM):
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=seq, payload=b"f"))
    for idx in range(_MAX_EARLY_EVENTS_PER_STREAM):
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-66", "stream_id": 66, "exit_code": idx})
        )

    paused66 = asyncio.Event()
    gate66 = asyncio.Event()

    async def _on_stdout_66(_chunk: bytes) -> None:
        paused66.set()
        await gate66.wait()

    task66 = RemoteTask("t-66", 66, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_66)
    mux.register_task(66, task66)
    flush66 = asyncio.create_task(mux.flush_early(66))
    await paused66.wait()

    # Refill the popped slot so subsequent frame and event block on ev.wait().
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=999, payload=b"r"))
    stale_frame_task = asyncio.create_task(
        mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=1000, payload=b"stale"))
    )
    stale_event_task = asyncio.create_task(
        mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-66", "stream_id": 66, "exit_code": 99})
        )
    )
    await asyncio.sleep(0)

    mux.fail_all("reconnecting")
    await stale_frame_task
    await stale_event_task
    gate66.set()
    await flush66

    assert 66 not in mux.early_frames
    assert 66 not in mux.early_events

    # 3. _record_early_overflow full of active consumers must not evict an active stream for an unclaimed stream.
    for i in range(_MAX_EARLY_STREAMS):
        sid = 400 + i
        mux.register_task(sid, RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc))
        mux._record_early_overflow(sid, f"overflow-{sid}")
    mux._record_early_overflow(9999, "unclaimed-overflow")
    assert 400 in mux._overflowed_streams
    assert 9999 not in mux._overflowed_streams


async def test_console_async_on_node_online_rpc_no_deadlock_and_close_cleanup(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # 1. Reverse HTTP (long-poll) + Reverse WS: async on_node_online directly awaits node.info()
    port = _free_port()
    hub = ConsoleHub(token=TOKEN, long_poll_ms=2000, rpc_timeout=3.0)
    app = create_asgi_app(hub)

    loop = asyncio.get_running_loop()
    http_info_fut: asyncio.Future[dict[str, Any]] = loop.create_future()
    ws_info_fut: asyncio.Future[dict[str, Any]] = loop.create_future()

    async def _on_online_rpc(node: Any) -> None:
        if node.node_id == "http-cb-node":
            try:
                http_info_fut.set_result(await node.info())
            except BaseException as exc:
                if not http_info_fut.done():
                    http_info_fut.set_exception(exc)
        elif node.node_id == "ws-cb-node":
            try:
                ws_info_fut.set_result(await node.info())
            except BaseException as exc:
                if not ws_info_fut.done():
                    ws_info_fut.set_exception(exc)

    async def _on_online_fail(node: Any) -> None:
        if node.node_id == "ws-cb-node":
            await asyncio.sleep(0)
            raise RuntimeError("boom-py-online-async")

    hub.on_node_online(_on_online_rpc)
    hub.on_node_online(_on_online_fail)

    with caplog.at_level(logging.WARNING, logger="opslet_sdk.console"):
        async with _UvicornRunner(app, port):
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
                wait_http = asyncio.create_task(hub.wait_for_node("http-cb-node", timeout=3.0))
                poll_body = json.dumps({"node": {"node_id": "http-cb-node"}}).encode("utf-8")
                r_poll = await client.post(
                    "/v1/agent/poll",
                    headers={
                        **_signed_headers("POST", "/v1/agent/poll", "http-cb-node", poll_body),
                        "Content-Type": "application/json",
                    },
                    content=poll_body,
                    timeout=3.0,
                )
                assert r_poll.status_code == 200
                poll_json = r_poll.json()
                http_node = await wait_http
                assert http_node.node_id == "http-cb-node"

                info_req = next(
                    (m for m in poll_json["messages"] if m.get("type") == "req" and m.get("op") == "sys.info"),
                    None,
                )
                assert info_req is not None, "expected sys.info RPC to wake /poll without deadlock"

                reply_body = json.dumps(
                    {
                        "node_id": "http-cb-node",
                        "messages": [
                            Envelope.resp_ok(
                                info_req["id"],
                                "sys.info",
                                {"node_id": "http-cb-node", "hostname": "http-cb-host"},
                            ).to_dict()
                        ],
                    }
                ).encode("utf-8")
                r_reply = await client.post(
                    "/v1/agent/reply",
                    headers={
                        **_signed_headers("POST", "/v1/agent/reply", "http-cb-node", reply_body),
                        "Content-Type": "application/json",
                    },
                    content=reply_body,
                    timeout=3.0,
                )
                assert r_reply.status_code == 200
                http_info = await asyncio.wait_for(http_info_fut, timeout=3.0)
                assert http_info["hostname"] == "http-cb-host"

            wait_ws = asyncio.create_task(hub.wait_for_node("ws-cb-node", timeout=3.0))
            async with websockets.connect(
                f"ws://127.0.0.1:{port}/v1/agent/ws",
                additional_headers={"X-Node-Id": "ws-cb-node"},
            ) as ws:
                sec = SecSession(is_agent=True)
                await ws.send(sec.build_init(TOKEN, "ws-rev:a2c:ws-cb-node", "ws-cb-node"))
                resp_pkt = await ws.recv()
                assert isinstance(resp_pkt, bytes)
                assert sec.handle_resp(TOKEN, "ws-rev:c2a:ws-cb-node", "ws-rev:ws-cb-node", resp_pkt)
                hello = Envelope.event("sys.hello", {"node_id": "ws-cb-node"}).to_json().encode("utf-8")
                wrapped, _ = sec.wrap_data(RecType.DATA_CTRL, "ws-rev:a2c:ws-cb-node", hello)
                await ws.send(wrapped)

                ws_node = await wait_ws
                assert ws_node.node_id == "ws-cb-node"

                req_pkt = await asyncio.wait_for(ws.recv(), timeout=3.0)
                assert isinstance(req_pkt, bytes)
                ustatus, rec_type, inner, _ = sec.unwrap_data("ws-rev:c2a:ws-cb-node", req_pkt)
                assert ustatus == "ok" and rec_type == RecType.DATA_CTRL
                env = Envelope.from_json(inner.decode("utf-8"))
                assert env.type == "req" and env.op == "sys.info"

                reply_env = Envelope.resp_ok(
                    env.id, "sys.info", {"node_id": "ws-cb-node", "hostname": "ws-cb-host"}
                ).to_json().encode("utf-8")
                reply_wrapped, _ = sec.wrap_data(RecType.DATA_CTRL, "ws-rev:a2c:ws-cb-node", reply_env)
                await ws.send(reply_wrapped)

                ws_info = await asyncio.wait_for(ws_info_fut, timeout=3.0)
                assert ws_info["hostname"] == "ws-cb-host"

    await asyncio.sleep(0.02)
    assert any("boom-py-online-async" in rec.message for rec in caplog.records)

    # 2. Short-poll reverse HTTP (long_poll_ms=0): first /poll returns immediately, second /poll delivers RPC
    hub_short = ConsoleHub(token=TOKEN, long_poll_ms=0, rpc_timeout=3.0)
    short_info_fut: asyncio.Future[dict[str, Any]] = loop.create_future()

    async def _on_short_online(node: Any) -> None:
        try:
            short_info_fut.set_result(await node.info())
        except BaseException as exc:
            if not short_info_fut.done():
                short_info_fut.set_exception(exc)

    hub_short.on_node_online(_on_short_online)
    first_poll = await hub_short.handle_http_poll("short-node", {"node": {"node_id": "short-node"}})
    assert first_poll["messages"] == []
    await asyncio.sleep(0)
    second_poll = await hub_short.handle_http_poll("short-node", {"node": {"node_id": "short-node"}})
    short_req = next(
        (m for m in second_poll["messages"] if m.get("type") == "req" and m.get("op") == "sys.info"),
        None,
    )
    assert short_req is not None
    await hub_short.handle_http_reply(
        "short-node",
        {
            "node_id": "short-node",
            "messages": [
                Envelope.resp_ok(
                    short_req["id"],
                    "sys.info",
                    {"node_id": "short-node", "hostname": "short-host"},
                ).to_dict()
            ],
        },
    )
    assert (await asyncio.wait_for(short_info_fut, timeout=2.0))["hostname"] == "short-host"
    await hub_short.close()

    # 3. Blocking async on_node_offline does not block remove_node; hub.close() cancels pending callback tasks
    hub_off = ConsoleHub(token=TOKEN)
    await hub_off.handle_http_poll("off-cb-node", {"node": {"node_id": "off-cb-node"}})
    offline_started = asyncio.Event()
    offline_cancelled = asyncio.Event()

    async def _hanging_offline(_node: Any) -> None:
        offline_started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            offline_cancelled.set()
            raise

    hub_off.on_node_offline(_hanging_offline)
    assert await hub_off.remove_node("off-cb-node") is True
    await asyncio.wait_for(offline_started.wait(), timeout=2.0)
    assert len(hub_off._callback_tasks) == 1
    await asyncio.wait_for(hub_off.close(), timeout=2.0)
    assert offline_cancelled.is_set()
    assert len(hub_off._callback_tasks) == 0

    # 4. Calling hub.close() inside an async callback does not self-cancel or deadlock
    hub_self = ConsoleHub(token=TOKEN)
    self_closed = asyncio.Event()

    async def _close_inside_cb(_node: Any) -> None:
        await hub_self.close()
        self_closed.set()

    hub_self.on_node_online(_close_inside_cb)
    await hub_self.handle_http_poll("self-close-node", {"node": {"node_id": "self-close-node"}})
    await asyncio.wait_for(self_closed.wait(), timeout=2.0)
    assert len(hub_self._callback_tasks) == 0


async def test_console_ws_superseding_transport_switch_remove_and_stale_token() -> None:
    # 1. Direct ConsoleHub unit checks
    hub = ConsoleHub(token=TOKEN, rpc_timeout=2.0)
    close_events: list[str] = []
    sent2: list[Envelope] = []

    async def _noop_text(_text: str) -> None:
        return None

    async def _noop_bin(_data: bytes) -> None:
        return None

    async def _send_text2(text: str) -> None:
        sent2.append(Envelope.from_json(text))

    try:
        sess1, tok1 = await hub.register_ws_connection(
            "ws-dup-py",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-dup-py",
            close_ws=lambda: close_events.append("ws1"),
        )
        assert (
            await hub.handle_ws_text(
                sess1,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-dup-py", "hostname": "host-1"}
                ).to_json(),
                token=tok1,
            )
            is True
        )
        assert sess1.metadata["hostname"] == "host-1"

        sess2, tok2 = await hub.register_ws_connection(
            "ws-dup-py",
            _send_text2,
            _noop_bin,
            auth_node_id="ws-dup-py",
            close_ws=lambda: close_events.append("ws2"),
        )
        assert sess2 is sess1
        assert close_events == ["ws1"]

        assert (
            await hub.handle_ws_text(
                sess2,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-dup-py", "hostname": "host-2"}
                ).to_json(),
                token=tok2,
            )
            is True
        )
        assert sess2.metadata["hostname"] == "host-2"

        # Start an RPC on WS2 and verify stale WS1 packets cannot poison metadata, mux, or RPCs
        node = hub.get_node("ws-dup-py")
        info_task = asyncio.create_task(node.info())
        await asyncio.sleep(0.01)
        assert len(sent2) == 1
        req_id = sent2[0].id

        assert (
            await hub.handle_ws_text(
                sess1,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-dup-py", "hostname": "stale-host"}
                ).to_json(),
                token=tok1,
            )
            is False
        )
        assert (
            await hub.handle_ws_text(
                sess1,
                Envelope.resp_ok(req_id, "sys.info", {"hostname": "poisoned"}).to_json(),
                token=tok1,
            )
            is False
        )
        assert (
            await hub.handle_ws_binary(
                sess1,
                Frame(
                    kind=StreamKind.STDOUT,
                    stream_id=901,
                    seq=1,
                    payload=b"stale-frame",
                    flags=0,
                ).encode(),
                token=tok1,
            )
            is False
        )
        assert await hub.ensure_ws_online_notified(sess1, token=tok1) is False
        assert sess2.metadata["hostname"] == "host-2"
        assert len(sess2.early_frames) == 0

        # Real WS2 reply still resolves cleanly
        assert (
            await hub.handle_ws_text(
                sess2,
                Envelope.resp_ok(req_id, "sys.info", {"hostname": "real-host-2"}).to_json(),
                token=tok2,
            )
            is True
        )
        assert (await asyncio.wait_for(info_task, timeout=2.0))["hostname"] == "real-host-2"

        # Transport switch WS -> HTTP closes WS2 and drops stale WS2 packets
        await hub.handle_http_poll("ws-dup-py", {"node": {"node_id": "ws-dup-py"}})
        assert close_events == ["ws1", "ws2"]
        assert sess2.transport_type == "http"
        assert (
            await hub.handle_ws_text(
                sess2,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-dup-py", "hostname": "stale-after-http"}
                ).to_json(),
                token=tok2,
            )
            is False
        )
        assert sess2.metadata["hostname"] == "host-2"

        # remove_node closes active WS3 and prevents stale WS3 from marking session back online
        sess3, tok3 = await hub.register_ws_connection(
            "ws-dup-py",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-dup-py",
            close_ws=lambda: close_events.append("ws3"),
        )
        removed_handle = hub.get_node("ws-dup-py")
        assert await hub.remove_node("ws-dup-py") is True
        assert close_events == ["ws1", "ws2", "ws3"]
        assert removed_handle.online is False
        assert (
            await hub.handle_ws_text(
                sess3,
                Envelope.event("sys.hello", {"node_id": "ws-dup-py"}).to_json(),
                token=tok3,
            )
            is False
        )
        assert removed_handle.online is False
    finally:
        await hub.close()

    # 2. Real ASGI adapter WS: superseding connection and remove_node actively close old sockets
    port = _free_port()
    hub_live = ConsoleHub(token=TOKEN, rpc_timeout=3.0)
    app = create_asgi_app(hub_live)

    async def _handshake_ws(ws: Any, node_id: str, hostname: str) -> SecSession:
        sec = SecSession(is_agent=True)
        await ws.send(sec.build_init(TOKEN, f"ws-rev:a2c:{node_id}", node_id))
        resp_pkt = await asyncio.wait_for(ws.recv(), timeout=3.0)
        assert isinstance(resp_pkt, bytes)
        assert sec.handle_resp(
            TOKEN, f"ws-rev:c2a:{node_id}", f"ws-rev:{node_id}", resp_pkt
        )
        hello = Envelope.event(
            "sys.hello", {"node_id": node_id, "hostname": hostname}
        ).to_json().encode("utf-8")
        wrapped, _ = sec.wrap_data(RecType.DATA_CTRL, f"ws-rev:a2c:{node_id}", hello)
        await ws.send(wrapped)
        return sec

    async with _UvicornRunner(app, port):
        wait_live = asyncio.create_task(hub_live.wait_for_node("ws-live-py", timeout=3.0))
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/v1/agent/ws",
            additional_headers={"X-Node-Id": "ws-live-py"},
        ) as ws1:
            await _handshake_ws(ws1, "ws-live-py", "live-1")
            live_node = await wait_live
            assert live_node.online is True

            async with websockets.connect(
                f"ws://127.0.0.1:{port}/v1/agent/ws",
                additional_headers={"X-Node-Id": "ws-live-py"},
            ) as ws2:
                sec2 = await _handshake_ws(ws2, "ws-live-py", "live-2")
                # Superseded ws1 must be closed by server promptly
                with pytest.raises(websockets.exceptions.ConnectionClosed) as exc1:
                    await asyncio.wait_for(ws1.recv(), timeout=3.0)
                assert exc1.value.rcvd is not None and exc1.value.rcvd.code == 1000

                # ws2 remains active and serves RPCs
                info_task = asyncio.create_task(live_node.info())
                req_pkt = await asyncio.wait_for(ws2.recv(), timeout=3.0)
                assert isinstance(req_pkt, bytes)
                st, rtype, payload, _ = sec2.unwrap_data("ws-rev:c2a:ws-live-py", req_pkt)
                assert st == "ok" and rtype == RecType.DATA_CTRL
                req_env = Envelope.from_json(payload.decode("utf-8"))
                reply = Envelope.resp_ok(
                    req_env.id, "sys.info", {"node_id": "ws-live-py", "hostname": "live-2"}
                ).to_json().encode("utf-8")
                reply_pkt, _ = sec2.wrap_data(RecType.DATA_CTRL, "ws-rev:a2c:ws-live-py", reply)
                await ws2.send(reply_pkt)
                assert (await asyncio.wait_for(info_task, timeout=3.0))["hostname"] == "live-2"

                # remove_node must actively close ws2
                assert await hub_live.remove_node("ws-live-py") is True
                assert live_node.online is False
                with pytest.raises(websockets.exceptions.ConnectionClosed) as exc2:
                    await asyncio.wait_for(ws2.recv(), timeout=3.0)
                assert exc2.value.rcvd is not None and exc2.value.rcvd.code == 1000


async def test_console_hub_close_clears_online_closes_ws_and_prevents_offline_or_reaper_restart() -> None:
    port = _free_port()
    hub = ConsoleHub(
        token=TOKEN,
        rpc_timeout=3.0,
        offline_session_ttl=0.2,
        http_offline_timeout=0.2,
    )
    app = create_asgi_app(hub)
    offline_calls: list[str] = []
    hub.on_node_offline(lambda n: offline_calls.append(n.node_id))

    async with _UvicornRunner(app, port):
        wait_node = asyncio.create_task(hub.wait_for_node("ws-close-py", timeout=3.0))
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/v1/agent/ws",
            additional_headers={"X-Node-Id": "ws-close-py"},
        ) as ws:
            sec = SecSession(is_agent=True)
            await ws.send(sec.build_init(TOKEN, "ws-rev:a2c:ws-close-py", "ws-close-py"))
            resp_pkt = await asyncio.wait_for(ws.recv(), timeout=3.0)
            assert isinstance(resp_pkt, bytes)
            assert sec.handle_resp(
                TOKEN, "ws-rev:c2a:ws-close-py", "ws-rev:ws-close-py", resp_pkt
            )
            hello = Envelope.event("sys.hello", {"node_id": "ws-close-py"}).to_json().encode("utf-8")
            wrapped, _ = sec.wrap_data(RecType.DATA_CTRL, "ws-rev:a2c:ws-close-py", hello)
            await ws.send(wrapped)

            handle = await wait_node
            sess = hub._sessions["ws-close-py"]
            orig_token = sess.ws_session_token
            assert handle.online is True
            assert orig_token is not None

            await hub.close()
            assert handle.online is False
            assert sess.online is False
            assert sess.online_notified is False
            assert sess.ws_session_token is None

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                await asyncio.wait_for(ws.recv(), timeout=3.0)
            assert exc_info.value.rcvd is not None and exc_info.value.rcvd.code == 1000

            # Late unregister after hub.close() must not fire on_node_offline or restart reaper
            await hub.unregister_ws_connection(sess, orig_token)
            await asyncio.sleep(0.03)
            assert offline_calls == []
            assert hub._http_reaper_task is None

            with pytest.raises(OpsletError) as wait_exc:
                await hub.wait_for_node("ws-close-py", timeout=0.1)
            assert wait_exc.value.code == ErrorCode.INTERNAL_ERROR

        # New WS connecting after hub.close() must be rejected with 1011 by ASGI adapter
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/v1/agent/ws",
            additional_headers={"X-Node-Id": "ws-after-close-py"},
        ) as ws_after:
            after_sec = SecSession(is_agent=True)
            await ws_after.send(
                after_sec.build_init(TOKEN, "ws-rev:a2c:ws-after-close-py", "ws-after-close-py")
            )
            after_resp = await asyncio.wait_for(ws_after.recv(), timeout=3.0)
            assert isinstance(after_resp, bytes)
            assert after_sec.handle_resp(
                TOKEN, "ws-rev:c2a:ws-after-close-py", "ws-rev:ws-after-close-py", after_resp
            )
            after_hello = Envelope.event(
                "sys.hello", {"node_id": "ws-after-close-py"}
            ).to_json().encode("utf-8")
            after_pkt, _ = after_sec.wrap_data(
                RecType.DATA_CTRL, "ws-rev:a2c:ws-after-close-py", after_hello
            )
            await ws_after.send(after_pkt)
            with pytest.raises(websockets.exceptions.ConnectionClosed) as after_exc:
                await asyncio.wait_for(ws_after.recv(), timeout=3.0)
            assert after_exc.value.rcvd is not None and after_exc.value.rcvd.code == 1011


async def test_sys_hello_rebind_async_close_ws_cleanup_and_legacy_ws_calls() -> None:
    hub = ConsoleHub(token=TOKEN, rpc_timeout=2.0)
    close_calls: list[str] = []
    offline_ids: list[str] = []
    hub.on_node_offline(lambda n: offline_ids.append(n.node_id))

    async def _noop_text(_text: str) -> None:
        return None

    async def _noop_bin(_data: bytes) -> None:
        return None

    try:
        # 1. sys.hello rebinding node_id supersedes prev session, triggers prev close_ws, and rejects stale packets
        prev_sess, prev_tok = await hub.register_ws_connection(
            "ws-rebind-py",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-rebind-py",
            close_ws=lambda: close_calls.append("prev"),
        )
        assert (
            await hub.handle_ws_text(
                prev_sess,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-rebind-py", "hostname": "old-host"}
                ).to_json(),
                token=prev_tok,
            )
            is True
        )

        new_sess, new_tok = await hub.register_ws_connection(
            "ws-rebind-temp-py",
            _noop_text,
            _noop_bin,
            defer_online_notify=True,
            close_ws=lambda: close_calls.append("new"),
        )
        assert (
            await hub.handle_ws_text(
                new_sess,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-rebind-py", "hostname": "new-host"}
                ).to_json(),
                token=new_tok,
            )
            is True
        )
        assert close_calls == ["prev"]
        assert prev_sess.online is False
        assert prev_sess.ws_session_token is None
        assert offline_ids == ["ws-rebind-py"]
        assert (
            await hub.handle_ws_text(
                prev_sess,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-rebind-py", "hostname": "stale-host"}
                ).to_json(),
                token=prev_tok,
            )
            is False
        )
        assert (
            await hub.handle_ws_binary(
                prev_sess,
                Frame(
                    kind=StreamKind.STDOUT,
                    stream_id=902,
                    seq=1,
                    payload=b"stale-rebind-frame",
                    flags=0,
                ).encode(),
                token=prev_tok,
            )
            is False
        )
        assert hub.get_node("ws-rebind-py").online is True
        assert new_sess.metadata["hostname"] == "new-host"
        assert len(new_sess.early_frames) == 0

        # 2. Legacy calls without token remain backward-compatible
        legacy_sess, _legacy_tok = await hub.register_ws_connection(
            "ws-legacy-py",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-legacy-py",
            defer_online_notify=True,
        )
        assert (
            await hub.handle_ws_text(
                legacy_sess,
                Envelope.event(
                    "sys.hello", {"node_id": "ws-legacy-py", "hostname": "legacy-host"}
                ).to_json(),
            )
            is True
        )
        assert legacy_sess.metadata["hostname"] == "legacy-host"
        assert (
            await hub.handle_ws_binary(
                legacy_sess,
                Frame(
                    kind=StreamKind.STDOUT,
                    stream_id=903,
                    seq=1,
                    payload=b"legacy-frame",
                    flags=0,
                ).encode(),
            )
            is True
        )
        assert await hub.ensure_ws_online_notified(legacy_sess) is True
        assert await hub.remove_node("ws-legacy-py") is True
        assert (
            await hub.handle_ws_text(
                legacy_sess,
                Envelope.event("sys.hello", {"node_id": "ws-legacy-py"}).to_json(),
            )
            is False
        )

        # 3. Async close_ws callbacks are tracked and cleanly converged on hub.close()
        async_events: list[str] = []

        async def _async_close_ok() -> None:
            await asyncio.sleep(0.01)
            async_events.append("ok-closed")

        async def _async_close_err() -> None:
            await asyncio.sleep(0.005)
            async_events.append("err-before-raise")
            raise RuntimeError("simulated close_ws failure")

        await hub.register_ws_connection(
            "ws-async-close-ok",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-async-close-ok",
            close_ws=_async_close_ok,
        )
        await hub.register_ws_connection(
            "ws-async-close-err",
            _noop_text,
            _noop_bin,
            auth_node_id="ws-async-close-err",
            close_ws=_async_close_err,
        )
    finally:
        await hub.close()

    assert "ok-closed" in async_events
    assert "err-before-raise" in async_events
    assert len(hub._close_ws_tasks) == 0


async def test_asgi_large_staged_download_refreshes_activity_during_hash_and_stream() -> None:
    import time

    hub = ConsoleHub(token=TOKEN)
    app = create_asgi_app(hub)

    try:
        await hub.handle_http_poll("slow-py-node", {"node": {"node_id": "slow-py-node"}})
        node = hub.get_node("slow-py-node")
        sess = hub._sessions["slow-py-node"]

        payload = bytes((i * 31) % 251 for i in range(1536 * 1024))  # 1.5 MiB (24 x 64 KiB)
        # Short idle timeout (0.22s); hashing (~0.29s) and streaming (~0.29s) each exceed it
        put_task = asyncio.create_task(node.put_file(payload, "/tmp/slow.bin", timeout=0.22))
        await asyncio.sleep(0)

        poll = await hub.handle_http_poll("slow-py-node", {"node": {"node_id": "slow-py-node"}})
        init_req = next((m for m in poll["messages"] if m.get("op") == "file.put.init"), None)
        assert init_req is not None

        await hub.handle_http_reply(
            "slow-py-node",
            {
                "node_id": "slow-py-node",
                "messages": [
                    Envelope.resp_ok(
                        init_req["id"],
                        "file.put.init",
                        {"xfer_id": "xfer-py-slow", "stream_id": 711},
                    ).to_dict()
                ],
            },
        )
        await asyncio.sleep(0)

        staged = sess.staged_by_xfer["xfer-py-slow"]
        orig_iter_range = staged.iter_range

        class _SlowHashProxy:
            """Delegate StagedFile while throttling iter_range in the worker hash thread."""

            def __getattr__(self, name: str) -> Any:
                return getattr(staged, name)

            def iter_range(self, start: int, end: int, chunk_size: int = 65536):
                for part in orig_iter_range(start, end, chunk_size):
                    time.sleep(0.012)
                    yield part

        sess.staged_by_xfer["xfer-py-slow"] = _SlowHashProxy()  # type: ignore[assignment]

        dl_path = "/v1/agent/file/xfer-py-slow"
        hdrs = _signed_headers("GET", dl_path, "slow-py-node")
        scope = {
            "type": "http",
            "method": "GET",
            "path": dl_path,
            "query_string": b"",
            "headers": [(k.lower().encode("ascii"), v.encode("ascii")) for k, v in hdrs.items()],
        }

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        status_code = 0
        body_parts: list[bytes] = []

        async def _slow_send(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    await asyncio.sleep(0.012)
                    body_parts.append(chunk)

        await app(scope, _receive, _slow_send)
        assert status_code == 200
        got = b"".join(body_parts)
        assert len(got) == len(payload)
        assert sha256_hex(got) == sha256_hex(payload)

        # Restore original staged object so finally cleans up normally
        sess.staged_by_xfer["xfer-py-slow"] = staged

        await hub.handle_http_reply(
            "slow-py-node",
            {
                "node_id": "slow-py-node",
                "messages": [
                    Envelope.event(
                        "file.done",
                        {"xfer_id": "xfer-py-slow", "stream_id": 711, "size": len(payload)},
                    ).to_dict()
                ],
            },
        )
        res = await asyncio.wait_for(put_task, timeout=2.0)
        assert res.size == len(payload)
        assert res.xfer_id == "xfer-py-slow"
    finally:
        await hub.close()


async def test_reverse_http_put_file_cancel_cleans_act_task_and_temp_file() -> None:
    hub = ConsoleHub(token=TOKEN)

    try:
        await hub.handle_http_poll("cancel-py-node", {"node": {"node_id": "cancel-py-node"}})
        node = hub.get_node("cancel-py-node")
        sess = hub._sessions["cancel-py-node"]

        put_task = asyncio.create_task(
            node.put_file(io.BytesIO(b"cancel-payload-data"), "/tmp/cancel.bin", timeout=5.0)
        )
        init_req = None
        for _ in range(50):
            poll = await hub.handle_http_poll(
                "cancel-py-node", {"node": {"node_id": "cancel-py-node"}}
            )
            init_req = next((m for m in poll["messages"] if m.get("op") == "file.put.init"), None)
            if init_req is not None:
                break
            await asyncio.sleep(0.005)
        assert init_req is not None

        tasks_before = set(asyncio.all_tasks())
        await hub.handle_http_reply(
            "cancel-py-node",
            {
                "node_id": "cancel-py-node",
                "messages": [
                    Envelope.resp_ok(
                        init_req["id"],
                        "file.put.init",
                        {"xfer_id": "xfer-py-cancel", "stream_id": 712},
                    ).to_dict()
                ],
            },
        )
        await asyncio.sleep(0.02)

        staged = sess.staged_by_xfer["xfer-py-cancel"]
        tmp_path = staged.file_path
        assert tmp_path is not None and tmp_path.exists()

        # Verify act_task was spawned inside _put_file_reverse_http
        spawned_tasks = set(asyncio.all_tasks()) - tasks_before
        assert any("Event.wait" in repr(t.get_coro()) for t in spawned_tasks)

        put_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await put_task

        await asyncio.sleep(0)
        leaked = [t for t in spawned_tasks if not t.done()]
        assert leaked == [], f"expected act_task to be cancelled and awaited, leaked: {leaked}"
        assert len(sess.staged_by_xfer) == 0
        assert len(sess.staged_by_stream) == 0
        assert not tmp_path.exists(), "owned staged temp file must be unlinked on cancellation"
    finally:
        await hub.close()


async def test_reverse_http_put_file_validates_ids_and_rejects_conflicts() -> None:
    hub = ConsoleHub(token=TOKEN)

    try:
        await hub.handle_http_poll("val-py-node", {"node": {"node_id": "val-py-node"}})
        node = hub.get_node("val-py-node")
        sess = hub._sessions["val-py-node"]

        invalid_replies: list[dict[str, Any]] = [
            {"stream_id": 10},
            {"xfer_id": None, "stream_id": 10},
            {"xfer_id": "", "stream_id": 10},
            {"xfer_id": "bad/xfer", "stream_id": 10},
            {"xfer_id": 123, "stream_id": 10},
            {"xfer_id": "ok-xfer"},
            {"xfer_id": "ok-xfer", "stream_id": True},
            {"xfer_id": "ok-xfer", "stream_id": 0},
            {"xfer_id": "ok-xfer", "stream_id": -5},
            {"xfer_id": "ok-xfer", "stream_id": 1.5},
            {"xfer_id": "ok-xfer", "stream_id": "10"},
            {"xfer_id": "ok-xfer", "stream_id": 0x100000000},
        ]

        for bad_data in invalid_replies:
            put_task = asyncio.create_task(
                node.put_file(io.BytesIO(b"bad-id-data"), "/tmp/bad.bin", timeout=2.0)
            )
            init_req = None
            for _ in range(50):
                poll = await hub.handle_http_poll(
                    "val-py-node", {"node": {"node_id": "val-py-node"}}
                )
                init_req = next(
                    (m for m in poll["messages"] if m.get("op") == "file.put.init"), None
                )
                if init_req is not None:
                    break
                await asyncio.sleep(0.005)
            assert init_req is not None
            await hub.handle_http_reply(
                "val-py-node",
                {
                    "node_id": "val-py-node",
                    "messages": [
                        Envelope.resp_ok(init_req["id"], "file.put.init", bad_data).to_dict()
                    ],
                },
            )
            with pytest.raises(OpsletError) as exc_info:
                await put_task
            assert exc_info.value.code == ErrorCode.BAD_REQUEST
            assert len(sess.staged_by_xfer) == 0
            assert len(sess.staged_by_stream) == 0

        # Active transfer A
        put_a = asyncio.create_task(node.put_file(b"active-py-A", "/tmp/a.bin", timeout=3.0))
        await asyncio.sleep(0)
        poll_a = await hub.handle_http_poll("val-py-node", {"node": {"node_id": "val-py-node"}})
        init_a = next((m for m in poll_a["messages"] if m.get("op") == "file.put.init"), None)
        assert init_a is not None
        await hub.handle_http_reply(
            "val-py-node",
            {
                "node_id": "val-py-node",
                "messages": [
                    Envelope.resp_ok(
                        init_a["id"], "file.put.init", {"xfer_id": "xfer-py-a", "stream_id": 81}
                    ).to_dict()
                ],
            },
        )
        await asyncio.sleep(0)
        staged_a = sess.staged_by_xfer["xfer-py-a"]

        # Conflicting transfer B (duplicate xfer_id)
        put_b = asyncio.create_task(
            node.put_file(io.BytesIO(b"conflict-py-B"), "/tmp/b.bin", timeout=3.0)
        )
        init_b = None
        for _ in range(50):
            poll_b = await hub.handle_http_poll(
                "val-py-node", {"node": {"node_id": "val-py-node"}}
            )
            init_b = next((m for m in poll_b["messages"] if m.get("op") == "file.put.init"), None)
            if init_b is not None:
                break
            await asyncio.sleep(0.005)
        assert init_b is not None
        await hub.handle_http_reply(
            "val-py-node",
            {
                "node_id": "val-py-node",
                "messages": [
                    Envelope.resp_ok(
                        init_b["id"], "file.put.init", {"xfer_id": "xfer-py-a", "stream_id": 82}
                    ).to_dict()
                ],
            },
        )
        with pytest.raises(OpsletError) as exc_b:
            await put_b
        assert exc_b.value.code == ErrorCode.CONFLICT
        assert sess.staged_by_xfer.get("xfer-py-a") is staged_a
        assert sess.staged_by_stream.get(81) is staged_a
        assert 82 not in sess.staged_by_stream

        # Conflicting transfer C (duplicate stream_id)
        put_c = asyncio.create_task(node.put_file(b"conflict-py-C", "/tmp/c.bin", timeout=3.0))
        await asyncio.sleep(0)
        poll_c = await hub.handle_http_poll("val-py-node", {"node": {"node_id": "val-py-node"}})
        init_c = next((m for m in poll_c["messages"] if m.get("op") == "file.put.init"), None)
        assert init_c is not None
        await hub.handle_http_reply(
            "val-py-node",
            {
                "node_id": "val-py-node",
                "messages": [
                    Envelope.resp_ok(
                        init_c["id"], "file.put.init", {"xfer_id": "xfer-py-c", "stream_id": 81}
                    ).to_dict()
                ],
            },
        )
        with pytest.raises(OpsletError) as exc_c:
            await put_c
        assert exc_c.value.code == ErrorCode.CONFLICT
        assert sess.staged_by_xfer.get("xfer-py-a") is staged_a
        assert sess.staged_by_stream.get(81) is staged_a
        assert "xfer-py-c" not in sess.staged_by_xfer

        # No spurious file.abort enqueued for A
        check_poll = await hub.handle_http_poll(
            "val-py-node", {"node": {"node_id": "val-py-node"}}
        )
        assert not any(m.get("op") == "file.abort" for m in check_poll["messages"])

        # Complete A cleanly
        await hub.handle_http_reply(
            "val-py-node",
            {
                "node_id": "val-py-node",
                "messages": [
                    Envelope.event(
                        "file.done",
                        {"xfer_id": "xfer-py-a", "stream_id": 81, "size": len(b"active-py-A")},
                    ).to_dict()
                ],
            },
        )
        res_a = await asyncio.wait_for(put_a, timeout=2.0)
        assert res_a.xfer_id == "xfer-py-a"
        assert res_a.size == len(b"active-py-A")
        assert len(sess.staged_by_xfer) == 0
        assert len(sess.staged_by_stream) == 0
    finally:
        await hub.close()


async def test_console_hub_rpc_send_shares_timeout_deadline_and_cleans_pending() -> None:
    hub = ConsoleHub(token=TOKEN, rpc_timeout=0.5)
    try:
        # 1. Hung WS send_ctrl_fn times out cleanly and cancels the send coroutine
        send_cancelled = False

        async def _hung_ws_send(_text: str) -> None:
            nonlocal send_cancelled
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                send_cancelled = True
                raise

        async def _noop_bin(_data: bytes) -> None:
            return None

        sess, _token = await hub.register_ws_connection("rpc-send-ws", _hung_ws_send, _noop_bin)
        node = hub.get_node("rpc-send-ws")
        loop = asyncio.get_running_loop()

        t0 = loop.time()
        with pytest.raises(OpsletError) as ei:
            await node.rpc("sys.ping", {}, timeout=0.08)
        elapsed = loop.time() - t0
        assert ei.value.code == ErrorCode.TIMEOUT
        assert ei.value.op == "sys.ping"
        assert elapsed < 0.4
        assert send_cancelled is True
        assert len(sess.pending_rpcs) == 0

        # 2. Slow MQTT send_ctrl_fn + no reply shares the single deadline budget
        async def _slow_mqtt_send(_text: str) -> None:
            await asyncio.sleep(0.08)

        async def _noop_frame(_frame: Frame) -> None:
            return None

        mqtt_node = await hub.register_mqtt_node("rpc-send-mqtt", _slow_mqtt_send, _noop_frame)
        mqtt_sess = hub._sessions["rpc-send-mqtt"]

        t1 = loop.time()
        with pytest.raises(OpsletError) as ei_mqtt:
            await mqtt_node.rpc("sys.info", {}, timeout=0.14)
        elapsed_mqtt = loop.time() - t1
        assert ei_mqtt.value.code == ErrorCode.TIMEOUT
        assert ei_mqtt.value.op == "sys.info"
        assert 0.12 <= elapsed_mqtt < 0.21
        assert len(mqtt_sess.pending_rpcs) == 0

        # 3. Reply arriving before post-send timeout returns cleanly and keeps on_reply invariant
        replied_payloads: list[dict[str, Any]] = []

        async def _reply_then_hang(raw: str) -> None:
            req = Envelope.from_json(raw)
            await hub._handle_envelope(
                mqtt_sess, Envelope.resp_ok(req.id, req.op, {"ok": True, "via": "post-send"})
            )
            await asyncio.Future()

        mqtt_sess.send_ctrl_fn = _reply_then_hang
        res = await mqtt_node.rpc(
            "sys.ping",
            {},
            timeout=0.06,
            on_reply=lambda d: replied_payloads.append(d),
        )
        assert res == {"ok": True, "via": "post-send"}
        assert replied_payloads == [{"ok": True, "via": "post-send"}]
        assert len(mqtt_sess.pending_rpcs) == 0

        # 4. Non-positive timeout fails fast without calling send_ctrl_fn or enqueuing HTTP msgs
        called = False

        async def _should_not_call(_text: str) -> None:
            nonlocal called
            called = True

        mqtt_sess.send_ctrl_fn = _should_not_call
        with pytest.raises(OpsletError) as ei_zero:
            await mqtt_node.rpc("sys.ping", {}, timeout=0.0)
        assert ei_zero.value.code == ErrorCode.TIMEOUT
        assert called is False
        assert len(mqtt_sess.pending_rpcs) == 0

        await hub.handle_http_poll("rpc-zero-http", {"node": {"node_id": "rpc-zero-http"}})
        http_node = hub.get_node("rpc-zero-http")
        http_sess = hub._sessions["rpc-zero-http"]
        with pytest.raises(OpsletError) as ei_http_zero:
            await http_node.rpc("sys.ping", {}, timeout=-1.0)
        assert ei_http_zero.value.code == ErrorCode.TIMEOUT
        assert len(http_sess.pending_rpcs) == 0
        assert len(http_sess.pending_msgs) == 0
    finally:
        await hub.close()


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
    client._stream_tasks[7] = task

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


async def test_asgi_duplicate_headers_huge_numbers_and_unauth_encrypt_oracle(
    tmp_path: Path,
) -> None:
    async def _call_http(
        app: Any,
        method: str,
        path: str,
        raw_headers: list[tuple[bytes, bytes]],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        sent_status = 0
        sent_headers: dict[str, str] = {}
        chunks: list[bytes] = []
        body_sent = False

        async def receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal sent_status
            if msg["type"] == "http.response.start":
                sent_status = int(msg["status"])
                for k, v in msg.get("headers") or ():
                    sent_headers[bytes(k).decode("latin-1").lower()] = bytes(v).decode("latin-1")
            elif msg["type"] == "http.response.body":
                chunks.append(bytes(msg.get("body") or b""))

        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": raw_headers,
        }
        await app(scope, receive, send)
        return sent_status, sent_headers, b"".join(chunks)

    def _to_raw_headers(hdrs: dict[str, str]) -> list[tuple[bytes, bytes]]:
        return [(k.lower().encode("ascii"), v.encode("latin-1")) for k, v in hdrs.items()]

    hub = ConsoleHub(token=TOKEN, long_poll_ms=0)
    app = create_asgi_app(hub, max_ctrl_body_bytes=1024)
    try:
        # 1. Duplicate single-valued security headers must be rejected with 401.
        poll_body = b'{"node":{"node_id":"dup-node"}}'
        for dup_name in (
            "x-node-id",
            "authorization",
            "x-opslet-ts",
            "x-opslet-nonce",
            "x-opslet-content-sha256",
        ):
            base = _to_raw_headers(_signed_headers("POST", "/v1/agent/poll", "dup-node", poll_body))
            first_val = next(v for k, v in base if k == dup_name.encode("ascii"))
            status, _, raw = await _call_http(
                app,
                "POST",
                "/v1/agent/poll",
                base + [(dup_name.encode("ascii"), first_val)],
                poll_body,
            )
            assert status == 401, f"expected 401 for duplicate {dup_name}"
            assert json.loads(raw)["err"]["code"] == ErrorCode.UNAUTHORIZED

        # 2. Duplicate / invalid Content-Length on POST and GET must be rejected with signed 400.
        base_cl = _to_raw_headers(_signed_headers("POST", "/v1/agent/poll", "dup-node", poll_body))
        st_dup_cl, hdr_dup_cl, raw_dup_cl = await _call_http(
            app,
            "POST",
            "/v1/agent/poll",
            base_cl + [(b"content-length", b"31"), (b"content-length", b"31")],
            poll_body,
        )
        assert st_dup_cl == 400
        assert "x-opslet-sig" in hdr_dup_cl
        assert json.loads(raw_dup_cl)["err"]["code"] == ErrorCode.BAD_REQUEST

        base_bad_cl = _to_raw_headers(
            _signed_headers("POST", "/v1/agent/poll", "dup-node", poll_body)
        )
        st_bad_cl, _, _ = await _call_http(
            app,
            "POST",
            "/v1/agent/poll",
            base_bad_cl + [(b"content-length", b"10, 20")],
            poll_body,
        )
        assert st_bad_cl == 400

        # 3. 4301-digit Content-Length must return signed 413 instead of ValueError 500.
        base_huge_cl = _to_raw_headers(
            _signed_headers("POST", "/v1/agent/poll", "dup-node", poll_body)
        )
        st_huge_cl, hdr_huge_cl, _ = await _call_http(
            app,
            "POST",
            "/v1/agent/poll",
            base_huge_cl + [(b"content-length", (b"9" * 4301))],
            poll_body,
        )
        assert st_huge_cl == 413
        assert "x-opslet-sig" in hdr_huge_cl

        # 4. Duplicate Range and 4301-digit Range headers must return signed 416.
        await hub.handle_http_poll("range-node", {"node": {"node_id": "range-node"}})
        sess = hub._sessions["range-node"]
        sess.staged_by_xfer["xfer-rng"] = StagedFile(
            node_id="range-node",
            xfer_id="xfer-rng",
            stream_id=101,
            total_size=32,
            raw_bytes=b"x" * 32,
        )

        # Duplicate Content-Length on GET must also return signed 400.
        get_dup_cl = _to_raw_headers(_signed_headers("GET", "/v1/agent/file/xfer-rng", "range-node"))
        st_get_cl, hdr_get_cl, _ = await _call_http(
            app,
            "GET",
            "/v1/agent/file/xfer-rng",
            get_dup_cl + [(b"content-length", b"0"), (b"content-length", b"0")],
        )
        assert st_get_cl == 400
        assert "x-opslet-sig" in hdr_get_cl

        get_dup_rng = _to_raw_headers(
            _signed_headers("GET", "/v1/agent/file/xfer-rng", "range-node")
        )
        st_dup_rng, hdr_dup_rng, _ = await _call_http(
            app,
            "GET",
            "/v1/agent/file/xfer-rng",
            get_dup_rng + [(b"range", b"bytes=0-3"), (b"range", b"bytes=4-7")],
        )
        assert st_dup_rng == 416
        assert hdr_dup_rng.get("content-range") == "bytes */32"
        assert "x-opslet-sig" in hdr_dup_rng

        huge = "9" * 4301
        for bad_huge_rng in (f"bytes=0-{huge}", f"bytes={huge}-", f"bytes=-{huge}"):
            hdrs_rng = _to_raw_headers(
                _signed_headers("GET", "/v1/agent/file/xfer-rng", "range-node")
            )
            st_rng, res_hdrs, _ = await _call_http(
                app,
                "GET",
                "/v1/agent/file/xfer-rng",
                hdrs_rng + [(b"range", bad_huge_rng.encode("ascii"))],
            )
            assert st_rng == 416
            assert res_hdrs.get("content-range") == "bytes */32"
            assert "x-opslet-sig" in res_hdrs

        # 5. Pre-header OSError on staged file read (both buffered <=1MiB and streaming >1MiB)
        #    must return signed generic 500 without leaking local path or uncaught traceback.
        missing_small = tmp_path / "vanished-small.bin"
        missing_large = tmp_path / "vanished-large.bin"
        sess.staged_by_xfer["xfer-io-small"] = StagedFile(
            node_id="range-node",
            xfer_id="xfer-io-small",
            stream_id=102,
            total_size=64,
            file_path=missing_small,
            temp_file_owned=True,
        )
        sess.staged_by_xfer["xfer-io-large"] = StagedFile(
            node_id="range-node",
            xfer_id="xfer-io-large",
            stream_id=103,
            total_size=2 * 1024 * 1024,
            file_path=missing_large,
            temp_file_owned=True,
        )
        for xid in ("xfer-io-small", "xfer-io-large"):
            st_io, hdr_io, raw_io = await _call_http(
                app,
                "GET",
                f"/v1/agent/file/{xid}",
                _to_raw_headers(_signed_headers("GET", f"/v1/agent/file/{xid}", "range-node")),
            )
            assert st_io == 500
            assert "x-opslet-sig" in hdr_io
            body_io = json.loads(raw_io)
            assert body_io["err"]["code"] == ErrorCode.INTERNAL_ERROR
            assert body_io["err"]["msg"] == "internal error"
            assert "vanished" not in raw_io.decode("utf-8")

        # 6. Duplicate X-Node-Id on WS must be rejected with 4401.
        ws_sent: list[dict[str, Any]] = []
        ws_recv_calls = 0

        async def _ws_receive() -> dict[str, Any]:
            nonlocal ws_recv_calls
            ws_recv_calls += 1
            if ws_recv_calls == 1:
                return {"type": "websocket.connect"}
            return {"type": "websocket.disconnect", "code": 1000}

        async def _ws_send(msg: dict[str, Any]) -> None:
            ws_sent.append(msg)

        await app(
            {
                "type": "websocket",
                "path": "/v1/agent/ws",
                "headers": [(b"x-node-id", b"dup-ws"), (b"x-node-id", b"dup-ws")],
            },
            _ws_receive,
            _ws_send,
        )
        assert ws_sent == [
            {"type": "websocket.accept"},
            {"type": "websocket.close", "code": 4401},
        ]
    finally:
        await hub.close()

    # 7. Unauthenticated request must NOT call resolve_encrypt or leak 501 / dependency details;
    #    authenticated request encountering NOT_SUPPORTED must return generic 500 internal error.
    encrypt_calls: list[str] = []

    async def _failing_encrypt_provider(nid: str) -> bool:
        encrypt_calls.append(nid)
        raise OpsletError(
            ErrorCode.NOT_SUPPORTED,
            "cryptography>=42.0.0 is required for encrypt=True",
        )

    hub_enc = ConsoleHub(token=TOKEN, encrypt_provider=_failing_encrypt_provider, long_poll_ms=0)
    app_enc = create_asgi_app(hub_enc)
    try:
        # Unauthenticated probe with valid known node_id but no valid signature -> 401, no oracle
        st_unauth, _, raw_unauth = await _call_http(
            app_enc,
            "POST",
            "/v1/agent/poll",
            [(b"x-node-id", b"enc-node"), (b"authorization", b"OPSLET-HMAC-SHA256 " + b"0" * 64)],
            b"{}",
        )
        assert st_unauth == 401
        assert encrypt_calls == []
        assert "cryptography" not in raw_unauth.decode("utf-8")

        # Authenticated request -> generic 500 internal error (not 501, no raw exc.msg)
        st_auth, _, raw_auth = await _call_http(
            app_enc,
            "POST",
            "/v1/agent/poll",
            _to_raw_headers(_signed_headers("POST", "/v1/agent/poll", "enc-node", b"{}")),
            b"{}",
        )
        assert st_auth == 500
        assert encrypt_calls == ["enc-node"]
        err_auth = json.loads(raw_auth)["err"]
        assert err_auth["code"] == ErrorCode.INTERNAL_ERROR
        assert err_auth["msg"] == "internal error"
        assert "cryptography" not in raw_auth.decode("utf-8")
    finally:
        await hub_enc.close()


async def test_asgi_ws_disconnect_and_secret_provider_boundaries(
    caplog: pytest.LogCaptureFixture,
) -> None:
    node_id = "ws-sec-boundary-node"
    rx_aad = f"ws-rev:c2a:{node_id}"
    tx_aad = f"ws-rev:a2c:{node_id}"
    channel_id = f"ws-rev:{node_id}"

    async def _run_ws(
        app: Any,
        events: list[dict[str, Any]],
        *,
        fail_on_send_index: int | None = None,
    ) -> list[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        for ev in events:
            queue.put_nowait(ev)
        sent: list[dict[str, Any]] = []
        send_count = 0

        async def receive() -> dict[str, Any]:
            return await queue.get()

        async def send(msg: dict[str, Any]) -> None:
            nonlocal send_count
            if msg["type"] == "websocket.send":
                send_count += 1
                if fail_on_send_index is not None and send_count == fail_on_send_index:
                    raise RuntimeError("peer disconnected during websocket.send")
            sent.append(msg)

        await app(
            {
                "type": "websocket",
                "path": "/v1/agent/ws",
                "headers": [(b"x-node-id", node_id.encode("ascii"))],
            },
            receive,
            send,
        )
        return sent

    # 1. Concurrent disconnect while sending initial AUTH_RESP must exit cleanly without raising.
    hub_disc = ConsoleHub(token=TOKEN)
    app_disc = create_asgi_app(hub_disc)
    try:
        agent_sec = SecSession(is_agent=True)
        init_pkt = agent_sec.build_init(TOKEN, tx_aad, node_id)
        sent = await _run_ws(
            app_disc,
            [
                {"type": "websocket.connect"},
                {"type": "websocket.receive", "bytes": init_pkt},
            ],
            fail_on_send_index=1,
        )
        assert sent == [{"type": "websocket.accept"}]
    finally:
        await hub_disc.close()

    # 2. Initial WS handshake secret_provider failure must close with 1011 (not 4401) and log warn.
    async def _boom_secret(_nid: str) -> str | None:
        raise RuntimeError("vault unavailable")

    hub_init_err = ConsoleHub(secret_provider=_boom_secret)
    app_init_err = create_asgi_app(hub_init_err)
    try:
        agent_sec = SecSession(is_agent=True)
        init_pkt = agent_sec.build_init(TOKEN, tx_aad, node_id)
        with caplog.at_level(logging.WARNING, logger="opslet_sdk.asgi"):
            caplog.clear()
            sent = await _run_ws(
                app_init_err,
                [
                    {"type": "websocket.connect"},
                    {"type": "websocket.receive", "bytes": init_pkt},
                ],
            )
        assert sent[-1] == {"type": "websocket.close", "code": 1011}
        assert any("resolve_secret failed" in r.message for r in caplog.records)
    finally:
        await hub_init_err.close()

    # 3. Pre-session second AUTH_INIT secret_provider failure must also close with 1011.
    pre_calls = 0

    async def _fail_second_secret(_nid: str) -> str | None:
        nonlocal pre_calls
        pre_calls += 1
        if pre_calls == 1:
            return TOKEN
        raise RuntimeError("transient db error on second init")

    hub_pre_err = ConsoleHub(secret_provider=_fail_second_secret)
    app_pre_err = create_asgi_app(hub_pre_err)
    try:
        agent_sec = SecSession(is_agent=True)
        init1 = agent_sec.build_init(TOKEN, tx_aad, node_id)
        init2 = agent_sec.build_init(TOKEN, tx_aad, node_id)
        sent = await _run_ws(
            app_pre_err,
            [
                {"type": "websocket.connect"},
                {"type": "websocket.receive", "bytes": init1},
                {"type": "websocket.receive", "bytes": init2},
            ],
        )
        assert sent[-1] == {"type": "websocket.close", "code": 1011}
    finally:
        await hub_pre_err.close()

    # 4. Active session: transient secret_provider error during rekey logs warning & keeps session alive;
    #    subsequent disconnect during rekey AUTH_RESP send exits cleanly and unregisters session.
    secret_mode = {"fail": False}

    async def _toggle_secret(_nid: str) -> str | None:
        if secret_mode["fail"]:
            raise RuntimeError("transient secret backend outage")
        return TOKEN

    hub_rekey = ConsoleHub(secret_provider=_toggle_secret, rpc_timeout=2.0)
    app_rekey = create_asgi_app(hub_rekey)
    try:
        in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        drop_next_send = {"drop": False}

        async def _recv() -> dict[str, Any]:
            return await in_q.get()

        async def _send(msg: dict[str, Any]) -> None:
            if msg["type"] == "websocket.send" and drop_next_send["drop"]:
                raise RuntimeError("peer dropped during rekey AUTH_RESP")
            await out_q.put(msg)

        ws_task = asyncio.create_task(
            app_rekey(
                {
                    "type": "websocket",
                    "path": "/v1/agent/ws",
                    "headers": [(b"x-node-id", node_id.encode("ascii"))],
                },
                _recv,
                _send,
            )
        )
        agent_sec = SecSession(is_agent=True)
        await in_q.put({"type": "websocket.connect"})
        assert (await asyncio.wait_for(out_q.get(), timeout=2.0))["type"] == "websocket.accept"

        init1 = agent_sec.build_init(TOKEN, tx_aad, node_id)
        await in_q.put({"type": "websocket.receive", "bytes": init1})
        resp1_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert agent_sec.handle_resp(TOKEN, rx_aad, channel_id, resp1_msg["bytes"])

        hello_env = json.dumps(
            {
                "v": 1,
                "id": "hello-1",
                "type": "event",
                "op": "sys.hello",
                "ts": wall_ms(),
                "data": {"node": {"node_id": node_id}},
            }
        ).encode("utf-8")
        hello_pkt, _ = agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, hello_env)
        await in_q.put({"type": "websocket.receive", "bytes": hello_pkt})
        await hub_rekey.wait_for_node(node_id, timeout=2.0)
        node = hub_rekey.get_node(node_id)
        assert node.online

        # Trigger rekey while secret_provider raises -> must log warning and keep session online.
        secret_mode["fail"] = True
        rekey_fail_pkt = agent_sec.build_init(TOKEN, tx_aad, node_id)
        with caplog.at_level(logging.WARNING, logger="opslet_sdk.asgi"):
            caplog.clear()
            await in_q.put({"type": "websocket.receive", "bytes": rekey_fail_pkt})
            # Verify existing session still handles RPC round-trip after failed rekey.
            ping_task = asyncio.create_task(node.ping())
            req_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
            assert req_msg["type"] == "websocket.send"
            ust, rtype, rpayload, _ = agent_sec.unwrap_data(rx_aad, req_msg["bytes"])
            assert ust == "ok" and rtype == RecType.DATA_CTRL
            req_obj = json.loads(rpayload.decode("utf-8"))
            pong_raw = json.dumps(
                Envelope.resp_ok(req_obj["id"], "sys.ping", {"pong": True}).to_dict()
            ).encode("utf-8")
            pong_pkt, _ = agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, pong_raw)
            await in_q.put({"type": "websocket.receive", "bytes": pong_pkt})
            pong_res = await ping_task
            assert pong_res["pong"] is True
        assert node.online
        assert any("resolve_secret failed during WS rekey" in r.message for r in caplog.records)

        # Recover secret_provider, then simulate peer disconnect while sending rekey AUTH_RESP.
        secret_mode["fail"] = False
        drop_next_send["drop"] = True
        rekey_drop_pkt = agent_sec.build_init(TOKEN, tx_aad, node_id)
        await in_q.put({"type": "websocket.receive", "bytes": rekey_drop_pkt})
        await asyncio.wait_for(ws_task, timeout=2.0)
        assert not node.online
    finally:
        await hub_rekey.close()


def test_sec_record_validation_open_mqtt_status_verify_http_resp_and_mux_stream_id() -> None:
    import hmac as _hmac
    from opslet_sdk import sec as _sec

    # 1. verify_record_mac rejects empty key (fail-closed, even against forged HMAC with b"").
    forged_hdr = struct.pack(">2sBBQQ", b"OS", _sec.SEC_VER_ALG, int(RecType.DATA_CTRL), 1, 1)
    aad = b"ws-dir:c2a"
    forged_mac = _hmac.new(b"", struct.pack(">H", len(aad)) + aad + forged_hdr, hashlib.sha256).digest()[
        : _sec.SEC_MAC_SIZE
    ]
    assert _sec.verify_record_mac(forged_hdr + forged_mac, b"", aad) is False

    # 2. peek_record allows RecType.STATUS only on AEAD (0x12) and rejects on 0x11.
    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/node-1/status", b'{"online":true}')
    peeked_status = _sec.peek_record(status_pkt)
    assert peeked_status is not None
    assert peeked_status.ver_alg == _sec.SEC_VER_ALG_AEAD
    assert peeked_status.flags == RecType.STATUS
    status_v11 = bytearray(status_pkt)
    status_v11[2] = _sec.SEC_VER_ALG
    assert _sec.peek_record(bytes(status_v11)) is None

    # 3. unwrap_data does not misreport ver_mismatch on malformed OS packets and zeroes flags/sid.
    sess_plain = SecSession(is_agent=False, encrypt=False)

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (4 + _sec.SEC_MAC_SIZE)

    for bad_pkt in (
        _raw_rec(0x99, int(RecType.DATA_CTRL), 1, 1),  # unknown version byte
        _raw_rec(_sec.SEC_VER_ALG_AEAD, 0x07, 1, 1),  # invalid flags
        _raw_rec(_sec.SEC_VER_ALG_AEAD, 0x00, 1, 1),  # invalid flags 0
        status_pkt,  # RecType.STATUS
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_INIT), 0, 0),  # non-data rec type
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 0, 1),  # sid == 0
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_FRAME), 1, 0),  # seq == 0
    ):
        assert sess_plain.unwrap_data("ws-dir:a2c", bad_pkt) == ("err", 0, b"", 0)

    for flag in (RecType.DATA_CTRL, RecType.DATA_FRAME):
        opposite_valid = _raw_rec(_sec.SEC_VER_ALG_AEAD, int(flag), 42, 7)
        assert sess_plain.unwrap_data("ws-dir:a2c", opposite_valid) == ("ver_mismatch", 0, b"", 0)

    # 4. open_mqtt_status returns None (no ValueError) for overlong status_topic (> 65523 UTF-8 bytes).
    assert _sec.open_mqtt_status(TOKEN, "a" * 65524, status_pkt) is None
    assert _sec.open_mqtt_status(TOKEN, "中" * 21842, status_pkt) is None

    # 5. verify_http_resp returns 4-tuple (ok, resp_ts, content_sha256, resp_nonce).
    req_nonce = _sec.gen_nonce_hex()
    resp_nonce = _sec.gen_nonce_hex()
    resp_ts = wall_ms()
    body_sha = sha256_hex(b'{"ok":true}')
    req_ctx = HttpReqContext(
        sk=TOKEN,
        method="POST",
        path="/v1/rpc",
        raw_query="",
        node_id="node-1",
        req_ts=resp_ts,
        req_nonce=req_nonce,
        req_content_sha256=EMPTY_SHA256_HEX,
        encrypted=True,
    )
    hdrs = build_http_resp_headers(
        req_ctx, 200, body_sha, resp_ts=resp_ts, resp_nonce_hex=resp_nonce
    )
    ok, got_ts, got_sha, got_nonce = _sec.verify_http_resp(
        TOKEN,
        200,
        "POST",
        "/v1/rpc",
        "",
        "node-1",
        req_nonce,
        hdrs["X-Opslet-Sig"],
        hdrs["X-Opslet-Ts"],
        hdrs["X-Opslet-Nonce"],
        hdrs["X-Opslet-Content-Sha256"],
        expected_encrypt=True,
        actual_body_sha256_hex=body_sha,
    )
    assert (ok, got_ts, got_sha, got_nonce) == (True, resp_ts, body_sha, resp_nonce)
    bad_res = _sec.verify_http_resp(
        TOKEN,
        200,
        "POST",
        "/v1/rpc",
        "",
        "node-1",
        req_nonce,
        "bad-sig",
        hdrs["X-Opslet-Ts"],
        hdrs["X-Opslet-Nonce"],
        hdrs["X-Opslet-Content-Sha256"],
        expected_encrypt=True,
    )
    assert bad_res == (False, None, None, None)

    # 6. _StreamMux rejects bool/float/str/out-of-range stream_id values.
    async def _check_mux() -> None:
        mux = _StreamMux()
        for bad_sid in (0, -1, True, False, 1.0, 1.5, float("inf"), "1", 0x100000000, None):
            ev = Envelope.event("exec.exit", {"stream_id": bad_sid, "exit_code": 0})
            assert await mux.deliver_event(ev) is False
            await mux.dispatch_event(ev)
        assert len(mux.early_events) == 0
        await mux.dispatch_event(Envelope.event("exec.exit", {"stream_id": 0xFFFFFFFF, "exit_code": 0}))
        assert 0xFFFFFFFF in mux.early_events

    asyncio.run(_check_mux())


@pytest.mark.asyncio
async def test_ws_active_sessions_ignore_malformed_os_packets_and_close_4401_on_valid_mode_mismatch() -> None:
    from opslet_sdk import sec as _sec

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (4 + _sec.SEC_MAC_SIZE)

    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/ws-node/status", b'{"online":true}')
    malformed_pkts = [
        _raw_rec(0x99, int(RecType.DATA_CTRL), 1, 1),
        status_pkt,
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 0, 1),
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_FRAME), 1, 0),
    ]
    valid_opposite = _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 99, 1)

    # A. Reverse WS (ASGI)
    hub = ConsoleHub(token=TOKEN)
    try:
        app = create_asgi_app(hub, prefix="/v1/agent")
        node_id = "asgi-malformed-node"
        tx_aad = f"ws-rev:a2c:{node_id}"
        rx_aad = f"ws-rev:c2a:{node_id}"
        channel_id = f"ws-rev:{node_id}"
        in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def _recv() -> dict[str, Any]:
            return await in_q.get()

        async def _send(msg: dict[str, Any]) -> None:
            await out_q.put(msg)

        ws_task = asyncio.create_task(
            app(
                {
                    "type": "websocket",
                    "path": "/v1/agent/ws",
                    "headers": [(b"x-node-id", node_id.encode("utf-8"))],
                },
                _recv,
                _send,
            )
        )
        agent_sec = SecSession(is_agent=True, encrypt=False)
        await in_q.put({"type": "websocket.connect"})
        assert (await asyncio.wait_for(out_q.get(), timeout=2.0))["type"] == "websocket.accept"
        await in_q.put({"type": "websocket.receive", "bytes": agent_sec.build_init(TOKEN, tx_aad, node_id)})
        resp_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert agent_sec.handle_resp(TOKEN, rx_aad, channel_id, resp_msg["bytes"])
        hello_raw = json.dumps(
            Envelope.event("sys.hello", {"node": {"node_id": node_id}}).to_dict()
        ).encode("utf-8")
        await in_q.put(
            {"type": "websocket.receive", "bytes": agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, hello_raw)[0]}
        )
        await hub.wait_for_node(node_id, timeout=2.0)
        node = hub.get_node(node_id)

        for pkt in malformed_pkts:
            await in_q.put({"type": "websocket.receive", "bytes": pkt})

        ping_task = asyncio.create_task(node.ping())
        req_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert req_msg["type"] == "websocket.send"
        ust, rtype, rpayload, _ = agent_sec.unwrap_data(rx_aad, req_msg["bytes"])
        assert ust == "ok" and rtype == RecType.DATA_CTRL
        req_obj = json.loads(rpayload.decode("utf-8"))
        pong_raw = json.dumps(Envelope.resp_ok(req_obj["id"], "sys.ping", {"pong": True}).to_dict()).encode(
            "utf-8"
        )
        await in_q.put(
            {"type": "websocket.receive", "bytes": agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, pong_raw)[0]}
        )
        assert (await ping_task)["pong"] is True
        assert node.online

        await in_q.put({"type": "websocket.receive", "bytes": valid_opposite})
        close_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert close_msg == {"type": "websocket.close", "code": 4401}
        await asyncio.wait_for(ws_task, timeout=2.0)
    finally:
        await hub.close()

    # B. Direct WS (_ws_read_loop)
    client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=False)
    client_sec = SecSession(is_agent=False, encrypt=False)
    agent_sec_dir = SecSession(is_agent=True, encrypt=False)
    init_pkt = client_sec.build_init(TOKEN, "ws-dir:c2a", "")
    hs_dir = agent_sec_dir.handle_init(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init_pkt, activate_if_idle=True)
    assert hs_dir is not None
    assert client_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs_dir[0])

    class _FakeDirectWs:
        def __init__(self, msgs: list[bytes]) -> None:
            self._msgs = msgs
            self.closed_code: int | None = None

        def __aiter__(self):
            async def _gen():
                for m in self._msgs:
                    yield m

            return _gen()

        async def close(self, code: int = 1000) -> None:
            self.closed_code = code

    try:
        # Malformed packets only -> loop finishes naturally without 4401 close.
        fake_ws_ok = _FakeDirectWs(malformed_pkts)
        client._ws = fake_ws_ok
        client._ws_sec = client_sec
        await client._ws_read_loop(fake_ws_ok, client_sec)
        assert fake_ws_ok.closed_code != 4401

        # Malformed packets followed by valid opposite-mode data record -> closes with 4401.
        fake_ws_bad = _FakeDirectWs([*malformed_pkts, valid_opposite])
        client._ws = fake_ws_bad
        client._ws_sec = client_sec
        await client._ws_read_loop(fake_ws_bad, client_sec)
        assert fake_ws_bad.closed_code == 4401
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_direct_ws_handshake_and_rekey_auth_resp_mode_mismatch_requires_nonzero_sid() -> None:
    from opslet_sdk import sec as _sec

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int, payload_len: int = 32) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (
            payload_len + _sec.SEC_MAC_SIZE
        )

    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/ws-dir/status", b'{"online":true}')

    class _FakeHandshakeWs:
        def __init__(self, reply: bytes) -> None:
            self._reply = reply
            self.sent: list[bytes] = []

        async def send(self, data: bytes) -> None:
            self.sent.append(data)

        async def recv(self) -> bytes:
            return self._reply

    # A. Direct WS handshake (_ws_handshake)
    # Valid opposite-version AUTH_RESP (sid != 0, seq == 0) triggers "encryption mode mismatch".
    for encrypt, opposite_ver in (
        (False, _sec.SEC_VER_ALG_AEAD),
        (True, _sec.SEC_VER_ALG),
    ):
        client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=encrypt, timeout=1.0)
        try:
            ws = _FakeHandshakeWs(_raw_rec(opposite_ver, int(RecType.AUTH_RESP), 0x1234, 0))
            with pytest.raises(OpsletError) as ei:
                await client._ws_handshake(ws)
            assert ei.value.code == ErrorCode.UNAUTHORIZED
            assert ei.value.msg == "encryption mode mismatch"
        finally:
            await client.close()

    # Malformed AUTH_RESP (sid == 0, seq == 0), unknown version byte, and RecType.STATUS
    # must NOT misreport "encryption mode mismatch".
    for pkt in (
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0, 0),
        _raw_rec(0x99, int(RecType.AUTH_RESP), 0x1234, 0),
        status_pkt,
    ):
        client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=False, timeout=1.0)
        try:
            ws = _FakeHandshakeWs(pkt)
            with pytest.raises(OpsletError) as ei:
                await client._ws_handshake(ws)
            assert ei.value.code == ErrorCode.UNAUTHORIZED
            assert "encryption mode mismatch" not in ei.value.msg.lower()
        finally:
            await client.close()

    # B. Direct WS rekey (_ws_read_loop with hs_in_flight=True)
    class _FakeReadWs:
        def __init__(self, msgs: list[bytes]) -> None:
            self._msgs = msgs
            self.closed_code: int | None = None

        def __aiter__(self):
            async def _gen():
                for m in self._msgs:
                    yield m

            return _gen()

        async def close(self, code: int = 1000) -> None:
            self.closed_code = code

    async def _run_rekey_msgs(msgs: list[bytes]) -> tuple[int | None, list[str]]:
        reasons: list[str] = []
        client = DirectClient(
            "ws://127.0.0.1:1",
            TOKEN,
            transport="ws",
            encrypt=False,
            on_disconnect=lambda reason: reasons.append(reason),
        )
        client_sec = SecSession(is_agent=False, encrypt=False)
        agent_sec = SecSession(is_agent=True, encrypt=False)
        init1 = client_sec.build_init(TOKEN, "ws-dir:c2a", "")
        hs1 = agent_sec.handle_init(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init1, activate_if_idle=True)
        assert hs1 is not None
        assert client_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs1[0])
        # Start in-flight rekey.
        client_sec.build_init(TOKEN, "ws-dir:c2a", "")
        assert client_sec.hs_in_flight is True
        fake_ws = _FakeReadWs(msgs)
        try:
            client._ws = fake_ws
            client._ws_sec = client_sec
            await client._ws_read_loop(fake_ws, client_sec)
            return fake_ws.closed_code, reasons
        finally:
            await client.close()

    # B1. Unknown version byte & STATUS during rekey do NOT close 4401 or report mode mismatch.
    code_ignored, reasons_ignored = await _run_rekey_msgs(
        [
            _raw_rec(0x99, int(RecType.AUTH_RESP), 0x2222, 0),
            status_pkt,
        ]
    )
    assert code_ignored != 4401
    assert reasons_ignored == ["websocket closed by peer"]

    # B2. Valid opposite-version AUTH_RESP (sid != 0, seq == 0) during rekey closes 4401 with mode mismatch.
    code_mismatch, reasons_mismatch = await _run_rekey_msgs(
        [_raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0x2222, 0)]
    )
    assert code_mismatch == 4401
    assert reasons_mismatch == ["websocket protocol mode mismatch"]

    # B3. Malformed AUTH_RESP (sid == 0, seq == 0) with opposite version during rekey
    # closes 4401 as invalid rekey response, NOT mode mismatch.
    code_malformed, reasons_malformed = await _run_rekey_msgs(
        [_raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0, 0)]
    )
    assert code_malformed == 4401
    assert reasons_malformed == ["invalid websocket rekey response"]


def test_tls_encrypted_key_password_and_insecure_context(tmp_path: Path) -> None:
    """Verify build_ssl_context encrypted-key fail-fast, tls_key_password, and tls_insecure precedence."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from opslet_sdk import MqttBridge
    from opslet_sdk._tls import build_ssl_context

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "opslet-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .sign(key, hashes.SHA256())
    )

    cert_path = tmp_path / "client.crt"
    plain_key_path = tmp_path / "client_plain.key"
    enc_key_path = tmp_path / "client_enc.key"
    passphrase = "opslet-test-key-pass"

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    plain_key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    enc_key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
        )
    )

    # 1. Encrypted private key without password must fail fast with ValueError (never block stdin).
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="tls_key_password"):
        build_ssl_context(tls_cert=cert_path, tls_key=enc_key_path)
    assert time.monotonic() - t0 < 2.0

    # 2. Encrypted private key loads with str, bytes, and callable passwords.
    for pwd in (
        passphrase,
        passphrase.encode("utf-8"),
        lambda: passphrase,
        lambda: passphrase.encode("utf-8"),
    ):
        ctx_ok = build_ssl_context(
            tls_cert=cert_path,
            tls_key=enc_key_path,
            tls_key_password=pwd,
        )
        assert isinstance(ctx_ok, ssl.SSLContext)

    # 3. Wrong or empty password fails fast with ssl.SSLError (never blocks).
    for bad_pwd in ("wrong-pass", b"wrong-pass", "", b""):
        with pytest.raises(ssl.SSLError):
            build_ssl_context(
                tls_cert=cert_path,
                tls_key=enc_key_path,
                tls_key_password=bad_pwd,
            )

    # 4. Unencrypted mTLS key loads cleanly without tls_key_password.
    ctx_plain = build_ssl_context(tls_cert=cert_path, tls_key=plain_key_path)
    assert isinstance(ctx_plain, ssl.SSLContext)

    # 5. Parameter validation: ssl_context exclusivity & cert/key requirement.
    custom_ctx = ssl.create_default_context()
    with pytest.raises(ValueError, match="cannot combine ssl_context"):
        build_ssl_context(ssl_context=custom_ctx, tls_key_password=passphrase)
    with pytest.raises(ValueError, match="tls_key_password requires both tls_cert and tls_key"):
        build_ssl_context(tls_key_password=passphrase)
    with pytest.raises(ValueError, match="tls_cert and tls_key must be provided together"):
        build_ssl_context(tls_cert=cert_path, tls_key_password=passphrase)

    # 6. tls_insecure=True preserves create_default_context() baseline and disables verification.
    default_ctx = ssl.create_default_context()
    ctx_insec = build_ssl_context(tls_insecure=True)
    assert isinstance(ctx_insec, ssl.SSLContext)
    assert ctx_insec.check_hostname is False
    assert ctx_insec.verify_mode == ssl.CERT_NONE
    assert ctx_insec.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx_insec.minimum_version == default_ctx.minimum_version
    assert ctx_insec.options == default_ctx.options
    assert bool(ctx_insec.options & ssl.OP_NO_COMPRESSION)

    # 7. tls_insecure=True takes precedence over and ignores tls_ca (even nonexistent/invalid paths),
    # while still applying client mTLS credentials.
    bad_ca = tmp_path / "does-not-exist-ca.pem"
    invalid_ca = tmp_path / "corrupt-ca.pem"
    invalid_ca.write_text("not a valid pem certificate", encoding="utf-8")
    for ca_arg in (cert_path, bad_ca, invalid_ca):
        ctx_co = build_ssl_context(
            tls_ca=ca_arg,
            tls_cert=cert_path,
            tls_key=enc_key_path,
            tls_key_password=passphrase,
            tls_insecure=True,
        )
        assert isinstance(ctx_co, ssl.SSLContext)
        assert ctx_co.check_hostname is False
        assert ctx_co.verify_mode == ssl.CERT_NONE

    # 8. DirectClient and MqttBridge forward tls_key_password and enforce fail-fast behavior.
    dc = DirectClient(
        "https://127.0.0.1:8443",
        TOKEN,
        tls_ca=bad_ca,
        tls_cert=cert_path,
        tls_key=enc_key_path,
        tls_key_password=passphrase,
        tls_insecure=True,
    )
    assert dc._ssl_context is not None
    assert dc._ssl_context.verify_mode == ssl.CERT_NONE

    with pytest.raises(ValueError, match="tls_key_password"):
        DirectClient(
            "https://127.0.0.1:8443",
            TOKEN,
            tls_cert=cert_path,
            tls_key=enc_key_path,
        )

    hub = ConsoleHub(token=TOKEN)
    bridge = MqttBridge(
        hub,
        "mqtts://127.0.0.1:8883",
        tls_ca=bad_ca,
        tls_cert=cert_path,
        tls_key=enc_key_path,
        tls_key_password=lambda: passphrase,
        tls_insecure=True,
    )
    assert bridge._ssl_context is not None
    assert bridge._ssl_context.verify_mode == ssl.CERT_NONE

    with pytest.raises(ValueError, match="tls_key_password"):
        MqttBridge(
            hub,
            "mqtts://127.0.0.1:8883",
            tls_cert=cert_path,
            tls_key=enc_key_path,
        )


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


@pytest.mark.asyncio
async def test_console_metadata_protection_cap_resolve_secret_and_get_file_byte_range() -> None:
    hub = ConsoleHub(token=TOKEN, long_poll_ms=0)
    try:
        # 1. HTTP poll protects canonical node_id from malformed inputs and enforces 64-key cap.
        await hub.handle_http_poll("node-http", {"node": {"node_id": "node-http", "role": "worker"}})
        for bad_id in ("", "   ", None, 0, False, 123, {"a": 1}, ["x"]):
            await hub.handle_http_poll(
                "node-http",
                {"node": {"node_id": bad_id, "role": "updated"}},
            )
            meta = hub.get_node("node-http").metadata
            assert meta["node_id"] == "node-http"
            assert meta["role"] == "updated"

        bulk = {f"k{i}": f"v{i}" for i in range(72)}
        await hub.handle_http_poll("node-http", {"node": bulk})
        meta_at_cap = hub.get_node("node-http").metadata
        assert len(meta_at_cap) == 64
        assert meta_at_cap["node_id"] == "node-http"
        assert meta_at_cap["k0"] == "v0"
        assert meta_at_cap["k61"] == "v61"
        assert "k62" not in meta_at_cap

        # Existing keys update in place at cap; excess new keys are dropped.
        await hub.handle_http_poll(
            "node-http",
            {"node": {"node_id": "", "k0": "v0-updated", "extra_after_cap": "dropped"}},
        )
        meta_after = hub.get_node("node-http").metadata
        assert len(meta_after) == 64
        assert meta_after["node_id"] == "node-http"
        assert meta_after["k0"] == "v0-updated"
        assert "extra_after_cap" not in meta_after

        # 2. Reverse WS sys.hello preserves canonical node_id and enforces 64-key cap.
        async def _noop_text(_text: str) -> None:
            return None

        async def _noop_bin(_data: bytes) -> None:
            return None

        ws_sess, ws_tok = await hub.register_ws_connection(
            "node-ws", _noop_text, _noop_bin, auth_node_id="node-ws"
        )
        await hub.handle_ws_text(
            ws_sess,
            Envelope.event("sys.hello", {"node_id": "", "host": "ws-h1"}).to_json(),
            ws_tok,
        )
        assert hub.get_node("node-ws").metadata["node_id"] == "node-ws"
        assert hub.get_node("node-ws").metadata["host"] == "ws-h1"
        await hub.handle_ws_text(
            ws_sess,
            Envelope.event("sys.hello", {"node_id": 0, **bulk}).to_json(),
            ws_tok,
        )
        assert len(hub.get_node("node-ws").metadata) == 64
        assert hub.get_node("node-ws").metadata["node_id"] == "node-ws"

        # 3. MQTT register_mqtt_node & handle_mqtt_ctrl preserve canonical node_id and 64-key cap.
        async def _noop_frame(_frame: Frame) -> None:
            return None

        await hub.register_mqtt_node("node-mqtt", _noop_text, _noop_frame, metadata={"node_id": "", **bulk})
        assert len(hub.get_node("node-mqtt").metadata) == 64
        assert hub.get_node("node-mqtt").metadata["node_id"] == "node-mqtt"
        await hub.handle_mqtt_ctrl(
            "node-mqtt",
            Envelope.event(
                "sys.hello", {"node_id": False, "k0": "mqtt-updated", "overflow_key": 1}
            ).to_json(),
        )
        mqtt_meta = hub.get_node("node-mqtt").metadata
        assert len(mqtt_meta) == 64
        assert mqtt_meta["node_id"] == "node-mqtt"
        assert mqtt_meta["k0"] == "mqtt-updated"
        assert "overflow_key" not in mqtt_meta

        # 4. NodeHandle.get_file rejects byte_range with NOT_SUPPORTED.
        node = hub.get_node("node-http")
        assert node is not None
        for bad_range in ("0-10", (0, 10)):
            with pytest.raises(OpsletError) as ei:
                await node.get_file("/tmp/remote.bin", "/tmp/local.bin", byte_range=bad_range)
            assert ei.value.code == ErrorCode.NOT_SUPPORTED
            assert ei.value.op == "file.get"

        # 5. resolve_secret rejects empty node_id and non-str provider results (bytes/int/etc.).
        assert await hub.resolve_secret("") is None
        for non_str in (b"raw-bytes", 12345, "", None, ["secret"]):
            prov_hub = ConsoleHub(secret_provider=lambda _nid, v=non_str: v)
            try:
                assert await prov_hub.resolve_secret("node-1") is None
            finally:
                await prov_hub.close()
        ok_hub = ConsoleHub(secret_provider=lambda _nid: "valid-secret")
        try:
            assert await ok_hub.resolve_secret("") is None
            assert await ok_hub.resolve_secret("node-1") == "valid-secret"
        finally:
            await ok_hub.close()
    finally:
        await hub.close()


@pytest.mark.asyncio
async def test_asgi_error_code_mapping_raw_path_routing_absolute_form_and_root_path() -> None:
    async def _call_http(
        app: Any,
        *,
        method: str,
        path: str,
        raw_path: bytes | None,
        headers: dict[str, str],
        body: bytes = b"",
        root_path: str = "",
    ) -> tuple[int, dict[str, str], bytes]:
        body_sent = False
        sent_status = 0
        sent_headers: dict[str, str] = {}
        chunks: list[bytes] = []

        async def receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal sent_status
            if msg["type"] == "http.response.start":
                sent_status = int(msg["status"])
                for k, v in msg.get("headers") or ():
                    sent_headers[bytes(k).decode("latin-1").lower()] = bytes(v).decode("latin-1")
            elif msg["type"] == "http.response.body":
                chunks.append(bytes(msg.get("body") or b""))

        scope: dict[str, Any] = {
            "type": "http",
            "method": method,
            "path": path,
            "root_path": root_path,
            "query_string": b"",
            "headers": [
                (k.lower().encode("ascii"), v.encode("latin-1")) for k, v in headers.items()
            ],
        }
        if raw_path is not None:
            scope["raw_path"] = raw_path
        await app(scope, receive, send)
        return sent_status, sent_headers, b"".join(chunks)

    async def _call_ws_close_code(
        app: Any,
        *,
        path: str,
        raw_path: bytes | None,
        root_path: str = "",
    ) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        sent_connect = False

        async def receive() -> dict[str, Any]:
            nonlocal sent_connect
            if not sent_connect:
                sent_connect = True
                return {"type": "websocket.connect"}
            return {"type": "websocket.disconnect", "code": 1000}

        async def send(msg: dict[str, Any]) -> None:
            events.append(msg)

        scope: dict[str, Any] = {
            "type": "websocket",
            "path": path,
            "root_path": root_path,
            "query_string": b"",
            "headers": [],
        }
        if raw_path is not None:
            scope["raw_path"] = raw_path
        await app(scope, receive, send)
        return events

    hub = ConsoleHub(token=TOKEN, long_poll_ms=0, max_sessions=1)
    app = create_asgi_app(hub, prefix="/v1/agent")
    try:
        poll_n1 = b'{"node":{"node_id":"n1"}}'

        # 1. Percent-encoded alias in raw_path must be rejected with 404 (HTTP) / 4404 (WS),
        # even when signed for the exact encoded wire path.
        st_enc, _, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"/v1/agent/%70oll",
            headers=_signed_headers("POST", "/v1/agent/%70oll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_enc == 404

        ws_enc = await _call_ws_close_code(
            app,
            path="/v1/agent/ws",
            raw_path=b"/v1/agent/%77s",
        )
        assert ws_enc == [{"type": "websocket.close", "code": 4404}]

        # 2. Absolute-form http(s)://authority target is stripped for both routing and HMAC signing.
        st_abs, hdr_abs, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"http://example.com:8080/v1/agent/poll",
            headers=_signed_headers("POST", "/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_abs == 200
        assert "x-opslet-sig" in hdr_abs

        st_abs_https, _, _ = await _call_http(
            app,
            method="POST",
            path="HTTPS://Example.COM/v1/agent/poll?ignored=1",
            raw_path=None,
            headers=_signed_headers("POST", "/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_abs_https == 200

        st_bad_auth, _, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"http:///v1/agent/poll",
            headers=_signed_headers("POST", "/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_bad_auth == 404

        ws_abs = await _call_ws_close_code(
            app,
            path="/v1/agent/ws",
            raw_path=b"http://example.com/v1/agent/ws",
        )
        assert ws_abs[0]["type"] == "websocket.accept"

        # 3. root_path mounting compatibility (both full raw_path and stripped raw_path) + boundary checks.
        st_mount_full, _, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"/ops/v1/agent/poll",
            root_path="/ops",
            headers=_signed_headers("POST", "/ops/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_mount_full == 200

        st_mount_stripped, _, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"/v1/agent/poll",
            root_path="/ops",
            headers=_signed_headers("POST", "/ops/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_mount_stripped == 200

        st_mount_prefix_collision, _, _ = await _call_http(
            app,
            method="POST",
            path="/ops-evil/v1/agent/poll",
            raw_path=b"/ops-evil/v1/agent/poll",
            root_path="/ops",
            headers=_signed_headers("POST", "/ops-evil/v1/agent/poll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_mount_prefix_collision == 404

        st_mount_enc, _, _ = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"/ops/v1/agent/%70oll",
            root_path="/ops",
            headers=_signed_headers("POST", "/ops/v1/agent/%70oll", "n1", poll_n1),
            body=poll_n1,
        )
        assert st_mount_enc == 404

        # 4. ErrorCode.BUSY -> 503 on /poll, /reply, /frames (max_sessions=1 already occupied by n1).
        poll_n2 = b'{"node":{"node_id":"n2"}}'
        st_busy_poll, hdr_bp, raw_bp = await _call_http(
            app,
            method="POST",
            path="/v1/agent/poll",
            raw_path=b"/v1/agent/poll",
            headers=_signed_headers("POST", "/v1/agent/poll", "n2", poll_n2),
            body=poll_n2,
        )
        assert st_busy_poll == 503
        assert "x-opslet-sig" in hdr_bp
        assert json.loads(raw_bp)["err"]["code"] == ErrorCode.BUSY

        reply_n2 = b'{"node_id":"n2","messages":[]}'
        st_busy_reply, _, raw_br = await _call_http(
            app,
            method="POST",
            path="/v1/agent/reply",
            raw_path=b"/v1/agent/reply",
            headers=_signed_headers("POST", "/v1/agent/reply", "n2", reply_n2),
            body=reply_n2,
        )
        assert st_busy_reply == 503
        assert json.loads(raw_br)["err"]["code"] == ErrorCode.BUSY

        st_busy_frames, _, raw_bf = await _call_http(
            app,
            method="POST",
            path="/v1/agent/frames",
            raw_path=b"/v1/agent/frames",
            headers=_signed_headers("POST", "/v1/agent/frames", "n2", b""),
            body=b"",
        )
        assert st_busy_frames == 503
        assert json.loads(raw_bf)["err"]["code"] == ErrorCode.BUSY

        # 5. ErrorCode.INTERNAL_ERROR -> 500 on /poll, /reply, /frames.
        async def _raise_internal(*_args: Any, **_kwargs: Any) -> Any:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "hub internal failure")

        orig_poll = hub.handle_http_poll
        orig_reply = hub.handle_http_reply
        orig_frames = hub.handle_http_frames
        hub.handle_http_poll = _raise_internal  # type: ignore[method-assign]
        hub.handle_http_reply = _raise_internal  # type: ignore[method-assign]
        hub.handle_http_frames = _raise_internal  # type: ignore[method-assign]
        try:
            for ep, payload in (
                ("/v1/agent/poll", poll_n1),
                ("/v1/agent/reply", b'{"node_id":"n1","messages":[]}'),
                ("/v1/agent/frames", b""),
            ):
                st_int, hdr_int, raw_int = await _call_http(
                    app,
                    method="POST",
                    path=ep,
                    raw_path=ep.encode("ascii"),
                    headers=_signed_headers("POST", ep, "n1", payload),
                    body=payload,
                )
                assert st_int == 500
                assert "x-opslet-sig" in hdr_int
                assert json.loads(raw_int)["err"]["code"] == ErrorCode.INTERNAL_ERROR
        finally:
            hub.handle_http_poll = orig_poll  # type: ignore[method-assign]
            hub.handle_http_reply = orig_reply  # type: ignore[method-assign]
            hub.handle_http_frames = orig_frames  # type: ignore[method-assign]
    finally:
        await hub.close()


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
