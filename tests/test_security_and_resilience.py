# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import socket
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
from opslet_sdk.xfer import SlidingWindowSender, StreamFileReceiver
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
