# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import time
from pathlib import Path
from typing import Any
import httpx
import pytest
import websockets
from opslet_sdk import (
    ConsoleHub,
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    StreamKind,
)
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.console import StagedFile
from opslet_sdk.protocol import FLAG_EOF
from opslet_sdk.sec import (
    EMPTY_SHA256_HEX,
    RecType,
    SecSession,
    build_http_req_headers,
    sha256_hex,
    wall_ms,
)
from _resilience_helpers import (
    TOKEN,
    _UvicornRunner,
    _free_port,
    _signed_headers,
)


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
    assert len(sess.mux.early_frames) == 0
    assert len(sess.mux.early_events) == 0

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
    assert len(sess.mux.stream_receivers) == 0
    assert len(sess.mux.early_frames) == 0
    assert len(sess.mux.early_events) == 0

    # 4. Early frame/event buffers are bounded (<= 64 stream keys) even under flood
    for sid in range(1, 201):
        await hub._dispatch_frame(
            sess, Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"x")
        )
        await sess.mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": f"t-{sid}", "stream_id": sid, "exit_code": 0})
        )
    assert len(sess.mux.early_frames) <= 64
    assert len(sess.mux.early_events) <= 64

    await hub.close()
    assert len(sess.mux.early_frames) == 0
    assert len(sess.mux.early_events) == 0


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
        assert len(sess2.mux.early_frames) == 0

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
        assert len(new_sess.mux.early_frames) == 0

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


async def test_console_stream_and_http_file_transfer_transport_switch_and_session_invalidation(
    tmp_path: Path,
) -> None:
    hub = ConsoleHub(token=TOKEN, long_poll_ms=0, rpc_timeout=0.5, xfer_timeout=0.5)

    async def _noop_bin(_data: bytes) -> None:
        return None

    try:
        # 1. WS -> reverse HTTP direct switch during put_file (online stays True, send_frame_fn cleared)
        put_init_count = 0
        switched = False
        ws_sess1_holder: list[Any] = []

        async def _ws_text1(text: str) -> None:
            nonlocal put_init_count, switched
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.put.init":
                put_init_count += 1
                asyncio.create_task(
                    hub.handle_ws_text(
                        ws_sess1_holder[0],
                        Envelope.resp_ok(
                            env.id,
                            "file.put.init",
                            {
                                "xfer_id": "x-put-fb-1",
                                "stream_id": 701,
                                "resume_id": "res-put-fb-1",
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_json(),
                    )
                )
            elif env.type == "event" and env.op == "file.seg.hash" and not switched:
                switched = True
                asyncio.create_task(
                    hub.handle_http_poll("node-put-fb", {"node": {"node_id": "node-put-fb"}})
                )

        ws_sess1, _ = await hub.register_ws_connection("node-put-fb", _ws_text1, _noop_bin)
        ws_sess1_holder.append(ws_sess1)
        node1 = hub.get_node("node-put-fb")
        with pytest.raises(OpsletError) as exc1:
            await node1.put_file(b"stream-put-http-fallback", "/tmp/a.bin", timeout=0.1)
        assert exc1.value.code == ErrorCode.NOT_SUPPORTED
        assert put_init_count == 1
        assert ws_sess1.transport_type == "http"
        assert len(ws_sess1.pending_msgs) == 1
        assert ws_sess1.pending_msgs[0]["op"] == "file.abort"
        assert ws_sess1.pending_msgs[0]["data"]["resume_id"] == "res-put-fb-1"
        assert len(ws_sess1.mux.stream_senders) == 0
        assert len(ws_sess1.pending_rpcs) == 0

        # 2. WS disconnect -> reconnect on reverse HTTP while _ensure_stream_connected awaits wait_for_node
        put_init_count2 = 0
        disconnected2 = False
        stop_waiter2 = False
        ws_reg2: list[Any] = []

        async def _ws_text2(text: str) -> None:
            nonlocal put_init_count2, disconnected2
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.put.init":
                put_init_count2 += 1
                asyncio.create_task(
                    hub.handle_ws_text(
                        ws_reg2[0],
                        Envelope.resp_ok(
                            env.id,
                            "file.put.init",
                            {
                                "xfer_id": "x-put-fb-2",
                                "stream_id": 702,
                                "resume_id": "res-put-fb-2",
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_json(),
                    )
                )
            elif env.type == "event" and env.op == "file.seg.hash" and not disconnected2:
                disconnected2 = True
                asyncio.create_task(hub.unregister_ws_connection(ws_reg2[0], ws_reg2[1]))

        ws_sess2, ws_tok2 = await hub.register_ws_connection(
            "node-put-reconn-http", _ws_text2, _noop_bin
        )
        ws_reg2.extend([ws_sess2, ws_tok2])
        node2 = hub.get_node("node-put-reconn-http")

        async def _reconnect_on_http() -> None:
            while not stop_waiter2 and not hub._node_waiters:
                await asyncio.sleep(0.01)
            if not stop_waiter2:
                await hub.handle_http_poll(
                    "node-put-reconn-http", {"node": {"node_id": "node-put-reconn-http"}}
                )

        reconn_task2 = asyncio.create_task(_reconnect_on_http())
        try:
            with pytest.raises(OpsletError) as exc2:
                await node2.put_file(b"stream-put-reconn-http", "/tmp/b.bin", timeout=0.3)
            assert exc2.value.code == ErrorCode.NOT_SUPPORTED
        finally:
            stop_waiter2 = True
            await reconn_task2
        assert put_init_count2 == 1
        assert ws_sess2.transport_type == "http"
        assert len(ws_sess2.pending_msgs) == 1
        assert ws_sess2.pending_msgs[0]["op"] == "file.abort"
        assert ws_sess2.pending_msgs[0]["data"]["resume_id"] == "res-put-fb-2"
        assert len(ws_sess2.mux.stream_senders) == 0

        # 3. WS -> reverse HTTP switch during get_file (stream transport) fails fast and cleans up .tmp
        get_init_count3 = 0
        tmp_observed_before_switch = False
        ws_sess3_holder: list[Any] = []
        dst_dir3 = tmp_path / "ws_to_http_dir"
        dst_dir3.mkdir()

        async def _ws_text3(text: str) -> None:
            nonlocal get_init_count3
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.get.init":
                get_init_count3 += 1

                async def _send_chunk_then_switch() -> None:
                    nonlocal tmp_observed_before_switch
                    await hub.handle_ws_text(
                        ws_sess3_holder[0],
                        Envelope.resp_ok(
                            env.id,
                            "file.get.init",
                            {
                                "xfer_id": "x-get-fb-1",
                                "stream_id": 703,
                                "size": 100,
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_json(),
                    )
                    await hub.handle_ws_binary(
                        ws_sess3_holder[0],
                        Frame(
                            kind=StreamKind.FILE_CHUNK,
                            stream_id=703,
                            seq=0,
                            flags=0,
                            payload=b"partial-chunk-creates-tmp",
                        ).encode(),
                    )
                    tmp_observed_before_switch = any(
                        ".tmp" in p.name for p in dst_dir3.iterdir()
                    )
                    await hub.handle_http_poll(
                        "node-get-fb", {"node": {"node_id": "node-get-fb"}}
                    )

                asyncio.create_task(_send_chunk_then_switch())

        ws_sess3, _ = await hub.register_ws_connection("node-get-fb", _ws_text3, _noop_bin)
        ws_sess3_holder.append(ws_sess3)
        node3 = hub.get_node("node-get-fb")
        with pytest.raises(OpsletError) as exc3:
            await node3.get_file("/tmp/c.bin", dst_dir3 / "ws_to_http.bin", timeout=0.3)
        assert exc3.value.code == ErrorCode.NOT_SUPPORTED
        assert tmp_observed_before_switch is True
        assert get_init_count3 == 1
        assert ws_sess3.transport_type == "http"
        assert not [m for m in ws_sess3.pending_msgs if m.get("op") == "file.get.init"]
        assert len(ws_sess3.mux.stream_receivers) == 0
        assert list(dst_dir3.iterdir()) == []

        # 4. Reverse HTTP-only get_file still recovers across HTTP offline -> online and succeeds
        payload4 = b"reverse-http-download-ok-payload"
        sha4 = sha256_hex(payload4)
        await hub.handle_http_poll("node-http-only", {"node": {"node_id": "node-http-only"}})
        node4 = hub.get_node("node-http-only")
        sess4 = hub._sessions["node-http-only"]
        dst4 = tmp_path / "http_only_ok.bin"
        stop_driver4 = False

        async def _drive_http_only() -> None:
            while not stop_driver4 and not sess4.pending_msgs:
                await asyncio.sleep(0.01)
            if stop_driver4:
                return
            req1 = sess4.pop_http_msgs()[0]
            await hub.handle_http_reply(
                "node-http-only",
                {
                    "node_id": "node-http-only",
                    "messages": [
                        Envelope.resp_ok(
                            req1["id"],
                            "file.get.init",
                            {
                                "xfer_id": "x-http-only-1",
                                "stream_id": 704,
                                "size": len(payload4),
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_dict()
                    ],
                },
            )
            sess4.mark_offline()
            sess4.fail_active("transient http offline")

            while not stop_driver4 and not hub._node_waiters:
                await asyncio.sleep(0.01)
            if stop_driver4:
                return
            poll_res = await hub.handle_http_poll(
                "node-http-only", {"node": {"node_id": "node-http-only"}}
            )
            req2 = next(
                (m for m in poll_res["messages"] if m.get("op") == "file.get.init"),
                None,
            )
            while not stop_driver4 and req2 is None:
                if sess4.pending_msgs:
                    req2 = next(
                        (m for m in sess4.pop_http_msgs() if m.get("op") == "file.get.init"),
                        None,
                    )
                    if req2 is not None:
                        break
                await asyncio.sleep(0.01)
            if stop_driver4 or req2 is None:
                return
            await hub.handle_http_reply(
                "node-http-only",
                {
                    "node_id": "node-http-only",
                    "messages": [
                        Envelope.resp_ok(
                            req2["id"],
                            "file.get.init",
                            {
                                "xfer_id": "x-http-only-2",
                                "stream_id": 705,
                                "size": len(payload4),
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_dict()
                    ],
                },
            )
            await hub.handle_http_frames(
                "node-http-only",
                Frame(
                    kind=StreamKind.FILE_CHUNK,
                    stream_id=705,
                    seq=0,
                    flags=FLAG_EOF,
                    payload=payload4,
                ).encode(),
            )
            await hub.handle_http_reply(
                "node-http-only",
                {
                    "node_id": "node-http-only",
                    "messages": [
                        Envelope.event(
                            "file.seg.hash",
                            {
                                "stream_id": 705,
                                "seg_idx": 0,
                                "offset": 0,
                                "len": len(payload4),
                                "sha256": sha4,
                                "eof": True,
                            },
                        ).to_dict(),
                        Envelope.event(
                            "file.done",
                            {
                                "stream_id": 705,
                                "xfer_id": "x-http-only-2",
                                "size": len(payload4),
                            },
                        ).to_dict(),
                    ],
                },
            )

        driver4 = asyncio.create_task(_drive_http_only())
        try:
            res4 = await node4.get_file("/tmp/http_only.bin", dst4, timeout=0.3)
        finally:
            stop_driver4 = True
            await driver4
        assert res4.size == len(payload4)
        assert res4.xfer_id == "x-http-only-2"
        assert dst4.read_bytes() == payload4
        assert len(sess4.mux.stream_receivers) == 0

        # 5. Transient WS disconnect right after wait_for_node resolves retries as INTERNAL_ERROR and recovers
        payload5 = b"ws-flap-then-recover"
        put_init_count5 = 0
        online_count5 = 0
        stop_driver5 = False
        active_sess5: list[Any] = [None, None]

        def _make_ws_text5() -> Any:
            async def _handler(text: str) -> None:
                nonlocal put_init_count5
                env = Envelope.from_json(text)
                if env.type == "req" and env.op == "file.put.init":
                    put_init_count5 += 1
                    sid = 710 + put_init_count5
                    xfer_id = f"x-flap-{put_init_count5}"
                    asyncio.create_task(
                        hub.handle_ws_text(
                            active_sess5[0],
                            Envelope.resp_ok(
                                env.id,
                                "file.put.init",
                                {
                                    "xfer_id": xfer_id,
                                    "stream_id": sid,
                                    "resume_id": "res-flap-1",
                                    "chunk_size": 32768,
                                    "window": 4,
                                },
                            ).to_json(),
                        )
                    )
                elif env.type == "event" and env.op == "file.seg.hash":
                    if put_init_count5 == 1:
                        asyncio.create_task(
                            hub.unregister_ws_connection(active_sess5[0], active_sess5[1])
                        )
                    else:
                        asyncio.create_task(
                            hub.handle_ws_text(
                                active_sess5[0],
                                Envelope.event(
                                    "file.done",
                                    {
                                        "stream_id": (env.data or {})["stream_id"],
                                        "xfer_id": f"x-flap-{put_init_count5}",
                                        "size": len(payload5),
                                    },
                                ).to_json(),
                            )
                        )

            return _handler

        s5_1, t5_1 = await hub.register_ws_connection("node-ws-flap", _make_ws_text5(), _noop_bin)
        active_sess5[0], active_sess5[1] = s5_1, t5_1
        node5 = hub.get_node("node-ws-flap")

        def _on_online5(h: Any) -> None:
            nonlocal online_count5
            if h.node_id == "node-ws-flap":
                online_count5 += 1

        off_online5 = hub.on_node_online(_on_online5)

        async def _drive_reconnects5() -> None:
            while not stop_driver5 and not hub._node_waiters:
                await asyncio.sleep(0.01)
            if stop_driver5:
                return
            s5_2, t5_2 = await hub.register_ws_connection(
                "node-ws-flap", _make_ws_text5(), _noop_bin
            )
            active_sess5[0], active_sess5[1] = s5_2, t5_2
            # Drop the newly registered WS before yielding to _ensure_stream_connected
            await hub.unregister_ws_connection(s5_2, t5_2)

            while not stop_driver5 and not hub._node_waiters:
                await asyncio.sleep(0.01)
            if stop_driver5:
                return
            s5_3, t5_3 = await hub.register_ws_connection(
                "node-ws-flap", _make_ws_text5(), _noop_bin
            )
            active_sess5[0], active_sess5[1] = s5_3, t5_3

        reconn_task5 = asyncio.create_task(_drive_reconnects5())
        try:
            res5 = await node5.put_file(payload5, "/tmp/flap.bin", timeout=0.15)
        finally:
            stop_driver5 = True
            off_online5()
            await reconn_task5
        assert online_count5 == 2
        assert put_init_count5 == 2
        assert res5.size == len(payload5)
        assert len(active_sess5[0].mux.stream_senders) == 0

        # 6a. Removed & replaced while _ensure_stream_connected is waiting in wait_for_node
        old_init6 = 0
        new_init6 = 0
        stop_driver6 = False
        reg6: list[Any] = []

        async def _ws_text6a(text: str) -> None:
            nonlocal old_init6
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.put.init":
                old_init6 += 1
                asyncio.create_task(
                    hub.handle_ws_text(
                        reg6[0],
                        Envelope.resp_ok(
                            env.id,
                            "file.put.init",
                            {
                                "xfer_id": "x-repl-1",
                                "stream_id": 720,
                                "resume_id": "res-repl-1",
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_json(),
                    )
                )
            elif env.type == "event" and env.op == "file.seg.hash":
                asyncio.create_task(hub.unregister_ws_connection(reg6[0], reg6[1]))

        async def _ws_text6a_new(text: str) -> None:
            nonlocal new_init6
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.put.init":
                new_init6 += 1

        s6_1, t6_1 = await hub.register_ws_connection("node-replaced-wait", _ws_text6a, _noop_bin)
        reg6.extend([s6_1, t6_1])
        node6a = hub.get_node("node-replaced-wait")

        async def _replace_while_waiting() -> None:
            while not stop_driver6 and not hub._node_waiters:
                await asyncio.sleep(0.01)
            if stop_driver6:
                return
            await hub.remove_node("node-replaced-wait")
            await hub.register_ws_connection("node-replaced-wait", _ws_text6a_new, _noop_bin)

        repl_task6 = asyncio.create_task(_replace_while_waiting())
        try:
            with pytest.raises(OpsletError) as exc6a:
                await node6a.put_file(b"replaced-while-waiting", "/tmp/repl1.bin", timeout=0.2)
            assert exc6a.value.code == ErrorCode.NOT_FOUND
        finally:
            stop_driver6 = True
            await repl_task6
        assert old_init6 == 1
        assert new_init6 == 0

        # 6b. Removed before _ensure_stream_connected enters wait_for_node
        init6b = 0
        reg6b: list[Any] = []

        async def _ws_text6b(text: str) -> None:
            nonlocal init6b
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.put.init":
                init6b += 1
                asyncio.create_task(
                    hub.handle_ws_text(
                        reg6b[0],
                        Envelope.resp_ok(
                            env.id,
                            "file.put.init",
                            {
                                "xfer_id": "x-repl-2",
                                "stream_id": 721,
                                "resume_id": "res-repl-2",
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_json(),
                    )
                )
            elif env.type == "event" and env.op == "file.seg.hash":
                asyncio.create_task(hub.remove_node("node-removed-early"))

        s6_2, _ = await hub.register_ws_connection("node-removed-early", _ws_text6b, _noop_bin)
        reg6b.append(s6_2)
        node6b = hub.get_node("node-removed-early")
        with pytest.raises(OpsletError) as exc6b:
            await node6b.put_file(b"removed-before-wait", "/tmp/repl2.bin", timeout=0.1)
        assert exc6b.value.code == ErrorCode.NOT_FOUND
        assert init6b == 1

        # 7. Reverse HTTP get_file -> WS switch fails fast with NOT_SUPPORTED (avoids ACK-less stream stall)
        await hub.handle_http_poll("node-http-to-ws", {"node": {"node_id": "node-http-to-ws"}})
        node7 = hub.get_node("node-http-to-ws")
        sess7 = hub._sessions["node-http-to-ws"]
        ws_init7 = 0
        stop_driver7 = False

        async def _ws_text7(text: str) -> None:
            nonlocal ws_init7
            env = Envelope.from_json(text)
            if env.type == "req" and env.op == "file.get.init":
                ws_init7 += 1

        async def _drive_http_to_ws() -> None:
            while not stop_driver7 and not sess7.pending_msgs:
                await asyncio.sleep(0.01)
            if stop_driver7:
                return
            req1 = sess7.pop_http_msgs()[0]
            await hub.handle_http_reply(
                "node-http-to-ws",
                {
                    "node_id": "node-http-to-ws",
                    "messages": [
                        Envelope.resp_ok(
                            req1["id"],
                            "file.get.init",
                            {
                                "xfer_id": "x-http-to-ws-1",
                                "stream_id": 730,
                                "size": 1024,
                                "chunk_size": 32768,
                                "window": 4,
                            },
                        ).to_dict()
                    ],
                },
            )
            await hub.register_ws_connection("node-http-to-ws", _ws_text7, _noop_bin)

        driver7 = asyncio.create_task(_drive_http_to_ws())
        try:
            with pytest.raises(OpsletError) as exc7:
                await node7.get_file("/tmp/h2w.bin", tmp_path / "h2w.bin", timeout=0.15)
            assert exc7.value.code == ErrorCode.NOT_SUPPORTED
        finally:
            stop_driver7 = True
            await driver7
        assert ws_init7 == 0
        assert sess7.transport_type == "ws"
        assert len(sess7.mux.stream_receivers) == 0
    finally:
        await hub.close()
