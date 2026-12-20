# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""End-to-end integration tests between Python SDK and real C opslet binary."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import AsyncIterator

import pytest
import uvicorn

from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, MqttBridge, OpsletError
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.xfer import hash_file_streaming

from mini_mqtt_broker import MiniMqttBroker

TOKEN = "sdk-py-test-token-12345"


@pytest.fixture(scope="session")
def opslet_bin() -> Path:
    env_bin = os.environ.get("OPSLET_BIN", "").strip()
    if not env_bin:
        if os.environ.get("OPSLET_E2E_REQUIRE") == "1":
            pytest.fail("OPSLET_E2E_REQUIRE=1 is set, but OPSLET_BIN is not configured")
        pytest.skip("OPSLET_BIN is not set; skipping C opslet E2E tests")

    bin_path = Path(env_bin).expanduser()
    if not bin_path.is_file():
        pytest.fail(f"OPSLET_BIN does not point to an existing file: {bin_path}")
    return bin_path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _wait_tcp(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
            return
        except OSError:
            await asyncio.sleep(0.05)
    raise TimeoutError(f"port {host}:{port} did not open within {timeout}s")


def _spawn_opslet(opslet_bin: Path, args: list[str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [str(opslet_bin), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


async def _async_chunk_source(data: bytes, step: int = 70000) -> AsyncIterator[bytes]:
    pos = 0
    while pos < len(data):
        await asyncio.sleep(0)
        yield data[pos : pos + step]
        pos += step


def _stop_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _write_random_file(path: Path, size: int) -> str:
    h = hashlib.sha256()
    remaining = size
    with open(path, "wb") as fp:
        while remaining > 0:
            chunk = os.urandom(min(262144, remaining))
            fp.write(chunk)
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


def _assert_no_tmp_files(*dirs: Path) -> None:
    for d in dirs:
        tmps = list(d.rglob("*.tmp"))
        assert tmps == [], f"leftover temp files in {d}: {tmps}"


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


@pytest.mark.parametrize("transport", ["http", "ws", "auto"])
async def test_direct_client_full_flow(tmp_path: Path, opslet_bin: Path, transport: str) -> None:
    agent_root = tmp_path / "agent_root"
    local_dir = tmp_path / "local"
    agent_root.mkdir()
    local_dir.mkdir()

    port = _free_port()
    proc = _spawn_opslet(
        opslet_bin,
        [
            "--listen",
            f"http://127.0.0.1:{port}",
            "--token",
            TOKEN,
            "--id",
            f"direct-{transport}",
            "--root-dir",
            str(agent_root),
        ]
    )
    try:
        await _wait_tcp("127.0.0.1", port)

        # Verify unauthorized rejection
        with pytest.raises(OpsletError) as ei:
            async with DirectClient(
                f"http://127.0.0.1:{port}", "wrong-token", transport=transport  # type: ignore[arg-type]
            ) as bad_client:
                await bad_client.ping()
        assert ei.value.code == ErrorCode.UNAUTHORIZED

        async with DirectClient(
            f"http://127.0.0.1:{port}", TOKEN, transport=transport  # type: ignore[arg-type]
        ) as client:
            if transport == "auto":
                assert client.active_transport == "ws"
            else:
                assert client.active_transport == transport

            # 1. info & ping
            info = await client.info()
            assert info["node_id"] == f"direct-{transport}"
            assert "exec" in info["caps"]
            assert "file" in info["caps"]

            ping = await client.ping()
            assert "uptime_sec" in ping

            # 2. exec with cwd, env, and multi-line script
            sub = agent_root / "sub"
            sub.mkdir()
            res = await client.exec(
                script="pwd\necho $MY_VAR\necho err_line >&2\nexit 0\n",
                cwd=str(sub),
                env={"MY_VAR": "opslet_py_ok"},
            )
            assert res.exit_code == 0
            assert res.reason == "ok"
            assert str(sub) in res.stdout
            assert "opslet_py_ok" in res.stdout
            assert "err_line" in res.stderr

            # 3. spawn with step-by-step write_stdin + output iteration
            task = await client.spawn("cat", stdin_eof=False)
            await task.write_stdin("alpha-", eof=False)
            await task.write_stdin("beta\n", eof=True)
            chunks: list[str] = []
            async for ch in task.output():
                chunks.append(ch.text)
            wait_res = await task.wait()
            assert wait_res.exit_code == 0
            assert "alpha-beta" in "".join(chunks)

            # 4. spawn long process tree and kill
            kill_task = await client.spawn("sleep 30 & wait", stdin_eof=True)
            await asyncio.sleep(0.15)
            await kill_task.kill()
            kill_res = await kill_task.wait()
            assert kill_res.reason == "killed"

            # 5. put_file & get_file: 0B file
            empty_src = local_dir / "empty.bin"
            empty_src.write_bytes(b"")
            empty_remote = str(agent_root / "empty_remote.bin")
            put0 = await client.put_file(empty_src, empty_remote)
            assert put0.size == 0

            empty_dst = local_dir / "empty_back.bin"
            get0 = await client.get_file(empty_remote, empty_dst)
            assert get0.size == 0
            assert empty_dst.read_bytes() == b""

            # 6. put_file & get_file: >=10MB binary file
            big_size = 10 * 1024 * 1024 + 123
            big_src = local_dir / "big_src.bin"
            expected_sha = _write_random_file(big_src, big_size)
            big_remote = str(agent_root / "big_remote.bin")

            progress_seen: list[int] = []
            put_big = await client.put_file(
                big_src,
                big_remote,
                on_progress=lambda done, _tot: progress_seen.append(done),
            )
            assert put_big.size == big_size
            assert progress_seen and progress_seen[-1] == big_size
            assert hash_file_streaming(big_remote) == (big_size, expected_sha)

            big_dst = local_dir / "big_dst.bin"
            get_big = await client.get_file(big_remote, big_dst)
            assert get_big.size == big_size
            assert hash_file_streaming(big_dst) == (big_size, expected_sha)

            # 7. Readable stream (BinaryIO & AsyncIterator > 64KB chunk) + Writable stream (BinaryIO)
            stream_payload = os.urandom(200_000)
            stream_sha = hashlib.sha256(stream_payload).hexdigest()
            bio_remote = str(agent_root / "stream_bio.bin")
            put_bio = await client.put_file(io.BytesIO(stream_payload), bio_remote)
            assert put_bio.size == len(stream_payload)

            out_bio = io.BytesIO()
            get_bio = await client.get_file(bio_remote, out_bio)
            assert get_bio.size == len(stream_payload)
            assert out_bio.getvalue() == stream_payload

            aiter_remote = str(agent_root / "stream_aiter.bin")
            put_aiter = await client.put_file(_async_chunk_source(stream_payload, 70000), aiter_remote)
            assert put_aiter.size == len(stream_payload)
            assert hash_file_streaming(aiter_remote) == (len(stream_payload), stream_sha)

            # 8. Special characters in remote path (space, +, &, %, Chinese UTF-8)
            special_name = "测试 文件+a&b%20.bin"
            special_payload = b"special-path-content-1234567890"
            special_remote = str(agent_root / special_name)
            put_sp = await client.put_file(io.BytesIO(special_payload), special_remote)
            assert put_sp.size == len(special_payload)
            assert (agent_root / special_name).read_bytes() == special_payload

            sp_out = io.BytesIO()
            get_sp = await client.get_file(special_remote, sp_out)
            assert get_sp.size == len(special_payload)
            assert sp_out.getvalue() == special_payload

            # Verify client resource tables are completely clean
            assert len(client._pending_rpcs) == 0
            assert len(client._stream_tasks) == 0
            assert len(client._stream_senders) == 0
            assert len(client._stream_receivers) == 0

            _assert_no_tmp_files(agent_root, local_dir)
    finally:
        _stop_proc(proc)


async def test_console_hub_reverse_http_with_long_poll(tmp_path: Path, opslet_bin: Path) -> None:
    agent_root = tmp_path / "agent_root"
    local_dir = tmp_path / "local"
    agent_root.mkdir()
    local_dir.mkdir()

    port = _free_port()
    secret_calls: list[str] = []

    async def custom_secret_provider(node_id: str) -> str | None:
        secret_calls.append(node_id)
        return TOKEN if node_id == "py-http-node" else None

    hub = ConsoleHub(
        secret_provider=custom_secret_provider,
        poll_interval_ms=3000,
        long_poll_ms=4000,
    )
    app = create_asgi_app(hub)

    proc: subprocess.Popen[bytes] | None = None
    async with _UvicornRunner(app, port):
        proc = _spawn_opslet(
            opslet_bin,
            [
                "--console",
                f"http://127.0.0.1:{port}",
                "--token",
                TOKEN,
                "--id",
                "py-http-node",
                "--poll-sec",
                "2",
                "--root-dir",
                str(agent_root),
            ]
        )
        try:
            node = await hub.wait_for_node("py-http-node", timeout=8.0)
            assert node.transport_type == "http"
            assert "py-http-node" in secret_calls

            # Long-poll instant wakeup check
            t0 = time.monotonic()
            info = await node.info()
            elapsed = time.monotonic() - t0
            assert info["node_id"] == "py-http-node"
            assert elapsed < 2.5

            ping = await node.ping()
            assert "uptime_sec" in ping

            # exec with stdout + stderr + env
            stdout_parts: list[bytes] = []
            stderr_parts: list[bytes] = []
            res = await node.exec(
                script="echo hello_rev_http\necho $K1\necho err_rev_http >&2\n",
                env={"K1": "V1"},
                on_stdout=lambda b: stdout_parts.append(b),
                on_stderr=lambda b: stderr_parts.append(b),
            )
            assert res.exit_code == 0
            assert "hello_rev_http" in res.stdout
            assert "V1" in res.stdout
            assert "err_rev_http" in res.stderr
            assert b"hello_rev_http" in b"".join(stdout_parts)
            assert b"err_rev_http" in b"".join(stderr_parts)

            # spawn + stdin + kill
            task = await node.spawn("cat", stdin_eof=False)
            await task.write_stdin("rev-http-stdin\n", eof=True)
            cat_res = await task.wait()
            assert cat_res.exit_code == 0
            assert "rev-http-stdin" in cat_res.stdout

            kill_task = await node.spawn("sleep 30", stdin_eof=True)
            await asyncio.sleep(0.2)
            await kill_task.kill()
            kill_res = await kill_task.wait()
            assert kill_res.reason == "killed"

            # 0B file put & get
            empty_src = local_dir / "empty.bin"
            empty_src.write_bytes(b"")
            empty_remote = str(agent_root / "empty.bin")
            put0 = await node.put_file(empty_src, empty_remote)
            assert put0.size == 0
            empty_dst = local_dir / "empty_back.bin"
            get0 = await node.get_file(empty_remote, empty_dst)
            assert get0.size == 0
            assert empty_dst.read_bytes() == b""

            # >=10MB file put (Range pull) & get (/v1/agent/frames push)
            big_size = 10 * 1024 * 1024 + 321
            big_src = local_dir / "big_rev_http.bin"
            expected_sha = _write_random_file(big_src, big_size)
            big_remote = str(agent_root / "big_rev_http_remote.bin")

            put_res = await node.put_file(big_src, big_remote)
            assert put_res.size == big_size
            assert hash_file_streaming(big_remote) == (big_size, expected_sha)

            big_dst = local_dir / "big_rev_http_dst.bin"
            get_res = await node.get_file(big_remote, big_dst)
            assert get_res.size == big_size
            assert hash_file_streaming(big_dst) == (big_size, expected_sha)

            # Readable AsyncIterator upload + Writable BinaryIO download over reverse HTTP
            s_data = os.urandom(150_000)
            s_remote = str(agent_root / "rev_http_stream.bin")
            put_s = await node.put_file(_async_chunk_source(s_data, 50000), s_remote)
            assert put_s.size == len(s_data)
            s_out = io.BytesIO()
            get_s = await node.get_file(s_remote, s_out)
            assert get_s.size == len(s_data)
            assert s_out.getvalue() == s_data

            sess = hub._sessions["py-http-node"]
            assert len(sess.pending_rpcs) == 0
            assert len(sess.stream_tasks) == 0
            assert len(sess.stream_senders) == 0
            assert len(sess.stream_receivers) == 0
            assert len(sess.staged_by_xfer) == 0
            assert len(sess.staged_by_stream) == 0

            _assert_no_tmp_files(agent_root, local_dir)
        finally:
            if proc is not None:
                _stop_proc(proc)
            await hub.close()


async def test_console_hub_reverse_ws(tmp_path: Path, opslet_bin: Path) -> None:
    agent_root = tmp_path / "agent_root"
    local_dir = tmp_path / "local"
    agent_root.mkdir()
    local_dir.mkdir()

    port = _free_port()
    hub = ConsoleHub(token=TOKEN)
    app = create_asgi_app(hub)

    proc: subprocess.Popen[bytes] | None = None
    async with _UvicornRunner(app, port):
        proc = _spawn_opslet(
            opslet_bin,
            [
                "--console",
                f"ws://127.0.0.1:{port}/v1/agent/ws",
                "--token",
                TOKEN,
                "--id",
                "py-ws-node",
                "--root-dir",
                str(agent_root),
            ]
        )
        try:
            node = await hub.wait_for_node("py-ws-node", timeout=8.0)
            assert node.transport_type == "ws"
            assert hub.get_node("py-ws-node").node_id == "py-ws-node"

            info = await node.info()
            assert info["node_id"] == "py-ws-node"
            ping = await node.ping()
            assert "uptime_sec" in ping

            res = await node.exec("echo rev_ws_ok && echo rev_ws_err >&2")
            assert res.exit_code == 0
            assert "rev_ws_ok" in res.stdout
            assert "rev_ws_err" in res.stderr

            # Interactive spawn + write_stdin
            task = await node.spawn("cat", stdin_eof=False)
            await task.write_stdin("part1-", eof=False)
            await task.write_stdin("part2\n", eof=True)
            cat_res = await task.wait()
            assert cat_res.exit_code == 0
            assert "part1-part2" in cat_res.stdout

            # >=10MB file put & get over reverse WS sliding window
            big_size = 10 * 1024 * 1024 + 555
            big_src = local_dir / "big_rev_ws.bin"
            expected_sha = _write_random_file(big_src, big_size)
            big_remote = str(agent_root / "big_rev_ws_remote.bin")

            put_res = await node.put_file(big_src, big_remote)
            assert put_res.size == big_size
            assert hash_file_streaming(big_remote) == (big_size, expected_sha)

            big_dst = local_dir / "big_rev_ws_dst.bin"
            get_res = await node.get_file(big_remote, big_dst)
            assert get_res.size == big_size
            assert hash_file_streaming(big_dst) == (big_size, expected_sha)

            # Readable AsyncIterator upload + Writable BinaryIO download over reverse WS
            s_data = os.urandom(150_000)
            s_remote = str(agent_root / "rev_ws_stream.bin")
            put_s = await node.put_file(_async_chunk_source(s_data, 70000), s_remote)
            assert put_s.size == len(s_data)
            s_out = io.BytesIO()
            get_s = await node.get_file(s_remote, s_out)
            assert get_s.size == len(s_data)
            assert s_out.getvalue() == s_data

            sess = hub._sessions["py-ws-node"]
            assert len(sess.pending_rpcs) == 0
            assert len(sess.stream_tasks) == 0
            assert len(sess.stream_senders) == 0
            assert len(sess.stream_receivers) == 0

            _assert_no_tmp_files(agent_root, local_dir)
        finally:
            if proc is not None:
                _stop_proc(proc)
            await hub.close()


async def test_console_hub_mqtt_bridge(tmp_path: Path, opslet_bin: Path) -> None:
    agent_root = tmp_path / "agent_root"
    local_dir = tmp_path / "local"
    agent_root.mkdir()
    local_dir.mkdir()

    broker = MiniMqttBroker()
    port = await broker.start()
    hub = ConsoleHub(token=TOKEN)
    bridge = MqttBridge(hub, f"mqtt://127.0.0.1:{port}", prefix="opslet")

    proc: subprocess.Popen[bytes] | None = None
    try:
        await bridge.start()
        proc = _spawn_opslet(
            opslet_bin,
            [
                "--mqtt",
                f"mqtt://127.0.0.1:{port}",
                "--mqtt-prefix",
                "opslet",
                "--token",
                TOKEN,
                "--id",
                "py-mqtt-node",
                "--root-dir",
                str(agent_root),
            ]
        )
        node = await hub.wait_for_node("py-mqtt-node", timeout=8.0)
        assert node.transport_type == "mqtt"

        info = await node.info()
        assert info["node_id"] == "py-mqtt-node"

        res = await node.exec("echo mqtt_py_ok")
        assert res.exit_code == 0
        assert "mqtt_py_ok" in res.stdout

        # 0B and 1MB+ binary file transfer over MQTT QoS 1 sliding window
        empty_src = local_dir / "mqtt_empty.bin"
        empty_src.write_bytes(b"")
        put0 = await node.put_file(empty_src, str(agent_root / "mqtt_empty.bin"))
        assert put0.size == 0

        big_size = 1024 * 1024 + 777
        big_src = local_dir / "mqtt_big.bin"
        expected_sha = _write_random_file(big_src, big_size)
        big_remote = str(agent_root / "mqtt_big_remote.bin")

        put_res = await node.put_file(big_src, big_remote)
        assert put_res.size == big_size
        assert hash_file_streaming(big_remote) == (big_size, expected_sha)

        big_dst = local_dir / "mqtt_big_dst.bin"
        get_res = await node.get_file(big_remote, big_dst)
        assert get_res.size == big_size
        assert hash_file_streaming(big_dst) == (big_size, expected_sha)

        # Verify LWT offline immediately fails pending RPC/task and cleans all session maps
        sleep_task = await node.spawn("sleep 30", stdin_eof=True)
        offline_ev = asyncio.Event()
        hub.on_node_offline(lambda n: offline_ev.set() if n.node_id == "py-mqtt-node" else None)

        # Kill agent ungracefully (SIGKILL) so broker emits LWT {"online": false}
        proc.kill()
        proc.wait(timeout=5)
        proc = None

        await asyncio.wait_for(offline_ev.wait(), timeout=10.0)
        assert not node.online
        with pytest.raises(OpsletError):
            await asyncio.wait_for(sleep_task.wait(), timeout=3.0)

        sess = hub._sessions["py-mqtt-node"]
        assert len(sess.pending_rpcs) == 0
        assert len(sess.stream_tasks) == 0
        assert len(sess.stream_senders) == 0
        assert len(sess.stream_receivers) == 0
        assert len(sess.staged_by_xfer) == 0
        assert len(sess.staged_by_stream) == 0
        assert len(sess.early_frames) == 0
        assert len(sess.early_events) == 0

        _assert_no_tmp_files(agent_root, local_dir)
    finally:
        if proc is not None:
            _stop_proc(proc)
        await bridge.stop()
        await hub.close()
        await broker.stop()
