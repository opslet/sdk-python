# Python SDK (`opslet-sdk`) Guide

English | [简体中文](python.zh-CN.md)

`opslet-sdk` is an `asyncio`-based Python client and Control Hub SDK. Its standalone repository is located at `https://github.com/opslet/sdk-python`.

---

## 1. Requirements & Installation

- **Python version**: `>= 3.10`
- **Required dependencies**: `httpx>=0.27.0`, `websockets>=12.0`
- **Optional dependencies**:
  - `mqtt`: `paho-mqtt>=2.0.0` (required only when using `MqttBridge`)
  - `crypto`: `cryptography>=42.0.0` (required only when enabling optional payload encryption via `encrypt=True` or `encrypt_provider`)
  - `dev`: `paho-mqtt>=2.0.0`, `cryptography>=42.0.0`, `pytest>=8.0.0`, `pytest-asyncio>=0.24.0`, `uvicorn[standard]>=0.30.0`

Install from PyPI (or from a local checkout for development):

```bash
# Base installation (direct connection + reverse HTTP/WS)
pip install opslet-sdk

# Enable MQTT bridge support
pip install "opslet-sdk[mqtt]"

# Enable optional payload encryption (ChaCha20-Poly1305 / ChaCha20)
pip install "opslet-sdk[crypto]"

# Development and testing environment from a local checkout (includes pytest, uvicorn, paho-mqtt, cryptography)
pip install -e ".[dev]"
```

Run tests:

```bash
# Runs unit tests by default; skips C agent E2E tests when OPSLET_BIN is unset
pytest tests

# Run full E2E tests (pointing to the opslet binary; optionally set OPSLET_E2E_REQUIRE=1 to enforce execution)
OPSLET_BIN=/path/to/opslet OPSLET_E2E_REQUIRE=1 pytest tests
```

---

## 2. Public Exports

The top-level package `opslet_sdk` exports the following symbols:

- **Client and tasks**: `DirectClient`, `RemoteTask`, `ExecResult`, `OutputChunk`, `OutputCallback`
- **Reverse console and bridging**: `ConsoleHub`, `NodeHandle`, `StagedFile`, `SecretProvider`, `EncryptProvider`, `NodeEventCallback`, `MqttBridge`, `create_asgi_app`
- **File transfer utilities and types**: `AtomicFileWriter`, `SlidingWindowSender`, `StreamFileReceiver`, `hash_file_streaming`, `FileSource`, `FileTarget`, `FileTransferResult`, `ProgressCallback`
- **Protocol and errors**: `Envelope`, `Frame`, `FrameDecoder`, `StreamKind`, `ErrorCode`, `OpsletError`, `ProtocolError`, `error_name`, `is_binary_frame`, `is_json_envelope`, `is_valid_id`, `is_valid_op`, `new_msg_id`
- **Protocol constants**: `PROTO_VER`, `FRAME_MAGIC`, `FRAME_HDR_SIZE`, `MAX_FRAME_PAYLOAD`, `FLAG_EOF`, `FLAG_ACK`, `FLAG_ERR`, `FLAG_MASK`

The ASGI adapter can be imported from the top-level package or its submodule:

```python
from opslet_sdk import create_asgi_app
# or: from opslet_sdk.adapters import create_asgi_app
```

Minimal runnable examples are located in `examples/direct_client.py` and `examples/console_hub.py`.

---

## 3. Direct Connection Client: `DirectClient`

Actively connects to an `opslet` agent listening in direct mode (`--listen http(s)://` or `ws(s)://`).

### 3.1 Constructor & Transport Strategy

```python
DirectClient(
    url: str,
    token: str,
    *,
    transport: Literal["auto", "http", "ws"] = "auto",
    timeout: float = 30.0,
    tls_ca: str | os.PathLike[str] | None = None,
    tls_cert: str | os.PathLike[str] | None = None,
    tls_key: str | os.PathLike[str] | None = None,
    tls_key_password: str | bytes | Callable[[], str | bytes] | None = None,
    tls_insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
    ws_ping_interval: float | None = None,
    on_disconnect: Callable[[str], Any] | None = None,
    encrypt: bool = False,
)
```

- **`url`**: Agent endpoint URL; supports `http://`, `https://`, `ws://`, and `wss://`.
- **`token`**: Node shared secret (SK, required). HTTP requests automatically perform bidirectional `OPSLET-HMAC-SHA256` signing and clock-skew self-healing; WS automatically performs the 2-step binary handshake and outer secure record-layer framing.
- **`encrypt`**: Enable optional opt-in payload encryption (default `False`). Requires `opslet-sdk[crypto]` (`cryptography>=42.0.0`); raises `OpsletError(ErrorCode.NOT_SUPPORTED)` immediately if missing. Must match the agent's `--encrypt` setting.
- **`tls_ca` / `tls_cert` / `tls_key` / `tls_key_password` / `tls_insecure` / `ssl_context`**: Custom TLS and mTLS configuration. `tls_cert` and `tls_key` must be provided as a pair; `tls_key_password` is optional (only allowed when both `tls_cert` and `tls_key` are provided), and loading an encrypted private key without `tls_key_password` fails fast with `ValueError` instead of prompting stdin. `tls_insecure=True` takes precedence over `tls_ca`: both may coexist, and when `tls_insecure=True`, server certificate and hostname verification are skipped and `tls_ca` is ignored. Flat TLS parameters only support PEM file paths and cannot be combined with `ssl_context`; for in-memory PEM data, custom SNI (`servername`), or other advanced TLS settings, construct a custom `ssl.SSLContext` and pass it via `ssl_context`.
- **`ws_ping_interval` / `on_disconnect`**: Optional WS ping keepalive interval in seconds (`None` keeps the `websockets` default, `<= 0` disables pings, `> 0` sets both ping interval and pong timeout) and unexpected WS disconnect callback (supports sync or async callables).
- **`transport`**:
  - `"auto"` (default): Uses WebSocket only for `ws://`/`wss://` URLs. For `http://`/`https://` URLs, attempts `<ws_base>/v1/ws` first (upgrade timeout `min(timeout, 10.0)` s, binary auth handshake timeout `5.0` s, single message limit `2 MiB`). Authentication failures (`4401` / handshake verification failure) raise `OpsletError(ErrorCode.UNAUTHORIZED)` directly; all other connection or handshake failures fall back to HTTP (`httpx.AsyncClient`).
  - `"ws"` / `"http"`: Forces the specified transport without fallback.
- **`active_transport` property**: Returns `"ws"` or `"http"` once connected, or `None` before connecting.
- Supports the async context manager `async with DirectClient(...) as client:`, automatically calling `connect()` on entry and `close()` on exit.

### 3.2 Quick Example

```python
import asyncio
from opslet_sdk import DirectClient

async def main() -> None:
    async with DirectClient("http://127.0.0.1:8380", token="secret") as client:
        info = await client.info()
        print("node:", info["node_id"], "transport:", client.active_transport)

        # One-shot command execution
        res = await client.exec("uname -a")
        print("exit:", res.exit_code, "stdout:", res.stdout)

        # Streaming execution and interaction
        task = await client.spawn("sh -c 'for i in 1 2 3; do echo $i; sleep 0.2; done'")
        async for chunk in task.output():
            print(f"[{chunk.stream}] {chunk.text}", end="")
        final = await task.wait()
        print("done:", final.exit_code, final.reason)

        # File upload and download
        up = await client.put_file("./local.bin", "/tmp/remote.bin", mode=0o644)
        print("uploaded:", up.size)
        down = await client.get_file("/tmp/remote.bin", "./downloaded.bin")
        print("downloaded:", down.size)

asyncio.run(main())
```

### 3.3 Core Method Signatures

| Method | Description |
| :--- | :--- |
| `await connect() -> None` | Establishes the connection and determines the active transport mode |
| `await close() -> None` | Closes the underlying HTTP / WS connection and cancels pending requests |
| `await info() -> dict[str, Any]` | Invokes `sys.info` to retrieve node metadata, capabilities, and limits |
| `await ping() -> dict[str, Any]` | Invokes `sys.ping` to check connectivity and status |
| `await reload(*, force=False, confirm_timeout_sec=60, timeout=None) -> dict[str, Any]` | Invokes `sys.reload` (`confirm_timeout_sec` in `0..3600`, `0` disables auto-rollback; also on `NodeHandle`) |
| `await confirm_reload(*, timeout=None) -> dict[str, Any]` | Invokes `sys.reload.confirm` to confirm a pending reload and cancel auto-rollback (also on `NodeHandle`) |
| `await restart(*, force=False, timeout=None) -> dict[str, Any]` | Invokes `sys.restart` to run preflight checks and restart the remote agent process (also on `NodeHandle`) |
| `await rpc(op, data=None, *, timeout=None, on_reply=None) -> dict[str, Any]` | Sends a generic control-plane RPC (signed `POST /v1/rpc` over HTTP; binary `DATA_CTRL` secure record over WS) |
| `await exec_log(task_id, *, offset=0, limit=32768) -> dict[str, Any]` | Fetches a task's combined log buffer (`GET /v1/tasks/{task_id}/log` over HTTP; `exec.log` RPC over WS) |
| `await exec(cmd=None, *, script=None, shell=None, cwd=None, env=None, stdin=None, stdin_eof=True, timeout_ms=None, on_stdout=None, on_stderr=None, capture_output=True, max_output_bytes=None) -> ExecResult` | Runs a command or script and waits for completion. Uses synchronous `exec.run` (`stream=False`) in HTTP mode when no output callbacks are passed; otherwise equivalent to `spawn(...)` + `await task.wait()` |
| `await spawn(cmd=None, *, script=None, shell=None, cwd=None, env=None, stdin=None, stdin_eof=False, timeout_ms=None, on_stdout=None, on_stderr=None, capture_output=True, max_output_bytes=None) -> RemoteTask` | Starts a streaming task (`stream=True`). Receives binary `STDOUT`/`STDERR` frames over WS; polls `GET /v1/tasks/{task_id}/log` every `50ms` over HTTP (polled output is merged under `"stdout"`). Use `capture_output` / `max_output_bytes` to bound in-memory buffering (when disabling capture, pair with `on_stdout`/`on_stderr` callbacks so early frames are not missed before `task.output()`) |
| `await put_file(local_src, remote_path, *, mode=None, overwrite=True, chunk_size=65536, segment_size=None, window=16, resume_id=None, timeout=None, timeout_ms=None, on_progress=None) -> FileTransferResult` | Uploads a file with per-segment SHA-256 checksums and resumable transfer support. Prefer `timeout` in seconds (`timeout_ms` in milliseconds is also accepted); default idle/ACK timeout is `max(timeout, 30.0)` s |
| `await get_file(remote_path, local_dst, *, chunk_size=65536, segment_size=4194304, window=16, timeout=None, timeout_ms=None, on_progress=None, byte_range=None) -> FileTransferResult` | Downloads a file and verifies length and per-segment SHA-256. Prefer `timeout` in seconds (`timeout_ms` in milliseconds is also accepted). HTTP uses streaming `GET /v1/file` and supports `byte_range` (`"bytes=0-1023"` or `(start, end)` tuple; passing `byte_range` in WS mode raises `NOT_SUPPORTED`); WS uses `file.get.init` + `FILE_CHUNK`/`FILE_ACK` |

---

## 4. Streaming Task Handle: `RemoteTask`

Both `DirectClient.spawn()` and `NodeHandle.spawn()` return a `RemoteTask`, exposing `task_id: str` and `stream_id: int`:

- `async for chunk in task.output():`: Asynchronously iterates `OutputChunk(stream="stdout"|"stderr", data=bytes)`, with readonly property `chunk.text` (UTF-8 decoded with `errors="replace"`).
- `await task.write_stdin(data: str | bytes | bytearray = "", eof: bool = False) -> None`: Writes to standard input. Strings and valid UTF-8 bytes are sent via `exec.stdin` RPC; non-UTF-8 raw bytes fall back to binary `StreamKind.STDIN` frames (passing non-UTF-8 bytes in HTTP-only mode raises `OpsletError(ErrorCode.BAD_REQUEST)`).
- `await task.kill() -> dict[str, Any]`: Sends `exec.kill` for remote process-tree termination.
- `await task.status() -> dict[str, Any]`: Sends `exec.status` to query task status.
- `await task.log(*, offset: int = 0, limit: int = 32768) -> dict[str, Any]`: Sends `exec.log` to fetch a window of the combined log buffer.
- `await task.wait(*, timeout: float | None = None) -> ExecResult`: Waits for the `exec.exit` event and stream EOF, returning `ExecResult(task_id, exit_code, reason, stdout, stderr, truncated, duration_ms)` (result is cached and safe to call repeatedly).

---

## 5. Control Hub (SDK): `ConsoleHub` & `NodeHandle`

Centrally manages agents connecting back to the console (reverse HTTP, reverse WebSocket, and MQTT).

### 5.1 Constructor & Authentication

```python
ConsoleHub(
    token: str | None = None,
    *,
    secret_provider: SecretProvider | None = None,
    encrypt: bool = False,
    encrypt_provider: EncryptProvider | None = None,
    poll_interval_ms: int = 5000,
    long_poll_ms: int = 0,
    rpc_timeout: float = 30.0,
    xfer_timeout: float = 30.0,
    http_offline_timeout: float | None = None,
    offline_session_ttl: float = 0.0,
    max_sessions: int = 0,
)
```

- **`token` / `secret_provider`**:
  - HTTP endpoints (`/poll`, `/reply`, `/frames`, `/file/{xfer_id}`) use bidirectional `OPSLET-HMAC-SHA256` request/response verification and a bounded nonce cache; WS (`/ws`) and MQTT use the 2-step binary handshake and outer secure record layer.
  - When `secret_provider(node_id: str) -> str | None | Awaitable[str | None]` is provided, the shared secret is resolved dynamically per `node_id` (returning `None` or an empty string rejects the node).
  - Otherwise, if `token` is non-empty, all nodes share that secret; if neither is configured, the constructor immediately raises `OpsletError(ErrorCode.BAD_REQUEST)`.
- **`encrypt` / `encrypt_provider`**: Optional payload encryption policy (default `False`). `encrypt_provider(node_id: str) -> bool | Awaitable[bool]` resolves encryption per node (takes precedence over `encrypt`, fail-closed on error or non-boolean return). Enabling encryption requires `opslet-sdk[crypto]`.
- **`poll_interval_ms`**: Suggested polling interval returned to agents in reverse HTTP responses (minimum `100ms`).
- **`long_poll_ms`**: Reverse HTTP long-poll wait window, range `0..25000ms` (`0` returns immediately).
- **`rpc_timeout` / `xfer_timeout`**: Default control RPC and file transfer idle/ACK timeouts in seconds.
- **`http_offline_timeout`**: Reverse HTTP heartbeat offline timeout threshold in seconds; defaults to `max(poll_interval_ms * 3, long_poll_ms + poll_interval_ms * 2) / 1000`; set to `0` to disable automatic timeout offline detection.
- **`offline_session_ttl` / `max_sessions`**: Auto-eviction TTL for offline sessions in seconds (default `0`, disabled) and maximum tracked session count (default `0`, unlimited; evicts the oldest offline session first when full).

### 5.2 Node Management & Lifecycle

- `hub.on_node_online(cb) -> Callable[[], None]` / `hub.off_node_online(cb)` and `hub.on_node_offline(cb) -> Callable[[], None]` / `hub.off_node_offline(cb)`: Register sync or async node online/offline callbacks (receiving `NodeHandle`); registration calls return an unsubscribe callable.
- `hub.list_nodes() -> list[NodeHandle]`: Returns all known sessions (including offline nodes; filter with `node.online` for active ones).
- `hub.get_node(node_id: str) -> NodeHandle`: Looks up a node handle by `node_id`; raises `OpsletError(ErrorCode.NOT_FOUND)` if missing.
- `await hub.remove_node(node_id: str) -> bool`: Removes the specified node session and aborts its pending operations.
- `hub.prune_offline_sessions() -> list[str]`: Manually evicts offline nodes exceeding `offline_session_ttl`.
- `await hub.wait_for_node(node_id: str | None = None, *, timeout: float = 10.0) -> NodeHandle`: Waits for a specific node or any node to come online; raises `OpsletError(ErrorCode.TIMEOUT)` on timeout, and waiters receive `OpsletError(ErrorCode.INTERNAL_ERROR)` if `hub.close()` is called.
- `await hub.close() -> None`: Terminates all long polls, fails in-flight RPCs/tasks/file transfers, and clears sessions. Supports `async with ConsoleHub(...) as hub:`, automatically calling `close()` on exit.

> **Offline detection by transport**:
> - **Reverse WS**: Marks the node offline immediately on disconnect, aborts unfinished operations for that node, and fires `on_node_offline`.
> - **MQTT**: Receiving an unsigned `{prefix}/{node_id}/status` with `online == false` triggers a rate-limited signed `sys.ping` probe; the node is marked offline only if the probe fails or the broker disconnects.
> - **Reverse HTTP**: A built-in background heartbeat sweeper automatically detects nodes that exceed `http_offline_timeout` without polling and with no active long poll, marking them offline (firing `on_node_offline`). You can also call `await hub.check_http_timeouts()` manually; polling or replying updates `last_seen_ms` and restores the node online.

### 5.3 `NodeHandle` Interface

Properties: `node_id: str`, `transport_type: Literal["http", "ws", "mqtt"]`, `online: bool`, `last_seen_ms: int`, `metadata: dict[str, Any]` (shallow copy).

Methods mirror `DirectClient`: `rpc`, `info`, `ping`, `reload`, `confirm_reload`, `restart`, `exec_log`, `exec`, `spawn`, `put_file`, `get_file`:

- `exec(...)` on `ConsoleHub` always uses `spawn(...)` + `wait()` (streaming execution).
- Over reverse HTTP, `put_file` records the local file size and `mtime` (streams or async iterables are staged into a temporary file automatically), notifies the agent via `file.put.init`, stages the file so the agent can pull and verify segments via `GET {prefix}/file/{xfer_id}` (supporting `Range`), and awaits the `file.done` event.
- Over reverse HTTP, the per-node pending outbound control queue is capped at `256` items; exceeding it raises `OpsletError(ErrorCode.BUSY)`.

---

## 6. ASGI Adapter: `create_asgi_app`

Exposes `ConsoleHub` as a standard ASGI 3.0 application accepting both reverse HTTP and reverse WebSocket agents.

```python
from opslet_sdk.adapters import create_asgi_app

app = create_asgi_app(
    hub,
    prefix="/v1/agent",
    max_ctrl_body_bytes=2 * 1024 * 1024,
    max_frames_body_bytes=8 * 1024 * 1024,
    max_ws_message_bytes=2 * 1024 * 1024,
)
```

- **Mounted routes**:
  - `POST {prefix}/poll`
  - `POST {prefix}/reply`
  - `POST {prefix}/frames`
  - `GET {prefix}/file/{xfer_id}` (64 KiB chunked streaming, supports `Range` resumable requests and per-`node_id` isolation checks)
  - `WS {prefix}/ws` (close codes: `4401` on auth failure, `4404` on path mismatch, `1009` on oversized message)
- **Lifespan**: Handles ASGI `lifespan` automatically and calls `await hub.close()` during `lifespan.shutdown`.

### Integration with uvicorn / FastAPI

```python
# Option 1: Standalone execution (routes under /v1/agent/*)
import uvicorn
from opslet_sdk import ConsoleHub
from opslet_sdk.adapters import create_asgi_app

hub = ConsoleHub(token="secret", long_poll_ms=10000)
asgi_app = create_asgi_app(hub)
# uvicorn.run(asgi_app, host="0.0.0.0", port=8443)
```

```python
# Option 2: Mount onto FastAPI / Starlette (note: Starlette sets root_path, so pass prefix="")
from fastapi import FastAPI
from opslet_sdk import ConsoleHub
from opslet_sdk.adapters import create_asgi_app

app = FastAPI()
hub = ConsoleHub(token="secret")
app.mount("/v1/agent", create_asgi_app(hub, prefix=""))
```

---

## 7. MQTT Bridge: `MqttBridge`

Requires `opslet-sdk[mqtt]` (`paho-mqtt>=2.0.0`).

```python
MqttBridge(
    hub: ConsoleHub,
    broker_url: str,
    *,
    prefix: str = "opslet",            # 1..127 visible ASCII; no leading/trailing /, //, +, #
    controller_id: str | None = None,  # Optional; defaults to "c-" + 24 lowercase hex chars; must match ^[A-Za-z0-9._-]{1,64}$
    username: str | None = None,
    password: str | None = None,
    client_id: str | None = None,      # Default: "opslet-hub-<8 random hex chars>"
    qos: int = 1,                      # 0 or 1 only (any non-zero value is normalized to 1)
    keepalive: int = 30,
    tls_ca: str | os.PathLike[str] | None = None,
    tls_cert: str | os.PathLike[str] | None = None,
    tls_key: str | os.PathLike[str] | None = None,
    tls_key_password: str | bytes | Callable[[], str | bytes] | None = None,
    tls_insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
)
```

- **Broker URL**: Supports `mqtt://` / `ws://` and `mqtts://` / `ssl://` / `tls://` / `tcps://` / `wss://` (enables `ssl.CERT_REQUIRED` certificate verification by default when no custom TLS options are provided; uses a custom `SSLContext` when `tls_ca`/`tls_cert`/`tls_key`/`tls_key_password`/`tls_insecure` or `ssl_context` is supplied, following the same file-path, precedence, and `ssl_context` rules as `DirectClient`). Fixed to MQTT v3.1.1 (`clean_session=True`).
- **Subscriptions & publishing**: Subscribes to `{prefix}/+/status`, `{prefix}/+/c/{controller_id}/ctrl/up`, and `{prefix}/+/c/{controller_id}/stream/up` (`QoS 1`, verifying `SUBACK` has no `0x80` rejection codes); publishes downlink traffic to `{prefix}/{node_id}/c/{controller_id}/ctrl/down` and `stream/down`. Control and status messages are capped at `2 MiB`.
- **Multi-controller & handshake**: Exposes readonly `bridge.controller_id`. Multiple `MqttBridge` instances can share the same broker and operate on the same node concurrently (using distinct `controller_id` values). Handshake is controller-initiated: `AUTH_INIT` (carries target `node_id`, retried every `1.5s`, total timeout `5s`) -> `AUTH_RESP` -> internal `sys.info` (`seq=1`) to promote the session; `channel_id = mqtt:{prefix}/{node_id}/c/{controller_id}`, with AAD bound to the exact topic.
- **Self-healing & liveness probing**: Upon receiving `AUTH_RESET`, verifies it via `SecSession.verify_reset`, calls `ConsoleHub.reset_mqtt_node_session(node_id)` to fail pending calls on the stale session (without triggering offline), and re-handshakes online. `status` is treated purely as a non-authoritative signal; both `online:true` and `online:false` trigger rate-limited (`>=3s`) signed `sys.ping` probes (`5s` timeout).
- **Lifecycle**: Call `await bridge.start(connect_timeout=10.0)` / `await bridge.stop()`, or use `async with MqttBridge(...) as bridge:`.

```python
import asyncio
from opslet_sdk import ConsoleHub, MqttBridge

async def main() -> None:
    hub = ConsoleHub(token="secret")
    async with MqttBridge(hub, "mqtt://127.0.0.1:1883", prefix="opslet"):
        node = await hub.wait_for_node(timeout=30.0)
        res = await node.exec("uptime")
        print(node.node_id, res.stdout)
    await hub.close()

asyncio.run(main())
```

---

## 8. File Transfer & Error Handling

- **`FileSource`**: Accepts a local file path (`str | PathLike`), `bytes`/`bytearray`, binary file object (`BinaryIO`), or async byte stream (`AsyncIterable[bytes]`).
- **`FileTarget`**: Accepts a local file path (`str | PathLike`) or writable binary stream (`BinaryIO`). For path targets, the SDK streams into an exclusive temporary file in the same directory (mode `0o600`), verifies per-segment SHA-256 and total size, and performs an atomic write via `os.replace()`, cleaning up the temporary file on failure. Streaming `get_file` defaults to deferred open mode (`AtomicFileWriter.deferred`), avoiding parent-directory and `.tmp` creation until the first frame arrives or an empty file passes verification.
- **Progress callback**: `on_progress(transferred_bytes: int, total_bytes: int | None)`, accepting sync or async callables.
- **Transfer result**: `FileTransferResult` provides `size`, `xfer_id`, and `resume_id`; `sha256` defaults to an empty string (transfers verify SHA-256 independently per logical segment) and is retained only for field compatibility.
- **Exceptions & diagnostic logging**:
  - `OpsletError`: Base class for all protocol, remote, authentication, and timeout errors, exposing `.code` (`int`), `.msg` (`str`), `.op` (`str | None`), and `.name` (symbolic name for `ErrorCode`).
  - `ProtocolError(OpsletError)`: Wire-protocol parsing or validation error (default code `ErrorCode.BAD_REQUEST = 4000`).
  - Includes a PEP 561 `py.typed` marker and emits protocol and transfer diagnostic logs via the standard library `logging` module under the `opslet_sdk.*` logger namespace.

For error code definitions and protocol details, see `docs/reference/api.md` and `docs/reference/protocol.md` in the main `opslet` repository.
