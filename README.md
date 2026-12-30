<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">opslet-sdk</h1>

<p align="center">English | <a href="https://github.com/opslet/sdk-python/blob/HEAD/README.zh-CN.md">简体中文</a></p>

Official Python `asyncio` client and Control Hub SDK for `opslet`, encapsulating wire-protocol codecs, direct connection client (`DirectClient`), reverse console (`ConsoleHub`), ASGI 3.0 adapter, and MQTT bridge.

## Key Features

- **Three connection modes**:
  - `DirectClient`: Actively connects to an `opslet` agent listening in direct mode (`--listen http(s)://` / `ws(s)://`). Defaults to `auto`, attempting WebSocket first and falling back to HTTP on non-authentication errors.
  - `ConsoleHub` + `create_asgi_app`: Accepts reverse console connections from `--console http(s)://` / `ws(s)://` managed nodes; runs directly under `uvicorn` or mounts into FastAPI / Starlette.
  - `ConsoleHub` + `MqttBridge`: Manages `--mqtt` agents through an MQTT broker; multiple instances can attach concurrently to the same broker, each isolated by an independent `controller_id` (`c/<ctrl_id>` topic namespace).
- **Unified control-plane and file-transfer API**: Direct, reverse console, and MQTT connections expose the same `info` / `ping` / `rpc` / `exec` / `spawn` / `exec_log` / `put_file` / `get_file` interface.
- **Built-in security and reliable transfer**: Automatically handles bidirectional HTTP `OPSLET-HMAC-SHA256` signing and clock-skew calibration, WS / MQTT binary handshake and secure record layer, custom TLS / mTLS, streaming SHA-256 verification, and atomic write.
- **Async resource management**: `DirectClient`, `ConsoleHub`, and `MqttBridge` all support `async with` context management and full type annotations.

## Requirements

- **opslet protocol**: wire protocol v1 (`PROTO_VER = 1`, compatible with `opslet >= 0.1.0`; optional end-to-end payload encryption requires `opslet >= 0.4.0` and `opslet-sdk[crypto]`; `reload`, `confirm_reload`, and `restart` require `opslet >= 0.5.0`)
- **Python**: `>= 3.10`
- **Required dependencies**: `httpx>=0.27.0`, `websockets>=12.0`
- **Optional dependencies**:
  - `crypto`: `cryptography>=42.0.0` (required only when enabling optional payload encryption)
  - `mqtt`: `paho-mqtt>=2.0.0` (required only when using `MqttBridge`)
  - `dev`: `cryptography`, `paho-mqtt`, `pytest`, `pytest-asyncio`, `uvicorn[standard]`

## Installation

```bash
# Base installation (direct connection + reverse HTTP/WS)
pip install opslet-sdk

# Enable optional end-to-end payload encryption
pip install "opslet-sdk[crypto]"

# Enable MQTT bridge support
pip install "opslet-sdk[mqtt]"

# Development and testing environment (from a local checkout)
pip install -e ".[dev]"
```

## Quick Start

### Direct Connection (`DirectClient`)

```python
import asyncio
from opslet_sdk import DirectClient


async def main() -> None:
    async with DirectClient("http://127.0.0.1:8380", token="secret") as client:
        info = await client.info()
        print("node:", info["node_id"], "transport:", client.active_transport)

        res = await client.exec("uname -a")
        print("exit:", res.exit_code, "stdout:", res.stdout)

        await client.put_file("./local.bin", "/tmp/remote.bin", mode=0o644)
        await client.get_file("/tmp/remote.bin", "./downloaded.bin")


asyncio.run(main())
```

### Reverse Console Connection (`ConsoleHub` + `create_asgi_app`)

Requires an ASGI server (such as `pip install uvicorn`):

```python
import uvicorn
from opslet_sdk import ConsoleHub, create_asgi_app

hub = ConsoleHub(token="secret", long_poll_ms=10000)
app = create_asgi_app(hub)

# Wait for managed nodes to connect back (e.g., opslet --console ws://127.0.0.1:8443/v1/agent/ws --token secret)
uvicorn.run(app, host="127.0.0.1", port=8443)
```

### MQTT Connection (`ConsoleHub` + `MqttBridge`)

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

Minimal runnable examples included in the repository:

```bash
OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret python examples/direct_client.py
OPSLET_TOKEN=secret python examples/console_hub.py
```

## Running Tests

```bash
# Run unit and resilience tests (zero external infrastructure required)
pytest tests
```

End-to-end interoperability tests against real `opslet`, Nginx, and Mosquitto containers live in the [`docker-integration`](https://github.com/opslet/docker-integration) repository.

## Directory Structure

```text
.
├── opslet_sdk/
│   ├── __init__.py       # Top-level public exports
│   ├── client.py             # DirectClient
│   ├── _task.py              # RemoteTask and execution option helpers
│   ├── _http_transport.py    # Direct HTTP signing, segmented upload, and Range download
│   ├── console.py            # ConsoleHub and NodeHandle
│   ├── adapters/asgi.py      # ASGI 3.0 server adapter
│   ├── mqtt_bridge.py        # MQTT bridge
│   ├── protocol.py / sec.py  # Wire-protocol codecs and security layer
│   ├── py.typed              # PEP 561 typing marker
│   └── _mux.py / xfer.py / _tls.py
├── examples/             # Minimal runnable example scripts
├── tests/                # Protocol, security, and resilience unit tests
├── docs/                 # Detailed documentation
├── pyproject.toml
├── LICENSE
├── NOTICE
└── SECURITY.md
```

## Detailed Documentation

For full API signatures, streaming task interaction, FastAPI / Starlette integration, MQTT bridging, TLS / mTLS, and exception handling, see [docs/python.md](https://github.com/opslet/sdk-python/blob/HEAD/docs/python.md).

## License & Security

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`; see [NOTICE](https://github.com/opslet/sdk-python/blob/HEAD/NOTICE).
- This project is licensed under `Apache-2.0`; see [LICENSE](https://github.com/opslet/sdk-python/blob/HEAD/LICENSE).
- Do not disclose security vulnerabilities via public issues; follow [SECURITY.md](https://github.com/opslet/sdk-python/blob/HEAD/SECURITY.md) for private reporting.
