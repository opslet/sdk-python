<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">opslet-sdk</h1>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

`opslet` 官方 Python `asyncio` 客户端与中央控制台 SDK，统一封装线协议编解码、正向直连客户端（`DirectClient`）、反向控制台（`ConsoleHub`）、ASGI 3.0 适配器与 MQTT 桥接器。

## 核心特性

- **支持三种接入方式**：
  - `DirectClient`：主动连接正向监听（`--listen http(s)://` / `ws(s)://`）的受控端（默认 `auto` 优先 WebSocket，非鉴权错误自动降级 HTTP）。
  - `ConsoleHub` + `create_asgi_app`：承接 `--console http(s)://` / `ws(s)://` 反向回连节点，可直接交由 `uvicorn` 运行或挂载至 FastAPI / Starlette。
  - `ConsoleHub` + `MqttBridge`：通过 MQTT Broker 管控接入 `--mqtt` 的受控端；支持多实例并发挂载同一 Broker，每实例以独立 `controller_id`（`c/<ctrl_id>` Topic 隔离）运行。
- **统一的控制面与文件传输 API**：正向、反向与 MQTT 链路均提供一致的 `info` / `ping` / `rpc` / `exec` / `spawn` / `exec_log` / `put_file` / `get_file` 接口。
- **内建安全与可靠传输**：自动处理 HTTP 双向 `OPSLET-HMAC-SHA256` 签名与时钟校准、WS / MQTT 二进制握手与安全记录层，支持自定义 TLS / mTLS、流式 SHA-256 校验与原子落盘。
- **异步资源管理**：`DirectClient`、`ConsoleHub` 与 `MqttBridge` 均支持 `async with` 上下文管理与完整类型标注。

## 环境要求

- **opslet 协议**：线协议 v1（`PROTO_VER = 1`，基础明文能力兼容 `opslet >= 0.1.0`，可选端到端载荷加密需要 `opslet >= 0.4.0` 并安装 `opslet-sdk[crypto]`，`reload`、`confirm_reload` 与 `restart` 需要 `opslet >= 0.5.0`）
- **Python**：`>= 3.10`
- **必选依赖**：`httpx>=0.27.0`、`websockets>=12.0`
- **可选依赖**：
  - `crypto`：`cryptography>=42.0.0`（仅启用可选载荷加密时需要）
  - `mqtt`：`paho-mqtt>=2.0.0`（仅使用 `MqttBridge` 时需要）
  - `dev`：`cryptography`、`paho-mqtt`、`pytest`、`pytest-asyncio`、`uvicorn[standard]`

## 安装

```bash
# 基础安装（正向直连 + 反向 HTTP/WS）
pip install opslet-sdk

# 启用可选端到端载荷加密支持
pip install "opslet-sdk[crypto]"

# 启用 MQTT 桥接支持
pip install "opslet-sdk[mqtt]"

# 开发与测试环境（从本地仓库源码安装）
pip install -e ".[dev]"
```

## 快速上手

### 正向直连（`DirectClient`）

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

### 反向控制台（`ConsoleHub` + `create_asgi_app`）

需先安装 ASGI 服务器（如 `pip install uvicorn`）：

```python
import uvicorn
from opslet_sdk import ConsoleHub, create_asgi_app

hub = ConsoleHub(token="secret", long_poll_ms=10000)
app = create_asgi_app(hub)

# 启动后等待受控端回连（如：opslet --console ws://127.0.0.1:8443/v1/agent/ws --token secret）
uvicorn.run(app, host="127.0.0.1", port=8443)
```

### MQTT 接入（`ConsoleHub` + `MqttBridge`）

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

仓库自带可运行最小示例：

```bash
OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret python examples/direct_client.py
OPSLET_TOKEN=secret python examples/console_hub.py
```

## 运行测试

```bash
# 运行单元与弹性测试（零外部基础设施依赖）
pytest tests
```

对接真实 `opslet`、Nginx 与 Mosquitto 容器的端到端互通测试位于 [`docker-integration`](https://github.com/opslet/docker-integration) 仓库。

## 目录结构

```text
.
├── opslet_sdk/
│   ├── __init__.py       # 顶层公开导出
│   ├── client.py             # DirectClient
│   ├── _task.py              # RemoteTask 与执行选项工具
│   ├── _http_transport.py    # 正向 HTTP 签名、分段上传与 Range 下载
│   ├── console.py            # ConsoleHub 与 NodeHandle
│   ├── adapters/asgi.py      # ASGI 3.0 服务端适配器
│   ├── mqtt_bridge.py        # MQTT 桥接器
│   ├── protocol.py / sec.py  # 线协议编解码与安全层
│   ├── py.typed              # PEP 561 类型标注标记
│   └── _mux.py / xfer.py / _tls.py
├── examples/             # 最小可运行示例脚本
├── tests/                # 协议、安全与弹性单元测试
├── docs/                 # 详细使用文档
├── pyproject.toml
├── LICENSE
├── NOTICE
└── SECURITY.md
```

## 详细文档

完整 API 签名、流式任务交互、FastAPI / Starlette 集成、MQTT 桥接、TLS / mTLS 与异常处理说明见 [docs/python.zh-CN.md](docs/python.zh-CN.md)。

## 许可证与安全

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`，详见 [NOTICE](NOTICE)。
- 本项目遵循 `Apache-2.0` 开源许可证，详见 [LICENSE](LICENSE)。
- 如发现安全漏洞，请勿通过公开 Issue 披露，请按 [SECURITY.md](SECURITY.md) 指引私密报告。
