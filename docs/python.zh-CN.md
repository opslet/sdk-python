# Python SDK（`opslet-sdk`）使用文档

[English](python.md) | 简体中文

`opslet-sdk` 是基于 `asyncio` 的 Python 控制端与中央控制台 SDK，独立仓库位于 `https://github.com/opslet/sdk-python`。

---

## 1. 环境要求与安装

- **Python 版本**：`>= 3.10`
- **必选依赖**：`httpx>=0.27.0`、`websockets>=12.0`
- **可选依赖**：
  - `mqtt`：`paho-mqtt>=2.0.0`（仅使用 `MqttBridge` 时需要）
  - `crypto`：`cryptography>=42.0.0`（仅启用可选载荷加密 `encrypt=True` 或 `encrypt_provider` 时需要）
  - `dev`：`paho-mqtt>=2.0.0`、`cryptography>=42.0.0`、`pytest>=8.0.0`、`pytest-asyncio>=0.24.0`、`uvicorn[standard]>=0.30.0`

从 PyPI 安装（开发调试时可从本地仓库源码安装）：

```bash
# 基础安装（正向直连 + 反向 HTTP/WS）
pip install opslet-sdk

# 启用 MQTT 桥接支持
pip install "opslet-sdk[mqtt]"

# 启用可选载荷加密（ChaCha20-Poly1305 / ChaCha20）
pip install "opslet-sdk[crypto]"

# 从本地仓库安装开发与测试环境（含 pytest、uvicorn、paho-mqtt、cryptography）
pip install -e ".[dev]"
```

运行测试：

```bash
# 默认运行单元测试；未设置 OPSLET_BIN 时自动跳过 C 端 E2E 测试
pytest tests

# 运行完整 E2E 测试（指向 opslet 二进制文件，可选加 OPSLET_E2E_REQUIRE=1 强制校验）
OPSLET_BIN=/path/to/opslet OPSLET_E2E_REQUIRE=1 pytest tests
```

---

## 2. 公开导出

顶层包 `opslet_sdk` 导出以下符号：

- **客户端与任务**：`DirectClient`、`RemoteTask`、`ExecResult`、`OutputChunk`、`OutputCallback`
- **反向控制台与桥接**：`ConsoleHub`、`NodeHandle`、`StagedFile`、`SecretProvider`、`EncryptProvider`、`NodeEventCallback`、`MqttBridge`、`create_asgi_app`
- **文件传输工具与类型**：`AtomicFileWriter`、`SlidingWindowSender`、`StreamFileReceiver`、`hash_file_streaming`、`FileSource`、`FileTarget`、`FileTransferResult`、`ProgressCallback`
- **协议与错误**：`Envelope`、`Frame`、`FrameDecoder`、`StreamKind`、`ErrorCode`、`OpsletError`、`ProtocolError`、`error_name`、`is_binary_frame`、`is_json_envelope`、`is_valid_id`、`is_valid_op`、`new_msg_id`
- **协议常量**：`PROTO_VER`、`FRAME_MAGIC`、`FRAME_HDR_SIZE`、`MAX_FRAME_PAYLOAD`、`FLAG_EOF`、`FLAG_ACK`、`FLAG_ERR`、`FLAG_MASK`

ASGI 适配器可直接从顶层或子模块导入：

```python
from opslet_sdk import create_asgi_app
# 或 from opslet_sdk.adapters import create_asgi_app
```

仓库内置最小可运行示例位于 `examples/direct_client.py` 与 `examples/console_hub.py`。

---

## 3. 正向直连客户端：`DirectClient`

用于主动连接启用正向监听（`--listen http(s)://` 或 `ws(s)://`）的 `opslet` 受控端。

### 3.1 构造与传输策略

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

- **`url`**：受控端地址，支持 `http://`、`https://`、`ws://`、`wss://`。
- **`token`**：节点共享密钥（SK，必填）；HTTP 请求自动执行 `OPSLET-HMAC-SHA256` 双向签名与时钟偏差自愈，WS 自动执行二进制 2 步握手与外层安全记录层封装。
- **`encrypt`**：是否启用可选载荷加密（默认 `False`）。启用时依赖 `opslet-sdk[crypto]`（`cryptography>=42.0.0`），缺失时立即抛出 `OpsletError(ErrorCode.NOT_SUPPORTED)`；需与受控端 `--encrypt` 保持一致。
- **`tls_ca` / `tls_cert` / `tls_key` / `tls_key_password` / `tls_insecure` / `ssl_context`**：自定义 TLS 与 mTLS 配置。`tls_cert` 与 `tls_key` 须成对提供；`tls_key_password` 为可选私钥口令（仅在同时提供 `tls_cert` 与 `tls_key` 时允许传入），未提供口令而加载加密私钥时会直接抛出 `ValueError` 而非阻塞等待标准输入。`tls_insecure=True` 优先级高于 `tls_ca`：两者允许共存，启用 `tls_insecure=True` 时将跳过服务端证书与主机名校验并忽略 `tls_ca`。上述扁平 TLS 参数仅支持证书/私钥文件路径且不可与 `ssl_context` 混用；如需使用内存 PEM 内容、自定义 SNI（`servername`）或其他高级 TLS 配置，请构造自定义 `ssl.SSLContext` 并通过 `ssl_context` 参数传入。
- **`ws_ping_interval` / `on_disconnect`**：可选 WS ping 保活间隔（秒；`None` 保持 `websockets` 默认行为，`<= 0` 关闭，`> 0` 同时作为 ping 间隔与 pong 超时）与 WS 意外断开回调（支持同步/异步函数）。
- **`transport`**：
  - `"auto"`（默认）：若 URL 为 `ws://`/`wss://` 则仅走 WebSocket；若为 `http://`/`https://`，先尝试连接 `<ws_base>/v1/ws`（升级超时 `min(timeout, 10.0)` 秒、二进制鉴权握手超时 `5.0` 秒，单消息上限 `2 MiB`），鉴权失败（`4401` / 握手校验失败）直接抛出 `OpsletError(ErrorCode.UNAUTHORIZED)`，其他连接/握手失败则降级为 HTTP（`httpx.AsyncClient`）。
  - `"ws"` / `"http"`：强制使用指定传输，不回退。
- **`active_transport` 属性**：连接建立后返回 `"ws"` 或 `"http"`，未连接时为 `None`。
- 支持异步上下文管理器 `async with DirectClient(...) as client:`，进入时自动调用 `connect()`，退出时自动 `close()`。

### 3.2 快速示例

```python
import asyncio
from opslet_sdk import DirectClient

async def main() -> None:
    async with DirectClient("http://127.0.0.1:8380", token="secret") as client:
        info = await client.info()
        print("node:", info["node_id"], "transport:", client.active_transport)

        # 一次性执行命令
        res = await client.exec("uname -a")
        print("exit:", res.exit_code, "stdout:", res.stdout)

        # 流式执行与交互
        task = await client.spawn("sh -c 'for i in 1 2 3; do echo $i; sleep 0.2; done'")
        async for chunk in task.output():
            print(f"[{chunk.stream}] {chunk.text}", end="")
        final = await task.wait()
        print("done:", final.exit_code, final.reason)

        # 文件上传与下载
        up = await client.put_file("./local.bin", "/tmp/remote.bin", mode=0o644)
        print("uploaded:", up.size)
        down = await client.get_file("/tmp/remote.bin", "./downloaded.bin")
        print("downloaded:", down.size)

asyncio.run(main())
```

### 3.3 核心方法签名

| 方法 | 说明 |
| :--- | :--- |
| `await connect() -> None` | 建立连接并确定实际传输模式 |
| `await close() -> None` | 关闭底层 HTTP / WS 连接并取消挂起请求 |
| `await info() -> dict[str, Any]` | 调用 `sys.info` 获取节点信息、能力与限额 |
| `await ping() -> dict[str, Any]` | 调用 `sys.ping` 检测连通性与状态 |
| `await reload(*, force=False, confirm_timeout_sec=60, timeout=None) -> dict[str, Any]` | 调用 `sys.reload`（`confirm_timeout_sec` 范围 `0..3600`，`0` 关闭自动回滚；`NodeHandle` 同名支持） |
| `await confirm_reload(*, timeout=None) -> dict[str, Any]` | 调用 `sys.reload.confirm` 显式确认待确认重载并取消回滚（`NodeHandle` 同名支持） |
| `await restart(*, force=False, timeout=None) -> dict[str, Any]` | 调用 `sys.restart` 在预检通过后远程重启受控端进程（`NodeHandle` 同名支持） |
| `await rpc(op, data=None, *, timeout=None, on_reply=None) -> dict[str, Any]` | 发送通用控制面 RPC（HTTP 走签名 `POST /v1/rpc`，WS 走 Binary `DATA_CTRL` 安全记录） |
| `await exec_log(task_id, *, offset=0, limit=32768) -> dict[str, Any]` | 拉取任务合并日志缓冲（HTTP 走 `GET /v1/tasks/{task_id}/log`，WS 走 `exec.log` RPC） |
| `await exec(cmd=None, *, script=None, shell=None, cwd=None, env=None, stdin=None, stdin_eof=True, timeout_ms=None, on_stdout=None, on_stderr=None, capture_output=True, max_output_bytes=None) -> ExecResult` | 执行命令或脚本并等待结束。在 HTTP 模式且未传输出回调时走同步 `exec.run`（`stream=False`）；否则等价于 `spawn(...)` + `await task.wait()` |
| `await spawn(cmd=None, *, script=None, shell=None, cwd=None, env=None, stdin=None, stdin_eof=False, timeout_ms=None, on_stdout=None, on_stderr=None, capture_output=True, max_output_bytes=None) -> RemoteTask` | 异步启动流式任务（`stream=True`）。WS 模式接收二进制 `STDOUT`/`STDERR` 帧；HTTP 模式以 `50ms` 轮询 `GET /v1/tasks/{task_id}/log`（轮询输出合并为 `"stdout"`）；可通过 `capture_output` / `max_output_bytes` 限制内存缓存（禁用捕获时建议配合 `on_stdout`/`on_stderr` 回调，避免早期帧未回放给 `task.output()`） |
| `await put_file(local_src, remote_path, *, mode=None, overwrite=True, chunk_size=65536, segment_size=None, window=16, resume_id=None, timeout=None, timeout_ms=None, on_progress=None) -> FileTransferResult` | 上传文件，按段计算 SHA-256 并支持断点续传。推荐使用 `timeout`（秒，兼容 `timeout_ms` 毫秒），默认空闲/ACK 超时 `max(timeout, 30.0)` 秒 |
| `await get_file(remote_path, local_dst, *, chunk_size=65536, segment_size=4194304, window=16, timeout=None, timeout_ms=None, on_progress=None, byte_range=None) -> FileTransferResult` | 下载文件并按段校验长度与 SHA-256。推荐使用 `timeout`（秒，兼容 `timeout_ms` 毫秒）。HTTP 走流式 `GET /v1/file`，支持 `byte_range`（`"bytes=0-1023"` 或 `(start, end)` 元组，WS 模式传 `byte_range` 抛 `NOT_SUPPORTED`）；WS 走 `file.get.init` + `FILE_CHUNK`/`FILE_ACK` |

---

## 4. 流式任务句柄：`RemoteTask`

`DirectClient.spawn()` 与 `NodeHandle.spawn()` 均返回 `RemoteTask`，包含属性 `task_id: str` 和 `stream_id: int`：

- `async for chunk in task.output():`：异步迭代输出 `OutputChunk(stream="stdout"|"stderr", data=bytes)`，提供只读属性 `chunk.text`（UTF-8 解码，`errors="replace"`）。
- `await task.write_stdin(data: str | bytes | bytearray = "", eof: bool = False) -> None`：写入标准输入。字符串或合法 UTF-8 字节通过 `exec.stdin` RPC 发送；非 UTF-8 原始字节回退到二进制 `StreamKind.STDIN` 帧（纯 HTTP 模式下传入非 UTF-8 字节会抛出 `OpsletError(ErrorCode.BAD_REQUEST)`）。
- `await task.kill() -> dict[str, Any]`：发送 `exec.kill` 强制终止远程进程树。
- `await task.status() -> dict[str, Any]`：发送 `exec.status` 查询任务状态。
- `await task.log(*, offset: int = 0, limit: int = 32768) -> dict[str, Any]`：发送 `exec.log` 拉取合并日志窗口。
- `await task.wait(*, timeout: float | None = None) -> ExecResult`：等待 `exec.exit` 事件与流 EOF，返回 `ExecResult(task_id, exit_code, reason, stdout, stderr, truncated, duration_ms)`（结果会缓存，可重复调用）。

---

## 5. 反向控制台中心：`ConsoleHub` 与 `NodeHandle`

用于集中管理主动回连控制台的受控端（反向 HTTP、反向 WebSocket、MQTT）。

### 5.1 构造与鉴权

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

- **`token` / `secret_provider`**：
  - HTTP 端点（`/poll`、`/reply`、`/frames`、`/file/{xfer_id}`）使用 `OPSLET-HMAC-SHA256` 请求/响应双向验签与有界 Nonce 缓存；WS（`/ws`）与 MQTT 使用 2 步二进制握手与外层安全记录层。
  - 若提供 `secret_provider(node_id: str) -> str | None | Awaitable[str | None]`，按节点 ID 动态解析共享密钥（返回 `None`/空串表示拒绝）。
  - 否则若 `token` 非空则所有节点共用该密钥；两者均未配置时构造函数直接抛出 `OpsletError(ErrorCode.BAD_REQUEST)`。
- **`encrypt` / `encrypt_provider`**：可选载荷加密策略（默认 `False`）。传入 `encrypt_provider(node_id: str) -> bool | Awaitable[bool]` 可按节点差异化决定是否加密（优先于 `encrypt`，回调抛错或返回非布尔值时按 fail-closed 拒绝）。启用加密需安装 `opslet-sdk[crypto]`。
- **`poll_interval_ms`**：反向 HTTP 响应中下发给受控端的建议轮询间隔（下限 `100ms`）。
- **`long_poll_ms`**：反向 HTTP 长轮询等待窗口，范围 `0..25000ms`（`0` 表示立即返回）。
- **`rpc_timeout` / `xfer_timeout`**：默认控制 RPC 与文件传输空闲/ACK 超时（秒）。
- **`http_offline_timeout`**：反向 HTTP 心跳超时判定阈值（秒）；默认 `max(poll_interval_ms * 3, long_poll_ms + poll_interval_ms * 2) / 1000`，设为 `0` 关闭自动超时离线。
- **`offline_session_ttl` / `max_sessions`**：离线会话自动淘汰时间（秒，默认 `0` 关闭）与最大跟踪会话数上限（默认 `0` 不限制，满时优先淘汰最旧离线会话）。

### 5.2 节点管理与生命周期

- `hub.on_node_online(cb) -> Callable[[], None]` / `hub.off_node_online(cb)` 与 `hub.on_node_offline(cb) -> Callable[[], None]` / `hub.off_node_offline(cb)`：注册同步或异步节点上下线回调（接收 `NodeHandle`），注册调用返回取消订阅函数。
- `hub.list_nodes() -> list[NodeHandle]`：返回所有已知会话（含离线节点，需通过 `node.online` 过滤在线状态）。
- `hub.get_node(node_id: str) -> NodeHandle`：按 `node_id` 获取节点句柄，不存在时抛出 `OpsletError(ErrorCode.NOT_FOUND)`。
- `await hub.remove_node(node_id: str) -> bool`：移除指定节点会话并中止其挂起操作。
- `hub.prune_offline_sessions() -> list[str]`：手动淘汰超过 `offline_session_ttl` 的离线节点。
- `await hub.wait_for_node(node_id: str | None = None, *, timeout: float = 10.0) -> NodeHandle`：等待指定节点或任意节点上线；超时抛出 `OpsletError(ErrorCode.TIMEOUT)`，调用 `hub.close()` 时等待者抛出 `OpsletError(ErrorCode.INTERNAL_ERROR)`。
- `await hub.close() -> None`：终止所有长轮询、使进行中的 RPC/任务/文件传输失败并清理会话。支持异步上下文管理器 `async with ConsoleHub(...) as hub:`，退出时自动调用 `close()`。

> **各传输离线判定说明**：
> - **反向 WS**：连接断开立即标记节点离线、中止该节点未完成操作并触发 `on_node_offline`。
> - **MQTT**：收到未签名 `{prefix}/{node_id}/status` 且 `online == false` 会触发限频签名 `sys.ping` 探活，探活失败或 Broker 断线时才标记离线。
> - **反向 HTTP**：内置后台心跳超时清扫器，按 `http_offline_timeout` 自动检测超过阈值未轮询且无活跃长轮询的节点并标记离线（触发 `on_node_offline`），也可手动调用 `await hub.check_http_timeouts()` 立即检查；节点在轮询/回复时更新 `last_seen_ms` 并恢复在线。

### 5.3 `NodeHandle` 接口

属性：`node_id: str`、`transport_type: Literal["http", "ws", "mqtt"]`、`online: bool`、`last_seen_ms: int`、`metadata: dict[str, Any]`（浅拷贝）。

方法与 `DirectClient` 保持对称：`rpc`、`info`、`ping`、`reload`、`confirm_reload`、`restart`、`exec_log`、`exec`、`spawn`、`put_file`、`get_file`：

- `exec(...)` 在 `ConsoleHub` 上统一走 `spawn(...)` + `wait()`（流式执行）。
- 反向 HTTP 下 `put_file` 会记录本地文件大小与 `mtime`（流或异步迭代器会自动暂存到临时文件），通过 `file.put.init` 通知受控端，并将文件暂存供受控端通过 `GET {prefix}/file/{xfer_id}`（支持 `Range`）按段拉取与校验，等待 `file.done` 事件完成。
- 反向 HTTP 下单节点待下发控制队列上限为 `256` 条，超出抛出 `OpsletError(ErrorCode.BUSY)`。

---

## 6. ASGI 适配器：`create_asgi_app`

将 `ConsoleHub` 暴露为标准 ASGI 3.0 应用，同时承接反向 HTTP 与反向 WebSocket 受控端。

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

- **挂载路由**：
  - `POST {prefix}/poll`
  - `POST {prefix}/reply`
  - `POST {prefix}/frames`
  - `GET {prefix}/file/{xfer_id}`（64 KiB 分块发送，支持 `Range` 断点请求与按 `node_id` 隔离校验）
  - `WS {prefix}/ws`（鉴权失败关闭码 `4401`，路径不匹配 `4404`，消息超限 `1009`）
- **Lifespan**：自动响应 ASGI `lifespan`，在 `lifespan.shutdown` 时调用 `await hub.close()`。

### 与 uvicorn / FastAPI 集成

```python
# 方式一：独立运行（路由位于 /v1/agent/*）
import uvicorn
from opslet_sdk import ConsoleHub
from opslet_sdk.adapters import create_asgi_app

hub = ConsoleHub(token="secret", long_poll_ms=10000)
asgi_app = create_asgi_app(hub)
# uvicorn.run(asgi_app, host="0.0.0.0", port=8443)
```

```python
# 方式二：挂载到 FastAPI / Starlette（注意 Starlette 会写入 root_path，需传 prefix=""）
from fastapi import FastAPI
from opslet_sdk import ConsoleHub
from opslet_sdk.adapters import create_asgi_app

app = FastAPI()
hub = ConsoleHub(token="secret")
app.mount("/v1/agent", create_asgi_app(hub, prefix=""))
```

---

## 7. MQTT 桥接器：`MqttBridge`

需要安装 `opslet-sdk[mqtt]`（`paho-mqtt>=2.0.0`）。

```python
MqttBridge(
    hub: ConsoleHub,
    broker_url: str,
    *,
    prefix: str = "opslet",          # 1..127 可见 ASCII，禁止首尾 /、//、+、#
    controller_id: str | None = None,  # 可选，默认 "c-" + 24位小写hex；校验 ^[A-Za-z0-9._-]{1,64}$
    username: str | None = None,
    password: str | None = None,
    client_id: str | None = None,  # 默认 "opslet-hub-<8位随机hex>"
    qos: int = 1,                  # 仅 0 或 1（非 0 统一按 1 处理）
    keepalive: int = 30,
    tls_ca: str | os.PathLike[str] | None = None,
    tls_cert: str | os.PathLike[str] | None = None,
    tls_key: str | os.PathLike[str] | None = None,
    tls_key_password: str | bytes | Callable[[], str | bytes] | None = None,
    tls_insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
)
```

- **Broker URL**：支持 `mqtt://` / `ws://` 与 `mqtts://` / `ssl://` / `tls://` / `tcps://` / `wss://`（未提供自定义 TLS 参数时默认启用 `ssl.CERT_REQUIRED` 证书校验；提供 `tls_ca`/`tls_cert`/`tls_key`/`tls_key_password`/`tls_insecure` 或 `ssl_context` 时走自定义 `SSLContext`，其文件路径限制、优先级及 `ssl_context` 规则与 `DirectClient` 一致），协议固定为 MQTT v3.1.1（`clean_session=True`）。
- **订阅与发布**：订阅 `{prefix}/+/status`、`{prefix}/+/c/{controller_id}/ctrl/up`、`{prefix}/+/c/{controller_id}/stream/up`（`QoS 1`，校验 `SUBACK` 无 `0x80` 拒绝码）；下行发布至 `{prefix}/{node_id}/c/{controller_id}/ctrl/down` 与 `stream/down`。控制/状态单消息上限 `2 MiB`。
- **多控制端与握手**：只读属性 `bridge.controller_id`；多个 `MqttBridge` 实例可同时挂载同一 Broker 操作同一节点（须使用不同 `controller_id`）。握手由控制端主动发起：`AUTH_INIT`（携带目标 `node_id`，`1.5s` 重试、总超时 `5s`）→ `AUTH_RESP` → 内部 `sys.info`（`seq=1`）转正；`channel_id = mqtt:{prefix}/{node_id}/c/{controller_id}`，AAD 绑定完整 Topic。
- **自愈与探活**：收到 `AUTH_RESET` 经 `SecSession.verify_reset` 验签后调用 `ConsoleHub.reset_mqtt_node_session(node_id)` 失败旧挂起调用（不触发离线）并在线重握手；`status` 仅作非权威信号，`online:true/false` 均走限速（`>=3s`）签名 `sys.ping` 探活（`5s` 超时）。
- **生命周期**：调用 `await bridge.start(connect_timeout=10.0)` / `await bridge.stop()`，或使用 `async with MqttBridge(...) as bridge:`。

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

## 8. 文件传输与错误处理

- **`FileSource`**：支持本地文件路径（`str | PathLike`）、`bytes`/`bytearray`、二进制文件对象（`BinaryIO`）或异步字节流（`AsyncIterable[bytes]`）。
- **`FileTarget`**：支持本地文件路径（`str | PathLike`）或可写二进制流（`BinaryIO`）。当目标为路径时，SDK 通过同目录独占临时文件（权限 `0o600`）流式写入，校验各段 SHA-256 与总长度通过后通过 `os.replace()` 原子替换目标文件，失败自动清理临时文件；流式 `get_file` 默认使用延迟打开模式（`AtomicFileWriter.deferred`），首帧写入或空文件校验通过前不会创建父目录与 `.tmp`。
- **进度回调**：`on_progress(transferred_bytes: int, total_bytes: int | None)`，支持同步或异步函数。
- **传输结果**：`FileTransferResult` 提供 `size`、`xfer_id`、`resume_id`；`sha256` 字段默认返回空字符串（当前传输按逻辑段独立校验 SHA-256），仅作字段兼容保留。
- **异常体系与诊断日志**：
  - `OpsletError`：所有协议/远端/鉴权/超时错误基类，含 `.code`（`int`）、`.msg`（`str`）、`.op`（`str | None`）及 `.name`（`ErrorCode` 对应符号名）。
  - `ProtocolError(OpsletError)`：线协议解析或校验错误（默认码 `ErrorCode.BAD_REQUEST = 4000`）。
  - 包内置 PEP 561 `py.typed` 标记，并使用标准库 `logging`（logger 命名空间 `opslet_sdk.*`）输出协议与传输诊断日志。

错误码定义与协议细节详见主仓 `opslet` 的 `docs/reference/api.zh-CN.md` 与 `docs/reference/protocol.zh-CN.md`。
