# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Minimal reverse ConsoleHub + ASGI example for opslet Python SDK.

Usage (requires uvicorn):
    OPSLET_TOKEN=secret python examples/console_hub.py
Then point an opslet agent at:
    opslet --console ws://127.0.0.1:8443/v1/agent/ws --token secret
"""

from __future__ import annotations

import asyncio
import os

from opslet_sdk import ConsoleHub, create_asgi_app


async def run_controller(hub: ConsoleHub) -> None:
    print("waiting for reverse agent node to connect...")
    node = await hub.wait_for_node(timeout=60.0)
    print(f"node online: id={node.node_id} transport={node.transport_type}")
    res = await node.exec("hostname && uptime")
    print(f"exit={res.exit_code}\n{res.stdout}")


async def main() -> None:
    import uvicorn

    token = os.environ.get("OPSLET_TOKEN", "secret")
    host = os.environ.get("OPSLET_HOST", "127.0.0.1")
    port = int(os.environ.get("OPSLET_PORT", "8443"))

    async with ConsoleHub(token=token, long_poll_ms=5000) as hub:
        app = create_asgi_app(hub)
        server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning"))
        serve_task = asyncio.create_task(server.serve())
        try:
            await run_controller(hub)
        finally:
            server.should_exit = True
            await serve_task


if __name__ == "__main__":
    asyncio.run(main())
