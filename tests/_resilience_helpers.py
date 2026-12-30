# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Shared helpers for Python SDK unit/resilience tests."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import uvicorn

from opslet_sdk.sec import build_http_req_headers, sha256_hex, wall_ms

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


async def _noop_mux_rpc(_op: str, _data: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True}
