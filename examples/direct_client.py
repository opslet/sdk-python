# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Minimal DirectClient example for opslet Python SDK.

Usage:
    OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret python examples/direct_client.py
"""

from __future__ import annotations

import asyncio
import io
import os

from opslet_sdk import DirectClient


async def main() -> None:
    url = os.environ.get("OPSLET_URL", "http://127.0.0.1:8380")
    token = os.environ.get("OPSLET_TOKEN", "secret")
    transport = os.environ.get("OPSLET_TRANSPORT", "auto")

    async with DirectClient(url, token, transport=transport) as client:  # type: ignore[arg-type]
        info = await client.info()
        print(f"connected: node={info.get('node_id')} transport={client.active_transport}")

        res = await client.exec("uname -a")
        print(f"exec exit={res.exit_code}: {res.stdout.strip()}")

        payload = b"hello from opslet python sdk\n"
        remote_path = "/tmp/opslet-py-example.txt"
        up = await client.put_file(payload, remote_path, overwrite=True)
        suffix = f" (resume_id={up.resume_id})" if up.resume_id else ""
        print(f"uploaded {up.size} bytes{suffix}")

        buf = io.BytesIO()
        down = await client.get_file(remote_path, buf)
        print(f"downloaded {down.size} bytes: {buf.getvalue().decode('utf-8').strip()}")


if __name__ == "__main__":
    asyncio.run(main())
