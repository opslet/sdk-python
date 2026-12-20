# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Web framework adapters for opslet ConsoleHub."""

from .asgi import create_asgi_app

__all__ = ["create_asgi_app"]
