# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Shared TLS/mTLS SSLContext construction helper for opslet Python SDK."""

from __future__ import annotations

import os
import ssl


def build_ssl_context(
    *,
    tls_ca: str | os.PathLike[str] | None = None,
    tls_cert: str | os.PathLike[str] | None = None,
    tls_key: str | os.PathLike[str] | None = None,
    tls_insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> ssl.SSLContext | None:
    """Build an SSLContext from flat PEM path options or return a caller-supplied context."""
    has_flat = any(x is not None for x in (tls_ca, tls_cert, tls_key)) or bool(tls_insecure)
    if ssl_context is not None:
        if has_flat:
            raise ValueError(
                "cannot combine ssl_context with tls_ca/tls_cert/tls_key/tls_insecure"
            )
        return ssl_context

    if (tls_cert is None) != (tls_key is None):
        raise ValueError("tls_cert and tls_key must be provided together")

    if not has_flat:
        return None

    if tls_insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        cafile = os.fspath(tls_ca) if tls_ca is not None else None
        ctx = ssl.create_default_context(cafile=cafile)

    if tls_cert is not None and tls_key is not None:
        ctx.load_cert_chain(certfile=os.fspath(tls_cert), keyfile=os.fspath(tls_key))
    return ctx
