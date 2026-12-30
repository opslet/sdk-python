# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import time
from pathlib import Path
from typing import Any
import pytest
from opslet_sdk import (
    ConsoleHub,
    DirectClient,
    Envelope,
    ErrorCode,
    OpsletError,
)
from opslet_sdk._mux import _StreamMux
from opslet_sdk.adapters.asgi import create_asgi_app
from opslet_sdk.sec import (
    EMPTY_SHA256_HEX,
    HttpReqContext,
    RecType,
    SecSession,
    build_http_resp_headers,
    sha256_hex,
    wall_ms,
)
from _resilience_helpers import TOKEN


def test_sec_record_validation_open_mqtt_status_verify_http_resp_and_mux_stream_id() -> None:
    import hmac as _hmac
    from opslet_sdk import sec as _sec

    # 1. verify_record_mac rejects empty key (fail-closed, even against forged HMAC with b"").
    forged_hdr = struct.pack(">2sBBQQ", b"OS", _sec.SEC_VER_ALG, int(RecType.DATA_CTRL), 1, 1)
    aad = b"ws-dir:c2a"
    forged_mac = _hmac.new(b"", struct.pack(">H", len(aad)) + aad + forged_hdr, hashlib.sha256).digest()[
        : _sec.SEC_MAC_SIZE
    ]
    assert _sec.verify_record_mac(forged_hdr + forged_mac, b"", aad) is False

    # 2. peek_record allows RecType.STATUS only on AEAD (0x12) and rejects on 0x11.
    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/node-1/status", b'{"online":true}')
    peeked_status = _sec.peek_record(status_pkt)
    assert peeked_status is not None
    assert peeked_status.ver_alg == _sec.SEC_VER_ALG_AEAD
    assert peeked_status.flags == RecType.STATUS
    status_v11 = bytearray(status_pkt)
    status_v11[2] = _sec.SEC_VER_ALG
    assert _sec.peek_record(bytes(status_v11)) is None

    # 3. unwrap_data does not misreport ver_mismatch on malformed OS packets and zeroes flags/sid.
    sess_plain = SecSession(is_agent=False, encrypt=False)

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (4 + _sec.SEC_MAC_SIZE)

    for bad_pkt in (
        _raw_rec(0x99, int(RecType.DATA_CTRL), 1, 1),  # unknown version byte
        _raw_rec(_sec.SEC_VER_ALG_AEAD, 0x07, 1, 1),  # invalid flags
        _raw_rec(_sec.SEC_VER_ALG_AEAD, 0x00, 1, 1),  # invalid flags 0
        status_pkt,  # RecType.STATUS
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_INIT), 0, 0),  # non-data rec type
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 0, 1),  # sid == 0
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_FRAME), 1, 0),  # seq == 0
    ):
        assert sess_plain.unwrap_data("ws-dir:a2c", bad_pkt) == ("err", 0, b"", 0)

    for flag in (RecType.DATA_CTRL, RecType.DATA_FRAME):
        opposite_valid = _raw_rec(_sec.SEC_VER_ALG_AEAD, int(flag), 42, 7)
        assert sess_plain.unwrap_data("ws-dir:a2c", opposite_valid) == ("ver_mismatch", 0, b"", 0)

    # 4. open_mqtt_status returns None (no ValueError) for overlong status_topic (> 65523 UTF-8 bytes).
    assert _sec.open_mqtt_status(TOKEN, "a" * 65524, status_pkt) is None
    assert _sec.open_mqtt_status(TOKEN, "中" * 21842, status_pkt) is None

    # 5. verify_http_resp returns 4-tuple (ok, resp_ts, content_sha256, resp_nonce).
    req_nonce = _sec.gen_nonce_hex()
    resp_nonce = _sec.gen_nonce_hex()
    resp_ts = wall_ms()
    body_sha = sha256_hex(b'{"ok":true}')
    req_ctx = HttpReqContext(
        sk=TOKEN,
        method="POST",
        path="/v1/rpc",
        raw_query="",
        node_id="node-1",
        req_ts=resp_ts,
        req_nonce=req_nonce,
        req_content_sha256=EMPTY_SHA256_HEX,
        encrypted=True,
    )
    hdrs = build_http_resp_headers(
        req_ctx, 200, body_sha, resp_ts=resp_ts, resp_nonce_hex=resp_nonce
    )
    ok, got_ts, got_sha, got_nonce = _sec.verify_http_resp(
        TOKEN,
        200,
        "POST",
        "/v1/rpc",
        "",
        "node-1",
        req_nonce,
        hdrs["X-Opslet-Sig"],
        hdrs["X-Opslet-Ts"],
        hdrs["X-Opslet-Nonce"],
        hdrs["X-Opslet-Content-Sha256"],
        expected_encrypt=True,
        actual_body_sha256_hex=body_sha,
    )
    assert (ok, got_ts, got_sha, got_nonce) == (True, resp_ts, body_sha, resp_nonce)
    bad_res = _sec.verify_http_resp(
        TOKEN,
        200,
        "POST",
        "/v1/rpc",
        "",
        "node-1",
        req_nonce,
        "bad-sig",
        hdrs["X-Opslet-Ts"],
        hdrs["X-Opslet-Nonce"],
        hdrs["X-Opslet-Content-Sha256"],
        expected_encrypt=True,
    )
    assert bad_res == (False, None, None, None)

    # 6. _StreamMux rejects bool/float/str/out-of-range stream_id values.
    async def _check_mux() -> None:
        mux = _StreamMux()
        for bad_sid in (0, -1, True, False, 1.0, 1.5, float("inf"), "1", 0x100000000, None):
            ev = Envelope.event("exec.exit", {"stream_id": bad_sid, "exit_code": 0})
            assert await mux.deliver_event(ev) is False
            await mux.dispatch_event(ev)
        assert len(mux.early_events) == 0
        await mux.dispatch_event(Envelope.event("exec.exit", {"stream_id": 0xFFFFFFFF, "exit_code": 0}))
        assert 0xFFFFFFFF in mux.early_events

    asyncio.run(_check_mux())


@pytest.mark.asyncio
async def test_ws_active_sessions_ignore_malformed_os_packets_and_close_4401_on_valid_mode_mismatch() -> None:
    from opslet_sdk import sec as _sec

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (4 + _sec.SEC_MAC_SIZE)

    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/ws-node/status", b'{"online":true}')
    malformed_pkts = [
        _raw_rec(0x99, int(RecType.DATA_CTRL), 1, 1),
        status_pkt,
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 0, 1),
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_FRAME), 1, 0),
    ]
    valid_opposite = _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.DATA_CTRL), 99, 1)

    # A. Reverse WS (ASGI)
    hub = ConsoleHub(token=TOKEN)
    try:
        app = create_asgi_app(hub, prefix="/v1/agent")
        node_id = "asgi-malformed-node"
        tx_aad = f"ws-rev:a2c:{node_id}"
        rx_aad = f"ws-rev:c2a:{node_id}"
        channel_id = f"ws-rev:{node_id}"
        in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def _recv() -> dict[str, Any]:
            return await in_q.get()

        async def _send(msg: dict[str, Any]) -> None:
            await out_q.put(msg)

        ws_task = asyncio.create_task(
            app(
                {
                    "type": "websocket",
                    "path": "/v1/agent/ws",
                    "headers": [(b"x-node-id", node_id.encode("utf-8"))],
                },
                _recv,
                _send,
            )
        )
        agent_sec = SecSession(is_agent=True, encrypt=False)
        await in_q.put({"type": "websocket.connect"})
        assert (await asyncio.wait_for(out_q.get(), timeout=2.0))["type"] == "websocket.accept"
        await in_q.put({"type": "websocket.receive", "bytes": agent_sec.build_init(TOKEN, tx_aad, node_id)})
        resp_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert agent_sec.handle_resp(TOKEN, rx_aad, channel_id, resp_msg["bytes"])
        hello_raw = json.dumps(
            Envelope.event("sys.hello", {"node": {"node_id": node_id}}).to_dict()
        ).encode("utf-8")
        await in_q.put(
            {"type": "websocket.receive", "bytes": agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, hello_raw)[0]}
        )
        await hub.wait_for_node(node_id, timeout=2.0)
        node = hub.get_node(node_id)

        for pkt in malformed_pkts:
            await in_q.put({"type": "websocket.receive", "bytes": pkt})

        ping_task = asyncio.create_task(node.ping())
        req_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert req_msg["type"] == "websocket.send"
        ust, rtype, rpayload, _ = agent_sec.unwrap_data(rx_aad, req_msg["bytes"])
        assert ust == "ok" and rtype == RecType.DATA_CTRL
        req_obj = json.loads(rpayload.decode("utf-8"))
        pong_raw = json.dumps(Envelope.resp_ok(req_obj["id"], "sys.ping", {"pong": True}).to_dict()).encode(
            "utf-8"
        )
        await in_q.put(
            {"type": "websocket.receive", "bytes": agent_sec.wrap_data(RecType.DATA_CTRL, tx_aad, pong_raw)[0]}
        )
        assert (await ping_task)["pong"] is True
        assert node.online

        await in_q.put({"type": "websocket.receive", "bytes": valid_opposite})
        close_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
        assert close_msg == {"type": "websocket.close", "code": 4401}
        await asyncio.wait_for(ws_task, timeout=2.0)
    finally:
        await hub.close()

    # B. Direct WS (_ws_read_loop)
    client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=False)
    client_sec = SecSession(is_agent=False, encrypt=False)
    agent_sec_dir = SecSession(is_agent=True, encrypt=False)
    init_pkt = client_sec.build_init(TOKEN, "ws-dir:c2a", "")
    hs_dir = agent_sec_dir.handle_init(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init_pkt, activate_if_idle=True)
    assert hs_dir is not None
    assert client_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs_dir[0])

    class _FakeDirectWs:
        def __init__(self, msgs: list[bytes]) -> None:
            self._msgs = msgs
            self.closed_code: int | None = None

        def __aiter__(self):
            async def _gen():
                for m in self._msgs:
                    yield m

            return _gen()

        async def close(self, code: int = 1000) -> None:
            self.closed_code = code

    try:
        # Malformed packets only -> loop finishes naturally without 4401 close.
        fake_ws_ok = _FakeDirectWs(malformed_pkts)
        client._ws = fake_ws_ok
        client._ws_sec = client_sec
        await client._ws_read_loop(fake_ws_ok, client_sec)
        assert fake_ws_ok.closed_code != 4401

        # Malformed packets followed by valid opposite-mode data record -> closes with 4401.
        fake_ws_bad = _FakeDirectWs([*malformed_pkts, valid_opposite])
        client._ws = fake_ws_bad
        client._ws_sec = client_sec
        await client._ws_read_loop(fake_ws_bad, client_sec)
        assert fake_ws_bad.closed_code == 4401
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_direct_ws_handshake_and_rekey_auth_resp_mode_mismatch_requires_nonzero_sid() -> None:
    from opslet_sdk import sec as _sec

    def _raw_rec(ver_alg: int, flags: int, sid: int, seq: int, payload_len: int = 32) -> bytes:
        return struct.pack(">2sBBQQ", b"OS", ver_alg, flags, sid, seq) + b"\x00" * (
            payload_len + _sec.SEC_MAC_SIZE
        )

    status_pkt = _sec.seal_mqtt_status(TOKEN, "opslet/ws-dir/status", b'{"online":true}')

    class _FakeHandshakeWs:
        def __init__(self, reply: bytes) -> None:
            self._reply = reply
            self.sent: list[bytes] = []

        async def send(self, data: bytes) -> None:
            self.sent.append(data)

        async def recv(self) -> bytes:
            return self._reply

    # A. Direct WS handshake (_ws_handshake)
    # Valid opposite-version AUTH_RESP (sid != 0, seq == 0) triggers "encryption mode mismatch".
    for encrypt, opposite_ver in (
        (False, _sec.SEC_VER_ALG_AEAD),
        (True, _sec.SEC_VER_ALG),
    ):
        client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=encrypt, timeout=1.0)
        try:
            ws = _FakeHandshakeWs(_raw_rec(opposite_ver, int(RecType.AUTH_RESP), 0x1234, 0))
            with pytest.raises(OpsletError) as ei:
                await client._ws_handshake(ws)
            assert ei.value.code == ErrorCode.UNAUTHORIZED
            assert ei.value.msg == "encryption mode mismatch"
        finally:
            await client.close()

    # Malformed AUTH_RESP (sid == 0, seq == 0), unknown version byte, and RecType.STATUS
    # must NOT misreport "encryption mode mismatch".
    for pkt in (
        _raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0, 0),
        _raw_rec(0x99, int(RecType.AUTH_RESP), 0x1234, 0),
        status_pkt,
    ):
        client = DirectClient("ws://127.0.0.1:1", TOKEN, transport="ws", encrypt=False, timeout=1.0)
        try:
            ws = _FakeHandshakeWs(pkt)
            with pytest.raises(OpsletError) as ei:
                await client._ws_handshake(ws)
            assert ei.value.code == ErrorCode.UNAUTHORIZED
            assert "encryption mode mismatch" not in ei.value.msg.lower()
        finally:
            await client.close()

    # B. Direct WS rekey (_ws_read_loop with hs_in_flight=True)
    class _FakeReadWs:
        def __init__(self, msgs: list[bytes]) -> None:
            self._msgs = msgs
            self.closed_code: int | None = None

        def __aiter__(self):
            async def _gen():
                for m in self._msgs:
                    yield m

            return _gen()

        async def close(self, code: int = 1000) -> None:
            self.closed_code = code

    async def _run_rekey_msgs(msgs: list[bytes]) -> tuple[int | None, list[str]]:
        reasons: list[str] = []
        client = DirectClient(
            "ws://127.0.0.1:1",
            TOKEN,
            transport="ws",
            encrypt=False,
            on_disconnect=lambda reason: reasons.append(reason),
        )
        client_sec = SecSession(is_agent=False, encrypt=False)
        agent_sec = SecSession(is_agent=True, encrypt=False)
        init1 = client_sec.build_init(TOKEN, "ws-dir:c2a", "")
        hs1 = agent_sec.handle_init(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", init1, activate_if_idle=True)
        assert hs1 is not None
        assert client_sec.handle_resp(TOKEN, "ws-dir:a2c", "ws-dir", hs1[0])
        # Start in-flight rekey.
        client_sec.build_init(TOKEN, "ws-dir:c2a", "")
        assert client_sec.hs_in_flight is True
        fake_ws = _FakeReadWs(msgs)
        try:
            client._ws = fake_ws
            client._ws_sec = client_sec
            await client._ws_read_loop(fake_ws, client_sec)
            return fake_ws.closed_code, reasons
        finally:
            await client.close()

    # B1. Unknown version byte & STATUS during rekey do NOT close 4401 or report mode mismatch.
    code_ignored, reasons_ignored = await _run_rekey_msgs(
        [
            _raw_rec(0x99, int(RecType.AUTH_RESP), 0x2222, 0),
            status_pkt,
        ]
    )
    assert code_ignored != 4401
    assert reasons_ignored == ["websocket closed by peer"]

    # B2. Valid opposite-version AUTH_RESP (sid != 0, seq == 0) during rekey closes 4401 with mode mismatch.
    code_mismatch, reasons_mismatch = await _run_rekey_msgs(
        [_raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0x2222, 0)]
    )
    assert code_mismatch == 4401
    assert reasons_mismatch == ["websocket protocol mode mismatch"]

    # B3. Malformed AUTH_RESP (sid == 0, seq == 0) with opposite version during rekey
    # closes 4401 as invalid rekey response, NOT mode mismatch.
    code_malformed, reasons_malformed = await _run_rekey_msgs(
        [_raw_rec(_sec.SEC_VER_ALG_AEAD, int(RecType.AUTH_RESP), 0, 0)]
    )
    assert code_malformed == 4401
    assert reasons_malformed == ["invalid websocket rekey response"]


def test_tls_encrypted_key_password_and_insecure_context(tmp_path: Path) -> None:
    """Verify build_ssl_context encrypted-key fail-fast, tls_key_password, and tls_insecure precedence."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from opslet_sdk import MqttBridge
    from opslet_sdk._tls import build_ssl_context

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "opslet-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .sign(key, hashes.SHA256())
    )

    cert_path = tmp_path / "client.crt"
    plain_key_path = tmp_path / "client_plain.key"
    enc_key_path = tmp_path / "client_enc.key"
    passphrase = "opslet-test-key-pass"

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    plain_key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    enc_key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
        )
    )

    # 1. Encrypted private key without password must fail fast with ValueError (never block stdin).
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="tls_key_password"):
        build_ssl_context(tls_cert=cert_path, tls_key=enc_key_path)
    assert time.monotonic() - t0 < 2.0

    # 2. Encrypted private key loads with str, bytes, and callable passwords.
    for pwd in (
        passphrase,
        passphrase.encode("utf-8"),
        lambda: passphrase,
        lambda: passphrase.encode("utf-8"),
    ):
        ctx_ok = build_ssl_context(
            tls_cert=cert_path,
            tls_key=enc_key_path,
            tls_key_password=pwd,
        )
        assert isinstance(ctx_ok, ssl.SSLContext)

    # 3. Wrong or empty password fails fast with ssl.SSLError (never blocks).
    for bad_pwd in ("wrong-pass", b"wrong-pass", "", b""):
        with pytest.raises(ssl.SSLError):
            build_ssl_context(
                tls_cert=cert_path,
                tls_key=enc_key_path,
                tls_key_password=bad_pwd,
            )

    # 4. Unencrypted mTLS key loads cleanly without tls_key_password.
    ctx_plain = build_ssl_context(tls_cert=cert_path, tls_key=plain_key_path)
    assert isinstance(ctx_plain, ssl.SSLContext)

    # 5. Parameter validation: ssl_context exclusivity & cert/key requirement.
    custom_ctx = ssl.create_default_context()
    with pytest.raises(ValueError, match="cannot combine ssl_context"):
        build_ssl_context(ssl_context=custom_ctx, tls_key_password=passphrase)
    with pytest.raises(ValueError, match="tls_key_password requires both tls_cert and tls_key"):
        build_ssl_context(tls_key_password=passphrase)
    with pytest.raises(ValueError, match="tls_cert and tls_key must be provided together"):
        build_ssl_context(tls_cert=cert_path, tls_key_password=passphrase)

    # 6. tls_insecure=True preserves create_default_context() baseline and disables verification.
    default_ctx = ssl.create_default_context()
    ctx_insec = build_ssl_context(tls_insecure=True)
    assert isinstance(ctx_insec, ssl.SSLContext)
    assert ctx_insec.check_hostname is False
    assert ctx_insec.verify_mode == ssl.CERT_NONE
    assert ctx_insec.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx_insec.minimum_version == default_ctx.minimum_version
    assert ctx_insec.options == default_ctx.options
    assert bool(ctx_insec.options & ssl.OP_NO_COMPRESSION)

    # 7. tls_insecure=True takes precedence over and ignores tls_ca (even nonexistent/invalid paths),
    # while still applying client mTLS credentials.
    bad_ca = tmp_path / "does-not-exist-ca.pem"
    invalid_ca = tmp_path / "corrupt-ca.pem"
    invalid_ca.write_text("not a valid pem certificate", encoding="utf-8")
    for ca_arg in (cert_path, bad_ca, invalid_ca):
        ctx_co = build_ssl_context(
            tls_ca=ca_arg,
            tls_cert=cert_path,
            tls_key=enc_key_path,
            tls_key_password=passphrase,
            tls_insecure=True,
        )
        assert isinstance(ctx_co, ssl.SSLContext)
        assert ctx_co.check_hostname is False
        assert ctx_co.verify_mode == ssl.CERT_NONE

    # 8. DirectClient and MqttBridge forward tls_key_password and enforce fail-fast behavior.
    dc = DirectClient(
        "https://127.0.0.1:8443",
        TOKEN,
        tls_ca=bad_ca,
        tls_cert=cert_path,
        tls_key=enc_key_path,
        tls_key_password=passphrase,
        tls_insecure=True,
    )
    assert dc._ssl_context is not None
    assert dc._ssl_context.verify_mode == ssl.CERT_NONE

    with pytest.raises(ValueError, match="tls_key_password"):
        DirectClient(
            "https://127.0.0.1:8443",
            TOKEN,
            tls_cert=cert_path,
            tls_key=enc_key_path,
        )

    hub = ConsoleHub(token=TOKEN)
    bridge = MqttBridge(
        hub,
        "mqtts://127.0.0.1:8883",
        tls_ca=bad_ca,
        tls_cert=cert_path,
        tls_key=enc_key_path,
        tls_key_password=lambda: passphrase,
        tls_insecure=True,
    )
    assert bridge._ssl_context is not None
    assert bridge._ssl_context.verify_mode == ssl.CERT_NONE

    with pytest.raises(ValueError, match="tls_key_password"):
        MqttBridge(
            hub,
            "mqtts://127.0.0.1:8883",
            tls_cert=cert_path,
            tls_key=enc_key_path,
        )
