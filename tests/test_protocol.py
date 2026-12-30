# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Unit tests for opslet_sdk.protocol and atomic file writer."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from opslet_sdk.protocol import (
    Envelope,
    ErrorCode,
    FLAG_ACK,
    FLAG_EOF,
    FLAG_ERR,
    FRAME_MAGIC,
    Frame,
    FrameDecoder,
    MAX_FRAME_PAYLOAD,
    OpsletError,
    PROTO_VER,
    ProtocolError,
    StreamKind,
    error_name,
    is_binary_frame,
    is_json_envelope,
)
from opslet_sdk.xfer import AtomicFileWriter


GOLDEN_HDR_HEX = "4f110400000007d10000000300000005"
GOLDEN_PAYLOAD = b"hello"


def test_golden_frame_vector_roundtrip() -> None:
    frame = Frame(
        ver=PROTO_VER,
        flags=FLAG_EOF,
        kind=StreamKind.FILE_CHUNK,
        stream_id=0x000007D1,
        seq=0x00000003,
        payload=GOLDEN_PAYLOAD,
    )
    encoded = frame.encode()
    assert encoded[:16].hex() == GOLDEN_HDR_HEX
    assert encoded[16:] == GOLDEN_PAYLOAD
    assert is_binary_frame(encoded)
    assert not is_json_envelope(encoded)

    decoded = Frame.decode_one(encoded)
    assert decoded == frame
    assert decoded.is_eof
    assert not decoded.is_ack
    assert not decoded.is_err


def test_frame_decoder_concatenated_and_fragmented() -> None:
    f1 = Frame(kind=StreamKind.STDOUT, stream_id=1001, seq=0, payload=b"line1\n")
    f2 = Frame(kind=StreamKind.STDERR, stream_id=1001, seq=1, payload=b"err1\n")
    f3 = Frame(kind=StreamKind.FILE_ACK, stream_id=2002, seq=7, flags=FLAG_ACK)
    f4 = Frame(kind=StreamKind.STDOUT, stream_id=1001, seq=2, flags=FLAG_EOF, payload=b"")

    stream = f1.encode() + f2.encode() + f3.encode() + f4.encode()

    # Decode concatenated in one call
    dec_all = FrameDecoder()
    assert dec_all.feed(stream) == [f1, f2, f3, f4]
    assert dec_all.pending_bytes == 0

    # Decode byte-by-byte (worst-case fragmentation)
    dec_frag = FrameDecoder()
    got: list[Frame] = []
    for i in range(len(stream)):
        got.extend(dec_frag.feed(stream[i : i + 1]))
    assert got == [f1, f2, f3, f4]
    assert dec_frag.pending_bytes == 0


def test_frame_validation_rejections() -> None:
    # stream_id == 0 rejected
    with pytest.raises(ProtocolError):
        Frame(kind=StreamKind.STDOUT, stream_id=0, seq=0, payload=b"x")

    # FILE_ACK with non-zero payload rejected on encode
    with pytest.raises(ProtocolError):
        Frame(kind=StreamKind.FILE_ACK, stream_id=1, seq=0, payload=b"x", flags=FLAG_ACK)

    # FILE_ACK with non-zero length rejected on decode
    bad_ack = struct.pack(">BBBBIII", FRAME_MAGIC, 0x12, StreamKind.FILE_ACK, 0, 1, 0, 1) + b"x"
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_ack)
    with pytest.raises(ProtocolError):
        FrameDecoder().feed(bad_ack)

    # stream_id == 0 rejected on decode
    bad_sid = struct.pack(">BBBBIII", FRAME_MAGIC, 0x10, StreamKind.STDOUT, 0, 0, 0, 0)
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_sid)

    # Bad magic
    bad_magic = struct.pack(">BBBBIII", 0x50, 0x10, StreamKind.STDOUT, 0, 1, 0, 0)
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_magic)

    # Bad version
    bad_ver = struct.pack(">BBBBIII", FRAME_MAGIC, 0x20, StreamKind.STDOUT, 0, 1, 0, 0)
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_ver)

    # Unknown flag bit (0x08)
    bad_flags = struct.pack(">BBBBIII", FRAME_MAGIC, 0x18, StreamKind.STDOUT, 0, 1, 0, 0)
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_flags)

    # Invalid kind (0x06)
    bad_kind = struct.pack(">BBBBIII", FRAME_MAGIC, 0x10, 0x06, 0, 1, 0, 0)
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_kind)

    # Overflow length (> 65536)
    bad_len = struct.pack(
        ">BBBBIII", FRAME_MAGIC, 0x10, StreamKind.FILE_CHUNK, 0, 1, 0, MAX_FRAME_PAYLOAD + 1
    )
    with pytest.raises(ProtocolError):
        Frame.decode_one(bad_len)

    # Reserved byte non-zero is ignored on receive per spec 4.1
    non_zero_res = struct.pack(">BBBBIII", FRAME_MAGIC, 0x10, StreamKind.STDOUT, 0xAB, 5, 1, 2) + b"ok"
    decoded = Frame.decode_one(non_zero_res)
    assert decoded.stream_id == 5 and decoded.payload == b"ok"

    # Truncated and trailing bytes rejected by decode_one
    valid = Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, payload=b"abc").encode()
    with pytest.raises(ProtocolError):
        Frame.decode_one(valid[:-1])
    with pytest.raises(ProtocolError):
        Frame.decode_one(valid + b"extra")


def test_envelope_and_error_mapping() -> None:
    req = Envelope.req("exec.run", {"cmd": "echo hi"}, msg_id="c-1")
    raw = req.to_json()
    assert is_json_envelope(raw)
    assert not is_binary_frame(raw.encode())
    parsed = Envelope.from_json(raw)
    assert parsed.id == "c-1"
    assert parsed.op == "exec.run"
    assert parsed.data == {"cmd": "echo hi"}

    err_env = Envelope.resp_err("c-1", "file.put.init", ErrorCode.CHECKSUM_MISMATCH, "bad sha")
    parsed_err = Envelope.from_json(err_env.to_json())
    with pytest.raises(OpsletError) as ei:
        parsed_err.raise_for_error()
    assert ei.value.code == ErrorCode.CHECKSUM_MISMATCH
    assert ei.value.name == "CHECKSUM_MISMATCH"
    assert error_name(4001) == "UNAUTHORIZED"

    # Invalid envelope rejected
    with pytest.raises(ProtocolError):
        Envelope.from_json('{"v":2,"id":"a","type":"req","op":"sys.ping"}')
    with pytest.raises(ProtocolError):
        Envelope.from_json('{"v":1,"id":"bad id","type":"req","op":"sys.ping"}')
    with pytest.raises(ProtocolError):
        Envelope.from_json('{"v":1,"id":"a","type":"req","op":"nodot"}')


def test_envelope_parsing_hardening_and_c_core_alignment() -> None:
    # Deeply nested JSON (RecursionError) converted to ProtocolError
    # CPython 3.12+ raises the C recursion limit above sys.getrecursionlimit(), so use 10000+ levels.
    deep = '{"v":1,"id":"d1","type":"req","op":"sys.ping","data":{"x":' + ("[" * 10000) + ("]" * 10000) + "}}"
    with pytest.raises(ProtocolError):
        Envelope.from_json(deep)

    # Oversized integer string (>4300 digits -> ValueError on Python 3.11+) converted to ProtocolError
    huge_int_json = '{"v":1,"id":"d2","type":"req","op":"sys.ping","data":{"n":' + ("9" * 4500) + "}}"
    with pytest.raises(ProtocolError):
        Envelope.from_json(huge_int_json)

    # NaN / Infinity / -Infinity rejected on both parse and serialize
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ProtocolError):
            Envelope.from_json(
                f'{{"v":1,"id":"c1","type":"req","op":"sys.ping","data":{{"x":{bad_const}}}}}'
            )
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        env = Envelope.req("sys.ping", {"x": bad_float}, msg_id="c2")
        with pytest.raises(ProtocolError):
            env.to_json()

    # resp with both non-null data and err rejected on parse and serialize
    with pytest.raises(ProtocolError):
        Envelope.from_json(
            '{"v":1,"id":"r1","type":"resp","op":"sys.ping","data":{},"err":{"code":4000,"msg":"bad"}}'
        )
    with pytest.raises(ProtocolError):
        Envelope(
            v=PROTO_VER,
            id="r1",
            type="resp",
            op="sys.ping",
            data={},
            err={"code": ErrorCode.BAD_REQUEST, "msg": "bad"},
        ).to_json()

    # null data with err, or data with null err, remain valid
    err_with_null_data = Envelope.from_json(
        '{"v":1,"id":"r2","type":"resp","op":"sys.ping","data":null,"err":{"code":4000,"msg":"bad"}}'
    )
    assert err_with_null_data.data is None
    assert err_with_null_data.err == {"code": ErrorCode.BAD_REQUEST, "msg": "bad"}
    ok_with_null_err = Envelope.from_json(
        '{"v":1,"id":"r3","type":"resp","op":"sys.ping","data":{"ok":true},"err":null}'
    )
    assert ok_with_null_err.data == {"ok": True}
    assert ok_with_null_err.err is None

    # ts bounded to int64 range
    i64_max = (1 << 63) - 1
    i64_min = -(1 << 63)
    assert Envelope.from_json(f'{{"v":1,"id":"t1","type":"req","op":"sys.ping","ts":{i64_max}}}').ts == i64_max
    assert Envelope.from_json(f'{{"v":1,"id":"t2","type":"req","op":"sys.ping","ts":{i64_min}}}').ts == i64_min
    with pytest.raises(ProtocolError):
        Envelope.from_json(f'{{"v":1,"id":"t3","type":"req","op":"sys.ping","ts":{i64_max + 1}}}')
    with pytest.raises(ProtocolError):
        Envelope.from_json(f'{{"v":1,"id":"t4","type":"req","op":"sys.ping","ts":{i64_min - 1}}}')
    with pytest.raises(ProtocolError):
        Envelope.req("sys.ping", {}, msg_id="t5", ts=i64_max + 1)

    # Invalid UTF-8 bytes rejected with ProtocolError
    bad_utf8 = b'{"v":1,"id":"u1","type":"req","op":"sys.ping","data":{"x":"\xff\xfe"}}'
    with pytest.raises(ProtocolError):
        Envelope.from_json(bad_utf8)


def test_frame_strict_integer_field_validation() -> None:
    # bool, float, and str rejected for all integer header fields
    for bad_kind in (True, False, 1.5, "1"):
        with pytest.raises(ProtocolError):
            Frame(kind=bad_kind, stream_id=1, seq=0)  # type: ignore[arg-type]
    for bad_flags in (True, False, 1.5, -1, "0"):
        with pytest.raises(ProtocolError):
            Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, flags=bad_flags)  # type: ignore[arg-type]
    for bad_ver in (True, 1.0, 1.5, "1"):
        with pytest.raises(ProtocolError):
            Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, ver=bad_ver)  # type: ignore[arg-type]
    for bad_sid in (True, False, 1.5, "1"):
        with pytest.raises(ProtocolError):
            Frame(kind=StreamKind.STDOUT, stream_id=bad_sid, seq=0)  # type: ignore[arg-type]
    for bad_seq in (True, False, 0.0, 1.5, "0"):
        with pytest.raises(ProtocolError):
            Frame(kind=StreamKind.STDOUT, stream_id=1, seq=bad_seq)  # type: ignore[arg-type]

    # StreamKind IntEnum and plain int remain valid
    f_enum = Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0)
    f_int = Frame(kind=1, stream_id=1, seq=0)
    assert f_enum.encode() == f_int.encode()


def test_atomic_file_writer_commit_and_cleanup(tmp_path: Path) -> None:
    dst = tmp_path / "out.bin"
    payload = b"opslet-atomic-data"

    # Abort cleans up .tmp and does not create dst
    w_bad = AtomicFileWriter(dst)
    tmp_file = w_bad.tmp_path
    assert tmp_file is not None and tmp_file.exists()
    w_bad.write(payload)
    w_bad.abort()
    assert not dst.exists()
    assert not tmp_file.exists()
    assert list(tmp_path.glob("*.tmp")) == []

    # Rollback + commit atomically replaces dst with zero .tmp left
    w_ok = AtomicFileWriter(dst)
    w_ok.write(payload[:5])
    w_ok.write(b"CORRUPTED")
    w_ok.truncate_and_seek(5)
    w_ok.write(payload[5:])
    res = w_ok.commit()
    assert res.size == len(payload)
    assert dst.read_bytes() == payload
    assert list(tmp_path.glob("*.tmp")) == []


def test_direct_client_and_node_handle_reload_contracts() -> None:
    import asyncio
    from opslet_sdk import ConsoleHub, DirectClient, ErrorCode, OpsletError
    from opslet_sdk.console import NodeHandle, _NodeSession

    async def _run() -> None:
        client = DirectClient("http://127.0.0.1:18380", "tok")
        for bad in (-1, 3601, True, False, 1.5):
            with pytest.raises(OpsletError) as ei:
                await client.reload(confirm_timeout_sec=bad)  # type: ignore[arg-type]
            assert ei.value.code == ErrorCode.BAD_REQUEST

        dc_calls: list[tuple[str, dict[str, object] | None, float | None]] = []

        async def _fake_dc_rpc(op: str, data: dict[str, object] | None = None, *, timeout: float | None = None):
            dc_calls.append((op, data, timeout))
            if op == "sys.reload":
                assert data is not None
                return {
                    "ok": True,
                    "reloading": True,
                    "config_path": "/etc/opslet.conf",
                    "confirm_timeout_sec": data["confirm_timeout_sec"],
                    "forced": data["force"],
                    "active_tasks": 0,
                    "active_xfers": 0,
                }
            return {"ok": True, "confirmed": True, "reload_count": 3}

        client.rpc = _fake_dc_rpc  # type: ignore[method-assign]
        r_def = await client.reload()
        assert dc_calls[0] == ("sys.reload", {"force": False, "confirm_timeout_sec": 60}, None)
        assert r_def["confirm_timeout_sec"] == 60

        r_zero = await client.reload(force=True, confirm_timeout_sec=0, timeout=5.0)
        assert dc_calls[1] == ("sys.reload", {"force": True, "confirm_timeout_sec": 0}, 5.0)
        assert r_zero["forced"] is True and r_zero["confirm_timeout_sec"] == 0

        r_max = await client.reload(confirm_timeout_sec=3600)
        assert r_max["confirm_timeout_sec"] == 3600

        r_conf = await client.confirm_reload(timeout=4.0)
        assert dc_calls[3] == ("sys.reload.confirm", {}, 4.0)
        assert r_conf == {"ok": True, "confirmed": True, "reload_count": 3}

        hub = ConsoleHub(token="tok")
        try:
            sess = _NodeSession(hub, "n1", "ws")
            node = NodeHandle(hub, sess)
            for bad in (-1, 3601, True, False, 1.5):
                with pytest.raises(OpsletError) as ei2:
                    await node.reload(confirm_timeout_sec=bad)  # type: ignore[arg-type]
                assert ei2.value.code == ErrorCode.BAD_REQUEST

            nh_calls: list[tuple[str, dict[str, object] | None, float | None]] = []

            async def _fake_nh_rpc(op: str, data: dict[str, object] | None = None, *, timeout: float | None = None):
                nh_calls.append((op, data, timeout))
                if op == "sys.reload":
                    return {"ok": True, "reloading": True, "config_path": "", "confirm_timeout_sec": 15}
                return {"ok": True, "confirmed": True, "reload_count": 1}

            node.rpc = _fake_nh_rpc  # type: ignore[method-assign]
            nh_r = await node.reload(force=True, confirm_timeout_sec=15, timeout=6.0)
            assert nh_calls[0] == ("sys.reload", {"force": True, "confirm_timeout_sec": 15}, 6.0)
            assert nh_r["reloading"] is True

            nh_c = await node.confirm_reload(timeout=3.0)
            assert nh_calls[1] == ("sys.reload.confirm", {}, 3.0)
            assert nh_c == {"ok": True, "confirmed": True, "reload_count": 1}
        finally:
            await hub.close()

    asyncio.run(_run())


def test_restart_rpc_contract() -> None:
    import asyncio
    from opslet_sdk.client import DirectClient
    from opslet_sdk.console import ConsoleHub, NodeHandle, _NodeSession

    async def _run() -> None:
        client = DirectClient("http://127.0.0.1:18380", "tok")
        dc_calls: list[tuple[str, dict[str, object] | None, float | None]] = []

        async def _fake_dc_rpc(
            op: str, data: dict[str, object] | None = None, *, timeout: float | None = None
        ):
            dc_calls.append((op, data, timeout))
            return {
                "ok": True,
                "restarting": True,
                "mode": "execv",
                "executable": "/usr/local/bin/opslet",
                "forced": bool(data and data.get("force")),
                "active_tasks": 0,
                "active_xfers": 0,
            }

        client.rpc = _fake_dc_rpc  # type: ignore[method-assign]
        r1 = await client.restart()
        assert dc_calls[0] == ("sys.restart", {"force": False}, None)
        assert r1["restarting"] is True and r1["mode"] == "execv"

        r2 = await client.restart(force=True, timeout=25.0)
        assert dc_calls[1] == ("sys.restart", {"force": True}, 25.0)
        assert r2["forced"] is True

        hub = ConsoleHub(token="tok")
        try:
            sess = _NodeSession(hub, "n1", "ws")
            node = NodeHandle(hub, sess)
            nh_calls: list[tuple[str, dict[str, object] | None, float | None]] = []

            async def _fake_nh_rpc(
                op: str, data: dict[str, object] | None = None, *, timeout: float | None = None
            ):
                nh_calls.append((op, data, timeout))
                return {
                    "ok": True,
                    "restarting": True,
                    "mode": "win_service",
                    "executable": "opslet.exe",
                    "forced": bool(data and data.get("force")),
                    "active_tasks": 0,
                    "active_xfers": 0,
                }

            node.rpc = _fake_nh_rpc  # type: ignore[method-assign]
            nh_r = await node.restart(force=True, timeout=20.0)
            assert nh_calls[0] == ("sys.restart", {"force": True}, 20.0)
            assert nh_r["mode"] == "win_service"
        finally:
            await hub.close()

    asyncio.run(_run())
