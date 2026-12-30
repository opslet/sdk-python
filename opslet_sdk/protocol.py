# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Opslet wire protocol: JSON control envelopes and 16-byte big-endian stream frames."""

from __future__ import annotations

import itertools
import json
import struct
import time
import uuid
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

PROTO_VER = 1
FRAME_MAGIC = 0x4F
FRAME_HDR_SIZE = 16
MAX_FRAME_PAYLOAD = 65536

MAX_ID_LEN = 63
MAX_OP_LEN = 31

FLAG_EOF = 0x01
FLAG_ACK = 0x02
FLAG_ERR = 0x04
FLAG_MASK = FLAG_EOF | FLAG_ACK | FLAG_ERR

_HDR_STRUCT = struct.Struct(">BBBBIII")
_MSG_COUNTER = itertools.count(1)
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


class StreamKind(IntEnum):
    STDOUT = 0x01
    STDERR = 0x02
    STDIN = 0x03
    FILE_CHUNK = 0x04
    FILE_ACK = 0x05


class ErrorCode(IntEnum):
    OK = 0
    BAD_REQUEST = 4000
    UNAUTHORIZED = 4001
    FORBIDDEN = 4003
    NOT_FOUND = 4004
    TIMEOUT = 4008
    CONFLICT = 4009
    BUSY = 4029
    CHECKSUM_MISMATCH = 4220
    INTERNAL_ERROR = 5000
    NOT_SUPPORTED = 5001


_ERROR_NAMES: dict[int, str] = {code.value: code.name for code in ErrorCode}


def error_name(code: int) -> str:
    return _ERROR_NAMES.get(code, "UNKNOWN")


class OpsletError(Exception):
    """Error raised for opslet control-plane or protocol failures."""

    def __init__(self, code: int, msg: str, *, op: str | None = None) -> None:
        self.code = int(code)
        self.msg = msg
        self.op = op
        self.name = error_name(self.code)
        detail = f"[{self.code} {self.name}] {self.msg}"
        if op:
            detail = f"{op}: {detail}"
        super().__init__(detail)


class ProtocolError(OpsletError):
    """Error raised when a wire frame or JSON control envelope violates protocol rules."""

    def __init__(self, msg: str, *, code: int = ErrorCode.BAD_REQUEST) -> None:
        super().__init__(code, msg)


def is_valid_id(msg_id: str) -> bool:
    if not isinstance(msg_id, str) or not (1 <= len(msg_id) <= MAX_ID_LEN):
        return False
    return all(0x21 <= ord(ch) <= 0x7E for ch in msg_id)


def is_valid_op(op: str) -> bool:
    if not isinstance(op, str) or not (3 <= len(op) <= MAX_OP_LEN):
        return False
    has_dot = False
    prev_dot = True
    n = len(op)
    for i, ch in enumerate(op):
        if ch == ".":
            if prev_dot or i + 1 == n:
                return False
            has_dot = True
            prev_dot = True
        elif (
            ("a" <= ch <= "z")
            or ("A" <= ch <= "Z")
            or ("0" <= ch <= "9")
            or ch in ("_", "-")
        ):
            prev_dot = False
        else:
            return False
    return has_dot


def new_msg_id(prefix: str = "py") -> str:
    seq = next(_MSG_COUNTER)
    short = uuid.uuid4().hex[:8]
    return f"{prefix}-{short}-{seq}"


def now_ms() -> int:
    return int(time.time() * 1000)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def is_binary_frame(buf: bytes | bytearray | memoryview) -> bool:
    return len(buf) > 0 and buf[0] == FRAME_MAGIC


def is_json_envelope(buf: bytes | bytearray | memoryview | str) -> bool:
    if isinstance(buf, str):
        return buf.lstrip(" \t\r\n").startswith("{")
    mv = memoryview(buf)
    for b in mv:
        if b in (0x20, 0x09, 0x0A, 0x0D):
            continue
        return b == 0x7B
    return False


def _validate_frame_fields(
    ver: int,
    flags: int,
    kind: int,
    stream_id: int,
    seq: int,
    payload_len: int,
) -> None:
    if not _is_strict_int(ver) or ver != PROTO_VER:
        raise ProtocolError(f"unsupported frame version: {ver!r}")
    if not _is_strict_int(flags) or flags < 0 or (flags & ~FLAG_MASK) != 0:
        flags_repr = f"0x{flags:02x}" if _is_strict_int(flags) else repr(flags)
        raise ProtocolError(f"unknown frame flags: {flags_repr}")
    if not _is_strict_int(kind) or kind < StreamKind.STDOUT or kind > StreamKind.FILE_ACK:
        kind_repr = f"0x{kind:02x}" if _is_strict_int(kind) else repr(kind)
        raise ProtocolError(f"invalid stream frame kind: {kind_repr}")
    if not _is_strict_int(stream_id) or stream_id <= 0 or stream_id > 0xFFFFFFFF:
        raise ProtocolError(f"invalid stream_id: {stream_id!r}")
    if not _is_strict_int(seq) or seq < 0 or seq > 0xFFFFFFFF:
        raise ProtocolError(f"invalid seq: {seq!r}")
    if not _is_strict_int(payload_len) or payload_len < 0 or payload_len > MAX_FRAME_PAYLOAD:
        raise ProtocolError(f"frame payload length out of range: {payload_len!r}")
    if kind == StreamKind.FILE_ACK and payload_len != 0:
        raise ProtocolError(f"FILE_ACK frame must have len == 0, got {payload_len}")


@dataclass(frozen=True, slots=True)
class Frame:
    """16-byte big-endian binary stream frame."""

    kind: int
    stream_id: int
    seq: int
    payload: bytes = b""
    flags: int = 0
    ver: int = PROTO_VER

    def __post_init__(self) -> None:
        if not isinstance(self.payload, (bytes, bytearray, memoryview)):
            raise ProtocolError("frame payload must be bytes-like")
        if not isinstance(self.payload, bytes):
            object.__setattr__(self, "payload", bytes(self.payload))
        _validate_frame_fields(
            self.ver,
            self.flags,
            self.kind,
            self.stream_id,
            self.seq,
            len(self.payload),
        )

    @property
    def is_eof(self) -> bool:
        return bool(self.flags & FLAG_EOF)

    @property
    def is_ack(self) -> bool:
        return bool(self.flags & FLAG_ACK)

    @property
    def is_err(self) -> bool:
        return bool(self.flags & FLAG_ERR)

    def encode_header(self) -> bytes:
        ver_flags = ((self.ver & 0x0F) << 4) | (self.flags & 0x0F)
        return _HDR_STRUCT.pack(
            FRAME_MAGIC,
            ver_flags,
            int(self.kind),
            0,
            self.stream_id,
            self.seq,
            len(self.payload),
        )

    def encode(self) -> bytes:
        hdr = self.encode_header()
        if not self.payload:
            return hdr
        return hdr + self.payload

    @classmethod
    def decode_one(cls, buf: bytes | bytearray | memoryview) -> Frame:
        mv = memoryview(buf)
        if len(mv) < FRAME_HDR_SIZE:
            raise ProtocolError(f"truncated frame header: {len(mv)} bytes")
        magic, ver_flags, kind, _reserved, stream_id, seq, length = _HDR_STRUCT.unpack_from(
            mv, 0
        )
        if magic != FRAME_MAGIC:
            raise ProtocolError(f"invalid frame magic: 0x{magic:02x}")
        ver = (ver_flags >> 4) & 0x0F
        flags = ver_flags & 0x0F
        _validate_frame_fields(ver, flags, kind, stream_id, seq, length)
        body_len = len(mv) - FRAME_HDR_SIZE
        if body_len < length:
            raise ProtocolError(
                f"truncated frame payload: expected {length} bytes, got {body_len}"
            )
        if body_len > length:
            raise ProtocolError(
                f"unexpected trailing bytes after frame: {body_len - length} bytes"
            )
        payload = bytes(mv[FRAME_HDR_SIZE : FRAME_HDR_SIZE + length]) if length > 0 else b""
        return cls(
            kind=StreamKind(kind),
            stream_id=stream_id,
            seq=seq,
            payload=payload,
            flags=flags,
            ver=ver,
        )


class FrameDecoder:
    """Streaming decoder for concatenated or fragmented 16-byte binary stream frames."""

    def __init__(self) -> None:
        self._buf = bytearray()

    @property
    def pending_bytes(self) -> int:
        return len(self._buf)

    def reset(self) -> None:
        self._buf.clear()

    def feed(self, data: bytes | bytearray | memoryview) -> list[Frame]:
        if data:
            self._buf.extend(data)
        frames: list[Frame] = []
        offset = 0
        total = len(self._buf)
        while total - offset >= FRAME_HDR_SIZE:
            magic, ver_flags, kind, _reserved, stream_id, seq, length = _HDR_STRUCT.unpack_from(
                self._buf, offset
            )
            if magic != FRAME_MAGIC:
                self._buf.clear()
                raise ProtocolError(f"invalid frame magic: 0x{magic:02x}")
            ver = (ver_flags >> 4) & 0x0F
            flags = ver_flags & 0x0F
            try:
                _validate_frame_fields(ver, flags, kind, stream_id, seq, length)
            except ProtocolError:
                self._buf.clear()
                raise
            frame_end = offset + FRAME_HDR_SIZE + length
            if frame_end > total:
                break
            payload = (
                bytes(self._buf[offset + FRAME_HDR_SIZE : frame_end]) if length > 0 else b""
            )
            frames.append(
                Frame(
                    kind=StreamKind(kind),
                    stream_id=stream_id,
                    seq=seq,
                    payload=payload,
                    flags=flags,
                    ver=ver,
                )
            )
            offset = frame_end
        if offset > 0:
            del self._buf[:offset]
        return frames


@dataclass(slots=True)
class Envelope:
    """JSON control envelope for req, resp, and event messages."""

    v: int
    id: str
    type: str
    op: str
    data: dict[str, Any] | None = None
    err: dict[str, Any] | None = None
    ts: int | None = None

    def validate(self) -> None:
        if not isinstance(self.v, int) or isinstance(self.v, bool) or self.v != PROTO_VER:
            raise ProtocolError(f"unsupported envelope version: {self.v}")
        if not is_valid_id(self.id):
            raise ProtocolError(f"invalid envelope id: {self.id!r}")
        if self.type not in ("req", "resp", "event"):
            raise ProtocolError(f"invalid envelope type: {self.type!r}")
        if not is_valid_op(self.op):
            raise ProtocolError(f"invalid envelope op: {self.op!r}")
        if self.ts is not None and (
            not _is_strict_int(self.ts)
            or self.ts < _INT64_MIN
            or self.ts > _INT64_MAX
        ):
            raise ProtocolError("envelope.ts must be an int64 integer")
        if self.data is not None and not isinstance(self.data, dict):
            raise ProtocolError("envelope data must be a JSON object")
        if self.err is not None:
            if self.type != "resp":
                raise ProtocolError("envelope.err is only allowed on type 'resp'")
            if self.data is not None:
                raise ProtocolError("envelope cannot contain both 'data' and 'err'")
            if not isinstance(self.err, dict):
                raise ProtocolError("envelope err must be a JSON object")
            code = self.err.get("code")
            msg = self.err.get("msg")
            if (
                not _is_strict_int(code)
                or code <= 0
                or code > 0x7FFFFFFF
            ):
                raise ProtocolError("envelope err.code must be a positive integer")
            if not isinstance(msg, str):
                raise ProtocolError("envelope err.msg must be a string")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        obj: dict[str, Any] = {
            "v": self.v,
            "id": self.id,
            "type": self.type,
            "op": self.op,
        }
        if self.ts is not None:
            obj["ts"] = self.ts
        if self.data is not None:
            obj["data"] = self.data
        if self.err is not None:
            obj["err"] = self.err
        return obj

    def to_json(self) -> str:
        try:
            return json.dumps(
                self.to_dict(),
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except ValueError as exc:
            raise ProtocolError(f"envelope contains non-JSON value: {exc}") from exc

    def raise_for_error(self) -> None:
        if self.err is not None:
            raise OpsletError(
                int(self.err["code"]),
                str(self.err.get("msg", "")),
                op=self.op,
            )

    @classmethod
    def from_dict(cls, obj: Any) -> Envelope:
        if not isinstance(obj, dict):
            raise ProtocolError("envelope must be a JSON object")
        v = obj.get("v")
        msg_id = obj.get("id")
        msg_type = obj.get("type")
        op = obj.get("op")
        if not isinstance(v, int) or isinstance(v, bool):
            raise ProtocolError("envelope.v must be an integer")
        if not isinstance(msg_id, str):
            raise ProtocolError("envelope.id must be a string")
        if not isinstance(msg_type, str):
            raise ProtocolError("envelope.type must be a string")
        if not isinstance(op, str):
            raise ProtocolError("envelope.op must be a string")
        ts = obj.get("ts")
        if ts is not None and (not isinstance(ts, int) or isinstance(ts, bool)):
            raise ProtocolError("envelope.ts must be an integer")
        env = cls(
            v=v,
            id=msg_id,
            type=msg_type,
            op=op,
            data=obj.get("data"),
            err=obj.get("err"),
            ts=ts,
        )
        env.validate()
        return env

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> Envelope:
        try:
            text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
            parsed = json.loads(text, parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ProtocolError(f"malformed JSON envelope: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def req(
        cls,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        msg_id: str | None = None,
        ts: int | None = None,
    ) -> Envelope:
        env = cls(
            v=PROTO_VER,
            id=msg_id or new_msg_id(),
            type="req",
            op=op,
            data={} if data is None else data,
            ts=now_ms() if ts is None else ts,
        )
        env.validate()
        return env

    @classmethod
    def resp_ok(
        cls,
        msg_id: str,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        ts: int | None = None,
    ) -> Envelope:
        env = cls(
            v=PROTO_VER,
            id=msg_id,
            type="resp",
            op=op,
            data={} if data is None else data,
            ts=now_ms() if ts is None else ts,
        )
        env.validate()
        return env

    @classmethod
    def resp_err(
        cls,
        msg_id: str,
        op: str,
        code: int,
        msg: str,
        *,
        ts: int | None = None,
    ) -> Envelope:
        env = cls(
            v=PROTO_VER,
            id=msg_id,
            type="resp",
            op=op,
            err={"code": int(code), "msg": msg},
            ts=now_ms() if ts is None else ts,
        )
        env.validate()
        return env

    @classmethod
    def event(
        cls,
        op: str,
        data: dict[str, Any] | None = None,
        *,
        msg_id: str | None = None,
        ts: int | None = None,
    ) -> Envelope:
        env = cls(
            v=PROTO_VER,
            id=msg_id or new_msg_id("ev"),
            type="event",
            op=op,
            data={} if data is None else data,
            ts=now_ms() if ts is None else ts,
        )
        env.validate()
        return env
