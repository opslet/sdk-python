# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Application-layer AK/SK (HMAC-SHA256) bidirectional signing and WS/MQTT security record layer."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal

from .protocol import ErrorCode, OpsletError

SEC_MAGIC = b"OS"
SEC_VER_ALG = 0x11
SEC_VER_ALG_AEAD = 0x12
SEC_HDR_SIZE = 20
SEC_MAC_SIZE = 16
SEC_OVERHEAD = SEC_HDR_SIZE + SEC_MAC_SIZE  # 36
SEC_STATUS_MIN_SIZE = SEC_OVERHEAD + 1  # 37
SEC_STATUS_MAX_SIZE = 1024
SEC_NONCE_SIZE = 16
SEC_AEAD_NONCE_SIZE = 12
SEC_CHACHA20_BLOCK_SIZE = 64
SEC_CHACHA20_MAX_BLOCKS = 1 << 32
SEC_KEY_SIZE = 32
SEC_MAX_NODE_ID_LEN = 127

EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HTTP_SCHEME = "OPSLET-HMAC-SHA256"
HTTP_SCHEME_ENC = "OPSLET-HMAC-SHA256-ENC"

HTTP_WINDOW_MS = 300_000
NONCE_TTL_MS = 600_000
PENDING_TTL_MS = 15_000
PENDING_MIN_HOLD_MS = 1_000
HANDSHAKE_TIMEOUT_MS = 5_000
REKEY_SEQ = 1 << 63

_REC_HDR_STRUCT = struct.Struct(">2sBBQQ")
_U16_BE = struct.Struct(">H")
_U32_LE = struct.Struct("<I")
_U64_BE = struct.Struct(">Q")
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")

_CRYPTO_MISSING_MSG = (
    'payload encryption requires optional dependency: pip install "opslet-sdk[crypto]"'
)


def _load_crypto() -> tuple[Any, Any, Any, Any]:
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError as exc:
        raise OpsletError(ErrorCode.NOT_SUPPORTED, _CRYPTO_MISSING_MSG) from exc
    return ChaCha20Poly1305, Cipher, algorithms, InvalidTag


def ensure_crypto_available() -> None:
    """Verify optional ``cryptography`` backend is installed; raise OpsletError(NOT_SUPPORTED) otherwise."""
    _load_crypto()


class ChaCha20Stream:
    """RFC 8439 streaming ChaCha20 cipher with explicit 32-bit block counter overflow guard."""

    __slots__ = ("_enc", "_processed_bytes", "_max_bytes")

    def __init__(self, key: bytes, nonce: bytes, initial_counter: int = 0) -> None:
        if len(key) != SEC_KEY_SIZE:
            raise ValueError("ChaCha20 key must be 32 bytes")
        if len(nonce) != SEC_AEAD_NONCE_SIZE:
            raise ValueError("ChaCha20 nonce must be 12 bytes")
        if isinstance(initial_counter, bool) or not isinstance(initial_counter, int) or not (
            0 <= initial_counter <= 0xFFFFFFFF
        ):
            raise ValueError("ChaCha20 initial_counter must be uint32")
        _, Cipher, algorithms, _ = _load_crypto()
        iv16 = _U32_LE.pack(initial_counter) + nonce
        self._enc = Cipher(algorithms.ChaCha20(key, iv16), mode=None).encryptor()
        self._processed_bytes = 0
        self._max_bytes = (SEC_CHACHA20_MAX_BLOCKS - initial_counter) * SEC_CHACHA20_BLOCK_SIZE

    def update(self, data: bytes | bytearray | memoryview) -> bytes:
        if not data:
            return b""
        n = len(data)
        if self._processed_bytes + n > self._max_bytes:
            raise OpsletError(ErrorCode.INTERNAL_ERROR, "ChaCha20 block counter overflow")
        self._processed_bytes += n
        return self._enc.update(bytes(data))


def chacha20_xor(
    key: bytes, nonce: bytes, data: bytes | bytearray | memoryview, initial_counter: int = 0
) -> bytes:
    if not data:
        return b""
    return ChaCha20Stream(key, nonce, initial_counter).update(data)


def aead_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    if len(key) != SEC_KEY_SIZE or len(nonce) != SEC_AEAD_NONCE_SIZE:
        raise ValueError("invalid AEAD key or nonce length")
    ChaCha20Poly1305, _, _, _ = _load_crypto()
    ct_and_tag = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return ct_and_tag[:-SEC_MAC_SIZE], ct_and_tag[-SEC_MAC_SIZE:]


def aead_open(
    key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes
) -> bytes | None:
    if len(key) != SEC_KEY_SIZE or len(nonce) != SEC_AEAD_NONCE_SIZE or len(tag) != SEC_MAC_SIZE:
        return None
    ChaCha20Poly1305, _, _, InvalidTag = _load_crypto()
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag:
        return None


class RecType(IntEnum):
    AUTH_INIT = 0x01
    AUTH_RESP = 0x02
    AUTH_RESET = 0x03
    DATA_CTRL = 0x04
    DATA_FRAME = 0x05
    STATUS = 0x06


class HttpVerifyStatus(IntEnum):
    OK = 0
    ERR_FORMAT = -1
    ERR_SIG = -2
    ERR_SKEW = -3
    ERR_REPLAY = -4
    ERR_BODY_HASH = -5
    ERR_MODE = -6


def wall_ms() -> int:
    return int(time.time() * 1000)


def mono_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def adjusted_wall_ms(clock_offset_ms: int) -> int:
    val = wall_ms() + int(clock_offset_ms)
    return val if val > 0 else 0


def sha256_hex(data: bytes) -> str:
    if not data:
        return EMPTY_SHA256_HEX
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("invalid HKDF output length")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes((counter,)))
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def derive_session_keys(
    sk: str | bytes,
    nonce_init: bytes,
    nonce_resp: bytes,
    channel_id: str,
    *,
    encrypt: bool = False,
) -> tuple[int, bytes, bytes]:
    if len(nonce_init) != SEC_NONCE_SIZE or len(nonce_resp) != SEC_NONCE_SIZE:
        raise ValueError("invalid handshake nonce length")
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("empty secret key")
    prk = hkdf_extract(nonce_init + nonce_resp, sk_bytes)
    domain = "opslet-sec-v1-aead" if encrypt else "opslet-sec-v1"
    info = f"{domain}|{channel_id}".encode("utf-8")
    okm = hkdf_expand(prk, info, 72)
    (sid,) = _U64_BE.unpack_from(okm, 0)
    if sid == 0:
        sid = 1
    return sid, okm[8:40], okm[40:72]


def derive_http_req_key(
    sk: str | bytes, node_id: str, req_nonce_hex: str
) -> tuple[bytes, bytes]:
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("sk must be non-empty")
    if not isinstance(req_nonce_hex, str) or not is_lower_hex(req_nonce_hex, 32):
        raise ValueError("invalid req_nonce_hex: expected 32 lowercase hex chars")
    salt = bytes.fromhex(req_nonce_hex)
    prk = hkdf_extract(salt, sk_bytes)
    info = f"opslet-http-enc-req-v1|{node_id}".encode("utf-8")
    okm = hkdf_expand(prk, info, SEC_KEY_SIZE + SEC_AEAD_NONCE_SIZE)
    return okm[:SEC_KEY_SIZE], okm[SEC_KEY_SIZE:]


def derive_http_resp_key(
    sk: str | bytes, node_id: str, req_nonce_hex: str, resp_nonce_hex: str
) -> tuple[bytes, bytes]:
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("sk must be non-empty")
    if not isinstance(req_nonce_hex, str) or not is_lower_hex(req_nonce_hex, 32):
        raise ValueError("invalid req_nonce_hex: expected 32 lowercase hex chars")
    if not isinstance(resp_nonce_hex, str) or not is_lower_hex(resp_nonce_hex, 32):
        raise ValueError("invalid resp_nonce_hex: expected 32 lowercase hex chars")
    salt = bytes.fromhex(req_nonce_hex) + bytes.fromhex(resp_nonce_hex)
    prk = hkdf_extract(salt, sk_bytes)
    info = f"opslet-http-enc-resp-v1|{node_id}".encode("utf-8")
    okm = hkdf_expand(prk, info, SEC_KEY_SIZE + SEC_AEAD_NONCE_SIZE)
    return okm[:SEC_KEY_SIZE], okm[SEC_KEY_SIZE:]


def is_valid_node_id(node_id: str) -> bool:
    if not isinstance(node_id, str) or not (1 <= len(node_id) <= SEC_MAX_NODE_ID_LEN):
        return False
    for ch in node_id:
        o = ord(ch)
        if not (
            (0x30 <= o <= 0x39)
            or (0x41 <= o <= 0x5A)
            or (0x61 <= o <= 0x7A)
            or ch in ("-", "_", ".", ":")
        ):
            return False
    return True


MAX_CTRL_ID_LEN = 64
MAX_MQTT_PREFIX_LEN = 127
_CTRL_ID_CHARS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-"
)


def is_valid_ctrl_id(ctrl_id: str) -> bool:
    """1..64 bytes of ``[A-Za-z0-9._-]`` (a single MQTT topic level)."""
    if not isinstance(ctrl_id, str) or not (1 <= len(ctrl_id) <= MAX_CTRL_ID_LEN):
        return False
    return all(ch in _CTRL_ID_CHARS for ch in ctrl_id)


def is_valid_mqtt_prefix(prefix: str) -> bool:
    """1..127 visible ASCII bytes, no edge/duplicate slashes, no MQTT wildcards."""
    if not isinstance(prefix, str) or not (1 <= len(prefix) <= MAX_MQTT_PREFIX_LEN):
        return False
    for ch in prefix:
        o = ord(ch)
        if o < 0x21 or o > 0x7E:
            return False
        if ch in ("+", "#"):
            return False
    if prefix.startswith("/") or prefix.endswith("/") or "//" in prefix:
        return False
    return True


def is_lower_hex(s: str, expected_len: int) -> bool:
    return len(s) == expected_len and all(ch in _LOWER_HEX_CHARS for ch in s)


def parse_u64_strict(s: str | None) -> int | None:
    if not s or len(s) > 20 or not s.isascii() or not s.isdigit():
        return None
    if len(s) > 1 and s[0] == "0":
        return None
    val = int(s)
    if val < 0 or val > 0xFFFFFFFFFFFFFFFF:
        return None
    return val


def parse_auth_sig_ex(hdr_val: str | None) -> tuple[bool, str] | None:
    if not hdr_val:
        return None
    prefix_enc = f"{HTTP_SCHEME_ENC} "
    if hdr_val.startswith(prefix_enc):
        sig = hdr_val[len(prefix_enc) :]
        return (True, sig) if is_lower_hex(sig, 64) else None
    prefix = f"{HTTP_SCHEME} "
    if hdr_val.startswith(prefix):
        sig = hdr_val[len(prefix) :]
        return (False, sig) if is_lower_hex(sig, 64) else None
    return None


def parse_auth_sig(hdr_val: str | None) -> str | None:
    parsed = parse_auth_sig_ex(hdr_val)
    if parsed is None or parsed[0]:
        return None
    return parsed[1]


def gen_nonce_hex() -> str:
    return secrets.token_bytes(SEC_NONCE_SIZE).hex()


# =========================================================================
# HTTP Bidirectional Signing & Nonce Cache
# =========================================================================


def _assert_canonical_field(name: str, val: str) -> None:
    if "\n" in val or "\r" in val or "\x00" in val:
        raise ValueError(f"invalid {name}: contains CR/LF/NUL")


def _assert_u64(name: str, val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"invalid {name}: expected uint64")
    return val


def sign_http_req(
    sk: str | bytes,
    method: str,
    path: str,
    raw_query: str,
    node_id: str,
    req_ts: int,
    req_nonce_hex: str,
    content_sha256_hex: str,
    *,
    encrypt: bool = False,
) -> str:
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("sk must be non-empty")
    if not isinstance(method, str) or not method:
        raise ValueError("method must be non-empty")
    if not isinstance(path, str) or not path:
        raise ValueError("path must be non-empty")
    if not isinstance(raw_query, str):
        raise ValueError("raw_query must be a string")
    if not isinstance(node_id, str):
        raise ValueError("node_id must be a string")
    _assert_canonical_field("method", method)
    _assert_canonical_field("path", path)
    _assert_canonical_field("raw_query", raw_query)
    _assert_canonical_field("node_id", node_id)
    ts_val = _assert_u64("req_ts", req_ts)
    if not isinstance(req_nonce_hex, str) or not is_lower_hex(req_nonce_hex, 32):
        raise ValueError("invalid req_nonce_hex: expected 32 lowercase hex chars")
    if not isinstance(content_sha256_hex, str) or not is_lower_hex(content_sha256_hex, 64):
        raise ValueError("invalid content_sha256_hex: expected 64 lowercase hex chars")
    domain = "opslet-http-req-enc-v1" if encrypt else "opslet-http-req-v1"
    canonical = "\n".join(
        (
            domain,
            method.upper(),
            path,
            raw_query,
            node_id,
            str(ts_val),
            req_nonce_hex,
            content_sha256_hex,
        )
    ).encode("utf-8")
    return hmac_sha256(sk_bytes, canonical).hex()


def sign_http_resp(
    sk: str | bytes,
    http_status: int,
    method: str,
    path: str,
    raw_query: str,
    node_id: str,
    req_nonce_hex: str,
    resp_ts: int,
    resp_nonce_hex: str,
    content_sha256_hex: str,
    *,
    encrypt: bool = False,
) -> str:
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("sk must be non-empty")
    if isinstance(http_status, bool) or not isinstance(http_status, int) or not (100 <= http_status <= 999):
        raise ValueError("http_status must be an integer between 100 and 999")
    if not isinstance(method, str) or not method:
        raise ValueError("method must be non-empty")
    if not isinstance(path, str) or not path:
        raise ValueError("path must be non-empty")
    if not isinstance(raw_query, str):
        raise ValueError("raw_query must be a string")
    if not isinstance(node_id, str):
        raise ValueError("node_id must be a string")
    _assert_canonical_field("method", method)
    _assert_canonical_field("path", path)
    _assert_canonical_field("raw_query", raw_query)
    _assert_canonical_field("node_id", node_id)
    if not isinstance(req_nonce_hex, str) or not is_lower_hex(req_nonce_hex, 32):
        raise ValueError("invalid req_nonce_hex: expected 32 lowercase hex chars")
    ts_val = _assert_u64("resp_ts", resp_ts)
    if not isinstance(resp_nonce_hex, str) or not is_lower_hex(resp_nonce_hex, 32):
        raise ValueError("invalid resp_nonce_hex: expected 32 lowercase hex chars")
    if not isinstance(content_sha256_hex, str) or not is_lower_hex(content_sha256_hex, 64):
        raise ValueError("invalid content_sha256_hex: expected 64 lowercase hex chars")
    domain = "opslet-http-resp-enc-v1" if encrypt else "opslet-http-resp-v1"
    canonical = "\n".join(
        (
            domain,
            str(http_status),
            method.upper(),
            path,
            raw_query,
            node_id,
            req_nonce_hex,
            str(ts_val),
            resp_nonce_hex,
            content_sha256_hex,
        )
    ).encode("utf-8")
    return hmac_sha256(sk_bytes, canonical).hex()


@dataclass(slots=True)
class HttpReqContext:
    method: str
    path: str
    raw_query: str
    node_id: str
    req_nonce: str
    req_content_sha256: str
    req_ts: int
    sk: str = field(repr=False)
    encrypted: bool = False


class HttpNonceCache:
    """Bounded per-scope monotonic-TTL nonce replay cache with eviction floor watermarks."""

    def __init__(
        self,
        max_entries: int = 16384,
        ttl_ms: int = NONCE_TTL_MS,
        max_per_scope: int = 1024,
        max_floors: int | None = None,
    ) -> None:
        self._max_entries = max(64, int(max_entries))
        self._max_per_scope = max(64, min(self._max_entries, int(max_per_scope)))
        self._ttl_ms = max(1000, int(ttl_ms))
        self._max_floors = (
            self._max_entries if max_floors is None else max(1, int(max_floors))
        )
        self._scopes: dict[str, OrderedDict[str, tuple[int, int]]] = {}
        self._floors: dict[str, tuple[int, int]] = {}
        self._total = 0

    def _prune_scope(
        self, scope_key: str, bucket: OrderedDict[str, tuple[int, int]], now: int
    ) -> None:
        while bucket:
            oldest_key, (_req_ts, oldest_exp) = next(iter(bucket.items()))
            if oldest_exp <= now:
                bucket.pop(oldest_key, None)
                self._total -= 1
            else:
                break
        if not bucket:
            self._scopes.pop(scope_key, None)

    def _prune_expired_floors(self, now: int) -> None:
        for sk, (_fts, fexp) in list(self._floors.items()):
            if fexp <= now:
                self._floors.pop(sk, None)

    def _can_record_floor(self, scope_key: str, now: int) -> bool:
        if scope_key in self._floors:
            return True
        if len(self._floors) < self._max_floors:
            return True
        self._prune_expired_floors(now)
        return len(self._floors) < self._max_floors

    @staticmethod
    def _find_eligible_victim(
        victim_scope: str,
        bucket: OrderedDict[str, tuple[int, int]],
        incoming_scope: str,
        incoming_ts: int,
        wall_now: int,
    ) -> tuple[str, int, int] | None:
        if not bucket:
            return None
        victim_nonce, (victim_ts, victim_exp) = min(bucket.items(), key=lambda kv: kv[1])
        if wall_now > 0 and victim_ts >= wall_now:
            return None
        if victim_scope == incoming_scope and incoming_ts <= victim_ts:
            return None
        return victim_nonce, victim_ts, victim_exp

    def _commit_eviction(
        self,
        victim_scope: str,
        bucket: OrderedDict[str, tuple[int, int]],
        victim_nonce: str,
        victim_ts: int,
        victim_exp: int,
        now: int,
    ) -> None:
        bucket.pop(victim_nonce)
        self._total -= 1
        if not bucket:
            self._scopes.pop(victim_scope, None)
        floor_ts = victim_ts + 1
        prev = self._floors.get(victim_scope)
        if prev is None or prev[1] <= now:
            self._floors[victim_scope] = (floor_ts, victim_exp)
        else:
            self._floors[victim_scope] = (
                max(prev[0], floor_ts),
                max(prev[1], victim_exp),
            )

    def check_and_add(
        self,
        scope_key: str,
        nonce_hex: str,
        req_ts_ms: int | None = None,
        now_mono_ms: int | None = None,
        server_wall_ms: int | None = None,
    ) -> bool:
        now = mono_ms() if now_mono_ms is None else int(now_mono_ms)
        wall_now = wall_ms() if server_wall_ms is None else int(server_wall_ms)
        eff_req_ts = wall_now if req_ts_ms is None else int(req_ts_ms)

        floor = self._floors.get(scope_key)
        if floor is not None:
            floor_ts, floor_exp = floor
            if now >= floor_exp:
                self._floors.pop(scope_key, None)
            elif eff_req_ts < floor_ts:
                return False

        bucket = self._scopes.get(scope_key)
        if bucket is not None:
            self._prune_scope(scope_key, bucket, now)
            bucket = self._scopes.get(scope_key)
        if bucket is not None:
            existing = bucket.get(nonce_hex)
            if existing is not None:
                if existing[1] > now:
                    return False
                bucket.pop(nonce_hex, None)
                self._total -= 1
                if not bucket:
                    self._scopes.pop(scope_key, None)
                    bucket = None
        if bucket is not None:
            if len(bucket) >= self._max_per_scope:
                if not self._can_record_floor(scope_key, now):
                    return False
                victim = self._find_eligible_victim(
                    scope_key, bucket, scope_key, eff_req_ts, wall_now
                )
                if victim is None:
                    return False
                self._commit_eviction(
                    scope_key, bucket, victim[0], victim[1], victim[2], now
                )
                bucket = self._scopes.get(scope_key)

        if self._total >= self._max_entries:
            for sk, b in list(self._scopes.items()):
                if sk == scope_key:
                    continue
                self._prune_scope(sk, b, now)
            if self._total >= self._max_entries:
                floors_full = len(self._floors) >= self._max_floors
                if floors_full:
                    self._prune_expired_floors(now)
                    floors_full = len(self._floors) >= self._max_floors

                best: (
                    tuple[
                        int,
                        int,
                        int,
                        str,
                        OrderedDict[str, tuple[int, int]],
                        str,
                        int,
                        int,
                    ]
                    | None
                ) = None
                for sk, b in self._scopes.items():
                    if not b:
                        continue
                    if floors_full and sk not in self._floors:
                        continue
                    cand = self._find_eligible_victim(
                        sk, b, scope_key, eff_req_ts, wall_now
                    )
                    if cand is None:
                        continue
                    v_nonce, v_ts, v_exp = cand
                    score = (-len(b), v_ts, v_exp)
                    if best is None or score < best[:3]:
                        best = (
                            score[0],
                            score[1],
                            score[2],
                            sk,
                            b,
                            v_nonce,
                            v_ts,
                            v_exp,
                        )
                if best is None:
                    return False
                _, _, _, v_scope, v_bucket, v_nonce, v_ts, v_exp = best
                self._commit_eviction(v_scope, v_bucket, v_nonce, v_ts, v_exp, now)
                bucket = self._scopes.get(scope_key)

        if bucket is None:
            bucket = OrderedDict()
            self._scopes[scope_key] = bucket
        bucket[nonce_hex] = (eff_req_ts, now + self._ttl_ms)
        self._total += 1
        return True


def build_http_req_headers(
    sk: str,
    method: str,
    path: str,
    raw_query: str,
    node_id: str,
    content_sha256_hex: str,
    req_ts: int,
    *,
    req_nonce_hex: str | None = None,
    encrypt: bool = False,
) -> tuple[dict[str, str], str]:
    nonce = gen_nonce_hex() if req_nonce_hex is None else req_nonce_hex
    sig = sign_http_req(
        sk, method, path, raw_query, node_id, req_ts, nonce, content_sha256_hex, encrypt=encrypt
    )
    scheme = HTTP_SCHEME_ENC if encrypt else HTTP_SCHEME
    headers = {
        "Authorization": f"{scheme} {sig}",
        "X-Opslet-Ts": str(int(req_ts)),
        "X-Opslet-Nonce": nonce,
        "X-Opslet-Content-Sha256": content_sha256_hex,
    }
    if node_id:
        headers["X-Node-Id"] = node_id
    return headers, nonce


def build_http_resp_headers(
    req_ctx: HttpReqContext,
    http_status: int,
    content_sha256_hex: str,
    *,
    resp_ts: int | None = None,
    resp_nonce_hex: str | None = None,
    include_server_ts: bool = False,
) -> dict[str, str]:
    ts = wall_ms() if resp_ts is None else int(resp_ts)
    nonce = gen_nonce_hex() if resp_nonce_hex is None else resp_nonce_hex
    sig = sign_http_resp(
        req_ctx.sk,
        http_status,
        req_ctx.method,
        req_ctx.path,
        req_ctx.raw_query,
        req_ctx.node_id,
        req_ctx.req_nonce,
        ts,
        nonce,
        content_sha256_hex,
        encrypt=req_ctx.encrypted,
    )
    scheme = HTTP_SCHEME_ENC if req_ctx.encrypted else HTTP_SCHEME
    headers = {
        "X-Opslet-Ts": str(ts),
        "X-Opslet-Nonce": nonce,
        "X-Opslet-Content-Sha256": content_sha256_hex,
        "X-Opslet-Sig": f"{scheme} {sig}",
    }
    if include_server_ts:
        headers["X-Opslet-Server-Ts"] = str(ts)
    return headers


def verify_http_req(
    sk: str,
    method: str,
    path: str,
    raw_query: str,
    node_id: str,
    hdr_auth: str | None,
    hdr_ts: str | None,
    hdr_nonce: str | None,
    hdr_content_sha256: str | None,
    *,
    expected_encrypt: bool = False,
    actual_body_sha256_hex: str | None = None,
    server_wall_ms: int | None = None,
    server_mono_ms: int | None = None,
    nonce_cache: HttpNonceCache | None = None,
    scope_key: str = "",
) -> tuple[HttpVerifyStatus, HttpReqContext | None]:
    if not sk:
        return HttpVerifyStatus.ERR_FORMAT, None
    parsed_sig = parse_auth_sig_ex(hdr_auth)
    if parsed_sig is None:
        return HttpVerifyStatus.ERR_FORMAT, None
    if parsed_sig[0] != bool(expected_encrypt):
        return HttpVerifyStatus.ERR_MODE, None
    req_ts = parse_u64_strict(hdr_ts)
    if (
        req_ts is None
        or hdr_nonce is None
        or not is_lower_hex(hdr_nonce, 32)
        or hdr_content_sha256 is None
        or not is_lower_hex(hdr_content_sha256, 64)
    ):
        return HttpVerifyStatus.ERR_FORMAT, None
    provided_sig = parsed_sig[1]

    try:
        expected_sig = sign_http_req(
            sk,
            method,
            path,
            raw_query,
            node_id,
            req_ts,
            hdr_nonce,
            hdr_content_sha256,
            encrypt=bool(expected_encrypt),
        )
    except ValueError:
        return HttpVerifyStatus.ERR_FORMAT, None
    if not hmac.compare_digest(provided_sig, expected_sig):
        return HttpVerifyStatus.ERR_SIG, None

    ctx = HttpReqContext(
        method=method.upper(),
        path=path,
        raw_query=raw_query,
        node_id=node_id,
        req_nonce=hdr_nonce,
        req_content_sha256=hdr_content_sha256,
        req_ts=req_ts,
        sk=sk,
        encrypted=bool(expected_encrypt),
    )

    now_w = wall_ms() if server_wall_ms is None else int(server_wall_ms)
    if abs(now_w - req_ts) > HTTP_WINDOW_MS:
        return HttpVerifyStatus.ERR_SKEW, ctx

    if nonce_cache is not None:
        if not nonce_cache.check_and_add(
            scope_key or node_id,
            hdr_nonce,
            req_ts_ms=req_ts,
            now_mono_ms=server_mono_ms,
            server_wall_ms=now_w,
        ):
            return HttpVerifyStatus.ERR_REPLAY, ctx

    if actual_body_sha256_hex is not None:
        if not is_lower_hex(actual_body_sha256_hex, 64) or not hmac.compare_digest(
            actual_body_sha256_hex, hdr_content_sha256
        ):
            return HttpVerifyStatus.ERR_BODY_HASH, ctx

    return HttpVerifyStatus.OK, ctx


def verify_http_resp(
    sk: str,
    http_status: int,
    method: str,
    path: str,
    raw_query: str,
    node_id: str,
    req_nonce_hex: str,
    hdr_sig: str | None,
    hdr_ts: str | None,
    hdr_nonce: str | None,
    hdr_content_sha256: str | None,
    *,
    expected_encrypt: bool = False,
    actual_body_sha256_hex: str | None = None,
) -> tuple[bool, int | None, str | None, str | None]:
    parsed_sig = parse_auth_sig_ex(hdr_sig)
    resp_ts = parse_u64_strict(hdr_ts)
    if (
        not sk
        or parsed_sig is None
        or parsed_sig[0] != bool(expected_encrypt)
        or resp_ts is None
        or hdr_nonce is None
        or not is_lower_hex(hdr_nonce, 32)
        or hdr_content_sha256 is None
        or not is_lower_hex(hdr_content_sha256, 64)
    ):
        return False, None, None, None
    provided_sig = parsed_sig[1]

    try:
        expected_sig = sign_http_resp(
            sk,
            http_status,
            method,
            path,
            raw_query,
            node_id,
            req_nonce_hex,
            resp_ts,
            hdr_nonce,
            hdr_content_sha256,
            encrypt=bool(expected_encrypt),
        )
    except ValueError:
        return False, None, None, None
    if not hmac.compare_digest(provided_sig, expected_sig):
        return False, None, None, None

    if actual_body_sha256_hex is not None:
        if not is_lower_hex(actual_body_sha256_hex, 64) or not hmac.compare_digest(
            actual_body_sha256_hex, hdr_content_sha256
        ):
            return False, None, None, None

    return True, resp_ts, hdr_content_sha256, hdr_nonce


# =========================================================================
# WS / MQTT Outer Security Record Layer, 2-Step Handshake & Sliding Window
# =========================================================================


class ReplayWindow:
    """64-bit sliding anti-replay window. Always verify MAC before calling accept()."""

    __slots__ = ("max_seq", "bitmap")

    def __init__(self) -> None:
        self.max_seq: int = 0
        self.bitmap: int = 0

    def check(self, seq: int) -> bool:
        if seq <= 0:
            return False
        if self.max_seq == 0 or seq > self.max_seq:
            return True
        diff = self.max_seq - seq
        if diff >= 64:
            return False
        return (self.bitmap & (1 << diff)) == 0

    def accept(self, seq: int) -> None:
        if seq <= 0:
            return
        if self.max_seq == 0:
            self.max_seq = seq
            self.bitmap = 1
        elif seq > self.max_seq:
            shift = seq - self.max_seq
            if shift >= 64:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & 0xFFFFFFFFFFFFFFFF
            self.max_seq = seq
        else:
            diff = self.max_seq - seq
            if diff < 64:
                self.bitmap |= 1 << diff


@dataclass(slots=True)
class SecRecord:
    flags: int
    sid: int
    seq: int
    payload: bytes
    ver_alg: int = SEC_VER_ALG


def peek_record(data: bytes) -> SecRecord | None:
    if len(data) < SEC_OVERHEAD:
        return None
    magic, ver_alg, flags, sid, seq = _REC_HDR_STRUCT.unpack_from(data, 0)
    if magic != SEC_MAGIC or ver_alg not in (SEC_VER_ALG, SEC_VER_ALG_AEAD):
        return None
    if (flags & 0xF8) != 0 or flags < RecType.AUTH_INIT or flags > RecType.STATUS:
        return None
    if flags == RecType.STATUS and ver_alg != SEC_VER_ALG_AEAD:
        return None
    return SecRecord(
        flags=flags,
        sid=sid,
        seq=seq,
        payload=data[SEC_HDR_SIZE:-SEC_MAC_SIZE],
        ver_alg=ver_alg,
    )


def _compute_rec_mac(key: bytes, aad: str | bytes, hdr_and_payload: bytes) -> bytes:
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else aad
    if len(aad_bytes) > 0xFFFF:
        raise ValueError("AAD exceeds 65535 bytes")
    h = hmac.new(key, _U16_BE.pack(len(aad_bytes)), hashlib.sha256)
    h.update(aad_bytes)
    h.update(hdr_and_payload)
    return h.digest()[:SEC_MAC_SIZE]


def seal_record(
    flags: int,
    sid: int,
    seq: int,
    key: bytes,
    aad: str | bytes,
    payload: bytes,
    *,
    ver_alg: int = SEC_VER_ALG,
) -> bytes:
    if not key:
        raise ValueError("key must be non-empty")
    hdr = _REC_HDR_STRUCT.pack(SEC_MAGIC, int(ver_alg), int(flags), int(sid), int(seq))
    body = hdr + payload
    mac = _compute_rec_mac(key, aad, body)
    return body + mac


def verify_record_mac(data: bytes, key: bytes, aad: str | bytes) -> bool:
    if not key or len(data) < SEC_OVERHEAD:
        return False
    expected = _compute_rec_mac(key, aad, data[:-SEC_MAC_SIZE])
    return hmac.compare_digest(expected, data[-SEC_MAC_SIZE:])


def _build_aead_aad(ctx_aad: str | bytes, hdr20: bytes) -> bytes:
    aad_bytes = ctx_aad.encode("utf-8") if isinstance(ctx_aad, str) else ctx_aad
    if len(aad_bytes) > 0xFFFF:
        raise ValueError("AAD exceeds 65535 bytes")
    return _U16_BE.pack(len(aad_bytes)) + aad_bytes + hdr20


def seal_record_aead(
    flags: int,
    sid: int,
    seq: int,
    key: bytes,
    aad: str | bytes,
    payload: bytes,
) -> bytes:
    if len(key) != SEC_KEY_SIZE:
        raise ValueError("AEAD session key must be 32 bytes")
    hdr = _REC_HDR_STRUCT.pack(SEC_MAGIC, SEC_VER_ALG_AEAD, int(flags), int(sid), int(seq))
    nonce12 = b"\x00\x00\x00\x00" + _U64_BE.pack(int(seq))
    ct, tag = aead_seal(key, nonce12, _build_aead_aad(aad, hdr), payload)
    return hdr + ct + tag


def open_record_aead(data: bytes, key: bytes, aad: str | bytes) -> bytes | None:
    if len(data) < SEC_OVERHEAD or len(key) != SEC_KEY_SIZE:
        return None
    magic, ver_alg, _flags, _sid, seq = _REC_HDR_STRUCT.unpack_from(data, 0)
    if magic != SEC_MAGIC or ver_alg != SEC_VER_ALG_AEAD:
        return None
    hdr = data[:SEC_HDR_SIZE]
    nonce12 = b"\x00\x00\x00\x00" + _U64_BE.pack(seq)
    ct = data[SEC_HDR_SIZE:-SEC_MAC_SIZE]
    tag = data[-SEC_MAC_SIZE:]
    return aead_open(key, nonce12, _build_aead_aad(aad, hdr), ct, tag)


def seal_mqtt_status(
    sk: str | bytes,
    status_topic: str,
    plaintext: bytes,
    *,
    salt: bytes | None = None,
) -> bytes:
    """Seal an MQTT status/LWT payload using ver_alg=0x12, flags=0x06 ChaCha20-Poly1305."""
    ensure_crypto_available()
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        raise ValueError("sk must be non-empty")
    if not status_topic:
        raise ValueError("status_topic must be non-empty")
    if not plaintext or SEC_OVERHEAD + len(plaintext) > SEC_STATUS_MAX_SIZE:
        raise ValueError("invalid MQTT status plaintext length")
    if salt is None:
        salt_bytes = secrets.token_bytes(SEC_NONCE_SIZE)
    else:
        if len(salt) != SEC_NONCE_SIZE:
            raise ValueError("status salt must be 16 bytes")
        salt_bytes = bytes(salt)
    hdr20 = SEC_MAGIC + bytes((SEC_VER_ALG_AEAD, int(RecType.STATUS))) + salt_bytes
    prk = hkdf_extract(salt_bytes, sk_bytes)
    info = f"opslet-mqtt-status-v1-aead|{status_topic}".encode("utf-8")
    okm = hkdf_expand(prk, info, SEC_KEY_SIZE + SEC_AEAD_NONCE_SIZE)
    k_status = okm[:SEC_KEY_SIZE]
    nonce12 = okm[SEC_KEY_SIZE:]
    ctx_aad = f"mqtt:status:{status_topic}".encode("utf-8")
    ct, tag = aead_seal(k_status, nonce12, _build_aead_aad(ctx_aad, hdr20), plaintext)
    return hdr20 + ct + tag


def open_mqtt_status(sk: str | bytes, status_topic: str, pkt: bytes) -> bytes | None:
    """Authenticate and decrypt an MQTT status/LWT packet (ver_alg=0x12, flags=0x06)."""
    if len(pkt) < SEC_STATUS_MIN_SIZE or len(pkt) > SEC_STATUS_MAX_SIZE:
        return None
    if pkt[0:2] != SEC_MAGIC or pkt[2] != SEC_VER_ALG_AEAD or pkt[3] != int(RecType.STATUS):
        return None
    if not status_topic:
        return None
    ctx_aad = f"mqtt:status:{status_topic}".encode("utf-8")
    if len(ctx_aad) > 0xFFFF:
        return None
    ensure_crypto_available()
    sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
    if not sk_bytes:
        return None
    hdr20 = pkt[:SEC_HDR_SIZE]
    salt_bytes = pkt[4:SEC_HDR_SIZE]
    prk = hkdf_extract(salt_bytes, sk_bytes)
    info = f"opslet-mqtt-status-v1-aead|{status_topic}".encode("utf-8")
    okm = hkdf_expand(prk, info, SEC_KEY_SIZE + SEC_AEAD_NONCE_SIZE)
    k_status = okm[:SEC_KEY_SIZE]
    nonce12 = okm[SEC_KEY_SIZE:]
    return aead_open(
        k_status,
        nonce12,
        _build_aead_aad(ctx_aad, hdr20),
        pkt[SEC_HDR_SIZE:-SEC_MAC_SIZE],
        pkt[-SEC_MAC_SIZE:],
    )


@dataclass(slots=True)
class _SessionKeys:
    sid: int
    k_c2a: bytes
    k_a2c: bytes
    tx_seq: int
    rx_win: ReplayWindow


_MAX_PENDING_SLOTS = 4
_MAX_SEEN_INIT_NONCES = 32
_U64_MAX = (1 << 64) - 1


@dataclass(slots=True)
class _PendingSlot:
    keys: _SessionKeys
    expires_ms: int
    nonce_init: bytes


class SecSession:
    """Session state machine for WS / MQTT record layer with 2-step handshake & pending slots."""

    def __init__(self, *, is_agent: bool, encrypt: bool = False) -> None:
        if encrypt:
            ensure_crypto_available()
        self.is_agent = is_agent
        self.encrypt = bool(encrypt)
        self.active: _SessionKeys | None = None
        self._active_nonce_init: bytes = b""
        self._prev: _SessionKeys | None = None
        self._prev_expires_ms: int = 0
        self._pending_slots: list[_PendingSlot] = []
        self._seen_init_nonces: deque[bytes] = deque(maxlen=_MAX_SEEN_INIT_NONCES)
        self.hs_in_flight: bool = False
        self.hs_nonce_init: bytes = b""
        self.hs_started_ms: int = 0

    @property
    def expected_ver_alg(self) -> int:
        return SEC_VER_ALG_AEAD if self.encrypt else SEC_VER_ALG

    @property
    def is_ready(self) -> bool:
        return self.active is not None

    @property
    def active_sid(self) -> int:
        return self.active.sid if self.active is not None else 0

    def has_live_pending(self, now_ms: int | None = None) -> bool:
        now = mono_ms() if now_ms is None else now_ms
        self._pending_slots = [p for p in self._pending_slots if p.expires_ms > now]
        return bool(self._pending_slots)

    def reset(self) -> None:
        self.active = None
        self._active_nonce_init = b""
        self._prev = None
        self._prev_expires_ms = 0
        self._pending_slots.clear()
        self._seen_init_nonces.clear()
        self.cancel_handshake()

    def clear_active(self) -> None:
        """Clear active/previous session keys without disturbing handshake or replay state."""
        self.active = None
        self._active_nonce_init = b""
        self._prev = None
        self._prev_expires_ms = 0

    def cancel_handshake(self) -> None:
        """Abandon an in-flight AUTH_INIT; the active session is kept intact."""
        self.hs_in_flight = False
        self.hs_nonce_init = b""
        self.hs_started_ms = 0

    def verify_reset(self, sk: str | bytes, rx_aad: str, pkt: bytes) -> bool:
        """Verify an agent-issued AUTH_RESET: flags/seq/sid/payload length and SK MAC."""
        sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
        if not sk_bytes or self.active is None:
            return False
        rec = peek_record(pkt)
        if rec is None or rec.ver_alg != self.expected_ver_alg or rec.flags != RecType.AUTH_RESET or rec.seq != 0:
            return False
        if rec.sid == 0 or rec.sid != self.active.sid:
            return False
        if len(rec.payload) != SEC_NONCE_SIZE:
            return False
        return verify_record_mac(pkt, sk_bytes, rx_aad)

    def build_init(
        self,
        sk: str | bytes,
        tx_aad: str,
        node_id: str = "",
        *,
        now_ms: int | None = None,
    ) -> bytes:
        sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
        if not sk_bytes:
            raise ValueError("sk must be non-empty")
        if node_id and not is_valid_node_id(node_id):
            raise ValueError("invalid node_id")
        nid_bytes = node_id.encode("utf-8")
        if len(nid_bytes) > SEC_MAX_NODE_ID_LEN:
            raise ValueError("node_id too long")
        nonce_init = secrets.token_bytes(SEC_NONCE_SIZE)
        payload = nonce_init + bytes((len(nid_bytes),)) + nid_bytes
        pkt = seal_record(
            RecType.AUTH_INIT, 0, 0, sk_bytes, tx_aad, payload, ver_alg=self.expected_ver_alg
        )
        self.hs_in_flight = True
        self.hs_nonce_init = nonce_init
        self.hs_started_ms = mono_ms() if now_ms is None else now_ms
        return pkt

    @staticmethod
    def parse_init_node_id(pkt: bytes) -> str | None:
        """Extract node_id from an AUTH_INIT frame header (unverified, for secret lookup only)."""
        rec = peek_record(pkt)
        if rec is None or rec.flags != RecType.AUTH_INIT or rec.sid != 0 or rec.seq != 0:
            return None
        if len(rec.payload) < SEC_NONCE_SIZE + 1:
            return None
        nid_len = rec.payload[SEC_NONCE_SIZE]
        if nid_len > SEC_MAX_NODE_ID_LEN or len(rec.payload) != SEC_NONCE_SIZE + 1 + nid_len:
            return None
        if nid_len == 0:
            return ""
        try:
            nid = rec.payload[SEC_NONCE_SIZE + 1 :].decode("utf-8")
        except UnicodeDecodeError:
            return None
        return nid if is_valid_node_id(nid) else None

    def handle_init(
        self,
        sk: str | bytes,
        rx_aad: str,
        tx_aad: str,
        channel_id: str,
        pkt: bytes,
        *,
        expected_node_id: str | None = None,
        activate_if_idle: bool = False,
        now_ms: int | None = None,
    ) -> tuple[bytes, str] | None:
        sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
        if not sk_bytes:
            return None
        rec = peek_record(pkt)
        if (
            rec is None
            or rec.ver_alg != self.expected_ver_alg
            or rec.flags != RecType.AUTH_INIT
            or rec.sid != 0
            or rec.seq != 0
        ):
            return None
        if len(rec.payload) < SEC_NONCE_SIZE + 1:
            return None
        nid_len = rec.payload[SEC_NONCE_SIZE]
        if nid_len > SEC_MAX_NODE_ID_LEN or len(rec.payload) != SEC_NONCE_SIZE + 1 + nid_len:
            return None
        try:
            nid = rec.payload[SEC_NONCE_SIZE + 1 :].decode("utf-8") if nid_len > 0 else ""
        except UnicodeDecodeError:
            return None
        if nid_len > 0 and not is_valid_node_id(nid):
            return None
        if expected_node_id is not None and expected_node_id != "" and nid != expected_node_id:
            return None
        if not verify_record_mac(pkt, sk_bytes, rx_aad):
            return None

        now = mono_ms() if now_ms is None else now_ms
        nonce_init = rec.payload[:SEC_NONCE_SIZE]
        self._pending_slots = [p for p in self._pending_slots if p.expires_ms > now]
        if self.active is not None and self._active_nonce_init and hmac.compare_digest(
            self._active_nonce_init, nonce_init
        ):
            return None
        for seen in self._seen_init_nonces:
            if hmac.compare_digest(seen, nonce_init):
                return None
        for slot in self._pending_slots:
            if hmac.compare_digest(slot.nonce_init, nonce_init):
                return None

        evict_idx: int | None = None
        if not (activate_if_idle and self.active is None):
            if len(self._pending_slots) >= _MAX_PENDING_SLOTS:
                oldest_idx = min(
                    range(len(self._pending_slots)),
                    key=lambda i: self._pending_slots[i].expires_ms,
                )
                if self._pending_slots[oldest_idx].expires_ms > now + (
                    PENDING_TTL_MS - PENDING_MIN_HOLD_MS
                ):
                    return None
                evict_idx = oldest_idx

        nonce_resp = secrets.token_bytes(SEC_NONCE_SIZE)
        sid, k_c2a, k_a2c = derive_session_keys(
            sk_bytes, nonce_init, nonce_resp, channel_id, encrypt=self.encrypt
        )
        resp_pkt = seal_record(
            RecType.AUTH_RESP,
            sid,
            0,
            sk_bytes,
            tx_aad,
            nonce_init + nonce_resp,
            ver_alg=self.expected_ver_alg,
        )
        next_keys = _SessionKeys(sid=sid, k_c2a=k_c2a, k_a2c=k_a2c, tx_seq=0, rx_win=ReplayWindow())
        self._seen_init_nonces.append(nonce_init)
        if activate_if_idle and self.active is None:
            self.active = next_keys
            self._active_nonce_init = nonce_init
            self._pending_slots.clear()
        else:
            new_slot = _PendingSlot(
                keys=next_keys, expires_ms=now + PENDING_TTL_MS, nonce_init=nonce_init
            )
            if evict_idx is not None:
                self._pending_slots[evict_idx] = new_slot
            else:
                self._pending_slots.append(new_slot)
        return resp_pkt, nid

    def handle_resp(
        self,
        sk: str | bytes,
        rx_aad: str,
        channel_id: str,
        pkt: bytes,
        *,
        now_ms: int | None = None,
    ) -> bool:
        if not self.hs_in_flight:
            return False
        sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
        if not sk_bytes:
            return False
        rec = peek_record(pkt)
        if (
            rec is None
            or rec.ver_alg != self.expected_ver_alg
            or rec.flags != RecType.AUTH_RESP
            or rec.sid == 0
            or rec.seq != 0
        ):
            return False
        if len(rec.payload) != SEC_NONCE_SIZE * 2:
            return False
        if not verify_record_mac(pkt, sk_bytes, rx_aad):
            return False
        nonce_init = rec.payload[:SEC_NONCE_SIZE]
        nonce_resp = rec.payload[SEC_NONCE_SIZE:]
        if not hmac.compare_digest(nonce_init, self.hs_nonce_init):
            return False
        sid, k_c2a, k_a2c = derive_session_keys(
            sk_bytes, nonce_init, nonce_resp, channel_id, encrypt=self.encrypt
        )
        if sid != rec.sid:
            return False
        if self.active is not None:
            now = mono_ms() if now_ms is None else now_ms
            self._prev = self.active
            self._prev_expires_ms = now + PENDING_TTL_MS
        else:
            self._prev = None
            self._prev_expires_ms = 0
        self.active = _SessionKeys(sid=sid, k_c2a=k_c2a, k_a2c=k_a2c, tx_seq=0, rx_win=ReplayWindow())
        self._active_nonce_init = nonce_init
        self._pending_slots.clear()
        self.hs_in_flight = False
        self.hs_nonce_init = b""
        return True

    @staticmethod
    def build_reset(
        sk: str | bytes, tx_aad: str, unknown_sid: int, *, encrypt: bool = False
    ) -> bytes:
        sk_bytes = sk.encode("utf-8") if isinstance(sk, str) else sk
        if not sk_bytes:
            raise ValueError("sk must be non-empty")
        sid_val = _assert_u64("unknown_sid", unknown_sid)
        if sid_val == 0:
            raise ValueError("unknown_sid must be non-zero")
        nonce = secrets.token_bytes(SEC_NONCE_SIZE)
        ver_alg = SEC_VER_ALG_AEAD if encrypt else SEC_VER_ALG
        return seal_record(RecType.AUTH_RESET, sid_val, 0, sk_bytes, tx_aad, nonce, ver_alg=ver_alg)

    def wrap_data(
        self,
        rec_type: RecType,
        tx_aad: str,
        payload: bytes,
    ) -> tuple[bytes, bool]:
        if self.active is None:
            raise RuntimeError("security session is not active")
        if rec_type not in (RecType.DATA_CTRL, RecType.DATA_FRAME):
            raise ValueError("invalid data record type")
        if self.active.tx_seq >= _U64_MAX:
            raise RuntimeError("security session sequence exhausted")
        next_seq = self.active.tx_seq + 1
        tx_key = self.active.k_a2c if self.is_agent else self.active.k_c2a
        if self.encrypt:
            pkt = seal_record_aead(rec_type, self.active.sid, next_seq, tx_key, tx_aad, payload)
        else:
            pkt = seal_record(rec_type, self.active.sid, next_seq, tx_key, tx_aad, payload)
        self.active.tx_seq = next_seq
        return pkt, next_seq >= REKEY_SEQ

    def _open_data_payload(self, pkt: bytes, rx_key: bytes, rx_aad: str, rec: SecRecord) -> bytes | None:
        if self.encrypt:
            return open_record_aead(pkt, rx_key, rx_aad)
        if not verify_record_mac(pkt, rx_key, rx_aad):
            return None
        return rec.payload

    def unwrap_data(
        self,
        rx_aad: str,
        pkt: bytes,
        *,
        now_ms: int | None = None,
    ) -> tuple[Literal["ok", "unknown_sid", "ver_mismatch", "err"], int, bytes, int]:
        rec = peek_record(pkt)
        if rec is None:
            return "err", 0, b"", 0
        if rec.flags not in (RecType.DATA_CTRL, RecType.DATA_FRAME):
            return "err", 0, b"", 0
        if rec.sid == 0 or rec.seq == 0:
            return "err", 0, b"", 0
        if rec.ver_alg != self.expected_ver_alg:
            return "ver_mismatch", 0, b"", 0

        now = mono_ms() if now_ms is None else now_ms
        if self._pending_slots:
            self._pending_slots = [p for p in self._pending_slots if p.expires_ms > now]
        if self._prev is not None and self._prev_expires_ms <= now:
            self._prev = None
            self._prev_expires_ms = 0

        for slot in self._pending_slots:
            if rec.sid == slot.keys.sid:
                rx_key = slot.keys.k_c2a if self.is_agent else slot.keys.k_a2c
                if not slot.keys.rx_win.check(rec.seq):
                    return "err", 0, b"", rec.sid
                pt = self._open_data_payload(pkt, rx_key, rx_aad, rec)
                if pt is None:
                    return "err", 0, b"", rec.sid
                slot.keys.rx_win.accept(rec.seq)
                if self.active is not None:
                    self._prev = self.active
                    self._prev_expires_ms = now + PENDING_TTL_MS
                else:
                    self._prev = None
                    self._prev_expires_ms = 0
                self.active = slot.keys
                self._active_nonce_init = slot.nonce_init
                self._pending_slots.clear()
                return "ok", rec.flags, pt, rec.sid

        if self.active is not None and rec.sid == self.active.sid:
            rx_key = self.active.k_c2a if self.is_agent else self.active.k_a2c
            if not self.active.rx_win.check(rec.seq):
                return "err", 0, b"", rec.sid
            pt = self._open_data_payload(pkt, rx_key, rx_aad, rec)
            if pt is None:
                return "err", 0, b"", rec.sid
            self.active.rx_win.accept(rec.seq)
            return "ok", rec.flags, pt, rec.sid

        if self._prev is not None and rec.sid == self._prev.sid:
            rx_key = self._prev.k_c2a if self.is_agent else self._prev.k_a2c
            if not self._prev.rx_win.check(rec.seq):
                return "err", 0, b"", rec.sid
            pt = self._open_data_payload(pkt, rx_key, rx_aad, rec)
            if pt is None:
                return "err", 0, b"", rec.sid
            self._prev.rx_win.accept(rec.seq)
            return "ok", rec.flags, pt, rec.sid

        return "unknown_sid", 0, b"", rec.sid
