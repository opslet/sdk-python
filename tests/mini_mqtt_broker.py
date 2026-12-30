# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Minimal in-process MQTT 3.1.1 broker for real C opslet <-> SDK MQTT integration tests."""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass, field


def _encode_rem_len(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out.append(byte)
        if n == 0:
            break
    return bytes(out)


async def _read_rem_len(reader: asyncio.StreamReader) -> int:
    mult = 1
    val = 0
    for _ in range(4):
        b = (await reader.readexactly(1))[0]
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            return val
        mult *= 128
    raise ValueError("malformed MQTT remaining length")


def _topic_matches(sub_filter: str, topic: str) -> bool:
    f_parts = sub_filter.split("/")
    t_parts = topic.split("/")
    i = 0
    while i < len(f_parts):
        fp = f_parts[i]
        if fp == "#":
            return True
        if i >= len(t_parts):
            return False
        if fp != "+" and fp != t_parts[i]:
            return False
        i += 1
    return i == len(t_parts)


@dataclass(eq=False)
class _ClientConn:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    client_id: str = ""
    subscriptions: dict[str, int] = field(default_factory=dict)
    will_topic: str | None = None
    will_payload: bytes = b""
    will_qos: int = 0
    will_retain: bool = False
    clean_disconnect: bool = False
    next_pid: int = 1

    def send_publish(self, topic: str, payload: bytes, qos: int = 0, retain: bool = False) -> None:
        t_bytes = topic.encode("utf-8")
        body = bytearray()
        body.extend(struct.pack("!H", len(t_bytes)))
        body.extend(t_bytes)
        if qos > 0:
            pid = self.next_pid
            self.next_pid = (self.next_pid % 65535) + 1
            body.extend(struct.pack("!H", pid))
        body.extend(payload)
        flags = (qos << 1) | (1 if retain else 0)
        pkt = bytes([0x30 | flags]) + _encode_rem_len(len(body)) + bytes(body)
        self.writer.write(pkt)


class MiniMqttBroker:
    """Lightweight MQTT 3.1.1 broker supporting QoS 0/1, +, #, Retain, and LWT."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self._clients: set[_ClientConn] = set()
        self._retained: dict[str, tuple[bytes, int]] = {}
        self.connects: list[str] = []
        self.subscribes: list[tuple[str, list[str]]] = []
        self.hold_connack: bool = False
        self.hold_suback: bool = False
        self._connack_gate: asyncio.Event | None = None
        self._suback_gate: asyncio.Event | None = None

    def set_hold_connack(self, hold: bool) -> None:
        self.hold_connack = hold
        if hold:
            self._connack_gate = asyncio.Event()
        elif self._connack_gate is not None:
            self._connack_gate.set()

    def set_hold_suback(self, hold: bool) -> None:
        self.hold_suback = hold
        if hold:
            self._suback_gate = asyncio.Event()
        elif self._suback_gate is not None:
            self._suback_gate.set()

    def drop_client(self, client_id: str) -> int:
        dropped = 0
        for cl in list(self._clients):
            if cl.client_id == client_id:
                try:
                    cl.writer.close()
                except Exception:
                    pass
                dropped += 1
        return dropped

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.port

    async def stop(self) -> None:
        for cl in list(self._clients):
            try:
                cl.writer.close()
            except Exception:
                pass
        self._clients.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _publish_all(self, topic: str, payload: bytes, qos: int, retain: bool) -> None:
        if retain:
            if payload:
                self._retained[topic] = (payload, qos)
            else:
                self._retained.pop(topic, None)
        for cl in list(self._clients):
            matched_qos: int | None = None
            for flt, sub_qos in cl.subscriptions.items():
                if _topic_matches(flt, topic):
                    q = min(qos, sub_qos)
                    if matched_qos is None or q > matched_qos:
                        matched_qos = q
            if matched_qos is not None:
                try:
                    cl.send_publish(topic, payload, qos=matched_qos, retain=False)
                except Exception:
                    pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        conn = _ClientConn(reader=reader, writer=writer)
        self._clients.add(conn)
        try:
            while True:
                first = (await reader.readexactly(1))[0]
                pkt_type = (first >> 4) & 0x0F
                flags = first & 0x0F
                rem_len = await _read_rem_len(reader)
                body = await reader.readexactly(rem_len) if rem_len > 0 else b""

                if pkt_type == 1:  # CONNECT
                    pos = 0
                    plen = struct.unpack_from("!H", body, pos)[0]
                    pos += 2 + plen
                    _proto_level = body[pos]
                    pos += 1
                    connect_flags = body[pos]
                    pos += 1
                    _keepalive = struct.unpack_from("!H", body, pos)[0]
                    pos += 2
                    cid_len = struct.unpack_from("!H", body, pos)[0]
                    pos += 2
                    conn.client_id = body[pos : pos + cid_len].decode("utf-8", errors="replace")
                    pos += cid_len
                    if connect_flags & 0x04:  # Will flag
                        wt_len = struct.unpack_from("!H", body, pos)[0]
                        pos += 2
                        conn.will_topic = body[pos : pos + wt_len].decode("utf-8")
                        pos += wt_len
                        wm_len = struct.unpack_from("!H", body, pos)[0]
                        pos += 2
                        conn.will_payload = body[pos : pos + wm_len]
                        pos += wm_len
                        conn.will_qos = (connect_flags >> 3) & 0x03
                        conn.will_retain = bool(connect_flags & 0x20)
                    self.connects.append(conn.client_id)
                    if self.hold_connack and self._connack_gate is not None:
                        await self._connack_gate.wait()
                    writer.write(b"\x20\x02\x00\x00")  # CONNACK ok
                    await writer.drain()

                elif pkt_type == 3:  # PUBLISH
                    qos = (flags >> 1) & 0x03
                    retain = bool(flags & 0x01)
                    tlen = struct.unpack_from("!H", body, 0)[0]
                    pos = 2
                    topic = body[pos : pos + tlen].decode("utf-8")
                    pos += tlen
                    pid = None
                    if qos > 0:
                        pid = struct.unpack_from("!H", body, pos)[0]
                        pos += 2
                    payload = body[pos:]
                    if qos == 1 and pid is not None:
                        writer.write(struct.pack("!BBH", 0x40, 2, pid))  # PUBACK
                        await writer.drain()
                    self._publish_all(topic, payload, qos, retain)

                elif pkt_type == 4:  # PUBACK
                    pass

                elif pkt_type == 8:  # SUBSCRIBE
                    pid = struct.unpack_from("!H", body, 0)[0]
                    pos = 2
                    granted: list[int] = []
                    new_filters: list[tuple[str, int]] = []
                    while pos < len(body):
                        flen = struct.unpack_from("!H", body, pos)[0]
                        pos += 2
                        flt = body[pos : pos + flen].decode("utf-8")
                        pos += flen
                        req_qos = body[pos] & 0x03
                        pos += 1
                        g = min(req_qos, 1)
                        conn.subscriptions[flt] = g
                        granted.append(g)
                        new_filters.append((flt, g))
                    self.subscribes.append((conn.client_id, [flt for flt, _ in new_filters]))
                    if self.hold_suback and self._suback_gate is not None:
                        await self._suback_gate.wait()
                    suback_body = struct.pack("!H", pid) + bytes(granted)
                    writer.write(b"\x90" + _encode_rem_len(len(suback_body)) + suback_body)
                    # Deliver matching retained messages
                    for flt, g in new_filters:
                        for r_topic, (r_payload, r_qos) in list(self._retained.items()):
                            if _topic_matches(flt, r_topic):
                                conn.send_publish(r_topic, r_payload, qos=min(g, r_qos), retain=True)
                    await writer.drain()

                elif pkt_type == 12:  # PINGREQ
                    writer.write(b"\xd0\x00")  # PINGRESP
                    await writer.drain()

                elif pkt_type == 14:  # DISCONNECT
                    conn.clean_disconnect = True
                    break
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self._clients.discard(conn)
            if not conn.clean_disconnect and conn.will_topic:
                self._publish_all(
                    conn.will_topic, conn.will_payload, conn.will_qos, conn.will_retain
                )
            try:
                writer.close()
            except Exception:
                pass
