# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Multi-controller MQTT session tests (no C binary required)."""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from typing import Any

import paho.mqtt.client as mqtt
import pytest

from opslet_sdk import ConsoleHub, Envelope, MqttBridge, sec
from opslet_sdk.sec import RecType, SecSession, peek_record

from mini_mqtt_broker import MiniMqttBroker

TOKEN = "mqtt-multi-controller-token"
PREFIX = "opslet"
NODE_ID = "node-mq"


def _cd(ctrl: str, node: str = NODE_ID) -> str:
    return f"mqtt:c2a:{PREFIX}/{node}/c/{ctrl}/ctrl/down"


def _cu(ctrl: str, node: str = NODE_ID) -> str:
    return f"mqtt:a2c:{PREFIX}/{node}/c/{ctrl}/ctrl/up"


def _ch(ctrl: str, node: str = NODE_ID) -> str:
    return f"mqtt:{PREFIX}/{node}/c/{ctrl}"


def _handshake_pair(ctrl: str) -> tuple[SecSession, SecSession]:
    client_sec = SecSession(is_agent=False)
    agent_sec = SecSession(is_agent=True)
    init = client_sec.build_init(TOKEN, _cd(ctrl), NODE_ID)
    res = agent_sec.handle_init(
        TOKEN,
        _cd(ctrl),
        _cu(ctrl),
        _ch(ctrl),
        init,
        expected_node_id=NODE_ID,
        activate_if_idle=False,
    )
    assert res is not None
    assert client_sec.handle_resp(TOKEN, _cu(ctrl), _ch(ctrl), res[0]) is True
    return client_sec, agent_sec


class FakeAgent:
    """Agent-side peer that keeps one SecSession per ctrl_id slot."""

    def __init__(self, node_id: str = NODE_ID, token: str = TOKEN) -> None:
        self.node_id = node_id
        self.token = token
        self.sessions: dict[str, SecSession] = {}
        self.auth_inits: dict[str, int] = {}
        self.info_counts: dict[str, int] = {}
        self.ping_count = 0
        self.reset_on_first_info: set[str] = set()
        self.drop_auth_init: set[str] = set()
        self.drop_pings = False
        self._subscribed = threading.Event()
        self.client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"fake-agent-{uuid.uuid4().hex[:8]}",
            protocol=mqtt.MQTTv311,
            clean_session=True,
        )
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message

    async def start(self, host: str, port: int) -> None:
        await asyncio.to_thread(self._connect_and_wait, host, port)

    def _connect_and_wait(self, host: str, port: int) -> None:
        self.client.connect(host, port, keepalive=30)
        self.client.loop_start()
        if not self._subscribed.wait(5.0):
            raise RuntimeError("fake agent failed to subscribe")

    async def stop(self) -> None:
        await asyncio.to_thread(self._disconnect)

    def _disconnect(self) -> None:
        try:
            self.client.disconnect()
        except Exception:
            pass
        try:
            self.client.loop_stop()
        except Exception:
            pass

    def _on_connect(
        self, client: Any, userdata: Any, flags: Any, reason_code: Any, properties: Any = None
    ) -> None:
        if int(getattr(reason_code, "value", reason_code)) != 0:
            return
        client.subscribe([(f"{PREFIX}/+/c/+/ctrl/down", 1)])

    def _on_subscribe(
        self, client: Any, userdata: Any, mid: Any, reason_codes: Any, properties: Any = None
    ) -> None:
        self._subscribed.set()

    def _on_message(self, client: Any, userdata: Any, msg: Any) -> None:
        prefix_slash = f"{PREFIX}/"
        topic = str(msg.topic)
        if not topic.startswith(prefix_slash):
            return
        parts = topic[len(prefix_slash) :].split("/")
        if len(parts) != 5 or parts[1] != "c" or parts[3] != "ctrl" or parts[4] != "down":
            return
        node_id, ctrl = parts[0], parts[2]
        if node_id != self.node_id:
            return
        payload = bytes(msg.payload)
        rec = peek_record(payload)
        if rec is None:
            return

        if rec.flags == RecType.AUTH_INIT:
            if ctrl in self.drop_auth_init:
                return
            if SecSession.parse_init_node_id(payload) != node_id:
                return
            agent_sec = self.sessions.get(ctrl)
            if agent_sec is None:
                agent_sec = SecSession(is_agent=True)
                self.sessions[ctrl] = agent_sec
            res = agent_sec.handle_init(
                self.token,
                _cd(ctrl, node_id),
                _cu(ctrl, node_id),
                _ch(ctrl, node_id),
                payload,
                expected_node_id=node_id,
                activate_if_idle=False,
            )
            if res is not None:
                self.auth_inits[ctrl] = self.auth_inits.get(ctrl, 0) + 1
                self.client.publish(f"{PREFIX}/{node_id}/c/{ctrl}/ctrl/up", res[0], qos=1)
            return

        if rec.flags != RecType.DATA_CTRL:
            return
        agent_sec = self.sessions.get(ctrl)
        if agent_sec is None:
            return
        status, rec_type, inner, _sid = agent_sec.unwrap_data(_cd(ctrl, node_id), payload)
        if status != "ok" or rec_type != RecType.DATA_CTRL:
            return
        env = Envelope.from_json(inner)
        if env.op == "sys.info":
            if ctrl in self.reset_on_first_info:
                self.reset_on_first_info.discard(ctrl)
                pkt = SecSession.build_reset(self.token, _cu(ctrl, node_id), agent_sec.active_sid)
                agent_sec.reset()
                self.client.publish(f"{PREFIX}/{node_id}/c/{ctrl}/ctrl/up", pkt, qos=1)
                return
            self.info_counts[ctrl] = self.info_counts.get(ctrl, 0) + 1
            self._reply(
                ctrl,
                agent_sec,
                env,
                {
                    "node_id": node_id,
                    "hostname": "fake-host",
                    "os": "linux",
                    "arch": "x64",
                    "version": "test",
                    "caps": [],
                    "limits": {},
                },
            )
        elif env.op == "sys.ping":
            self.ping_count += 1
            if self.drop_pings:
                return
            self._reply(
                ctrl, agent_sec, env, {"uptime_sec": 1, "active_tasks": 0, "active_xfers": 0}
            )

    def _reply(
        self, ctrl: str, agent_sec: SecSession, req: Envelope, data: dict[str, Any]
    ) -> None:
        resp = Envelope.resp_ok(req.id, req.op, data)
        wrapped, _ = agent_sec.wrap_data(
            RecType.DATA_CTRL, _cu(ctrl), resp.to_json().encode("utf-8")
        )
        self.client.publish(f"{PREFIX}/{self.node_id}/c/{ctrl}/ctrl/up", wrapped, qos=1)

    def send_auth_reset(self, ctrl: str) -> None:
        agent_sec = self.sessions[ctrl]
        assert agent_sec.is_ready
        pkt = SecSession.build_reset(self.token, _cu(ctrl), agent_sec.active_sid)
        self.client.publish(f"{PREFIX}/{self.node_id}/c/{ctrl}/ctrl/up", pkt, qos=1)

    def publish_status(self, online: bool, *, retain: bool = False) -> None:
        self.client.publish(
            f"{PREFIX}/{self.node_id}/status",
            json.dumps({"node_id": self.node_id, "online": online}),
            qos=1,
            retain=retain,
        )


async def _wait_for(predicate, timeout: float = 5.0, interval: float = 0.05) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        result = predicate()
        if asyncio.iscoroutine(result):
            result = await result
        if result:
            return
        await asyncio.sleep(interval)
    raise AssertionError("condition not met before timeout")


def test_identifiers_are_validated_strictly() -> None:
    assert sec.is_valid_ctrl_id("c-4f8a9c01e2b37d6510aa98ef")
    assert sec.is_valid_ctrl_id("A.b_c-9")
    assert not sec.is_valid_ctrl_id("")
    assert not sec.is_valid_ctrl_id("c/abc")
    assert not sec.is_valid_ctrl_id("c+abc")
    assert not sec.is_valid_ctrl_id("c:abc")
    assert not sec.is_valid_ctrl_id("x" * 65)

    assert sec.is_valid_mqtt_prefix("opslet")
    assert sec.is_valid_mqtt_prefix("tenant/opslet")
    assert not sec.is_valid_mqtt_prefix("")
    assert not sec.is_valid_mqtt_prefix("/opslet")
    assert not sec.is_valid_mqtt_prefix("opslet/")
    assert not sec.is_valid_mqtt_prefix("a//b")
    assert not sec.is_valid_mqtt_prefix("a+b")
    assert not sec.is_valid_mqtt_prefix("a#b")
    assert not sec.is_valid_mqtt_prefix("a b")
    assert not sec.is_valid_mqtt_prefix("x" * 128)

    assert sec.is_valid_node_id("node-mq:1")
    assert not sec.is_valid_node_id("node/mq")


def test_verify_reset_requires_active_sid_and_sk_mac() -> None:
    ctrl = "c-reset-test"
    client_sec, _agent_sec = _handshake_pair(ctrl)
    reset = SecSession.build_reset(TOKEN, _cu(ctrl), client_sec.active_sid)

    assert client_sec.verify_reset(TOKEN, _cu(ctrl), reset) is True
    assert client_sec.verify_reset(TOKEN, _cu("c-other"), reset) is False
    assert client_sec.verify_reset("wrong-token", _cu(ctrl), reset) is False

    wrong_sid = SecSession.build_reset(TOKEN, _cu(ctrl), client_sec.active_sid + 1)
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), wrong_sid) is False

    tampered = bytearray(reset)
    tampered[20] ^= 0x01
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), bytes(tampered)) is False

    tampered_mac = bytearray(reset)
    tampered_mac[-1] ^= 0x01
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), bytes(tampered_mac)) is False

    sk_bytes = TOKEN.encode("utf-8")
    short_payload = sec.seal_record(
        RecType.AUTH_RESET,
        client_sec.active_sid,
        0,
        sk_bytes,
        _cu(ctrl),
        b"\xaa" * (sec.SEC_NONCE_SIZE - 1),
    )
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), short_payload) is False

    bad_seq = sec.seal_record(
        RecType.AUTH_RESET,
        client_sec.active_sid,
        1,
        sk_bytes,
        _cu(ctrl),
        b"\xbb" * sec.SEC_NONCE_SIZE,
    )
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), bad_seq) is False

    bad_flags = sec.seal_record(
        RecType.DATA_CTRL,
        client_sec.active_sid,
        0,
        sk_bytes,
        _cu(ctrl),
        b"\xcc" * sec.SEC_NONCE_SIZE,
    )
    assert client_sec.verify_reset(TOKEN, _cu(ctrl), bad_flags) is False

    with pytest.raises(ValueError, match="non-zero"):
        SecSession.build_reset(TOKEN, _cu(ctrl), 0)

    client_sec.clear_active()
    assert client_sec.is_ready is False
    assert client_sec.active_sid == 0

    client_sec.cancel_handshake()
    assert client_sec.hs_in_flight is False


def test_cross_ctrl_sessions_cannot_unwrap_each_other() -> None:
    alpha, _ = _handshake_pair("c-alpha")
    bravo, bravo_agent = _handshake_pair("c-bravo")
    assert alpha.active_sid != bravo.active_sid

    data, _ = alpha.wrap_data(RecType.DATA_CTRL, _cd("c-alpha"), b'{"v":1}')
    status, _rtype, _inner, _sid = bravo_agent.unwrap_data(_cd("c-bravo"), data)
    assert status != "ok"


def test_bridge_rejects_invalid_controller_id_and_prefix() -> None:
    hub = ConsoleHub(token=TOKEN)
    with pytest.raises(ValueError):
        MqttBridge(hub, "mqtt://127.0.0.1:1883", controller_id="bad/id")
    with pytest.raises(ValueError):
        MqttBridge(hub, "mqtt://127.0.0.1:1883", prefix="a+b")
    bridge = MqttBridge(hub, "mqtt://127.0.0.1:1883")
    assert bridge.controller_id.startswith("c-")
    assert len(bridge.controller_id) == 26


async def test_two_bridges_share_one_broker_and_one_node() -> None:
    broker = MiniMqttBroker()
    port = await broker.start()
    url = f"mqtt://127.0.0.1:{port}"
    agent = FakeAgent()
    hubs = [ConsoleHub(token=TOKEN), ConsoleHub(token=TOKEN)]
    bridges = [
        MqttBridge(hubs[0], url, prefix=PREFIX, controller_id="c-aaaa"),
        MqttBridge(hubs[1], url, prefix=PREFIX, controller_id="c-bbbb"),
    ]
    offline_events: list[str] = []
    try:
        await agent.start("127.0.0.1", port)
        hubs[0].on_node_offline(lambda n: offline_events.append(f"a:{n.node_id}"))
        hubs[1].on_node_offline(lambda n: offline_events.append(f"b:{n.node_id}"))
        await bridges[0].start()
        await bridges[1].start()
        assert bridges[0].controller_id == "c-aaaa"
        assert bridges[1].controller_id == "c-bbbb"

        agent.publish_status(True, retain=True)

        node_a = await hubs[0].wait_for_node(NODE_ID, timeout=5.0)
        node_b = await hubs[1].wait_for_node(NODE_ID, timeout=5.0)
        assert node_a.transport_type == "mqtt"
        assert node_b.transport_type == "mqtt"
        assert len(agent.sessions) == 2
        assert sorted(agent.auth_inits) == ["c-aaaa", "c-bbbb"]

        assert (await node_a.rpc("sys.info", {}))["node_id"] == NODE_ID
        assert (await node_b.rpc("sys.info", {}))["node_id"] == NODE_ID

        # Forged online:true on live sessions must probe, never re-handshake.
        inits_before = dict(agent.auth_inits)
        pings_before = agent.ping_count
        agent.publish_status(True)
        await _wait_for(lambda: agent.ping_count >= pings_before + 2)
        assert agent.auth_inits["c-aaaa"] == inits_before["c-aaaa"]
        assert agent.auth_inits["c-bbbb"] == inits_before["c-bbbb"]

        # Forged online:false right after a probe must fire a trailing delayed probe and keep node online.
        pings_after_true = agent.ping_count
        agent.publish_status(False)
        await _wait_for(lambda: agent.ping_count >= pings_after_true + 2, timeout=6.0)
        assert offline_events == []
        assert (await node_a.rpc("sys.ping", {}))["active_tasks"] == 0

        # Agent-issued AUTH_RESET => transparent re-handshake, no offline event.
        info_before = agent.info_counts.get("c-aaaa", 0)
        inits_before_reset = agent.auth_inits["c-aaaa"]
        agent.send_auth_reset("c-aaaa")
        await _wait_for(lambda: agent.auth_inits["c-aaaa"] > inits_before_reset)
        await _wait_for(lambda: agent.info_counts.get("c-aaaa", 0) > info_before)
        await _wait_for(lambda: node_a.rpc("sys.ping", {}), timeout=6.0, interval=0.2)
        assert offline_events == []
        assert hubs[0].get_node(NODE_ID).online is True

        # Other controller session untouched.
        assert (await node_b.rpc("sys.info", {}))["node_id"] == NODE_ID
        assert agent.auth_inits["c-bbbb"] == inits_before["c-bbbb"]
    finally:
        for bridge in bridges:
            try:
                await bridge.stop()
            except Exception:
                pass
        for hub in hubs:
            try:
                await hub.close()
            except Exception:
                pass
        await agent.stop()
        await broker.stop()


async def test_auth_reset_during_sys_info_recovers_and_failed_recovery_marks_offline() -> None:
    broker = MiniMqttBroker()
    port = await broker.start()
    url = f"mqtt://127.0.0.1:{port}"
    agent = FakeAgent()
    hub = ConsoleHub(token=TOKEN)
    bridge = MqttBridge(hub, url, prefix=PREFIX, controller_id="c-reset1")
    offline_events: list[str] = []
    try:
        await agent.start("127.0.0.1", port)
        hub.on_node_offline(lambda n: offline_events.append(n.node_id))
        await bridge.start()

        # Agent replies AUTH_RESET to the first sys.info during activation.
        agent.reset_on_first_info.add("c-reset1")
        agent.publish_status(True, retain=True)

        node = await hub.wait_for_node(NODE_ID, timeout=6.0)
        assert agent.auth_inits.get("c-reset1", 0) >= 2
        assert (await node.rpc("sys.ping", {}))["active_tasks"] == 0
        assert offline_events == []

        # Wait past _AUTH_RESET_MIN_INTERVAL_MS (1s), then drop AUTH_INIT on recovery:
        # AUTH_RESET must clear active sid and mark node offline after handshake fails.
        await asyncio.sleep(1.1)
        agent.drop_auth_init.add("c-reset1")
        agent.send_auth_reset("c-reset1")
        await _wait_for(lambda: NODE_ID in offline_events, timeout=8.0)
        assert hub.get_node(NODE_ID).online is False

        # Confirm hs_in_flight is not wedged: once agent accepts AUTH_INIT again, online:true recovers.
        agent.drop_auth_init.discard("c-reset1")
        agent.publish_status(True)
        await _wait_for(lambda: hub.get_node(NODE_ID).online is True, timeout=5.0)
        assert (await hub.get_node(NODE_ID).rpc("sys.ping", {}))["active_tasks"] == 0
    finally:
        try:
            await bridge.stop()
        except Exception:
            pass
        try:
            await hub.close()
        except Exception:
            pass
        await agent.stop()
        await broker.stop()