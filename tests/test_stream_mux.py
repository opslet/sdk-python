# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Security, boundary, truncation, and resource-leak regression tests for Python SDK."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any
import pytest
from opslet_sdk import (
    ConsoleHub,
    Envelope,
    ErrorCode,
    Frame,
    OpsletError,
    StreamKind,
)
from opslet_sdk._mux import (
    _MAX_CLOSED_STREAMS,
    _MAX_EARLY_EVENTS_PER_STREAM,
    _MAX_EARLY_FRAMES_PER_STREAM,
    _MAX_EARLY_STREAMS,
    _StreamMux,
)
from opslet_sdk._task import RemoteTask
from opslet_sdk.console import StagedFile
from opslet_sdk.protocol import FLAG_EOF
from opslet_sdk.xfer import SlidingWindowSender, StreamFileReceiver
from opslet_sdk.sec import EMPTY_SHA256_HEX
from _resilience_helpers import TOKEN, _noop_mux_rpc


async def test_stream_mux_closed_tombstones_drop_late_traffic_and_evict_fifo() -> None:
    mux = _StreamMux()
    task = RemoteTask("t-10", 10, rpc_fn=_noop_mux_rpc)
    mux.register_task(10, task)
    mux.unregister_task(10, task)

    # Late frames/events for a closed stream must be dropped rather than leaking into early buffers.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=10, seq=0, payload=b"late"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-10", "stream_id": 10, "exit_code": 0})
    )
    assert 10 not in mux.early_frames
    assert 10 not in mux.early_events

    # Registering and closing _MAX_CLOSED_STREAMS additional streams evicts sid=10 in FIFO order.
    for sid in range(11, 11 + _MAX_CLOSED_STREAMS):
        t = RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc)
        mux.register_task(sid, t)
        mux.unregister_task(sid, t)

    assert len(mux._closed_streams) == _MAX_CLOSED_STREAMS
    assert 10 not in mux._closed_streams
    newest_sid = 10 + _MAX_CLOSED_STREAMS
    assert newest_sid in mux._closed_streams

    # Newest closed stream still drops late traffic; evicted sid=10 can buffer again.
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=newest_sid, seq=0, payload=b"late")
    )
    assert newest_sid not in mux.early_frames
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=10, seq=0, payload=b"new"))
    assert len(mux.early_frames[10]) == 1


async def test_stream_mux_reregister_and_fail_all_clear_tombstones() -> None:
    mux = _StreamMux()
    old_task = RemoteTask("t-old", 20, rpc_fn=_noop_mux_rpc)
    mux.register_task(20, old_task)
    mux.unregister_task(20, old_task)
    assert 20 in mux._closed_streams

    # Re-registering the same stream_id clears its tombstone and restores delivery.
    received: list[bytes] = []
    new_task = RemoteTask(
        "t-new",
        20,
        rpc_fn=_noop_mux_rpc,
        on_stdout=lambda data: received.append(data),
    )
    mux.register_task(20, new_task)
    assert 20 not in mux._closed_streams
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=20, seq=0, payload=b"ok", flags=FLAG_EOF)
    )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-new", "stream_id": 20, "exit_code": 0})
    )
    res = await new_task.wait()
    assert res.exit_code == 0
    assert received == [b"ok"]

    # fail_all() clears all tombstones so stream IDs reset after reconnect can buffer early traffic.
    t21 = RemoteTask("t-21", 21, rpc_fn=_noop_mux_rpc)
    mux.register_task(21, t21)
    mux.unregister_task(21, t21)
    t22 = RemoteTask("t-22", 22, rpc_fn=_noop_mux_rpc)
    mux.register_task(22, t22)
    assert 21 in mux._closed_streams

    mux.fail_all("connection reset")
    assert len(mux._closed_streams) == 0

    # Stale unregister for a consumer already cleared by fail_all() must not re-tombstone its sid.
    mux.unregister_task(22, t22)
    assert 22 not in mux._closed_streams

    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=21, seq=0, payload=b"early"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-21b", "stream_id": 21, "exit_code": 0})
    )
    assert len(mux.early_frames[21]) == 1
    assert len(mux.early_events[21]) == 1


async def test_stream_mux_early_overflow_fails_stream_explicitly(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    mux = _StreamMux()

    # 1. Early frame overflow (>64) logs once and fails RemoteTask explicitly on flush_early
    #    even when EOF and exec.exit(0) were sent before registration.
    with caplog.at_level(logging.WARNING, logger="opslet_sdk.mux"):
        for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 3):
            flags = FLAG_EOF if seq == _MAX_EARLY_FRAMES_PER_STREAM + 2 else 0
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=30, seq=seq, payload=b"x", flags=flags)
            )
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-30", "stream_id": 30, "exit_code": 0})
        )
    frame_warnings = [r for r in caplog.records if "stream 30" in r.getMessage()]
    assert len(frame_warnings) == 1
    assert len(mux.early_frames[30]) == _MAX_EARLY_FRAMES_PER_STREAM

    task = RemoteTask(
        "t-30",
        30,
        rpc_fn=_noop_mux_rpc,
        on_cleanup=lambda: mux.unregister_task(30, task),
    )
    mux.register_task(30, task)
    await mux.flush_early(30)

    with pytest.raises(OpsletError) as ei_task:
        await task.wait()
    assert ei_task.value.code == ErrorCode.INTERNAL_ERROR
    assert "early frame buffer exceeded limit" in str(ei_task.value)
    assert 30 not in mux.early_frames
    assert 30 not in mux.early_events
    assert 30 not in mux._overflowed_streams
    assert 30 in mux._closed_streams

    # 2. Early event overflow (>32) logs once and fails StreamFileReceiver explicitly on flush_early.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="opslet_sdk.mux"):
        for idx in range(_MAX_EARLY_EVENTS_PER_STREAM + 3):
            await mux.dispatch_event(
                Envelope.event(
                    "file.seg.hash",
                    {
                        "xfer_id": "x-31",
                        "stream_id": 31,
                        "seg_idx": idx,
                        "offset": 0,
                        "len": 0,
                        "sha256": EMPTY_SHA256_HEX,
                        "eof": False,
                    },
                )
            )
    event_warnings = [r for r in caplog.records if "stream 31" in r.getMessage()]
    assert len(event_warnings) == 1
    assert len(mux.early_events[31]) == _MAX_EARLY_EVENTS_PER_STREAM

    receiver = StreamFileReceiver(
        stream_id=31,
        xfer_id="x-31",
        local_dst=tmp_path / "overflow.bin",
        idle_timeout=1.0,
    )
    mux.register_receiver(31, receiver)
    await mux.flush_early(31)

    # Overflow must immediately unregister receiver, record tombstone, and drop late traffic.
    assert 31 not in mux.stream_receivers
    assert 31 in mux._closed_streams
    assert 31 not in mux.early_events
    assert 31 not in mux._overflowed_streams
    await mux.dispatch_frame(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=31, seq=0, payload=b"late")
    )
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-31", "stream_id": 31, "size": 0})
    )
    assert 31 not in mux.early_frames
    assert 31 not in mux.early_events
    with pytest.raises(OpsletError) as ei_rcv:
        await receiver.wait()
    assert ei_rcv.value.code == ErrorCode.INTERNAL_ERROR
    assert "early event buffer exceeded limit" in str(ei_rcv.value)

    # 3. SlidingWindowSender overflow immediately unregisters, tombstones, drops late traffic,
    #    and fails send() before consuming the source iterator.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 2):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.FILE_ACK, stream_id=32, seq=seq, payload=b"")
        )
    sender = SlidingWindowSender(stream_id=32, xfer_id="x-32", chunk_size=65536, window=4)
    mux.register_sender(32, sender)
    # Packets arriving between register and flush_early for an overflowed stream must be dropped.
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-32", "stream_id": 32, "size": 0})
    )
    assert sender.remote_done is False
    assert 32 not in mux.early_events
    await mux.flush_early(32)
    assert 32 not in mux.stream_senders
    assert 32 in mux._closed_streams
    await mux.dispatch_frame(Frame(kind=StreamKind.FILE_ACK, stream_id=32, seq=99, payload=b""))
    await mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-32", "stream_id": 32, "size": 0})
    )
    assert 32 not in mux.early_frames
    assert 32 not in mux.early_events

    consumed = False

    async def _never_consumed_source():
        nonlocal consumed
        consumed = True
        yield b"data"

    async def _noop_send_frame(_frame: Frame) -> None:
        return None

    with pytest.raises(OpsletError) as ei_snd:
        await sender.send(_never_consumed_source(), _noop_send_frame)
    assert ei_snd.value.code == ErrorCode.INTERNAL_ERROR
    assert "early frame buffer exceeded limit" in str(ei_snd.value)
    assert consumed is False

    # 4. StagedFile extra consumer overflow removes staged maps, tombstones, cleans up temp file,
    #    fails done_future, and drops late frames/events.
    hub = ConsoleHub(token=TOKEN)
    await hub.handle_http_poll("node-ovf", {"node": {"node_id": "node-ovf"}})
    sess = hub._sessions["node-ovf"]
    for idx in range(_MAX_EARLY_EVENTS_PER_STREAM + 2):
        await sess.mux.dispatch_event(
            Envelope.event("file.done", {"xfer_id": "x-33", "stream_id": 33, "size": idx})
        )
    staged_tmp = tmp_path / "staged_overflow.tmp"
    staged_tmp.write_bytes(b"stage")
    done_fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    staged = StagedFile(
        node_id="node-ovf",
        xfer_id="x-33",
        stream_id=33,
        total_size=5,
        mtime_ms=0,
        file_path=staged_tmp,
        raw_bytes=None,
        temp_file_owned=True,
        done_future=done_fut,
    )
    sess.staged_by_xfer["x-33"] = staged
    sess.staged_by_stream[33] = staged
    sess.mux.register_extra(33)
    await sess.mux.flush_early(33)

    assert "x-33" not in sess.staged_by_xfer
    assert 33 not in sess.staged_by_stream
    assert 33 in sess.mux._closed_streams
    assert not staged_tmp.exists()
    await sess.mux.dispatch_frame(
        Frame(kind=StreamKind.FILE_CHUNK, stream_id=33, seq=0, payload=b"late")
    )
    await sess.mux.dispatch_event(
        Envelope.event("file.done", {"xfer_id": "x-33", "stream_id": 33, "size": 5})
    )
    assert 33 not in sess.mux.early_frames
    assert 33 not in sess.mux.early_events
    with pytest.raises(OpsletError) as ei_st:
        await done_fut
    assert ei_st.value.code == ErrorCode.INTERNAL_ERROR
    assert "early event buffer exceeded limit" in str(ei_st.value)
    await hub.close()

    # 5. Overflow tracking stays bounded under unregistered stream flood.
    for sid in range(100, 100 + _MAX_EARLY_STREAMS + 20):
        for seq in range(_MAX_EARLY_FRAMES_PER_STREAM + 1):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=seq, payload=b"f")
            )
    assert len(mux.early_frames) <= _MAX_EARLY_STREAMS
    assert len(mux._overflowed_streams) <= _MAX_EARLY_STREAMS


async def test_stream_mux_flush_early_stops_when_unregistered_mid_flush() -> None:
    mux = _StreamMux()
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=40, seq=seq, payload=f"p{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-40", "stream_id": 40, "exit_code": 0})
    )

    seen: list[bytes] = []

    def _on_stdout(chunk: bytes) -> None:
        seen.append(chunk)
        # Unregister mid-flush after the first frame.
        mux.unregister_task(40, task)

    task = RemoteTask("t-40", 40, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout)
    mux.register_task(40, task)
    await mux.flush_early(40)

    assert seen == [b"p0"]
    assert 40 not in mux.early_frames
    assert 40 not in mux.early_events
    assert 40 in mux._closed_streams
    assert task._exit_data is None


async def test_stream_mux_flush_early_error_cancel_concurrent_order_and_reset_gen() -> None:
    mux = _StreamMux()

    # 1. Exception during flush_early clears residual early queues so subsequent dispatch never deadlocks.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=60, seq=seq, payload=f"f{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-60", "stream_id": 60, "exit_code": 0})
    )

    fail_first = True
    seen60: list[bytes] = []

    class _ThrowingTask:
        async def on_frame(self, frame: Frame) -> None:
            nonlocal fail_first
            if fail_first:
                fail_first = False
                raise RuntimeError("boom-in-flush")
            seen60.append(frame.payload)

        def on_exit(self, _data: dict[str, Any]) -> None:
            pass

        def on_disconnect(self, _reason: str) -> None:
            pass

    task60 = _ThrowingTask()
    mux.register_task(60, task60)  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="boom-in-flush"):
        await mux.flush_early(60)
    assert 60 not in mux.early_frames
    assert 60 not in mux.early_events

    async def _post_error_dispatch() -> None:
        for seq in range(10, 10 + _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=60, seq=seq, payload=b"ok")
            )

    await asyncio.wait_for(_post_error_dispatch(), timeout=1.0)
    assert len(seen60) == _MAX_EARLY_FRAMES_PER_STREAM + 5
    mux.unregister_task(60, task60)

    # 2. Cancelled flush_early clears residual early queues so subsequent dispatch never deadlocks.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=61, seq=seq, payload=f"c{seq}".encode())
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-61", "stream_id": 61, "exit_code": 0})
    )
    started61 = asyncio.Event()
    gate61 = asyncio.Event()

    async def _on_stdout_61(_chunk: bytes) -> None:
        started61.set()
        await gate61.wait()

    task61 = RemoteTask("t-61", 61, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_61)
    mux.register_task(61, task61)
    flush_task = asyncio.create_task(mux.flush_early(61))
    await started61.wait()
    flush_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await flush_task
    assert 61 not in mux.early_frames
    assert 61 not in mux.early_events

    gate61.set()

    async def _post_cancel_dispatch() -> None:
        for seq in range(10, 10 + _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=61, seq=seq, payload=b"ok")
            )

    await asyncio.wait_for(_post_cancel_dispatch(), timeout=1.0)
    mux.unregister_task(61, task61)

    # 3. Concurrent flush_early calls on the same stream_id serialize and preserve strict FIFO order.
    for seq in range(3):
        await mux.dispatch_frame(
            Frame(
                kind=StreamKind.STDOUT,
                stream_id=62,
                seq=seq,
                payload=f"p{seq}".encode(),
                flags=FLAG_EOF if seq == 2 else 0,
            )
        )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-62", "stream_id": 62, "exit_code": 0})
    )
    order62: list[str] = []

    async def _on_stdout_62(chunk: bytes) -> None:
        await asyncio.sleep(0)
        order62.append(chunk.decode())

    task62 = RemoteTask("t-62", 62, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_62)
    orig_on_exit = task62.on_exit

    def _wrapped_on_exit(data: dict[str, Any]) -> None:
        order62.append("exit")
        orig_on_exit(data)

    task62.on_exit = _wrapped_on_exit  # type: ignore[method-assign]
    mux.register_task(62, task62)

    await asyncio.gather(mux.flush_early(62), mux.flush_early(62))
    res62 = await task62.wait()
    assert res62.exit_code == 0
    assert order62 == ["p0", "p1", "p2", "exit"]
    mux.unregister_task(62, task62)

    # 4. Registered stream with early queue and no active flusher stays bounded instead of deadlocking.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=63, seq=0, payload=b"e0"))
    task63 = RemoteTask("t-63", 63, rpc_fn=_noop_mux_rpc)
    mux.register_task(63, task63)

    async def _no_flusher_flood() -> None:
        for seq in range(1, _MAX_EARLY_FRAMES_PER_STREAM + 5):
            await mux.dispatch_frame(
                Frame(kind=StreamKind.STDOUT, stream_id=63, seq=seq, payload=b"x")
            )

    await asyncio.wait_for(_no_flusher_flood(), timeout=1.0)
    assert len(mux.early_frames[63]) == _MAX_EARLY_FRAMES_PER_STREAM
    await mux.flush_early(63)
    with pytest.raises(OpsletError, match="early frame buffer exceeded limit"):
        await task63.wait()

    # 5. Old flush_early suspended across fail_all does not clobber new-generation early buffers.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, payload=b"old0"))
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=1, seq=1, payload=b"old1"))
    old_started = asyncio.Event()
    old_gate = asyncio.Event()

    async def _on_old_stdout(_chunk: bytes) -> None:
        old_started.set()
        await old_gate.wait()

    old_task = RemoteTask("t-old-1", 1, rpc_fn=_noop_mux_rpc, on_stdout=_on_old_stdout)
    mux.register_task(1, old_task)
    old_flush = asyncio.create_task(mux.flush_early(1))
    await old_started.wait()

    mux.fail_all("reconnecting")
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=1, seq=0, payload=b"new0", flags=FLAG_EOF)
    )
    old_gate.set()
    await old_flush
    assert len(mux.early_frames[1]) == 1

    new_task = RemoteTask("t-new-1", 1, rpc_fn=_noop_mux_rpc)
    mux.register_task(1, new_task)
    await mux.flush_early(1)
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-new-1", "stream_id": 1, "exit_code": 0})
    )
    new_res = await new_task.wait()
    assert new_res.exit_code == 0
    assert new_res.stdout == "new0"


async def test_stream_mux_fifo_eviction_preserves_active_streams_and_wakes_waiters() -> None:
    mux = _StreamMux()

    # 1. Active stream 70 is oldest in both early maps while paused mid-flush.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=70, seq=0, payload=b"a0"))
    await mux.dispatch_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=70, seq=1, payload=b"a1", flags=FLAG_EOF)
    )
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-70", "stream_id": 70, "exit_code": 0})
    )
    started70 = asyncio.Event()
    gate70 = asyncio.Event()
    chunks70: list[bytes] = []

    async def _on_stdout_70(chunk: bytes) -> None:
        chunks70.append(chunk)
        if len(chunks70) == 1:
            started70.set()
            await gate70.wait()

    task70 = RemoteTask("t-70", 70, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_70)
    mux.register_task(70, task70)
    flush70 = asyncio.create_task(mux.flush_early(70))
    await started70.wait()

    # Add an unclaimed stream with an explicit drain waiter to verify eviction wakes it.
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=199, seq=0, payload=b"u"))
    unclaimed_waiter = asyncio.Event()
    mux._early_drain_events[199] = unclaimed_waiter

    for sid in range(200, 200 + _MAX_EARLY_STREAMS + 20):
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"x"))
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": f"u-{sid}", "stream_id": sid, "exit_code": 1})
        )

    assert 70 in mux.early_frames
    assert 70 in mux.early_events
    assert unclaimed_waiter.is_set()
    assert len(mux.early_frames) == _MAX_EARLY_STREAMS
    assert len(mux.early_events) == _MAX_EARLY_STREAMS

    gate70.set()
    await flush70
    res70 = await task70.wait()
    assert res70.exit_code == 0
    assert chunks70 == [b"a0", b"a1"]
    mux.fail_all("reset")

    # 2. When all _MAX_EARLY_STREAMS slots are occupied by active streams, unknown packets drop.
    for i in range(_MAX_EARLY_STREAMS):
        sid = 300 + i
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=sid, seq=0, payload=b"a"))
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": f"t-{sid}", "stream_id": sid, "exit_code": 0})
        )
        mux.register_task(sid, RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc))

    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=999, seq=0, payload=b"drop"))
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-999", "stream_id": 999, "exit_code": 0})
    )
    assert 999 not in mux.early_frames
    assert 999 not in mux.early_events
    assert 300 in mux.early_frames
    assert 300 in mux.early_events


async def test_stream_mux_fail_all_snapshots_upfront_and_isolates_callback_errors() -> None:
    loop = asyncio.get_running_loop()
    state_cleared_before_first_cb = False
    second_task_disconnected = False
    receiver_disconnected = False
    on_fail_all_called = False

    def _on_fail_all(_err: OpsletError, _reason: str) -> None:
        nonlocal on_fail_all_called
        on_fail_all_called = True
        raise RuntimeError("on_fail_all-boom")

    mux = _StreamMux(on_fail_all=_on_fail_all)
    fut1: asyncio.Future[dict[str, Any]] = loop.create_future()
    fut2: asyncio.Future[dict[str, Any]] = loop.create_future()
    from opslet_sdk._mux import _PendingRpc

    mux.pending_rpcs["rpc-1"] = _PendingRpc(fut1)
    mux.pending_rpcs["rpc-2"] = _PendingRpc(fut2)

    class _BoomTask:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal state_cleared_before_first_cb
            state_cleared_before_first_cb = (
                not mux.pending_rpcs
                and not mux.stream_tasks
                and not mux.stream_senders
                and not mux.stream_receivers
                and not mux.early_frames
                and not mux.early_events
            )
            raise RuntimeError("task-1-boom")

    class _OkTask:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal second_task_disconnected
            second_task_disconnected = True

    class _BoomSender:
        def on_disconnect(self, _reason: str) -> None:
            raise RuntimeError("sender-boom")

    class _OkReceiver:
        def on_disconnect(self, _reason: str) -> None:
            nonlocal receiver_disconnected
            receiver_disconnected = True

    mux.stream_tasks[1] = _BoomTask()  # type: ignore[assignment]
    mux.stream_tasks[2] = _OkTask()  # type: ignore[assignment]
    mux.stream_senders[3] = _BoomSender()  # type: ignore[assignment]
    mux.stream_receivers[4] = _OkReceiver()  # type: ignore[assignment]
    drain_ev = asyncio.Event()
    mux._early_drain_events[5] = drain_ev
    mux.early_frames[5] = []  # type: ignore[assignment]

    mux.fail_all("disconnect-test")

    assert state_cleared_before_first_cb is True
    assert fut1.done() and isinstance(fut1.exception(), OpsletError)
    assert fut2.done() and isinstance(fut2.exception(), OpsletError)
    assert second_task_disconnected is True
    assert receiver_disconnected is True
    assert drain_ev.is_set() is True
    assert on_fail_all_called is True
    assert not mux.pending_rpcs
    assert not mux.stream_tasks
    assert not mux.stream_senders
    assert not mux.stream_receivers


async def test_stream_mux_multi_turn_on_reply_flush_stale_waiters_and_active_overflow_protection() -> None:
    from opslet_sdk._mux import _PendingRpc

    mux = _StreamMux()
    loop = asyncio.get_running_loop()

    # 1. Buffer exactly _MAX_EARLY_FRAMES_PER_STREAM frames before RPC reply; simulate multi-turn
    #    asyncio.wait_for wake-up between on_reply and flush_early with an immediate 65th frame.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM):
        await mux.dispatch_frame(
            Frame(kind=StreamKind.STDOUT, stream_id=65, seq=seq, payload=f"c{seq},".encode())
        )

    holder: dict[str, RemoteTask] = {}

    async def _simulated_exec() -> RemoteTask:
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()

        def _attach(data: dict[str, Any]) -> None:
            sid = int(data["stream_id"])
            task = RemoteTask(str(data["task_id"]), sid, rpc_fn=_noop_mux_rpc)
            mux.register_task(sid, task)
            holder["task"] = task

        mux.pending_rpcs["rpc-65"] = _PendingRpc(fut, on_reply=_attach)
        # Double wait_for + sleep(0) simulates >=3 loop turns between future.set_result and flush_early.
        await asyncio.wait_for(asyncio.wait_for(fut, timeout=5.0), timeout=5.0)
        await asyncio.sleep(0)
        task = holder["task"]
        await mux.flush_early(task.stream_id)
        return task

    exec_task = asyncio.create_task(_simulated_exec())
    await asyncio.sleep(0)
    await mux.handle_envelope(
        Envelope.resp_ok("rpc-65", "exec.run", {"task_id": "t-65", "stream_id": 65})
    )
    # Immediately dispatch the 65th frame before _simulated_exec reaches flush_early.
    await mux.dispatch_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=65,
            seq=_MAX_EARLY_FRAMES_PER_STREAM,
            payload=b"last",
            flags=FLAG_EOF,
        )
    )
    task65 = await exec_task
    await mux.dispatch_event(
        Envelope.event("exec.exit", {"task_id": "t-65", "stream_id": 65, "exit_code": 0})
    )
    res65 = await task65.wait()
    assert res65.exit_code == 0
    assert res65.stdout.endswith("last")
    assert 65 not in mux._overflowed_streams
    mux.fail_all("reset")

    # 2. Frames/events suspended in drain waiters across fail_all must not pollute new-gen early buffers.
    for seq in range(_MAX_EARLY_FRAMES_PER_STREAM):
        await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=seq, payload=b"f"))
    for idx in range(_MAX_EARLY_EVENTS_PER_STREAM):
        await mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-66", "stream_id": 66, "exit_code": idx})
        )

    paused66 = asyncio.Event()
    gate66 = asyncio.Event()

    async def _on_stdout_66(_chunk: bytes) -> None:
        paused66.set()
        await gate66.wait()

    task66 = RemoteTask("t-66", 66, rpc_fn=_noop_mux_rpc, on_stdout=_on_stdout_66)
    mux.register_task(66, task66)
    flush66 = asyncio.create_task(mux.flush_early(66))
    await paused66.wait()

    # Refill the popped slot so subsequent frame and event block on ev.wait().
    await mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=999, payload=b"r"))
    stale_frame_task = asyncio.create_task(
        mux.dispatch_frame(Frame(kind=StreamKind.STDOUT, stream_id=66, seq=1000, payload=b"stale"))
    )
    stale_event_task = asyncio.create_task(
        mux.dispatch_event(
            Envelope.event("exec.exit", {"task_id": "t-66", "stream_id": 66, "exit_code": 99})
        )
    )
    await asyncio.sleep(0)

    mux.fail_all("reconnecting")
    await stale_frame_task
    await stale_event_task
    gate66.set()
    await flush66

    assert 66 not in mux.early_frames
    assert 66 not in mux.early_events

    # 3. _record_early_overflow full of active consumers must not evict an active stream for an unclaimed stream.
    for i in range(_MAX_EARLY_STREAMS):
        sid = 400 + i
        mux.register_task(sid, RemoteTask(f"t-{sid}", sid, rpc_fn=_noop_mux_rpc))
        mux._record_early_overflow(sid, f"overflow-{sid}")
    mux._record_early_overflow(9999, "unclaimed-overflow")
    assert 400 in mux._overflowed_streams
    assert 9999 not in mux._overflowed_streams
