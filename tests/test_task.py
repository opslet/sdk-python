# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Unit tests for RemoteTask disconnect handling and stdin serialization."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from opslet_sdk._task import RemoteTask
from opslet_sdk.protocol import (
    ErrorCode,
    FLAG_EOF,
    Frame,
    MAX_FRAME_PAYLOAD,
    OpsletError,
    StreamKind,
)


async def _noop_rpc(_op: str, _data: dict[str, Any]) -> dict[str, Any]:
    return {}


async def test_on_disconnect_after_exit_before_eof_completes_immediately() -> None:
    cleanup_calls = 0

    def _cleanup() -> None:
        nonlocal cleanup_calls
        cleanup_calls += 1

    task = RemoteTask(
        "t-1",
        101,
        rpc_fn=_noop_rpc,
        expect_eof_frame=True,
        on_cleanup=_cleanup,
    )

    collected_text: list[str] = []

    async def _consume_output() -> None:
        async for chunk in task.output():
            collected_text.append(chunk.text)

    consumer = asyncio.create_task(_consume_output())
    await asyncio.sleep(0)

    # Deliver stdout with a trailing incomplete UTF-8 sequence and no FLAG_EOF
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=101, seq=0, payload=b"hello-\xe4\xb8")
    )
    task.on_exit({"task_id": "t-1", "stream_id": 101, "exit_code": 0, "reason": "ok"})
    assert cleanup_calls == 0

    t0 = time.monotonic()
    task.on_disconnect("transport dropped")
    assert cleanup_calls == 1

    # Both wait() and output() must complete immediately without hitting the 2s EOF fallback
    res = await asyncio.wait_for(task.wait(), timeout=0.5)
    await asyncio.wait_for(consumer, timeout=0.5)
    elapsed = time.monotonic() - t0

    assert elapsed < 0.5
    assert res.exit_code == 0
    assert res.reason == "ok"
    assert "".join(collected_text) == "hello-\ufffd"


async def test_on_disconnect_before_exit_fails_task_and_closes_output() -> None:
    cleanup_calls = 0

    def _cleanup() -> None:
        nonlocal cleanup_calls
        cleanup_calls += 1

    task = RemoteTask(
        "t-2",
        102,
        rpc_fn=_noop_rpc,
        expect_eof_frame=True,
        on_cleanup=_cleanup,
    )

    chunks: list[str] = []

    async def _consume() -> None:
        async for chunk in task.output():
            chunks.append(chunk.text)

    consumer = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    task.on_disconnect("connection lost")
    assert cleanup_calls == 1

    await asyncio.wait_for(consumer, timeout=0.5)
    assert chunks == []
    with pytest.raises(OpsletError) as ei:
        await asyncio.wait_for(task.wait(), timeout=0.5)
    assert ei.value.code == ErrorCode.INTERNAL_ERROR
    assert "connection lost" in str(ei.value)


async def test_write_stdin_serializes_concurrent_large_frames_and_rpc() -> None:
    sent_frames: list[Frame] = []
    events: list[tuple[str, Any]] = []

    async def _rpc(op: str, data: dict[str, Any]) -> dict[str, Any]:
        events.append(("rpc_start", data["data"]))
        await asyncio.sleep(0)
        events.append(("rpc_end", data["data"]))
        return {}

    async def _send_frame(frame: Frame) -> None:
        events.append(("frame", frame.seq, frame.payload[:1], len(frame.payload), frame.is_eof))
        sent_frames.append(frame)
        await asyncio.sleep(0)

    task = RemoteTask(
        "t-3",
        103,
        rpc_fn=_rpc,
        send_stdin_frame_fn=_send_frame,
    )

    payload_a = b"A\x00" + b"A" * (MAX_FRAME_PAYLOAD + 128)
    payload_b = b"B\x00" + b"B" * (MAX_FRAME_PAYLOAD + 256)

    await asyncio.gather(
        task.write_stdin(payload_a, eof=False),
        task.write_stdin("text-rpc", eof=False),
        task.write_stdin(payload_b, eof=True),
    )

    # Sequence numbers must be strictly contiguous 0..N-1
    assert [f.seq for f in sent_frames] == list(range(len(sent_frames)))
    assert len(sent_frames) == 4

    # Chunks from each >64 KiB write must stay contiguous (no interleaving)
    first_two = b"".join(f.payload for f in sent_frames[:2])
    last_two = b"".join(f.payload for f in sent_frames[2:])
    assert {first_two, last_two} == {payload_a, payload_b}

    # EOF flag must appear only on the final chunk of payload_b
    eof_flags = [f.is_eof for f in sent_frames]
    if first_two == payload_b:
        assert eof_flags == [False, True, False, False]
    else:
        assert eof_flags == [False, False, False, True]

    # RPC call must not interleave between the two frames of either binary write
    rpc_start_idx = events.index(("rpc_start", "text-rpc"))
    rpc_end_idx = events.index(("rpc_end", "text-rpc"))
    assert rpc_end_idx == rpc_start_idx + 1
    assert rpc_start_idx in (0, 2, 4)


async def test_output_isolates_utf8_decoders_across_early_break_and_replays() -> None:
    task = RemoteTask("t-utf8", 301, rpc_fn=_noop_rpc, expect_eof_frame=True)

    # "hi" + first 2 bytes of "中" (e4 b8 ad)
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=301, seq=0, payload=b"hi\xe4\xb8")
    )

    first_pass: list[str] = []
    gen = task.output()
    try:
        async for chunk in gen:
            first_pass.append(chunk.text)
            break
    finally:
        await gen.aclose()
    assert first_pass == ["hi"]
    assert len(task._output_subscribers) == 0

    # Remaining byte of "中" + first 2 bytes of "😀" (f0 9f 98 80)
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=301, seq=1, payload=b"\xad\xf0\x9f")
    )
    # Split 3-byte stderr char "错" (e9 94 99)
    await task.on_frame(
        Frame(kind=StreamKind.STDERR, stream_id=301, seq=2, payload=b"\xe9\x94")
    )
    await task.on_frame(
        Frame(kind=StreamKind.STDERR, stream_id=301, seq=3, payload=b"\x99")
    )
    # Remaining 2 bytes of "😀" + "!" with FLAG_EOF
    await task.on_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=301,
            seq=4,
            payload=b"\x98\x80!",
            flags=FLAG_EOF,
        )
    )
    task.on_exit({"task_id": "t-utf8", "stream_id": 301, "exit_code": 0, "reason": "ok"})

    # Multiple post-completion replays must decode identically and leave no subscribers
    for _ in range(2):
        out_parts: list[str] = []
        err_parts: list[str] = []
        async for chunk in task.output():
            if chunk.stream == "stdout":
                out_parts.append(chunk.text)
            else:
                err_parts.append(chunk.text)
        assert "".join(out_parts) == "hi中😀!"
        assert "".join(err_parts) == "错"
    assert len(task._output_subscribers) == 0


async def test_output_concurrent_multicast_consumer_b_completes_after_a_breaks() -> None:
    task = RemoteTask("t-multi", 302, rpc_fn=_noop_rpc, expect_eof_frame=True)

    chunks_a: list[str] = []
    chunks_b: list[str] = []
    a_done = asyncio.Event()

    async def _consumer_a() -> None:
        gen = task.output()
        try:
            async for chunk in gen:
                chunks_a.append(chunk.text)
                break
        finally:
            await gen.aclose()
            a_done.set()

    async def _consumer_b() -> None:
        async for chunk in task.output():
            chunks_b.append(chunk.text)

    ta = asyncio.create_task(_consumer_a())
    tb = asyncio.create_task(_consumer_b())
    await asyncio.sleep(0)

    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=302, seq=0, payload=b"one-")
    )
    await asyncio.wait_for(a_done.wait(), timeout=0.5)
    await ta

    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=302, seq=1, payload=b"two-")
    )
    await task.on_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=302,
            seq=2,
            payload=b"three",
            flags=FLAG_EOF,
        )
    )
    task.on_exit({"task_id": "t-multi", "stream_id": 302, "exit_code": 0, "reason": "ok"})

    await asyncio.wait_for(tb, timeout=0.5)
    assert chunks_a == ["one-"]
    assert "".join(chunks_b) == "one-two-three"
    assert len(task._output_subscribers) == 0


async def test_output_no_duplicate_or_missed_chunks_during_snapshot_replay() -> None:
    task = RemoteTask("t-boundary", 303, rpc_fn=_noop_rpc, expect_eof_frame=True)

    await task.on_frame(Frame(kind=StreamKind.STDOUT, stream_id=303, seq=0, payload=b"c1|"))
    await task.on_frame(Frame(kind=StreamKind.STDOUT, stream_id=303, seq=1, payload=b"c2|"))

    received: list[str] = []
    gen = task.output()
    first = await anext(gen)
    received.append(first.text)

    # Deliver live frames and close while consumer is paused mid-replay
    await task.on_frame(Frame(kind=StreamKind.STDOUT, stream_id=303, seq=2, payload=b"c3|"))
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=303, seq=3, payload=b"c4", flags=FLAG_EOF)
    )
    task.on_exit({"task_id": "t-boundary", "stream_id": 303, "exit_code": 0, "reason": "ok"})

    async for chunk in gen:
        received.append(chunk.text)

    assert received == ["c1|", "c2|", "c3|", "c4"]


async def test_output_flushes_decoder_after_truncated_utf8_replay_without_corrupting_live() -> None:
    task = RemoteTask(
        "t-trunc",
        304,
        rpc_fn=_noop_rpc,
        expect_eof_frame=True,
        max_output_bytes=3,
    )

    # "a中" is 4 bytes (61 e4 b8 ad); max_output_bytes=3 truncates mid-character
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=304, seq=0, payload="a中".encode("utf-8"))
    )

    live_received: list[str] = []

    async def _consume() -> None:
        async for chunk in task.output():
            live_received.append(chunk.text)

    consumer = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    # Live chunks: "文" + split "好" (e5 a5 bd)
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=304, seq=1, payload=b"\xe6\x96\x87\xe5\xa5")
    )
    await task.on_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=304,
            seq=2,
            payload=b"\xbd",
            flags=FLAG_EOF,
        )
    )
    task.on_exit({"task_id": "t-trunc", "stream_id": 304, "exit_code": 0, "reason": "ok"})

    await asyncio.wait_for(consumer, timeout=0.5)
    assert "".join(live_received) == "a\ufffd文好"

    post_replay: list[str] = []
    async for chunk in task.output():
        post_replay.append(chunk.text)
    assert "".join(post_replay) == "a\ufffd"


async def test_on_frame_accepts_pre_eof_after_exit_and_ignores_late_frames_after_close() -> None:
    callback_chunks: list[str] = []
    task = RemoteTask(
        "t-late",
        305,
        rpc_fn=_noop_rpc,
        expect_eof_frame=True,
        on_stdout=lambda data: callback_chunks.append(data.decode("utf-8")),
    )

    task.on_exit({"task_id": "t-late", "stream_id": 305, "exit_code": 0, "reason": "ok"})
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=305, seq=0, payload=b"before-eof")
    )
    await task.on_frame(
        Frame(
            kind=StreamKind.STDOUT,
            stream_id=305,
            seq=1,
            payload=b"-final",
            flags=FLAG_EOF,
        )
    )

    # Output queue is now closed; late frames must be ignored
    await task.on_frame(
        Frame(kind=StreamKind.STDOUT, stream_id=305, seq=2, payload=b"-late-ignored")
    )

    res = await asyncio.wait_for(task.wait(), timeout=0.5)
    assert res.stdout == "before-eof-final"
    assert callback_chunks == ["before-eof", "-final"]

    replayed: list[str] = []
    async for chunk in task.output():
        replayed.append(chunk.text)
    assert "".join(replayed) == "before-eof-final"


async def test_http_log_poller_exception_does_not_overwrite_existing_disconnect_error() -> None:
    task = RemoteTask("t-poll-err", 306, rpc_fn=_noop_rpc, expect_eof_frame=False)
    fetch_started = asyncio.Event()

    async def _fetch_log(_task_id: str, _offset: int, _limit: int) -> dict[str, Any]:
        fetch_started.set()
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            # Simulate a transport raising a non-CancelledError exception during disconnect
            raise RuntimeError("secondary poller error") from None
        return {"data": "", "next_offset": 0, "eof": True}

    task._start_http_log_poller(_fetch_log)
    await asyncio.wait_for(fetch_started.wait(), timeout=0.5)

    task.on_disconnect("original disconnect reason")
    with pytest.raises(OpsletError) as ei:
        await asyncio.wait_for(task.wait(), timeout=0.5)
    assert ei.value.code == ErrorCode.INTERNAL_ERROR
    assert "original disconnect reason" in str(ei.value)
    assert "secondary poller error" not in str(ei.value)
