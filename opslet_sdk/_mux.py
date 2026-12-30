# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Internal shared RPC and binary-stream multiplexer for DirectClient and ConsoleHub."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from typing import TYPE_CHECKING, Any, Callable

from .protocol import Envelope, ErrorCode, Frame, OpsletError, StreamKind

if TYPE_CHECKING:
    from .client import RemoteTask
    from .xfer import SlidingWindowSender, StreamFileReceiver

_logger = logging.getLogger("opslet_sdk.mux")

_MAX_EARLY_STREAMS = 64
_MAX_EARLY_FRAMES_PER_STREAM = 64
_MAX_EARLY_EVENTS_PER_STREAM = 32
_MAX_CLOSED_STREAMS = 256
_MAX_NO_FLUSHER_YIELDS = 8


class _PendingRpc:
    __slots__ = ("future", "on_reply")

    def __init__(
        self,
        future: asyncio.Future[dict[str, Any]],
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.future = future
        self.on_reply = on_reply


class _FlushWaiter:
    __slots__ = ("event", "error")

    def __init__(self) -> None:
        self.event = asyncio.Event()
        self.error: Exception | None = None


class _StreamMux:
    """Routes RPC responses, stream frames, and stream events with bounded early buffering."""

    def __init__(
        self,
        *,
        has_extra_consumer: Callable[[int], bool] | None = None,
        deliver_extra_event: Callable[[Envelope], bool] | None = None,
        fail_extra_stream: Callable[[int, str], bool] | None = None,
        on_fail_all: Callable[[OpsletError, str], None] | None = None,
    ) -> None:
        self.pending_rpcs: dict[str, _PendingRpc] = {}
        self.stream_tasks: dict[int, RemoteTask] = {}
        self.stream_senders: dict[int, SlidingWindowSender] = {}
        self.stream_receivers: dict[int, StreamFileReceiver] = {}
        self.early_frames: dict[int, deque[Frame]] = {}
        self.early_events: dict[int, deque[Envelope]] = {}
        self._early_drain_events: dict[int, asyncio.Event] = {}
        self._flushing_streams: dict[int, _FlushWaiter] = {}
        self._closed_streams: dict[int, None] = {}
        self._overflowed_streams: dict[int, str] = {}
        self._reset_gen: int = 0
        self._has_extra_consumer = has_extra_consumer
        self._deliver_extra_event = deliver_extra_event
        self._fail_extra_stream = fail_extra_stream
        self._on_fail_all = on_fail_all

    def _mark_closed(self, stream_id: int) -> None:
        if stream_id <= 0 or stream_id in self._closed_streams:
            return
        while len(self._closed_streams) >= _MAX_CLOSED_STREAMS:
            oldest = next(iter(self._closed_streams))
            self._closed_streams.pop(oldest, None)
        self._closed_streams[stream_id] = None

    def _clear_closed(self, stream_id: int) -> None:
        self._closed_streams.pop(stream_id, None)

    def _record_early_overflow(self, stream_id: int, reason: str) -> None:
        if stream_id <= 0 or stream_id in self._overflowed_streams:
            return
        while len(self._overflowed_streams) >= _MAX_EARLY_STREAMS:
            victim = next(
                (sid for sid in self._overflowed_streams if not self.has_stream_consumer(sid)),
                None,
            )
            if victim is None:
                if not self.has_stream_consumer(stream_id):
                    return
                victim = next(iter(self._overflowed_streams))
            self._overflowed_streams.pop(victim, None)
        self._overflowed_streams[stream_id] = reason
        _logger.warning("early buffer overflow for stream %d: %s", stream_id, reason)

    def _fail_stream(self, stream_id: int, reason: str) -> bool:
        task = self.stream_tasks.get(stream_id)
        if task is not None:
            self.unregister_task(stream_id, task)
            task.on_disconnect(reason)
            return True
        sender = self.stream_senders.get(stream_id)
        if sender is not None:
            self.unregister_sender(stream_id, sender)
            sender.on_disconnect(reason)
            return True
        receiver = self.stream_receivers.get(stream_id)
        if receiver is not None:
            self.unregister_receiver(stream_id, receiver)
            receiver.on_disconnect(reason)
            return True
        if self._fail_extra_stream is not None and self._fail_extra_stream(stream_id, reason):
            self.unregister_extra(stream_id)
            return True
        return False

    def register_task(self, stream_id: int, task: RemoteTask) -> None:
        self._clear_closed(stream_id)
        self.stream_tasks[stream_id] = task

    def unregister_task(self, stream_id: int, task: RemoteTask | None = None) -> None:
        if task is not None and self.stream_tasks.get(stream_id) is not task:
            return
        self.stream_tasks.pop(stream_id, None)
        self.clear_early(stream_id)
        self._mark_closed(stream_id)

    def register_sender(self, stream_id: int, sender: SlidingWindowSender) -> None:
        self._clear_closed(stream_id)
        self.stream_senders[stream_id] = sender

    def unregister_sender(
        self, stream_id: int, sender: SlidingWindowSender | None = None
    ) -> None:
        if sender is not None and self.stream_senders.get(stream_id) is not sender:
            return
        self.stream_senders.pop(stream_id, None)
        self.clear_early(stream_id)
        self._mark_closed(stream_id)

    def register_receiver(self, stream_id: int, receiver: StreamFileReceiver) -> None:
        self._clear_closed(stream_id)
        self.stream_receivers[stream_id] = receiver

    def unregister_receiver(
        self, stream_id: int, receiver: StreamFileReceiver | None = None
    ) -> None:
        if receiver is not None and self.stream_receivers.get(stream_id) is not receiver:
            return
        self.stream_receivers.pop(stream_id, None)
        self.clear_early(stream_id)
        self._mark_closed(stream_id)

    def register_extra(self, stream_id: int) -> None:
        self._clear_closed(stream_id)

    def unregister_extra(self, stream_id: int) -> None:
        self.clear_early(stream_id)
        self._mark_closed(stream_id)

    def _notify_early_drain(self, stream_id: int) -> None:
        ev = self._early_drain_events.pop(stream_id, None)
        if ev is not None:
            ev.set()

    def _evict_unclaimed_early_frame(self) -> bool:
        for oldest in self.early_frames:
            if not self.has_stream_consumer(oldest):
                self.early_frames.pop(oldest, None)
                if oldest not in self.early_events:
                    self._overflowed_streams.pop(oldest, None)
                self._notify_early_drain(oldest)
                return True
        return False

    def _evict_unclaimed_early_event(self) -> bool:
        for oldest in self.early_events:
            if not self.has_stream_consumer(oldest):
                self.early_events.pop(oldest, None)
                if oldest not in self.early_frames:
                    self._overflowed_streams.pop(oldest, None)
                self._notify_early_drain(oldest)
                return True
        return False

    def clear_early(self, stream_id: int) -> None:
        self.early_frames.pop(stream_id, None)
        self.early_events.pop(stream_id, None)
        self._overflowed_streams.pop(stream_id, None)
        self._notify_early_drain(stream_id)

    def fail_all(self, reason: str) -> None:
        self._reset_gen += 1
        err = OpsletError(ErrorCode.INTERNAL_ERROR, reason)
        pending_list = list(self.pending_rpcs.values())
        tasks = list(self.stream_tasks.values())
        senders = list(self.stream_senders.values())
        receivers = list(self.stream_receivers.values())
        drain_events = list(self._early_drain_events.values())
        flush_waiters = list(self._flushing_streams.values())

        self.pending_rpcs.clear()
        self.stream_tasks.clear()
        self.stream_senders.clear()
        self.stream_receivers.clear()
        self.early_frames.clear()
        self.early_events.clear()
        self._overflowed_streams.clear()
        self._closed_streams.clear()
        self._early_drain_events.clear()
        self._flushing_streams.clear()

        def _run_safe(stage: str, fn: Callable[[], Any]) -> None:
            try:
                fn()
            except Exception as exc:
                _logger.warning("StreamMux.fail_all callback threw in %s: %s", stage, exc)

        for pending in pending_list:
            if not pending.future.done():
                _run_safe("pending_rpc", lambda p=pending: p.future.set_exception(err))
        for task in tasks:
            _run_safe("stream_task", lambda t=task: t.on_disconnect(reason))
        for sender in senders:
            _run_safe("stream_sender", lambda s=sender: s.on_disconnect(reason))
        for receiver in receivers:
            _run_safe("stream_receiver", lambda r=receiver: r.on_disconnect(reason))
        for ev in drain_events:
            _run_safe("early_drain_event", ev.set)
        for waiter in flush_waiters:
            _run_safe("flush_waiter", waiter.event.set)
        if self._on_fail_all is not None:
            _run_safe("on_fail_all", lambda: self._on_fail_all(err, reason))  # type: ignore[misc]
        self._closed_streams.clear()

    async def handle_envelope(self, env: Envelope) -> None:
        if env.type == "resp":
            pending = self.pending_rpcs.pop(env.id, None)
            if pending is None or pending.future.done():
                return
            if env.err is not None:
                pending.future.set_exception(
                    OpsletError(int(env.err["code"]), str(env.err.get("msg", "")), op=env.op)
                )
                return
            data = env.data or {}
            if pending.on_reply is not None:
                try:
                    pending.on_reply(data)
                except Exception as exc:
                    pending.future.set_exception(exc)
                    return
            pending.future.set_result(data)
        elif env.type == "event":
            await self.dispatch_event(env)

    def has_stream_consumer(self, sid: int) -> bool:
        return (
            sid in self.stream_tasks
            or sid in self.stream_receivers
            or sid in self.stream_senders
            or (self._has_extra_consumer is not None and self._has_extra_consumer(sid))
        )

    async def deliver_frame(self, frame: Frame) -> bool:
        sid = frame.stream_id
        task = self.stream_tasks.get(sid)
        if task is not None:
            await task.on_frame(frame)
            return True
        receiver = self.stream_receivers.get(sid)
        if receiver is not None:
            await receiver.on_chunk(frame)
            return True
        sender = self.stream_senders.get(sid)
        if sender is not None:
            if frame.kind == StreamKind.FILE_ACK:
                sender.on_ack(frame)
            return True
        return False

    async def dispatch_frame(self, frame: Frame) -> None:
        sid = frame.stream_id
        gen = self._reset_gen
        no_flusher_yields = 0
        while True:
            if self._reset_gen != gen:
                return
            if sid in self._overflowed_streams:
                return
            if not self.has_stream_consumer(sid):
                break
            pending_early = self.early_frames.get(sid)
            if pending_early is None:
                await self.deliver_frame(frame)
                return
            if len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM:
                # Consumer is registered and draining early frames; never silently drop frames.
                pending_early.append(frame)
                return
            if sid in self._flushing_streams:
                ev = self._early_drain_events.get(sid)
                if ev is None:
                    ev = asyncio.Event()
                    self._early_drain_events[sid] = ev
                ev.clear()
                if (
                    self._reset_gen != gen
                    or sid in self._overflowed_streams
                    or not self.has_stream_consumer(sid)
                    or self.early_frames.get(sid) is not pending_early
                    or len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM
                    or sid not in self._flushing_streams
                ):
                    continue
                await ev.wait()
                if self._reset_gen != gen:
                    return
                continue
            if no_flusher_yields < _MAX_NO_FLUSHER_YIELDS:
                no_flusher_yields += 1
                await asyncio.sleep(0)
                if self._reset_gen != gen:
                    return
                continue
            self._record_early_overflow(
                sid,
                f"early frame buffer exceeded limit ({_MAX_EARLY_FRAMES_PER_STREAM})",
            )
            return
        if self._reset_gen != gen or sid in self._closed_streams:
            return
        pending_early = self.early_frames.get(sid)
        if pending_early is None:
            while len(self.early_frames) >= _MAX_EARLY_STREAMS:
                if not self._evict_unclaimed_early_frame():
                    return
            pending_early = deque()
            self.early_frames[sid] = pending_early
        if len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM:
            pending_early.append(frame)
        else:
            self._record_early_overflow(
                sid,
                f"early frame buffer exceeded limit ({_MAX_EARLY_FRAMES_PER_STREAM})",
            )

    @staticmethod
    def _extract_stream_id(v: Any) -> int:
        if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 0xFFFFFFFF:
            return v
        return 0

    async def deliver_event(self, env: Envelope) -> bool:
        data = env.data or {}
        sid = self._extract_stream_id(data.get("stream_id"))
        if env.op == "exec.exit":
            task = self.stream_tasks.get(sid)
            if task is not None:
                task.on_exit(data)
                return True
        elif env.op == "file.seg.hash":
            receiver = self.stream_receivers.get(sid)
            if receiver is not None:
                await receiver.on_seg_hash(data)
                return True
        elif env.op == "file.seg.ack":
            sender = self.stream_senders.get(sid)
            if sender is not None:
                sender.on_seg_ack(data)
                return True
        elif env.op == "file.done":
            if self._deliver_extra_event is not None and self._deliver_extra_event(env):
                return True
            sender = self.stream_senders.get(sid)
            if sender is not None:
                sender.on_done(data)
                return True
            receiver = self.stream_receivers.get(sid)
            if receiver is not None:
                await receiver.on_done(data)
                return True
        elif env.op == "file.abort":
            if self._deliver_extra_event is not None and self._deliver_extra_event(env):
                return True
            sender = self.stream_senders.get(sid)
            if sender is not None:
                sender.on_abort(data)
                return True
            receiver = self.stream_receivers.get(sid)
            if receiver is not None:
                receiver.on_abort(data)
                return True
        return False

    async def dispatch_event(self, env: Envelope) -> None:
        data = env.data or {}
        sid = self._extract_stream_id(data.get("stream_id"))
        gen = self._reset_gen
        if sid > 0:
            no_flusher_yields = 0
            while True:
                if self._reset_gen != gen:
                    return
                if sid in self._overflowed_streams:
                    return
                if not self.has_stream_consumer(sid):
                    break
                if sid not in self.early_frames and sid not in self.early_events:
                    await self.deliver_event(env)
                    return
                buf = self.early_events.get(sid)
                if buf is None:
                    buf = deque()
                    self.early_events[sid] = buf
                if len(buf) < _MAX_EARLY_EVENTS_PER_STREAM:
                    buf.append(env)
                    return
                if sid in self._flushing_streams:
                    ev = self._early_drain_events.get(sid)
                    if ev is None:
                        ev = asyncio.Event()
                        self._early_drain_events[sid] = ev
                    ev.clear()
                    if (
                        self._reset_gen != gen
                        or sid in self._overflowed_streams
                        or not self.has_stream_consumer(sid)
                        or self.early_events.get(sid) is not buf
                        or len(buf) < _MAX_EARLY_EVENTS_PER_STREAM
                        or sid not in self._flushing_streams
                    ):
                        continue
                    await ev.wait()
                    if self._reset_gen != gen:
                        return
                    continue
                if no_flusher_yields < _MAX_NO_FLUSHER_YIELDS:
                    no_flusher_yields += 1
                    await asyncio.sleep(0)
                    if self._reset_gen != gen:
                        return
                    continue
                self._record_early_overflow(
                    sid,
                    f"early event buffer exceeded limit ({_MAX_EARLY_EVENTS_PER_STREAM})",
                )
                return
            if self._reset_gen != gen or sid in self._closed_streams:
                return
        if await self.deliver_event(env):
            return
        if self._reset_gen != gen:
            return
        if sid > 0:
            if sid in self._closed_streams:
                return
            if sid not in self.early_events:
                while len(self.early_events) >= _MAX_EARLY_STREAMS:
                    if not self._evict_unclaimed_early_event():
                        return
                self.early_events[sid] = deque()
            buf = self.early_events[sid]
            if len(buf) < _MAX_EARLY_EVENTS_PER_STREAM:
                buf.append(env)
            else:
                self._record_early_overflow(
                    sid,
                    f"early event buffer exceeded limit ({_MAX_EARLY_EVENTS_PER_STREAM})",
                )

    async def flush_early(self, stream_id: int) -> None:
        existing = self._flushing_streams.get(stream_id)
        if existing is not None:
            await existing.event.wait()
            if existing.error is not None:
                raise existing.error
            return

        gen = self._reset_gen
        waiter = _FlushWaiter()
        self._flushing_streams[stream_id] = waiter
        completed = False
        try:
            overflow_reason = self._overflowed_streams.pop(stream_id, None)
            if overflow_reason is not None:
                self.clear_early(stream_id)
                self._fail_stream(stream_id, overflow_reason)
                completed = True
                return
            while True:
                if self._reset_gen != gen:
                    completed = True
                    return
                if not self.has_stream_consumer(stream_id):
                    self.clear_early(stream_id)
                    completed = True
                    return
                frames = self.early_frames.get(stream_id)
                if not frames:
                    self.early_frames.pop(stream_id, None)
                    self._notify_early_drain(stream_id)
                    break
                frame = frames.popleft()
                self._notify_early_drain(stream_id)
                await self.deliver_frame(frame)
            while True:
                if self._reset_gen != gen:
                    completed = True
                    return
                if not self.has_stream_consumer(stream_id):
                    self.clear_early(stream_id)
                    completed = True
                    return
                events = self.early_events.get(stream_id)
                if not events:
                    self.early_events.pop(stream_id, None)
                    self._notify_early_drain(stream_id)
                    break
                ev = events.popleft()
                self._notify_early_drain(stream_id)
                await self.deliver_event(ev)
            completed = True
        except Exception as exc:
            waiter.error = exc
            raise
        finally:
            if self._reset_gen == gen:
                if not completed:
                    self.early_frames.pop(stream_id, None)
                    self.early_events.pop(stream_id, None)
                    self._overflowed_streams.pop(stream_id, None)
                else:
                    rem_frames = self.early_frames.get(stream_id)
                    if rem_frames is not None and not rem_frames:
                        self.early_frames.pop(stream_id, None)
                    rem_events = self.early_events.get(stream_id)
                    if rem_events is not None and not rem_events:
                        self.early_events.pop(stream_id, None)
                    if (
                        stream_id not in self.early_frames
                        and stream_id not in self.early_events
                    ):
                        self._overflowed_streams.pop(stream_id, None)
                if self._flushing_streams.get(stream_id) is waiter:
                    self._flushing_streams.pop(stream_id, None)
                self._notify_early_drain(stream_id)
            waiter.event.set()
