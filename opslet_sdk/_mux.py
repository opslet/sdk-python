# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Internal shared RPC and binary-stream multiplexer for DirectClient and ConsoleHub."""

from __future__ import annotations

import asyncio
from collections import deque
from typing import TYPE_CHECKING, Any, Callable

from .protocol import Envelope, ErrorCode, Frame, OpsletError, StreamKind, _safe_int

if TYPE_CHECKING:
    from .client import RemoteTask
    from .xfer import SlidingWindowSender, StreamFileReceiver

_MAX_EARLY_STREAMS = 64
_MAX_EARLY_FRAMES_PER_STREAM = 64
_MAX_EARLY_EVENTS_PER_STREAM = 32


class _PendingRpc:
    __slots__ = ("future", "on_reply")

    def __init__(
        self,
        future: asyncio.Future[dict[str, Any]],
        on_reply: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.future = future
        self.on_reply = on_reply


class _StreamMux:
    """Routes RPC responses, stream frames, and stream events with bounded early buffering."""

    def __init__(
        self,
        *,
        has_extra_consumer: Callable[[int], bool] | None = None,
        deliver_extra_event: Callable[[Envelope], bool] | None = None,
        on_fail_all: Callable[[OpsletError, str], None] | None = None,
    ) -> None:
        self.pending_rpcs: dict[str, _PendingRpc] = {}
        self.stream_tasks: dict[int, RemoteTask] = {}
        self.stream_senders: dict[int, SlidingWindowSender] = {}
        self.stream_receivers: dict[int, StreamFileReceiver] = {}
        self.early_frames: dict[int, deque[Frame]] = {}
        self.early_events: dict[int, deque[Envelope]] = {}
        self._early_drain_events: dict[int, asyncio.Event] = {}
        self._has_extra_consumer = has_extra_consumer
        self._deliver_extra_event = deliver_extra_event
        self._on_fail_all = on_fail_all

    def _notify_early_drain(self, stream_id: int) -> None:
        ev = self._early_drain_events.get(stream_id)
        if ev is not None:
            ev.set()

    def clear_early(self, stream_id: int) -> None:
        self.early_frames.pop(stream_id, None)
        self.early_events.pop(stream_id, None)
        ev = self._early_drain_events.pop(stream_id, None)
        if ev is not None:
            ev.set()

    def fail_all(self, reason: str) -> None:
        err = OpsletError(ErrorCode.INTERNAL_ERROR, reason)
        for pending in list(self.pending_rpcs.values()):
            if not pending.future.done():
                pending.future.set_exception(err)
        self.pending_rpcs.clear()
        for task in list(self.stream_tasks.values()):
            task.on_disconnect(reason)
        self.stream_tasks.clear()
        for sender in list(self.stream_senders.values()):
            sender.on_disconnect(reason)
        self.stream_senders.clear()
        for receiver in list(self.stream_receivers.values()):
            receiver.on_disconnect(reason)
        self.stream_receivers.clear()
        self.early_frames.clear()
        self.early_events.clear()
        for ev in list(self._early_drain_events.values()):
            ev.set()
        self._early_drain_events.clear()
        if self._on_fail_all is not None:
            self._on_fail_all(err, reason)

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
        while True:
            pending_early = self.early_frames.get(sid)
            if not self.has_stream_consumer(sid):
                break
            if pending_early is None:
                await self.deliver_frame(frame)
                return
            if len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM:
                # Consumer is registered and draining early frames; never silently drop frames.
                pending_early.append(frame)
                return
            ev = self._early_drain_events.get(sid)
            if ev is None:
                ev = asyncio.Event()
                self._early_drain_events[sid] = ev
            ev.clear()
            if (
                not self.has_stream_consumer(sid)
                or self.early_frames.get(sid) is not pending_early
                or len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM
            ):
                continue
            await ev.wait()
        pending_early = self.early_frames.get(sid)
        if pending_early is None:
            while len(self.early_frames) >= _MAX_EARLY_STREAMS:
                oldest = next(iter(self.early_frames))
                self.early_frames.pop(oldest, None)
            pending_early = deque()
            self.early_frames[sid] = pending_early
        if len(pending_early) < _MAX_EARLY_FRAMES_PER_STREAM:
            pending_early.append(frame)

    async def deliver_event(self, env: Envelope) -> bool:
        data = env.data or {}
        sid = _safe_int(data.get("stream_id"), 0)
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
        sid = _safe_int(data.get("stream_id"), 0)
        if sid > 0:
            while self.has_stream_consumer(sid):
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
                ev = self._early_drain_events.get(sid)
                if ev is None:
                    ev = asyncio.Event()
                    self._early_drain_events[sid] = ev
                ev.clear()
                if (
                    not self.has_stream_consumer(sid)
                    or self.early_events.get(sid) is not buf
                    or len(buf) < _MAX_EARLY_EVENTS_PER_STREAM
                ):
                    continue
                await ev.wait()
        if await self.deliver_event(env):
            return
        if sid > 0:
            if sid not in self.early_events:
                while len(self.early_events) >= _MAX_EARLY_STREAMS:
                    oldest = next(iter(self.early_events))
                    self.early_events.pop(oldest, None)
                self.early_events[sid] = deque()
            buf = self.early_events[sid]
            if len(buf) < _MAX_EARLY_EVENTS_PER_STREAM:
                buf.append(env)

    async def flush_early(self, stream_id: int) -> None:
        try:
            while True:
                frames = self.early_frames.get(stream_id)
                if not frames:
                    self.early_frames.pop(stream_id, None)
                    self._notify_early_drain(stream_id)
                    break
                frame = frames.popleft()
                self._notify_early_drain(stream_id)
                await self.deliver_frame(frame)
            while True:
                events = self.early_events.get(stream_id)
                if not events:
                    self.early_events.pop(stream_id, None)
                    self._notify_early_drain(stream_id)
                    break
                ev = events.popleft()
                self._notify_early_drain(stream_id)
                await self.deliver_event(ev)
        finally:
            rem_frames = self.early_frames.get(stream_id)
            if rem_frames is not None and not rem_frames:
                self.early_frames.pop(stream_id, None)
            rem_events = self.early_events.get(stream_id)
            if rem_events is not None and not rem_events:
                self.early_events.pop(stream_id, None)
            drain_ev = self._early_drain_events.pop(stream_id, None)
            if drain_ev is not None:
                drain_ev.set()
