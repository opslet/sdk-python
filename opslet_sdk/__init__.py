# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

"""Official Python SDK for opslet direct clients and reverse console hubs."""

from . import sec
from .adapters import create_asgi_app
from .client import DirectClient, ExecResult, OutputCallback, OutputChunk, RemoteTask
from .console import ConsoleHub, NodeEventCallback, NodeHandle, SecretProvider, StagedFile
from .mqtt_bridge import MqttBridge
from .protocol import (
    ErrorCode,
    Envelope,
    FLAG_ACK,
    FLAG_EOF,
    FLAG_ERR,
    FLAG_MASK,
    FRAME_HDR_SIZE,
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
    is_valid_id,
    is_valid_op,
    new_msg_id,
)
from .xfer import (
    AtomicFileWriter,
    FileSource,
    FileTarget,
    FileTransferResult,
    ProgressCallback,
    SlidingWindowSender,
    StreamFileReceiver,
    hash_file_streaming,
)

__all__ = [
    "AtomicFileWriter",
    "ConsoleHub",
    "DirectClient",
    "Envelope",
    "ErrorCode",
    "ExecResult",
    "FLAG_ACK",
    "FLAG_EOF",
    "FLAG_ERR",
    "FLAG_MASK",
    "FRAME_HDR_SIZE",
    "FRAME_MAGIC",
    "FileSource",
    "FileTarget",
    "FileTransferResult",
    "Frame",
    "FrameDecoder",
    "MAX_FRAME_PAYLOAD",
    "MqttBridge",
    "NodeEventCallback",
    "NodeHandle",
    "OpsletError",
    "OutputCallback",
    "OutputChunk",
    "PROTO_VER",
    "ProgressCallback",
    "ProtocolError",
    "RemoteTask",
    "SecretProvider",
    "SlidingWindowSender",
    "StagedFile",
    "StreamFileReceiver",
    "StreamKind",
    "create_asgi_app",
    "error_name",
    "hash_file_streaming",
    "is_binary_frame",
    "is_json_envelope",
    "is_valid_id",
    "is_valid_op",
    "new_msg_id",
    "sec",
]
