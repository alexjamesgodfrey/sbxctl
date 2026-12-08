"""JSON-RPC 2.0 NDJSON protocol helpers and structured error translation."""

from __future__ import annotations

import itertools
import json
from typing import Any, Mapping, Optional

from .errors import (
    SbxBridgeError,
    SbxConfigError,
    SbxError,
    SbxNotAwakeError,
    SbxNotFoundError,
    SbxTimeoutError,
    SbxUnsupportedError,
)

_ID_COUNTER = itertools.count(1)


def next_request_id() -> int:
    return next(_ID_COUNTER)


def encode_request(req_id: int | str, method: str, params: Optional[Mapping[str, Any]] = None) -> bytes:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
    }
    if params is not None:
        payload["params"] = dict(params)
    return (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def encode_notification(method: str, params: Optional[Mapping[str, Any]] = None) -> bytes:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "method": method,
    }
    if params is not None:
        payload["params"] = dict(params)
    return (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def decode_frame(line: bytes) -> dict[str, Any]:
    try:
        text = line.decode("utf-8", errors="replace").strip()
        obj = json.loads(text)
    except Exception as exc:
        raise SbxBridgeError(f"invalid JSON-RPC frame from sbx bridge: {exc}") from exc
    if not isinstance(obj, dict):
        raise SbxBridgeError(f"JSON-RPC frame must be an object, got {type(obj).__name__}")
    return obj


def rpc_error_to_exception(error: Mapping[str, Any]) -> SbxError:
    """Convert a JSON-RPC error object into the corresponding typed `SbxError` subclass."""
    code = int(error.get("code", -32000))
    message = str(error.get("message", "sbx bridge error"))
    data = error.get("data")
    kind = str(data.get("kind", "")) if isinstance(data, Mapping) else ""

    if kind == "not_found" or code == -32001:
        return SbxNotFoundError(message)
    if kind == "not_awake" or code == -32002:
        return SbxNotAwakeError(message)
    if kind == "timeout" or code == -32003:
        return SbxTimeoutError(message)
    if kind == "unsupported" or code in (-32004, -32601):
        return SbxUnsupportedError(message)
    if kind == "config" or code == -32005:
        return SbxConfigError(message)
    if code in (-32700, -32600, -32603):
        return SbxBridgeError(message)
    return SbxError(message)
