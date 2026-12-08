"""Typed exception hierarchy for the sbxctl Python SDK."""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .types import ExecResult


class SbxError(Exception):
    """Base error raised by all sbxctl Python SDK operations."""


class SbxBridgeError(SbxError):
    """Raised when the underlying `sbx bridge` process fails, crashes, or breaks protocol."""


class SbxBinaryNotFoundError(SbxBridgeError):
    """Raised when no `sbx` binary or source checkout can be found to spawn the bridge."""


class SbxNotFoundError(SbxError):
    """Raised when a sandbox, profile, snapshot, or file does not exist."""


class SbxNotAwakeError(SbxError):
    """Raised when an operation requires an awake sandbox, but it is asleep or crashed."""


class SbxTimeoutError(SbxError):
    """Raised when an operation exceeds its timeout."""


class SbxUnsupportedError(SbxError):
    """Raised when a provider or profile configuration does not support an operation."""


class SbxConfigError(SbxError):
    """Raised when sbxctl configuration is missing, untrusted, or invalid."""


class SbxSerializationError(SbxError):
    """Raised when a Python callable, argument, or return value cannot be serialized."""


class SbxPoolExhaustedError(SbxError):
    """Raised when waiting to acquire from a warm sandbox pool times out or pool is closed."""


class SbxCommandError(SbxError):
    """Raised when a sandbox shell command exits non-zero and `check=True`."""

    def __init__(
        self,
        message: str,
        *,
        code: int,
        stdout: str = "",
        stderr: str = "",
        command: str = "",
        sandbox: str = "",
        result: Optional[ExecResult] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.command = command
        self.sandbox = sandbox
        self.result = result


class SbxRemoteError(SbxError):
    """Raised when a remote Python function raises an exception inside a sandbox."""

    def __init__(
        self,
        exc_type: str,
        exc_message: str,
        *,
        remote_traceback: str = "",
        sandbox: str = "",
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        detail = f"{exc_type}: {exc_message}" if exc_message else exc_type
        if sandbox:
            summary = f"[{sandbox}] remote {detail}"
        else:
            summary = f"remote {detail}"
        if remote_traceback:
            summary = f"{summary}\n{remote_traceback.rstrip()}"
        super().__init__(summary)
        self.exc_type = exc_type
        self.exc_message = exc_message
        self.remote_traceback = remote_traceback
        self.sandbox = sandbox
        self.stdout = stdout
        self.stderr = stderr
