"""Synchronous `sbxctl` client (`Sandbox`, `SandboxInstance`, `Reservation`)."""

from __future__ import annotations

import atexit
import base64
import contextlib
import io
import re
import secrets
import shlex
import tempfile
import threading
import weakref
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Callable, Iterable, Iterator, Mapping, Optional, Sequence, TypeVar, overload

from ._http_transport import SyncHttpControlTransport, resolve_control_url, resolve_guest_profile
from ._image import Image
from ._mounts import (
    Mount,
    MountSpec,
    apply_mounts_sync,
    merge_mounts,
    normalize_mounts,
    pack_directory_tar_gz,
    partition_mounts,
    unpack_directory_tar_gz,
)
from ._pool import AsyncSandboxPool, SandboxPool
from ._remote import RemoteFunction, build_remote_invocation, make_stdout_filter, parse_remote_output
from ._transport import SyncBridgeTransport
from .errors import SbxError, SbxNotFoundError, SbxUnsupportedError
from .types import (
    ActivityInfo,
    BridgeVersion,
    BuiltImage,
    DoctorResult,
    ExecResult,
    FileEntry,
    FileStat,
    InspectInfo,
    ProfilesInfo,
    ReleaseResult,
    ReservationInfo,
    ReservationList,
    ResizeResult,
    SandboxInfo,
    SetupResult,
    SnapshotInfo,
    SnapshotList,
    UrlInfo,
)

if TYPE_CHECKING:
    from ._async_client import AsyncReservation, AsyncSandbox

T = TypeVar("T")

STREAM_THRESHOLD_BYTES = 1024 * 1024
STREAM_CHUNK_BYTES = 256 * 1024


def _auto_name(prefix: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", prefix.lower()).strip("-")[:20].rstrip("-") or "sbx"
    return f"{cleaned}-{secrets.token_hex(4)}"


def _rpc_timeout(command_timeout: Optional[float], default: Optional[float] = None) -> Optional[float]:
    if command_timeout is None:
        return default
    return float(command_timeout) + 30.0


def _serialize_image_arg(image: Optional[Image | BuiltImage | str]) -> Optional[str | dict[str, Any]]:
    if image is None:
        return None
    if isinstance(image, str):
        return image
    if isinstance(image, BuiltImage):
        return image.image_id
    if isinstance(image, Image):
        return image.to_spec()
    raise TypeError(f"image must be Image, BuiltImage, or str, got {image!r}")


def _apply_resource_params(
    params: dict[str, Any],
    *,
    cpu: Optional[float | int | str] = None,
    memory: Optional[int | str] = None,
    gpu: Optional[str] = None,
) -> None:
    if cpu is not None:
        params["cpu"] = cpu
    if memory is not None:
        if isinstance(memory, (int, float)) and not isinstance(memory, bool):
            params["memoryMiB"] = int(memory)
        else:
            params["memory"] = memory
    if gpu is not None:
        params["gpu"] = gpu


def _apply_override_params(
    params: dict[str, Any],
    *,
    timeout: Optional[str | int | float] = None,
    sandbox_timeout: Optional[str | int | float] = None,
    idle_timeout: Optional[str | int | float] = None,
    workdir: Optional[str] = None,
    block_network: Optional[bool] = None,
    egress_allow: Optional[Sequence[str]] = None,
) -> None:
    if timeout is not None and sandbox_timeout is not None:
        raise ValueError("pass either timeout or sandbox_timeout, not both")
    eff_timeout = timeout if timeout is not None else sandbox_timeout
    if eff_timeout is not None:
        if isinstance(eff_timeout, str):
            params["timeout"] = eff_timeout
        elif isinstance(eff_timeout, (int, float)) and not isinstance(eff_timeout, bool):
            params["timeoutSeconds"] = eff_timeout
        else:
            raise TypeError(f"timeout must be seconds (int/float) or duration string, got {eff_timeout!r}")
    if idle_timeout is not None:
        if isinstance(idle_timeout, str):
            params["idleTimeout"] = idle_timeout
        elif isinstance(idle_timeout, (int, float)) and not isinstance(idle_timeout, bool):
            params["idleTimeoutSeconds"] = idle_timeout
        else:
            raise TypeError(f"idle_timeout must be seconds (int/float) or duration string, got {idle_timeout!r}")
    if workdir is not None:
        params["workdir"] = workdir
    if block_network is not None:
        params["blockNetwork"] = bool(block_network)
    if egress_allow is not None:
        params["egressAllow"] = list(egress_allow)


def _apply_stdin_param(
    params: dict[str, Any],
    stdin: Optional[str | bytes | bytearray | memoryview],
) -> None:
    if stdin is None:
        return
    if isinstance(stdin, (bytes, bytearray, memoryview)):
        params["stdinBase64"] = base64.b64encode(bytes(stdin)).decode("ascii")
    else:
        params["stdin"] = stdin


def _merge_setup_cmds(
    base: Optional[str | Sequence[str]],
    extra: Optional[str | Sequence[str]],
) -> Optional[str | Sequence[str]]:
    if base is None:
        return extra
    if extra is None:
        return base
    b_list = [base] if isinstance(base, str) else list(base)
    e_list = [extra] if isinstance(extra, str) else list(extra)
    return tuple([*b_list, *e_list])


class Reservation:
    """Handle to a cluster capacity reservation (`sbx reserve`), usable as a context manager."""

    def __init__(self, client: Sandbox, info: ReservationInfo, *, profile: Optional[str]) -> None:
        self._client = client
        self.info = info
        self.profile = info.profile or profile

    @property
    def id(self) -> str:
        return self.info.id

    @property
    def by(self) -> str:
        return self.info.by

    @property
    def slots(self) -> int:
        return self.info.slots

    @property
    def ready(self) -> int:
        return self.info.ready

    @property
    def expires(self) -> str:
        return self.info.expires

    @property
    def cpu(self) -> float:
        return self.info.cpu

    @property
    def memory_mib(self) -> int:
        return self.info.memory_mib

    @property
    def image(self) -> str:
        return self.info.image

    @property
    def warm(self) -> bool:
        return self.info.warm

    @property
    def key(self) -> Optional[str]:
        return self.info.key

    def refresh(self) -> ReservationInfo:
        listed = self._client.reservations(profile=self.profile)
        for item in listed.reservations:
            if item.id == self.id:
                self.info = item
                return item
        self.info = ReservationInfo(
            id=self.id,
            by=self.info.by,
            slots=0,
            ready=0,
            expires=self.info.expires,
            cpu=self.info.cpu,
            memory_mib=self.info.memory_mib,
            image=self.info.image,
            warm=self.info.warm,
            key=self.info.key,
            profile=self.profile,
            ttl_seconds=self.info.ttl_seconds,
            max=self.info.max,
        )
        return self.info

    def release(self) -> ReleaseResult:
        return self._client.release_reservation(self.id, profile=self.profile)

    rm = release

    def __enter__(self) -> Reservation:
        return self

    def __exit__(self, *_args: object) -> None:
        try:
            self.release()
        except Exception:
            pass


class SandboxInstance:
    """Synchronous handle to a single `sbxctl` sandbox instance."""

    def __init__(
        self,
        client: Sandbox,
        name: str,
        *,
        profile: Optional[str] = None,
        info: Optional[SandboxInfo] = None,
        urls: Sequence[UrlInfo] = (),
    ) -> None:
        self._client = client
        self.name = name
        self._profile = info.profile if info is not None else profile
        self.info: Optional[SandboxInfo] = info
        self.urls: tuple[UrlInfo, ...] = tuple(urls)

    @property
    def profile(self) -> Optional[str]:
        return self.info.profile if self.info is not None else self._profile

    @property
    def status(self) -> Optional[str]:
        return self.info.status if self.info is not None else None

    @property
    def workdir(self) -> Optional[str]:
        return self.info.workdir if self.info is not None else None

    @property
    def repo(self) -> Optional[str]:
        return self.info.repo if self.info is not None else None

    @property
    def branch(self) -> Optional[str]:
        return self.info.branch if self.info is not None else None

    @property
    def provider(self) -> Optional[str]:
        return self.info.provider if self.info is not None else None

    @property
    def tags_map(self) -> dict[str, str]:
        return dict(self.info.tags) if self.info is not None else {}

    def _pargs(self) -> dict[str, Any]:
        p = self.profile
        return {"profile": p} if p is not None else {}

    def refresh(self, *, local: bool = False) -> SandboxInfo:
        data = self._client._call("sandbox.get", {"name": self.name, **self._pargs(), "local": local})
        raw = data.get("sandbox")
        if raw is None:
            raise SbxNotFoundError(f"no sandbox named {self.name}")
        info = SandboxInfo.from_dict(raw)
        self.info = info
        self._profile = info.profile
        if info.status == "awake":
            try:
                self.urls = self.get_urls()
            except Exception:
                self.urls = ()
        else:
            self.urls = ()
        return info

    def up(
        self,
        *,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        provider: Optional[str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> SandboxInstance:
        params: dict[str, Any] = {
            "name": self.name,
            **self._pargs(),
            "waitSetup": wait_setup,
            "pair": pair,
            "open": open,
        }
        if repo is not None:
            params["repo"] = repo
        if branch is not None:
            params["branch"] = branch
        if clone is not None:
            params["clone"] = clone
        if snapshot is not None:
            params["snapshot"] = snapshot
        if image is not None:
            params["image"] = _serialize_image_arg(image)
        if provider is not None:
            params["provider"] = provider
        if reserve_key is not None:
            params["reserveKey"] = reserve_key
        _apply_resource_params(params, cpu=cpu, memory=memory, gpu=gpu)
        _apply_override_params(
            params,
            timeout=timeout,
            sandbox_timeout=sandbox_timeout,
            idle_timeout=idle_timeout,
            workdir=workdir,
            block_network=block_network,
            egress_allow=egress_allow,
        )
        if ephemeral is not None:
            params["ephemeral"] = ephemeral
        if no_snapshot is not None:
            params["noSnapshot"] = no_snapshot
        if ttl is not None:
            params["ttl"] = ttl
        if tags:
            params["tags"] = dict(tags)
        data = self._client._call("sandbox.up", params)
        self.info = SandboxInfo.from_dict(data["sandbox"])
        self._profile = self.info.profile
        self.urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        return self

    wake = up

    def resize(
        self,
        *,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        reset: bool = False,
        wake: bool = True,
        wait_setup: bool = False,
    ) -> ResizeResult:
        res = self._client.resize(
            self.name,
            cpu=cpu,
            memory=memory,
            gpu=gpu,
            reset=reset,
            wake=wake,
            wait_setup=wait_setup,
            profile=self.profile,
        )
        self.info = res.sandbox
        self._profile = res.sandbox.profile
        self.urls = res.urls
        return res

    def sleep(self) -> SandboxInfo:
        data = self._client._call("sandbox.sleep", {"name": self.name, **self._pargs()})
        self.info = SandboxInfo.from_dict(data["sandbox"])
        self.urls = ()
        return self.info

    def rm(self, *, force: bool = False, keep_snapshot: bool = False) -> None:
        self._client._call(
            "sandbox.rm",
            {"names": [self.name], **self._pargs(), "force": force, "keepSnapshot": keep_snapshot},
        )
        self.urls = ()

    delete = rm

    def snapshot(self) -> SnapshotInfo:
        data = self._client._call("sandbox.snapshot", {"name": self.name, **self._pargs()})
        snap = SnapshotInfo.from_dict(data)
        if self.info is not None:
            self.refresh(local=True)
        return snap

    def snapshots(self) -> SnapshotList:
        data = self._client._call("sandbox.snapshots", {"name": self.name, **self._pargs()})
        return SnapshotList.from_dict(data)

    def restore(
        self,
        snapshot_id: Optional[str] = None,
        *,
        wake: bool = True,
        wait_setup: bool = False,
    ) -> SandboxInfo:
        params: dict[str, Any] = {
            "name": self.name,
            **self._pargs(),
            "wake": wake,
            "waitSetup": wait_setup,
        }
        if snapshot_id is not None:
            params["snapshotId"] = snapshot_id
        data = self._client._call("sandbox.restore", params)
        self.info = SandboxInfo.from_dict(data["sandbox"])
        self.urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        return self.info

    def fork(
        self,
        name: Optional[str] = None,
        *,
        snapshot_id: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        prefix: Optional[str] = None,
    ) -> SandboxInstance:
        target_snapshot = snapshot_id
        if target_snapshot is None:
            info = self.refresh(local=True)
            if info.status == "awake":
                target_snapshot = self.snapshot().snapshot_id
            else:
                listed = self.snapshots()
                target_snapshot = listed.current
        if not target_snapshot:
            raise SbxNotFoundError(f"{self.name} has no snapshot to fork from")
        fork_name = name or _auto_name(prefix or f"{self.name[:16]}-fork")
        return self._client._up_raw(
            fork_name,
            profile=self.profile,
            provider=self.provider,
            repo=repo,
            branch=branch,
            clone=clone,
            snapshot=target_snapshot,
            cpu=cpu,
            memory=memory,
            tags=tags,
            wait_setup=wait_setup,
            pair=False,
            open=False,
        )

    def run(
        self,
        command: str | Sequence[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
        stdin: Optional[str | bytes | bytearray | memoryview] = None,
        check: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
    ) -> ExecResult:
        cmd_str = command if isinstance(command, str) else shlex.join(command)
        params: dict[str, Any] = {
            "name": self.name,
            "command": cmd_str,
            **self._pargs(),
            "stream": bool(on_stdout is not None or on_stderr is not None),
        }
        if cwd is not None:
            params["cwd"] = cwd
        if env is not None:
            params["env"] = dict(env)
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        _apply_stdin_param(params, stdin)

        if on_stdout is None and on_stderr is None:
            data = self._client._call("sandbox.exec", params, timeout=_rpc_timeout(timeout))
            res = ExecResult.from_dict(data)
        else:
            res_dict: Optional[dict[str, Any]] = None
            for kind, payload in self._client._ensure_transport().stream(
                "sandbox.exec",
                params,
                timeout=_rpc_timeout(timeout),
            ):
                if kind == "chunk":
                    stream_name, text_chunk = payload
                    if stream_name == "stderr":
                        if on_stderr is not None:
                            on_stderr(text_chunk)
                    elif on_stdout is not None:
                        on_stdout(text_chunk)
                elif kind == "result":
                    res_dict = payload
            res = ExecResult.from_dict(res_dict or {"code": -1, "stdout": "", "stderr": ""})

        if check:
            res.raise_for_status(command=cmd_str, sandbox=self.name)
        return res

    def stream(
        self,
        command: str | Sequence[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
        stdin: Optional[str | bytes | bytearray | memoryview] = None,
        include_stderr: bool = False,
        check: bool = False,
    ) -> Iterator[str]:
        cmd_str = command if isinstance(command, str) else shlex.join(command)
        params: dict[str, Any] = {
            "name": self.name,
            "command": cmd_str,
            **self._pargs(),
            "stream": True,
        }
        if cwd is not None:
            params["cwd"] = cwd
        if env is not None:
            params["env"] = dict(env)
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        _apply_stdin_param(params, stdin)

        res_dict: Optional[dict[str, Any]] = None
        for kind, payload in self._client._ensure_transport().stream(
            "sandbox.exec",
            params,
            timeout=_rpc_timeout(timeout),
        ):
            if kind == "chunk":
                stream_name, text_chunk = payload
                if text_chunk and (stream_name == "stdout" or include_stderr):
                    yield text_chunk
            elif kind == "result":
                res_dict = payload

        if check and res_dict is not None:
            ExecResult.from_dict(res_dict).raise_for_status(command=cmd_str, sandbox=self.name)

    def run_python(
        self,
        fn: Callable[..., T],
        *args: Any,
        serializer: str = "pickle",
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        python: str = "python3",
        on_stdout: Optional[Callable[[str], None]] = None,
        **kwargs: Any,
    ) -> T:
        cmd, stdin_payload, nonce = build_remote_invocation(
            fn,
            args,
            kwargs,
            serializer=serializer,
            packages=packages,
            setup_cmd=setup_cmd,
            env=env,
            python=python,
        )
        filtered_stdout = make_stdout_filter(nonce, on_stdout) if on_stdout is not None else None
        res = self.run(
            cmd,
            cwd=cwd,
            timeout=timeout,
            stdin=stdin_payload,
            check=False,
            on_stdout=filtered_stdout,
        )
        if filtered_stdout is not None:
            filtered_stdout.flush()
        return parse_remote_output(
            res,
            nonce=nonce,
            serializer=serializer,
            sandbox_name=self.name,
            command=getattr(fn, "__name__", "<callable>"),
        )

    def iter_bytes(
        self,
        path: str,
        *,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
        chunk_size: int = STREAM_CHUNK_BYTES,
    ) -> Iterator[bytes]:
        params: dict[str, Any] = {
            "name": self.name,
            "path": path,
            "chunkSize": int(chunk_size),
            **self._pargs(),
        }
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        for kind, payload in self._client._ensure_transport().stream(
            "file.read.stream",
            params,
            timeout=_rpc_timeout(timeout),
        ):
            if kind == "chunk":
                stream_name, b64_chunk = payload
                if stream_name == "data" and b64_chunk:
                    yield base64.b64decode(b64_chunk)

    def read_bytes(
        self,
        path: str,
        *,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        if self._client._supports_capability("file.stream"):
            return b"".join(self.iter_bytes(path, user=user, timeout=timeout))
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        data = self._client._call("file.read", params, timeout=_rpc_timeout(timeout))
        return base64.b64decode(data["contentBase64"])

    def read_file(
        self,
        path: str,
        *,
        encoding: str = "utf-8",
        errors: str = "strict",
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> str:
        return self.read_bytes(path, user=user, timeout=timeout).decode(encoding, errors=errors)

    def upload_stream(
        self,
        source: BinaryIO | Iterable[bytes | bytearray | memoryview],
        remote_path: str,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
        chunk_size: int = STREAM_CHUNK_BYTES,
    ) -> int:
        open_params: dict[str, Any] = {
            "name": self.name,
            "path": remote_path,
            "mkdir": mkdir,
            **self._pargs(),
        }
        if mode is not None:
            open_params["mode"] = mode
        if user is not None:
            open_params["user"] = user
        if timeout is not None:
            open_params["timeoutSeconds"] = float(timeout)
        handle_id = str(self._client._call("file.write.open", open_params, timeout=_rpc_timeout(timeout))["handleId"])
        seq = 0
        total = 0
        try:
            read_fn = getattr(source, "read", None)
            if callable(read_fn):
                while True:
                    chunk = read_fn(chunk_size)
                    if not chunk:
                        break
                    raw_chunk = bytes(chunk)
                    self._client._call(
                        "file.write.chunk",
                        {"handleId": handle_id, "seq": seq, "dataBase64": base64.b64encode(raw_chunk).decode("ascii")},
                        timeout=_rpc_timeout(timeout),
                    )
                    seq += 1
                    total += len(raw_chunk)
            else:
                for chunk in source:
                    raw_chunk = bytes(chunk)
                    if not raw_chunk:
                        continue
                    self._client._call(
                        "file.write.chunk",
                        {"handleId": handle_id, "seq": seq, "dataBase64": base64.b64encode(raw_chunk).decode("ascii")},
                        timeout=_rpc_timeout(timeout),
                    )
                    seq += 1
                    total += len(raw_chunk)
            res = self._client._call(
                "file.write.close",
                {"handleId": handle_id, "abort": False},
                timeout=_rpc_timeout(timeout),
            )
            return int(res.get("size", total))
        except BaseException:
            try:
                self._client._call("file.write.close", {"handleId": handle_id, "abort": True}, timeout=15.0)
            except Exception:
                pass
            raise

    def write_bytes(
        self,
        path: str,
        data: bytes | bytearray | memoryview,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> int:
        raw = bytes(data)
        if len(raw) >= STREAM_THRESHOLD_BYTES and self._client._supports_capability("file.stream"):
            return self.upload_stream(io.BytesIO(raw), path, mode=mode, mkdir=mkdir, user=user, timeout=timeout)
        params: dict[str, Any] = {
            "name": self.name,
            "path": path,
            "contentBase64": base64.b64encode(raw).decode("ascii"),
            "mkdir": mkdir,
            **self._pargs(),
        }
        if mode is not None:
            params["mode"] = mode
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        res = self._client._call("file.write", params, timeout=_rpc_timeout(timeout))
        return int(res.get("size", len(raw)))

    def write_file(
        self,
        path: str,
        content: str,
        *,
        encoding: str = "utf-8",
        mode: Optional[str] = None,
        mkdir: bool = True,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> int:
        return self.write_bytes(path, content.encode(encoding), mode=mode, mkdir=mkdir, user=user, timeout=timeout)

    def upload(
        self,
        local_path: str | Path,
        remote_path: str,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        user: Optional[str] = None,
        exclude: Sequence[str] = (),
        clean: bool = False,
        timeout: Optional[float] = None,
    ) -> int:
        p = Path(local_path).expanduser()
        if p.is_dir():
            return self.upload_dir(p, remote_path, exclude=exclude, mkdir=mkdir, user=user, clean=clean, timeout=timeout)
        if self._client._supports_capability("file.stream"):
            with p.open("rb") as f:
                return self.upload_stream(f, remote_path, mode=mode, mkdir=mkdir, user=user, timeout=timeout)
        return self.write_bytes(remote_path, p.read_bytes(), mode=mode, mkdir=mkdir, user=user, timeout=timeout)

    def upload_dir(
        self,
        local_dir: str | Path,
        remote_dir: str,
        *,
        exclude: Sequence[str] = (),
        mkdir: bool = True,
        user: Optional[str] = None,
        clean: bool = False,
        timeout: Optional[float] = None,
    ) -> int:
        archive, file_count = pack_directory_tar_gz(Path(local_dir), exclude=exclude)
        q_remote = shlex.quote(remote_dir)
        clean_step = 'rm -rf "$p" && ' if clean else ""
        mkdir_step = 'mkdir -p "$p" && ' if (mkdir or clean) else ""
        if len(archive) >= STREAM_THRESHOLD_BYTES and self._client._supports_capability("file.stream"):
            tmp_tar = f"/tmp/sbx-upload-{secrets.token_hex(8)}.tar.gz"
            self.upload_stream(io.BytesIO(archive), tmp_tar, user=user, timeout=timeout)
            try:
                cmd = f"p={q_remote}\nt={shlex.quote(tmp_tar)}\n{clean_step}{mkdir_step}tar -xzf \"$t\" -C \"$p\" && rm -f \"$t\""
                self.run(cmd, user=user, timeout=timeout, check=True)
            except BaseException:
                try:
                    self.rm_file(tmp_tar, user=user)
                except Exception:
                    pass
                raise
            return file_count
        encoded = base64.b64encode(archive).decode("ascii")
        cmd = f"p={q_remote}\n{clean_step}{mkdir_step}base64 -d | tar -xzf - -C \"$p\""
        self.run(cmd, stdin=encoded, user=user, timeout=timeout, check=True)
        return file_count

    def download(
        self,
        remote_path: str,
        local_path: str | Path,
        *,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> int:
        import tempfile

        dest = Path(local_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=f".{dest.name}.sbx-tmp-", delete=False) as f:
                tmp_path = Path(f.name)
                if self._client._supports_capability("file.stream"):
                    total = 0
                    for chunk in self.iter_bytes(remote_path, user=user, timeout=timeout):
                        f.write(chunk)
                        total += len(chunk)
                else:
                    data = self.read_bytes(remote_path, user=user, timeout=timeout)
                    f.write(data)
                    total = len(data)
            tmp_path.replace(dest)
            return total
        except BaseException:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def download_dir(
        self,
        remote_dir: str,
        local_dir: str | Path,
        *,
        exclude: Sequence[str] = (),
        timeout: Optional[float] = None,
    ) -> int:
        q_remote = shlex.quote(remote_dir)
        excl_args = " ".join(f"--exclude={shlex.quote(pat)}" for pat in exclude)
        cmd = (
            f"p={q_remote}\n"
            'if [ ! -e "$p" ]; then exit 66; fi\n'
            'if [ ! -d "$p" ]; then exit 67; fi\n'
            f'tar {excl_args} -czf - -C "$p" . | base64 | tr -d "\\n"'
        )
        res = self.run(cmd, timeout=timeout, check=False)
        if res.code == 66:
            raise SbxNotFoundError(f"no such directory in {self.name}: {remote_dir}")
        if res.code == 67:
            raise SbxError(f"path in {self.name} is not a directory: {remote_dir}")
        res.raise_for_status(command=f"download_dir {remote_dir}", sandbox=self.name)
        archive = base64.b64decode(res.stdout.replace("\n", "").strip())
        return unpack_directory_tar_gz(archive, Path(local_dir))

    def mount(self, *mounts: MountSpec, timeout: Optional[float] = None) -> SandboxInstance:
        normalized = normalize_mounts(mounts)
        apply_mounts_sync(self, normalized, timeout=timeout)
        return self

    @contextlib.contextmanager
    def checkpoint(
        self,
        *,
        restore_on: str = "always",
        wake: bool = True,
        wait_setup: bool = False,
    ) -> Iterator[SnapshotInfo]:
        if restore_on not in ("always", "error", "never"):
            raise ValueError(f"restore_on must be 'always', 'error', or 'never', got {restore_on!r}")
        if restore_on != "never" and self.provider in ("nitro", "exe"):
            raise SbxUnsupportedError(
                f"{self.provider} keeps one disk per sandbox and cannot roll back to a checkpoint snapshot"
            )
        snap = self.snapshot()
        errored = False
        try:
            yield snap
        except BaseException:
            errored = True
            raise
        finally:
            should_restore = restore_on == "always" or (restore_on == "error" and errored)
            if should_restore:
                try:
                    self.restore(snap.snapshot_id, wake=wake, wait_setup=wait_setup)
                except Exception:
                    if not errored:
                        raise

    def stat(self, path: str, *, user: Optional[str] = None, timeout: Optional[float] = None) -> FileStat:
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        return FileStat.from_dict(self._client._call("file.stat", params, timeout=_rpc_timeout(timeout)))

    def exists(self, path: str, *, user: Optional[str] = None, timeout: Optional[float] = None) -> bool:
        return self.stat(path, user=user, timeout=timeout).exists

    def list_dir(
        self,
        path: str = ".",
        *,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> tuple[FileEntry, ...]:
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        data = self._client._call("file.list", params, timeout=_rpc_timeout(timeout))
        return tuple(FileEntry.from_dict(e) for e in (data.get("entries") or []))

    def rm_file(
        self,
        path: str,
        *,
        recursive: bool = False,
        user: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> bool:
        params: dict[str, Any] = {"name": self.name, "path": path, "recursive": recursive, **self._pargs()}
        if user is not None:
            params["user"] = user
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        data = self._client._call("file.rm", params, timeout=_rpc_timeout(timeout))
        return bool(data.get("removed", False))

    def inspect(self) -> InspectInfo:
        return InspectInfo.from_dict(self._client._call("sandbox.inspect", {"name": self.name, **self._pargs()}))

    def activity(self) -> ActivityInfo:
        return ActivityInfo.from_dict(self._client._call("sandbox.activity", {"name": self.name, **self._pargs()}))

    def get_urls(self) -> tuple[UrlInfo, ...]:
        data = self._client._call("sandbox.url", {"name": self.name, **self._pargs()})
        urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        self.urls = urls
        return urls

    def logs(self, lines: int = 60) -> str:
        data = self._client._call("sandbox.logs", {"name": self.name, "lines": int(lines), **self._pargs()})
        return str(data.get("logs", ""))

    def setup(self) -> SetupResult:
        return SetupResult.from_dict(self._client._call("sandbox.setup", {"name": self.name, **self._pargs()}))

    def tags(
        self,
        *,
        set: Optional[Mapping[str, str]] = None,
        remove: Optional[Sequence[str]] = None,
    ) -> dict[str, str]:
        params: dict[str, Any] = {"name": self.name, **self._pargs()}
        if set is not None:
            params["set"] = {str(k): str(v) for k, v in set.items()}
        if remove is not None:
            params["remove"] = list(remove)
        data = self._client._call("sandbox.tag", params)
        tags_dict = {str(k): str(v) for k, v in (data.get("tags") or {}).items()}
        if self.info is not None:
            self.info = SandboxInfo(
                name=self.info.name,
                profile=self.info.profile,
                status=self.info.status,
                kind=self.info.kind,
                repo=self.info.repo,
                branch=self.info.branch,
                workdir=self.info.workdir,
                owner=self.info.owner,
                provider=self.info.provider,
                created_at=self.info.created_at,
                woke_at=self.info.woke_at,
                slept_at=self.info.slept_at,
                wake=self.info.wake,
                tags=tags_dict,
                resources=self.info.resources,
                ephemeral=self.info.ephemeral,
                expires_at=self.info.expires_at,
            )
        return tags_dict

    def __repr__(self) -> str:
        return f"SandboxInstance(name={self.name!r}, profile={self.profile!r}, status={self.status!r})"


class _SandboxRunContext:
    """Dual sync/async context manager returned by `Sandbox.run(...)`."""

    def __init__(
        self,
        sbx: Sandbox,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        reserve_warm: bool,
        reserve_key: Optional[str],
        prewarm: bool,
    ) -> None:
        self._sbx = sbx
        self._reserve = reserve
        self._reserve_ttl = reserve_ttl
        self._reserve_wait = reserve_wait
        self._reserve_no_image = reserve_no_image
        self._reserve_warm = reserve_warm
        self._reserve_key = reserve_key
        self._prewarm = prewarm

    def __enter__(self) -> Sandbox:
        self._sbx._start_sync(
            reserve=self._reserve,
            reserve_ttl=self._reserve_ttl,
            reserve_wait=self._reserve_wait,
            reserve_no_image=self._reserve_no_image,
            reserve_warm=self._reserve_warm,
            reserve_key=self._reserve_key,
            prewarm=self._prewarm,
        )
        return self._sbx

    def __exit__(self, *_args: object) -> None:
        self._sbx._stop_sync()

    async def __aenter__(self) -> Sandbox:
        await self._sbx._start_async(
            reserve=self._reserve,
            reserve_ttl=self._reserve_ttl,
            reserve_wait=self._reserve_wait,
            reserve_no_image=self._reserve_no_image,
            reserve_warm=self._reserve_warm,
            reserve_key=self._reserve_key,
            prewarm=self._prewarm,
        )
        return self._sbx

    async def __aexit__(self, *_args: object) -> None:
        await self._sbx._stop_async()


class Sandbox:
    """Unified, lazy client and orchestrator for `sbxctl` sandboxes, pools, reservations, and remote functions."""

    def __init__(
        self,
        profile: Optional[str] = None,
        *,
        name: str = "sbx",
        provider: Optional[str] = None,
        binary: Optional[str | Path] = None,
        control_url: Optional[str] = None,
        token: Optional[str] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        config_dir: Optional[str | Path] = None,
        state_dir: Optional[str | Path] = None,
        timeout: Optional[float] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: bool = True,
        reserve_no_image: bool = False,
        reserve_warm: bool = False,
        reserve_key: Optional[str] = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        wait_setup: bool = False,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        remote_env: Optional[Mapping[str, str]] = None,
        python: str = "python3",
        serializer: str = "pickle",
        max_concurrency: int = 8,
    ) -> None:
        self.name = name
        self.profile = profile
        self.provider = provider
        self._binary = binary
        self._control_url = control_url
        self._token = token
        self._cwd = cwd
        self._raw_env = dict(env) if env is not None else None
        self._config_dir = config_dir
        self._state_dir = state_dir
        self._timeout = timeout
        self._on_stderr = on_stderr

        merged_env = dict(env) if env is not None else {}
        if config_dir is not None:
            merged_env["SBX_CONFIG_DIR"] = str(config_dir)
        if state_dir is not None:
            merged_env["SBX_STATE_DIR"] = str(state_dir)
        self._merged_env: Optional[dict[str, str]] = merged_env or None

        self.reserve_count = reserve
        self.reserve_ttl = reserve_ttl
        self.reserve_wait = reserve_wait
        self.reserve_no_image = reserve_no_image
        self.reserve_warm = reserve_warm
        self.reserve_key = reserve_key
        self.pool_size = pool_size
        self.pool_max_size = pool_max_size
        self.repo = repo
        self.branch = branch
        self.clone = clone
        self.snapshot = snapshot
        self.image = image
        self.cpu = cpu
        self.memory = memory
        self.gpu = gpu
        self.sandbox_timeout = sandbox_timeout
        self.idle_timeout = idle_timeout
        self.workdir = workdir
        self.block_network = block_network
        self.egress_allow = tuple(egress_allow) if egress_allow is not None else None
        self.ephemeral_default = ephemeral
        self.no_snapshot_default = no_snapshot
        self.ttl_default = ttl
        self.wait_setup = wait_setup
        self.reset_cmd = reset_cmd
        self.on_release = on_release
        self.pool_on_exit = pool_on_exit
        self.replenish = replenish
        self.discard_on_error = discard_on_error
        self.mounts = normalize_mounts(mounts)
        self.tags = {str(k): str(v) for k, v in tags.items()} if tags else None
        self.packages = tuple(packages)
        self.setup_cmd = setup_cmd
        self.remote_env = dict(remote_env) if remote_env else None
        self.python = python
        self.serializer = serializer
        self.max_concurrency = max_concurrency

        self._lock = threading.RLock()
        self._transport: Optional[SyncBridgeTransport | SyncHttpControlTransport] = None
        self._capabilities: Optional[frozenset[str]] = None
        self._async_delegate: Optional[AsyncSandbox] = None
        self._functions: list[RemoteFunction[Any]] = []
        self._owned_pools: list[SandboxPool] = []
        self._owned_async_pools: list[AsyncSandboxPool] = []
        self._shared_pool: Optional[SandboxPool] = None
        self._reservation: Optional[Reservation] = None
        self._run_reserve_key: Optional[str] = None

        self_ref = weakref.ref(self)

        def _cleanup_at_exit() -> None:
            inst = self_ref()
            if inst is not None:
                try:
                    inst._stop_sync()
                except Exception:
                    pass

        self._atexit_cb = _cleanup_at_exit
        atexit.register(self._atexit_cb)

    @property
    def functions(self) -> tuple[RemoteFunction[Any], ...]:
        return tuple(self._functions)

    @property
    def reservation(self) -> Optional[Reservation | AsyncReservation]:
        if self._reservation is not None:
            return self._reservation
        if self._async_delegate is not None:
            return self._async_delegate.reservation
        return None

    @property
    def default_pool(self) -> Optional[SandboxPool | AsyncSandboxPool]:
        if self._shared_pool is not None:
            return self._shared_pool
        if self._async_delegate is not None:
            return self._async_delegate.default_pool
        return None

    def _new_transport(self) -> SyncBridgeTransport | SyncHttpControlTransport:
        resolved_url = resolve_control_url(self._control_url, env=self._merged_env, binary=self._binary)
        if resolved_url is not None:
            if self.profile is None and self._control_url is None and not (self._merged_env or {}).get("SBX_CONTROL_URL"):
                self.profile = resolve_guest_profile(self._merged_env)
            return SyncHttpControlTransport(
                url=resolved_url,
                token=self._token,
                state_dir=self._state_dir,
                env=self._merged_env,
                on_stderr=self._on_stderr,
                default_timeout=self._timeout,
            )
        return SyncBridgeTransport(
            binary=self._binary,
            cwd=self._cwd,
            env=self._merged_env,
            on_stderr=self._on_stderr,
            default_timeout=self._timeout,
        )

    def _ensure_transport(self) -> SyncBridgeTransport | SyncHttpControlTransport:
        with self._lock:
            if self._transport is None:
                self._transport = self._new_transport()
            return self._transport

    def _new_async_delegate(self) -> AsyncSandbox:
        from ._async_client import AsyncSandbox

        return AsyncSandbox(
            self.profile,
            name=self.name,
            provider=self.provider,
            binary=self._binary,
            control_url=self._control_url,
            token=self._token,
            cwd=self._cwd,
            env=self._raw_env,
            config_dir=self._config_dir,
            state_dir=self._state_dir,
            timeout=self._timeout,
            on_stderr=self._on_stderr,
            reserve=self.reserve_count,
            reserve_ttl=self.reserve_ttl,
            reserve_wait=self.reserve_wait,
            reserve_no_image=self.reserve_no_image,
            reserve_warm=self.reserve_warm,
            reserve_key=self.reserve_key,
            pool_size=self.pool_size,
            pool_max_size=self.pool_max_size,
            repo=self.repo,
            branch=self.branch,
            clone=self.clone,
            snapshot=self.snapshot,
            image=self.image,
            cpu=self.cpu,
            memory=self.memory,
            gpu=self.gpu,
            sandbox_timeout=self.sandbox_timeout,
            idle_timeout=self.idle_timeout,
            workdir=self.workdir,
            block_network=self.block_network,
            egress_allow=self.egress_allow,
            ephemeral=self.ephemeral_default,
            no_snapshot=self.no_snapshot_default,
            ttl=self.ttl_default,
            wait_setup=self.wait_setup,
            reset_cmd=self.reset_cmd,
            on_release=self.on_release,
            pool_on_exit=self.pool_on_exit,
            replenish=self.replenish,
            discard_on_error=self.discard_on_error,
            mounts=self.mounts,
            tags=self.tags,
            packages=self.packages,
            setup_cmd=self.setup_cmd,
            remote_env=self.remote_env,
            python=self.python,
            serializer=self.serializer,
            max_concurrency=self.max_concurrency,
        )

    def _ensure_async_delegate(self) -> AsyncSandbox:
        with self._lock:
            if self._async_delegate is None:
                self._async_delegate = self._new_async_delegate()
            return self._async_delegate

    def _track_owned_pool(self, pool: Any) -> None:
        with self._lock:
            if pool not in self._owned_pools:
                self._owned_pools.append(pool)

    def _track_async_pool(self, pool: Any) -> None:
        with self._lock:
            if pool not in self._owned_async_pools:
                self._owned_async_pools.append(pool)

    def _profile(self, override: Optional[str]) -> Optional[str]:
        return override if override is not None else self.profile

    def _provider(self, override: Optional[str]) -> Optional[str]:
        return override if override is not None else self.provider

    def _call(self, method: str, params: Optional[Mapping[str, Any]] = None, *, timeout: Optional[float] = None) -> Any:
        return self._ensure_transport().call(method, params, timeout=timeout)

    def _supports_capability(self, cap: str) -> bool:
        with self._lock:
            if self._capabilities is not None:
                return cap in self._capabilities
        try:
            info = self.ping()
            caps = frozenset(str(x) for x in (info.get("capabilities") or ()))
        except Exception:
            return False
        with self._lock:
            self._capabilities = caps
        return cap in caps

    def _resolve_reserve_key(self, reserve_key: Optional[str]) -> Optional[str]:
        if reserve_key is not None:
            return reserve_key
        if self._run_reserve_key is not None:
            return self._run_reserve_key
        return self.reserve_key

    def _start_sync(
        self,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        reserve_warm: bool,
        reserve_key: Optional[str],
        prewarm: bool,
    ) -> None:
        self._run_reserve_key = reserve_key
        try:
            if reserve is not None and reserve > 0 and self._reservation is None:
                self._reservation = self.reserve(
                    reserve,
                    ttl=reserve_ttl,
                    wait=reserve_wait,
                    warm=reserve_warm,
                    key=reserve_key,
                    no_image=reserve_no_image,
                    profile=self.profile,
                )
            if self.pool_size is not None and self.pool_size > 0 and self._shared_pool is None:
                p = self.pool(
                    size=self.pool_size,
                    max_size=self.pool_max_size,
                    profile=self.profile,
                    provider=self.provider,
                    repo=self.repo,
                    branch=self.branch,
                    clone=self.clone,
                    snapshot=self.snapshot,
                    cpu=self.cpu,
                    memory=self.memory,
                    reserve_key=reserve_key,
                    wait_setup=self.wait_setup,
                    on_release=self.on_release,
                    on_exit=self.pool_on_exit,
                    reset_cmd=self.reset_cmd,
                    replenish=self.replenish,
                    max_concurrency=self.max_concurrency,
                    discard_on_error=self.discard_on_error,
                    mounts=self.mounts,
                    tags=self.tags,
                    prefix=self.name,
                )
                p.start()
                self._shared_pool = p
            if prewarm:
                for fn in self._functions:
                    fn.prewarm()
        except BaseException:
            self._stop_sync()
            raise

    def _stop_sync(self) -> None:
        with self._lock:
            pools = list(self._owned_pools)
            self._owned_pools.clear()
            shared_pool = self._shared_pool
            self._shared_pool = None
            res = self._reservation
            self._reservation = None
            self._run_reserve_key = None

        for p in pools:
            try:
                p.close()
            except Exception:
                pass
        for fn in self._functions:
            try:
                fn.close()
            except Exception:
                pass
        if shared_pool is not None:
            try:
                shared_pool.close()
            except Exception:
                pass
        if res is not None:
            try:
                res.release()
            except Exception:
                pass

        with self._lock:
            tr = self._transport
            self._transport = None
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass

    async def _start_async(
        self,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        reserve_warm: bool,
        reserve_key: Optional[str],
        prewarm: bool,
    ) -> None:
        self._run_reserve_key = reserve_key
        delegate = self._ensure_async_delegate()
        try:
            await delegate._start(
                reserve=reserve,
                reserve_ttl=reserve_ttl,
                reserve_wait=reserve_wait,
                reserve_no_image=reserve_no_image,
                reserve_warm=reserve_warm,
                reserve_key=reserve_key,
                prewarm=False,
            )
            if prewarm:
                for fn in self._functions:
                    await fn.aprewarm()
        except BaseException:
            await self._stop_async()
            raise

    async def _stop_async(self) -> None:
        with self._lock:
            fn_pools = list(self._owned_async_pools)
            self._owned_async_pools.clear()
            delegate = self._async_delegate
            self._async_delegate = None
            self._run_reserve_key = None

        for p in fn_pools:
            try:
                await p.close()
            except Exception:
                pass
        for fn in self._functions:
            try:
                await fn.aclose()
            except Exception:
                pass
        if delegate is not None:
            try:
                await delegate.aclose()
            except Exception:
                pass

    def run(
        self,
        *,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: Optional[bool] = None,
        reserve_no_image: Optional[bool] = None,
        reserve_warm: Optional[bool] = None,
        reserve_key: Optional[str] = None,
        prewarm: bool = True,
    ) -> _SandboxRunContext:
        """Start configured reservations and warm pools cleanly for `with sbx.run():` or `async with sbx.run():`."""
        return _SandboxRunContext(
            self,
            reserve=self.reserve_count if reserve is None else reserve,
            reserve_ttl=self.reserve_ttl if reserve_ttl is None else reserve_ttl,
            reserve_wait=self.reserve_wait if reserve_wait is None else reserve_wait,
            reserve_no_image=self.reserve_no_image if reserve_no_image is None else reserve_no_image,
            reserve_warm=self.reserve_warm if reserve_warm is None else reserve_warm,
            reserve_key=self.reserve_key if reserve_key is None else reserve_key,
            prewarm=prewarm,
        )

    def close(self) -> None:
        self._stop_sync()
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass

    async def aclose(self) -> None:
        await self._stop_async()
        self.close()

    def __enter__(self) -> Sandbox:
        self._start_sync(
            reserve=self.reserve_count,
            reserve_ttl=self.reserve_ttl,
            reserve_wait=self.reserve_wait,
            reserve_no_image=self.reserve_no_image,
            reserve_warm=self.reserve_warm,
            reserve_key=self.reserve_key,
            prewarm=True,
        )
        return self

    def __exit__(self, *_args: object) -> None:
        self._stop_sync()

    async def __aenter__(self) -> Sandbox:
        await self._start_async(
            reserve=self.reserve_count,
            reserve_ttl=self.reserve_ttl,
            reserve_wait=self.reserve_wait,
            reserve_no_image=self.reserve_no_image,
            reserve_warm=self.reserve_warm,
            reserve_key=self.reserve_key,
            prewarm=True,
        )
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self._stop_async()

    def ping(self) -> dict[str, Any]:
        return dict(self._call("ping", {}))

    def version(self) -> BridgeVersion:
        return BridgeVersion.from_dict(self._call("version", {}))

    def reload_config(self) -> dict[str, Any]:
        return dict(self._call("config.reload", {}))

    def profiles(self) -> ProfilesInfo:
        return ProfilesInfo.from_dict(self._call("profile.list", {}))

    def profile_show(self, profile: Optional[str] = None) -> dict[str, Any]:
        p = self._profile(profile)
        return dict(self._call("profile.show", {"profile": p} if p is not None else {}))

    def doctor(self, *, profile: Optional[str] = None, provider: Optional[str] = None) -> DoctorResult:
        params: dict[str, Any] = {}
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        return DoctorResult.from_dict(self._call("doctor", params))

    def instance(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        info: Optional[SandboxInfo] = None,
    ) -> SandboxInstance:
        return SandboxInstance(self, name, profile=self._profile(profile), info=info)

    def get(self, name: str, *, profile: Optional[str] = None, local: bool = False) -> Optional[SandboxInstance]:
        params: dict[str, Any] = {"name": name, "local": local}
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        data = self._call("sandbox.get", params)
        raw = data.get("sandbox")
        if raw is None:
            return None
        info = SandboxInfo.from_dict(raw)
        return SandboxInstance(self, info.name, profile=info.profile, info=info)

    def ls(
        self,
        *,
        profile: Optional[str] = None,
        tags: Optional[Mapping[str, Optional[str]] | Sequence[str]] = None,
        local: bool = False,
        include_ephemeral: bool = False,
    ) -> tuple[SandboxInfo, ...]:
        params: dict[str, Any] = {"local": local}
        if include_ephemeral:
            params["includeEphemeral"] = True
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        if tags is not None:
            params["tag"] = dict(tags) if isinstance(tags, Mapping) else list(tags)
        data = self._call("sandbox.list", params)
        return tuple(SandboxInfo.from_dict(item) for item in (data.get("sandboxes") or []))

    def check(self, *, profile: Optional[str] = None, provider: Optional[str] = None) -> tuple[SandboxInfo, ...]:
        params: dict[str, Any] = {}
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        data = self._call("sandbox.check", params)
        return tuple(SandboxInfo.from_dict(item) for item in (data.get("sandboxes") or []))

    def build_image(
        self,
        image: Image,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> BuiltImage:
        params: dict[str, Any] = image.to_spec()
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        return BuiltImage.from_dict(self._call("image.build", params))

    def rm_image(
        self,
        image: BuiltImage | str,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> dict[str, Any]:
        image_id = image.image_id if isinstance(image, BuiltImage) else str(image)
        params: dict[str, Any] = {"imageId": image_id}
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        return dict(self._call("image.rm", params))

    def dataset_push(
        self,
        local_dir: str | Path,
        target: str,
        *,
        format: Optional[str] = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"localDir": str(local_dir), "target": target}
        if format is not None:
            params["format"] = format
        return dict(self._call("dataset.push", params))

    def _up_raw(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        volumes: Optional[Sequence[Mapping[str, Any]]] = None,
        s3_mounts: Optional[Sequence[Mapping[str, Any]]] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        pair: bool = False,
        open: bool = False,
    ) -> SandboxInstance:
        if timeout is not None and sandbox_timeout is not None:
            raise ValueError("pass either timeout or sandbox_timeout, not both")
        params: dict[str, Any] = {
            "name": name,
            "waitSetup": self.wait_setup if wait_setup is None else wait_setup,
            "pair": pair,
            "open": open,
        }
        p = self._profile(profile)
        prov = self._provider(provider)
        eff_repo = self.repo if repo is None else repo
        eff_branch = self.branch if branch is None else branch
        eff_clone = self.clone if clone is None else clone
        eff_snapshot = self.snapshot if snapshot is None else snapshot
        eff_image = self.image if image is None else image
        eff_reserve_key = self._resolve_reserve_key(reserve_key)
        eff_cpu = self.cpu if cpu is None else cpu
        eff_memory = self.memory if memory is None else memory
        eff_gpu = self.gpu if gpu is None else gpu
        eff_timeout = (timeout if timeout is not None else sandbox_timeout)
        if eff_timeout is None:
            eff_timeout = self.sandbox_timeout
        eff_idle = self.idle_timeout if idle_timeout is None else idle_timeout
        eff_workdir = self.workdir if workdir is None else workdir
        eff_block_network = self.block_network if block_network is None else block_network
        eff_egress_allow = self.egress_allow if egress_allow is None else egress_allow
        eff_ephemeral = self.ephemeral_default if ephemeral is None else ephemeral
        eff_no_snapshot = self.no_snapshot_default if no_snapshot is None else no_snapshot
        eff_ttl = self.ttl_default if ttl is None else ttl
        merged_tags = {**(self.tags or {}), **({str(k): str(v) for k, v in tags.items()} if tags else {})}
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        if eff_repo is not None:
            params["repo"] = eff_repo
        if eff_branch is not None:
            params["branch"] = eff_branch
        if eff_clone is not None:
            params["clone"] = eff_clone
        if eff_snapshot is not None:
            params["snapshot"] = eff_snapshot
        if eff_image is not None:
            params["image"] = _serialize_image_arg(eff_image)
        if volumes:
            params["volumes"] = list(volumes)
        if s3_mounts:
            params["s3Mounts"] = list(s3_mounts)
        if eff_reserve_key is not None:
            params["reserveKey"] = eff_reserve_key
        _apply_resource_params(params, cpu=eff_cpu, memory=eff_memory, gpu=eff_gpu)
        _apply_override_params(
            params,
            timeout=eff_timeout,
            idle_timeout=eff_idle,
            workdir=eff_workdir,
            block_network=eff_block_network,
            egress_allow=eff_egress_allow,
        )
        if eff_ephemeral is not None:
            params["ephemeral"] = eff_ephemeral
        if eff_no_snapshot is not None:
            params["noSnapshot"] = eff_no_snapshot
        if eff_ttl is not None:
            params["ttl"] = eff_ttl
        if merged_tags:
            params["tags"] = merged_tags
        data = self._call("sandbox.up", params)
        info = SandboxInfo.from_dict(data["sandbox"])
        urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        return SandboxInstance(self, info.name, profile=info.profile, info=info, urls=urls)

    def up(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: Optional[bool] = None,
        pair: bool = False,
        open: bool = False,
    ) -> SandboxInstance:
        merged_mounts = merge_mounts(self.mounts, mounts)
        volumes, s3_mounts, upload_mounts = partition_mounts(merged_mounts)
        box = self._up_raw(
            name,
            profile=profile,
            provider=provider,
            repo=repo,
            branch=branch,
            clone=clone,
            snapshot=snapshot,
            image=image,
            volumes=volumes,
            s3_mounts=s3_mounts,
            reserve_key=reserve_key,
            cpu=cpu,
            memory=memory,
            gpu=gpu,
            timeout=timeout,
            sandbox_timeout=sandbox_timeout,
            idle_timeout=idle_timeout,
            workdir=workdir,
            block_network=block_network,
            egress_allow=egress_allow,
            ephemeral=ephemeral,
            no_snapshot=no_snapshot,
            ttl=ttl,
            tags=tags,
            wait_setup=wait_setup,
            pair=pair,
            open=open,
        )
        if upload_mounts:
            apply_mounts_sync(box, upload_mounts)
        return box

    def spawn(
        self,
        name: Optional[str] = None,
        *,
        prefix: str = "sbx",
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: Optional[bool] = None,
        pair: bool = False,
        open: bool = False,
    ) -> SandboxInstance:
        return self.up(
            name or _auto_name(prefix),
            profile=profile,
            provider=provider,
            repo=repo,
            branch=branch,
            clone=clone,
            snapshot=snapshot,
            image=image,
            reserve_key=reserve_key,
            cpu=cpu,
            memory=memory,
            gpu=gpu,
            timeout=timeout,
            sandbox_timeout=sandbox_timeout,
            idle_timeout=idle_timeout,
            workdir=workdir,
            block_network=block_network,
            egress_allow=egress_allow,
            ephemeral=ephemeral,
            no_snapshot=no_snapshot,
            ttl=ttl,
            tags=tags,
            mounts=mounts,
            wait_setup=wait_setup,
            pair=pair,
            open=open,
        )

    def plan(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name}
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        if repo is not None:
            params["repo"] = repo
        _apply_resource_params(params, gpu=gpu)
        _apply_override_params(
            params,
            timeout=timeout,
            sandbox_timeout=sandbox_timeout,
            idle_timeout=idle_timeout,
            workdir=workdir,
            block_network=block_network,
            egress_allow=egress_allow,
        )
        return dict(self._call("sandbox.plan", params))

    def resize(
        self,
        name: str,
        *,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        reset: bool = False,
        wake: bool = True,
        wait_setup: bool = False,
        profile: Optional[str] = None,
    ) -> ResizeResult:
        params: dict[str, Any] = {
            "name": name,
            "reset": reset,
            "wake": wake,
            "waitSetup": wait_setup,
        }
        _apply_resource_params(params, cpu=cpu, memory=memory, gpu=gpu)
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        return ResizeResult.from_dict(self._call("sandbox.resize", params))

    def wake(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        reserve_key: Optional[str] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> SandboxInstance:
        return self._up_raw(name, profile=profile, reserve_key=reserve_key, wait_setup=wait_setup, pair=pair, open=open)

    def sleep(self, name: str, *, profile: Optional[str] = None) -> SandboxInfo:
        params: dict[str, Any] = {"name": name}
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        return SandboxInfo.from_dict(self._call("sandbox.sleep", params)["sandbox"])

    def rm(
        self,
        *names: str,
        profile: Optional[str] = None,
        force: bool = False,
        keep_snapshot: bool = False,
    ) -> tuple[str, ...]:
        if not names:
            return ()
        params: dict[str, Any] = {
            "names": list(names),
            "force": force,
            "keepSnapshot": keep_snapshot,
        }
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        data = self._call("sandbox.rm", params)
        return tuple(str(x) for x in (data.get("removed") or []))

    delete = rm

    def snapshot(self, name: str, *, profile: Optional[str] = None) -> SnapshotInfo:
        params: dict[str, Any] = {"name": name}
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        return SnapshotInfo.from_dict(self._call("sandbox.snapshot", params))

    def snapshots(self, name: str, *, profile: Optional[str] = None) -> SnapshotList:
        params: dict[str, Any] = {"name": name}
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        return SnapshotList.from_dict(self._call("sandbox.snapshots", params))

    def restore(
        self,
        name: str,
        snapshot_id: Optional[str] = None,
        *,
        wake: bool = True,
        wait_setup: bool = False,
        profile: Optional[str] = None,
    ) -> SandboxInstance:
        params: dict[str, Any] = {
            "name": name,
            "wake": wake,
            "waitSetup": wait_setup,
        }
        if snapshot_id is not None:
            params["snapshotId"] = snapshot_id
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        data = self._call("sandbox.restore", params)
        info = SandboxInfo.from_dict(data["sandbox"])
        urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        return SandboxInstance(self, info.name, profile=info.profile, info=info, urls=urls)

    @contextlib.contextmanager
    def ephemeral(
        self,
        *,
        name: Optional[str] = None,
        prefix: str = "ephem",
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
    ) -> Iterator[SandboxInstance]:
        if on_exit not in ("rm", "sleep", "keep"):
            raise ValueError(f"on_exit must be 'rm', 'sleep', or 'keep', got {on_exit!r}")
        merged_mounts = merge_mounts(self.mounts, mounts)
        volumes, s3_mounts, upload_mounts = partition_mounts(merged_mounts)
        eff_ephemeral = (on_exit == "rm") if (ephemeral is None and self.ephemeral_default is None) else ephemeral
        box = self._up_raw(
            name or _auto_name(prefix),
            profile=profile,
            provider=provider,
            repo=repo,
            branch=branch,
            clone=clone,
            snapshot=snapshot,
            image=image,
            volumes=volumes,
            s3_mounts=s3_mounts,
            reserve_key=reserve_key,
            cpu=cpu,
            memory=memory,
            gpu=gpu,
            timeout=timeout,
            sandbox_timeout=sandbox_timeout,
            idle_timeout=idle_timeout,
            workdir=workdir,
            block_network=block_network,
            egress_allow=egress_allow,
            ephemeral=eff_ephemeral,
            no_snapshot=no_snapshot,
            ttl=ttl,
            tags=tags,
            wait_setup=wait_setup,
            pair=False,
            open=False,
        )
        try:
            if upload_mounts:
                apply_mounts_sync(box, upload_mounts)
            yield box
        finally:
            if on_exit == "rm":
                try:
                    box.rm(force=True)
                except Exception:
                    pass
            elif on_exit == "sleep":
                try:
                    box.sleep()
                except Exception:
                    pass

    def reserve(
        self,
        count: int,
        *,
        ttl: Optional[str | int] = None,
        wait: bool = False,
        warm: bool = False,
        key: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        no_image: bool = False,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Reservation:
        p = self._profile(profile)
        prov = self._provider(provider)
        params: dict[str, Any] = {
            "count": int(count),
            "wait": wait,
            "warm": warm,
            "noImage": no_image,
        }
        if key is not None:
            params["key"] = key
        if image is not None:
            params["image"] = _serialize_image_arg(image)
        if ttl is not None:
            params["ttl"] = f"{ttl}s" if isinstance(ttl, int) else ttl
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        info = ReservationInfo.from_dict(self._call("reserve.create", params))
        return Reservation(self, info, profile=p)

    def reservations(self, *, key: Optional[str] = None, profile: Optional[str] = None) -> ReservationList:
        p = self._profile(profile)
        params: dict[str, Any] = {}
        if key is not None:
            params["key"] = key
        if p is not None:
            params["profile"] = p
        return ReservationList.from_dict(self._call("reserve.list", params))

    def release_reservation(
        self,
        *ids: str,
        all: bool = False,
        key: Optional[str] = None,
        profile: Optional[str] = None,
    ) -> ReleaseResult:
        modes = int(all) + int(key is not None) + int(bool(ids))
        if modes != 1:
            raise ValueError("Pass either reservation IDs, key=..., or all=True")
        p = self._profile(profile)
        params: dict[str, Any] = {"all": all}
        if ids:
            params["ids"] = list(ids)
        if key is not None:
            params["key"] = key
        if p is not None:
            params["profile"] = p
        return ReleaseResult.from_dict(self._call("reserve.rm", params))

    def pool(
        self,
        *,
        size: int = 2,
        max_size: Optional[int] = None,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        wait_setup: Optional[bool] = None,
        on_release: Optional[str] = None,
        on_exit: Optional[str] = None,
        reset_cmd: Optional[str] = None,
        replenish: Optional[bool] = None,
        max_concurrency: Optional[int] = None,
        discard_on_error: Optional[bool] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        name: Optional[str] = None,
        resume: bool = False,
        prefix: str = "pool",
    ) -> SandboxPool:
        if timeout is not None and sandbox_timeout is not None:
            raise ValueError("pass either timeout or sandbox_timeout, not both")
        eff_timeout = timeout if timeout is not None else sandbox_timeout
        merged_tags = {**(self.tags or {}), **(tags or {})} or None
        return SandboxPool(
            self,
            size=size,
            max_size=max_size,
            profile=self._profile(profile),
            provider=self._provider(provider),
            repo=self.repo if repo is None else repo,
            branch=self.branch if branch is None else branch,
            clone=self.clone if clone is None else clone,
            snapshot=self.snapshot if snapshot is None else snapshot,
            image=self.image if image is None else image,
            reserve_key=self._resolve_reserve_key(reserve_key),
            cpu=self.cpu if cpu is None else cpu,
            memory=self.memory if memory is None else memory,
            gpu=self.gpu if gpu is None else gpu,
            timeout=self.sandbox_timeout if eff_timeout is None else eff_timeout,
            idle_timeout=self.idle_timeout if idle_timeout is None else idle_timeout,
            workdir=self.workdir if workdir is None else workdir,
            block_network=self.block_network if block_network is None else block_network,
            egress_allow=self.egress_allow if egress_allow is None else egress_allow,
            ephemeral=self.ephemeral_default if ephemeral is None else ephemeral,
            no_snapshot=self.no_snapshot_default if no_snapshot is None else no_snapshot,
            ttl=self.ttl_default if ttl is None else ttl,
            wait_setup=self.wait_setup if wait_setup is None else wait_setup,
            on_release=self.on_release if on_release is None else on_release,
            on_exit=self.pool_on_exit if on_exit is None else on_exit,
            reset_cmd=self.reset_cmd if reset_cmd is None else reset_cmd,
            replenish=self.replenish if replenish is None else replenish,
            max_concurrency=self.max_concurrency if max_concurrency is None else max_concurrency,
            discard_on_error=self.discard_on_error if discard_on_error is None else discard_on_error,
            mounts=merge_mounts(self.mounts, mounts),
            tags=merged_tags,
            name=name,
            resume=resume,
            prefix=prefix,
        )

    def command(
        self,
        command: str,
        *args: str,
        options: Optional[Mapping[str, str | bool]] = None,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"command": command, "args": list(args)}
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        if options is not None:
            params["values"] = dict(options)
        return dict(self._call("command.run", params))

    @overload
    def function(self, _fn: Callable[..., T], /) -> RemoteFunction[T]: ...

    @overload
    def function(
        self,
        _fn: None = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        instance: Optional[str | SandboxInstance] = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Callable[[Callable[..., T]], RemoteFunction[T]]: ...

    def function(
        self,
        _fn: Optional[Callable[..., T]] = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        instance: Optional[str | SandboxInstance] = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Any:
        merged_mounts = merge_mounts(self.mounts, mounts)
        merged_tags = {**(self.tags or {}), **(tags or {})} or None
        merged_packages = tuple(dict.fromkeys([*self.packages, *packages]))
        merged_setup = _merge_setup_cmds(self.setup_cmd, setup_cmd)
        merged_env = {**(self.remote_env or {}), **(env or {})} or None

        def _wrap(fn: Callable[..., T]) -> RemoteFunction[T]:
            wrapped = RemoteFunction(
                self,
                fn,
                profile=self._profile(profile),
                provider=self._provider(provider),
                repo=self.repo if repo is None else repo,
                branch=self.branch if branch is None else branch,
                clone=self.clone if clone is None else clone,
                snapshot=self.snapshot if snapshot is None else snapshot,
                image=self.image if image is None else image,
                reserve_key=reserve_key,
                cpu=self.cpu if cpu is None else cpu,
                memory=self.memory if memory is None else memory,
                gpu=self.gpu if gpu is None else gpu,
                sandbox_timeout=self.sandbox_timeout if sandbox_timeout is None else sandbox_timeout,
                idle_timeout=self.idle_timeout if idle_timeout is None else idle_timeout,
                workdir=self.workdir if workdir is None else workdir,
                block_network=self.block_network if block_network is None else block_network,
                egress_allow=self.egress_allow if egress_allow is None else egress_allow,
                ephemeral=self.ephemeral_default if ephemeral is None else ephemeral,
                no_snapshot=self.no_snapshot_default if no_snapshot is None else no_snapshot,
                ttl=self.ttl_default if ttl is None else ttl,
                tags=merged_tags,
                wait_setup=self.wait_setup if wait_setup is None else wait_setup,
                on_exit=on_exit,
                pool=pool,
                instance=instance,
                pool_size=pool_size,
                pool_max_size=pool_max_size,
                reset_cmd=self.reset_cmd if reset_cmd is None else reset_cmd,
                on_release=self.on_release if on_release is None else on_release,
                pool_on_exit=self.pool_on_exit if pool_on_exit is None else pool_on_exit,
                replenish=self.replenish if replenish is None else replenish,
                discard_on_error=self.discard_on_error if discard_on_error is None else discard_on_error,
                pool_name=pool_name,
                pool_resume=pool_resume,
                max_concurrency=self.max_concurrency if max_concurrency is None else max_concurrency,
                mounts=merged_mounts,
                packages=merged_packages,
                setup_cmd=merged_setup,
                files=files,
                cwd=cwd,
                env=merged_env,
                timeout=timeout,
                serializer=self.serializer if serializer is None else serializer,
                python=self.python if python is None else python,
                stream_stdout=stream_stdout,
                on_stdout=on_stdout,
                acquire_timeout=acquire_timeout,
            )
            self._functions.append(wrapped)
            return wrapped

        if _fn is not None:
            return _wrap(_fn)
        return _wrap
