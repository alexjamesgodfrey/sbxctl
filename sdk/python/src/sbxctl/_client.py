"""Synchronous `sbxctl` client (`Sbx`, `Sandbox`, `Reservation`)."""

from __future__ import annotations

import base64
import contextlib
import re
import secrets
import shlex
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional, Sequence, TypeVar, overload

from ._mounts import (
    MountSpec,
    apply_mounts_sync,
    normalize_mounts,
    pack_directory_tar_gz,
    unpack_directory_tar_gz,
)
from ._pool import SandboxPool
from ._remote import RemoteFunction, build_remote_invocation, make_stdout_filter, parse_remote_output
from ._transport import SyncBridgeTransport
from .errors import SbxError, SbxNotFoundError, SbxUnsupportedError
from .types import (
    ActivityInfo,
    BridgeVersion,
    DoctorResult,
    ExecResult,
    FileEntry,
    FileStat,
    InspectInfo,
    ProfilesInfo,
    ReleaseResult,
    ReservationInfo,
    ReservationList,
    SandboxInfo,
    SetupResult,
    SnapshotInfo,
    SnapshotList,
    UrlInfo,
)

T = TypeVar("T")


def _auto_name(prefix: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", prefix.lower()).strip("-")[:20].rstrip("-") or "sbx"
    return f"{cleaned}-{secrets.token_hex(4)}"


def _rpc_timeout(command_timeout: Optional[float], default: Optional[float] = None) -> Optional[float]:
    if command_timeout is None:
        return default
    return float(command_timeout) + 30.0


class Reservation:
    """Handle to a cluster capacity reservation (`sbx reserve`), usable as a context manager."""

    def __init__(self, client: Sbx, info: ReservationInfo, *, profile: Optional[str]) -> None:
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


class Sandbox:
    """Synchronous handle to a named `sbxctl` sandbox."""

    def __init__(
        self,
        client: Sbx,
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
        snapshot: Optional[str] = None,
        provider: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> Sandbox:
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
        if snapshot is not None:
            params["snapshot"] = snapshot
        if provider is not None:
            params["provider"] = provider
        if tags:
            params["tags"] = dict(tags)
        data = self._client._call("sandbox.up", params)
        self.info = SandboxInfo.from_dict(data["sandbox"])
        self._profile = self.info.profile
        self.urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        return self

    wake = up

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
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        prefix: Optional[str] = None,
    ) -> Sandbox:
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
        return self._client.up(
            fork_name,
            profile=self.profile,
            provider=self.provider,
            repo=repo,
            branch=branch,
            snapshot=target_snapshot,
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
        timeout: Optional[float] = None,
        stdin: Optional[str] = None,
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
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        if stdin is not None:
            params["stdin"] = stdin

        if on_stdout is None and on_stderr is None:
            data = self._client._call("sandbox.exec", params, timeout=_rpc_timeout(timeout))
            res = ExecResult.from_dict(data)
        else:
            res_dict: Optional[dict[str, Any]] = None
            for kind, payload in self._client._transport.stream(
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
        timeout: Optional[float] = None,
        stdin: Optional[str] = None,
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
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        if stdin is not None:
            params["stdin"] = stdin

        res_dict: Optional[dict[str, Any]] = None
        for kind, payload in self._client._transport.stream(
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

    def read_bytes(self, path: str, *, timeout: Optional[float] = None) -> bytes:
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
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
        timeout: Optional[float] = None,
    ) -> str:
        return self.read_bytes(path, timeout=timeout).decode(encoding, errors=errors)

    def write_bytes(
        self,
        path: str,
        data: bytes | bytearray | memoryview,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        timeout: Optional[float] = None,
    ) -> int:
        raw = bytes(data)
        params: dict[str, Any] = {
            "name": self.name,
            "path": path,
            "contentBase64": base64.b64encode(raw).decode("ascii"),
            "mkdir": mkdir,
            **self._pargs(),
        }
        if mode is not None:
            params["mode"] = mode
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
        timeout: Optional[float] = None,
    ) -> int:
        return self.write_bytes(path, content.encode(encoding), mode=mode, mkdir=mkdir, timeout=timeout)

    def upload(
        self,
        local_path: str | Path,
        remote_path: str,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        exclude: Sequence[str] = (),
        clean: bool = False,
        timeout: Optional[float] = None,
    ) -> int:
        p = Path(local_path).expanduser()
        if p.is_dir():
            return self.upload_dir(p, remote_path, exclude=exclude, mkdir=mkdir, clean=clean, timeout=timeout)
        return self.write_bytes(remote_path, p.read_bytes(), mode=mode, mkdir=mkdir, timeout=timeout)

    def upload_dir(
        self,
        local_dir: str | Path,
        remote_dir: str,
        *,
        exclude: Sequence[str] = (),
        mkdir: bool = True,
        clean: bool = False,
        timeout: Optional[float] = None,
    ) -> int:
        archive, file_count = pack_directory_tar_gz(Path(local_dir), exclude=exclude)
        encoded = base64.b64encode(archive).decode("ascii")
        q_remote = shlex.quote(remote_dir)
        clean_step = 'rm -rf "$p" && ' if clean else ""
        mkdir_step = 'mkdir -p "$p" && ' if (mkdir or clean) else ""
        cmd = f"p={q_remote}\n{clean_step}{mkdir_step}base64 -d | tar -xzf - -C \"$p\""
        self.run(cmd, stdin=encoded, timeout=timeout, check=True)
        return file_count

    def download(self, remote_path: str, local_path: str | Path, *, timeout: Optional[float] = None) -> int:
        data = self.read_bytes(remote_path, timeout=timeout)
        dest = Path(local_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return len(data)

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

    def mount(self, *mounts: MountSpec, timeout: Optional[float] = None) -> Sandbox:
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

    def stat(self, path: str, *, timeout: Optional[float] = None) -> FileStat:
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        return FileStat.from_dict(self._client._call("file.stat", params, timeout=_rpc_timeout(timeout)))

    def exists(self, path: str, *, timeout: Optional[float] = None) -> bool:
        return self.stat(path, timeout=timeout).exists

    def list_dir(self, path: str = ".", *, timeout: Optional[float] = None) -> tuple[FileEntry, ...]:
        params: dict[str, Any] = {"name": self.name, "path": path, **self._pargs()}
        if timeout is not None:
            params["timeoutSeconds"] = float(timeout)
        data = self._client._call("file.list", params, timeout=_rpc_timeout(timeout))
        return tuple(FileEntry.from_dict(e) for e in (data.get("entries") or []))

    def rm_file(self, path: str, *, recursive: bool = False, timeout: Optional[float] = None) -> bool:
        params: dict[str, Any] = {"name": self.name, "path": path, "recursive": recursive, **self._pargs()}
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
            )
        return tags_dict

    def __repr__(self) -> str:
        return f"Sandbox(name={self.name!r}, profile={self.profile!r}, status={self.status!r})"


class Sbx:
    """Synchronous client for managing `sbxctl` sandboxes, pools, reservations, and remote functions."""

    def __init__(
        self,
        profile: Optional[str] = None,
        *,
        provider: Optional[str] = None,
        binary: Optional[str | Path] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        config_dir: Optional[str | Path] = None,
        state_dir: Optional[str | Path] = None,
        timeout: Optional[float] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.profile = profile
        self.provider = provider
        merged_env = dict(env) if env is not None else {}
        if config_dir is not None:
            merged_env["SBX_CONFIG_DIR"] = str(config_dir)
        if state_dir is not None:
            merged_env["SBX_STATE_DIR"] = str(state_dir)
        self._owned_pools: list[Any] = []
        self._transport = SyncBridgeTransport(
            binary=binary,
            cwd=cwd,
            env=merged_env or None,
            on_stderr=on_stderr,
            default_timeout=timeout,
        )

    def _track_owned_pool(self, pool: Any) -> None:
        if pool not in self._owned_pools:
            self._owned_pools.append(pool)

    def _profile(self, override: Optional[str]) -> Optional[str]:
        return override if override is not None else self.profile

    def _provider(self, override: Optional[str]) -> Optional[str]:
        return override if override is not None else self.provider

    def _call(self, method: str, params: Optional[Mapping[str, Any]] = None, *, timeout: Optional[float] = None) -> Any:
        return self._transport.call(method, params, timeout=timeout)

    def close(self) -> None:
        pools = list(self._owned_pools)
        self._owned_pools.clear()
        for p in pools:
            try:
                p.close()
            except Exception:
                pass
        self._transport.close()

    def __enter__(self) -> Sbx:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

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

    def sandbox(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        info: Optional[SandboxInfo] = None,
    ) -> Sandbox:
        return Sandbox(self, name, profile=self._profile(profile), info=info)

    def get(self, name: str, *, profile: Optional[str] = None, local: bool = False) -> Optional[Sandbox]:
        params: dict[str, Any] = {"name": name, "local": local}
        p = self._profile(profile)
        if p is not None:
            params["profile"] = p
        data = self._call("sandbox.get", params)
        raw = data.get("sandbox")
        if raw is None:
            return None
        info = SandboxInfo.from_dict(raw)
        return Sandbox(self, info.name, profile=info.profile, info=info)

    def ls(
        self,
        *,
        profile: Optional[str] = None,
        tags: Optional[Mapping[str, Optional[str]] | Sequence[str]] = None,
        local: bool = False,
    ) -> tuple[SandboxInfo, ...]:
        params: dict[str, Any] = {"local": local}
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

    def up(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> Sandbox:
        normalized_mounts = normalize_mounts(mounts)
        params: dict[str, Any] = {
            "name": name,
            "waitSetup": wait_setup,
            "pair": pair,
            "open": open,
        }
        p = self._profile(profile)
        prov = self._provider(provider)
        if p is not None:
            params["profile"] = p
        if prov is not None:
            params["provider"] = prov
        if repo is not None:
            params["repo"] = repo
        if branch is not None:
            params["branch"] = branch
        if snapshot is not None:
            params["snapshot"] = snapshot
        if tags:
            params["tags"] = {str(k): str(v) for k, v in tags.items()}
        data = self._call("sandbox.up", params)
        info = SandboxInfo.from_dict(data["sandbox"])
        urls = tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or []))
        box = Sandbox(self, info.name, profile=info.profile, info=info, urls=urls)
        if normalized_mounts:
            apply_mounts_sync(box, normalized_mounts)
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
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> Sandbox:
        return self.up(
            name or _auto_name(prefix),
            profile=profile,
            provider=provider,
            repo=repo,
            branch=branch,
            snapshot=snapshot,
            tags=tags,
            mounts=mounts,
            wait_setup=wait_setup,
            pair=pair,
            open=open,
        )

    def wake(
        self,
        name: str,
        *,
        profile: Optional[str] = None,
        wait_setup: bool = False,
        pair: bool = False,
        open: bool = False,
    ) -> Sandbox:
        return self.up(name, profile=profile, wait_setup=wait_setup, pair=pair, open=open)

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
    ) -> Sandbox:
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
        return Sandbox(self, info.name, profile=info.profile, info=info, urls=urls)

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
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
    ) -> Iterator[Sandbox]:
        if on_exit not in ("rm", "sleep", "keep"):
            raise ValueError(f"on_exit must be 'rm', 'sleep', or 'keep', got {on_exit!r}")
        normalized_mounts = normalize_mounts(mounts)
        box = self.up(
            name or _auto_name(prefix),
            profile=profile,
            provider=provider,
            repo=repo,
            branch=branch,
            snapshot=snapshot,
            tags=tags,
            wait_setup=wait_setup,
            pair=False,
            open=False,
        )
        try:
            if normalized_mounts:
                apply_mounts_sync(box, normalized_mounts)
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
        no_image: bool = False,
        profile: Optional[str] = None,
    ) -> Reservation:
        p = self._profile(profile)
        params: dict[str, Any] = {
            "count": int(count),
            "wait": wait,
            "noImage": no_image,
        }
        if ttl is not None:
            params["ttl"] = f"{ttl}s" if isinstance(ttl, int) else ttl
        if p is not None:
            params["profile"] = p
        info = ReservationInfo.from_dict(self._call("reserve.create", params))
        return Reservation(self, info, profile=p)

    def reservations(self, *, profile: Optional[str] = None) -> ReservationList:
        p = self._profile(profile)
        return ReservationList.from_dict(self._call("reserve.list", {"profile": p} if p is not None else {}))

    def release_reservation(
        self,
        *ids: str,
        all: bool = False,
        profile: Optional[str] = None,
    ) -> ReleaseResult:
        p = self._profile(profile)
        params: dict[str, Any] = {"all": all}
        if ids:
            params["ids"] = list(ids)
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
        snapshot: Optional[str] = None,
        wait_setup: bool = False,
        on_release: str = "reuse",
        on_exit: str = "rm",
        reset_cmd: Optional[str] = None,
        replenish: bool = True,
        max_concurrency: int = 8,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        name: Optional[str] = None,
        resume: bool = False,
        prefix: str = "pool",
    ) -> SandboxPool:
        return SandboxPool(
            self,
            size=size,
            max_size=max_size,
            profile=self._profile(profile),
            provider=self._provider(provider),
            repo=repo,
            branch=branch,
            snapshot=snapshot,
            wait_setup=wait_setup,
            on_release=on_release,
            on_exit=on_exit,
            reset_cmd=reset_cmd,
            replenish=replenish,
            max_concurrency=max_concurrency,
            discard_on_error=discard_on_error,
            mounts=mounts,
            tags=tags,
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
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        sandbox: Optional[str | Sandbox] = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: int = 8,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: str = "pickle",
        python: str = "python3",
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
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        sandbox: Optional[str | Sandbox] = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: int = 8,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: str = "pickle",
        python: str = "python3",
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Any:
        def _wrap(fn: Callable[..., T]) -> RemoteFunction[T]:
            return RemoteFunction(
                self,
                fn,
                profile=self._profile(profile),
                provider=self._provider(provider),
                repo=repo,
                branch=branch,
                snapshot=snapshot,
                tags=tags,
                wait_setup=wait_setup,
                on_exit=on_exit,
                pool=pool,
                sandbox=sandbox,
                pool_size=pool_size,
                pool_max_size=pool_max_size,
                reset_cmd=reset_cmd,
                on_release=on_release,
                pool_on_exit=pool_on_exit,
                replenish=replenish,
                discard_on_error=discard_on_error,
                pool_name=pool_name,
                pool_resume=pool_resume,
                max_concurrency=max_concurrency,
                mounts=mounts,
                packages=packages,
                setup_cmd=setup_cmd,
                files=files,
                cwd=cwd,
                env=env,
                timeout=timeout,
                serializer=serializer,
                python=python,
                stream_stdout=stream_stdout,
                on_stdout=on_stdout,
                acquire_timeout=acquire_timeout,
            )

        if _fn is not None:
            return _wrap(_fn)
        return _wrap
