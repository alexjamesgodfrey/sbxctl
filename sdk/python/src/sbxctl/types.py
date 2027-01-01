"""Frozen dataclass models for sbxctl Python SDK results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from .errors import SbxCommandError


@dataclass(frozen=True)
class BridgeVersion:
    protocol_version: int
    name: str
    version: str
    commit: Optional[str] = None
    pinned: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BridgeVersion:
        return cls(
            protocol_version=int(data.get("protocolVersion", 1)),
            name=str(data.get("name", "sbxctl")),
            version=str(data.get("version", "")),
            commit=data.get("commit"),
            pinned=bool(data.get("pinned", False)),
        )


@dataclass(frozen=True)
class WakeInfo:
    cron: Optional[str] = None
    tz: Optional[str] = None
    at: Optional[str] = None
    next: Optional[str] = None
    last: Optional[str] = None
    error: Optional[str] = None
    by: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WakeInfo:
        return cls(
            cron=data.get("cron"),
            tz=data.get("tz"),
            at=data.get("at"),
            next=data.get("next"),
            last=data.get("last"),
            error=data.get("error"),
            by=str(data.get("by", "")),
        )


@dataclass(frozen=True)
class BuiltImage:
    image_id: str
    provider: str
    hash: str
    cached: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BuiltImage:
        return cls(
            image_id=str(data["imageId"]),
            provider=str(data.get("provider", "")),
            hash=str(data.get("hash", "")),
            cached=bool(data.get("cached", False)),
        )


@dataclass(frozen=True)
class SandboxResources:
    cpu: float
    memory_mib: int
    gpu: Optional[str] = None
    gpu_count: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxResources:
        return cls(
            cpu=float(data.get("cpu", 0)),
            memory_mib=int(data.get("memoryMiB", 0)),
            gpu=data.get("gpu"),
            gpu_count=int(data["gpuCount"]) if data.get("gpuCount") is not None else None,
        )


@dataclass(frozen=True)
class SandboxInfo:
    name: str
    profile: str
    status: str
    kind: str
    repo: Optional[str]
    branch: Optional[str]
    workdir: str
    owner: str
    provider: Optional[str]
    created_at: str
    woke_at: Optional[str]
    slept_at: Optional[str]
    wake: Optional[WakeInfo] = None
    tags: dict[str, str] = field(default_factory=dict)
    resources: Optional[SandboxResources] = None
    ephemeral: bool = False
    expires_at: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SandboxInfo:
        raw_wake = data.get("wake")
        raw_tags = data.get("tags") or {}
        raw_res = data.get("resources")
        return cls(
            name=str(data["name"]),
            profile=str(data["profile"]),
            status=str(data["status"]),
            kind=str(data.get("kind", "dev")),
            repo=data.get("repo"),
            branch=data.get("branch"),
            workdir=str(data.get("workdir", "/work")),
            owner=str(data.get("owner", "")),
            provider=data.get("provider"),
            created_at=str(data.get("createdAt", "")),
            woke_at=data.get("wokeAt"),
            slept_at=data.get("sleptAt"),
            wake=WakeInfo.from_dict(raw_wake) if isinstance(raw_wake, Mapping) else None,
            tags={str(k): str(v) for k, v in raw_tags.items()},
            resources=SandboxResources.from_dict(raw_res) if isinstance(raw_res, Mapping) else None,
            ephemeral=bool(data.get("ephemeral", False)),
            expires_at=data.get("expiresAt"),
        )


@dataclass(frozen=True)
class UrlInfo:
    name: str
    url: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UrlInfo:
        return cls(
            name=str(data.get("name", "")),
            url=data.get("url"),
            note=data.get("note"),
        )


@dataclass(frozen=True)
class ResizeResult:
    sandbox: SandboxInfo
    before: SandboxResources
    resources: SandboxResources
    changed: bool
    snapshot_id: Optional[str] = None
    urls: tuple[UrlInfo, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResizeResult:
        return cls(
            sandbox=SandboxInfo.from_dict(data["sandbox"]),
            before=SandboxResources.from_dict(data.get("before") or {}),
            resources=SandboxResources.from_dict(data.get("resources") or {}),
            changed=bool(data.get("changed", False)),
            snapshot_id=data.get("snapshotId"),
            urls=tuple(UrlInfo.from_dict(u) for u in (data.get("urls") or [])),
        )


@dataclass(frozen=True)
class ExecResult:
    code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.code == 0

    def raise_for_status(self, command: str = "", sandbox: str = "") -> ExecResult:
        if self.code == 0:
            return self
        tail = (self.stderr or self.stdout).strip().splitlines()
        hint = f": {tail[-1]}" if tail else ""
        target = f" in {sandbox}" if sandbox else ""
        cmd_desc = f" `{command}`" if command else ""
        raise SbxCommandError(
            f"command{cmd_desc} failed{target} with exit code {self.code}{hint}",
            code=self.code,
            stdout=self.stdout,
            stderr=self.stderr,
            command=command,
            sandbox=sandbox,
            result=self,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecResult:
        return cls(
            code=int(data.get("code", -1)),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
        )


@dataclass(frozen=True)
class SetupStatus:
    exit_code: int
    at: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SetupStatus:
        return cls(exit_code=int(data.get("exitCode", -1)), at=str(data.get("at", "")))


@dataclass(frozen=True)
class SetupResult:
    sandbox: str
    exit_code: int
    output: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SetupResult:
        return cls(
            sandbox=str(data.get("sandbox", "")),
            exit_code=int(data.get("exitCode", -1)),
            output=str(data.get("output", "")),
        )


@dataclass(frozen=True)
class ThreadInfo:
    title: str
    status: str
    updated_at: Optional[str] = None
    archived: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ThreadInfo:
        return cls(
            title=str(data.get("title", "")),
            status=str(data.get("status", "unknown")),
            updated_at=data.get("updatedAt"),
            archived=bool(data.get("archived", False)),
        )


@dataclass(frozen=True)
class ContainerInfo:
    name: str
    image: str
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContainerInfo:
        return cls(
            name=str(data.get("name", "")),
            image=str(data.get("image", "")),
            status=str(data.get("status", "")),
        )


@dataclass(frozen=True)
class InspectInfo:
    sandbox: str
    boot: Optional[str] = None
    setup: Optional[SetupStatus] = None
    threads: Optional[tuple[ThreadInfo, ...]] = None
    containers: Optional[tuple[ContainerInfo, ...]] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InspectInfo:
        raw_setup = data.get("setup")
        raw_threads = data.get("threads")
        raw_containers = data.get("containers")
        return cls(
            sandbox=str(data.get("sandbox", "")),
            boot=data.get("boot"),
            setup=SetupStatus.from_dict(raw_setup) if isinstance(raw_setup, Mapping) else None,
            threads=tuple(ThreadInfo.from_dict(t) for t in raw_threads) if isinstance(raw_threads, list) else None,
            containers=(
                tuple(ContainerInfo.from_dict(c) for c in raw_containers) if isinstance(raw_containers, list) else None
            ),
        )


@dataclass(frozen=True)
class ActivitySource:
    name: str
    use: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivitySource:
        return cls(name=str(data.get("name", "")), use=str(data.get("use", "")))


@dataclass(frozen=True)
class ActivityVerdict:
    state: str
    seconds: float
    source: str
    idle_seconds: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivityVerdict:
        return cls(
            state=str(data.get("state", "")),
            seconds=float(data.get("seconds", 0)),
            source=str(data.get("source", "")),
            idle_seconds=float(data.get("idleSeconds", 0)),
        )


@dataclass(frozen=True)
class ActivityInfo:
    sandbox: str
    woke_at: Optional[str] = None
    probed: bool = False
    sources: tuple[ActivitySource, ...] = ()
    verdict: Optional[ActivityVerdict] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivityInfo:
        raw_verdict = data.get("verdict")
        return cls(
            sandbox=str(data.get("sandbox", "")),
            woke_at=data.get("wokeAt"),
            probed=bool(data.get("probed", False)),
            sources=tuple(ActivitySource.from_dict(s) for s in (data.get("sources") or [])),
            verdict=ActivityVerdict.from_dict(raw_verdict) if isinstance(raw_verdict, Mapping) else None,
        )


@dataclass(frozen=True)
class ProviderEntry:
    name: str
    description: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProviderEntry:
        return cls(name=str(data.get("name", "")), description=str(data.get("description", "")))


@dataclass(frozen=True)
class ProfileInfo:
    name: str
    provider: Optional[str] = None
    providers: tuple[ProviderEntry, ...] = ()
    plugins: tuple[str, ...] = ()
    default_repo: Optional[str] = None
    from_repo: Optional[str] = None
    state: Optional[str] = None
    switches: tuple[tuple[str, bool], ...] = ()
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProfileInfo:
        if "error" in data and data["error"] is not None:
            return cls(name=str(data.get("name", "")), error=str(data["error"]))
        raw_switches = data.get("switches") or []
        return cls(
            name=str(data.get("name", "")),
            provider=data.get("provider"),
            providers=tuple(ProviderEntry.from_dict(p) for p in (data.get("providers") or [])),
            plugins=tuple(str(p) for p in (data.get("plugins") or [])),
            default_repo=data.get("defaultRepo"),
            from_repo=data.get("fromRepo"),
            state=data.get("state"),
            switches=tuple((str(s["key"]), bool(s["value"])) for s in raw_switches if isinstance(s, Mapping)),
            error=None,
        )


@dataclass(frozen=True)
class ProfilesInfo:
    default_profile: str
    profiles: tuple[ProfileInfo, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProfilesInfo:
        return cls(
            default_profile=str(data.get("defaultProfile", "")),
            profiles=tuple(ProfileInfo.from_dict(p) for p in (data.get("profiles") or [])),
        )


@dataclass(frozen=True)
class DoctorFinding:
    level: str
    label: str
    fix: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DoctorFinding:
        return cls(
            level=str(data.get("level", "")),
            label=str(data.get("label", "")),
            fix=data.get("fix"),
        )


@dataclass(frozen=True)
class DoctorProviderResult:
    name: str
    provider: str
    ready: bool
    findings: tuple[DoctorFinding, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DoctorProviderResult:
        return cls(
            name=str(data.get("name", "")),
            provider=str(data.get("provider", "")),
            ready=bool(data.get("ready", False)),
            findings=tuple(DoctorFinding.from_dict(f) for f in (data.get("findings") or [])),
        )


@dataclass(frozen=True)
class DoctorResult:
    profile: str
    provider: str
    ready: bool
    findings: tuple[DoctorFinding, ...] = ()
    other_providers: tuple[DoctorProviderResult, ...] = ()
    ignored_of_yours: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DoctorResult:
        return cls(
            profile=str(data.get("profile", "")),
            provider=str(data.get("provider", "")),
            ready=bool(data.get("ready", False)),
            findings=tuple(DoctorFinding.from_dict(f) for f in (data.get("findings") or [])),
            other_providers=tuple(DoctorProviderResult.from_dict(o) for o in (data.get("otherProviders") or [])),
            ignored_of_yours=tuple(str(x) for x in (data.get("ignoredOfYours") or [])),
        )


@dataclass(frozen=True)
class SnapshotInfo:
    sandbox: str
    snapshot_id: str
    history: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SnapshotInfo:
        return cls(
            sandbox=str(data.get("sandbox", "")),
            snapshot_id=str(data.get("snapshotId", "")),
            history=tuple(str(s) for s in (data.get("history") or [])),
        )


@dataclass(frozen=True)
class SnapshotList:
    sandbox: str
    current: Optional[str]
    history: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SnapshotList:
        return cls(
            sandbox=str(data.get("sandbox", "")),
            current=data.get("current"),
            history=tuple(str(s) for s in (data.get("history") or [])),
        )


@dataclass(frozen=True)
class ReservationInfo:
    id: str
    by: str
    slots: int
    ready: int
    expires: str
    cpu: float
    memory_mib: int
    image: str
    warm: bool = False
    key: Optional[str] = None
    profile: Optional[str] = None
    ttl_seconds: Optional[int] = None
    max: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReservationInfo:
        return cls(
            id=str(data.get("id", "")),
            by=str(data.get("by", "")),
            slots=int(data.get("slots", 0)),
            ready=int(data.get("ready", 0)),
            expires=str(data.get("expires", "")),
            cpu=float(data.get("cpu", 0)),
            memory_mib=int(data.get("memoryMiB", 0)),
            image=str(data.get("image", "")),
            warm=bool(data.get("warm", False)),
            key=data.get("key"),
            profile=data.get("profile"),
            ttl_seconds=int(data["ttlSeconds"]) if data.get("ttlSeconds") is not None else None,
            max=int(data["max"]) if data.get("max") is not None else None,
        )


@dataclass(frozen=True)
class ReservationList:
    profile: str
    max: int
    held: int
    reservations: tuple[ReservationInfo, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReservationList:
        return cls(
            profile=str(data.get("profile", "")),
            max=int(data.get("max", 0)),
            held=int(data.get("held", 0)),
            reservations=tuple(
                ReservationInfo.from_dict({**r, "profile": r.get("profile", data.get("profile"))})
                for r in (data.get("reservations") or [])
            ),
        )


@dataclass(frozen=True)
class ReleaseResult:
    profile: str
    removed: tuple[str, ...]
    slots: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReleaseResult:
        return cls(
            profile=str(data.get("profile", "")),
            removed=tuple(str(x) for x in (data.get("removed") or [])),
            slots=int(data.get("slots", 0)),
        )


@dataclass(frozen=True)
class FileStat:
    path: str
    exists: bool
    is_file: bool
    is_dir: bool
    size: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FileStat:
        return cls(
            path=str(data.get("path", "")),
            exists=bool(data.get("exists", False)),
            is_file=bool(data.get("isFile", False)),
            is_dir=bool(data.get("isDir", False)),
            size=int(data.get("size", 0)),
        )


@dataclass(frozen=True)
class FileEntry:
    name: str
    is_dir: bool
    size: int

    @property
    def is_file(self) -> bool:
        return not self.is_dir

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FileEntry:
        return cls(
            name=str(data.get("name", "")),
            is_dir=bool(data.get("isDir", False)),
            size=int(data.get("size", 0)),
        )


@dataclass(frozen=True)
class PoolStats:
    pool_id: str
    target_size: int
    max_size: Optional[int]
    ready: int
    busy: int
    creating: int
    closed: bool
