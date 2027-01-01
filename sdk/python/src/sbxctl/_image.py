"""Immutable fluent builder for per-task custom sandbox images (`Image`)."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence


def _quote_env_value(value: str) -> str:
    return json.dumps(str(value))


@dataclass(frozen=True)
class Image:
    """Declarative per-task image built from a registry base or the profile default."""

    base: Optional[str] = None
    commands: tuple[str, ...] = ()

    @classmethod
    def from_profile(cls) -> Image:
        """Start from the profile's default image (optionally layering extra commands)."""
        return cls(base=None, commands=())

    @classmethod
    def from_registry(cls, base: str) -> Image:
        """Start from a container registry reference such as `python:3.12-slim`."""
        cleaned = base.strip()
        if not cleaned:
            raise ValueError("image base must not be empty")
        return cls(base=cleaned, commands=())

    def add_dockerfile_commands(self, *commands: str) -> Image:
        extra = tuple(c.strip() for c in commands if c and c.strip())
        return Image(base=self.base, commands=(*self.commands, *extra))

    def run_commands(self, *commands: str) -> Image:
        return self.add_dockerfile_commands(*(f"RUN {cmd}" for cmd in commands if cmd and cmd.strip()))

    def apt_install(self, *packages: str) -> Image:
        pkgs = [p.strip() for p in packages if p and p.strip()]
        if not pkgs:
            return self
        quoted = " ".join(shlex.quote(p) for p in pkgs)
        return self.run_commands(
            f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {quoted} && rm -rf /var/lib/apt/lists/*"
        )

    def pip_install(self, *packages: str, extra_args: Sequence[str] = ()) -> Image:
        pkgs = [p.strip() for p in packages if p and p.strip()]
        if not pkgs:
            return self
        args = [*extra_args, *pkgs]
        quoted = " ".join(shlex.quote(a) for a in args)
        return self.run_commands(f"python3 -m pip install --no-cache-dir {quoted}")

    def uv_pip_install(self, *packages: str, extra_args: Sequence[str] = ()) -> Image:
        pkgs = [p.strip() for p in packages if p and p.strip()]
        if not pkgs:
            return self
        args = [*extra_args, *pkgs]
        quoted = " ".join(shlex.quote(a) for a in args)
        return self.run_commands(f"uv pip install --system --no-cache {quoted}")

    def env(self, mapping: Optional[Mapping[str, str]] = None, /, **kwargs: str) -> Image:
        items: dict[str, str] = {}
        if mapping:
            items.update({str(k): str(v) for k, v in mapping.items()})
        items.update({str(k): str(v) for k, v in kwargs.items()})
        if not items:
            return self
        lines = [f"ENV {k}={_quote_env_value(v)}" for k, v in items.items()]
        return self.add_dockerfile_commands(*lines)

    def workdir(self, path: str) -> Image:
        cleaned = path.strip()
        if not cleaned.startswith("/"):
            raise ValueError(f"workdir must be an absolute path, got {path!r}")
        return self.add_dockerfile_commands(f"WORKDIR {cleaned}")

    def user(self, user: str) -> Image:
        cleaned = user.strip()
        if not cleaned:
            raise ValueError("user must not be empty")
        return self.add_dockerfile_commands(f"USER {cleaned}")

    def arg(self, name: str, default: Optional[str] = None) -> Image:
        cleaned = name.strip()
        if not cleaned:
            raise ValueError("arg name must not be empty")
        line = f"ARG {cleaned}" if default is None else f"ARG {cleaned}={default}"
        return self.add_dockerfile_commands(line)

    def shell(self, argv: Sequence[str]) -> Image:
        if not argv:
            raise ValueError("shell argv must not be empty")
        return self.add_dockerfile_commands(f"SHELL {json.dumps(list(argv))}")

    def to_spec(self) -> dict[str, Any]:
        spec: dict[str, Any] = {}
        if self.base is not None:
            spec["base"] = self.base
        if self.commands:
            spec["commands"] = list(self.commands)
        return spec
