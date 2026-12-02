"""Workspace records, kept in SQLite on the broker host."""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field

from .config import STATE_DIR

SCHEMA = """
create table if not exists workspaces (
  name text primary key,
  profile text not null,
  repo text,
  branch text,
  workdir text not null,
  status text not null,             -- new | awake | asleep | crashed
  sandbox_id text,
  snapshot_id text,
  snapshot_history text not null default '[]',
  ts_registered integer not null default 0,
  ts_node_id text,
  ts2_registered integer not null default 0,
  ts2_node_id text,
  created_at real not null,
  woke_at real,
  slept_at real
);
"""


@dataclass
class Workspace:
    name: str
    profile: str
    repo: str | None
    branch: str | None
    workdir: str
    status: str
    sandbox_id: str | None = None
    snapshot_id: str | None = None
    snapshot_history: list[str] = field(default_factory=list)
    ts_registered: bool = False
    ts_node_id: str | None = None
    ts2_registered: bool = False
    ts2_node_id: str | None = None
    created_at: float = 0.0
    woke_at: float | None = None
    slept_at: float | None = None


class Store:
    def __init__(self) -> None:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(STATE_DIR / "state.db")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("pragma table_info(workspaces)")}
        if "ts2_registered" not in cols:
            self.db.execute("alter table workspaces add column ts2_registered integer not null default 0")
            self.db.execute("alter table workspaces add column ts2_node_id text")
        self.db.commit()

    def _row(self, r: sqlite3.Row) -> Workspace:
        d = dict(r)
        d["snapshot_history"] = json.loads(d["snapshot_history"] or "[]")
        d["ts_registered"] = bool(d["ts_registered"])
        d["ts2_registered"] = bool(d.get("ts2_registered"))
        # The TypeScript version adds columns of its own (plugin_state); ignore what we don't know.
        return Workspace(**{k: v for k, v in d.items() if k in Workspace.__dataclass_fields__})

    def get(self, name: str) -> Workspace | None:
        r = self.db.execute("select * from workspaces where name=?", (name,)).fetchone()
        return self._row(r) if r else None

    def all(self) -> list[Workspace]:
        return [self._row(r) for r in self.db.execute("select * from workspaces order by name")]

    def create(self, name: str, profile: str, repo: str | None, branch: str | None, workdir: str) -> Workspace:
        self.db.execute(
            "insert into workspaces(name, profile, repo, branch, workdir, status, created_at) values (?,?,?,?,?,?,?)",
            (name, profile, repo, branch, workdir, "new", time.time()),
        )
        self.db.commit()
        return self.get(name)  # type: ignore[return-value]

    def update(self, name: str, **fields) -> None:
        if "snapshot_history" in fields:
            fields["snapshot_history"] = json.dumps(fields["snapshot_history"])
        for k in ("ts_registered", "ts2_registered"):
            if k in fields:
                fields[k] = int(fields[k])
        cols = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"update workspaces set {cols} where name=?", (*fields.values(), name))
        self.db.commit()

    def delete(self, name: str) -> None:
        self.db.execute("delete from workspaces where name=?", (name,))
        self.db.commit()
