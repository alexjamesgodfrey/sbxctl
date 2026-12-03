/**
 * Workspace state: one SQLite file on the broker host. The schema is the one the Python version
 * used, plus `plugin_state`, a JSON object per workspace where each plugin keeps its own data.
 *
 * For a shared profile this file is this machine's copy of the registry the provider keeps
 * (core/shared.ts): `rev` counts the versions published there, and `local_state` holds what is
 * only true of this machine and never leaves it.
 */
import { Database } from "bun:sqlite"
import { mkdirSync } from "node:fs"
import { dirname, join } from "node:path"
import { STATE_DIR } from "./host.ts"

export type Status = "new" | "awake" | "asleep" | "crashed"
export type Kind = "dev" | "preview"

export interface Workspace {
  readonly name: string
  readonly profile: string
  readonly repo: string | null
  readonly branch: string | null
  readonly workdir: string
  readonly status: Status
  readonly sandboxId: string | null
  readonly snapshotId: string | null
  readonly snapshotHistory: ReadonlyArray<string>
  readonly createdAt: number
  readonly wokeAt: number | null
  readonly sleptAt: number | null
  readonly plugins: Readonly<Record<string, Record<string, unknown>>>
  /** "preview": made by `sbx preview` for one branch. */
  readonly kind: Kind
  /** Who created it; empty for workspaces from before there were owners. */
  readonly owner: string
  /** The version of it in a shared profile's registry; 0 while it was never published there. */
  readonly rev: number
}

const SCHEMA = `
create table if not exists workspaces (
  name text primary key,
  repo text,
  branch text,
  workdir text not null,
  status text not null,
  sandbox_id text,
  snapshot_id text,
  snapshot_history text not null default '[]',
  ts_registered integer not null default 0,
  ts_node_id text,
  created_at real not null,
  woke_at real,
  slept_at real,
  profile text not null,
  ts2_registered integer not null default 0,
  ts2_node_id text,
  plugin_state text not null default '{}'
)`

/** Columns added since; a database from an earlier version gets them on first use. */
const ADDED: ReadonlyArray<readonly [string, string]> = [
  ["kind", "text not null default 'dev'"],
  ["owner", "text not null default ''"],
  ["rev", "integer not null default 0"],
  ["local_state", "text not null default '{}'"],
]

const COLUMNS: Record<string, string> = {
  status: "status", sandboxId: "sandbox_id", snapshotId: "snapshot_id", snapshotHistory: "snapshot_history",
  wokeAt: "woke_at", sleptAt: "slept_at", branch: "branch", rev: "rev",
}

export type Patch = Partial<Pick<Workspace, "status" | "sandboxId" | "snapshotId" | "snapshotHistory" | "wokeAt" | "sleptAt" | "branch" | "rev">>

export class Store {
  readonly db: Database

  constructor(path = join(STATE_DIR, "state.db")) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true })
    this.db = new Database(path)
    this.db.run(SCHEMA)
    const columns = new Set((this.db.query("pragma table_info(workspaces)").all() as Array<{ name: string }>).map((c) => c.name))
    if (!columns.has("plugin_state")) {
      // A database from the Python version: bring what it knew about tailnet devices along.
      this.db.run("alter table workspaces add column plugin_state text not null default '{}'")
      for (const row of this.db.query("select * from workspaces").all() as Array<Record<string, any>>) {
        const state: Record<string, unknown> = {}
        if (row.ts_registered) state["tailscale"] = { registered: true, nodeId: row.ts_node_id }
        if (row.ts2_registered) state["tailscale-ssh"] = { registered: true, nodeId: row.ts2_node_id }
        this.db.run("update workspaces set plugin_state = ? where name = ?", [JSON.stringify(state), row.name])
      }
    }
    for (const [column, type] of ADDED) if (!columns.has(column)) this.db.run(`alter table workspaces add column ${column} ${type}`)
  }

  private row(r: Record<string, any>): Workspace {
    return {
      name: r.name, profile: r.profile, repo: r.repo, branch: r.branch, workdir: r.workdir, status: r.status,
      sandboxId: r.sandbox_id, snapshotId: r.snapshot_id, snapshotHistory: JSON.parse(r.snapshot_history || "[]"),
      createdAt: r.created_at, wokeAt: r.woke_at, sleptAt: r.slept_at, plugins: JSON.parse(r.plugin_state || "{}"),
      kind: r.kind === "preview" ? "preview" : "dev", owner: r.owner ?? "", rev: r.rev ?? 0,
    }
  }

  get(name: string): Workspace | null {
    const r = this.db.query("select * from workspaces where name = ?").get(name) as Record<string, any> | null
    return r ? this.row(r) : null
  }

  all(): Workspace[] {
    return (this.db.query("select * from workspaces order by name").all() as Array<Record<string, any>>).map((r) => this.row(r))
  }

  create(name: string, profile: string, repo: string | null, branch: string | null, workdir: string, more: { owner?: string; kind?: Kind } = {}): Workspace {
    // To the microsecond: the time a workspace was made is also what tells it from a later one
    // of the same name (core/shared.ts).
    const createdAt = (performance.timeOrigin + performance.now()) / 1000
    this.db.run("insert into workspaces(name, profile, repo, branch, workdir, status, created_at, owner, kind) values (?,?,?,?,?,?,?,?,?)", [
      name, profile, repo, branch, workdir, "new", createdAt, more.owner ?? "", more.kind ?? "dev",
    ])
    return this.get(name)!
  }

  update(name: string, patch: Patch): void {
    const sets: string[] = []
    const values: Array<string | number | null> = []
    for (const [key, value] of Object.entries(patch)) {
      sets.push(`${COLUMNS[key]} = ?`)
      values.push(key === "snapshotHistory" ? JSON.stringify(value) : (value as string | number | null))
    }
    if (sets.length) this.db.run(`update workspaces set ${sets.join(", ")} where name = ?`, [...values, name])
  }

  /** Take a workspace as the registry has it, whole. What is local to this machine stays. */
  put(ws: Workspace): void {
    this.db.run(
      `insert into workspaces(name, profile, repo, branch, workdir, status, sandbox_id, snapshot_id, snapshot_history, created_at, woke_at, slept_at, plugin_state, kind, owner, rev)
       values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
       on conflict(name) do update set profile = excluded.profile, repo = excluded.repo, branch = excluded.branch, workdir = excluded.workdir,
         status = excluded.status, sandbox_id = excluded.sandbox_id, snapshot_id = excluded.snapshot_id, snapshot_history = excluded.snapshot_history,
         created_at = excluded.created_at, woke_at = excluded.woke_at, slept_at = excluded.slept_at, plugin_state = excluded.plugin_state,
         kind = excluded.kind, owner = excluded.owner, rev = excluded.rev`,
      [
        ws.name, ws.profile, ws.repo, ws.branch, ws.workdir, ws.status, ws.sandboxId, ws.snapshotId, JSON.stringify(ws.snapshotHistory),
        ws.createdAt, ws.wokeAt, ws.sleptAt, JSON.stringify(ws.plugins), ws.kind, ws.owner, ws.rev,
      ],
    )
  }

  delete(name: string): void {
    this.db.run("delete from workspaces where name = ?", [name])
  }

  private blob(column: "plugin_state" | "local_state", name: string, plugin: string) {
    const read = (): Record<string, Record<string, unknown>> => {
      const r = this.db.query(`select ${column} as state from workspaces where name = ?`).get(name) as { state: string } | null
      return r ? JSON.parse(r.state || "{}") : {}
    }
    return {
      get: (): Record<string, unknown> => read()[plugin] ?? {},
      set: (patch: Record<string, unknown>): void => {
        const all = read()
        all[plugin] = { ...all[plugin], ...patch }
        this.db.run(`update workspaces set ${column} = ? where name = ?`, [JSON.stringify(all), name])
      },
    }
  }

  /** One plugin's data for one workspace. `set` merges into it. */
  plugin(name: string, plugin: string) {
    return this.blob("plugin_state", name, plugin)
  }

  /** The same, for what is only true of this machine (never published to a registry). */
  local(name: string, plugin: string) {
    return this.blob("local_state", name, plugin)
  }
}
