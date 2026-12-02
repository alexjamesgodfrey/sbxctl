/**
 * Workspace state: one SQLite file on the broker host. The schema is the one the Python version
 * used, plus `plugin_state`, a JSON object per workspace where each plugin keeps its own data.
 */
import { Database } from "bun:sqlite"
import { mkdirSync } from "node:fs"
import { dirname, join } from "node:path"
import { STATE_DIR } from "./host.ts"

export type Status = "new" | "awake" | "asleep" | "crashed"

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

const COLUMNS: Record<string, string> = {
  status: "status", sandboxId: "sandbox_id", snapshotId: "snapshot_id", snapshotHistory: "snapshot_history",
  wokeAt: "woke_at", sleptAt: "slept_at",
}

export type Patch = Partial<Pick<Workspace, "status" | "sandboxId" | "snapshotId" | "snapshotHistory" | "wokeAt" | "sleptAt">>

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
  }

  private row(r: Record<string, any>): Workspace {
    return {
      name: r.name, profile: r.profile, repo: r.repo, branch: r.branch, workdir: r.workdir, status: r.status,
      sandboxId: r.sandbox_id, snapshotId: r.snapshot_id, snapshotHistory: JSON.parse(r.snapshot_history || "[]"),
      createdAt: r.created_at, wokeAt: r.woke_at, sleptAt: r.slept_at, plugins: JSON.parse(r.plugin_state || "{}"),
    }
  }

  get(name: string): Workspace | null {
    const r = this.db.query("select * from workspaces where name = ?").get(name) as Record<string, any> | null
    return r ? this.row(r) : null
  }

  all(): Workspace[] {
    return (this.db.query("select * from workspaces order by name").all() as Array<Record<string, any>>).map((r) => this.row(r))
  }

  create(name: string, profile: string, repo: string | null, branch: string | null, workdir: string): Workspace {
    this.db.run("insert into workspaces(name, profile, repo, branch, workdir, status, created_at) values (?,?,?,?,?,?,?)", [
      name, profile, repo, branch, workdir, "new", Date.now() / 1000,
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

  delete(name: string): void {
    this.db.run("delete from workspaces where name = ?", [name])
  }

  /** One plugin's data for one workspace. `set` merges into it. */
  plugin(name: string, plugin: string) {
    return {
      get: (): Record<string, unknown> => this.get(name)?.plugins[plugin] ?? {},
      set: (patch: Record<string, unknown>): void => {
        const all = { ...(this.get(name)?.plugins ?? {}) }
        all[plugin] = { ...all[plugin], ...patch }
        this.db.run("update workspaces set plugin_state = ? where name = ?", [JSON.stringify(all), name])
      },
    }
  }
}
