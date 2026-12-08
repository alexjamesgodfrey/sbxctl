/**
 * Sandbox state: one SQLite file on the broker host, a row per sandbox. `plugin_state` is a JSON
 * object where each plugin keeps its own data about the sandbox.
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

export interface Sandbox {
  readonly name: string
  readonly profile: string
  readonly repo: string | null
  readonly branch: string | null
  readonly workdir: string
  readonly status: Status
  /** The provider's id of its running instance; null while it has none. */
  readonly instanceId: string | null
  readonly snapshotId: string | null
  readonly snapshotHistory: ReadonlyArray<string>
  readonly createdAt: number
  readonly wokeAt: number | null
  readonly sleptAt: number | null
  readonly plugins: Readonly<Record<string, Record<string, unknown>>>
  /** "preview": made by `sbx preview` for one branch. */
  readonly kind: Kind
  /** Who created it. */
  readonly owner: string
  /** The version of it in a shared profile's registry; 0 while it was never published there. */
  readonly rev: number
}

const SCHEMA = `
create table if not exists sandboxes (
  name text primary key,
  profile text not null,
  repo text,
  branch text,
  workdir text not null,
  status text not null,
  instance_id text,
  snapshot_id text,
  snapshot_history text not null default '[]',
  created_at real not null,
  woke_at real,
  slept_at real,
  kind text not null default 'dev',
  owner text not null default '',
  rev integer not null default 0,
  plugin_state text not null default '{}',
  local_state text not null default '{}'
)`

const COLUMNS: Record<string, string> = {
  status: "status", instanceId: "instance_id", snapshotId: "snapshot_id", snapshotHistory: "snapshot_history",
  wokeAt: "woke_at", sleptAt: "slept_at", branch: "branch", rev: "rev",
}

export type Patch = Partial<Pick<Sandbox, "status" | "instanceId" | "snapshotId" | "snapshotHistory" | "wokeAt" | "sleptAt" | "branch" | "rev">>

export class Store {
  readonly db: Database

  constructor(path = join(STATE_DIR, "state.db")) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true })
    this.db = new Database(path)
    // Several sbx at once (two `sbx up` in two terminals) write here: one waits for the other
    // instead of failing with "database is locked".
    this.db.run("PRAGMA busy_timeout = 10000")
    if (path !== ":memory:") {
      this.db.run("PRAGMA journal_mode = WAL")
      this.db.run("PRAGMA synchronous = NORMAL")
    }
    this.db.run(SCHEMA)
  }

  private row(r: Record<string, any>): Sandbox {
    return {
      name: r.name, profile: r.profile, repo: r.repo, branch: r.branch, workdir: r.workdir, status: r.status,
      instanceId: r.instance_id, snapshotId: r.snapshot_id, snapshotHistory: JSON.parse(r.snapshot_history),
      createdAt: r.created_at, wokeAt: r.woke_at, sleptAt: r.slept_at, plugins: JSON.parse(r.plugin_state),
      kind: r.kind, owner: r.owner, rev: r.rev,
    }
  }

  get(name: string): Sandbox | null {
    const r = this.db.query("select * from sandboxes where name = ?").get(name) as Record<string, any> | null
    return r ? this.row(r) : null
  }

  all(): Sandbox[] {
    return (this.db.query("select * from sandboxes order by name").all() as Array<Record<string, any>>).map((r) => this.row(r))
  }

  create(name: string, profile: string, repo: string | null, branch: string | null, workdir: string, more: { owner?: string; kind?: Kind } = {}): Sandbox {
    // To the microsecond: the time a sandbox was made is also what tells it from a later one
    // of the same name (core/shared.ts).
    const createdAt = (performance.timeOrigin + performance.now()) / 1000
    this.db.run("insert into sandboxes(name, profile, repo, branch, workdir, status, created_at, owner, kind) values (?,?,?,?,?,?,?,?,?)", [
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
    if (sets.length) this.db.run(`update sandboxes set ${sets.join(", ")} where name = ?`, [...values, name])
  }

  /** Take a sandbox as the registry has it, whole. What is local to this machine stays. */
  put(sandbox: Sandbox): void {
    this.db.run(
      `insert into sandboxes(name, profile, repo, branch, workdir, status, instance_id, snapshot_id, snapshot_history, created_at, woke_at, slept_at, plugin_state, kind, owner, rev)
       values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
       on conflict(name) do update set profile = excluded.profile, repo = excluded.repo, branch = excluded.branch, workdir = excluded.workdir,
         status = excluded.status, instance_id = excluded.instance_id, snapshot_id = excluded.snapshot_id, snapshot_history = excluded.snapshot_history,
         created_at = excluded.created_at, woke_at = excluded.woke_at, slept_at = excluded.slept_at, plugin_state = excluded.plugin_state,
         kind = excluded.kind, owner = excluded.owner, rev = excluded.rev`,
      [
        sandbox.name, sandbox.profile, sandbox.repo, sandbox.branch, sandbox.workdir, sandbox.status, sandbox.instanceId, sandbox.snapshotId,
        JSON.stringify(sandbox.snapshotHistory), sandbox.createdAt, sandbox.wokeAt, sandbox.sleptAt, JSON.stringify(sandbox.plugins),
        sandbox.kind, sandbox.owner, sandbox.rev,
      ],
    )
  }

  delete(name: string): void {
    this.db.run("delete from sandboxes where name = ?", [name])
  }

  private blob(column: "plugin_state" | "local_state", name: string, plugin: string) {
    const read = (): Record<string, Record<string, unknown>> => {
      const r = this.db.query(`select ${column} as state from sandboxes where name = ?`).get(name) as { state: string } | null
      return r ? JSON.parse(r.state) : {}
    }
    return {
      get: (): Record<string, unknown> => read()[plugin] ?? {},
      set: (patch: Record<string, unknown>): void => {
        const all = read()
        all[plugin] = { ...all[plugin], ...patch }
        this.db.run(`update sandboxes set ${column} = ? where name = ?`, [JSON.stringify(all), name])
      },
    }
  }

  /** One plugin's data for one sandbox. `set` merges into it. */
  plugin(name: string, plugin: string) {
    return this.blob("plugin_state", name, plugin)
  }

  /** The same, for what is only true of this machine (never published to a registry). */
  local(name: string, plugin: string) {
    return this.blob("local_state", name, plugin)
  }
}
