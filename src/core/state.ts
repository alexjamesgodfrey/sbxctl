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
import { useWal } from "./sqlite.ts"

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

/** When this machine last read each shared profile's sandboxes from where they are kept for everyone. */
const SYNCED = `create table if not exists synced (profile text primary key, at real not null)`

const COLUMNS: Record<string, string> = {
  status: "status", instanceId: "instance_id", snapshotId: "snapshot_id", snapshotHistory: "snapshot_history",
  wokeAt: "woke_at", sleptAt: "slept_at", branch: "branch", rev: "rev",
}

export type Patch = Partial<Pick<Sandbox, "status" | "instanceId" | "snapshotId" | "snapshotHistory" | "wokeAt" | "sleptAt" | "branch" | "rev">>

export interface StoreOptions {
  /** Skip cross-process data_version polling and coalesce SQLite writes per microtask (for control plane server). */
  readonly singleWriter?: boolean
}

interface CacheEntry {
  sandbox: Sandbox
  localState: Record<string, Record<string, unknown>>
}

const cloneSandbox = (sandbox: Sandbox): Sandbox => ({
  ...sandbox,
  snapshotHistory: [...sandbox.snapshotHistory],
  plugins: Object.fromEntries(Object.entries(sandbox.plugins).map(([k, v]) => [k, { ...v }])),
})

export class Store {
  readonly db: Database
  private readonly singleWriter: boolean
  private readonly isMemory: boolean
  private readonly cache = new Map<string, CacheEntry>()
  private dataVersion = -1
  private loaded = false
  private closed = false
  private readonly dirtyUpserts = new Set<string>()
  private readonly dirtyDeletes = new Set<string>()
  private flushScheduled = false

  private readonly stmtDataVersion: ReturnType<Database["query"]>
  private readonly stmtAll: ReturnType<Database["query"]>
  private readonly stmtUpsert: ReturnType<Database["query"]>
  private readonly stmtDelete: ReturnType<Database["query"]>

  constructor(path = join(STATE_DIR, "state.db"), options: StoreOptions = {}) {
    this.isMemory = path === ":memory:"
    this.singleWriter = Boolean(options.singleWriter)
    if (!this.isMemory) mkdirSync(dirname(path), { recursive: true })
    this.db = new Database(path)
    // Several sbx at once (two `sbx up` in two terminals) write here: one waits for the other
    // instead of failing with "database is locked".
    this.db.run("PRAGMA busy_timeout = 10000")
    if (!this.isMemory) {
      useWal(this.db)
      this.db.run("PRAGMA synchronous = NORMAL")
    }
    this.db.run(SCHEMA)
    this.db.run(SYNCED)
    this.stmtDataVersion = this.db.query("PRAGMA data_version")
    this.stmtAll = this.db.query("select * from sandboxes order by name")
    this.stmtUpsert = this.db.query(
      `insert into sandboxes(name, profile, repo, branch, workdir, status, instance_id, snapshot_id, snapshot_history, created_at, woke_at, slept_at, plugin_state, local_state, kind, owner, rev)
       values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
       on conflict(name) do update set profile = excluded.profile, repo = excluded.repo, branch = excluded.branch, workdir = excluded.workdir,
         status = excluded.status, instance_id = excluded.instance_id, snapshot_id = excluded.snapshot_id, snapshot_history = excluded.snapshot_history,
         created_at = excluded.created_at, woke_at = excluded.woke_at, slept_at = excluded.slept_at, plugin_state = excluded.plugin_state,
         local_state = excluded.local_state, kind = excluded.kind, owner = excluded.owner, rev = excluded.rev`,
    )
    this.stmtDelete = this.db.query("delete from sandboxes where name = ?")
  }

  private row(r: Record<string, any>): CacheEntry {
    return {
      sandbox: {
        name: r.name, profile: r.profile, repo: r.repo, branch: r.branch, workdir: r.workdir, status: r.status,
        instanceId: r.instance_id, snapshotId: r.snapshot_id, snapshotHistory: JSON.parse(r.snapshot_history),
        createdAt: r.created_at, wokeAt: r.woke_at, sleptAt: r.slept_at, plugins: JSON.parse(r.plugin_state),
        kind: r.kind, owner: r.owner, rev: r.rev,
      },
      localState: JSON.parse(r.local_state || "{}"),
    }
  }

  private currentDataVersion(): number {
    const r = this.stmtDataVersion.get() as { data_version?: number } | null
    return typeof r?.data_version === "number" ? r.data_version : 0
  }

  private reload(): void {
    const ver = this.isMemory ? 0 : this.currentDataVersion()
    const rows = this.stmtAll.all() as Array<Record<string, any>>
    this.cache.clear()
    for (const r of rows) {
      const entry = this.row(r)
      this.cache.set(entry.sandbox.name, entry)
    }
    this.dataVersion = ver
    this.loaded = true
  }

  private ensureFresh(): void {
    if (this.closed) return
    if (!this.loaded) {
      this.reload()
      return
    }
    if (this.isMemory) return
    if (this.singleWriter && (this.dirtyUpserts.size > 0 || this.dirtyDeletes.size > 0)) return
    const ver = this.currentDataVersion()
    if (ver !== this.dataVersion) this.reload()
  }

  private persistEntry(entry: CacheEntry): void {
    const s = entry.sandbox
    this.stmtUpsert.run(
      s.name, s.profile, s.repo, s.branch, s.workdir, s.status, s.instanceId, s.snapshotId,
      JSON.stringify(s.snapshotHistory), s.createdAt, s.wokeAt, s.sleptAt, JSON.stringify(s.plugins),
      JSON.stringify(entry.localState), s.kind, s.owner, s.rev,
    )
  }

  private markUpsert(name: string, entry: CacheEntry): void {
    if (!this.singleWriter) {
      this.persistEntry(entry)
      return
    }
    this.dirtyDeletes.delete(name)
    this.dirtyUpserts.add(name)
    this.scheduleFlush()
  }

  private markDelete(name: string): void {
    if (!this.singleWriter) {
      this.stmtDelete.run(name)
      return
    }
    this.dirtyUpserts.delete(name)
    this.dirtyDeletes.add(name)
    this.scheduleFlush()
  }

  private scheduleFlush(): void {
    if (this.flushScheduled || this.closed) return
    this.flushScheduled = true
    queueMicrotask(() => {
      this.flushScheduled = false
      try {
        this.flush()
      } catch (cause) {
        process.stderr.write(`sbx: state flush failed: ${cause instanceof Error ? cause.message : String(cause)}\n`)
      }
    })
  }

  /** Persist any queued single-writer mutations in one transaction. */
  flush(): void {
    if (this.closed) return
    if (!this.dirtyUpserts.size && !this.dirtyDeletes.size) return
    const upserts = [...this.dirtyUpserts]
    const deletes = [...this.dirtyDeletes]
    const tx = this.db.transaction(() => {
      for (const name of deletes) this.stmtDelete.run(name)
      for (const name of upserts) {
        const entry = this.cache.get(name)
        if (entry) this.persistEntry(entry)
      }
    })
    tx()
    for (const name of upserts) this.dirtyUpserts.delete(name)
    for (const name of deletes) this.dirtyDeletes.delete(name)
  }

  /** Flush pending writes and close the underlying SQLite connection. */
  close(): void {
    if (this.closed) return
    this.flush()
    this.closed = true
    this.db.close()
  }

  get(name: string): Sandbox | null {
    this.ensureFresh()
    const entry = this.cache.get(name)
    return entry ? cloneSandbox(entry.sandbox) : null
  }

  /** A shared profile's sandboxes (kept by its state provider or its control plane) were read just now. */
  markSynced(profile: string): void {
    if (this.closed) return
    this.db.run("insert into synced(profile, at) values (?, ?) on conflict(profile) do update set at = excluded.at", [profile, Date.now() / 1000])
  }

  /** When this machine last read a shared profile's sandboxes (seconds), or null: never. */
  syncedAt(profile: string): number | null {
    if (this.closed) return null
    const row = this.db.query("select at from synced where profile = ?").get(profile) as { at?: number } | null
    return typeof row?.at === "number" ? row.at : null
  }

  all(): Sandbox[] {
    this.ensureFresh()
    return [...this.cache.values()]
      .map((entry) => cloneSandbox(entry.sandbox))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  }

  create(name: string, profile: string, repo: string | null, branch: string | null, workdir: string, more: { owner?: string; kind?: Kind } = {}): Sandbox {
    this.ensureFresh()
    if (this.cache.has(name)) {
      throw new Error(`UNIQUE constraint failed: sandboxes.name`)
    }
    // To the microsecond: the time a sandbox was made is also what tells it from a later one
    // of the same name (core/shared.ts).
    const createdAt = (performance.timeOrigin + performance.now()) / 1000
    const sandbox: Sandbox = {
      name,
      profile,
      repo,
      branch,
      workdir,
      status: "new",
      instanceId: null,
      snapshotId: null,
      snapshotHistory: [],
      createdAt,
      wokeAt: null,
      sleptAt: null,
      plugins: {},
      kind: more.kind ?? "dev",
      owner: more.owner ?? "",
      rev: 0,
    }
    const entry: CacheEntry = { sandbox, localState: {} }
    if (!this.singleWriter) {
      this.db.run("insert into sandboxes(name, profile, repo, branch, workdir, status, created_at, owner, kind) values (?,?,?,?,?,?,?,?,?)", [
        name, profile, repo, branch, workdir, "new", createdAt, sandbox.owner, sandbox.kind,
      ])
      this.cache.set(name, entry)
    } else {
      this.cache.set(name, entry)
      this.markUpsert(name, entry)
    }
    return cloneSandbox(sandbox)
  }

  update(name: string, patch: Patch): void {
    this.ensureFresh()
    const entry = this.cache.get(name)
    if (!entry) return
    const next: Record<string, unknown> = { ...entry.sandbox }
    let hasFields = false
    for (const [key, value] of Object.entries(patch)) {
      if (value === undefined) continue
      hasFields = true
      next[key] = key === "snapshotHistory" ? [...(value as ReadonlyArray<string>)] : value
    }
    if (!hasFields) return
    if (!this.singleWriter) {
      const sets: string[] = []
      const values: Array<string | number | null> = []
      for (const [key, value] of Object.entries(patch)) {
        if (value === undefined) continue
        sets.push(`${COLUMNS[key]} = ?`)
        values.push(key === "snapshotHistory" ? JSON.stringify(value) : (value as string | number | null))
      }
      if (sets.length) this.db.run(`update sandboxes set ${sets.join(", ")} where name = ?`, [...values, name])
      entry.sandbox = next as unknown as Sandbox
    } else {
      entry.sandbox = next as unknown as Sandbox
      this.markUpsert(name, entry)
    }
  }

  /** Take a sandbox as the registry has it, whole. What is local to this machine stays. */
  put(sandbox: Sandbox): void {
    this.ensureFresh()
    const existing = this.cache.get(sandbox.name)
    const entry: CacheEntry = {
      sandbox: cloneSandbox(sandbox),
      localState: existing ? { ...existing.localState } : {},
    }
    if (!this.singleWriter) {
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
      this.cache.set(sandbox.name, entry)
    } else {
      this.cache.set(sandbox.name, entry)
      this.markUpsert(sandbox.name, entry)
    }
  }

  delete(name: string): void {
    this.ensureFresh()
    if (!this.singleWriter) {
      this.markDelete(name)
      this.cache.delete(name)
    } else {
      this.cache.delete(name)
      this.markDelete(name)
    }
  }

  private blob(column: "plugin_state" | "local_state", name: string, plugin: string) {
    return {
      get: (): Record<string, unknown> => {
        this.ensureFresh()
        const entry = this.cache.get(name)
        if (!entry) return {}
        const src = column === "plugin_state" ? entry.sandbox.plugins : entry.localState
        return { ...(src[plugin] ?? {}) }
      },
      set: (patch: Record<string, unknown>): void => {
        this.ensureFresh()
        const entry = this.cache.get(name)
        if (!entry) return
        if (column === "plugin_state") {
          const nextPlugins = { ...entry.sandbox.plugins, [plugin]: { ...(entry.sandbox.plugins[plugin] ?? {}), ...patch } }
          if (!this.singleWriter) {
            this.db.run(`update sandboxes set plugin_state = ? where name = ?`, [JSON.stringify(nextPlugins), name])
            entry.sandbox = { ...entry.sandbox, plugins: nextPlugins }
          } else {
            entry.sandbox = { ...entry.sandbox, plugins: nextPlugins }
            this.markUpsert(name, entry)
          }
        } else {
          const nextLocal = { ...entry.localState, [plugin]: { ...(entry.localState[plugin] ?? {}), ...patch } }
          if (!this.singleWriter) {
            this.db.run(`update sandboxes set local_state = ? where name = ?`, [JSON.stringify(nextLocal), name])
            entry.localState = nextLocal
          } else {
            entry.localState = nextLocal
            this.markUpsert(name, entry)
          }
        }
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
