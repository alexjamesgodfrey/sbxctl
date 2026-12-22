import { Database } from "bun:sqlite"
import { createHash, createHmac, randomUUID } from "node:crypto"
import { chmodSync, mkdirSync, readFileSync } from "node:fs"
import { dirname } from "node:path"
import { sanitizeRequestContext } from "../auth/delegated.ts"
import type { Identity } from "../core/auth.ts"
import type { RunEndpoint } from "../core/plugin.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { tagKey } from "../core/tags.ts"
import { OpError } from "./api/operation.ts"
import type { CommandDone } from "./api/kit.ts"

type Phase = "queued" | "starting" | "running" | "succeeded" | "failed" | "cancelled"
type Run = {
  id: string
  profile: string
  sandbox: string
  owner: string
  identity: string
  request: string
  config: string
  fingerprint: string
  payload: string
  tags: string
  outputs: string
  status: Phase
  error: string | null
  sequence: number
  created: number
  updated: number
  retention: number
  cleanup: number
  notify: number
}
export type RunAction = "access" | "submit" | "list" | "read" | "cancel" | "setKey" | "revokeKey" | "keys"
type Actor = {
  readonly identity: Identity | null
  readonly endpoint?: RunEndpoint | undefined
  readonly version?: string
  readonly principal?: string
  readonly requestContext?: Readonly<Record<string, string>>
  readonly execute: (args: string[], stdin?: string, requestContext?: Readonly<Record<string, string>>) => Promise<CommandDone>
}
interface Options {
  readonly path: string
  readonly resolve: (profile: string, identity: Identity | null) => Promise<Actor>
  /** Remove a run's own sandbox, as the control plane's own work: its maker may be nobody here by then. */
  readonly remove: (profile: string, sandbox: string) => Promise<CommandDone>
  readonly state?: (profile: string) => StateProvider | undefined
  readonly say: (message: string) => void
  readonly webhookFile?: string | undefined
  readonly now?: () => number
  readonly busyRetry?: { readonly every: number; readonly within: number }
}
const digest = (value: string) => createHash("sha256").update(value).digest("hex")
const canonical = (value: unknown) => JSON.stringify(value, (_, item) => {
  if (!item || typeof item !== "object" || Array.isArray(item)) return item
  return Object.fromEntries(Object.keys(item).sort().map((key) => [key, item[key]]))
})
const version = (a: Actor) => digest(canonical([a.endpoint, a.version]))
const parseTagsJson = (raw: string | undefined): Record<string, string> => {
  if (!raw) return {}
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, string>) : {}
  } catch {
    return {}
  }
}
const summary = (r: Run) => {
  const tags = parseTagsJson(r.tags)
  return {
    statusUrl: `/v1/profiles/${encodeURIComponent(r.profile)}/runs/${r.id}`,
    id: r.id, profile: r.profile, sandbox: r.sandbox, status: r.status, sequence: r.sequence,
    ...(Object.keys(tags).length ? { tags } : {}),
    createdAt: new Date(r.created).toISOString(), updatedAt: new Date(r.updated).toISOString(), error: r.error,
  }
}
const maxBytes = 96 * 1024

// The only variable content on stdin is the submission. The operator's command runs once,
// separately from the profile's normal boot command. Only named files cross back to the host.
const guest = `
set -eu
umask 077
# A transport fallback can retry exec after a lost response.
mkdir "\${TMPDIR:-/tmp}/sbx-once-$1"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SBX_INPUT="$work/input.json" SBX_OUT="$work/out" SBX_RUN_ID="$1"
mkdir "$SBX_OUT"
cat >"$SBX_INPUT"
bash -ec "$2" </dev/null >"$work/log" 2>&1
shift 2
for file do
  src="$SBX_OUT/$file"
  test -f "$src" && test ! -L "$src" || exit 65
  printf '%s ' "$file"
  head -c ${maxBytes + 1} "$src" | base64 -w0
  printf '\\n'
done
`

const readOutputs = (out: string, allowed: ReadonlyArray<string>) => {
  const files = new Map<string, string>()
  let remaining = maxBytes
  for (const row of out.split("\n")) {
    if (!row) continue
    const [file, encoded, extra] = row.split(" ")
    if (!file || !allowed.includes(file) || files.has(file) || encoded === undefined || extra !== undefined) throw Error("unexpected output")
    const bytes = Buffer.from(encoded, "base64")
    remaining -= bytes.byteLength
    if (remaining < 0 || bytes.toString("base64") !== encoded) throw Error("invalid output")
    files.set(file, new TextDecoder("utf-8", { fatal: true }).decode(bytes))
  }
  if (!allowed.every((file) => files.has(file))) throw Error("missing output")
  return Object.fromEntries(files)
}

const hookFor = (path: string, profile: string) => {
  // Operator-owned, outside the profile: no user-provided URL, secret or headers.
  const item = JSON.parse(readFileSync(path, "utf8"))[profile]
  if (!item) return
  const url = new URL(item.url)
  if (url.protocol !== "https:" || url.username || url.password || typeof item.key !== "string" || item.key.length < 16) throw Error("invalid run webhook")
  return { url, key: item.key as string }
}

export const profileRuns = (options: Options) => {
  const now = options.now ?? Date.now
  const { path } = options
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const db = new Database(path, { create: true, strict: true })
  if (path !== ":memory:") chmodSync(path, 0o600)
  db.exec(`PRAGMA journal_mode=WAL;
    PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS run_keys (
      profile TEXT NOT NULL, name TEXT NOT NULL, hash TEXT UNIQUE NOT NULL, identity TEXT NOT NULL, principal TEXT NOT NULL,
      PRIMARY KEY(profile,name)
    );
    CREATE TABLE IF NOT EXISTS runs (
      id TEXT PRIMARY KEY, profile TEXT NOT NULL, sandbox TEXT UNIQUE NOT NULL, owner TEXT NOT NULL, identity TEXT NOT NULL,
      request TEXT NOT NULL, fingerprint TEXT NOT NULL, payload TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '{}', config TEXT NOT NULL,
      outputs TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL, error TEXT, sequence INTEGER NOT NULL DEFAULT 0,
      created INTEGER NOT NULL, updated INTEGER NOT NULL, retention INTEGER NOT NULL, cleanup INTEGER NOT NULL DEFAULT 0,
      notify INTEGER NOT NULL DEFAULT 0, UNIQUE(profile,owner,request)
    );
    CREATE INDEX IF NOT EXISTS queue ON runs(status,created);
    CREATE INDEX IF NOT EXISTS quota ON runs(profile,created);
    CREATE INDEX IF NOT EXISTS history ON runs(profile,sequence);
    CREATE TABLE IF NOT EXISTS clock (n INTEGER NOT NULL);
    INSERT INTO clock SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM clock);
    CREATE TRIGGER IF NOT EXISTS added AFTER INSERT ON runs BEGIN
      UPDATE clock SET n=n+1;
      UPDATE runs SET sequence=(SELECT n FROM clock) WHERE id=new.id;
    END;
    CREATE TRIGGER IF NOT EXISTS changed AFTER UPDATE OF status ON runs WHEN new.status!=old.status BEGIN
      UPDATE clock SET n=n+1;
      UPDATE runs SET sequence=(SELECT n FROM clock) WHERE id=new.id;
    END;`)
  const cols = db.query<{ name: string }, []>("PRAGMA table_info(runs)").all()
  if (!cols.some((c) => c.name === "tags")) db.exec("ALTER TABLE runs ADD COLUMN tags TEXT NOT NULL DEFAULT '{}'")
  const byId = db.query<Run, [string]>("SELECT * FROM runs WHERE id=?")
  const active = new Map<string, string>()
  const cancelling = new Map<string, Promise<void>>()
  const transientContexts = new Map<string, Readonly<Record<string, string>>>()
  const limits = new Map<string, number>()
  let closed = false
  let scanning = false
  const report = (id: string, message: string) => options.say(`profile run ${id}: ${message}`)
  const mirrorRun = (run: Run | null | undefined) => {
    const store = run ? options.state?.(run.profile) : undefined
    if (!store || !run) return
    // Non-secret durable state mirror: never persists payload or transient requestContext.
    const doc = {
      ...summary(run),
      owner: run.owner,
      key: run.request,
      ...(run.status === "succeeded" ? { outputs: JSON.parse(run.outputs || "{}") } : {}),
    }
    void store.put(`run/${run.profile}/${run.id}`, JSON.stringify(doc)).catch(() => {})
  }
  const end = (id: string, status: "succeeded" | "cancelled" | "failed", error: string | null, outputs = {}, scheduleCleanup = false) => {
    transientContexts.delete(id)
    db.run(`UPDATE runs SET status=?,error=?,outputs=?,payload='',updated=?,notify=?,cleanup=CASE WHEN ? THEN ? ELSE cleanup END
       WHERE id=? AND status IN ('queued','starting','running')`, [status, error, JSON.stringify(outputs), now(), options.webhookFile ? now() : 0, scheduleCleanup ? 1 : 0, now(), id])
    mirrorRun(byId.get(id))
  }

  // A stopped controller cannot know whether a guest consumed its input. Never replay it; schedule orphan sandbox cleanup.
  for (const { id } of db.query<{ id: string }, []>("SELECT id FROM runs WHERE status IN ('starting','running')").all()) {
    end(id, "failed", "Controller restarted during execution.", {}, true)
  }

  const busyRetry = options.busyRetry ?? { every: 10_000, within: 300_000 }
  const remove = async (run: Run) => {
    const removeTree = () => options.remove(run.profile, run.sandbox)
    let result = await removeTree()
    const giveUpAt = Date.now() + busyRetry.within
    while (!closed && result.exit && / is busy: /.test(result.stderr) && Date.now() < giveUpAt) {
      await new Promise((ready) => setTimeout(ready, busyRetry.every))
      if (!closed) result = await removeTree()
    }
    if (!closed) {
      const ok = !result.exit || result.stderr.includes(`no sandbox named ${run.sandbox}`)
      db.run("UPDATE runs SET cleanup=? WHERE id=?", [ok ? 0 : now() + 60_000, run.id])
      if (!ok) {
        const why = result.stderr.trim().split("\n").map((line) => line.trim()).filter(Boolean).at(-1)?.slice(0, 300) ?? `exit ${result.exit}`
        report(run.id, `sandbox cleanup will retry: ${why}`)
      }
    }
  }

  const start = async (run: Run, actor: Actor, config: RunEndpoint) => {
    const { id, sandbox } = run
    if (!db.run("UPDATE runs SET status='starting',updated=?,cleanup=? WHERE id=? AND status='queued'", [now(), now(), id]).changes) return
    mirrorRun(byId.get(id))
    const tagFlags = Object.entries(parseTagsJson(run.tags)).flatMap(([k, v]) => ["--tag", `${k}=${v}`])
    const reqCtx = transientContexts.get(id)
    try {
      const up = await actor.execute(["up", sandbox, "--no-open", "--no-start", "--wait-setup", ...tagFlags, "--json"], undefined, reqCtx)
      transientContexts.delete(id)
      if (closed) return
      if (up.exit) return end(id, "failed", "Sandbox setup failed.")
      if (!db.run("UPDATE runs SET status='running',updated=? WHERE id=? AND status='starting'", [now(), id]).changes) return
      mirrorRun(byId.get(id))
      const result = await actor.execute(["run", sandbox, "--timeout", String(config.timeoutMinutes * 60), "--stdin", "--", "bash", "-ec", guest, "endpoint", id, config.command, ...config.outputs], run.payload)
      if (closed) return
      if (result.exit) return end(id, "failed", `Command failed (exit ${result.exit}).`)
      try {
        end(id, "succeeded", null, readOutputs(result.stdout, config.outputs))
      } catch {
        end(id, "failed", "Missing, oversized or invalid output files.")
      }
    } catch {
      transientContexts.delete(id)
      if (!closed) end(id, "failed", "Could not run the profile task.")
    } finally {
      transientContexts.delete(id)
      if (!closed) {
        try { await (cancelling.get(id) ?? remove(run)) }
        finally { cancelling.delete(id) }
      }
    }
  }
  const send = async (run: Run) => {
    if (!options.webhookFile) return
    const hook = hookFor(options.webhookFile, run.profile)
    if (hook) {
      const tags = parseTagsJson(run.tags)
      const body = JSON.stringify({
        profile: run.profile,
        id: run.id,
        key: run.request,
        status: run.status,
        sequence: run.sequence,
        ...(Object.keys(tags).length ? { tags } : {}),
        error: run.error,
        ...(run.status === "succeeded" ? { outputs: JSON.parse(run.outputs) } : {}),
      })
      const timestamp = String(Math.floor(now() / 1000))
      const signature = createHmac("sha256", hook.key).update(timestamp + "." + body).digest("hex")
      const response = await fetch(hook.url, {
        method: "POST", body, redirect: "error", signal: AbortSignal.timeout(10_000),
        headers: { "content-type": "application/json", "x-sbx-timestamp": timestamp, "x-sbx-signature": signature },
      })
      await response.body?.cancel()
      if (!response.ok) throw Error("delivery failed")
    }
    if (!closed) db.run("UPDATE runs SET notify=0 WHERE id=?", [run.id])
  }

  const allowedSubmitter = (actor: Actor, config: RunEndpoint) => {
    if (!config.submitters.length) return true
    if (config.submitters.includes(actor.identity?.person ?? "local")) return true
    if (actor.identity?.delegatedBy && config.submitters.includes(`delegator:${actor.identity.delegatedBy}`)) return true
    return false
  }

  const dispatch = async (run: Run) => {
    const { id, profile } = run
    if (run.notify && run.notify <= now() && options.webhookFile) {
      db.run("UPDATE runs SET notify=? WHERE id=?", [now() + 60_000, id])
      await send(run).catch(() => report(id, "notification will retry"))
      if (closed) return
    }
    if (run.status !== "queued" && (!run.cleanup || run.cleanup > now())) return
    if (run.status !== "queued") return remove(run)
    const actor = await options.resolve(profile, JSON.parse(run.identity))
    if (closed) return
    if (run.owner !== (actor.identity?.subject ?? "local") &&
        (!actor.identity?.admin || !db.query("SELECT 1 FROM run_keys WHERE profile=? AND principal=?").get(profile, run.owner))) {
      return end(id, "failed", "The service key is no longer authorized.")
    }
    const config = actor.endpoint
    if (!config || version(actor) !== run.config) return end(id, "failed", "Endpoint configuration changed before launch.")
    if (!allowedSubmitter(actor, config)) return end(id, "failed", "Submission no longer permitted.")
    limits.set(profile, config.concurrency)
    await start(run, actor, config)
  }

  const pump = () => {
    if (closed || scanning) return
    scanning = true
    try {
      const time = now()
      db.run("DELETE FROM runs WHERE updated+retention<? AND cleanup=0 AND status IN ('succeeded','cancelled','failed')", [time])
      const slots = new Map<string, number>()
      for (const profile of active.values()) slots.set(profile, (slots.get(profile) ?? 0) + 1)
      const due = db.query<Pick<Run, "id" | "profile" | "status">, [number, number]>(`SELECT id,profile,status FROM runs WHERE status='queued' OR
        (status IN ('succeeded','cancelled','failed') AND ((cleanup>0 AND cleanup<=?) OR (notify>0 AND notify<=?))) ORDER BY created,rowid`).all(time, time)
      for (const row of due) {
        if (active.size >= 64) break
        if (active.has(row.id)) continue
        const { profile } = row
        if (row.status === "queued") {
          const busy = slots.get(profile) ?? 0
          if (busy >= (limits.get(profile) ?? 1)) continue
          slots.set(profile, busy + 1)
        }
        const run = byId.get(row.id)!
        active.set(run.id, run.status === "queued" ? profile : "")
        void dispatch(run).catch(() => {
          if (closed) return
          if (byId.get(run.id)?.status === "queued") end(run.id, "failed", "Could not authorize the profile run.")
          else db.run("UPDATE runs SET cleanup=? WHERE id=? AND cleanup>0", [now() + 60_000, run.id])
          report(run.id, "dispatch failed")
        }).finally(() => {
          active.delete(run.id)
          if (!closed && run.status === "queued" && byId.get(run.id)?.status !== "queued") queueMicrotask(pump)
        })
      }
    } finally {
      scanning = false
    }
  }
  const timer = setInterval(pump, 5000)
  timer.unref()
  queueMicrotask(pump)

  const service = async (profile: string, token: string) => {
    const invalid = () => new OpError(401, "This service key is not authorized for this endpoint.")
    if (!/^sbxrun_[a-zA-Z0-9_-]{43}$/.test(token)) throw invalid()
    const row = db.query<Pick<Run, "identity"> & { principal: string }, [string, string]>("SELECT identity,principal FROM run_keys WHERE profile=? AND hash=?").get(profile, digest(token))
    if (!row) throw invalid()
    const actor = await options.resolve(profile, JSON.parse(row.identity))
    if (!actor.identity?.admin || !actor.endpoint) throw invalid()
    return { ...actor, principal: row.principal }
  }
  const request = (actor: Actor, profile: string, action: RunAction, input: Record<string, unknown>, mcp = false) => {
    const owner = actor.principal ?? actor.identity?.subject ?? "local"
    const admin = !actor.principal && (!actor.identity || actor.identity.admin)
    const config = actor.endpoint
    if (action === "access") {
      if (!config) throw new OpError(404, "This profile has no enabled endpoint.")
      return { profile, person: actor.principal ?? actor.identity?.person ?? "local", admin, canSubmit: allowedSubmitter(actor, config) }
    }
    if (action === "setKey" || action === "revokeKey" || action === "keys") {
      if (!admin || !actor.identity) throw new OpError(403, "Only a signed-in profile admin can manage service keys.")
      if (action === "keys") return { keys: db.query<{ name: string }, [string]>("SELECT name FROM run_keys WHERE profile=? ORDER BY name").all(profile) }
      const name = input.name
      if (typeof name !== "string" || !/^[a-z][a-z0-9-]{0,47}$/.test(name)) throw new OpError(400, "Choose a short name in lowercase letters, digits and hyphens.")
      if (action === "revokeKey") {
        db.run("DELETE FROM run_keys WHERE profile=? AND name=?", [profile, name])
        return { name, enabled: false }
      }
      if (!config || (config.submitters.length && !config.submitters.includes(actor.identity.person))) throw new OpError(403, "This admin cannot submit runs here.")
      if (typeof input.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(input.sha256)) throw new OpError(400, "Supply the SHA-256 digest of the service key.")
      // A new key gets a new principal, even when a revoked name is reused.
      const current = db.query<{ hash: string }, [string, string]>("SELECT hash FROM run_keys WHERE profile=? AND name=?").get(profile, name)
      if (current?.hash === input.sha256) return { name, enabled: true }
      if (current) throw new OpError(409, "This name is in use. Revoke the old key or use another name.")
      if (db.query("SELECT 1 FROM run_keys WHERE hash=?").get(input.sha256)) throw new OpError(409, "Use a different service key.")
      db.run("INSERT INTO run_keys VALUES(?,?,?,?,?)", [profile, name, input.sha256, JSON.stringify(actor.identity), "service:" + randomUUID()])
      return { name, enabled: true }
    }
    if (action === "submit") {
      if (!config) throw new OpError(404, "This profile has no enabled endpoint.")
      if (!allowedSubmitter(actor, config)) throw new OpError(403, "This account cannot submit runs here.")
      if (typeof input.key !== "string" || !/^[a-zA-Z0-9_.-]{1,128}$/.test(input.key)) throw new OpError(400, "Supply a stable submission key.")
      let runTags: Record<string, string> = {}
      if (input.tags !== undefined && input.tags !== null) {
        if (typeof input.tags !== "object" || Array.isArray(input.tags)) throw new OpError(400, "tags must be a JSON object mapping tag names to strings.")
        const entries = Object.entries(input.tags as Record<string, unknown>)
        if (entries.length > 16) throw new OpError(400, "Supply at most 16 tags.")
        for (const [k, v] of entries) {
          if (typeof v !== "string" || v.length > 256 || /[\r\n\0]/.test(v)) throw new OpError(400, `Tag ${k} must be a single line string up to 256 characters.`)
          try {
            runTags[tagKey(k)] = v
          } catch (cause) {
            throw new OpError(400, cause instanceof Error ? cause.message : String(cause))
          }
        }
      }
      let transientCtx: Readonly<Record<string, string>> | undefined = actor.requestContext
      if (input.context !== undefined && input.context !== null) {
        if (actor.identity && !actor.identity.admin && !actor.identity.delegatedBy) {
          throw new OpError(403, "Only delegated callers or profile admins may pass transient run context.")
        }
        try {
          const extraCtx = sanitizeRequestContext(input.context, "run context")
          if (extraCtx) transientCtx = { ...(transientCtx ?? {}), ...extraCtx }
        } catch (cause) {
          throw new OpError(400, cause instanceof Error ? cause.message : String(cause))
        }
      }
      if (config.inputType === "object" && (!input.input || typeof input.input !== "object" || Array.isArray(input.input))) throw new OpError(400, "This profile takes a JSON object.")
      if (config.inputType === "string" && typeof input.input !== "string") throw new OpError(400, "This profile takes a string.")
      const payload = canonical(input.input)
      const max = config.maxInputBytes ?? 32768
      if (!payload || Buffer.byteLength(payload) > max) throw new OpError(400, `Supply up to ${max} bytes of JSON input.`)
      const prior = db.query<Run, [string, string, string]>("SELECT * FROM runs WHERE profile=? AND owner=? AND request=?").get(profile, owner, input.key)
      if (prior) {
        if (prior.fingerprint !== digest(payload)) throw new OpError(409, "This key already belongs to different input.")
        return summary(prior)
      }
      if (db.query("SELECT 1 FROM runs WHERE profile=? AND status='queued' LIMIT 1 OFFSET 99").get(profile)) throw new OpError(429, "Profile queue is full.")
      if (db.query("SELECT 1 FROM runs WHERE profile=? AND created>? LIMIT 1 OFFSET ?").get(profile, now() - 86_400_000, (config.dailyLimit ?? 100) - 1)) throw new OpError(429, "Profile daily limit reached.")
      limits.set(profile, config.concurrency)
      const id = randomUUID()
      const sandbox = "run-" + id.replaceAll("-", "").slice(0, 24)
      const time = now()
      if (transientCtx) transientContexts.set(id, transientCtx)
      db.run(`INSERT INTO runs(id,profile,sandbox,owner,identity,request,fingerprint,payload,tags,config,status,created,updated,retention)
              VALUES(?,?,?,?,?,?,?,?,?,?,'queued',?,?,?)`,
        [id, profile, sandbox, owner, JSON.stringify(actor.identity), input.key, digest(payload), payload, JSON.stringify(runTags), version(actor), time, time, config.retentionDays * 86_400_000])
      mirrorRun(byId.get(id))
      queueMicrotask(pump)
      return summary(byId.get(id)!)
    }
    if (action === "list") {
      const after = input.after ?? 0
      if (typeof after !== "number" || !Number.isSafeInteger(after) || after < 0) throw new OpError(400, "after must be a nonnegative integer.")
      if (input.key !== undefined) {
        const row = typeof input.key === "string" && db.query<Run, [string, string, string, number]>(
          "SELECT id,profile,sandbox,tags,status,created,updated,error,sequence FROM runs WHERE profile=? AND owner=? AND request=? AND sequence>?",
        ).get(profile, owner, input.key, after)
        return { key: input.key, runs: row ? [summary(row)] : [] }
      }
      const rows = db.query<Run, [string, number, number, string]>("SELECT id,profile,sandbox,tags,status,created,updated,error,sequence FROM runs WHERE profile=? AND sequence>? AND (? OR owner=?) ORDER BY sequence LIMIT 500").all(profile, after, Number(admin), owner)
      return { runs: rows.map(summary) }
    }
    const run = typeof input.id === "string" ? byId.get(input.id) : null
    if (!run || run.profile !== profile || (!admin && run.owner !== owner)) throw new OpError(404, "No such run.")
    if (action === "read") {
      const files: Record<string, string> = JSON.parse(run.outputs)
      return { ...summary(run), outputs: Object.fromEntries(Object.entries(files).filter(([name]) => config?.outputs.includes(name) && (!mcp || (config.mcpOutputs ?? config.outputs).includes(name)))) }
    }
    end(run.id, "cancelled", null)
    if (run.status === "running") cancelling.set(run.id, remove(run).catch(() => {
      if (!closed) db.run("UPDATE runs SET cleanup=? WHERE id=?", [now() + 60_000, run.id])
      report(run.id, "could not interrupt sandbox")
    }))
    queueMicrotask(pump)
    return summary(byId.get(run.id)!)
  }

  return { request, service, stop: () => { closed = true; clearInterval(timer); db.close() } }
}
