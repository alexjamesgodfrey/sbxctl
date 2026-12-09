/**
 * Sessions, inside the sandbox (plugins/sessions has the rest).
 *
 *   search, ls, show   ask the control plane (`sbx sessions search|ls|show`, run there as this
 *                      sandbox), which answers from the profile's stores: every sandbox, harness
 *                      and person. A sandbox that reaches no control plane reads what it was
 *                      handed when it woke instead (its repo's newest sessions, as files).
 *   push               run each harness's exporter (the sessionSources the sessions plugin wrote
 *                      to /run/sbx/guest.d/sessions.json) for what is new since the last push,
 *                      and send it to the control plane (`sbx sessions ingest`).
 *
 * What was sent is remembered here (in the snapshot), so a push sends only what changed. The sbx
 * that puts the sandbox to sleep reads the stores themselves, so what a push missed is caught
 * then.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { dirname, join, sep } from "node:path"
import { ask, reachable } from "./api.ts"
import { GuestError, paths, readConfig, readPart, type GuestConfig } from "./config.ts"

export const FILTERS = ["repo", "person", "sandbox", "harness", "branch", "since"] as const
export type Filter = Partial<Record<(typeof FILTERS)[number], string>>

export interface SessionsPart {
  readonly sources: ReadonlyArray<{ readonly harness: string; readonly command: string }>
  /** Seconds between the daemon's pushes; 0: none. */
  readonly pushSeconds: number
  /** Where what the sandbox was handed is, for a sandbox without a control plane. */
  readonly handed?: string
}

export interface Summary {
  readonly id: string
  readonly title: string
  readonly harness: string
  readonly sandbox: string
  readonly person: string
  readonly repo: string
  readonly updatedAt: string
  readonly [more: string]: unknown
}
export interface Hit extends Summary {
  readonly snippet: string
}

/** What a request carries at most; a session longer than this goes alone. */
const BATCH_CHARS = 3_000_000
const BATCH_SESSIONS = 25
const EXPORT_TIMEOUT_MS = 180_000

const handedDir = () => process.env.SBX_SESSIONS_DIR ?? readPart<SessionsPart>("sessions")?.handed ?? "/var/lib/sbx/knowledge/sessions"

/** Ask the control plane, or say why this sandbox can't, for what it reads instead. */
const remote = (config: GuestConfig) => {
  const can = reachable(config)
  return can.ok ? config : null
}
const fallback = (config: GuestConfig) => {
  const can = reachable(config)
  return `what this sandbox was handed when it woke (${handedDir()}), not the control plane: ${can.ok ? "" : can.why}`
}

// ---------------------------------------------------------------- what it was handed

interface HandedEntry extends Summary {
  readonly file: string
}
const handed = (): HandedEntry[] => {
  try {
    return readFileSync(join(handedDir(), "index.jsonl"), "utf8")
      .split("\n")
      .flatMap((line) => {
        try {
          return line.trim() ? [JSON.parse(line) as HandedEntry] : []
        } catch {
          return []
        }
      })
  } catch {
    return []
  }
}
const handedBody = (entry: HandedEntry) => {
  const root = handedDir()
  const file = join(root, entry.file)
  try {
    if (!realpathSync(file).startsWith(realpathSync(root) + sep)) return ""
    return readFileSync(file, "utf8")
  } catch {
    return ""
  }
}
const matches = (e: Summary, filter: Filter) =>
  (!filter.repo || e.repo === filter.repo) &&
  (!filter.person || e.person === filter.person) &&
  (!filter.sandbox || e.sandbox === filter.sandbox) &&
  (!filter.harness || e.harness === filter.harness) &&
  (!filter.branch || e.branch === filter.branch) &&
  (!filter.since || e.updatedAt >= filter.since)
const limitOf = (raw?: string) => {
  if (raw === undefined) return 20
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > 100) throw new GuestError(`--limit is a whole number from 1 to 100, not ${JSON.stringify(raw)}`)
  return n
}

// ---------------------------------------------------------------- search, ls, show

const options = (filter: Filter, limit?: string) => ({ ...filter, ...(limit ? { limit } : {}) })

export const sessionsSearch = async (query: string, filter: Filter, limit?: string): Promise<{ source: string; total: number; results: Hit[] }> => {
  const config = readConfig()
  if (remote(config)) {
    const done = await ask<{ total: number; results: Hit[] }>(config, "sessions search", [query], options(filter, limit))
    return { source: "control plane", total: done.total, results: done.results }
  }
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const found: Hit[] = []
  for (const e of handed()) {
    if (!matches(e, filter)) continue
    const body = handedBody(e)
    const low = `${e.title}\n${body}`.toLowerCase()
    if (!words.every((w) => low.includes(w))) continue
    const at = body.toLowerCase().indexOf(words[0]!)
    const { file: _file, ...row } = e
    found.push({ ...row, snippet: at >= 0 ? body.slice(Math.max(0, at - 80), at + 200).replace(/\s+/g, " ").trim() : "" })
  }
  return { source: fallback(config), total: found.length, results: found.slice(0, limitOf(limit)) }
}

export const sessionsList = async (filter: Filter, limit?: string): Promise<{ source: string; total: number; sessions: Summary[] }> => {
  const config = readConfig()
  if (remote(config)) {
    const done = await ask<{ total: number; sessions: Summary[] }>(config, "sessions ls", [], options(filter, limit))
    return { source: "control plane", total: done.total, sessions: done.sessions }
  }
  const all = handed()
    .filter((e) => matches(e, filter))
    .map(({ file: _file, ...row }) => row as Summary)
  return { source: fallback(config), total: all.length, sessions: all.slice(0, limitOf(limit)) }
}

export const sessionsShow = async (id: string, opts: { sandbox?: string; harness?: string; maxChars?: string }): Promise<{ source: string; session: Summary & { transcript: string; truncated: boolean } }> => {
  const config = readConfig()
  const maxChars = opts.maxChars === undefined ? undefined : Number(opts.maxChars)
  if (maxChars !== undefined && (!Number.isInteger(maxChars) || maxChars < 1)) throw new GuestError(`--max-chars is a whole number above 0, not ${JSON.stringify(opts.maxChars)}`)
  if (remote(config)) {
    const done = await ask<{ session: Summary & { transcript: string; truncated: boolean } }>(config, "sessions show", [id], { ...(opts.sandbox ? { sandbox: opts.sandbox } : {}), ...(opts.harness ? { harness: opts.harness } : {}), ...(maxChars ? { "max-chars": String(maxChars) } : {}) })
    return { source: "control plane", session: done.session }
  }
  const all = handed().filter((e) => (!opts.sandbox || e.sandbox === opts.sandbox) && (!opts.harness || e.harness === opts.harness))
  const exact = all.filter((e) => e.id === id)
  const found = exact.length ? exact : all.filter((e) => e.id.startsWith(id))
  if (!found.length) throw new GuestError(`no session ${id} in ${fallback(config)}`)
  if (found.length > 1) throw new GuestError(`${id} names ${found.length} sessions: say more of the id, or --sandbox, --harness`)
  const { file: _file, ...row } = found[0]!
  const body = handedBody(found[0]!)
  const cut = maxChars !== undefined && body.length > maxChars
  return { source: fallback(config), session: { ...row, transcript: cut ? body.slice(0, maxChars) : body, truncated: cut } }
}

/** Take what the sbx that woke the sandbox hands it (stdin: { files: { path: text } }), in place of what was there. */
export const sessionsReceive = async (): Promise<number> => {
  const { files } = JSON.parse(await Bun.stdin.text()) as { files?: Record<string, string> }
  const root = handedDir()
  const fresh = `${root}.new`
  rmSync(fresh, { recursive: true, force: true })
  mkdirSync(fresh, { recursive: true, mode: 0o755 })
  let n = 0
  for (const [name, body] of Object.entries(files ?? {})) {
    const file = join(fresh, name)
    if (!file.startsWith(fresh + sep) || name.split("/").some((p) => p === ".." || p === "")) continue
    mkdirSync(dirname(file), { recursive: true, mode: 0o755 })
    writeFileSync(file, body, { mode: 0o644 })
    n++
  }
  rmSync(root, { recursive: true, force: true })
  mkdirSync(dirname(root), { recursive: true })
  renameSync(fresh, root)
  return n
}

// ---------------------------------------------------------------- push

type Known = Record<string, Record<string, string>>
const stateFile = () => join(paths().state, "sessions-sent.json")
const readSent = (): Known => {
  try {
    return JSON.parse(readFileSync(stateFile(), "utf8")) as Known
  } catch {
    return {}
  }
}
const writeSent = (sent: Known) => {
  mkdirSync(dirname(stateFile()), { recursive: true })
  writeFileSync(`${stateFile()}.tmp`, JSON.stringify(sent))
  renameSync(`${stateFile()}.tmp`, stateFile())
}

const git = (workdir: string, ...args: string[]) => {
  if (!workdir || !existsSync(workdir)) return ""
  const ran = spawnSync("git", ["-C", workdir, ...args], { encoding: "utf8", timeout: 5000 })
  return ran.status === 0 ? ran.stdout.trim() : ""
}

interface Exported {
  readonly harness: string
  readonly id: string
  readonly updatedAt: string
  readonly [more: string]: unknown
}

/** What each harness has that is new since `sent`, by running its exporter. */
const exportNew = (part: SessionsPart, sent: Known, warnings: string[]): Exported[] => {
  const out: Exported[] = []
  for (const source of part.sources) {
    const ran = spawnSync("bash", ["-c", source.command], { input: JSON.stringify(sent[source.harness] ?? {}), encoding: "utf8", timeout: EXPORT_TIMEOUT_MS, maxBuffer: 512 * 1024 * 1024 })
    if (ran.status !== 0) {
      warnings.push(`${source.harness}: ${(ran.stderr || ran.stdout || "").trim().split("\n").pop()?.slice(0, 200) || (ran.error ? ran.error.message : `exit ${ran.status}`)}`)
      continue
    }
    for (const line of ran.stdout.split("\n")) {
      if (!line.trim()) continue
      try {
        const got = JSON.parse(line) as Record<string, unknown>
        if (typeof got.id === "string" && got.id && typeof got.transcript === "string" && got.transcript.trim()) out.push({ ...got, harness: source.harness, id: got.id, updatedAt: typeof got.updatedAt === "string" && got.updatedAt ? got.updatedAt : new Date().toISOString() })
      } catch {
        // Not a session: an exporter's stray line.
      }
    }
  }
  return out
}

export const sessionsPush = async (say: (line: string) => void): Promise<{ sent: number; skipped: number; batches: number; warnings: string[] }> => {
  const config = readConfig()
  const part = readPart<SessionsPart>("sessions")
  if (!part) throw new GuestError("this sandbox's profile does not keep sessions ([sessions] enabled = true)")
  const can = reachable(config)
  if (!can.ok) throw new GuestError(`${can.why}; its sessions are stored when it sleeps and wakes instead`)
  const sent = readSent()
  const warnings: string[] = []
  const found = exportNew(part, sent, warnings)
  if (!found.length) return { sent: 0, skipped: 0, batches: 0, warnings }
  const branch = git(config.workdir, "rev-parse", "--abbrev-ref", "HEAD")
  const commit = git(config.workdir, "rev-parse", "HEAD")
  // Batches a request can carry: a few sessions, a few megabytes.
  const batches: Exported[][] = []
  let batch: Exported[] = []
  let chars = 0
  for (const one of found) {
    const size = JSON.stringify(one).length
    if (batch.length && (batch.length >= BATCH_SESSIONS || chars + size > BATCH_CHARS)) {
      batches.push(batch)
      batch = []
      chars = 0
    }
    batch.push(one)
    chars += size
  }
  if (batch.length) batches.push(batch)
  let stored = 0
  let skipped = 0
  for (const each of batches) {
    const done = await ask<{ received: number; stored: Record<string, number>; skipped: Record<string, number>; failed: Record<string, string> }>(
      config,
      "sessions ingest",
      [],
      {},
      JSON.stringify({ repo: config.repo ?? "", branch: branch && branch !== "HEAD" ? branch : (config.branch ?? ""), commit: /^[0-9a-f]{40}$/.test(commit) ? commit : "", sessions: each }),
    )
    for (const [store, why] of Object.entries(done.failed ?? {})) warnings.push(`the ${store} store did not take them: ${why}`)
    stored += Math.max(0, ...Object.values(done.stored ?? {}))
    skipped += Math.max(0, ...Object.values(done.skipped ?? {}))
    // Remembered once the control plane has them: a batch that failed is sent again next time.
    for (const one of each) (sent[one.harness] ??= {})[one.id] = one.updatedAt
    writeSent(sent)
  }
  say(`sessions: sent ${found.length} in ${batches.length} request(s)`)
  return { sent: stored, skipped, batches: batches.length, warnings }
}
