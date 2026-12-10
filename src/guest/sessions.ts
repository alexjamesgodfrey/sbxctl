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

export const FILTERS = ["repo", "person", "sandbox", "harness", "branch", "since", "until"] as const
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
const part = (value: string) => value.replace(/[^A-Za-z0-9._@:+-]/g, "_").replace(/^\.+/, "_") || "_"
const normalizeRepo = (raw: string): string => {
  const trimmed = raw.trim()
  if (!trimmed) return "_none/_none"
  if (/^[A-Za-z0-9._@:+-]+\/[A-Za-z0-9._@:+-]+$/.test(trimmed)) return trimmed
  const found = /^(?:[a-z+]+:\/\/)?(?:[^@/]+@)?([^/:]+)[/:](.+?)(?:\.git)?\/*$/i.exec(trimmed)
  if (!found) return "_none/_none"
  const names = found[2]!.split("/").filter(Boolean)
  if (names.length < 2) return "_none/_none"
  const name = names.pop()!
  const owner = (found[1]!.toLowerCase() === "github.com" ? "" : `${found[1]}_`) + names.join("_")
  return `${part(owner)}/${part(name)}`
}
const parseTime = (raw: string, field: string, allowRelative: boolean): number => {
  if (allowRelative) {
    const rel = /^(\d+)([smhd])$/i.exec(raw.trim())
    if (rel) {
      const mult = { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[rel[2]!.toLowerCase() as "s"]
      return Date.now() - Number(rel[1]) * mult
    }
  }
  const ms = Date.parse(raw)
  if (!Number.isFinite(ms)) {
    throw new GuestError(`--${field} is ${allowRelative ? "an ISO time or a span (30m, 2h, 7d)" : "an ISO time"}, not ${JSON.stringify(raw)}`)
  }
  return ms
}
const matches = (
  e: Summary,
  filter: { repo?: string; person?: string; sandbox?: string; harness?: string; branch?: string; sinceMs?: number; untilMs?: number },
) =>
  (!filter.repo || e.repo === filter.repo) &&
  (!filter.person || e.person === filter.person) &&
  (!filter.sandbox || e.sandbox === filter.sandbox) &&
  (!filter.harness || e.harness.toLowerCase() === filter.harness) &&
  (!filter.branch || e.branch === filter.branch) &&
  (filter.sinceMs === undefined || Date.parse(e.updatedAt) >= filter.sinceMs) &&
  (filter.untilMs === undefined || Date.parse(e.updatedAt) <= filter.untilMs)
const intOpt = (raw: string | undefined, flag: string, min: number, max: number, fallbackVal?: number): number => {
  if (raw === undefined) {
    if (fallbackVal !== undefined) return fallbackVal
    throw new GuestError(`--${flag} is missing`)
  }
  const n = Number(raw)
  if (!raw.trim() || !Number.isInteger(n) || n < min || n > max) {
    throw new GuestError(`--${flag} is a whole number from ${min} to ${max}, not ${JSON.stringify(raw)}`)
  }
  return n
}
const limitOf = (raw?: string) => intOpt(raw, "limit", 1, 100, 20)
const offsetOf = (raw?: string, max = 10_000) => intOpt(raw, "offset", 0, max, 0)
const maxCharsOf = (raw?: string) => (raw === undefined ? undefined : intOpt(raw, "max-chars", 1, 2_000_000))
const handedFilterOf = (filter: Filter) => ({
  ...(filter.repo ? { repo: normalizeRepo(filter.repo) } : {}),
  ...(filter.person ? { person: filter.person } : {}),
  ...(filter.sandbox ? { sandbox: filter.sandbox } : {}),
  ...(filter.harness ? { harness: filter.harness.toLowerCase() } : {}),
  ...(filter.branch ? { branch: filter.branch } : {}),
  ...(filter.since ? { sinceMs: parseTime(filter.since, "since", true) } : {}),
  ...(filter.until ? { untilMs: parseTime(filter.until, "until", false) } : {}),
})

// ---------------------------------------------------------------- search, ls, show

const options = (filter: Filter, limit?: string, offset?: string) => ({
  ...filter,
  ...(limit !== undefined ? { limit } : {}),
  ...(offset !== undefined ? { offset } : {}),
})

export const sessionsSearch = async (query: string, filter: Filter, limit?: string, offset?: string): Promise<{ source: string; total: number; results: Hit[] }> => {
  const cleanQuery = query.trim()
  if (!cleanQuery) throw new GuestError("say what to look for: sbx sessions search QUERY")
  const lim = limitOf(limit)
  const off = offsetOf(offset, 10_000)
  const config = readConfig()
  if (remote(config)) {
    const done = await ask<{ total: number; results: Hit[] }>(config, "sessions search", [cleanQuery], options(filter, limit, offset))
    return { source: "control plane", total: done.total, results: done.results }
  }
  const checked = handedFilterOf(filter)
  const words = cleanQuery.toLowerCase().split(/\s+/).filter(Boolean)
  const found: Hit[] = []
  for (const e of handed()) {
    if (!matches(e, checked)) continue
    const body = handedBody(e)
    const low = `${e.title}\n${body}`.toLowerCase()
    if (!words.every((w) => low.includes(w))) continue
    const at = body.toLowerCase().indexOf(words[0]!)
    const { file: _file, ...row } = e
    found.push({ ...row, snippet: at >= 0 ? body.slice(Math.max(0, at - 80), at + 200).replace(/\s+/g, " ").trim() : "" })
  }
  return { source: fallback(config), total: found.length, results: found.slice(off, off + lim) }
}

export const sessionsList = async (filter: Filter, limit?: string, offset?: string): Promise<{ source: string; total: number; sessions: Summary[] }> => {
  const lim = limitOf(limit)
  const off = offsetOf(offset, 10_000)
  const config = readConfig()
  if (remote(config)) {
    const done = await ask<{ total: number; sessions: Summary[] }>(config, "sessions ls", [], options(filter, limit, offset))
    return { source: "control plane", total: done.total, sessions: done.sessions }
  }
  const checked = handedFilterOf(filter)
  const all = handed()
    .filter((e) => matches(e, checked))
    .map(({ file: _file, ...row }) => row as Summary)
  return { source: fallback(config), total: all.length, sessions: all.slice(off, off + lim) }
}

const sliceTranscript = (body: string, maxChars?: number, offset?: number) => {
  const start = offset !== undefined && offset > 0 ? Math.min(offset, body.length) : 0
  const cap = maxChars !== undefined ? maxChars : body.length - start
  const transcript = body.slice(start, start + cap)
  return { transcript, truncated: start + transcript.length < body.length, chars: body.length }
}

export const sessionsShow = async (
  id: string,
  opts: { sandbox?: string; harness?: string; maxChars?: string; offset?: string },
): Promise<{ source: string; session: Summary & { transcript: string; truncated: boolean } }> => {
  const cleanId = id.trim()
  if (!cleanId) throw new GuestError("say which session: sbx sessions show ID (sbx sessions ls lists them)")
  const maxChars = maxCharsOf(opts.maxChars)
  const offset = opts.offset !== undefined ? offsetOf(opts.offset, 2_000_000) : undefined
  const config = readConfig()
  if (remote(config)) {
    const done = await ask<{ session: Summary & { transcript: string; truncated: boolean } }>(config, "sessions show", [cleanId], {
      ...(opts.sandbox ? { sandbox: opts.sandbox } : {}),
      ...(opts.harness ? { harness: opts.harness } : {}),
      ...(maxChars !== undefined ? { "max-chars": String(maxChars) } : {}),
      ...(offset !== undefined ? { offset: String(offset) } : {}),
    })
    return { source: "control plane", session: done.session }
  }
  const harness = opts.harness?.toLowerCase()
  const all = handed().filter((e) => (!opts.sandbox || e.sandbox === opts.sandbox) && (!harness || e.harness.toLowerCase() === harness))
  const exact = all.filter((e) => e.id === cleanId)
  const found = exact.length ? exact : all.filter((e) => e.id.startsWith(cleanId))
  if (!found.length) throw new GuestError(`no session ${cleanId} in ${fallback(config)}`)
  if (found.length > 1) throw new GuestError(`${cleanId} names ${found.length} sessions: say more of the id, or --sandbox, --harness`)
  const { file: _file, ...row } = found[0]!
  const body = handedBody(found[0]!)
  const sliced = sliceTranscript(body, maxChars, offset)
  return { source: fallback(config), session: { ...row, ...sliced } }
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
    const failedStores = Object.entries(done.failed ?? {})
    for (const [store, why] of failedStores) warnings.push(`the ${store} store did not take them: ${why}`)
    stored += Math.max(0, ...Object.values(done.stored ?? {}))
    skipped += Math.max(0, ...Object.values(done.skipped ?? {}))
    // Remembered only once every configured store took (or already held) the batch, so partial failures are retried.
    if (!failedStores.length) {
      for (const one of each) (sent[one.harness] ??= {})[one.id] = one.updatedAt
      writeSent(sent)
    }
  }
  say(`sessions: sent ${found.length} in ${batches.length} request(s)`)
  return { sent: stored, skipped, batches: batches.length, warnings }
}
