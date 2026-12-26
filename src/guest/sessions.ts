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
 * What was sent is remembered here (in the snapshot), so a push sends only what changed, and of a
 * session that only grew, only what was added, to a control plane that says it takes that. The
 * control plane checks the hash of the whole before it stores it. At anything unexpected the session
 * is sent whole, as an older sbx does, in the same push and in every one after it. The sbx that puts
 * the sandbox to sleep reads the stores themselves, so what a push missed is caught then.
 */
import { spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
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

/** The sessions of one request, whole: a session longer than this goes alone. It bounds what is held in memory too. */
const BATCH_CHARS = 3_000_000
const BATCH_SESSIONS = 25
/** How long an exporter may say nothing, and how long it may take to end once it has said everything. The variable is for tests. */
const EXPORT_TIMEOUT_MS = Number(process.env.SBX_SESSIONS_EXPORT_TIMEOUT_MS) || 180_000
/** Longer than any session an exporter prints: a line that does not end is not kept in memory. */
const MAX_LINE_BYTES = 128 * 1024 * 1024
/** What the stores keep of a transcript (MAX_TRANSCRIPT_CHARS in sessions/stores.ts). */
const MAX_TRANSCRIPT_CHARS = 2_000_000
/** A session that was not taken is tried again after 5 minutes, then 10, 20, ... up to this. */
const RETRY_MS = 5 * 60_000
const MAX_RETRY_MS = 6 * 60 * 60_000
/** Up to this while no other session was taken: then it may be the store that is down, not the session. */
const MAX_UNSURE_MS = 20 * 60_000
const retryAfter = ({ times, sure }: { readonly times: number; readonly sure?: boolean }) => Math.min(RETRY_MS * 2 ** (times - 1), sure ? MAX_RETRY_MS : MAX_UNSURE_MS)
/** This many refused one after the other: it is not the sessions, so the rest waits for the next push. */
const REFUSED_IN_A_ROW = 3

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
/** One part of a session as the control plane took it: how long it was, and its hash. */
interface Part {
  readonly chars: number
  readonly sha256: string
}
/** What a push remembers of a session besides when it changed (sessions-sent.json, which an older sbx reads too). */
interface Memory {
  /** What a control plane that takes only what was added has of it. Without this it is sent whole. */
  readonly took?: { readonly transcript: Part; readonly native?: Part }
  /** Sending only what was added went wrong once: it is sent whole from then on. */
  readonly whole?: boolean
  /** It was not taken: how often it was refused, and when to try again. `sure`: a push that refused it took others, so it is the session. */
  readonly failed?: { readonly times: number; readonly until: number; readonly sure?: boolean }
  /** It was said that it is longer than what is kept. */
  readonly cut?: boolean
}
type Memories = Record<string, Record<string, Memory>>
const readState = <A extends object>(name: string): A => {
  try {
    const got = JSON.parse(readFileSync(join(paths().state, name), "utf8")) as A | null
    return got && typeof got === "object" ? got : ({} as A)
  } catch {
    return {} as A
  }
}
const writeState = (name: string, value: object) => {
  const file = join(paths().state, name)
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(`${file}.tmp`, JSON.stringify(value))
  renameSync(`${file}.tmp`, file)
}
const SENT = "sessions-sent.json"
const MEMORY = "sessions-memory.json"

const git = (workdir: string, ...args: string[]) => {
  if (!workdir || !existsSync(workdir)) return ""
  const ran = spawnSync("git", ["-C", workdir, ...args], { encoding: "utf8", timeout: 5000 })
  return ran.status === 0 ? ran.stdout.trim() : ""
}

interface Exported {
  readonly harness: string
  readonly id: string
  readonly updatedAt: string
  readonly transcript: string
  readonly native?: string
  /** The exporter left out the end of the harness's own record, which is longer than it prints. */
  readonly nativeCut?: boolean
  readonly [more: string]: unknown
}

/** The lines a command prints, as they come: it waits while they are sent, so they are never all in memory. */
async function* linesOf(command: string, input: string): AsyncGenerator<string> {
  // A process group of its own, so that what it started is ended with it.
  const child = spawn("bash", ["-c", command], { stdio: ["pipe", "pipe", "pipe"], detached: true })
  let over = false
  // Its exit, not `close`: a process it left behind may hold its stderr open for as long as it likes.
  const ended = new Promise<string>((resolve) => {
    child.on("error", (cause) => ((over = true), resolve(cause.message)))
    child.on("exit", (code, signal) => ((over = true), resolve(code === 0 ? "" : `exit ${code ?? signal}`)))
  })
  const closed = new Promise<void>((resolve) => child.on("close", () => resolve()))
  const kill = () => {
    try {
      if (child.pid) process.kill(-child.pid, "SIGKILL")
    } catch {
      // Nothing of it is left.
    }
  }
  let said = ""
  child.stderr.on("data", (chunk: Buffer) => (said = (said + chunk.toString()).slice(-4000)))
  child.stdin.on("error", () => {})
  child.stdin.end(input)
  const chunks = child.stdout[Symbol.asyncIterator]() as AsyncIterator<Buffer>
  /** What it is waited for, or, when that takes too long, its end and `why`. */
  const within = async <A>(what: Promise<A>, why: string): Promise<A> => {
    let timer: ReturnType<typeof setTimeout> | undefined
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        kill()
        reject(new Error(`it ${why}`))
      }, EXPORT_TIMEOUT_MS)
    })
    try {
      return await Promise.race([what, late])
    } finally {
      clearTimeout(timer)
    }
  }
  const seconds = EXPORT_TIMEOUT_MS / 1000
  const next = () => within(chunks.next(), `said nothing for ${seconds}s`)
  try {
    let held: Buffer[] = []
    let size = 0
    for (let got = await next(); !got.done; got = await next()) {
      let rest = got.value
      for (let at = rest.indexOf(10); at >= 0; at = rest.indexOf(10)) {
        held.push(rest.subarray(0, at))
        const line = Buffer.concat(held).toString("utf8")
        held = []
        size = 0
        rest = rest.subarray(at + 1)
        yield line
      }
      held.push(rest)
      size += rest.length
      if (size > MAX_LINE_BYTES) throw new Error(`it printed a line of more than ${MAX_LINE_BYTES} bytes`)
    }
    if (size) yield Buffer.concat(held).toString("utf8")
    const why = await within(ended, `did not end ${seconds}s after it had said everything`)
    // Why it failed may still be on its way: a moment for it.
    if (why) await Promise.race([closed, Bun.sleep(500)])
    if (why) throw new Error(said.trim().split("\n").pop()?.slice(0, 200) || why)
  } finally {
    // What one that ended by itself left running is not ours to end.
    if (!over) kill()
    child.stdout.destroy()
    child.stderr.destroy()
  }
}

/** What each harness has that is new since `sent`, by running its exporter. */
async function* exportNew(part: SessionsPart, sent: Known, warnings: string[]): AsyncGenerator<Exported> {
  for (const source of part.sources) {
    const lines = linesOf(source.command, JSON.stringify(sent[source.harness] ?? {}))
    try {
      for (;;) {
        // Only the exporter's own failure is caught here, not one of what is done with a session.
        let next: IteratorResult<string>
        try {
          next = await lines.next()
        } catch (cause) {
          warnings.push(`${source.harness}: ${cause instanceof Error ? cause.message : String(cause)}`)
          break
        }
        if (next.done) break
        let got: Record<string, unknown>
        try {
          got = JSON.parse(next.value) as Record<string, unknown>
        } catch {
          continue // Not a session: an exporter's stray line.
        }
        if (typeof got?.id !== "string" || !got.id || typeof got.transcript !== "string" || !got.transcript.trim()) continue
        const { native, ...rest } = got
        yield { ...rest, ...(typeof native === "string" && native ? { native } : {}), harness: source.harness, id: got.id, transcript: got.transcript, updatedAt: typeof got.updatedAt === "string" && got.updatedAt ? got.updatedAt : new Date().toISOString() }
      }
    } finally {
      await lines.return(undefined)
    }
  }
}

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex")
const partOf = (text: string): Part => ({ chars: text.length, sha256: sha256(text) })
/** What was added to a part since it was taken, or null when it did not only grow (a session made shorter, or written again). */
const addedTo = (took: Part, text: string) =>
  text.length >= took.chars && sha256(text.slice(0, took.chars)) === took.sha256 ? { from: took.chars, text: text.slice(took.chars), sha256: sha256(text) } : null

interface Answer {
  readonly stored?: Record<string, number>
  readonly skipped?: Record<string, number>
  readonly failed?: Record<string, string>
  readonly received?: number
  /** This control plane takes only what was added to a session. An older one does not say it. */
  readonly added?: boolean
  /** Those it did not take, since it has not the start of them: it wants them whole. */
  readonly whole?: ReadonlyArray<{ readonly harness: string; readonly id: string }>
}

export interface Pushed {
  readonly sent: number
  readonly skipped: number
  readonly batches: number
  /** What went wrong: a harness that could not be read, a session that was not taken. */
  readonly warnings: string[]
  /** Sessions longer than what is kept: the end of them is not stored. */
  readonly cut: ReadonlyArray<{ readonly harness: string; readonly id: string }>
}

/** `retry`: also what was not taken a moment ago, and would wait for its next try (a person or an agent asks). */
export const sessionsPush = async (say: (line: string) => void, options: { readonly retry?: boolean } = {}): Promise<Pushed> => {
  const config = readConfig()
  const part = readPart<SessionsPart>("sessions")
  if (!part) throw new GuestError("this sandbox's profile does not keep sessions ([sessions] enabled = true)")
  const can = reachable(config)
  if (!can.ok) throw new GuestError(`${can.why}; its sessions are stored when it sleeps and wakes instead`)
  const sent = readState<Known>(SENT)
  const memory = readState<Memories>(MEMORY)
  const warnings: string[] = []
  const cut: Array<{ harness: string; id: string }> = []
  let stored = 0
  let skipped = 0
  let requests = 0
  let taken = 0
  let refusedInARow = 0
  const refusedNow = new Set<string>()

  const recall = (one: Exported): Memory => memory[one.harness]?.[one.id] ?? {}
  const remember = (one: Exported, what: Memory) => ((memory[one.harness] ??= {})[one.id] = what)
  const save = () => {
    writeState(MEMORY, memory)
    writeState(SENT, sent)
  }
  /** `added`: by a control plane that takes only what is added to it from here on. */
  const took = (one: Exported, added: boolean) => {
    const { cut, whole } = recall(one)
    remember(one, { ...(cut ? { cut } : {}), ...(whole ? { whole } : added ? { took: { transcript: partOf(one.transcript), ...(one.native ? { native: partOf(one.native) } : {}) } } : {}) })
    ;(sent[one.harness] ??= {})[one.id] = one.updatedAt
  }
  /** Tried again later: a refused one ever later, any other after the next push, so that those behind it get their turn. */
  const notTaken = (batch: ReadonlyArray<Exported>, refused: boolean) => {
    for (const one of batch) {
      const before = recall(one).failed
      const failed = { times: (before?.times ?? 0) + (refused ? 1 : 0), ...(before?.sure || (refused && taken) ? { sure: true } : {}) }
      if (refused) refusedNow.add(`${one.harness}/${one.id}`)
      // A minute less, so that the push that comes after that long is not just too early.
      // What the control plane has of it now is not known (the answer may be what was lost): whole, the next time.
      const { took: _took, ...rest } = recall(one)
      remember(one, { ...rest, failed: { ...failed, until: Date.now() + (refused ? retryAfter(failed) : 2 * RETRY_MS) - 60_000 } })
    }
    save()
  }
  /** Something was taken, so the stores work: what was refused beside it is refused for what it is, and what only waits for them to work again waits no longer. */
  const storesWork = () => {
    for (const [harness, sessions] of Object.entries(memory)) {
      for (const [id, { failed, ...rest }] of Object.entries(sessions)) {
        if (!failed || failed.sure) continue
        sessions[id] = refusedNow.has(`${harness}/${id}`) ? { ...rest, failed: { ...failed, sure: true } } : rest
      }
    }
    save()
  }

  let head: { branch: string; commit: string } | undefined
  const where = () => (head ??= { branch: git(config.workdir, "rev-parse", "--abbrev-ref", "HEAD"), commit: git(config.workdir, "rev-parse", "HEAD") })
  /** What goes over the wire in place of a session of which only the end is new, or null: all of it. */
  const endOf = (one: Exported): object | null => {
    const { took, whole } = recall(one)
    if (whole || !took || Boolean(took.native) !== Boolean(one.native)) return null
    const text = addedTo(took.transcript, one.transcript)
    const record = took.native && one.native ? addedTo(took.native, one.native) : undefined
    if (!text || record === null) return null
    const { transcript: _t, native: _n, ...rest } = one
    return { ...rest, added: { transcript: text, ...(record ? { native: record } : {}) } }
  }
  /** Only what was added to these was sent, and it did not go as it should: whole, now and from now on. */
  const sendWhole = async (batch: ReadonlyArray<Exported>) => {
    for (const one of batch) remember(one, { ...recall(one), whole: true })
    save()
    await send(batch)
  }
  const send = async (batch: ReadonlyArray<Exported>): Promise<void> => {
    const { branch, commit } = where()
    const ends = batch.map(endOf)
    const shortened = batch.filter((_, i) => ends[i])
    const body = JSON.stringify({ repo: config.repo ?? "", branch: branch && branch !== "HEAD" ? branch : (config.branch ?? ""), commit: /^[0-9a-f]{40}$/.test(commit) ? commit : "", sessions: batch.map((one, i) => ends[i] ?? one) })
    requests++
    let done: Answer = {}
    let why: string[] = []
    try {
      // A minute, and more for what takes longer to send: 100 KB a second.
      done = await ask<Answer>(config, "sessions ingest", [], {}, body, 60_000 + body.length / 100)
      why = Object.entries(done.failed ?? {}).map(([store, reason]) => `the ${store} store did not take them: ${reason}`)
    } catch (cause) {
      const status = cause instanceof GuestError ? cause.status : undefined
      // Refused for what is in it (too large, a session no store takes). Anything else (it is down,
      // this sandbox may not) is the same for every session: the rest waits for the next push.
      if (status !== 200 && status !== 400 && status !== 413 && status !== 422) {
        if (status !== 401 && status !== 403 && status !== 404) notTaken(batch, false)
        throw cause
      }
      why = [(cause as Error).message]
    }
    if (why.length) {
      // Remembered only once every configured store took it. One bad session does not hold up the others: each by itself.
      if (batch.length > 1) {
        for (const one of batch) await send([one])
        return
      }
      if (shortened.length) return sendWhole(batch)
      const one = batch[0]!
      notTaken(batch, true)
      const failed = recall(one).failed!
      for (const reason of why) warnings.push(`${one.harness} ${one.id}: ${reason} (tried again in ${retryAfter(failed) / 60_000} minutes)`)
      // One that was refused before says nothing about the others.
      if (failed.times === 1 && ++refusedInARow >= REFUSED_IN_A_ROW) throw new GuestError(`${warnings.join("; ")}; the rest waits for the next push`)
      return
    }
    refusedInARow = 0
    stored += Math.max(0, ...Object.values(done.stored ?? {}))
    skipped += Math.max(0, ...Object.values(done.skipped ?? {}))
    // Every session is accounted for: stored, or asked for whole. If not (an older control plane passes
    // over what it does not know), none of those that were sent short counts as taken.
    const wanted = Array.isArray(done.whole) ? done.whole.map((one) => `${one?.harness}/${one?.id}`) : []
    const sure = done.added === true && done.received === batch.length - wanted.length
    const again = shortened.filter((one) => !sure || wanted.includes(`${one.harness}/${one.id}`))
    const kept = batch.filter((one) => !again.includes(one))
    for (const one of kept) took(one, sure)
    taken += kept.length
    save()
    if (again.length) await sendWhole(again)
  }

  let batch: Exported[] = []
  let chars = 0
  let waiting = 0
  const flush = async () => {
    const now = batch
    batch = []
    chars = 0
    if (now.length) await send(now)
  }
  try {
    for await (const got of exportNew(part, sent, warnings)) {
      const known = recall(got)
      if (got.nativeCut || got.transcript.length > MAX_TRANSCRIPT_CHARS) {
        cut.push({ harness: got.harness, id: got.id })
        if (!known.cut) {
          say(`sessions: ${got.harness} ${got.id} is longer than what is kept of a session: the end of it is not stored`)
          remember(got, { ...known, cut: true })
        }
      }
      if (!options.retry && known.failed && Date.now() < known.failed.until) {
        waiting++
        continue
      }
      // Cut here as the stores do, so that what is never kept is not sent.
      const { nativeCut: _cut, ...all } = got
      const session: Exported = { ...all, transcript: got.transcript.slice(0, MAX_TRANSCRIPT_CHARS) }
      const size = session.transcript.length + (session.native?.length ?? 0)
      if (batch.length && (batch.length >= BATCH_SESSIONS || chars + size > BATCH_CHARS)) await flush()
      batch.push(session)
      chars += size
    }
    await flush()
  } finally {
    if (taken) storesWork()
  }
  if (requests) say(`sessions: sent ${taken} in ${requests} request(s)${waiting ? `; ${waiting} not taken before wait(s) for the next try` : ""}`)
  return { sent: stored, skipped, batches: requests, warnings, cut }
}
