/**
 * Telemetry, inside the sandbox: what it uses of its machine (hardware.ts) and what its agents
 * are doing, by the Program Status Protocol (OSC 7501, psp.ts), sampled every few seconds by the
 * daemon and reported to the control plane (`POST /v1/telemetry/report`, with the sandbox's
 * token). Without a control plane the samples are only written here, for `sbx status`.
 *
 * Agents' status comes two ways:
 *   - Rex: each terminal block's program_status, read with the `rex` CLI; `rex events` wakes the
 *     loop when one changes.
 *   - The daemon's Unix socket (/run/sbx/telemetry/psp.sock): raw OSC 7501 sequences, or one JSON
 *     object a line ({ "osc", "session", "pid", "label", "cwd" } or a record's fields), which is
 *     what `sbx psp` sends. A working or blocked record whose process is gone is dropped.
 *
 * Before a sleep (SIGTERM to the daemon) a last "stopping" sample is sent, without the records
 * that were working or blocked, so a sleeping sandbox is not shown as busy.
 */
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { connect as netConnect } from "node:net"
import { dirname, join } from "node:path"
import { parseArgs } from "node:util"
import { readConfig, readPart, readToken, type GuestConfig } from "./config.ts"
import { HardwareCollector, readText, type Hardware } from "./hardware.ts"
import { extractOsc7501, formatOsc7501, isValidApp, isValidId, PSP_KINDS, PSP_MAX_MSG_BYTES, PSP_MAX_TITLE_BYTES, PSP_STATES, type PspKind, type PspRecord, type PspState } from "./psp.ts"

/** What the telemetry plugin asks of the sandbox's sbx (/run/sbx/guest.d/telemetry.json). */
export interface TelemetryPart {
  readonly intervalSeconds: number
  readonly socket: string
  /** Where the last sample is written (default /run/sbx/telemetry/latest.json). */
  readonly latestFile?: string
  /** The `rex` CLI, and its server's socket ("" : don't wait for one). */
  readonly rexCommand?: string
  readonly rexSocket?: string
  /** Where /proc, /sys and the cgroup are (tests). */
  readonly procRoot?: string
  readonly sysRoot?: string
  readonly cgroupRoot?: string
  readonly diskPath?: string
}

export interface AgentSession {
  readonly source: "rex" | "psp"
  readonly sessionId: string
  readonly recordId: string
  readonly app: string | null
  readonly state: Exclude<PspState, "clear">
  readonly kind: PspKind | null
  readonly progress: number | null
  readonly title: string | null
  readonly msg: string | null
  readonly label: string | null
  readonly pid: number | null
  readonly cwd: string | null
  readonly updatedAt: string
}

export interface TelemetryPayload {
  readonly event: "boot" | "sample" | "stopping"
  readonly reportedAt: string
  readonly hardware: Hardware
  readonly sessions: AgentSession[]
}

const DEFAULT_LATEST = "/run/sbx/telemetry/latest.json"
const DEFAULT_SOCKET = "/run/sbx/telemetry/psp.sock"
const MAX_SESSIONS = 128
const MAX_PAYLOAD_BYTES = 60_000
const QUERY_ANSWER = "\x1b]7501;states=idle,working,done,blocked,error,clear:kinds=permission,question,auth\x1b\\"
const STATE_SET = new Set<string>(PSP_STATES)
const KIND_SET = new Set<string>(PSP_KINDS)

const nowIso = () => new Date().toISOString()
const latestOf = (part: Partial<TelemetryPart> | null) => process.env.SBX_TELEMETRY_LATEST ?? part?.latestFile ?? DEFAULT_LATEST
const posInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v > 0

// ---------------------------------------------------------------- processes

export const isPidAlive = (procRoot: string, pid: number): boolean => {
  const stat = readText(join(procRoot, String(pid), "stat"))
  if (stat === null) return false
  const rest = stat.slice(stat.lastIndexOf(")") + 1).trim().split(/\s+/)
  return !(rest[0] === "Z" || rest[0] === "X")
}

const pidCwd = (procRoot: string, pid: number | null): string | null => {
  if (!pid || pid <= 0) return null
  try {
    return readlinkSync(join(procRoot, String(pid), "cwd"))
  } catch {
    return null
  }
}

// ---------------------------------------------------------------- records from the socket

/** A record sent as JSON fields, held to what OSC 7501 allows; null when it is not one. */
export const normalizeJsonRecord = (obj: Record<string, unknown>): PspRecord | null => {
  const state = obj.state
  if (typeof state !== "string" || !STATE_SET.has(state)) return null
  const rec: { -readonly [K in keyof PspRecord]: PspRecord[K] } = { state: state as PspState }
  const present = (k: string) => k in obj && obj[k] !== null && obj[k] !== undefined
  if (present("id")) {
    const v = String(obj.id)
    if (!isValidId(v)) return null
    rec.id = v
  }
  if (present("kind")) {
    const v = String(obj.kind)
    if (!KIND_SET.has(v) || state !== "blocked") return null
    rec.kind = v as PspKind
  }
  if (present("progress")) {
    const p = obj.progress
    if (typeof p !== "number" || !Number.isInteger(p) || p < 0 || p > 100 || (state !== "working" && state !== "blocked")) return null
    rec.progress = p
  }
  if (present("app")) {
    const v = String(obj.app)
    if (!isValidApp(v)) return null
    rec.app = v
  }
  if (present("title")) {
    const v = String(obj.title)
    if (Buffer.byteLength(v, "utf8") > PSP_MAX_TITLE_BYTES) return null
    rec.title = v
  }
  if (present("msg")) {
    const v = String(obj.msg)
    if (Buffer.byteLength(v, "utf8") > PSP_MAX_MSG_BYTES) return null
    rec.msg = v
  }
  return rec
}

/** The records sent to the daemon's socket, by session and record id. */
export class PspTracker {
  private readonly records = new Map<string, AgentSession>()

  /** Whether anything changed. */
  apply(sessionId: string, rec: PspRecord, pid: number | null = null, cwd: string | null = null, label: string | null = null): boolean {
    if (!STATE_SET.has(rec.state)) return false
    const rid = rec.id ?? ""
    if (rec.state === "clear") {
      let removed = false
      for (const [key, existing] of this.records) {
        if (existing.sessionId !== sessionId) continue
        if (rec.id !== undefined && existing.recordId !== rid && !existing.recordId.startsWith(`${rid}/`)) continue
        if (rec.app !== undefined && existing.app !== rec.app) continue
        this.records.delete(key)
        removed = true
      }
      return removed
    }
    const state = rec.state
    const entry: AgentSession = {
      source: "psp",
      sessionId,
      recordId: rid,
      app: rec.app !== undefined && isValidApp(rec.app) ? rec.app : null,
      state,
      kind: state === "blocked" && rec.kind !== undefined && KIND_SET.has(rec.kind) ? rec.kind : null,
      progress: (state === "working" || state === "blocked") && Number.isInteger(rec.progress) ? rec.progress! : null,
      title: typeof rec.title === "string" ? rec.title : null,
      msg: typeof rec.msg === "string" ? rec.msg : null,
      label,
      pid: posInt(pid) ? pid : null,
      cwd,
      updatedAt: nowIso(),
    }
    const key = JSON.stringify([sessionId, rid])
    const prev = this.records.get(key)
    this.records.set(key, entry)
    if (!prev) return true
    const { updatedAt: _a, ...a } = prev
    const { updatedAt: _b, ...b } = entry
    return JSON.stringify(a) !== JSON.stringify(b)
  }

  /** Drop working and blocked records whose process is gone. */
  pruneDeadPids(procRoot: string): boolean {
    let removed = false
    for (const [key, entry] of this.records) {
      if (entry.state !== "working" && entry.state !== "blocked") continue
      if (!posInt(entry.pid)) continue
      if (!isPidAlive(procRoot, entry.pid)) {
        this.records.delete(key)
        removed = true
      }
    }
    return removed
  }

  snapshot(): AgentSession[] {
    return [...this.records.values()].map((r) => ({ ...r }))
  }
}

/**
 * What one connection to the socket sent. Raw OSC 7501 lines are the connection's own session;
 * a JSON line names its session, process and label. A query (`?`) is answered on the connection.
 */
export const handleSocketText = (text: string, tracker: PspTracker, procRoot: string, peerPid: number | null, answer: (reply: string) => void): boolean => {
  let changed = false
  const cwd = pidCwd(procRoot, peerPid)
  const defaultSession = peerPid ? `pid:${peerPid}` : "local"
  for (const line of text.split(/\r?\n/)) {
    const stripped = line.trim()
    if (!stripped) continue
    if (stripped.startsWith("{")) {
      let obj: unknown = null
      try {
        obj = JSON.parse(stripped)
      } catch {
        obj = null
      }
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        const o = obj as Record<string, unknown>
        const sess = String(o.session || defaultSession).slice(0, 128)
        const label = typeof o.label === "string" && o.label.trim() ? o.label : null
        const recPid = "pid" in o ? (posInt(o.pid) ? (o.pid as number) : null) : peerPid
        const recCwd = typeof o.cwd === "string" && o.cwd.trim() ? o.cwd : cwd
        if (typeof o.osc === "string") {
          for (const parsed of extractOsc7501(o.osc)) {
            if (parsed === "query") answer(QUERY_ANSWER)
            else changed = tracker.apply(sess, parsed, recPid, recCwd, label) || changed
          }
        } else {
          const rec = normalizeJsonRecord(o)
          if (rec) changed = tracker.apply(sess, rec, recPid, recCwd, label) || changed
        }
        continue
      }
    }
    for (const parsed of extractOsc7501(line)) {
      if (parsed === "query") answer(QUERY_ANSWER)
      else changed = tracker.apply(defaultSession, parsed, peerPid, cwd) || changed
    }
  }
  return changed
}

const sbxGid = (): number | null => {
  const groups = readText("/etc/group")
  for (const line of groups?.split("\n") ?? []) {
    const [name, , gid] = line.split(":")
    if (name === "sbx" && gid && /^\d+$/.test(gid)) return Number(gid)
  }
  return null
}

/** Listen on the socket; returns how to stop. */
const listen = (path: string, tracker: PspTracker, procRoot: string, wake: () => void, log: (line: string) => void): (() => void) => {
  mkdirSync(dirname(path), { recursive: true })
  rmSync(path, { force: true })
  interface Conn {
    chunks: string[]
    bytes: number
    done: boolean
    timer?: ReturnType<typeof setTimeout>
  }
  const finish = (socket: { write: (s: string) => number; end: () => void; data: Conn }) => {
    const conn = socket.data
    if (conn.done) return
    conn.done = true
    if (conn.timer) clearTimeout(conn.timer)
    const text = conn.chunks.join("")
    // Peer credentials are not offered here: a raw sequence's process is not known (`sbx psp` sends its own).
    const changed = text ? handleSocketText(text, tracker, procRoot, null, (reply) => void socket.write(reply)) : false
    try {
      socket.end()
    } catch {
      // Gone already.
    }
    if (changed) wake()
  }
  const decoder = new TextDecoder()
  const server = Bun.listen<Conn>({
    unix: path,
    socket: {
      open(socket) {
        socket.data = { chunks: [], bytes: 0, done: false }
        socket.data.timer = setTimeout(() => finish(socket), 1000)
      },
      data(socket, data) {
        const conn = socket.data
        if (conn.done) return
        conn.chunks.push(decoder.decode(data))
        conn.bytes += data.byteLength
        const text = conn.chunks[conn.chunks.length - 1]!
        const ended = /[\n\x07\x9c]|\x1b\\/.test(text) && data.byteLength < 4096
        if (ended || conn.bytes >= 65_536) finish(socket)
      },
      end(socket) {
        finish(socket)
      },
      close(socket) {
        if (socket.data?.timer) clearTimeout(socket.data.timer)
      },
      error(_socket, error) {
        log(`psp socket: ${error.message}`)
      },
    },
  })
  try {
    const gid = sbxGid()
    if (gid !== null) chownSync(path, -1, gid)
  } catch {
    // Not root: the socket stays the daemon's own group.
  }
  try {
    chmodSync(path, 0o660)
  } catch {
    // Left as made.
  }
  return () => {
    server.stop(true)
    rmSync(path, { force: true })
  }
}

// ---------------------------------------------------------------- Rex

const runJson = async (cmd: string[], env: Record<string, string | undefined>, timeoutMs = 3000): Promise<unknown> => {
  try {
    const child = Bun.spawn(cmd, { env, stdout: "pipe", stderr: "ignore", stdin: "ignore" })
    const timer = setTimeout(() => child.kill(), timeoutMs)
    const [out, code] = await Promise.all([new Response(child.stdout).text(), child.exited])
    clearTimeout(timer)
    if (code !== 0 || !out.trim()) return null
    return JSON.parse(out)
  } catch {
    return null
  }
}

const rexRecord = (raw: Record<string, unknown>) => {
  const state = raw.state
  if (typeof state !== "string" || !STATE_SET.has(state) || state === "clear") return null
  const p = raw.progress
  const updated = raw.updated_at ?? raw.updatedAt ?? raw.reported_at
  return {
    recordId: typeof raw.id === "string" && isValidId(raw.id) ? raw.id : "",
    app: typeof raw.app === "string" && isValidApp(raw.app) ? raw.app : null,
    state: state as Exclude<PspState, "clear">,
    kind: state === "blocked" && typeof raw.kind === "string" && KIND_SET.has(raw.kind) ? (raw.kind as PspKind) : null,
    progress: (state === "working" || state === "blocked") && typeof p === "number" && Number.isInteger(p) && p >= 0 && p <= 100 ? p : null,
    title: typeof raw.title === "string" && raw.title.trim() ? raw.title : null,
    msg: typeof raw.msg === "string" && raw.msg.trim() ? raw.msg : null,
    updatedAt: typeof updated === "string" && updated.trim() ? updated : nowIso(),
  }
}

const itemsOf = (raw: unknown, key: string): unknown[] => (raw && typeof raw === "object" && !Array.isArray(raw) ? (((raw as Record<string, unknown>)[key] as unknown[]) ?? []) : Array.isArray(raw) ? raw : [])

/** The status of every Rex block that has one. */
export const collectRexSessions = async (rexCmd: string, rexSock: string | null, procRoot: string): Promise<AgentSession[]> => {
  if (rexSock && !existsSync(rexSock)) return []
  const env: Record<string, string | undefined> = { ...process.env, ...(rexSock ? { REX_SERVER: `unix://${rexSock}` } : {}) }
  const names: string[] = []
  for (const s of itemsOf(await runJson([rexCmd, "session", "ls", "--json"], env), "sessions")) {
    if (typeof s === "string" && s) names.push(s)
    else if (s && typeof s === "object") {
      const o = s as Record<string, unknown>
      const name = o.name || o.session || o.id
      if (typeof name === "string" && name) names.push(name)
    }
  }
  if (!names.length && process.env.SBX_NAME?.trim()) names.push(process.env.SBX_NAME.trim())

  const blocks: Array<[string, string, string | null]> = []
  const seen = new Set<string>()
  const addBlocks = (raw: unknown, session: (b: Record<string, unknown>) => string) => {
    for (const b of itemsOf(raw, "blocks")) {
      if (!b || typeof b !== "object") continue
      const o = b as Record<string, unknown>
      const bid = o.block_id || o.id
      if (typeof bid !== "string" || !bid || seen.has(bid)) continue
      seen.add(bid)
      blocks.push([session(o), bid, typeof o.label === "string" && o.label.trim() ? o.label : null])
    }
  }
  if (names.length) for (const sess of names) addBlocks(await runJson([rexCmd, "block", "ls", "-s", sess, "--json"], env), () => sess)
  else addBlocks(await runJson([rexCmd, "block", "ls", "--json"], env), (o) => String(o.session || process.env.SBX_NAME || "default"))

  const out: AgentSession[] = []
  for (const [sess, bid, label] of blocks) {
    const ps = await runJson([rexCmd, "block", "call", "program_status", "-b", bid], env)
    if (!ps || typeof ps !== "object" || Array.isArray(ps)) continue
    const p = ps as Record<string, unknown>
    const raws: Array<Record<string, unknown>> = Array.isArray(p.records)
      ? (p.records.filter((r) => r && typeof r === "object") as Array<Record<string, unknown>>)
      : p.record && typeof p.record === "object"
        ? [p.record as Record<string, unknown>]
        : typeof p.state === "string"
          ? [p]
          : []
    const records = raws.map(rexRecord).filter((r) => r !== null)
    if (!records.length) continue
    const proc = (await runJson([rexCmd, "block", "call", "process", "-b", bid], env, 2000)) as { child?: { pid?: unknown } } | null
    const pid = proc && posInt(proc.child?.pid) ? (proc.child!.pid as number) : null
    const cwd = pidCwd(procRoot, pid)
    for (const r of records) out.push({ source: "rex", sessionId: `${sess}:${bid}`, label, pid, cwd, ...r })
  }
  return out
}

/** Wake the loop when `rex events` says a block's status changed. */
const watchRex = (rexCmd: string, rexSock: string | null, wake: () => void): (() => void) => {
  let stopped = false
  let child: ReturnType<typeof Bun.spawn> | undefined
  void (async () => {
    while (!stopped) {
      if (rexSock && !existsSync(rexSock)) {
        await Bun.sleep(2000)
        continue
      }
      try {
        child = Bun.spawn([rexCmd, "events", "--json"], { env: { ...process.env, ...(rexSock ? { REX_SERVER: `unix://${rexSock}` } : {}) }, stdout: "pipe", stderr: "ignore", stdin: "ignore" })
        const decoder = new TextDecoder()
        for await (const chunk of child.stdout as ReadableStream<Uint8Array>) {
          if (stopped) break
          if (decoder.decode(chunk, { stream: true }).includes("program_status")) wake()
        }
        await child.exited
      } catch {
        // No rex here, or it went away: tried again.
      }
      child = undefined
      if (!stopped) await Bun.sleep(5000)
    }
  })()
  return () => {
    stopped = true
    child?.kill()
  }
}

// ---------------------------------------------------------------- the loop

/** Two lists into one, the later of the same (source, session, record) winning. */
export const mergeSessions = (rex: ReadonlyArray<AgentSession>, psp: ReadonlyArray<AgentSession>): AgentSession[] => {
  const seen = new Map<string, AgentSession>()
  for (const item of [...rex, ...psp]) seen.set(JSON.stringify([item.source, item.sessionId, item.recordId]), item)
  return [...seen.values()]
}

/** Keep a report under the control plane's limit: the newest records first. */
const bounded = (payload: TelemetryPayload): TelemetryPayload => {
  let sessions = [...payload.sessions].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, MAX_SESSIONS)
  let out = { ...payload, sessions }
  while (sessions.length && Buffer.byteLength(JSON.stringify(out), "utf8") > MAX_PAYLOAD_BYTES) {
    sessions = sessions.slice(0, Math.floor(sessions.length / 2))
    out = { ...payload, sessions }
  }
  return out
}

const writeLatest = (path: string, payload: TelemetryPayload) => {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify(payload)}\n`)
  chmodSync(tmp, 0o644)
  renameSync(tmp, path)
}

/** POST a report; "" when it was taken, else why not. */
export const postReport = async (config: GuestConfig, payload: TelemetryPayload, timeoutMs = 10_000): Promise<string> => {
  const token = readToken()
  if ("why" in token) return token.why
  try {
    const answer = await fetch(`${config.api}/v1/telemetry/report`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token.token}` },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (answer.ok) return ""
    const detail = (await answer.text().catch(() => "")).trim().slice(0, 200)
    return `HTTP ${answer.status}${detail ? `: ${detail}` : ""}`
  } catch (cause) {
    return cause instanceof Error ? cause.message : String(cause)
  }
}

interface Sampler {
  readonly collector: HardwareCollector
  readonly tracker: PspTracker
  readonly rexCmd: string
  readonly rexSock: string | null
  readonly procRoot: string
}

const sampler = (part: Partial<TelemetryPart>): Sampler => ({
  collector: new HardwareCollector({ procRoot: part.procRoot, sysRoot: part.sysRoot, cgroupRoot: part.cgroupRoot, diskPath: part.diskPath }),
  tracker: new PspTracker(),
  rexCmd: part.rexCommand || "rex",
  rexSock: part.rexSocket === undefined ? "/run/rex/server.sock" : part.rexSocket || null,
  procRoot: part.procRoot ?? "/proc",
})

const sample = async (s: Sampler, event: TelemetryPayload["event"]): Promise<TelemetryPayload> => {
  s.tracker.pruneDeadPids(s.procRoot)
  const hardware = await s.collector.collect()
  let sessions = mergeSessions(await collectRexSessions(s.rexCmd, s.rexSock, s.procRoot), s.tracker.snapshot())
  if (event === "stopping") sessions = sessions.filter((one) => one.state !== "working" && one.state !== "blocked")
  return bounded({ event, reportedAt: nowIso(), hardware, sessions })
}

/** A baseline first, so the first sample has rates (CPU, power, network). */
const warm = async (s: Sampler) => {
  await s.collector.collect()
  await Bun.sleep(250)
}

export const startTelemetry = (config: GuestConfig, part: TelemetryPart, log: (line: string) => void): { stop: () => Promise<void> } => {
  const s = sampler(part)
  const interval = Math.max(0.2, Number(part.intervalSeconds) || 15) * 1000
  const latest = latestOf(part)
  const reporting = Boolean(config.api)
  let stopped = false
  let wakeUp: (() => void) | undefined
  let woken = false
  const wake = () => {
    woken = true
    wakeUp?.()
  }
  const waitFor = (ms: number) =>
    new Promise<void>((resolve) => {
      if (woken || stopped) return resolve()
      const timer = setTimeout(done, ms)
      function done() {
        clearTimeout(timer)
        wakeUp = undefined
        resolve()
      }
      wakeUp = done
    })

  let closeSocket: (() => void) | undefined
  try {
    closeSocket = listen(part.socket || DEFAULT_SOCKET, s.tracker, s.procRoot, wake, log)
  } catch (cause) {
    log(`telemetry: could not listen on ${part.socket}: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  const stopRex = watchRex(s.rexCmd, s.rexSock, wake)
  log(`telemetry: every ${interval / 1000}s, ${reporting ? `reporting to ${config.api}` : "kept here only (no control plane)"}`)

  let failing = false
  const report = async (payload: TelemetryPayload, timeoutMs?: number) => {
    try {
      writeLatest(latest, payload)
    } catch (cause) {
      log(`telemetry: could not write ${latest}: ${cause instanceof Error ? cause.message : String(cause)}`)
    }
    if (!reporting) return
    const why = await postReport(config, payload, timeoutMs)
    if (why && !failing) log(`telemetry: could not report to ${config.api}: ${why}`)
    else if (!why && failing) log("telemetry: reporting again")
    failing = Boolean(why)
  }

  const loop = (async () => {
    await warm(s)
    let first = true
    while (!stopped) {
      await report(await sample(s, first ? "boot" : "sample"))
      first = false
      await waitFor(interval)
      if (stopped) break
      if (woken) {
        woken = false
        // A burst of changes is one sample.
        await Bun.sleep(250)
        woken = false
      }
    }
  })()

  return {
    stop: async () => {
      if (stopped) return
      stopped = true
      wakeUp?.()
      await loop.catch(() => {})
      stopRex()
      try {
        await Promise.race([sample(s, "stopping").then((payload) => report(payload, 3000)), Bun.sleep(5000)])
      } finally {
        closeSocket?.()
      }
    },
  }
}

// ---------------------------------------------------------------- sbx status

class UsageError extends Error {}

type Options = Record<string, { type: "string" | "boolean"; short?: string }>
const parse = (argv: ReadonlyArray<string>, options: Options): { values: Record<string, unknown>; positionals: string[] } => {
  try {
    return parseArgs({ args: [...argv], options, allowPositionals: true, strict: true })
  } catch (cause) {
    throw new UsageError(cause instanceof Error ? cause.message : String(cause))
  }
}

const bytes = (n: number | null) => (n === null ? "-" : n < 1024 ** 2 ? `${Math.round(n / 1024)}KiB` : n < 1024 ** 3 ? `${Math.round(n / 1024 ** 2)}MiB` : `${(n / 1024 ** 3).toFixed(1)}GiB`)

/** `sbx status [--json]`: the daemon's last sample if it is fresh, else one taken now (not sent). */
export const statusCommand = async (argv: ReadonlyArray<string>): Promise<number> => {
  let values: Record<string, unknown>
  try {
    values = parse(argv, { json: { type: "boolean" }, help: { type: "boolean", short: "h" } }).values
  } catch (cause) {
    console.error(`sbx: ${(cause as Error).message}`)
    return 2
  }
  if (values.help) {
    console.log("sbx status [--json]\n    this sandbox's hardware use and its agents' status, now (the daemon's last sample, or one taken now)")
    return 0
  }
  const part = readPart<TelemetryPart>("telemetry")
  const latest = latestOf(part)
  const freshMs = Math.max(60_000, (part?.intervalSeconds ?? 15) * 3000)
  let payload: (TelemetryPayload & { live?: boolean }) | null = null
  try {
    if (Date.now() - statSync(latest).mtimeMs < freshMs) payload = JSON.parse(readFileSync(latest, "utf8")) as TelemetryPayload
  } catch {
    payload = null
  }
  if (!payload) {
    const s = sampler(part ?? {})
    await warm(s)
    payload = { ...(await sample(s, "sample")), live: true }
  }
  let sandbox = ""
  try {
    sandbox = readConfig().sandbox
  } catch {
    // Outside a sandbox sbx booted: no name to give.
  }
  if (values.json) {
    console.log(JSON.stringify({ ...(sandbox ? { sandbox } : {}), ...payload }, null, 2))
    return 0
  }
  const hw = payload.hardware
  console.log(`${sandbox || "this sandbox"}  ${payload.event}  ${payload.reportedAt}`)
  console.log(`  cpu:     ${hw.cpuPercent !== null ? `${hw.cpuPercent.toFixed(1)}%` : "-"} of ${hw.cpuCount ?? "-"} cores${hw.loadAvg ? `  load ${hw.loadAvg.join(" ")}` : ""}`)
  console.log(`  memory:  ${bytes(hw.memoryUsedBytes)}/${bytes(hw.memoryTotalBytes)}${hw.memoryPercent !== null ? ` (${hw.memoryPercent.toFixed(1)}%)` : ""}`)
  console.log(`  disk:    ${bytes(hw.diskUsedBytes)}/${bytes(hw.diskTotalBytes)}${hw.diskPercent !== null ? ` (${hw.diskPercent.toFixed(1)}%)` : ""}`)
  console.log(`  power:   ${hw.powerWatts !== null ? `${hw.powerWatts.toFixed(1)}W (${hw.powerSource})` : hw.estimatedPowerWatts !== null ? `~${hw.estimatedPowerWatts.toFixed(1)}W (estimated)` : "-"}`)
  console.log(`  agents:  ${payload.sessions.length || "none"}`)
  for (const one of payload.sessions) console.log(`    [${one.source}] ${(one.app ?? "-").padEnd(12)} ${one.state.padEnd(8)} ${one.sessionId}${one.recordId ? `/${one.recordId}` : ""}${one.msg ? ` — ${one.msg}` : ""}`)
  return 0
}

// ---------------------------------------------------------------- sbx psp

const PSP_HELP = `sbx psp STATE [options]   (or --state STATE)
    say an agent's status (Program Status Protocol, OSC 7501) to the sandbox's daemon, and to the
    terminal when it is one. STATE: ${PSP_STATES.join(", ")}

  --id PATH          a record under the session (a/b/c); clear on a path clears what is under it
  --kind KIND        why it is blocked (with blocked): ${PSP_KINDS.join(", ")}
  --progress N       0..100 (with working or blocked)
  --app NAME         the agent (claude, codex, ...), up to 32 ASCII characters
  --title TEXT       a short summary, up to 192 bytes
  --msg TEXT         what it is doing, up to 2048 bytes
  --session ID       which session this is (default: the calling process, pid:N)
  --label TEXT       a name for people (a pane, a thread)
  --pid N            the process the status belongs to; working/blocked is dropped when it exits (0: none)
  --no-pid           no process: the status stays until it is changed or cleared
  --stdin            send the raw OSC 7501 sequences read from stdin instead
  --tty, --no-tty    write the escape sequence to stdout too (default: when it is a terminal)
  --socket PATH      the daemon's socket (default $SBX_PSP_SOCKET or ${DEFAULT_SOCKET})`

const sendToSocket = (path: string, payload: string): Promise<boolean> =>
  new Promise((resolve) => {
    if (!path || !existsSync(path)) return resolve(false)
    const client = netConnect(path)
    const timer = setTimeout(() => {
      client.destroy()
      resolve(false)
    }, 2000)
    client.on("connect", () => {
      client.end(payload, () => {
        clearTimeout(timer)
        resolve(true)
      })
    })
    client.on("error", () => {
      clearTimeout(timer)
      resolve(false)
    })
  })

export const pspCommand = async (argv: ReadonlyArray<string>): Promise<number> => {
  let values: Record<string, unknown>
  let positionals: string[]
  try {
    const parsed = parse(argv, {
      state: { type: "string" },
      id: { type: "string" },
      kind: { type: "string" },
      progress: { type: "string" },
      app: { type: "string" },
      title: { type: "string" },
      msg: { type: "string" },
      session: { type: "string" },
      label: { type: "string" },
      pid: { type: "string" },
      "no-pid": { type: "boolean" },
      stdin: { type: "boolean" },
      tty: { type: "boolean" },
      "no-tty": { type: "boolean" },
      socket: { type: "string" },
      help: { type: "boolean", short: "h" },
    })
    values = parsed.values
    positionals = parsed.positionals
    if (positionals.length > 1) throw new UsageError(`one state, not ${positionals.join(" ")}`)
    if (positionals[0] && values.state && positionals[0] !== values.state) throw new UsageError("the state is given twice")
  } catch (cause) {
    console.error(`sbx: ${(cause as Error).message} (sbx psp --help)`)
    return 2
  }
  if (values.help) {
    console.log(PSP_HELP)
    return 0
  }
  const str = (k: string) => (typeof values[k] === "string" ? (values[k] as string) : undefined)
  const socket = str("socket") ?? process.env.SBX_PSP_SOCKET ?? readPart<TelemetryPart>("telemetry")?.socket ?? DEFAULT_SOCKET

  let pid: number | null
  const pidRaw = str("pid")
  if (pidRaw !== undefined && !/^-?\d+$/.test(pidRaw)) {
    console.error(`sbx: --pid is a number, not ${JSON.stringify(pidRaw)}`)
    return 2
  }
  if (values["no-pid"] || (pidRaw !== undefined && Number(pidRaw) <= 0)) pid = null
  else if (pidRaw !== undefined) pid = Number(pidRaw)
  else pid = process.ppid > 1 ? process.ppid : null
  const session = str("session") ?? (pid !== null ? `pid:${pid}` : "local")
  const wire = (osc: string) => `${JSON.stringify({ osc, session, pid, ...(str("label") ? { label: str("label") } : {}) })}\n`
  const toTty = values.tty === true || (process.stdout.isTTY === true && values["no-tty"] !== true)

  if (values.stdin) {
    const raw = await new Response(Bun.stdin.stream()).text()
    if (!raw) return 0
    await sendToSocket(socket, wire(raw))
    if (toTty) process.stdout.write(raw)
    return 0
  }

  const state = str("state") ?? positionals[0]
  if (!state) {
    console.error("sbx: say the state: sbx psp working (or --stdin); sbx psp --help")
    return 2
  }
  let seq: string
  try {
    if (!STATE_SET.has(state)) throw new Error(`no state ${JSON.stringify(state)}: one of ${PSP_STATES.join(", ")}`)
    const kind = str("kind")
    if (kind !== undefined && !KIND_SET.has(kind)) throw new Error(`no kind ${JSON.stringify(kind)}: one of ${PSP_KINDS.join(", ")}`)
    const progressRaw = str("progress")
    if (progressRaw !== undefined && !/^-?\d+$/.test(progressRaw)) throw new Error(`--progress is a number, not ${JSON.stringify(progressRaw)}`)
    seq = formatOsc7501({
      state: state as PspState,
      ...(str("id") !== undefined ? { id: str("id")! } : {}),
      ...(kind !== undefined ? { kind: kind as PspKind } : {}),
      ...(progressRaw !== undefined ? { progress: Number(progressRaw) } : {}),
      ...(str("app") !== undefined ? { app: str("app")! } : {}),
      ...(str("title") !== undefined ? { title: str("title")! } : {}),
      ...(str("msg") !== undefined ? { msg: str("msg")! } : {}),
    })
  } catch (cause) {
    console.error(`sbx: ${(cause as Error).message.replace(/^OSC 7501 /, "")}`)
    return 2
  }
  await sendToSocket(socket, wire(seq))
  if (toTty) process.stdout.write(seq)
  return 0
}

