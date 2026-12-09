/**
 * Program Status Protocol (OSC 7501): parser, validator, formatter, and summary helpers.
 *
 * Wire format:
 *   ESC ] 7501 ; key=value : key=value ... (BEL | ESC \)
 *   or C1 0x9D 7501 ; ... 0x9C
 *
 * Keys:
 *   state     required: idle | working | done | blocked | error | clear
 *   id        optional slash-delimited path (max 8 segments, max 128 bytes)
 *   kind      optional on blocked only: permission | question | auth
 *   progress  optional on working or blocked only: integer 0..100
 *   app       optional printable ASCII (max 32 bytes)
 *   title     optional standard base64 UTF-8 (decoded max 192 bytes)
 *   msg       optional standard base64 UTF-8 (decoded max 2048 bytes)
 */

export const PSP_STATES = ["idle", "working", "done", "blocked", "error", "clear"] as const
export type PspState = (typeof PSP_STATES)[number]

export const PSP_KINDS = ["permission", "question", "auth"] as const
export type PspKind = (typeof PSP_KINDS)[number]

export const PSP_MAX_SEQUENCE_BYTES = 4096
export const PSP_MAX_ID_BYTES = 128
export const PSP_MAX_ID_SEGMENTS = 8
export const PSP_MAX_APP_BYTES = 32
export const PSP_MAX_TITLE_BYTES = 192
export const PSP_MAX_MSG_BYTES = 2048

const STATE_SET = new Set<string>(PSP_STATES)
const KIND_SET = new Set<string>(PSP_KINDS)
const PRINTABLE_ASCII_RE = /^[\x20-\x7e]+$/
const NON_SPACE_ASCII_RE = /^[\x21-\x7e]+$/
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/
const utf8Fatal = new TextDecoder("utf-8", { fatal: true })

export interface PspRecord {
  readonly state: PspState
  readonly id?: string
  readonly kind?: PspKind
  readonly progress?: number
  readonly app?: string
  readonly title?: string
  readonly msg?: string
}

export interface AgentSessionStatus {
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

export interface AgentStatusSummary {
  readonly active: boolean
  readonly state: Exclude<PspState, "clear"> | "none"
  readonly total: number
  readonly working: number
  readonly blocked: number
  readonly idle: number
  readonly done: number
  readonly error: number
  readonly apps: ReadonlyArray<string>
}

export const isValidId = (value: string): boolean => {
  if (!value || Buffer.byteLength(value, "utf8") > PSP_MAX_ID_BYTES) return false
  const segments = value.split("/")
  if (segments.length > PSP_MAX_ID_SEGMENTS) return false
  return segments.every((seg) => seg.length > 0 && NON_SPACE_ASCII_RE.test(seg) && seg !== "." && seg !== "..")
}

export const isValidApp = (value: string): boolean =>
  value.length > 0 && Buffer.byteLength(value, "utf8") <= PSP_MAX_APP_BYTES && PRINTABLE_ASCII_RE.test(value)

const decodeBase64Utf8 = (value: string, maxBytes: number): string | null => {
  if (value === "") return ""
  if (value.length % 4 !== 0 || !BASE64_RE.test(value)) return null
  const buf = Buffer.from(value, "base64")
  if (buf.toString("base64") !== value) return null
  if (buf.byteLength > maxBytes) return null
  try {
    return utf8Fatal.decode(buf)
  } catch {
    return null
  }
}

const stripOsc7501Envelope = (sequence: string): string | null => {
  if (Buffer.byteLength(sequence, "utf8") > PSP_MAX_SEQUENCE_BYTES) return null
  let body: string
  if (sequence.startsWith("\x1b]7501;")) body = sequence.slice("\x1b]7501;".length)
  else if (sequence.startsWith("\x9d7501;")) body = sequence.slice("\x9d7501;".length)
  else return null

  if (body.endsWith("\x07")) body = body.slice(0, -1)
  else if (body.endsWith("\x1b\\")) body = body.slice(0, -2)
  else if (body.endsWith("\x9c")) body = body.slice(0, -1)
  else return null

  // Reject embedded control characters (including stray ESC/BEL/C1 inside payload).
  for (let i = 0; i < body.length; i++) {
    const code = body.charCodeAt(i)
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) return null
  }
  return body
}

/** Parse a single OSC 7501 escape sequence. Returns `"query"` for `?`, or `null` if invalid/dropped. */
export const parseOsc7501 = (sequence: string): PspRecord | "query" | null => {
  const payload = stripOsc7501Envelope(sequence)
  if (payload === null || payload === "") return null
  if (payload === "?") return "query"

  let state: PspState | undefined
  let id: string | undefined
  let kind: PspKind | undefined
  let progress: number | undefined
  let app: string | undefined
  let title: string | undefined
  let msg: string | undefined

  for (const part of payload.split(":")) {
    const eq = part.indexOf("=")
    if (eq <= 0) return null
    const key = part.slice(0, eq)
    const val = part.slice(eq + 1)

    switch (key) {
      case "state": {
        if (!STATE_SET.has(val)) return null
        state = val as PspState
        break
      }
      case "id": {
        if (!isValidId(val)) return null
        id = val
        break
      }
      case "kind": {
        if (!KIND_SET.has(val)) return null
        kind = val as PspKind
        break
      }
      case "progress": {
        if (!/^(?:0|[1-9][0-9]*)$/.test(val)) return null
        const n = Number(val)
        if (!Number.isInteger(n) || n < 0 || n > 100) return null
        progress = n
        break
      }
      case "app": {
        if (!isValidApp(val)) return null
        app = val
        break
      }
      case "title": {
        const decoded = decodeBase64Utf8(val, PSP_MAX_TITLE_BYTES)
        if (decoded === null) return null
        title = decoded
        break
      }
      case "msg": {
        const decoded = decodeBase64Utf8(val, PSP_MAX_MSG_BYTES)
        if (decoded === null) return null
        msg = decoded
        break
      }
      default:
        // Unknown keys are ignored for forward compatibility.
        break
    }
  }

  if (!state) return null
  if (kind !== undefined && state !== "blocked") return null
  if (progress !== undefined && state !== "working" && state !== "blocked") return null

  return {
    state,
    ...(id !== undefined ? { id } : {}),
    ...(kind !== undefined ? { kind } : {}),
    ...(progress !== undefined ? { progress } : {}),
    ...(app !== undefined ? { app } : {}),
    ...(title !== undefined ? { title } : {}),
    ...(msg !== undefined ? { msg } : {}),
  }
}

/** Extract all valid OSC 7501 records and queries from a terminal or socket text chunk. */
export const extractOsc7501 = (chunk: string): Array<PspRecord | "query"> => {
  const results: Array<PspRecord | "query"> = []
  let cursor = 0
  while (cursor < chunk.length) {
    const escIdx = chunk.indexOf("\x1b]7501;", cursor)
    const c1Idx = chunk.indexOf("\x9d7501;", cursor)
    let start = -1
    let prefixLen = 0
    if (escIdx >= 0 && (c1Idx < 0 || escIdx <= c1Idx)) {
      start = escIdx
      prefixLen = "\x1b]7501;".length
    } else if (c1Idx >= 0) {
      start = c1Idx
      prefixLen = "\x9d7501;".length
    }
    if (start < 0) break

    const bodyStart = start + prefixLen
    let end = -1
    let termLen = 0
    for (let i = bodyStart; i < chunk.length; i++) {
      const ch = chunk[i]!
      if (ch === "\x07" || ch === "\x9c") {
        end = i
        termLen = 1
        break
      }
      if (ch === "\x1b") {
        if (chunk[i + 1] === "\\") {
          end = i
          termLen = 2
        } else {
          // Interrupted by another escape sequence: abort this one and resume at `i`.
          cursor = i
          end = -2
        }
        break
      }
      if (ch === "\x9d") {
        cursor = i
        end = -2
        break
      }
    }

    if (end === -1) break
    if (end === -2) continue

    const raw = chunk.slice(start, end + termLen)
    const parsed = parseOsc7501(raw)
    if (parsed !== null) results.push(parsed)
    cursor = end + termLen
  }
  return results
}

/** Encode a PspRecord as a valid OSC 7501 escape sequence using ST (`ESC \`). */
export const formatOsc7501 = (record: PspRecord): string => {
  if (!STATE_SET.has(record.state)) throw new Error(`invalid OSC 7501 state: ${JSON.stringify(record.state)}`)
  if (record.kind !== undefined) {
    if (!KIND_SET.has(record.kind)) throw new Error(`invalid OSC 7501 kind: ${JSON.stringify(record.kind)}`)
    if (record.state !== "blocked") throw new Error(`OSC 7501 kind is only valid when state="blocked"`)
  }
  if (record.progress !== undefined) {
    if (!Number.isInteger(record.progress) || record.progress < 0 || record.progress > 100) {
      throw new Error(`invalid OSC 7501 progress: ${JSON.stringify(record.progress)}`)
    }
    if (record.state !== "working" && record.state !== "blocked") {
      throw new Error(`OSC 7501 progress is only valid when state="working" or "blocked"`)
    }
  }

  const parts: string[] = [`state=${record.state}`]
  if (record.id !== undefined) {
    if (!isValidId(record.id)) throw new Error(`invalid OSC 7501 id: ${JSON.stringify(record.id)}`)
    parts.push(`id=${record.id}`)
  }
  if (record.kind !== undefined) parts.push(`kind=${record.kind}`)
  if (record.progress !== undefined) parts.push(`progress=${record.progress}`)
  if (record.app !== undefined) {
    if (!isValidApp(record.app)) throw new Error(`invalid OSC 7501 app: ${JSON.stringify(record.app)}`)
    parts.push(`app=${record.app}`)
  }
  if (record.title !== undefined) {
    const bytes = Buffer.from(record.title, "utf8")
    if (bytes.byteLength > PSP_MAX_TITLE_BYTES) throw new Error(`OSC 7501 title exceeds ${PSP_MAX_TITLE_BYTES} UTF-8 bytes`)
    parts.push(`title=${bytes.toString("base64")}`)
  }
  if (record.msg !== undefined) {
    const bytes = Buffer.from(record.msg, "utf8")
    if (bytes.byteLength > PSP_MAX_MSG_BYTES) throw new Error(`OSC 7501 msg exceeds ${PSP_MAX_MSG_BYTES} UTF-8 bytes`)
    parts.push(`msg=${bytes.toString("base64")}`)
  }

  const seq = `\x1b]7501;${parts.join(":")}\x1b\\`
  if (Buffer.byteLength(seq, "utf8") > PSP_MAX_SEQUENCE_BYTES) {
    throw new Error(`OSC 7501 sequence exceeds ${PSP_MAX_SEQUENCE_BYTES} bytes`)
  }
  return seq
}

const cleanNullableText = (value: unknown, maxBytes: number): string | null => {
  if (typeof value !== "string") return null
  const trimmed = value.trim()
  if (!trimmed) return null
  if (Buffer.byteLength(trimmed, "utf8") <= maxBytes) return trimmed
  // Truncate safely on UTF-8 boundary.
  const buf = Buffer.from(trimmed, "utf8").subarray(0, maxBytes)
  return new TextDecoder("utf-8", { fatal: false }).decode(buf).replace(/\uFFFD+$/, "")
}

/** Validate and normalize an incoming session status entry from a sandbox telemetry report. */
export const sanitizeAgentSession = (raw: unknown, fallbackNowIso: string): AgentSessionStatus | null => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null
  const obj = raw as Record<string, unknown>

  const source = obj.source === "rex" || obj.source === "psp" ? obj.source : null
  const rawState = typeof obj.state === "string" ? obj.state : ""
  if (!source || !STATE_SET.has(rawState) || rawState === "clear") return null
  const state = rawState as Exclude<PspState, "clear">

  const sessionId = typeof obj.sessionId === "string" && obj.sessionId.trim() ? obj.sessionId.trim().slice(0, 128) : "default"
  const rawRecordId = typeof obj.recordId === "string" ? obj.recordId.trim() : ""
  const recordId = rawRecordId === "" ? "" : isValidId(rawRecordId) ? rawRecordId : rawRecordId.slice(0, PSP_MAX_ID_BYTES)

  const kind = state === "blocked" && typeof obj.kind === "string" && KIND_SET.has(obj.kind) ? (obj.kind as PspKind) : null
  const progress =
    (state === "working" || state === "blocked") &&
    typeof obj.progress === "number" &&
    Number.isInteger(obj.progress) &&
    obj.progress >= 0 &&
    obj.progress <= 100
      ? obj.progress
      : null

  const app = typeof obj.app === "string" && isValidApp(obj.app) ? obj.app : null
  const title = cleanNullableText(obj.title, PSP_MAX_TITLE_BYTES)
  const msg = cleanNullableText(obj.msg, PSP_MAX_MSG_BYTES)
  const label = cleanNullableText(obj.label, 128)
  const pid = typeof obj.pid === "number" && Number.isInteger(obj.pid) && obj.pid > 0 ? obj.pid : null
  const cwd = cleanNullableText(obj.cwd, 512)

  let updatedAt = fallbackNowIso
  if (typeof obj.updatedAt === "string" && obj.updatedAt.trim()) {
    const parsed = Date.parse(obj.updatedAt)
    if (Number.isFinite(parsed)) updatedAt = new Date(parsed).toISOString()
  }

  return { source, sessionId, recordId, app, state, kind, progress, title, msg, label, pid, cwd, updatedAt }
}

const STATE_PRIORITY: ReadonlyArray<Exclude<PspState, "clear">> = ["blocked", "working", "error", "done", "idle"]

/** Summarize active agent sessions into counts and a highest-priority aggregate state. */
export const summarizeAgentSessions = (sessions: ReadonlyArray<AgentSessionStatus>): AgentStatusSummary => {
  let working = 0
  let blocked = 0
  let idle = 0
  let done = 0
  let error = 0
  const apps = new Set<string>()

  for (const s of sessions) {
    if (s.app) apps.add(s.app)
    switch (s.state) {
      case "working":
        working++
        break
      case "blocked":
        blocked++
        break
      case "idle":
        idle++
        break
      case "done":
        done++
        break
      case "error":
        error++
        break
    }
  }

  const counts: Record<Exclude<PspState, "clear">, number> = { blocked, working, error, done, idle }
  const state = STATE_PRIORITY.find((candidate) => counts[candidate] > 0) ?? "none"
  return {
    active: working > 0 || blocked > 0,
    state,
    total: sessions.length,
    working,
    blocked,
    idle,
    done,
    error,
    apps: [...apps].sort(),
  }
}
