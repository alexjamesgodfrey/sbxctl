/**
 * Per-profile `@vercel/board` host mounted inside the sbxctl control plane (`sbx serve`).
 * Maps verified sbxctl identities (`v1.` sandbox tokens, `sbx_brd_u1.` internal tokens, and OIDC callers)
 * into `@vercel/board` principals with strict `x-board-can` enforcement, pinned sandbox
 * `x-board-profile`, member-scoped channels, mention settlement, and wake hooks.
 */
import { board, type Board, type Middleware } from "@vercel/board"
import { CAN_MAX, compileAccess, parseCan, type HostPrincipal } from "@vercel/board/access"
import { local, type LocalBackend } from "@vercel/board/backend-local"
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { STATE_DIR } from "../core/host.ts"
import { DEFAULT_SANDBOX_CAN, NON_ADMIN_USER_CAN, narrowCanHeader, sanitizeBoardProfile } from "./board-token.ts"
import { BoardLog, heldFor, hold, saysItWakes } from "./board-wait.ts"
import type { SandboxTokenClaims } from "./sandbox-token.ts"

const INTERNAL_AUTH_HEADER = "x-sbx-board-auth-id"
const FENCED_CODE_RE = /```[\s\S]*?```/g
const INLINE_CODE_RE = /`[^`\n]*`/g
const BRACKET_MENTION_RE = /(?<![\w@.-])@\[([^\]\n]+)\]/g
const SANDBOX_MENTION_RE = /(?<![\w@.-])@([a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9_-]*)?)(?![\w/-]|\.[a-z0-9])/gi
const EMAIL_RE = /^[^\s@:]+@[^\s@:]+$/
const AVATAR_PARAM_RE = /;\s*avatar="([^"]+)"/i

export type BoardSandboxClaims = SandboxTokenClaims & { readonly can: string }

export type BoardRequestAuth =
  | { readonly kind: "public" }
  | { readonly kind: "sandbox"; readonly claims: BoardSandboxClaims }
  | { readonly kind: "user"; readonly person: string; readonly admin: boolean }

export interface BoardSandboxRecord {
  readonly name: string
  readonly owner?: string
  readonly status: string
}

export interface BoardPostedMessage {
  readonly id: string
  readonly re: string | null
  readonly channel: string
  readonly thread: string
  readonly actor?: string
}

export interface ChannelScopeRule {
  readonly path: string
  readonly pattern: string
  readonly createdBy: string
  readonly members: ReadonlyArray<string>
  readonly createdAt: string
}

export interface BoardHostOptions {
  readonly dir?: string
  readonly memory?: boolean
  readonly publicBaseUrl?: string
  readonly resolveSandboxes?: (profileName: string, opts?: { readonly maxAgeMs?: number }) => Promise<ReadonlyArray<BoardSandboxRecord>>
  readonly onMessagesPosted?: (profileName: string, event: { readonly messages: ReadonlyArray<BoardPostedMessage>; readonly senderSandbox?: string }) => void
}

export interface BoardHost {
  readonly handleRequest: (profileName: string, request: Request, auth: BoardRequestAuth) => Promise<Response>
  readonly close: () => Promise<void>
}

interface MountedBoard {
  readonly board: Board
  readonly backend: LocalBackend
  readonly log: BoardLog
  readonly scopes: Map<string, ChannelScopeRule>
  readonly scopesPath: string | null
  /** The scopes file as this process last read or wrote it: another process's write is read again. */
  scopesStamp: string | null
  scopeLock: Promise<void>
}

type AuthedAuth = Exclude<BoardRequestAuth, { kind: "public" }>

const jsonResponse = (data: unknown, status = 200): Response =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } })

const boardError = (status: number, code: string, message: string): Response =>
  jsonResponse({ error: { code, message } }, status)

const safePrincipalId = (who: string): string =>
  `sbx:user:${who.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 120) || "user"}`

/** A person's actor on the board: `sbx:user:<person>`, made fit for an id. */
export const boardPrincipalOf = (person: string): string => safePrincipalId(person)

/** How a channel scope a person made says who made it (`createdBy`). */
export const boardScopeMakerOf = (person: string): string => `user:${safePrincipalId(person)}`

/** Where the control plane keeps its boards: `dir`, else SBX_BOARD_DIR, else `<state>/board`. */
export const boardDirOf = (dir?: string): string => dir?.trim() || process.env.SBX_BOARD_DIR?.trim() || join(STATE_DIR, "board")

/** A profile's channel scopes, which sbx keeps next to its board. */
export const boardScopesPath = (dir: string, profileName: string): string => join(dir, profileName, "sbx-scopes.json")

/** What says a file was written again: a write (here, or by another sbx) puts a new file in its place. */
const fileStamp = (path: string | null): string | null => {
  if (!path) return null
  try {
    const at = statSync(path)
    return `${at.ino}:${at.size}:${at.mtimeMs}`
  } catch {
    return null
  }
}

const safeHandle = (who: string): string => who.trim().replace(/\s+/g, "-").slice(0, 64) || "user"

export const sandboxActorId = (owner: string, sandbox: string): string =>
  `${safePrincipalId(owner || sandbox)}+${sanitizeBoardProfile(sandbox)}`

const pinnedSandboxProfile = (sandboxName: string, rawHeader: string | null): string => {
  const pinned = sanitizeBoardProfile(sandboxName)
  const avatar = rawHeader ? AVATAR_PARAM_RE.exec(rawHeader)?.[1]?.trim() : undefined
  return avatar && /^https?:\/\/[^\s"]+$/i.test(avatar) ? `${pinned}; avatar="${avatar}"` : pinned
}

const ownerAliasesOf = (owner: string): string[] => {
  const clean = owner.trim().toLowerCase()
  if (!clean) return []
  return [...new Set([clean, safeHandle(owner).toLowerCase(), safePrincipalId(owner).slice("sbx:user:".length)])]
}

const ownersMatch = (a: string, b: string): boolean => {
  const setB = new Set(ownerAliasesOf(b))
  return ownerAliasesOf(a).some((x) => setB.has(x))
}

/**
 * Resolve bare (`@sandbox`, `@owner/sandbox`) and bracketed (`@[sandbox]`, `@[agent a]`,
 * `@[owner/sandbox]`, `@[owner]`) prose mentions into `@[actor-id]` so sleeping recipients
 * are notified even before they have ever posted. Code spans/blocks and existing actor/email spans stay untouched.
 */
export const rewriteSandboxMentions = (text: string, sandboxes: ReadonlyArray<BoardSandboxRecord>): string => {
  if (!sandboxes.length) return text
  const blank = (raw: string, re: RegExp) => raw.replace(re, (m) => " ".repeat(m.length))
  let prose = blank(blank(text, FENCED_CODE_RE), INLINE_CODE_RE)
  const allOwners = new Set(sandboxes.flatMap((s) => (s.owner ? ownerAliasesOf(s.owner) : [])))
  const sbxMatches = (s: BoardSandboxRecord, want: string) =>
    s.name.toLowerCase() === want || sanitizeBoardProfile(s.name).toLowerCase() === want

  const resolveToken = (rawToken: string, allowOwner: boolean): string | null => {
    const clean = rawToken.trim()
    if (!clean) return null
    const slash = clean.indexOf("/")
    if (slash > 0) {
      const [wantOwner, rawSbx] = [clean.slice(0, slash).trim().toLowerCase(), clean.slice(slash + 1).trim()]
      const [wantSbx, wantSan] = [rawSbx.toLowerCase(), sanitizeBoardProfile(rawSbx).toLowerCase()]
      if (!wantOwner || !wantSbx) return null
      const hits = sandboxes.filter((s) => s.owner && ownerAliasesOf(s.owner).includes(wantOwner) && (sbxMatches(s, wantSbx) || sbxMatches(s, wantSan)))
      return hits.length === 1 ? sandboxActorId(hits[0]!.owner || hits[0]!.name, hits[0]!.name) : null
    }
    const [want, wantSan] = [clean.toLowerCase(), sanitizeBoardProfile(clean).toLowerCase()]
    if (!allOwners.has(want)) {
      const exact = sandboxes.filter((s) => sbxMatches(s, want))
      if (exact.length === 1) return sandboxActorId(exact[0]!.owner || exact[0]!.name, exact[0]!.name)
      if (exact.length === 0 && wantSan !== want && !allOwners.has(wantSan)) {
        const sanitized = sandboxes.filter((s) => sbxMatches(s, wantSan))
        if (sanitized.length === 1) return sandboxActorId(sanitized[0]!.owner || sanitized[0]!.name, sanitized[0]!.name)
      }
    }
    if (allowOwner && allOwners.has(want)) {
      const ids = [...new Set(sandboxes.map((s) => s.owner?.trim() ?? "").filter((o) => o && ownerAliasesOf(o).includes(want)).map(safePrincipalId))]
      if (ids.length === 1) return ids[0]!
    }
    return null
  }

  const edits: Array<{ start: number; end: number; replacement: string }> = []
  const collect = (re: RegExp, allowOwner: boolean) => {
    for (const m of prose.matchAll(re)) {
      const tok = m[1]?.trim() ?? ""
      if (!tok || m.index === undefined) continue
      if (allowOwner && (tok.includes(":") || EMAIL_RE.test(tok))) continue
      const actor = resolveToken(tok, allowOwner)
      if (actor && !/[\s\]]/.test(actor)) edits.push({ start: m.index, end: m.index + m[0].length, replacement: `@[${actor}]` })
    }
  }
  collect(BRACKET_MENTION_RE, true)
  prose = blank(prose, BRACKET_MENTION_RE)
  collect(SANDBOX_MENTION_RE, false)

  if (!edits.length) return text
  edits.sort((a, b) => a.start - b.start)
  let out = ""
  let cursor = 0
  for (const e of edits) {
    out += text.slice(cursor, e.start) + e.replacement
    cursor = e.end
  }
  return out + text.slice(cursor)
}

const normalizeScopePath = (raw: string): string | null => {
  const clean = raw.trim().replace(/^#+/, "")
  if (!clean || clean.length > 128 || clean.startsWith("/") || clean.endsWith("/") || clean.includes("*") || clean.includes("..") || clean.includes("//") || /[\s\x00-\x1f\x7f]/.test(clean)) {
    return null
  }
  try {
    parseCan(`${clean}/=read`)
    return clean
  } catch {
    return null
  }
}

const normalizeMember = (raw: unknown): string | null => {
  if (typeof raw !== "string") return null
  let clean = raw.trim()
  if (/^@\[[^\]]+\]$/.test(clean)) clean = clean.slice(2, -1).trim()
  clean = clean.replace(/^@+/, "")
  if (clean.includes("/")) clean = clean.slice(clean.lastIndexOf("/") + 1).trim()
  return !clean || clean.length > 64 || clean.includes("*") || /[\s:\x00-\x1f\x7f]/.test(clean) ? null : clean
}

const parseMembers = (val: unknown, field: string): string[] | Response => {
  if (!Array.isArray(val)) return boardError(400, "invalid_request", `${field} must be an array of sandbox names`)
  const out: string[] = []
  for (const item of val) {
    const m = normalizeMember(item)
    if (!m) return boardError(400, "invalid_request", `invalid member ${JSON.stringify(item)} in ${field}`)
    out.push(m)
  }
  return out
}

const dedupeMembers = (members: ReadonlyArray<string>): string[] => {
  const seen = new Set<string>()
  return members.filter((m) => {
    const k = m.toLowerCase()
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

const matchesMember = (sandboxName: string, member: string): boolean => {
  const want = member.toLowerCase()
  return sandboxName.toLowerCase() === want || sanitizeBoardProfile(sandboxName).toLowerCase() === want
}

const formatMemberMention = (member: string): string =>
  /^[a-z0-9][a-z0-9._-]*$/i.test(member) ? `@${member}` : `@[${member}]`

const parseOptionalLabels = (raw: unknown): Record<string, string> | undefined | Response => {
  if (raw === undefined) return undefined
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return boardError(400, "invalid_request", "labels must be an object of string key/value pairs")
  }
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== "string") return boardError(400, "invalid_request", `label ${JSON.stringify(k)} must be a string`)
    out[k] = v
  }
  return out
}

const textMentionsMember = (text: string, member: string): boolean => {
  const prose = text.replace(FENCED_CODE_RE, " ").replace(INLINE_CODE_RE, " ")
  const want = member.toLowerCase()
  const wantSan = sanitizeBoardProfile(member).toLowerCase()
  const matchesToken = (tok: string): boolean => {
    const clean = tok.trim().toLowerCase()
    if (!clean) return false
    const lastPart = clean.includes("/") ? clean.slice(clean.lastIndexOf("/") + 1) : clean
    const plusPart = clean.includes("+") ? clean.slice(clean.lastIndexOf("+") + 1) : clean
    return (
      lastPart === want ||
      lastPart === wantSan ||
      sanitizeBoardProfile(lastPart).toLowerCase() === wantSan ||
      plusPart === want ||
      plusPart === wantSan
    )
  }
  for (const m of prose.matchAll(BRACKET_MENTION_RE)) {
    if (m[1] && matchesToken(m[1])) return true
  }
  for (const m of prose.matchAll(SANDBOX_MENTION_RE)) {
    if (m[1] && matchesToken(m[1])) return true
  }
  return false
}

const buildInviteText = (path: string, invited: ReadonlyArray<string>, rawText: string): string => {
  const trimmed = rawText.trim()
  if (!invited.length) return trimmed
  if (!trimmed) return `Added ${invited.map(formatMemberMention).join(" ")} to #${path}`
  const missing = invited.filter((m) => !textMentionsMember(trimmed, m))
  if (!missing.length) return trimmed
  return `${trimmed}\n\n(${missing.map(formatMemberMention).join(" ")})`
}

const callerKey = (auth: AuthedAuth): string =>
  auth.kind === "sandbox" ? `sandbox:${auth.claims.sandbox.toLowerCase()}` : `user:${safePrincipalId(auth.person)}`

const canAccessScope = (rule: ChannelScopeRule, auth: AuthedAuth, sandboxes: ReadonlyArray<BoardSandboxRecord> = []): boolean =>
  (auth.kind === "user" && auth.admin) ||
  (auth.kind === "sandbox"
    ? rule.members.some((m) => matchesMember(auth.claims.sandbox, m))
    : rule.createdBy === callerKey(auth) ||
      sandboxes.some((s) => s.owner && ownersMatch(s.owner, auth.person) && rule.members.some((m) => matchesMember(s.name, m))))

const canModifyScope = (rule: ChannelScopeRule, auth: AuthedAuth): boolean =>
  (auth.kind === "user" && auth.admin) || rule.createdBy === callerKey(auth)

const loadScopes = (scopesPath: string | null): Map<string, ChannelScopeRule> => {
  const map = new Map<string, ChannelScopeRule>()
  if (!scopesPath || !existsSync(scopesPath)) return map
  try {
    const raw = JSON.parse(readFileSync(scopesPath, "utf8")) as { scopes?: unknown }
    for (const item of Array.isArray(raw?.scopes) ? raw.scopes : []) {
      const row = typeof item === "object" && item !== null ? (item as Record<string, unknown>) : null
      const path = typeof row?.path === "string" ? normalizeScopePath(row.path) : null
      if (!row || !path || !Array.isArray(row.members)) continue
      map.set(path, {
        path,
        pattern: `${path}/`,
        createdBy: typeof row.createdBy === "string" ? row.createdBy : "",
        members: dedupeMembers(row.members.map(normalizeMember).filter((m): m is string => m !== null)),
        createdAt: typeof row.createdAt === "string" ? row.createdAt : new Date().toISOString(),
      })
    }
  } catch {
    // Start cleanly if scopes file is missing or unreadable.
  }
  return map
}

const saveScopes = (scopesPath: string | null, scopes: ReadonlyMap<string, ChannelScopeRule>): void => {
  if (!scopesPath) return
  mkdirSync(dirname(scopesPath), { recursive: true })
  const tmp = `${scopesPath}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify({ version: 1, scopes: [...scopes.values()] }, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, scopesPath)
}

/** Keep a board's scopes, and note the file as written here. */
const persistScopes = (entry: MountedBoard): void => {
  saveScopes(entry.scopesPath, entry.scopes)
  entry.scopesStamp = fileStamp(entry.scopesPath)
}

/**
 * Read a board's scopes again when another process wrote the file since (`sbx team merge`, run by
 * a command the control plane started, gives a person's scopes to the one they were merged into),
 * so that what this process keeps neither hides that change nor writes over it.
 */
const freshScopes = (entry: MountedBoard): void => {
  const stamp = fileStamp(entry.scopesPath)
  if (stamp === entry.scopesStamp) return
  entry.scopes.clear()
  for (const [path, rule] of loadScopes(entry.scopesPath)) entry.scopes.set(path, rule)
  entry.scopesStamp = stamp
}

const withScopeLock = async <T>(entry: MountedBoard, fn: () => Promise<T>): Promise<T> => {
  const prev = entry.scopeLock
  let release!: () => void
  entry.scopeLock = new Promise<void>((r) => (release = r))
  await prev
  try {
    freshScopes(entry)
    return await fn()
  } finally {
    release()
  }
}

const readJsonBody = async (request: Request): Promise<Record<string, unknown> | Response> => {
  const raw = await request.text()
  if (!raw.trim()) return {}
  try {
    const parsed = JSON.parse(raw)
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : boardError(400, "invalid_request", "request body must be a JSON object")
  } catch {
    return boardError(400, "invalid_request", "request body must be valid JSON")
  }
}

const extractPostedMessages = (data: unknown): BoardPostedMessage[] => {
  if (typeof data !== "object" || data === null) return []
  const obj = data as Record<string, unknown>
  const list = [...(obj.message ? [obj.message] : []), ...(obj.task ? [obj.task] : []), ...(Array.isArray(obj.tasks) ? obj.tasks : [])]
  const out: BoardPostedMessage[] = []
  for (const item of list) {
    if (typeof item !== "object" || item === null) continue
    const m = item as Record<string, unknown>
    if (m.id === undefined || typeof m.channel !== "string" || typeof m.thread !== "string") continue
    const by = typeof m.by === "object" && m.by !== null ? (m.by as Record<string, unknown>) : undefined
    out.push({
      id: String(m.id),
      re: m.re !== undefined && m.re !== null ? String(m.re) : null,
      channel: m.channel,
      thread: m.thread,
      ...(typeof by?.actor === "string" ? { actor: by.actor } : {}),
    })
  }
  return out
}

export const createBoardHost = (options: BoardHostOptions = {}): BoardHost => {
  const memory = options.memory === true
  const baseDir = options.dir?.trim() || join(STATE_DIR, "board")
  const publicOrigin = options.publicBaseUrl?.trim().replace(/\/+$/, "") || ""
  const mounted = new Map<string, MountedBoard>()
  const pending = new Map<string, HostPrincipal>()

  const getOrMount = (profileName: string, requestUrl: string): MountedBoard => {
    const existing = mounted.get(profileName)
    if (existing) {
      freshScopes(existing)
      return existing
    }
    const basePath = `/v1/board/${profileName}`
    const scopesPath = memory ? null : boardScopesPath(baseDir, profileName)
    const backend: LocalBackend = memory
      ? local({ memory: true })
      : (mkdirSync(join(baseDir, profileName), { recursive: true }), local({ dir: join(baseDir, profileName) }))

    const settleMiddleware: Middleware = async ({ write, next }) => {
      if ((write.kind === "post" || write.kind === "edit") && options.resolveSandboxes && /@(?:[a-z0-9]|\[)/i.test(write.text)) {
        try {
          const rewritten = rewriteSandboxMentions(write.text, await options.resolveSandboxes(profileName, { maxAgeMs: 5_000 }))
          if (rewritten !== write.text) {
            await next({ text: rewritten })
            return
          }
        } catch {
          // Mention lookup must never block posting if sandbox records cannot be refreshed.
        }
      }
      await next()
    }

    const b = board({
      backend,
      name: profileName,
      basePath,
      url: publicOrigin ? `${publicOrigin}${basePath}` : `${new URL(requestUrl).origin}${basePath}`,
      middleware: [settleMiddleware],
      authenticate: (authReq) => {
        const nonce = authReq.headers.get(INTERNAL_AUTH_HEADER)
        if (!nonce) return null
        const p = pending.get(nonce) ?? null
        pending.delete(nonce)
        return p
      },
    })
    const scopesStamp = fileStamp(scopesPath)
    const log = new BoardLog(memory ? null : join(baseDir, profileName))
    const entry: MountedBoard = { board: b, backend, log, scopes: loadScopes(scopesPath), scopesPath, scopesStamp, scopeLock: Promise.resolve() }
    mounted.set(profileName, entry)
    return entry
  }

  const forwardBoard = async (
    entry: MountedBoard,
    target: Request | string,
    method: string,
    baseHeaders: Headers,
    principal: HostPrincipal,
    body?: string,
  ): Promise<Response> => {
    const fwd = new Headers(baseHeaders)
    const nonce = randomBytes(16).toString("hex")
    fwd.set(INTERNAL_AUTH_HEADER, nonce)
    if (!fwd.get("authorization")) fwd.set("authorization", "Bearer sbx-authenticated")
    if (body !== undefined) {
      fwd.delete("content-length")
      fwd.set("content-type", "application/json")
    }
    pending.set(nonce, principal)
    try {
      const req =
        typeof target === "string"
          ? new Request(target, { method, headers: fwd, ...(body !== undefined ? { body } : {}) })
          : new Request(target, { headers: fwd })
      return await entry.board.fetch(req)
    } finally {
      pending.delete(nonce)
    }
  }

  const narrowFor = (auth: AuthedAuth, requested: string | null, denied: ReadonlyArray<string>) =>
    auth.kind === "sandbox"
      ? narrowCanHeader(auth.claims.can, requested, { allowManage: false, allowSync: false, deniedPatterns: denied })
      : narrowCanHeader(NON_ADMIN_USER_CAN, requested, { allowManage: auth.admin, allowSync: true, deniedPatterns: denied })

  const checkEditableScope = (
    entry: MountedBoard,
    path: string,
    auth: AuthedAuth,
    sandboxes: ReadonlyArray<BoardSandboxRecord>,
  ): ChannelScopeRule | Response => {
    const rule = entry.scopes.get(path)
    if (!rule || !canAccessScope(rule, auth, sandboxes)) return boardError(404, "not_found", `channel scope ${path} not found`)
    if (!canModifyScope(rule, auth)) return boardError(403, "forbidden", `only the scope creator or a profile admin can modify ${path}`)
    return rule
  }

  /** Each request answered as the board is now; a wait in it is the board's own to hold. */
  const plain: BoardHost = {
    handleRequest: async (profileName, request, auth) => {
      const entry = getOrMount(profileName, request.url)
      const headers = new Headers(request.headers)
      headers.delete(INTERNAL_AUTH_HEADER)

      if (auth.kind === "public") {
        headers.delete("authorization")
        headers.delete("x-board-can")
        headers.delete("x-board-profile")
        return entry.board.fetch(new Request(request, { headers }))
      }

      let pathname: string
      try {
        pathname = decodeURIComponent(new URL(request.url).pathname).replace(/\/+$/, "")
      } catch {
        return boardError(400, "invalid_request", "invalid request path encoding")
      }
      const basePrefix = `/v1/board/${profileName}`
      const sub = pathname === basePrefix || pathname.startsWith(`${basePrefix}/`) ? pathname.slice(basePrefix.length) : ""

      const sandboxes =
        entry.scopes.size > 0 && auth.kind === "user" && !auth.admin && options.resolveSandboxes
          ? await options.resolveSandboxes(profileName, { maxAgeMs: 5_000 }).catch(() => [] as BoardSandboxRecord[])
          : []
      const denied =
        entry.scopes.size === 0 || (auth.kind === "user" && auth.admin)
          ? []
          : [...entry.scopes.values()].filter((r) => !canAccessScope(r, auth, sandboxes)).map((r) => r.pattern)

      const narrowed = narrowFor(auth, headers.get("x-board-can"), denied)
      if (!narrowed.ok) return boardError(narrowed.status, narrowed.status === 400 ? "invalid_scope" : "forbidden", narrowed.reason)
      if (narrowed.can === null) headers.delete("x-board-can")
      else headers.set("x-board-can", narrowed.can)

      const principal: HostPrincipal =
        auth.kind === "sandbox"
          ? { id: safePrincipalId(auth.claims.owner || auth.claims.sandbox), kind: "person", handle: safeHandle(auth.claims.owner || auth.claims.sandbox) }
          : { id: safePrincipalId(auth.person), kind: "person", handle: safeHandle(auth.person) }
      if (auth.kind === "sandbox") {
        headers.set("x-board-profile", pinnedSandboxProfile(auth.claims.sandbox, headers.get("x-board-profile")))
      }

      const postChannelMessage = async (
        channelPath: string,
        messageText: string,
        labels: Record<string, string> | undefined,
      ): Promise<{ readonly ok: true; readonly message?: Record<string, unknown> } | { readonly ok: false; readonly response: Response }> => {
        const internalBase = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}`
        const postBody = JSON.stringify({ channel: channelPath, text: messageText, ...(labels && Object.keys(labels).length ? { labels } : {}) })
        const postRes = await forwardBoard(entry, `${internalBase}/messages`, "POST", headers, principal, postBody)
        if (!postRes.ok) return { ok: false, response: postRes }
        let postJson: Record<string, unknown> = {}
        try {
          postJson = (await postRes.json()) as Record<string, unknown>
        } catch {
          return { ok: true }
        }
        if (options.onMessagesPosted) {
          const messages = extractPostedMessages(postJson)
          const senderSandbox = auth.kind === "sandbox" ? auth.claims.sandbox : undefined
          if (messages.length > 0) options.onMessagesPosted(profileName, { messages, senderSandbox })
        }
        const msg = typeof postJson.message === "object" && postJson.message !== null ? (postJson.message as Record<string, unknown>) : undefined
        return { ok: true, ...(msg ? { message: msg } : {}) }
      }

      if (sub === "/scopes" && request.method === "GET") {
        return jsonResponse({ scopes: [...entry.scopes.values()].filter((r) => canAccessScope(r, auth, sandboxes)) })
      }

      if (sub === "/scopes" && request.method === "PATCH") {
        const body = await readJsonBody(request)
        if (body instanceof Response) return body
        const path = typeof body.path === "string" ? normalizeScopePath(body.path) : null
        if (!path) return boardError(400, "invalid_request", "path must be a valid channel path")
        const [hasSet, hasAdd, hasRemove] = [body.members !== undefined, body.add !== undefined, body.remove !== undefined]
        if (!hasSet && !hasAdd && !hasRemove) return boardError(400, "invalid_request", "provide members, add, or remove to update channel members")
        if (hasSet && (hasAdd || hasRemove)) return boardError(400, "invalid_request", "pass either members or add/remove, not both")
        if (body.text !== undefined && typeof body.text !== "string") return boardError(400, "invalid_request", "text must be a string")
        const labels = parseOptionalLabels(body.labels)
        if (labels instanceof Response) return labels

        const nextSet = hasSet ? parseMembers(body.members, "members") : undefined
        if (nextSet instanceof Response) return nextSet
        const toAdd = hasAdd ? parseMembers(body.add, "add") : undefined
        if (toAdd instanceof Response) return toAdd
        const toRemove = hasRemove ? parseMembers(body.remove, "remove") : undefined
        if (toRemove instanceof Response) return toRemove

        const updatedRes = await withScopeLock(entry, async () => {
          const rule = checkEditableScope(entry, path, auth, sandboxes)
          if (rule instanceof Response) return rule
          const prevMembers = rule.members
          const removeSet = new Set((toRemove ?? []).map((m) => m.toLowerCase()))
          const nextMembers = nextSet ? [...nextSet] : [...prevMembers.filter((m) => !removeSet.has(m.toLowerCase())), ...(toAdd ?? [])]
          if (auth.kind === "sandbox" && !nextMembers.some((m) => matchesMember(auth.claims.sandbox, m))) {
            nextMembers.unshift(auth.claims.sandbox)
          }
          const updated: ChannelScopeRule = { ...rule, members: dedupeMembers(nextMembers) }
          const newlyAdded = updated.members.filter(
            (m) =>
              !prevMembers.some((prev) => matchesMember(prev, m)) &&
              !(auth.kind === "sandbox" && matchesMember(auth.claims.sandbox, m)),
          )
          entry.scopes.set(path, updated)
          persistScopes(entry)
          return { updated, newlyAdded }
        })
        if (updatedRes instanceof Response) return updatedRes

        const rawText = typeof body.text === "string" ? body.text.trim() : ""
        let inviteMessage: Record<string, unknown> | undefined
        if (updatedRes.newlyAdded.length > 0 || rawText) {
          const inviteText = buildInviteText(path, updatedRes.newlyAdded, rawText)
          if (inviteText) {
            const eventLabels = updatedRes.newlyAdded.length > 0
              ? { ...(labels ?? {}), "sbx.event": "member_added" }
              : labels
            const posted = await postChannelMessage(path, inviteText, eventLabels)
            if (posted.ok) inviteMessage = posted.message
            else if (rawText) return posted.response
          }
        }
        return jsonResponse({ scope: updatedRes.updated, ...(inviteMessage ? { message: inviteMessage } : {}) })
      }

      if (sub === "/scopes" && request.method === "DELETE") {
        let rawPath = new URL(request.url).searchParams.get("path") ?? ""
        if (!rawPath) {
          const body = await readJsonBody(request)
          if (body instanceof Response) return body
          if (typeof body.path === "string") rawPath = body.path
        }
        const path = normalizeScopePath(rawPath)
        if (!path) return boardError(400, "invalid_request", "path must be a valid channel path")
        return withScopeLock(entry, async () => {
          const rule = checkEditableScope(entry, path, auth, sandboxes)
          if (rule instanceof Response) return rule
          entry.scopes.delete(path)
          persistScopes(entry)
          return jsonResponse({ removed: path })
        })
      }

      if (sub === "/channels" && request.method === "POST") {
        const body = await readJsonBody(request)
        if (body instanceof Response) return body
        if (body.text !== undefined && typeof body.text !== "string") return boardError(400, "invalid_request", "text must be a string")
        const rawText = typeof body.text === "string" ? body.text.trim() : ""
        const labels = parseOptionalLabels(body.labels)
        if (labels instanceof Response) return labels

        if (body.members === undefined) {
          const forwardPayload: Record<string, unknown> = { ...body }
          delete forwardPayload.text
          delete forwardPayload.labels
          const createRes = await forwardBoard(entry, request.url, "POST", headers, principal, JSON.stringify(forwardPayload))
          if (!rawText || !createRes.ok) return createRes
          const createText = await createRes.text()
          let createJson: Record<string, unknown> = {}
          try {
            createJson = createText ? (JSON.parse(createText) as Record<string, unknown>) : {}
          } catch {
            return new Response(createText, { status: createRes.status, headers: createRes.headers })
          }
          const createdPath = typeof (createJson.channel as { path?: unknown } | undefined)?.path === "string"
            ? (createJson.channel as { path: string }).path
            : typeof body.path === "string" ? normalizeScopePath(body.path) : null
          if (!createdPath) return jsonResponse(createJson, createRes.status)
          const posted = await postChannelMessage(createdPath, rawText, labels)
          if (!posted.ok) return posted.response
          return jsonResponse({ ...createJson, ...(posted.message ? { message: posted.message } : {}) }, createRes.status)
        }
        const rawMembers = parseMembers(body.members, "members")
        if (rawMembers instanceof Response) return rawMembers
        const path = typeof body.path === "string" ? normalizeScopePath(body.path) : null
        if (!path) return boardError(400, "invalid_request", "path must be a valid non-wildcard channel path without trailing /")

        const baseCheck = narrowFor(auth, request.headers.get("x-board-can"), [])
        if (!baseCheck.ok) return boardError(baseCheck.status, baseCheck.status === 400 ? "invalid_scope" : "forbidden", baseCheck.reason)
        const baseAccess = compileAccess(baseCheck.can ? parseCan(baseCheck.can) : { "*": "all" })
        if (!baseAccess.can("read", path) || !baseAccess.can("post", path)) {
          return boardError(403, "forbidden", `this token lacks read+post permission on ${path}`)
        }

        const createdRes = await withScopeLock(entry, async () => {
          for (const ex of entry.scopes.values()) {
            if (path === ex.path || path.startsWith(`${ex.path}/`) || ex.path.startsWith(`${path}/`)) {
              return boardError(409, "scope_conflict", `channel scope overlaps existing scope ${ex.path}`)
            }
          }
          const headroom = narrowCanHeader(DEFAULT_SANDBOX_CAN, null, {
            allowManage: false,
            allowSync: false,
            deniedPatterns: [...entry.scopes.values()].map((r) => r.pattern).concat(`${path}/`),
          })
          if (!headroom.ok || (headroom.can?.length ?? 0) > CAN_MAX - 256) {
            return boardError(409, "scope_limit", "too many active channel scopes on this board profile")
          }

          const internalBase = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}`
          const sys: HostPrincipal = { id: "sbx:user:sbx-system", kind: "person", handle: "sbx-system" }
          const [pRes, sRes] = await Promise.all([
            forwardBoard(entry, `${internalBase}/channels?prefix=${encodeURIComponent(path)}&limit=100`, "GET", new Headers(), sys),
            forwardBoard(entry, `${internalBase}/channels?prefix=${encodeURIComponent(`${path}/`)}&limit=1`, "GET", new Headers(), sys),
          ])
          if (!pRes.ok || !sRes.ok) return boardError(500, "internal_error", "could not inspect existing channels before scoping")
          const pData = (await pRes.json()) as { channels?: Array<{ path?: string }> }
          const sData = (await sRes.json()) as { channels?: Array<{ path?: string }> }
          if ((sData.channels?.length ?? 0) > 0 || (pData.channels ?? []).some((ch) => ch.path === path || ch.path?.startsWith(`${path}/`))) {
            return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
          }

          const createRes = await forwardBoard(entry, `${internalBase}/channels`, "POST", headers, principal, JSON.stringify({ path }))
          const createText = await createRes.text()
          let createJson: Record<string, unknown> = {}
          try {
            createJson = createText ? (JSON.parse(createText) as Record<string, unknown>) : {}
          } catch {
            return new Response(createText, { status: createRes.status, headers: createRes.headers })
          }
          if (!createRes.ok) return jsonResponse(createJson, createRes.status)
          if (createJson.created === false) {
            return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
          }

          const members = dedupeMembers(auth.kind === "sandbox" ? [auth.claims.sandbox, ...rawMembers] : rawMembers)
          const rule: ChannelScopeRule = { path, pattern: `${path}/`, createdBy: callerKey(auth), members, createdAt: new Date().toISOString() }
          entry.scopes.set(path, rule)
          persistScopes(entry)
          return { createJson, status: createRes.status, rule }
        })
        if (createdRes instanceof Response) return createdRes

        const invited = createdRes.rule.members.filter((m) => !(auth.kind === "sandbox" && matchesMember(auth.claims.sandbox, m)))
        let inviteMessage: Record<string, unknown> | undefined
        if (invited.length > 0 || rawText) {
          const inviteText = buildInviteText(path, invited, rawText)
          if (inviteText) {
            const eventLabels = invited.length > 0
              ? { ...(labels ?? {}), "sbx.event": rawText ? "channel_invite" : "member_added" }
              : labels
            const posted = await postChannelMessage(path, inviteText, eventLabels)
            if (posted.ok) inviteMessage = posted.message
            else if (rawText) return posted.response
          }
        }
        return jsonResponse({ ...createdRes.createJson, scope: createdRes.rule, ...(inviteMessage ? { message: inviteMessage } : {}) }, createdRes.status)
      }

      const response = await forwardBoard(entry, request, request.method, headers, principal)
      if (options.onMessagesPosted && request.method === "POST" && response.ok && (sub === "/messages" || sub === "/tasks" || sub === "/tasks/batch")) {
        const senderSandbox = auth.kind === "sandbox" ? auth.claims.sandbox : undefined
        void response
          .clone()
          .json()
          .then((data) => {
            const messages = extractPostedMessages(data)
            if (messages.length > 0) options.onMessagesPosted!(profileName, { messages, senderSandbox })
          })
          .catch(() => {})
      }
      return response
    },

    close: async () => {
      pending.clear()
      const entries = [...mounted.values()]
      mounted.clear()
      for (const { log } of entries) log.close()
      await Promise.allSettled(entries.map((e) => e.backend.close()))
    },
  }

  return {
    ...plain,
    handleRequest: async (profileName, request, auth) => {
      const { log } = getOrMount(profileName, request.url)
      const seconds = auth.kind === "public" ? null : heldFor(request, `/v1/board/${profileName}`)
      if (seconds !== null && auth.kind !== "public") {
        const closing = () => boardError(503, "closing", "the control plane is stopping: ask again")
        const ask = async (one: Request) => {
          // Asking a closed board would open it again.
          if (log.isClosed) return closing()
          const answer = await plain.handleRequest(profileName, one, auth)
          return log.isClosed && !answer.ok ? closing() : answer
        }
        const actor =
          auth.kind === "sandbox"
            ? { id: sandboxActorId(auth.claims.owner, auth.claims.sandbox), exact: true }
            : { id: safePrincipalId(auth.person), exact: false }
        return hold({ log, request, seconds, actor, ask })
      }
      try {
        const answer = await plain.handleRequest(profileName, request, auth)
        const isFeed = request.method === "GET" && new URL(request.url).pathname === `/v1/board/${profileName}/events`
        return isFeed && answer.ok && !answer.headers.get("content-type")?.includes("event-stream") && log.open() ? saysItWakes(answer) : answer
      } finally {
        if (request.method !== "GET" && request.method !== "HEAD") log.look()
      }
    },
  }
}
