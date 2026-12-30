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
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { STATE_DIR } from "../core/host.ts"
import { DEFAULT_SANDBOX_CAN, EMPTY_BOARD_CAN, NON_ADMIN_USER_CAN, narrowCanHeader, sanitizeBoardProfile } from "./board-token.ts"
import { BoardLog, heldFor, hold, saysItWakes } from "./board-wait.ts"
import type { SandboxTokenClaims } from "./sandbox-token.ts"

const INTERNAL_AUTH_HEADER = "x-sbx-board-auth-id"
const FENCED_CODE_RE = /```[\s\S]*?```/g
const INLINE_CODE_RE = /`[^`\n]*`/g
const BRACKET_MENTION_RE = /(?<![\w@.-])@\[([^\]\n]+)\]/g
const SANDBOX_MENTION_RE = /(?<![\w@.-])@([a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9_-]*)?)(?![\w/-]|\.[a-z0-9])/gi
const EMAIL_RE = /^[^\s@:]+@[^\s@:]+$/
const ACTOR_MENTION_RE = /^sbx:user:([^+\s\]]+)\+([^\s\]]+)$/i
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
  readonly resolvePublicChannels?: (profileName: string) => ReadonlyArray<string>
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
  readonly publicChannels: Set<string>
  needsLegacyMigration: boolean
  scopesCorrupt: boolean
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

const resolveSandboxMatch = (
  rawToken: string,
  sandboxes: ReadonlyArray<BoardSandboxRecord>,
  allowOwner: boolean,
): { readonly actor: string; readonly sandbox?: string } | null => {
  const clean = rawToken.trim()
  if (!clean) return null
  const allOwners = new Set(sandboxes.flatMap((s) => (s.owner ? ownerAliasesOf(s.owner) : [])))
  const sbxMatches = (s: BoardSandboxRecord, want: string) =>
    s.name.toLowerCase() === want || sanitizeBoardProfile(s.name).toLowerCase() === want
  const slash = clean.indexOf("/")
  if (slash > 0) {
    const [wantOwner, rawSbx] = [clean.slice(0, slash).trim().toLowerCase(), clean.slice(slash + 1).trim()]
    const [wantSbx, wantSan] = [rawSbx.toLowerCase(), sanitizeBoardProfile(rawSbx).toLowerCase()]
    if (!wantOwner || !wantSbx) return null
    const hits = sandboxes.filter((s) => s.owner && ownerAliasesOf(s.owner).includes(wantOwner) && (sbxMatches(s, wantSbx) || sbxMatches(s, wantSan)))
    return hits.length === 1 ? { actor: sandboxActorId(hits[0]!.owner || hits[0]!.name, hits[0]!.name), sandbox: hits[0]!.name } : null
  }
  const [want, wantSan] = [clean.toLowerCase(), sanitizeBoardProfile(clean).toLowerCase()]
  if (!allOwners.has(want)) {
    const exact = sandboxes.filter((s) => sbxMatches(s, want))
    if (exact.length === 1) return { actor: sandboxActorId(exact[0]!.owner || exact[0]!.name, exact[0]!.name), sandbox: exact[0]!.name }
    if (exact.length === 0 && wantSan !== want && !allOwners.has(wantSan)) {
      const sanitized = sandboxes.filter((s) => sbxMatches(s, wantSan))
      if (sanitized.length === 1) return { actor: sandboxActorId(sanitized[0]!.owner || sanitized[0]!.name, sanitized[0]!.name), sandbox: sanitized[0]!.name }
    }
  }
  if (allowOwner && allOwners.has(want)) {
    const ids = [...new Set(sandboxes.map((s) => s.owner?.trim() ?? "").filter((o) => o && ownerAliasesOf(o).includes(want)).map(safePrincipalId))]
    if (ids.length === 1) return { actor: ids[0]! }
  }
  return null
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

  const edits: Array<{ start: number; end: number; replacement: string }> = []
  const collect = (re: RegExp, allowOwner: boolean) => {
    for (const m of prose.matchAll(re)) {
      const tok = m[1]?.trim() ?? ""
      if (!tok || m.index === undefined) continue
      if (allowOwner && (tok.includes(":") || EMAIL_RE.test(tok))) continue
      const resolved = resolveSandboxMatch(tok, sandboxes, allowOwner)
      if (resolved && !/[\s\]]/.test(resolved.actor)) edits.push({ start: m.index, end: m.index + m[0].length, replacement: `@[${resolved.actor}]` })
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

const normalizePublicConfigEntry = (raw: string): string | null => {
  const clean = raw.trim().replace(/^#+/, "")
  if (!clean) return null
  if (clean.endsWith("/")) {
    const base = normalizeScopePath(clean.slice(0, -1))
    return base ? `${base}/` : null
  }
  return normalizeScopePath(clean)
}

const isCoveredByPublic = (path: string, publicPatterns: ReadonlyArray<string>): boolean =>
  publicPatterns.some((p) => (p.endsWith("/") ? path === p.slice(0, -1) || path.startsWith(p) : path === p))

const overlapsPublic = (path: string, publicPatterns: ReadonlyArray<string>): boolean =>
  isCoveredByPublic(path, publicPatterns) ||
  publicPatterns.some((p) => {
    const base = p.endsWith("/") ? p.slice(0, -1) : p
    return base === path || base.startsWith(`${path}/`)
  })

const coveringScopeOf = (entry: MountedBoard, path: string): ChannelScopeRule | undefined => {
  for (const rule of entry.scopes.values()) {
    if (path === rule.path || path.startsWith(`${rule.path}/`)) return rule
  }
  return undefined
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

const extractMentionedSandboxes = (
  text: string,
  sandboxes: ReadonlyArray<BoardSandboxRecord>,
  hasRegistry: boolean,
): string[] => {
  if (!text) return []
  const blank = (raw: string, re: RegExp) => raw.replace(re, (m) => " ".repeat(m.length))
  let prose = blank(blank(text, FENCED_CODE_RE), INLINE_CODE_RE)
  const found: string[] = []
  const collect = (re: RegExp, allowBracket: boolean) => {
    for (const m of prose.matchAll(re)) {
      const tok = m[1]?.trim() ?? ""
      if (!tok) continue
      const actorMatch = ACTOR_MENTION_RE.exec(tok)
      if (actorMatch) {
        const [, ownerSlug, sbxSlug] = actorMatch
        if (sandboxes.length > 0 && ownerSlug && sbxSlug) {
          const wantOwner = ownerSlug.toLowerCase()
          const wantSbx = sbxSlug.toLowerCase()
          const wantSan = sanitizeBoardProfile(sbxSlug).toLowerCase()
          const hits = sandboxes.filter(
            (s) =>
              ownerAliasesOf(s.owner || s.name).includes(wantOwner) &&
              (s.name.toLowerCase() === wantSbx || sanitizeBoardProfile(s.name).toLowerCase() === wantSan),
          )
          if (hits.length === 1) {
            found.push(hits[0]!.name)
            continue
          }
        }
        if (!hasRegistry && sbxSlug) {
          const norm = normalizeMember(sbxSlug)
          if (norm) found.push(norm)
        }
        continue
      }
      if (allowBracket && (tok.includes(":") || EMAIL_RE.test(tok))) continue
      if (hasRegistry) {
        const resolved = resolveSandboxMatch(tok, sandboxes, false)
        if (resolved?.sandbox) found.push(resolved.sandbox)
      } else {
        const norm = normalizeMember(tok)
        if (norm) found.push(norm)
      }
    }
  }
  collect(BRACKET_MENTION_RE, true)
  prose = blank(prose, BRACKET_MENTION_RE)
  collect(SANDBOX_MENTION_RE, false)
  return dedupeMembers(found)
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

const loadScopes = (scopesPath: string | null): {
  readonly scopes: Map<string, ChannelScopeRule>
  readonly publicChannels: Set<string>
  readonly hasV2: boolean
  readonly parseError: boolean
} => {
  const scopes = new Map<string, ChannelScopeRule>()
  const publicChannels = new Set<string>()
  let hasV2 = false
  if (!scopesPath || !existsSync(scopesPath)) return { scopes, publicChannels, hasV2, parseError: false }
  try {
    const parsed: unknown = JSON.parse(readFileSync(scopesPath, "utf8"))
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { scopes, publicChannels, hasV2: false, parseError: true }
    }
    const raw = parsed as { version?: unknown; publicChannels?: unknown; scopes?: unknown }
    hasV2 = (typeof raw?.version === "number" && raw.version >= 2) || Array.isArray(raw?.publicChannels)
    for (const item of Array.isArray(raw?.publicChannels) ? raw.publicChannels : []) {
      const normalized = typeof item === "string" ? normalizePublicConfigEntry(item) : null
      if (normalized) publicChannels.add(normalized)
    }
    for (const item of Array.isArray(raw?.scopes) ? raw.scopes : []) {
      const row = typeof item === "object" && item !== null ? (item as Record<string, unknown>) : null
      const path = typeof row?.path === "string" ? normalizeScopePath(row.path) : null
      if (!row || !path || !Array.isArray(row.members)) continue
      scopes.set(path, {
        path,
        pattern: `${path}/`,
        createdBy: typeof row.createdBy === "string" ? row.createdBy : "",
        members: dedupeMembers(row.members.map(normalizeMember).filter((m): m is string => m !== null)),
        createdAt: typeof row.createdAt === "string" ? row.createdAt : new Date().toISOString(),
      })
    }
    return { scopes, publicChannels, hasV2, parseError: false }
  } catch {
    return { scopes, publicChannels, hasV2: false, parseError: true }
  }
}

const assertScopesWritable = (entry: MountedBoard): Response | null =>
  entry.scopesCorrupt ? boardError(500, "internal_error", "board scopes file is unreadable or corrupt; refusing to overwrite") : null

const saveScopes = (
  scopesPath: string | null,
  scopes: ReadonlyMap<string, ChannelScopeRule>,
  publicChannels: ReadonlySet<string>,
): void => {
  if (!scopesPath) return
  mkdirSync(dirname(scopesPath), { recursive: true })
  const tmp = `${scopesPath}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify({ version: 2, publicChannels: [...publicChannels].sort(), scopes: [...scopes.values()] }, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, scopesPath)
}

/** Keep a board's scopes and public channels, and note the file as written here. */
const persistScopes = (entry: MountedBoard): void => {
  saveScopes(entry.scopesPath, entry.scopes, entry.publicChannels)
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
  const loaded = loadScopes(entry.scopesPath)
  if (loaded.parseError) {
    entry.scopesCorrupt = true
    entry.scopesStamp = stamp
    return
  }
  entry.scopesCorrupt = false
  entry.scopes.clear()
  for (const [path, rule] of loaded.scopes) entry.scopes.set(path, rule)
  entry.publicChannels.clear()
  for (const path of loaded.publicChannels) entry.publicChannels.add(path)
  if (loaded.hasV2) entry.needsLegacyMigration = false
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
    const profileDir = join(baseDir, profileName)
    const hasExistingDb = !memory && existsSync(profileDir) && readdirSync(profileDir).some((name) => name.endsWith(".db"))
    const scopesPath = memory ? null : boardScopesPath(baseDir, profileName)
    const backend: LocalBackend = memory
      ? local({ memory: true })
      : (mkdirSync(profileDir, { recursive: true }), local({ dir: profileDir }))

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
    const loaded = loadScopes(scopesPath)
    const needsLegacyMigration = !memory && hasExistingDb && !loaded.hasV2 && !loaded.parseError
    const log = new BoardLog(memory ? null : profileDir)
    const entry: MountedBoard = {
      board: b,
      backend,
      log,
      scopes: loaded.scopes,
      publicChannels: loaded.publicChannels,
      needsLegacyMigration,
      scopesCorrupt: loaded.parseError,
      scopesPath,
      scopesStamp,
      scopeLock: Promise.resolve(),
    }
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

  const configuredPublicPatternsOf = (profileName: string): string[] => {
    const raw = options.resolvePublicChannels?.(profileName) ?? []
    return [...new Set(raw.map(normalizePublicConfigEntry).filter((p): p is string => p !== null))]
  }

  const effectivePublicPatterns = (profileName: string, entry: MountedBoard): string[] => [
    ...new Set([...entry.publicChannels, ...configuredPublicPatternsOf(profileName)]),
  ]

  const allowedPatternsFor = (
    profileName: string,
    entry: MountedBoard,
    auth: AuthedAuth,
    sandboxes: ReadonlyArray<BoardSandboxRecord>,
    extraAllowed: ReadonlyArray<string> = [],
  ): string[] | undefined => {
    if (auth.kind === "user" && auth.admin) return undefined
    const allowed = new Set<string>(effectivePublicPatterns(profileName, entry))
    for (const rule of entry.scopes.values()) {
      if (canAccessScope(rule, auth, sandboxes)) allowed.add(rule.pattern)
    }
    for (const pat of extraAllowed) allowed.add(pat)
    return [...allowed]
  }

  const narrowFor = (auth: AuthedAuth, requested: string | null, allowedPatterns: ReadonlyArray<string> | undefined) =>
    auth.kind === "sandbox"
      ? narrowCanHeader(auth.claims.can, requested, { allowManage: false, allowSync: false, ...(allowedPatterns !== undefined ? { allowedPatterns } : {}) })
      : narrowCanHeader(NON_ADMIN_USER_CAN, requested, { allowManage: auth.admin, allowSync: true, ...(allowedPatterns !== undefined ? { allowedPatterns } : {}) })

  const checkAllowListHeadroom = (
    profileName: string,
    entry: MountedBoard,
    extraPublic: ReadonlyArray<string>,
    membersToCheck: ReadonlyArray<string> = [],
    extraScoped: ReadonlyArray<string> = [],
    opts: {
      readonly creatorAuth?: AuthedAuth
      readonly creatorSandboxes?: ReadonlyArray<BoardSandboxRecord>
      readonly excludeScopePath?: string
    } = {},
  ): Response | null => {
    const publicPats = [...new Set([...effectivePublicPatterns(profileName, entry), ...extraPublic])]
    const activeScopes = [...entry.scopes.values()].filter((r) => r.path !== opts.excludeScopePath)
    const fits = (baseCan: string, allowSync: boolean, patterns: ReadonlyArray<string>): boolean => {
      const check = narrowCanHeader(baseCan, null, { allowManage: false, allowSync, allowedPatterns: [...new Set(patterns)] })
      return check.ok && (check.can?.length ?? 0) <= CAN_MAX - 256
    }

    if (extraPublic.length > 0) {
      if (!fits(DEFAULT_SANDBOX_CAN, false, publicPats)) {
        return boardError(409, "scope_limit", "too many public channels on this board profile")
      }
      const allMembers = new Set<string>()
      const allUserCreators = new Set<string>()
      for (const rule of activeScopes) {
        for (const m of rule.members) allMembers.add(m.toLowerCase())
        if (rule.createdBy.startsWith("user:")) allUserCreators.add(rule.createdBy)
      }
      for (const memberKey of allMembers) {
        const memberPats = [...publicPats]
        for (const rule of activeScopes) {
          if (rule.members.some((rm) => matchesMember(rm, memberKey))) memberPats.push(rule.pattern)
        }
        if (!fits(DEFAULT_SANDBOX_CAN, false, memberPats)) {
          return boardError(409, "scope_limit", `too many public and scoped channels for member ${memberKey}`)
        }
      }
      for (const userKey of allUserCreators) {
        const userPats = [...publicPats]
        for (const rule of activeScopes) {
          if (rule.createdBy === userKey) userPats.push(rule.pattern)
        }
        if (!fits(NON_ADMIN_USER_CAN, true, userPats)) {
          return boardError(409, "scope_limit", `too many public and scoped channels for ${userKey}`)
        }
      }
    }
    for (const member of membersToCheck) {
      const memberPats = [...publicPats, ...extraScoped]
      for (const rule of activeScopes) {
        if (rule.members.some((rm) => matchesMember(rm, member))) memberPats.push(rule.pattern)
      }
      if (!fits(DEFAULT_SANDBOX_CAN, false, memberPats)) {
        return boardError(409, "scope_limit", `too many scoped channels for member ${member}`)
      }
    }
    if (opts.creatorAuth?.kind === "user" && !opts.creatorAuth.admin) {
      const creatorPats = [...publicPats, ...extraScoped]
      for (const rule of activeScopes) {
        if (canAccessScope(rule, opts.creatorAuth, opts.creatorSandboxes ?? [])) creatorPats.push(rule.pattern)
      }
      if (!fits(NON_ADMIN_USER_CAN, true, creatorPats)) {
        return boardError(409, "scope_limit", `too many scoped channels for ${opts.creatorAuth.person}`)
      }
    }
    return null
  }

  const listChannelsPage = async (
    entry: MountedBoard,
    profileName: string,
    query: string,
  ): Promise<{ readonly ok: true; readonly channels: Array<{ path?: string; lastIndex?: number }>; readonly next: string | null } | { readonly ok: false }> => {
    const internalBase = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}`
    const sys: HostPrincipal = { id: "sbx:user:sbx-system", kind: "person", handle: "sbx-system" }
    const res = await forwardBoard(entry, `${internalBase}/channels?${query}`, "GET", new Headers(), sys)
    if (!res.ok) return { ok: false }
    const data = (await res.json()) as { channels?: Array<{ path?: string; lastIndex?: number }>; next?: string | null }
    return { ok: true, channels: data.channels ?? [], next: typeof data.next === "string" && data.next ? data.next : null }
  }

  const channelExistsInBoard = async (
    entry: MountedBoard,
    profileName: string,
    path: string,
    includeSubchannels: boolean,
  ): Promise<{ readonly ok: true; readonly exists: boolean } | { readonly ok: false }> => {
    const pRes = await listChannelsPage(entry, profileName, `prefix=${encodeURIComponent(path)}&limit=100`)
    if (!pRes.ok) return { ok: false }
    if (pRes.channels.some((ch) => ch.path === path || (includeSubchannels && ch.path?.startsWith(`${path}/`)))) {
      return { ok: true, exists: true }
    }
    if (!includeSubchannels) return { ok: true, exists: false }
    const sRes = await listChannelsPage(entry, profileName, `prefix=${encodeURIComponent(`${path}/`)}&limit=1`)
    if (!sRes.ok) return { ok: false }
    return { ok: true, exists: sRes.channels.length > 0 }
  }

  const listAllChannelEntries = async (
    entry: MountedBoard,
    profileName: string,
    prefix?: string,
  ): Promise<Array<{ path: string; lastIndex: number }> | null> => {
    const items: Array<{ path: string; lastIndex: number }> = []
    const seen = new Set<string>()
    let after: string | null = null
    for (;;) {
      const params = new URLSearchParams({ limit: "500" })
      if (prefix) params.set("prefix", prefix)
      if (after) params.set("after", after)
      const page = await listChannelsPage(entry, profileName, params.toString())
      if (!page.ok) return null
      for (const ch of page.channels) {
        if (typeof ch.path === "string" && ch.path) {
          items.push({ path: ch.path, lastIndex: typeof ch.lastIndex === "number" ? ch.lastIndex : 0 })
        }
      }
      if (!page.next || seen.has(page.next)) break
      seen.add(page.next)
      after = page.next
    }
    return items
  }

  const listAllChannels = async (entry: MountedBoard, profileName: string, prefix?: string): Promise<string[] | null> => {
    const entries = await listAllChannelEntries(entry, profileName, prefix)
    return entries ? entries.map((e) => e.path) : null
  }

  const ensureMigrated = async (profileName: string, entry: MountedBoard): Promise<void> => {
    if (!entry.needsLegacyMigration || entry.scopesCorrupt) return
    await withScopeLock(entry, async () => {
      if (!entry.needsLegacyMigration || entry.scopesCorrupt) return
      const existing = await listAllChannelEntries(entry, profileName)
      if (existing === null) return
      existing.sort((a, b) => b.lastIndex - a.lastIndex)
      const configuredPublic = configuredPublicPatternsOf(profileName)
      let skippedForLimit = 0
      for (const ch of existing) {
        const normalized = normalizeScopePath(ch.path)
        if (!normalized || coveringScopeOf(entry, normalized)) continue
        if (isCoveredByPublic(normalized, configuredPublic) || isCoveredByPublic(normalized, [...entry.publicChannels])) continue
        if (checkAllowListHeadroom(profileName, entry, [normalized])) {
          skippedForLimit++
          continue
        }
        entry.publicChannels.add(normalized)
      }
      if (skippedForLimit > 0) {
        console.error(
          `board(${profileName}): legacy migration skipped ${skippedForLimit} channel(s) to stay within CAN_MAX; they remain visible to admins`,
        )
      }
      entry.needsLegacyMigration = false
      persistScopes(entry)
    })
  }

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

      if (auth.kind === "public") {
        const pubHeaders = new Headers(request.headers)
        pubHeaders.delete(INTERNAL_AUTH_HEADER)
        pubHeaders.delete("authorization")
        pubHeaders.delete("x-board-can")
        pubHeaders.delete("x-board-profile")
        return entry.board.fetch(new Request(request, { headers: pubHeaders }))
      }

      let pathname: string
      try {
        pathname = decodeURIComponent(new URL(request.url).pathname).replace(/\/+$/, "")
      } catch {
        return boardError(400, "invalid_request", "invalid request path encoding")
      }
      const basePrefix = `/v1/board/${profileName}`
      const sub = pathname === basePrefix || pathname.startsWith(`${basePrefix}/`) ? pathname.slice(basePrefix.length) : ""

      await ensureMigrated(profileName, entry)

      const configuredPublicPatterns = configuredPublicPatternsOf(profileName)
      const sandboxes =
        entry.scopes.size > 0 && auth.kind === "user" && !auth.admin && options.resolveSandboxes
          ? await options.resolveSandboxes(profileName, { maxAgeMs: 5_000 }).catch(() => [] as BoardSandboxRecord[])
          : []
      const origReqCan = request.headers.get("x-board-can")
      const origProfileHeader = request.headers.get("x-board-profile")
      const buildForwardHeaders = (
        requestedCan: string | null,
        extraAllowed: ReadonlyArray<string> = [],
      ): { readonly ok: true; readonly headers: Headers } | { readonly ok: false; readonly response: Response } => {
        const nextHeaders = new Headers(request.headers)
        nextHeaders.delete(INTERNAL_AUTH_HEADER)
        const allowed = allowedPatternsFor(profileName, entry, auth, sandboxes, extraAllowed)
        const narrowed = narrowFor(auth, requestedCan, allowed)
        if (!narrowed.ok) {
          return { ok: false, response: boardError(narrowed.status, narrowed.status === 400 ? "invalid_scope" : "forbidden", narrowed.reason) }
        }
        if (narrowed.can === null) nextHeaders.delete("x-board-can")
        else nextHeaders.set("x-board-can", narrowed.can)
        if (auth.kind === "sandbox") {
          nextHeaders.set("x-board-profile", pinnedSandboxProfile(auth.claims.sandbox, origProfileHeader))
        }
        return { ok: true, headers: nextHeaders }
      }

      const principal: HostPrincipal =
        auth.kind === "sandbox"
          ? { id: safePrincipalId(auth.claims.owner || auth.claims.sandbox), kind: "person", handle: safeHandle(auth.claims.owner || auth.claims.sandbox) }
          : { id: safePrincipalId(auth.person), kind: "person", handle: safeHandle(auth.person) }

      const notifyPosted = (postJson: unknown) => {
        if (!options.onMessagesPosted) return
        const messages = extractPostedMessages(postJson)
        const senderSandbox = auth.kind === "sandbox" ? auth.claims.sandbox : undefined
        if (messages.length > 0) options.onMessagesPosted(profileName, { messages, senderSandbox })
      }

      const postChannelMessage = async (
        channelPath: string,
        messageText: string,
        labels: Record<string, string> | undefined,
        fwdHeaders: Headers,
      ): Promise<{ readonly ok: true; readonly message?: Record<string, unknown> } | { readonly ok: false; readonly response: Response }> => {
        const internalBase = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}`
        const postBody = JSON.stringify({ channel: channelPath, text: messageText, ...(labels && Object.keys(labels).length ? { labels } : {}) })
        const postRes = await forwardBoard(entry, `${internalBase}/messages`, "POST", fwdHeaders, principal, postBody)
        if (!postRes.ok) return { ok: false, response: postRes }
        let postJson: Record<string, unknown> = {}
        try {
          postJson = (await postRes.json()) as Record<string, unknown>
        } catch {
          return { ok: true }
        }
        notifyPosted(postJson)
        const msg = typeof postJson.message === "object" && postJson.message !== null ? (postJson.message as Record<string, unknown>) : undefined
        return { ok: true, ...(msg ? { message: msg } : {}) }
      }

      const resolveSandboxesForMentions = async (): Promise<ReadonlyArray<BoardSandboxRecord>> => {
        if (!options.resolveSandboxes) return []
        return options.resolveSandboxes(profileName, { maxAgeMs: 5_000 }).catch(() => [] as BoardSandboxRecord[])
      }

      const checkBaseAccess = (path: string, requireRead: boolean): Response | null => {
        const baseCheck = narrowFor(auth, origReqCan, undefined)
        if (!baseCheck.ok) return boardError(baseCheck.status, baseCheck.status === 400 ? "invalid_scope" : "forbidden", baseCheck.reason)
        const baseAccess = compileAccess(baseCheck.can ? parseCan(baseCheck.can) : { "*": "all" })
        if ((requireRead && !baseAccess.can("read", path)) || !baseAccess.can("post", path)) {
          return boardError(403, "forbidden", `this token lacks ${requireRead ? "read+post" : "post"} permission on ${path}`)
        }
        return null
      }

      // Allow /scopes management endpoints to inspect/prune scopes even if an allow-list exceeds CAN_MAX.
      if (sub === "/scopes" && (request.method === "GET" || request.method === "PATCH" || request.method === "DELETE")) {
        const baseOnly = narrowFor(auth, origReqCan, undefined)
        if (!baseOnly.ok) {
          return boardError(baseOnly.status, baseOnly.status === 400 ? "invalid_scope" : "forbidden", baseOnly.reason)
        }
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
          const corrupt = assertScopesWritable(entry)
          if (corrupt) return corrupt
          const existing = entry.scopes.get(path)
          if (existing) {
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
            if (newlyAdded.length > 0) {
              const headroom = checkAllowListHeadroom(profileName, entry, [], newlyAdded, [rule.pattern], {
                creatorAuth: auth,
                creatorSandboxes: sandboxes,
              })
              if (headroom) return headroom
            }
            entry.scopes.set(path, updated)
            persistScopes(entry)
            return { updated, newlyAdded }
          }
          if (auth.kind === "user" && auth.admin && hasSet) {
            if (overlapsPublic(path, configuredPublicPatterns)) {
              return boardError(409, "scope_conflict", `channel ${path} overlaps a public channel configured in [board] channels`)
            }
            const coveringPrefix = [...entry.publicChannels].find((p) => p.endsWith("/") && path.startsWith(p))
            if (coveringPrefix) {
              return boardError(
                409,
                "scope_conflict",
                `channel ${path} is covered by public prefix ${coveringPrefix}; restrict ${coveringPrefix.slice(0, -1)} instead`,
              )
            }
            for (const ex of entry.scopes.values()) {
              if (path === ex.path || path.startsWith(`${ex.path}/`) || ex.path.startsWith(`${path}/`)) {
                return boardError(409, "scope_conflict", `channel scope overlaps existing scope ${ex.path}`)
              }
            }
            const inPublic =
              isCoveredByPublic(path, [...entry.publicChannels]) ||
              [...entry.publicChannels].some((p) => p === `${path}/` || p.startsWith(`${path}/`))
            let existsInBoard = inPublic
            if (!existsInBoard) {
              const check = await channelExistsInBoard(entry, profileName, path, true)
              if (!check.ok) return boardError(500, "internal_error", "could not inspect existing channels before scoping")
              existsInBoard = check.exists
            }
            if (!existsInBoard) return boardError(404, "not_found", `channel scope ${path} not found`)
            const nextMembers = dedupeMembers(nextSet!)
            const pattern = `${path}/`
            const headroom = checkAllowListHeadroom(profileName, entry, [], nextMembers, [pattern], {
              creatorAuth: auth,
              creatorSandboxes: sandboxes,
            })
            if (headroom) return headroom
            entry.publicChannels.delete(path)
            entry.publicChannels.delete(`${path}/`)
            for (const p of [...entry.publicChannels]) {
              if (p.startsWith(`${path}/`)) entry.publicChannels.delete(p)
            }
            const updated: ChannelScopeRule = { path, pattern, createdBy: callerKey(auth), members: nextMembers, createdAt: new Date().toISOString() }
            entry.scopes.set(path, updated)
            persistScopes(entry)
            return { updated, newlyAdded: [] as string[] }
          }
          return boardError(404, "not_found", `channel scope ${path} not found`)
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
            const postFwd = buildForwardHeaders(origReqCan, [updatedRes.updated.pattern])
            if (!postFwd.ok) return postFwd.response
            const posted = await postChannelMessage(path, inviteText, eventLabels, postFwd.headers)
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
          const corrupt = assertScopesWritable(entry)
          if (corrupt) return corrupt
          const rule = checkEditableScope(entry, path, auth, sandboxes)
          if (rule instanceof Response) return rule
          const subchannels = await listAllChannels(entry, profileName, `${path}/`)
          if (subchannels === null) return boardError(500, "internal_error", "could not inspect subchannels before unscoping")
          const toPublic = [path, ...subchannels.map(normalizeScopePath).filter((p): p is string => p !== null)]
          const extraPublic = toPublic.filter((p) => !isCoveredByPublic(p, effectivePublicPatterns(profileName, entry)))
          if (extraPublic.length > 0) {
            const headroom = checkAllowListHeadroom(profileName, entry, extraPublic, [], [], { excludeScopePath: path })
            if (headroom) return headroom
          }
          entry.scopes.delete(path)
          for (const p of toPublic) entry.publicChannels.add(p)
          persistScopes(entry)
          return jsonResponse({ removed: path, public: true })
        })
      }

      const initialHeaders = buildForwardHeaders(origReqCan)
      if (!initialHeaders.ok) return initialHeaders.response
      const headers = initialHeaders.headers

      if (sub === "/channels" && request.method === "POST") {
        const body = await readJsonBody(request)
        if (body instanceof Response) return body
        if (body.text !== undefined && typeof body.text !== "string") return boardError(400, "invalid_request", "text must be a string")
        if (body.public !== undefined && typeof body.public !== "boolean") return boardError(400, "invalid_request", "public must be a boolean")
        if (body.public === true && body.members !== undefined) {
          return boardError(400, "invalid_request", "pass either public: true or members, not both")
        }
        const rawText = typeof body.text === "string" ? body.text.trim() : ""
        const labels = parseOptionalLabels(body.labels)
        if (labels instanceof Response) return labels
        const path = typeof body.path === "string" ? normalizeScopePath(body.path) : null
        if (!path) return boardError(400, "invalid_request", "path must be a valid non-wildcard channel path without trailing /")
        if (body.members !== undefined && overlapsPublic(path, configuredPublicPatterns)) {
          return boardError(409, "scope_conflict", `channel ${path} overlaps a public channel configured in [board] channels`)
        }

        const wantPublic = body.public === true || (body.members === undefined && isCoveredByPublic(path, configuredPublicPatterns))
        if (wantPublic) {
          const deniedBase = checkBaseAccess(path, false)
          if (deniedBase) return deniedBase
          const forwardPayload: Record<string, unknown> = { ...body }
          delete forwardPayload.text
          delete forwardPayload.labels
          delete forwardPayload.public
          delete forwardPayload.members
          const pubRes = await withScopeLock(entry, async () => {
            const corrupt = assertScopesWritable(entry)
            if (corrupt) return corrupt
            if (coveringScopeOf(entry, path)) {
              return boardError(409, "scope_conflict", `channel ${path} already exists as a scoped room; unscope it instead`)
            }
            const alreadyPublic = isCoveredByPublic(path, effectivePublicPatterns(profileName, entry))
            if (!alreadyPublic) {
              const existsCheck = await channelExistsInBoard(entry, profileName, path, false)
              if (!existsCheck.ok) return boardError(500, "internal_error", "could not inspect existing channels before creating public channel")
              if (existsCheck.exists && !(auth.kind === "user" && auth.admin)) {
                return boardError(409, "channel_exists", `channel ${path} already exists; only a profile admin can make an existing channel public`)
              }
              const headroom = checkAllowListHeadroom(profileName, entry, [path], [], [], {
                creatorAuth: auth,
                creatorSandboxes: sandboxes,
              })
              if (headroom) return headroom
              entry.publicChannels.add(path)
            }
            const fwd = buildForwardHeaders(origReqCan)
            if (!fwd.ok) {
              if (!alreadyPublic) entry.publicChannels.delete(path)
              return fwd.response
            }
            let createRes: Response
            try {
              createRes = await forwardBoard(entry, request.url, "POST", fwd.headers, principal, JSON.stringify(forwardPayload))
            } catch (err) {
              if (!alreadyPublic) entry.publicChannels.delete(path)
              throw err
            }
            const createText = await createRes.text()
            let createJson: Record<string, unknown> = {}
            try {
              createJson = createText ? (JSON.parse(createText) as Record<string, unknown>) : {}
            } catch {
              if (!createRes.ok && !alreadyPublic) entry.publicChannels.delete(path)
              else if (!alreadyPublic) persistScopes(entry)
              return new Response(createText, { status: createRes.status, headers: createRes.headers })
            }
            if (!createRes.ok) {
              if (!alreadyPublic) entry.publicChannels.delete(path)
              return jsonResponse(createJson, createRes.status)
            }
            if (!alreadyPublic && createJson.created === false && !(auth.kind === "user" && auth.admin)) {
              entry.publicChannels.delete(path)
              return boardError(409, "channel_exists", `channel ${path} already exists; only a profile admin can make an existing channel public`)
            }
            if (!alreadyPublic) persistScopes(entry)
            return { createJson, status: createRes.status, fwdHeaders: fwd.headers }
          })
          if (pubRes instanceof Response) return pubRes
          const { createJson, status, fwdHeaders } = pubRes
          if (!rawText) return jsonResponse({ ...createJson, public: true }, status)
          const createdPath = typeof (createJson.channel as { path?: unknown } | undefined)?.path === "string"
            ? (createJson.channel as { path: string }).path
            : path
          const posted = await postChannelMessage(createdPath, rawText, labels, fwdHeaders)
          if (!posted.ok) return posted.response
          return jsonResponse({ ...createJson, public: true, ...(posted.message ? { message: posted.message } : {}) }, status)
        }

        let rawMembers: string[]
        if (body.members !== undefined) {
          const parsed = parseMembers(body.members, "members")
          if (parsed instanceof Response) return parsed
          rawMembers = parsed
        } else if (rawText) {
          const resolved = await resolveSandboxesForMentions()
          rawMembers = extractMentionedSandboxes(rawText, resolved, Boolean(options.resolveSandboxes))
        } else {
          rawMembers = []
        }

        const deniedBase = checkBaseAccess(path, true)
        if (deniedBase) return deniedBase

        const createdRes = await withScopeLock(entry, async () => {
          const corrupt = assertScopesWritable(entry)
          if (corrupt) return corrupt
          for (const ex of entry.scopes.values()) {
            if (path === ex.path || path.startsWith(`${ex.path}/`) || ex.path.startsWith(`${path}/`)) {
              return boardError(409, "scope_conflict", `channel scope overlaps existing scope ${ex.path}`)
            }
          }
          const publicPatterns = effectivePublicPatterns(profileName, entry)
          if (isCoveredByPublic(path, publicPatterns)) {
            return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
          }
          if (overlapsPublic(path, publicPatterns)) {
            return boardError(409, "scope_conflict", `channel scope overlaps public channel under ${path}/`)
          }
          const existsCheck = await channelExistsInBoard(entry, profileName, path, true)
          if (!existsCheck.ok) return boardError(500, "internal_error", "could not inspect existing channels before scoping")
          if (existsCheck.exists) {
            return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
          }

          const members = dedupeMembers(auth.kind === "sandbox" ? [auth.claims.sandbox, ...rawMembers] : rawMembers)
          const rule: ChannelScopeRule = { path, pattern: `${path}/`, createdBy: callerKey(auth), members, createdAt: new Date().toISOString() }
          const headroom = checkAllowListHeadroom(profileName, entry, [], members, [rule.pattern], {
            creatorAuth: auth,
            creatorSandboxes: sandboxes,
          })
          if (headroom) return headroom

          entry.scopes.set(path, rule)
          const fwd = buildForwardHeaders(origReqCan, [rule.pattern])
          if (!fwd.ok) {
            entry.scopes.delete(path)
            return fwd.response
          }
          const internalBase = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}`
          let createRes: Response
          try {
            createRes = await forwardBoard(entry, `${internalBase}/channels`, "POST", fwd.headers, principal, JSON.stringify({ path }))
          } catch (err) {
            entry.scopes.delete(path)
            throw err
          }
          const createText = await createRes.text()
          let createJson: Record<string, unknown> = {}
          try {
            createJson = createText ? (JSON.parse(createText) as Record<string, unknown>) : {}
          } catch {
            if (!createRes.ok) entry.scopes.delete(path)
            else persistScopes(entry)
            return new Response(createText, { status: createRes.status, headers: createRes.headers })
          }
          if (!createRes.ok) {
            entry.scopes.delete(path)
            return jsonResponse(createJson, createRes.status)
          }
          if (createJson.created === false) {
            entry.scopes.delete(path)
            return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
          }

          persistScopes(entry)
          return { createJson, status: createRes.status, rule, fwdHeaders: fwd.headers }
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
            const posted = await postChannelMessage(path, inviteText, eventLabels, createdRes.fwdHeaders)
            if (posted.ok) inviteMessage = posted.message
            else if (rawText) return posted.response
          }
        }
        return jsonResponse({ ...createdRes.createJson, scope: createdRes.rule, ...(inviteMessage ? { message: inviteMessage } : {}) }, createdRes.status)
      }

      if (request.method === "POST" && (sub === "/messages" || sub === "/tasks" || sub === "/tasks/batch")) {
        const body = await readJsonBody(request)
        if (body instanceof Response) return body
        if (body.public !== undefined && typeof body.public !== "boolean") return boardError(400, "invalid_request", "public must be a boolean")
        if (body.public === true && body.members !== undefined) {
          return boardError(400, "invalid_request", "pass either public: true or members, not both")
        }
        let explicitMembers: string[] | undefined
        if (body.members !== undefined) {
          const parsed = parseMembers(body.members, "members")
          if (parsed instanceof Response) return parsed
          explicitMembers = parsed
        }
        const rawChannel = typeof body.channel === "string" ? body.channel : ""
        const hasRe = body.re !== undefined && body.re !== null && String(body.re).trim() !== ""
        const cleanBody: Record<string, unknown> = { ...body }
        delete cleanBody.public
        delete cleanBody.members

        if (rawChannel && !hasRe) {
          const path = normalizeScopePath(rawChannel)
          if (!path) return boardError(400, "invalid_request", "channel must be a valid non-wildcard channel path without trailing /")
          const wantPublic = body.public === true

          // Fast path outside scopeLock for already-known channels.
          freshScopes(entry)
          const fastScope = coveringScopeOf(entry, path)
          const fastPublic = isCoveredByPublic(path, effectivePublicPatterns(profileName, entry))
          if (fastScope || fastPublic) {
            if (fastScope && wantPublic) return boardError(409, "scope_conflict", `channel ${path} is scoped; unscope it to make it public`)
            if (explicitMembers !== undefined) {
              return boardError(409, "channel_exists", fastScope ? `channel ${path} already exists; use PATCH /scopes to update members` : `channel ${path} already exists as public`)
            }
            const fwd = buildForwardHeaders(origReqCan)
            if (!fwd.ok) return fwd.response
            const response = await forwardBoard(entry, request.url, "POST", fwd.headers, principal, JSON.stringify(cleanBody))
            if (options.onMessagesPosted && response.ok) {
              void response
                .clone()
                .json()
                .then((data) => notifyPosted(data))
                .catch(() => {})
            }
            return response
          }

          let preResolvedSandboxes: ReadonlyArray<BoardSandboxRecord> = []
          if (!wantPublic && explicitMembers === undefined && options.resolveSandboxes) {
            preResolvedSandboxes = await resolveSandboxesForMentions()
          }

          const mentionSourceText = (): string => {
            if (sub === "/tasks/batch" && Array.isArray(body.tasks)) {
              return body.tasks
                .map((t) => (typeof t === "object" && t !== null && typeof (t as { text?: unknown }).text === "string" ? (t as { text: string }).text : ""))
                .filter(Boolean)
                .join("\n")
            }
            return typeof body.text === "string" ? body.text : ""
          }

          const created = await withScopeLock(
            entry,
            async (): Promise<
              | Response
              | { readonly forwardOutside: true; readonly fwdHeaders: Headers }
              | { readonly forwardOutside: false; readonly response: Response; readonly createdScope?: ChannelScopeRule }
            > => {
              const existingScope = coveringScopeOf(entry, path)
              const publicPatterns = effectivePublicPatterns(profileName, entry)
              const existingPublic = isCoveredByPublic(path, publicPatterns)
              if (existingScope || existingPublic) {
                if (existingScope && wantPublic) return boardError(409, "scope_conflict", `channel ${path} is scoped; unscope it to make it public`)
                if (explicitMembers !== undefined) {
                  return boardError(409, "channel_exists", existingScope ? `channel ${path} already exists; use PATCH /scopes to update members` : `channel ${path} already exists as public`)
                }
                const fwd = buildForwardHeaders(origReqCan)
                if (!fwd.ok) return fwd.response
                return { forwardOutside: true, fwdHeaders: fwd.headers }
              }

              const corrupt = assertScopesWritable(entry)
              if (corrupt) return corrupt

              const deniedBase = checkBaseAccess(path, !wantPublic)
              if (deniedBase) return deniedBase

              const existsCheck = await channelExistsInBoard(entry, profileName, path, !wantPublic)
              if (!existsCheck.ok) return boardError(500, "internal_error", "could not inspect existing channels before posting")
              if (existsCheck.exists && (!wantPublic || !(auth.kind === "user" && auth.admin))) {
                return boardError(409, "channel_exists", `channel ${path} already exists`)
              }

              if (wantPublic) {
                const headroom = checkAllowListHeadroom(profileName, entry, [path], [], [], {
                  creatorAuth: auth,
                  creatorSandboxes: sandboxes,
                })
                if (headroom) return headroom
                entry.publicChannels.add(path)
                const fwd = buildForwardHeaders(origReqCan)
                if (!fwd.ok) {
                  entry.publicChannels.delete(path)
                  return fwd.response
                }
                let response: Response
                try {
                  response = await forwardBoard(entry, request.url, "POST", fwd.headers, principal, JSON.stringify(cleanBody))
                } catch (err) {
                  entry.publicChannels.delete(path)
                  throw err
                }
                if (!response.ok) {
                  entry.publicChannels.delete(path)
                  return response
                }
                persistScopes(entry)
                return { forwardOutside: false, response }
              }

              for (const ex of entry.scopes.values()) {
                if (ex.path.startsWith(`${path}/`)) {
                  return boardError(409, "scope_conflict", `channel scope overlaps existing scope ${ex.path}`)
                }
              }
              if (overlapsPublic(path, publicPatterns)) {
                return boardError(409, "scope_conflict", `channel scope overlaps public channel under ${path}/`)
              }
              const rawMembers =
                explicitMembers !== undefined
                  ? explicitMembers
                  : extractMentionedSandboxes(mentionSourceText(), preResolvedSandboxes, Boolean(options.resolveSandboxes))
              const members = dedupeMembers(auth.kind === "sandbox" ? [auth.claims.sandbox, ...rawMembers] : rawMembers)
              const rule: ChannelScopeRule = { path, pattern: `${path}/`, createdBy: callerKey(auth), members, createdAt: new Date().toISOString() }
              const headroom = checkAllowListHeadroom(profileName, entry, [], members, [rule.pattern], {
                creatorAuth: auth,
                creatorSandboxes: sandboxes,
              })
              if (headroom) return headroom

              entry.scopes.set(path, rule)
              const fwd = buildForwardHeaders(origReqCan, [rule.pattern])
              if (!fwd.ok) {
                entry.scopes.delete(path)
                return fwd.response
              }
              let response: Response
              try {
                response = await forwardBoard(entry, request.url, "POST", fwd.headers, principal, JSON.stringify(cleanBody))
              } catch (err) {
                entry.scopes.delete(path)
                throw err
              }
              if (!response.ok) {
                entry.scopes.delete(path)
                return response
              }
              persistScopes(entry)
              return { forwardOutside: false, response, createdScope: rule }
            },
          )
          if (created instanceof Response) return created
          if (created.forwardOutside) {
            const response = await forwardBoard(entry, request.url, "POST", created.fwdHeaders, principal, JSON.stringify(cleanBody))
            if (options.onMessagesPosted && response.ok) {
              void response
                .clone()
                .json()
                .then((data) => notifyPosted(data))
                .catch(() => {})
            }
            return response
          }
          const respText = await created.response.text()
          let respJson: unknown
          try {
            respJson = respText ? JSON.parse(respText) : {}
          } catch {
            return new Response(respText, { status: created.response.status, headers: created.response.headers })
          }
          notifyPosted(respJson)
          if (created.createdScope && typeof respJson === "object" && respJson !== null && !Array.isArray(respJson)) {
            return jsonResponse({ ...(respJson as Record<string, unknown>), scope: created.createdScope }, created.response.status)
          }
          return new Response(respText, { status: created.response.status, headers: created.response.headers })
        }

        if (body.public !== undefined || body.members !== undefined) {
          return boardError(400, "invalid_request", "public and members only apply when creating a new channel (not replies)")
        }
        const response = await forwardBoard(entry, request.url, "POST", headers, principal, JSON.stringify(cleanBody))
        if (options.onMessagesPosted && response.ok) {
          void response
            .clone()
            .json()
            .then((data) => notifyPosted(data))
            .catch(() => {})
        }
        return response
      }

      return forwardBoard(entry, request, request.method, headers, principal)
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
        return isFeed && answer.ok && !answer.headers.get("content-type")?.includes("event-stream") && !log.isClosed ? saysItWakes(answer) : answer
      } finally {
        if (request.method !== "GET" && request.method !== "HEAD") log.look(true)
      }
    },
  }
}
