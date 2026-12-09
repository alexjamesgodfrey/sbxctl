/**
 * Per-profile `@vercel/board` host mounted inside the sbxctl control plane (`sbx serve`).
 * Maps verified sbxctl identities (OIDC callers, internal control-plane tokens, and scoped
 * per-boot sandbox tokens) into `@vercel/board` `HostPrincipal`s with strict `x-board-can`
 * scope enforcement, pinned sandbox `x-board-profile`, ad-hoc channel membership scoping,
 * mention settlement, and wake hooks.
 */
import { board, type Board, type Middleware } from "@vercel/board"
import { CAN_MAX, compileAccess, parseCan, type HostPrincipal } from "@vercel/board/access"
import { local, type LocalBackend } from "@vercel/board/backend-local"
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { STATE_DIR } from "../core/host.ts"
import {
  DEFAULT_SANDBOX_CAN,
  NON_ADMIN_USER_CAN,
  narrowCanHeader,
  sanitizeBoardProfile,
  type BoardSandboxTokenClaims,
} from "./board-token.ts"

const INTERNAL_AUTH_HEADER = "x-sbx-board-auth-id"
const FENCED_CODE_RE = /```[\s\S]*?```/g
const INLINE_CODE_RE = /`[^`\n]*`/g
const BRACKET_MENTION_RE = /(?<![\w@.-])@\[([^\]\n]+)\]/g
const SANDBOX_MENTION_RE = /(?<![\w@.-])@([a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9_-]*)?)(?![\w/-]|\.[a-z0-9])/gi
const EMAIL_RE = /^[^\s@:]+@[^\s@:]+$/
const AVATAR_PARAM_RE = /;\s*avatar="([^"]+)"/i

export type BoardRequestAuth =
  | { readonly kind: "public" }
  | { readonly kind: "sandbox"; readonly claims: BoardSandboxTokenClaims }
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
  /** Directory where per-profile SQLite boards live (`local({ dir })`). Default `<STATE_DIR>/board`. */
  readonly dir?: string
  /** In-memory SQLite boards for tests (`local({ memory: true })`). */
  readonly memory?: boolean
  /** Public base URL of the control plane (e.g. `https://ctrl.example.com`) for discovery metadata. */
  readonly publicBaseUrl?: string
  /** Lookup current sandboxes in a profile so `@sandbox` / `@owner/sandbox` mentions settle to exact actors even while sleeping. */
  readonly resolveSandboxes?: (profileName: string, opts?: { readonly maxAgeMs?: number }) => Promise<ReadonlyArray<BoardSandboxRecord>>
  /** Fired asynchronously after 2xx message or task creation responses so sleeping recipients can be woken. */
  readonly onMessagesPosted?: (
    profileName: string,
    event: { readonly messages: ReadonlyArray<BoardPostedMessage>; readonly senderSandbox?: string },
  ) => void
}

export interface BoardHost {
  readonly handleRequest: (profileName: string, request: Request, auth: BoardRequestAuth) => Promise<Response>
  readonly close: () => Promise<void>
}

interface MountedBoard {
  readonly board: Board
  readonly backend: LocalBackend
  readonly scopes: Map<string, ChannelScopeRule>
  readonly scopesPath: string | null
  scopeLock: Promise<void>
}

const jsonResponse = (data: unknown, status = 200): Response =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  })

const boardError = (status: number, code: string, message: string): Response =>
  jsonResponse({ error: { code, message } }, status)

const safePrincipalId = (who: string): string => {
  const slug =
    who
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 120) || "user"
  return `sbx:user:${slug}`
}

const safeHandle = (who: string): string => {
  const clean = who.trim().replace(/\s+/g, "-").slice(0, 64)
  return clean || "user"
}

export const sandboxActorId = (owner: string, sandbox: string): string =>
  `${safePrincipalId(owner || sandbox)}+${sanitizeBoardProfile(sandbox)}`

const pinnedSandboxProfileHeader = (sandboxName: string, rawHeader: string | null): string => {
  const pinned = sanitizeBoardProfile(sandboxName)
  const avatarMatch = rawHeader ? AVATAR_PARAM_RE.exec(rawHeader) : null
  const avatar = avatarMatch?.[1]?.trim()
  if (avatar && /^https?:\/\/[^\s"]+$/i.test(avatar)) {
    return `${pinned}; avatar="${avatar}"`
  }
  return pinned
}

const ownerAliasesOf = (owner: string): string[] => {
  const clean = owner.trim().toLowerCase()
  if (!clean) return []
  const handle = safeHandle(owner).toLowerCase()
  const slug = safePrincipalId(owner).slice("sbx:user:".length)
  return [...new Set([clean, handle, slug])]
}

const ownersMatch = (a: string, b: string): boolean => {
  const aliasesA = ownerAliasesOf(a)
  if (!aliasesA.length) return false
  const aliasesB = new Set(ownerAliasesOf(b))
  return aliasesA.some((alias) => aliasesB.has(alias))
}

/**
 * Resolve bare (`@sandbox`, `@owner/sandbox`) and bracketed (`@[sandbox]`, `@[agent a]`,
 * `@[owner/sandbox]`, `@[owner]`) prose mentions into exact `@[actor-id]` mentions so
 * `@vercel/board` notifies sleeping sandboxes even before they have ever posted.
 */
export const rewriteSandboxMentions = (text: string, sandboxes: ReadonlyArray<BoardSandboxRecord>): string => {
  if (!sandboxes.length) return text

  // Blank fenced code blocks and inline code first so indices stay aligned with `text`.
  const blank = (raw: string, re: RegExp) => raw.replace(re, (m) => " ".repeat(m.length))
  let prose = blank(blank(text, FENCED_CODE_RE), INLINE_CODE_RE)
  const allOwnerHandles = new Set(sandboxes.flatMap((s) => (s.owner ? ownerAliasesOf(s.owner) : [])))

  const resolveMentionToken = (rawToken: string, allowOwnerMatch: boolean): string | null => {
    const clean = rawToken.trim()
    if (!clean) return null
    const slash = clean.indexOf("/")
    if (slash > 0) {
      const wantOwner = clean.slice(0, slash).trim().toLowerCase()
      const rawSbx = clean.slice(slash + 1).trim()
      const wantSbx = rawSbx.toLowerCase()
      const wantSanitized = sanitizeBoardProfile(rawSbx).toLowerCase()
      if (!wantOwner || !wantSbx) return null
      const matches = sandboxes.filter(
        (s) =>
          s.owner &&
          ownerAliasesOf(s.owner).includes(wantOwner) &&
          (s.name.toLowerCase() === wantSbx ||
            sanitizeBoardProfile(s.name).toLowerCase() === wantSbx ||
            sanitizeBoardProfile(s.name).toLowerCase() === wantSanitized),
      )
      if (matches.length !== 1) return null
      const resolved = matches[0]!
      return sandboxActorId(resolved.owner || resolved.name, resolved.name)
    }

    const want = clean.toLowerCase()
    const wantSanitized = sanitizeBoardProfile(clean).toLowerCase()
    if (!allOwnerHandles.has(want)) {
      const exact = sandboxes.filter(
        (s) => s.name.toLowerCase() === want || sanitizeBoardProfile(s.name).toLowerCase() === want,
      )
      if (exact.length === 1) {
        const resolved = exact[0]!
        return sandboxActorId(resolved.owner || resolved.name, resolved.name)
      }
      if (exact.length === 0 && wantSanitized !== want && !allOwnerHandles.has(wantSanitized)) {
        const bySanitized = sandboxes.filter(
          (s) => s.name.toLowerCase() === wantSanitized || sanitizeBoardProfile(s.name).toLowerCase() === wantSanitized,
        )
        if (bySanitized.length === 1) {
          const resolved = bySanitized[0]!
          return sandboxActorId(resolved.owner || resolved.name, resolved.name)
        }
      }
    }

    if (allowOwnerMatch && allOwnerHandles.has(want)) {
      const owners = [
        ...new Set(sandboxes.map((s) => s.owner?.trim() ?? "").filter((o) => o && ownerAliasesOf(o).includes(want))),
      ]
      const principalIds = [...new Set(owners.map((o) => safePrincipalId(o)))]
      if (principalIds.length === 1) return principalIds[0]!
    }
    return null
  }

  const edits: Array<{ readonly start: number; readonly end: number; readonly replacement: string }> = []
  for (const match of prose.matchAll(BRACKET_MENTION_RE)) {
    const inner = match[1]?.trim() ?? ""
    if (!inner || inner.includes(":") || EMAIL_RE.test(inner) || match.index === undefined) continue
    const actor = resolveMentionToken(inner, true)
    if (!actor || /[\s\]]/.test(actor)) continue
    edits.push({ start: match.index, end: match.index + match[0].length, replacement: `@[${actor}]` })
  }

  // Blank bracketed mentions before scanning bare handles so `@[bo/c]` isn't matched a second time.
  prose = blank(prose, BRACKET_MENTION_RE)

  for (const match of prose.matchAll(SANDBOX_MENTION_RE)) {
    const token = match[1]?.trim() ?? ""
    if (!token || match.index === undefined) continue
    const actor = resolveMentionToken(token, false)
    if (!actor || /[\s\]]/.test(actor)) continue
    edits.push({ start: match.index, end: match.index + match[0].length, replacement: `@[${actor}]` })
  }

  if (!edits.length) return text
  edits.sort((a, b) => a.start - b.start)
  let out = ""
  let cursor = 0
  for (const edit of edits) {
    out += text.slice(cursor, edit.start) + edit.replacement
    cursor = edit.end
  }
  return out + text.slice(cursor)
}

const normalizeScopePath = (raw: string): string | null => {
  const clean = raw.trim().replace(/^#+/, "")
  if (!clean || clean.length > 128) return null
  if (clean.startsWith("/") || clean.endsWith("/") || clean.includes("*") || clean.includes("..") || clean.includes("//")) {
    return null
  }
  if (/[\s\x00-\x1f\x7f]/.test(clean)) return null
  try {
    parseCan(`${clean}/=read`)
  } catch {
    return null
  }
  return clean
}

const normalizeMemberName = (raw: unknown): string | null => {
  if (typeof raw !== "string") return null
  let clean = raw.trim()
  if (/^@\[[^\]]+\]$/.test(clean)) clean = clean.slice(2, -1).trim()
  clean = clean.replace(/^@+/, "")
  if (clean.includes("/")) clean = clean.slice(clean.lastIndexOf("/") + 1).trim()
  if (!clean || clean.length > 64 || clean.includes("*") || /[\s:\x00-\x1f\x7f]/.test(clean)) return null
  return clean
}

const dedupeMembers = (members: ReadonlyArray<string>): string[] => {
  const seen = new Set<string>()
  const out: string[] = []
  for (const m of members) {
    const k = m.toLowerCase()
    if (seen.has(k)) continue
    seen.add(k)
    out.push(m)
  }
  return out
}

const sandboxMatchesMember = (sandboxName: string, member: string): boolean => {
  const want = member.toLowerCase()
  return sandboxName.toLowerCase() === want || sanitizeBoardProfile(sandboxName).toLowerCase() === want
}

type AuthedRequestAuth = Exclude<BoardRequestAuth, { kind: "public" }>

const callerKey = (auth: AuthedRequestAuth): string =>
  auth.kind === "sandbox" ? `sandbox:${auth.claims.sandbox.toLowerCase()}` : `user:${safePrincipalId(auth.person)}`

const scopesOverlap = (a: string, b: string): boolean => a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

const canAccessScope = (
  rule: ChannelScopeRule,
  auth: AuthedRequestAuth,
  profileSandboxes: ReadonlyArray<BoardSandboxRecord> = [],
): boolean => {
  if (auth.kind === "user" && auth.admin) return true
  if (auth.kind === "sandbox") {
    return rule.members.some((m) => sandboxMatchesMember(auth.claims.sandbox, m))
  }
  if (rule.createdBy === callerKey(auth)) return true
  return profileSandboxes.some(
    (s) => s.owner && ownersMatch(s.owner, auth.person) && rule.members.some((m) => sandboxMatchesMember(s.name, m)),
  )
}

const canModifyScope = (rule: ChannelScopeRule, auth: AuthedRequestAuth): boolean =>
  (auth.kind === "user" && auth.admin) || rule.createdBy === callerKey(auth)

const loadScopes = (scopesPath: string | null): Map<string, ChannelScopeRule> => {
  const map = new Map<string, ChannelScopeRule>()
  if (!scopesPath || !existsSync(scopesPath)) return map
  try {
    const raw = JSON.parse(readFileSync(scopesPath, "utf8")) as { scopes?: unknown }
    if (!Array.isArray(raw?.scopes)) return map
    for (const item of raw.scopes) {
      if (typeof item !== "object" || item === null) continue
      const row = item as Record<string, unknown>
      const path = typeof row.path === "string" ? normalizeScopePath(row.path) : null
      if (!path || !Array.isArray(row.members)) continue
      const members = dedupeMembers(row.members.map(normalizeMemberName).filter((m): m is string => m !== null))
      const createdBy = typeof row.createdBy === "string" ? row.createdBy : ""
      const createdAt = typeof row.createdAt === "string" ? row.createdAt : new Date().toISOString()
      map.set(path, {
        path,
        pattern: `${path}/`,
        createdBy,
        members,
        createdAt,
      })
    }
  } catch {
    // Ignore malformed scopes file and start with empty scopes map.
  }
  return map
}

const saveScopes = (scopesPath: string | null, scopes: ReadonlyMap<string, ChannelScopeRule>): void => {
  if (!scopesPath) return
  mkdirSync(dirname(scopesPath), { recursive: true })
  const tmp = `${scopesPath}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, JSON.stringify({ version: 1, scopes: [...scopes.values()] }, null, 2) + "\n", { mode: 0o600 })
  renameSync(tmp, scopesPath)
}

const withScopeLock = async <T>(entry: MountedBoard, fn: () => Promise<T>): Promise<T> => {
  const prev = entry.scopeLock
  let release!: () => void
  entry.scopeLock = new Promise<void>((resolve) => {
    release = resolve
  })
  await prev
  try {
    return await fn()
  } finally {
    release()
  }
}

const readJsonBody = async (
  request: Request,
): Promise<{ readonly ok: true; readonly body: Record<string, unknown> } | { readonly ok: false; readonly response: Response }> => {
  const raw = await request.text()
  if (!raw.trim()) return { ok: true, body: {} }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { ok: false, response: boardError(400, "invalid_request", "request body must be valid JSON") }
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, response: boardError(400, "invalid_request", "request body must be a JSON object") }
  }
  return { ok: true, body: parsed as Record<string, unknown> }
}

const extractPostedMessages = (data: unknown): BoardPostedMessage[] => {
  if (typeof data !== "object" || data === null) return []
  const obj = data as Record<string, unknown>
  const candidates: unknown[] = []
  if (obj.message) candidates.push(obj.message)
  if (obj.task) candidates.push(obj.task)
  if (Array.isArray(obj.tasks)) candidates.push(...obj.tasks)
  const out: BoardPostedMessage[] = []
  for (const item of candidates) {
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
    if (existing) return existing

    const basePath = `/v1/board/${profileName}`
    let backend: LocalBackend
    let scopesPath: string | null = null
    if (memory) {
      backend = local({ memory: true })
    } else {
      const profileDir = join(baseDir, profileName)
      mkdirSync(profileDir, { recursive: true })
      backend = local({ dir: profileDir })
      scopesPath = join(profileDir, "sbx-scopes.json")
    }

    const settleMiddleware: Middleware = async ({ write, next }) => {
      if ((write.kind === "post" || write.kind === "edit") && options.resolveSandboxes && /@(?:[a-z0-9]|\[)/i.test(write.text)) {
        try {
          const sandboxes = await options.resolveSandboxes(profileName, { maxAgeMs: 5_000 })
          const rewritten = rewriteSandboxMentions(write.text, sandboxes)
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

    const boardPublicUrl = publicOrigin ? `${publicOrigin}${basePath}` : `${new URL(requestUrl).origin}${basePath}`
    const b = board({
      backend,
      name: profileName,
      basePath,
      url: boardPublicUrl,
      middleware: [settleMiddleware],
      authenticate: (authReq) => {
        const nonce = authReq.headers.get(INTERNAL_AUTH_HEADER)
        if (!nonce) return null
        const principal = pending.get(nonce) ?? null
        pending.delete(nonce)
        return principal
      },
    })
    const entry: MountedBoard = {
      board: b,
      backend,
      scopes: loadScopes(scopesPath),
      scopesPath,
      scopeLock: Promise.resolve(),
    }
    mounted.set(profileName, entry)
    return entry
  }

  const fetchBoardInternal = async (
    entry: MountedBoard,
    profileName: string,
    path: string,
    principal: HostPrincipal,
    init: { readonly method?: string; readonly headers?: Headers; readonly body?: string } = {},
  ): Promise<Response> => {
    const nonce = randomBytes(16).toString("hex")
    const headers = new Headers(init.headers)
    headers.set(INTERNAL_AUTH_HEADER, nonce)
    if (!headers.get("authorization")) headers.set("authorization", "Bearer sbx-authenticated")
    pending.set(nonce, principal)
    try {
      const url = `http://127.0.0.1/v1/board/${encodeURIComponent(profileName)}${path}`
      return await entry.board.fetch(new Request(url, { method: init.method ?? "GET", headers, body: init.body }))
    } finally {
      pending.delete(nonce)
    }
  }

  const principalFor = (auth: AuthedRequestAuth): HostPrincipal =>
    auth.kind === "sandbox"
      ? {
          id: safePrincipalId(auth.claims.owner || auth.claims.sandbox),
          kind: "person",
          handle: safeHandle(auth.claims.owner || auth.claims.sandbox),
        }
      : {
          id: safePrincipalId(auth.person),
          kind: "person",
          handle: safeHandle(auth.person),
        }

  const resolveUserSandboxes = async (
    profileName: string,
    auth: AuthedRequestAuth,
    entry: MountedBoard,
  ): Promise<ReadonlyArray<BoardSandboxRecord>> => {
    if (entry.scopes.size === 0 || auth.kind !== "user" || auth.admin || !options.resolveSandboxes) return []
    try {
      return await options.resolveSandboxes(profileName, { maxAgeMs: 5_000 })
    } catch {
      return []
    }
  }

  const narrowForAuth = (
    auth: AuthedRequestAuth,
    requestedCan: string | null,
    deniedPatterns: ReadonlyArray<string>,
  ) =>
    auth.kind === "sandbox"
      ? narrowCanHeader(auth.claims.can, requestedCan, { allowManage: false, allowSync: false, deniedPatterns })
      : narrowCanHeader(NON_ADMIN_USER_CAN, requestedCan, { allowManage: auth.admin, allowSync: true, deniedPatterns })

  const deniedPatternsFor = (
    entry: MountedBoard,
    auth: AuthedRequestAuth,
    profileSandboxes: ReadonlyArray<BoardSandboxRecord>,
  ): string[] => {
    if (entry.scopes.size === 0 || (auth.kind === "user" && auth.admin)) return []
    const denied: string[] = []
    for (const rule of entry.scopes.values()) {
      if (!canAccessScope(rule, auth, profileSandboxes)) denied.push(rule.pattern)
    }
    return denied
  }

  return {
    handleRequest: async (profileName, request, auth) => {
      const entry = getOrMount(profileName, request.url)
      const headers = new Headers(request.headers)
      // Always strip any caller-supplied internal auth nonce header before processing.
      headers.delete(INTERNAL_AUTH_HEADER)

      if (auth.kind === "public") {
        headers.delete("authorization")
        headers.delete("x-board-can")
        headers.delete("x-board-profile")
        const cloned = new Request(request, { headers })
        return entry.board.fetch(cloned)
      }

      const parsedUrl = new URL(request.url)
      let pathname = parsedUrl.pathname
      try {
        pathname = decodeURIComponent(pathname)
      } catch {
        return boardError(400, "invalid_request", "invalid request path encoding")
      }
      pathname = pathname.replace(/\/+$/, "")
      const basePrefix = `/v1/board/${profileName}`
      const sub = pathname === basePrefix || pathname.startsWith(`${basePrefix}/`) ? pathname.slice(basePrefix.length) : ""

      const profileSandboxes = await resolveUserSandboxes(profileName, auth, entry)
      const deniedPatterns = deniedPatternsFor(entry, auth, profileSandboxes)
      const narrowed = narrowForAuth(auth, headers.get("x-board-can"), deniedPatterns)
      if (!narrowed.ok) {
        return boardError(narrowed.status, narrowed.status === 400 ? "invalid_scope" : "forbidden", narrowed.reason)
      }

      if (narrowed.can === null) headers.delete("x-board-can")
      else headers.set("x-board-can", narrowed.can)

      const principal = principalFor(auth)
      if (auth.kind === "sandbox") {
        // Pin sandbox callers to their own sandbox actor name so they cannot impersonate siblings.
        headers.set("x-board-profile", pinnedSandboxProfileHeader(auth.claims.sandbox, headers.get("x-board-profile")))
      }

      // Scoped channel management routes handled by `board-host` (keeping `manage` / `sync` off sandboxes).
      if (sub === "/scopes" && request.method === "GET") {
        const visible = [...entry.scopes.values()].filter((rule) => canAccessScope(rule, auth, profileSandboxes))
        return jsonResponse({ scopes: visible })
      }

      if (sub === "/scopes" && request.method === "PATCH") {
        const parsed = await readJsonBody(request)
        if (!parsed.ok) return parsed.response
        const body = parsed.body
        const path = typeof body.path === "string" ? normalizeScopePath(body.path) : null
        if (!path) return boardError(400, "invalid_request", "path must be a valid channel path")
        const hasMembers = body.members !== undefined
        const hasAdd = body.add !== undefined
        const hasRemove = body.remove !== undefined
        if (!hasMembers && !hasAdd && !hasRemove) {
          return boardError(400, "invalid_request", "provide members, add, or remove to update channel members")
        }
        if (hasMembers && (hasAdd || hasRemove)) {
          return boardError(400, "invalid_request", "pass either members or add/remove, not both")
        }
        const parseMemberList = (val: unknown, field: string): string[] | Response => {
          if (!Array.isArray(val)) return boardError(400, "invalid_request", `${field} must be an array of sandbox names`)
          const out: string[] = []
          for (const item of val) {
            const norm = normalizeMemberName(item)
            if (!norm) return boardError(400, "invalid_request", `invalid member ${JSON.stringify(item)} in ${field}`)
            out.push(norm)
          }
          return out
        }
        const nextSet = hasMembers ? parseMemberList(body.members, "members") : undefined
        if (nextSet instanceof Response) return nextSet
        const toAdd = hasAdd ? parseMemberList(body.add, "add") : undefined
        if (toAdd instanceof Response) return toAdd
        const toRemove = hasRemove ? parseMemberList(body.remove, "remove") : undefined
        if (toRemove instanceof Response) return toRemove

        return withScopeLock(entry, async () => {
          const rule = entry.scopes.get(path)
          if (!rule || !canAccessScope(rule, auth, profileSandboxes)) {
            return boardError(404, "not_found", `channel scope ${path} not found`)
          }
          if (!canModifyScope(rule, auth)) {
            return boardError(403, "forbidden", `only the scope creator or a profile admin can modify ${path}`)
          }
          let nextMembers: string[]
          if (nextSet) {
            nextMembers = [...nextSet]
          } else {
            const removeSet = new Set((toRemove ?? []).map((m) => m.toLowerCase()))
            nextMembers = rule.members.filter((m) => !removeSet.has(m.toLowerCase()))
            nextMembers.push(...(toAdd ?? []))
          }
          if (auth.kind === "sandbox" && !nextMembers.some((m) => sandboxMatchesMember(auth.claims.sandbox, m))) {
            nextMembers.unshift(auth.claims.sandbox)
          }
          const updated: ChannelScopeRule = { ...rule, members: dedupeMembers(nextMembers) }
          entry.scopes.set(path, updated)
          saveScopes(entry.scopesPath, entry.scopes)
          return jsonResponse({ scope: updated })
        })
      }

      if (sub === "/scopes" && request.method === "DELETE") {
        let rawPath = parsedUrl.searchParams.get("path") ?? ""
        if (!rawPath) {
          const parsed = await readJsonBody(request)
          if (!parsed.ok) return parsed.response
          if (typeof parsed.body.path === "string") rawPath = parsed.body.path
        }
        const path = normalizeScopePath(rawPath)
        if (!path) return boardError(400, "invalid_request", "path must be a valid channel path")
        return withScopeLock(entry, async () => {
          const rule = entry.scopes.get(path)
          if (!rule || !canAccessScope(rule, auth, profileSandboxes)) {
            return boardError(404, "not_found", `channel scope ${path} not found`)
          }
          if (!canModifyScope(rule, auth)) {
            return boardError(403, "forbidden", `only the scope creator or a profile admin can remove ${path}`)
          }
          entry.scopes.delete(path)
          saveScopes(entry.scopesPath, entry.scopes)
          return jsonResponse({ removed: path })
        })
      }

      if (sub === "/channels" && request.method === "POST") {
        const parsed = await readJsonBody(request)
        if (!parsed.ok) return parsed.response
        const body = parsed.body
        if (body.members !== undefined) {
          if (!Array.isArray(body.members)) {
            return boardError(400, "invalid_request", "members must be an array of sandbox names")
          }
          const rawMembers: string[] = []
          for (const item of body.members) {
            const norm = normalizeMemberName(item)
            if (!norm) return boardError(400, "invalid_request", `invalid member ${JSON.stringify(item)}`)
            rawMembers.push(norm)
          }
          const path = typeof body.path === "string" ? normalizeScopePath(body.path) : null
          if (!path) {
            return boardError(400, "invalid_request", "path must be a valid non-wildcard channel path without trailing /")
          }

          // Check caller's base `can` (without existing-scope denies) allows creating `path` (read + post).
          const baseCheck = narrowForAuth(auth, request.headers.get("x-board-can"), [])
          if (!baseCheck.ok) {
            return boardError(baseCheck.status, baseCheck.status === 400 ? "invalid_scope" : "forbidden", baseCheck.reason)
          }
          const baseAccess = compileAccess(baseCheck.can ? parseCan(baseCheck.can) : { "*": "all" })
          if (!baseAccess.can("read", path) || !baseAccess.can("post", path)) {
            return boardError(403, "forbidden", `this token lacks read+post permission on ${path}`)
          }

          return withScopeLock(entry, async () => {
            for (const existing of entry.scopes.values()) {
              if (scopesOverlap(path, existing.path)) {
                return boardError(409, "scope_conflict", `channel scope overlaps existing scope ${existing.path}`)
              }
            }
            const nextDenied = [...entry.scopes.values()].map((r) => r.pattern).concat(`${path}/`)
            const headroom = narrowCanHeader(DEFAULT_SANDBOX_CAN, null, {
              allowManage: false,
              allowSync: false,
              deniedPatterns: nextDenied,
            })
            if (!headroom.ok || (headroom.can?.length ?? 0) > CAN_MAX - 256) {
              return boardError(409, "scope_limit", "too many active channel scopes on this board profile")
            }

            // Reject retro-hijacking of an already-existing open channel or subtree.
            const sysPrincipal: HostPrincipal = { id: "sbx:user:sbx-system", kind: "person", handle: "sbx-system" }
            const [prefixRes, subRes] = await Promise.all([
              fetchBoardInternal(entry, profileName, `/channels?prefix=${encodeURIComponent(path)}&limit=100`, sysPrincipal),
              fetchBoardInternal(entry, profileName, `/channels?prefix=${encodeURIComponent(`${path}/`)}&limit=1`, sysPrincipal),
            ])
            if (!prefixRes.ok || !subRes.ok) {
              return boardError(500, "internal_error", "could not inspect existing channels before scoping")
            }
            const prefixData = (await prefixRes.json()) as { channels?: Array<{ path?: string }> }
            const subData = (await subRes.json()) as { channels?: Array<{ path?: string }> }
            const conflict =
              (subData.channels?.length ?? 0) > 0 ||
              (prefixData.channels ?? []).some((ch) => ch.path === path || ch.path?.startsWith(`${path}/`))
            if (conflict) {
              return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
            }

            const members = dedupeMembers(auth.kind === "sandbox" ? [auth.claims.sandbox, ...rawMembers] : rawMembers)
            const fwdHeaders = new Headers(headers)
            fwdHeaders.delete("content-length")
            fwdHeaders.set("content-type", "application/json")
            const createRes = await fetchBoardInternal(entry, profileName, "/channels", principal, {
              method: "POST",
              headers: fwdHeaders,
              body: JSON.stringify({ path }),
            })
            const createText = await createRes.text()
            let createJson: Record<string, unknown> = {}
            try {
              createJson = createText ? (JSON.parse(createText) as Record<string, unknown>) : {}
            } catch {
              return new Response(createText, { status: createRes.status, headers: createRes.headers })
            }
            if (!createRes.ok) {
              return jsonResponse(createJson, createRes.status)
            }
            if (createJson.created === false) {
              return boardError(409, "channel_exists", `channel ${path} already exists; scoped channels must be created new`)
            }

            const rule: ChannelScopeRule = {
              path,
              pattern: `${path}/`,
              createdBy: callerKey(auth),
              members,
              createdAt: new Date().toISOString(),
            }
            entry.scopes.set(path, rule)
            saveScopes(entry.scopesPath, entry.scopes)
            return jsonResponse({ ...createJson, scope: rule }, createRes.status)
          })
        }

        // Plain `POST /channels` without `members` — reconstruct body since we already read the stream.
        const fwdHeaders = new Headers(headers)
        fwdHeaders.delete("content-length")
        fwdHeaders.set("content-type", "application/json")
        const nonce = randomBytes(16).toString("hex")
        pending.set(nonce, principal)
        fwdHeaders.set(INTERNAL_AUTH_HEADER, nonce)
        if (!fwdHeaders.get("authorization")) fwdHeaders.set("authorization", "Bearer sbx-authenticated")
        try {
          return await entry.board.fetch(new Request(request.url, { method: "POST", headers: fwdHeaders, body: JSON.stringify(body) }))
        } finally {
          pending.delete(nonce)
        }
      }

      const nonce = randomBytes(16).toString("hex")
      pending.set(nonce, principal)
      headers.set(INTERNAL_AUTH_HEADER, nonce)
      // Ensure `@vercel/board`'s bearer extraction sees a credential string on every authed call.
      if (!headers.get("authorization")) {
        headers.set("authorization", "Bearer sbx-authenticated")
      }

      let response: Response
      try {
        const forwarded = new Request(request, { headers })
        response = await entry.board.fetch(forwarded)
      } finally {
        pending.delete(nonce)
      }

      if (options.onMessagesPosted && request.method === "POST" && response.ok) {
        if (sub === "/messages" || sub === "/tasks" || sub === "/tasks/batch") {
          const clone = response.clone()
          const senderSandbox = auth.kind === "sandbox" ? auth.claims.sandbox : undefined
          void clone
            .json()
            .then((data) => {
              const messages = extractPostedMessages(data)
              if (messages.length > 0) {
                options.onMessagesPosted!(profileName, { messages, senderSandbox })
              }
            })
            .catch(() => {})
        }
      }

      return response
    },

    close: async () => {
      pending.clear()
      const entries = [...mounted.values()]
      mounted.clear()
      await Promise.allSettled(entries.map((e) => e.backend.close()))
    },
  }
}
