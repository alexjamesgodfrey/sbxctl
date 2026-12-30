/**
 * Scoped `x-board-can` validation and internal control-plane user tokens for `@vercel/board`.
 * Sandbox callers authenticate with sbxctl's per-boot `v1.` tokens (`sandbox-token.ts`).
 */
import { CAN_MAX, compileAccess, parseCan, PERMISSIONS, type Permission } from "@vercel/board/access"
import { createHmac, timingSafeEqual } from "node:crypto"
import { resolveSigningKey } from "./sandbox-token.ts"

const USER_TOKEN_PREFIX = "sbx_brd_u1."
const DEFAULT_USER_TTL_SECONDS = 5 * 60
const PROFILE_LABEL_RE = /^[A-Za-z][A-Za-z0-9-]{0,31}$/

export const DEFAULT_SANDBOX_CAN = "*=read,post,react,label"
export const NON_ADMIN_USER_CAN = "*=read,post,react,label,sync"
/** Valid `@vercel/board` `x-board-can` value granting no channel access (reads return empty lists, inbox works with `x-board-profile`). */
export const EMPTY_BOARD_CAN = "*="

export interface BoardUserTokenClaims {
  readonly profile: string
  readonly person: string
  readonly admin: boolean
  readonly iat: number
  readonly exp: number
}

/** Sanitize a sandbox name into a `@vercel/board` `x-board-profile` label (`/^[A-Za-z][A-Za-z0-9-]{0,31}$/`). */
export const sanitizeBoardProfile = (name: string): string => {
  let clean = name.trim().replace(/[^A-Za-z0-9-]+/g, "-").replace(/-+/g, "-").replace(/^-+|-+$/g, "")
  if (!clean) return "sandbox"
  if (!/^[A-Za-z]/.test(clean)) clean = `s-${clean}`
  clean = clean.slice(0, 32).replace(/-+$/g, "")
  return PROFILE_LABEL_RE.test(clean) ? clean : "sandbox"
}

/** Validate `[board] can` for sandboxes while refusing `manage`, `sync`, `all`, or deny-only rules. */
export const validateSandboxCan = (raw: string): string => {
  const trimmed = raw.trim()
  if (!trimmed) throw new Error(`board: can must not be empty (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  let parsed: Record<string, readonly Permission[] | "all">
  try {
    parsed = parseCan(trimmed) as Record<string, readonly Permission[] | "all">
  } catch (cause) {
    throw new Error(`board: invalid can scope ${JSON.stringify(raw)}: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  const entries = Object.entries(parsed)
  if (!entries.length) throw new Error(`board: can must name at least one channel rule (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  let grantsAny = false
  for (const [pattern, perms] of entries) {
    if (perms === "all" || perms.includes("manage") || perms.includes("sync")) {
      throw new Error(`board: sandbox scope cannot grant "manage", "sync", or "all" (at ${JSON.stringify(pattern)})`)
    }
    if (perms.length > 0) grantsAny = true
  }
  if (!grantsAny) throw new Error(`board: can must grant at least one permission (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  return trimmed
}

const formatSummary = (
  summary: Record<string, readonly Permission[]>,
  opts: { readonly allowManage: boolean; readonly allowSync: boolean },
): string => {
  const allowed = new Set<Permission>(PERMISSIONS.filter((p) => (opts.allowManage || p !== "manage") && (opts.allowSync || p !== "sync")))
  const parts: string[] = []
  let hasAllowed = false
  for (const [pattern, perms] of Object.entries(summary)) {
    const filtered = perms.filter((p) => allowed.has(p))
    if (filtered.length > 0) hasAllowed = true
    // Keep explicit empty deny entries (`pattern=`) so narrower prefix overrides stay blocked.
    parts.push(`${pattern}=${filtered.join(",")}`)
  }
  return hasAllowed ? parts.join(";") : ""
}

/** Intersect an optional `x-board-can` header, deny patterns, and/or positive allow-list patterns against a credential's ceiling. */
export const narrowCanHeader = (
  baseCan: string,
  requestedHeader: string | null,
  opts: {
    readonly allowManage: boolean
    readonly allowSync: boolean
    readonly deniedPatterns?: ReadonlyArray<string>
    readonly allowedPatterns?: ReadonlyArray<string>
  },
): { readonly ok: true; readonly can: string | null } | { readonly ok: false; readonly status: 400 | 403; readonly reason: string } => {
  const trimmedReq = requestedHeader?.trim() ?? ""
  const denied = opts.deniedPatterns ?? []
  const allowed = opts.allowedPatterns
  if (opts.allowManage && opts.allowSync && denied.length === 0 && allowed === undefined) {
    if (!trimmedReq) return { ok: true, can: null }
    try {
      parseCan(trimmedReq)
      return { ok: true, can: trimmedReq }
    } catch (cause) {
      return { ok: false, status: 400, reason: cause instanceof Error ? cause.message : String(cause) }
    }
  }

  let access = compileAccess(opts.allowManage && opts.allowSync ? { "*": "all" } : parseCan(baseCan))
  if (trimmedReq) {
    try {
      access = access.narrow(parseCan(trimmedReq))
    } catch (cause) {
      return { ok: false, status: 400, reason: cause instanceof Error ? cause.message : String(cause) }
    }
    if (!formatSummary(access.summary() as Record<string, readonly Permission[]>, opts)) {
      return { ok: false, status: 403, reason: "requested x-board-can leaves no permitted operations for this credential" }
    }
  }
  if (denied.length > 0) {
    const denyMap: Record<string, readonly Permission[]> = { "*": [...PERMISSIONS] }
    for (const pat of denied) denyMap[pat] = []
    access = access.narrow(denyMap)
  }
  if (allowed !== undefined) {
    if (allowed.length === 0) return { ok: true, can: EMPTY_BOARD_CAN }
    const allowMap: Record<string, readonly Permission[]> = { "*": [] }
    for (const pat of allowed) allowMap[pat] = [...PERMISSIONS]
    access = access.narrow(allowMap)
    const formatted = formatSummary(access.summary() as Record<string, readonly Permission[]>, opts)
    if (!formatted) return { ok: true, can: EMPTY_BOARD_CAN }
    if (formatted.length > CAN_MAX) return { ok: false, status: 400, reason: `effective x-board-can exceeds ${CAN_MAX} characters` }
    return { ok: true, can: formatted }
  }

  const formatted = formatSummary(access.summary() as Record<string, readonly Permission[]>, opts)
  if (!formatted) return { ok: false, status: 403, reason: "requested x-board-can leaves no permitted operations for this credential" }
  if (formatted.length > CAN_MAX) return { ok: false, status: 400, reason: `effective x-board-can exceeds ${CAN_MAX} characters` }
  return { ok: true, can: formatted }
}

const hmacHex = (key: string, input: string): string => createHmac("sha256", key).update(input).digest("base64url")

/** Short-lived internal token passed to forwarded `sbx board` commands inside `serve()`. */
export const signBoardUserToken = (
  input: { readonly profile: string; readonly person: string; readonly admin: boolean; readonly ttlSeconds?: number; readonly nowSeconds?: number },
  key = resolveSigningKey(),
): string => {
  const iat = Math.floor(input.nowSeconds ?? Date.now() / 1000)
  const ttl = Math.max(30, Math.floor(input.ttlSeconds ?? DEFAULT_USER_TTL_SECONDS))
  const encoded = Buffer.from(JSON.stringify({ profile: input.profile, person: input.person, admin: Boolean(input.admin), iat, exp: iat + ttl }), "utf8").toString("base64url")
  return `${USER_TOKEN_PREFIX}${encoded}.${hmacHex(key, `${USER_TOKEN_PREFIX}${encoded}`)}`
}

export const verifyBoardUserToken = (token: string, key = resolveSigningKey(), nowSeconds = Math.floor(Date.now() / 1000)): BoardUserTokenClaims | null => {
  if (!token.startsWith(USER_TOKEN_PREFIX)) return null
  const body = token.slice(USER_TOKEN_PREFIX.length)
  const dot = body.indexOf(".")
  if (dot <= 0) return null
  const [payload, sig] = [body.slice(0, dot), body.slice(dot + 1)]
  if (!payload || !sig || sig.includes(".")) return null
  const expected = hmacHex(key, `${USER_TOKEN_PREFIX}${payload}`)
  const [a, b] = [Buffer.from(sig, "utf8"), Buffer.from(expected, "utf8")]
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null
  try {
    const obj = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>
    if (
      typeof obj.profile !== "string" || !obj.profile ||
      typeof obj.person !== "string" || !obj.person ||
      typeof obj.admin !== "boolean" ||
      typeof obj.iat !== "number" || typeof obj.exp !== "number" ||
      !Number.isFinite(obj.iat) || !Number.isFinite(obj.exp) || obj.exp <= nowSeconds
    ) return null
    return { profile: obj.profile, person: obj.person, admin: obj.admin, iat: obj.iat, exp: obj.exp }
  } catch {
    return null
  }
}
