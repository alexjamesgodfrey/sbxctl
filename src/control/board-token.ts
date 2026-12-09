/**
 * Scoped per-boot HMAC-SHA256 tokens and `x-board-can` scope validation for `@vercel/board`
 * hosted alongside the sbxctl control plane.
 */
import { CAN_MAX, compileAccess, parseCan, PERMISSIONS, type Permission } from "@vercel/board/access"
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { STATE_DIR } from "../core/host.ts"

const SANDBOX_TOKEN_PREFIX = "sbx_brd_v1."
const USER_TOKEN_PREFIX = "sbx_brd_u1."
const DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60
const DEFAULT_USER_TTL_SECONDS = 5 * 60
const PROFILE_LABEL_RE = /^[A-Za-z][A-Za-z0-9-]{0,31}$/

export const DEFAULT_SANDBOX_CAN = "*=read,post,react,label"
export const NON_ADMIN_USER_CAN = "*=read,post,react,label,sync"

export interface BoardSandboxTokenClaims {
  readonly profile: string
  readonly sandbox: string
  readonly owner: string
  readonly bootId: string
  readonly can: string
  readonly iat: number
  readonly exp: number
}

export interface BoardUserTokenClaims {
  readonly profile: string
  readonly person: string
  readonly admin: boolean
  readonly iat: number
  readonly exp: number
}

/**
 * Sanitize an arbitrary sandbox name into a valid `x-board-profile` label
 * matching `@vercel/board`'s `/^[A-Za-z][A-Za-z0-9-]{0,31}$/`.
 */
export const sanitizeBoardProfile = (name: string): string => {
  let clean = name
    .trim()
    .replace(/[^A-Za-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
  if (!clean) return "sandbox"
  if (!/^[A-Za-z]/.test(clean)) clean = `s-${clean}`
  clean = clean.slice(0, 32).replace(/-+$/g, "")
  return PROFILE_LABEL_RE.test(clean) ? clean : "sandbox"
}

/**
 * Validate an `x-board-can` scope string for a sandbox token and refuse `manage`,
 * `sync`, or `all` permissions.
 */
export const validateSandboxCan = (raw: string): string => {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new Error(`board: can must not be empty (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  }
  let parsed: Record<string, readonly Permission[] | "all">
  try {
    parsed = parseCan(trimmed) as Record<string, readonly Permission[] | "all">
  } catch (cause) {
    throw new Error(`board: invalid can scope ${JSON.stringify(raw)}: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  const entries = Object.entries(parsed)
  if (!entries.length) {
    throw new Error(`board: can must name at least one channel rule (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  }
  let grantsAny = false
  for (const [pattern, perms] of entries) {
    if (perms === "all" || perms.includes("manage") || perms.includes("sync")) {
      throw new Error(`board: sandbox scope cannot grant "manage", "sync", or "all" (at ${JSON.stringify(pattern)})`)
    }
    if (perms.length > 0) grantsAny = true
  }
  if (!grantsAny) {
    throw new Error(`board: can must grant at least one permission (default ${JSON.stringify(DEFAULT_SANDBOX_CAN)})`)
  }
  return trimmed
}

const formatSummary = (
  summary: Record<string, readonly Permission[]>,
  opts: { readonly allowManage: boolean; readonly allowSync: boolean },
): string => {
  const allowed = new Set<Permission>(
    PERMISSIONS.filter((p) => (opts.allowManage || p !== "manage") && (opts.allowSync || p !== "sync")),
  )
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

/**
 * Compute an effective `x-board-can` header value by intersecting an optional caller
 * `x-board-can` header and optional channel deny patterns against a credential's ceiling.
 * Never widens permissions.
 */
export const narrowCanHeader = (
  baseCan: string,
  requestedHeader: string | null,
  opts: { readonly allowManage: boolean; readonly allowSync: boolean; readonly deniedPatterns?: ReadonlyArray<string> },
): { readonly ok: true; readonly can: string | null } | { readonly ok: false; readonly status: 400 | 403; readonly reason: string } => {
  const trimmedReq = requestedHeader?.trim() ?? ""
  const denied = opts.deniedPatterns ?? []
  if (opts.allowManage && opts.allowSync && denied.length === 0) {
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
    let reqParsed: ReturnType<typeof parseCan>
    try {
      reqParsed = parseCan(trimmedReq)
    } catch (cause) {
      return { ok: false, status: 400, reason: cause instanceof Error ? cause.message : String(cause) }
    }
    access = access.narrow(reqParsed)
  }
  if (denied.length > 0) {
    const denyMap: Record<string, readonly Permission[]> = { "*": [...PERMISSIONS] }
    for (const pat of denied) denyMap[pat] = []
    access = access.narrow(denyMap)
  }

  const summary = access.summary() as Record<string, readonly Permission[]>
  const formatted = formatSummary(summary, opts)
  if (!formatted) {
    return {
      ok: false,
      status: 403,
      reason: "requested x-board-can leaves no permitted operations for this credential",
    }
  }
  if (formatted.length > CAN_MAX) {
    return {
      ok: false,
      status: 400,
      reason: `effective x-board-can exceeds ${CAN_MAX} characters`,
    }
  }
  return { ok: true, can: formatted }
}

/**
 * Resolve the control-plane HMAC signing key for board bearer tokens:
 * 1. Explicit `options.secret`
 * 2. `SBX_BOARD_SECRET` env var
 * 3. `SBX_BOARD_SECRET_FILE` env var
 * 4. Auto-created `0600` file at `<stateDir>/board-secret`
 */
export const resolveBoardSigningKey = (options: { readonly secret?: string; readonly stateDir?: string } = {}): string => {
  const direct = options.secret?.trim()
  if (direct) return direct

  const envSecret = process.env.SBX_BOARD_SECRET?.trim()
  if (envSecret) return envSecret

  const envFile = process.env.SBX_BOARD_SECRET_FILE?.trim()
  if (envFile) {
    const fromFile = readFileSync(envFile, "utf8").trim()
    if (!fromFile) throw new Error(`SBX_BOARD_SECRET_FILE (${envFile}) is empty`)
    return fromFile
  }

  const dir = options.stateDir ?? STATE_DIR
  const secretPath = join(dir, "board-secret")
  try {
    const existing = readFileSync(secretPath, "utf8").trim()
    if (existing) return existing
  } catch {
    // Created below.
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const generated = randomBytes(32).toString("hex")
  try {
    writeFileSync(secretPath, `${generated}\n`, { mode: 0o600, flag: "wx" })
    chmodSync(secretPath, 0o600)
    return generated
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      const existing = readFileSync(secretPath, "utf8").trim()
      if (existing) return existing
    }
    throw err
  }
}

const hmacHex = (key: string, input: string): string => createHmac("sha256", key).update(input).digest("base64url")

const verifySignedPayload = <T>(
  token: string,
  prefix: string,
  key: string,
): T | null => {
  if (!token.startsWith(prefix)) return null
  const body = token.slice(prefix.length)
  const dot = body.indexOf(".")
  if (dot <= 0) return null
  const payload = body.slice(0, dot)
  const sig = body.slice(dot + 1)
  if (!payload || !sig || sig.includes(".")) return null

  const expected = hmacHex(key, `${prefix}${payload}`)
  const givenBuf = Buffer.from(sig, "utf8")
  const expectedBuf = Buffer.from(expected, "utf8")
  if (givenBuf.length !== expectedBuf.length || !timingSafeEqual(givenBuf, expectedBuf)) {
    return null
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
    return parsed as T
  } catch {
    return null
  }
}

export const signBoardSandboxToken = (
  input: {
    readonly profile: string
    readonly sandbox: string
    readonly owner: string
    readonly bootId: string
    readonly can?: string
    readonly ttlSeconds?: number
    readonly nowSeconds?: number
  },
  key = resolveBoardSigningKey(),
): string => {
  const can = validateSandboxCan(input.can ?? DEFAULT_SANDBOX_CAN)
  const iat = Math.floor(input.nowSeconds ?? Date.now() / 1000)
  const ttl = Math.max(60, Math.floor(input.ttlSeconds ?? DEFAULT_TTL_SECONDS))
  const claims: BoardSandboxTokenClaims = {
    profile: input.profile,
    sandbox: input.sandbox,
    owner: input.owner,
    bootId: input.bootId,
    can,
    iat,
    exp: iat + ttl,
  }
  const encoded = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
  const sig = hmacHex(key, `${SANDBOX_TOKEN_PREFIX}${encoded}`)
  return `${SANDBOX_TOKEN_PREFIX}${encoded}.${sig}`
}

export const verifyBoardSandboxToken = (
  token: string,
  key = resolveBoardSigningKey(),
  nowSeconds = Math.floor(Date.now() / 1000),
): BoardSandboxTokenClaims | null => {
  const obj = verifySignedPayload<Record<string, unknown>>(token, SANDBOX_TOKEN_PREFIX, key)
  if (!obj) return null
  if (
    typeof obj.profile !== "string" ||
    !obj.profile ||
    typeof obj.sandbox !== "string" ||
    !obj.sandbox ||
    typeof obj.owner !== "string" ||
    typeof obj.bootId !== "string" ||
    !obj.bootId ||
    typeof obj.can !== "string" ||
    typeof obj.iat !== "number" ||
    typeof obj.exp !== "number"
  ) {
    return null
  }
  if (!Number.isFinite(obj.iat) || !Number.isFinite(obj.exp) || obj.exp <= nowSeconds) {
    return null
  }
  let validCan: string
  try {
    validCan = validateSandboxCan(obj.can)
  } catch {
    return null
  }
  return {
    profile: obj.profile,
    sandbox: obj.sandbox,
    owner: obj.owner,
    bootId: obj.bootId,
    can: validCan,
    iat: obj.iat,
    exp: obj.exp,
  }
}

export const signBoardUserToken = (
  input: {
    readonly profile: string
    readonly person: string
    readonly admin: boolean
    readonly ttlSeconds?: number
    readonly nowSeconds?: number
  },
  key = resolveBoardSigningKey(),
): string => {
  const iat = Math.floor(input.nowSeconds ?? Date.now() / 1000)
  const ttl = Math.max(30, Math.floor(input.ttlSeconds ?? DEFAULT_USER_TTL_SECONDS))
  const claims: BoardUserTokenClaims = {
    profile: input.profile,
    person: input.person,
    admin: Boolean(input.admin),
    iat,
    exp: iat + ttl,
  }
  const encoded = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
  const sig = hmacHex(key, `${USER_TOKEN_PREFIX}${encoded}`)
  return `${USER_TOKEN_PREFIX}${encoded}.${sig}`
}

export const verifyBoardUserToken = (
  token: string,
  key = resolveBoardSigningKey(),
  nowSeconds = Math.floor(Date.now() / 1000),
): BoardUserTokenClaims | null => {
  const obj = verifySignedPayload<Record<string, unknown>>(token, USER_TOKEN_PREFIX, key)
  if (!obj) return null
  if (
    typeof obj.profile !== "string" ||
    !obj.profile ||
    typeof obj.person !== "string" ||
    !obj.person ||
    typeof obj.admin !== "boolean" ||
    typeof obj.iat !== "number" ||
    typeof obj.exp !== "number"
  ) {
    return null
  }
  if (!Number.isFinite(obj.iat) || !Number.isFinite(obj.exp) || obj.exp <= nowSeconds) {
    return null
  }
  return {
    profile: obj.profile,
    person: obj.person,
    admin: obj.admin,
    iat: obj.iat,
    exp: obj.exp,
  }
}
