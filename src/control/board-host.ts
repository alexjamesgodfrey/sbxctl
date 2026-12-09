/**
 * Per-profile `@vercel/board` host mounted inside the sbxctl control plane (`sbx serve`).
 * Maps verified sbxctl identities (OIDC callers, internal control-plane tokens, and scoped
 * per-boot sandbox tokens) into `@vercel/board` `HostPrincipal`s with strict `x-board-can`
 * scope enforcement, pinned sandbox `x-board-profile`, mention settlement, and wake hooks.
 */
import { board, type Board, type Middleware } from "@vercel/board"
import type { HostPrincipal } from "@vercel/board/access"
import { local, type LocalBackend } from "@vercel/board/backend-local"
import { randomBytes } from "node:crypto"
import { mkdirSync } from "node:fs"
import { join } from "node:path"
import { STATE_DIR } from "../core/host.ts"
import {
  NON_ADMIN_USER_CAN,
  narrowCanHeader,
  sanitizeBoardProfile,
  type BoardSandboxTokenClaims,
} from "./board-token.ts"

const INTERNAL_AUTH_HEADER = "x-sbx-board-auth-id"
const FENCED_CODE_RE = /```[\s\S]*?```/g
const INLINE_CODE_RE = /`[^`\n]*`/g
const EXACT_MENTION_RE = /(?<![\w@.-])@\[([^\]\s]+)\]/g
const SANDBOX_MENTION_RE = /(?<![\w@.-])@([a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9_-]*)?)(?![\w/-]|\.[a-z0-9])/gi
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
}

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

const rewriteSandboxMentions = (text: string, sandboxes: ReadonlyArray<BoardSandboxRecord>): string => {
  if (!sandboxes.length) return text

  // Blank fenced code blocks, inline code, and existing `@[actor]` spans so indices stay aligned with `text`.
  const blank = (raw: string, re: RegExp) => raw.replace(re, (m) => " ".repeat(m.length))
  let prose = blank(blank(text, FENCED_CODE_RE), INLINE_CODE_RE)
  prose = blank(prose, EXACT_MENTION_RE)

  const ownerAliasesOf = (owner: string): string[] => {
    const clean = owner.trim().toLowerCase()
    if (!clean) return []
    const handle = safeHandle(owner).toLowerCase()
    const slug = safePrincipalId(owner).slice("sbx:user:".length)
    return [...new Set([clean, handle, slug])]
  }
  const allOwnerHandles = new Set(sandboxes.flatMap((s) => (s.owner ? ownerAliasesOf(s.owner) : [])))

  const edits: Array<{ readonly start: number; readonly end: number; readonly replacement: string }> = []
  for (const match of prose.matchAll(SANDBOX_MENTION_RE)) {
    const token = match[1]?.trim()
    if (!token || match.index === undefined) continue
    const slash = token.indexOf("/")
    let resolved: BoardSandboxRecord | undefined
    if (slash > 0) {
      const wantOwner = token.slice(0, slash).toLowerCase()
      const wantSbx = token.slice(slash + 1).toLowerCase()
      const matches = sandboxes.filter(
        (s) =>
          (s.name.toLowerCase() === wantSbx || sanitizeBoardProfile(s.name).toLowerCase() === wantSbx) &&
          s.owner &&
          ownerAliasesOf(s.owner).includes(wantOwner),
      )
      if (matches.length === 1) resolved = matches[0]
    } else {
      const wantSbx = token.toLowerCase()
      if (!allOwnerHandles.has(wantSbx)) {
        const matches = sandboxes.filter(
          (s) => s.name.toLowerCase() === wantSbx || sanitizeBoardProfile(s.name).toLowerCase() === wantSbx,
        )
        if (matches.length === 1) resolved = matches[0]
      }
    }
    if (!resolved) continue
    const actor = sandboxActorId(resolved.owner || resolved.name, resolved.name)
    if (/[\s\]]/.test(actor)) continue
    edits.push({ start: match.index, end: match.index + match[0].length, replacement: `@[${actor}]` })
  }

  if (!edits.length) return text
  let out = ""
  let cursor = 0
  for (const edit of edits) {
    out += text.slice(cursor, edit.start) + edit.replacement
    cursor = edit.end
  }
  return out + text.slice(cursor)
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
    if (memory) {
      backend = local({ memory: true })
    } else {
      const profileDir = join(baseDir, profileName)
      mkdirSync(profileDir, { recursive: true })
      backend = local({ dir: profileDir })
    }

    const settleMiddleware: Middleware = async ({ write, next }) => {
      if ((write.kind === "post" || write.kind === "edit") && options.resolveSandboxes && /@[a-z0-9]/i.test(write.text)) {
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
    const entry: MountedBoard = { board: b, backend }
    mounted.set(profileName, entry)
    return entry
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

      const narrowed =
        auth.kind === "sandbox"
          ? narrowCanHeader(auth.claims.can, headers.get("x-board-can"), { allowManage: false, allowSync: false })
          : narrowCanHeader(NON_ADMIN_USER_CAN, headers.get("x-board-can"), { allowManage: auth.admin, allowSync: true })

      if (!narrowed.ok) {
        return new Response(
          JSON.stringify({
            error: {
              code: narrowed.status === 400 ? "invalid_scope" : "forbidden",
              message: narrowed.reason,
            },
          }),
          {
            status: narrowed.status,
            headers: { "content-type": "application/json" },
          },
        )
      }

      if (narrowed.can === null) headers.delete("x-board-can")
      else headers.set("x-board-can", narrowed.can)

      const principal: HostPrincipal =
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

      if (auth.kind === "sandbox") {
        // Pin sandbox callers to their own sandbox actor name so they cannot impersonate siblings.
        headers.set("x-board-profile", pinnedSandboxProfileHeader(auth.claims.sandbox, headers.get("x-board-profile")))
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
        const basePrefix = `/v1/board/${profileName}`
        const pathname = decodeURIComponent(new URL(request.url).pathname).replace(/\/+$/, "")
        const sub = pathname.startsWith(basePrefix) ? pathname.slice(basePrefix.length) : ""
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
