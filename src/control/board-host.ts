/**
 * Per-profile `@vercel/board` host mounted inside the sbxctl control plane (`sbx serve`).
 * Maps verified sbxctl identities (OIDC callers, internal control-plane tokens, and scoped
 * per-boot sandbox tokens) into `@vercel/board` `HostPrincipal`s with strict `x-board-can`
 * scope enforcement.
 */
import { board, type Board } from "@vercel/board"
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

export type BoardRequestAuth =
  | { readonly kind: "public" }
  | { readonly kind: "sandbox"; readonly claims: BoardSandboxTokenClaims }
  | { readonly kind: "user"; readonly person: string; readonly admin: boolean }

export interface BoardHostOptions {
  /** Directory where per-profile SQLite boards live (`local({ dir })`). Default `<STATE_DIR>/board`. */
  readonly dir?: string
  /** In-memory SQLite boards for tests (`local({ memory: true })`). */
  readonly memory?: boolean
  /** Public base URL of the control plane (e.g. `https://ctrl.example.com`) for discovery metadata. */
  readonly publicBaseUrl?: string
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

    const boardPublicUrl = publicOrigin ? `${publicOrigin}${basePath}` : `${new URL(requestUrl).origin}${basePath}`
    const b = board({
      backend,
      name: profileName,
      basePath,
      url: boardPublicUrl,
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

      if (auth.kind === "sandbox" && !headers.get("x-board-profile")?.trim()) {
        headers.set("x-board-profile", sanitizeBoardProfile(auth.claims.sandbox))
      }

      const nonce = randomBytes(16).toString("hex")
      pending.set(nonce, principal)
      headers.set(INTERNAL_AUTH_HEADER, nonce)
      // Ensure `@vercel/board`'s bearer extraction sees a credential string on every authed call.
      if (!headers.get("authorization")) {
        headers.set("authorization", "Bearer sbx-authenticated")
      }

      try {
        const forwarded = new Request(request, { headers })
        return await entry.board.fetch(forwarded)
      } finally {
        pending.delete(nonce)
      }
    },

    close: async () => {
      pending.clear()
      const entries = [...mounted.values()]
      mounted.clear()
      await Promise.allSettled(entries.map((e) => e.backend.close()))
    },
  }
}
