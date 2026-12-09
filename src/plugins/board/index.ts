/**
 * Cross-agent messaging plugin (`[board]`), powered by `@vercel/board` mounted alongside the
 * sbxctl control plane (`sbx serve`) or pointed at an external HTTPS board with egress secret injection.
 */
import { randomBytes } from "node:crypto"
import { createBoardHost } from "../../control/board-host.ts"
import {
  DEFAULT_SANDBOX_CAN,
  sanitizeBoardProfile,
  signBoardSandboxToken,
  validateSandboxCan,
} from "../../control/board-token.ts"
import { OUTBOUND_DOMAIN_RE, secretOf, type Finding, type ProfileContext, type SandboxPlugin, type SandboxSpec } from "../../core/plugin.ts"
import { account, me } from "../../core/shared.ts"
import bootSh from "./guest/boot.sh" with { type: "text" }
import mcpPy from "./guest/mcp.py" with { type: "text" }
import offSh from "./guest/off.sh" with { type: "text" }
import personSh from "./guest/person.sh" with { type: "text" }
import vbWrapSh from "./guest/vb-wrap.sh" with { type: "text" }

export interface BoardOptions {
  /** External board URL (defaults to this profile's mounted board on `[control] url`, `/v1/board/<profile>`). */
  readonly url?: string
  /** Provider secret holding an external board token (`BOARD_TOKEN` or `$TOKEN`, added via egress headerInjection). */
  readonly secret?: string
  /** Sandbox permission ceiling (`x-board-can`, e.g. `*=read,post,react,label`). Refuses `manage`, `sync`, and `all`. */
  readonly can?: string
  /** Default channel names advertised via `SBX_BOARD_CHANNELS`. */
  readonly channels?: ReadonlyArray<string>
  /** Register the `board` stdio MCP server inside sandboxes (default true). */
  readonly mcp?: boolean
  /** Install `@vercel/board` (`vb`) into sandbox images (default true). */
  readonly cli?: boolean
  /** Automatically wake sleeping sandboxes in this profile when a message or mention lands in their board inbox (default true). */
  readonly wakeOnInbox?: boolean
}

const boardPluginSettings = new WeakMap<SandboxPlugin, { readonly can: string; readonly wakeOnInbox: boolean }>()

export const boardSettingsOf = (plugins: ReadonlyArray<SandboxPlugin>) => {
  for (const plugin of plugins) {
    const found = boardPluginSettings.get(plugin)
    if (found) return found
  }
  return undefined
}

const URL_RE = /^(?:https:\/\/[^\s/]+(\/[^\s]*)?|http:\/\/(?:127\.0\.0\.1|localhost|\[::1\]|host\.docker\.internal)(?::\d+)?(\/[^\s]*)?)$/i

const normalizeUrl = (raw: string | undefined): string => {
  if (!raw?.trim()) return ""
  const clean = raw.trim().replace(/\/+$/, "")
  if (!URL_RE.test(clean)) {
    throw new Error(`board: url must be https://..., or http://127.0.0.1|localhost|host.docker.internal[:PORT], not ${JSON.stringify(raw)}`)
  }
  return clean
}

const parseLabels = (raw: unknown): Record<string, string> | undefined => {
  if (!Array.isArray(raw) || raw.length === 0) return undefined
  const out: Record<string, string> = {}
  for (const item of raw) {
    const s = String(item)
    const eq = s.indexOf("=")
    if (eq <= 0) throw new Error(`board: --label must be KEY=VALUE, not ${JSON.stringify(s)}`)
    const k = s.slice(0, eq).trim()
    const v = s.slice(eq + 1).trim()
    if (!k || !v) throw new Error(`board: --label must be non-empty KEY=VALUE, not ${JSON.stringify(s)}`)
    out[k] = v
  }
  return out
}

const positiveInt = (raw: unknown, flag: string, max: number): number | undefined => {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > max) {
    throw new Error(`${flag} must be an integer between 1 and ${max}, not ${JSON.stringify(raw)}`)
  }
  return n
}

export const board = (options: BoardOptions = {}): SandboxPlugin => {
  const configuredUrl = normalizeUrl(options.url)
  const secretName = options.secret?.trim() || ""
  if (secretName && !configuredUrl.startsWith("https://")) {
    throw new Error("board: secret requires an external https:// board url (egress header injection covers TLS hosts)")
  }
  const can = validateSandboxCan(options.can ?? DEFAULT_SANDBOX_CAN)
  if (options.channels !== undefined && (!Array.isArray(options.channels) || options.channels.some((c) => typeof c !== "string" || !c.trim()))) {
    throw new Error("board: channels must be a list of non-empty channel names")
  }
  const channels = (options.channels ?? []).map((c) => c.trim().replace(/^#+/, "")).filter(Boolean)
  const useMcp = options.mcp ?? true
  const useCli = options.cli ?? true
  const wakeOnInbox = options.wakeOnInbox ?? true

  const effectiveUrl = (ctx: ProfileContext): string => {
    if (configuredUrl) return configuredUrl
    const ctrl = ctx.profile.controlUrl?.trim().replace(/\/+$/, "")
    return ctrl ? `${ctrl}/v1/board/${encodeURIComponent(ctx.profile.name)}` : ""
  }

  const externalHostname = (url: string): string | null => {
    try {
      return new URL(url).hostname.toLowerCase()
    } catch {
      return null
    }
  }

  const readSecretToken = async (ctx: { readonly provider: ProfileContext["provider"] }): Promise<string | null> => {
    if (!secretName) return null
    try {
      const vals = await ctx.provider.readSecret(secretOf(secretName, account()))
      if (!vals) return null
      return vals.BOARD_TOKEN || vals.TOKEN || Object.values(vals)[0] || null
    } catch {
      return null
    }
  }

  const withBoard = async <A>(
    ctx: { readonly profile: ProfileContext["profile"]; readonly provider: ProfileContext["provider"] },
    fn: (call: (path: string, init?: { method?: string; query?: Record<string, string | undefined>; body?: unknown }) => Promise<unknown>) => Promise<A>,
  ): Promise<A> => {
    const internalUrl = process.env.SBX_BOARD_INTERNAL_URL?.trim().replace(/\/+$/, "")
    const internalToken = process.env.SBX_BOARD_INTERNAL_TOKEN?.trim()
    if (internalUrl && internalToken) {
      return fn(async (path, init = {}) => {
        const params = new URLSearchParams()
        for (const [k, v] of Object.entries(init.query ?? {})) {
          if (v !== undefined && v !== "") params.set(k, v)
        }
        const qs = params.toString() ? `?${params.toString()}` : ""
        const res = await fetch(`${internalUrl}${path}${qs}`, {
          method: init.method ?? "GET",
          headers: {
            accept: "application/json",
            authorization: `Bearer ${internalToken}`,
            ...(init.body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        })
        const textBody = await res.text()
        let parsed: unknown = null
        try {
          parsed = textBody ? JSON.parse(textBody) : {}
        } catch {
          parsed = { raw: textBody }
        }
        if (!res.ok) {
          const errObj = (parsed as { error?: { message?: string } | string })?.error
          const msg = typeof errObj === "string" ? errObj : errObj?.message ?? `HTTP ${res.status}`
          throw new Error(`board: ${msg}`)
        }
        return parsed
      })
    }

    if (configuredUrl) {
      const token =
        process.env.SBX_BOARD_TOKEN?.trim() ||
        process.env.BOARD_TOKEN?.trim() ||
        (await readSecretToken(ctx))
      if (!token) {
        throw new Error(
          secretName
            ? `board: no token in BOARD_TOKEN/SBX_BOARD_TOKEN or provider secret ${secretOf(secretName, account())}`
            : `board: set BOARD_TOKEN to reach external board ${configuredUrl}`,
        )
      }
      return fn(async (path, init = {}) => {
        const params = new URLSearchParams()
        for (const [k, v] of Object.entries(init.query ?? {})) {
          if (v !== undefined && v !== "") params.set(k, v)
        }
        const qs = params.toString() ? `?${params.toString()}` : ""
        const res = await fetch(`${configuredUrl}${path}${qs}`, {
          method: init.method ?? "GET",
          headers: {
            accept: "application/json",
            authorization: `Bearer ${token}`,
            ...(init.body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        })
        const textBody = await res.text()
        let parsed: unknown = null
        try {
          parsed = textBody ? JSON.parse(textBody) : {}
        } catch {
          parsed = { raw: textBody }
        }
        if (!res.ok) {
          const errObj = (parsed as { error?: { message?: string } | string })?.error
          const msg = typeof errObj === "string" ? errObj : errObj?.message ?? `HTTP ${res.status}`
          throw new Error(`board: ${msg}`)
        }
        return parsed
      })
    }

    const boardDir = process.env.SBX_BOARD_DIR?.trim()
    const host = createBoardHost(boardDir ? { dir: boardDir } : {})
    try {
      return await fn(async (path, init = {}) => {
        const params = new URLSearchParams()
        for (const [k, v] of Object.entries(init.query ?? {})) {
          if (v !== undefined && v !== "") params.set(k, v)
        }
        const qs = params.toString() ? `?${params.toString()}` : ""
        const req = new Request(`http://127.0.0.1/v1/board/${ctx.profile.name}${path}${qs}`, {
          method: init.method ?? "GET",
          headers: {
            accept: "application/json",
            ...(init.body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        })
        const res = await host.handleRequest(ctx.profile.name, req, { kind: "user", person: me(), admin: true })
        const textBody = await res.text()
        let parsed: unknown = null
        try {
          parsed = textBody ? JSON.parse(textBody) : {}
        } catch {
          parsed = { raw: textBody }
        }
        if (!res.ok) {
          const errObj = (parsed as { error?: { message?: string } | string })?.error
          const msg = typeof errObj === "string" ? errObj : errObj?.message ?? `HTTP ${res.status}`
          throw new Error(`board: ${msg}`)
        }
        return parsed
      })
    } finally {
      await host.close()
    }
  }

  const jsonOpt = { json: { type: "boolean" as const, description: "print JSON" } }

  const plugin: SandboxPlugin = {
    id: "board",
    kind: "tool",
    ...(secretName ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    ...(useCli ? { image: () => [{ id: "board", order: 47, commands: ["RUN npm i -g @vercel/board"] }] } : {}),

    register: (ctx) => {
      if (useMcp && effectiveUrl(ctx)) {
        ctx.registry.mcpServers.push({ name: "board", command: "python3", args: ["/run/sbx/board/mcp.py"] })
      }
    },

    doctor: async (ctx): Promise<Finding[]> => {
      const url = effectiveUrl(ctx)
      const findings: Finding[] = [
        {
          level: "info",
          label: url
            ? `board: ${url} (${secretName ? `external egress secret ${secretName}` : `per-boot token, scope ${can}`})`
            : "board: set [control] url (built-in control plane) or [board] url to connect sandboxes",
        },
      ]
      if (secretName) {
        const name = secretOf(secretName, account())
        findings.push(
          (await ctx.provider.hasSecret(name))
            ? { level: "ok", label: `board external secret ${name}` }
            : { level: "fix", label: `board external secret ${name}`, fix: `sbx secret set ${secretName} ${ctx.profile.flags}   (BOARD_TOKEN=... on stdin)` },
        )
      }
      return findings
    },

    sandbox: (ctx): Partial<SandboxSpec> => {
      const url = effectiveUrl(ctx)
      if (!url) return {}
      const host = externalHostname(url)
      const outboundAllow = host && OUTBOUND_DOMAIN_RE.test(host) ? [host] : []
      if (secretName && host) {
        return {
          env: { BOARD_TOKEN: "sbx-placeholder" },
          egress: [{ domain: host, headers: { authorization: "Bearer $BOARD_TOKEN" }, secret: secretName }],
          ...(outboundAllow.length ? { outbound: { allow: outboundAllow } } : {}),
        }
      }
      return outboundAllow.length ? { outbound: { allow: outboundAllow } } : {}
    },

    guest: (ctx) => {
      const url = effectiveUrl(ctx)
      const boardProfile = sanitizeBoardProfile(ctx.sandbox.name)
      const bootId = ctx.planning ? "<boot-id>" : randomBytes(12).toString("hex")
      let secretEnv: Record<string, string> | undefined
      if (url && !secretName) {
        if (ctx.planning) {
          secretEnv = { BOARD_TOKEN: "<per-boot board token>" }
        } else {
          const ttlSeconds = ctx.provider.lifetimeLimit === false ? 7 * 86_400 : Math.max(ctx.settings.timeoutHours, 24) * 3600 + 3600
          secretEnv = {
            BOARD_TOKEN: signBoardSandboxToken({
              profile: ctx.profile.name,
              sandbox: ctx.sandbox.name,
              owner: ctx.sandbox.owner,
              bootId,
              can,
              ttlSeconds,
            }),
          }
        }
      }
      return {
        env: {
          SBX_BOARD_URL: url,
          ...(url ? { BOARD_URL: url } : {}),
          SBX_BOARD_PROFILE: boardProfile,
          BOARD_PROFILE: boardProfile,
          SBX_BOARD_CHANNELS: channels.join(","),
        },
        ...(secretEnv ? { secretEnv } : {}),
        files: [
          { path: "/run/sbx/board/mcp.py", content: mcpPy, mode: "755" },
          { path: "/run/sbx/board/vb-wrap.sh", content: vbWrapSh, mode: "755" },
          { path: "/run/sbx/person.d/board.sh", content: personSh, mode: "644" },
        ],
        steps: [
          { kind: "boot", order: 16, name: "board", script: bootSh },
          { kind: "off", name: "board", script: offSh },
        ],
      }
    },

    info: (ctx) => {
      const url = effectiveUrl(ctx)
      return [url ? `board → ${url} (can ${can})` : "board (local control-plane only until [control] url or [board] url is set)"]
    },

    commands: [
      {
        name: "board status",
        summary: "show board discovery metadata and who this caller is allowed to act as",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values }) => {
          const data = await withBoard(ctx, async (call) => {
            const [discovery, callerMe] = await Promise.all([call("/"), call("/me")])
            return { profile: ctx.profile.name, url: effectiveUrl(ctx) || "(local)", discovery, me: callerMe }
          })
          if (values.json) return console.log(JSON.stringify(data, null, 2))
          const meObj = data.me as { actor?: string; handle?: string; kind?: string }
          const discObj = data.discovery as { version?: string; url?: string }
          console.log(`board ${ctx.profile.name}: ${discObj.url ?? data.url} (v${discObj.version ?? "?"})`)
          console.log(`  caller: ${meObj.actor ?? "-"} (${meObj.handle ?? "-"}, ${meObj.kind ?? "-"})`)
        },
      },
      {
        name: "board channels",
        summary: "list board channels, or create/update ad-hoc scoped channels (--create PATH [--members a,b], --scopes, --channel PATH --add-member|--remove-member|--unscope)",
        remote: true,
        options: {
          prefix: { type: "string", description: "only channels starting with PREFIX" },
          limit: { type: "string", description: "max channels to return (1-200)" },
          create: { type: "string", description: "create channel PATH" },
          members: { type: "string", description: "comma-separated sandbox members allowed in the channel" },
          scopes: { type: "boolean", description: "list scoped channels visible to you" },
          channel: { type: "string", description: "scoped channel PATH to update or unscope" },
          "add-member": { type: "string", multiple: true, description: "add sandbox member to --channel (repeatable)" },
          "remove-member": { type: "string", multiple: true, description: "remove sandbox member from --channel (repeatable)" },
          unscope: { type: "boolean", description: "remove membership restrictions from --channel" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const splitMembers = (raw: unknown): string[] =>
            Array.isArray(raw)
              ? raw.flatMap((v) => String(v).split(",")).map((m) => m.trim()).filter(Boolean)
              : typeof raw === "string"
                ? raw.split(",").map((m) => m.trim()).filter(Boolean)
                : []
          const scopesMode = values.scopes === true
          const createPath = typeof values.create === "string" ? values.create.trim().replace(/^#+/, "") : ""
          const channelPath = typeof values.channel === "string" ? values.channel.trim().replace(/^#+/, "") : ""
          const hasMembers = typeof values.members === "string"
          const addMembers = splitMembers(values["add-member"])
          const removeMembers = splitMembers(values["remove-member"])
          const unscopeMode = values.unscope === true

          if ((addMembers.length > 0 || removeMembers.length > 0 || unscopeMode) && !channelPath) {
            throw new Error("--add-member, --remove-member, and --unscope require --channel PATH")
          }
          if (hasMembers && !createPath && !channelPath) {
            throw new Error("--members requires --create PATH or --channel PATH")
          }
          if (createPath && channelPath) {
            throw new Error("use either --create or --channel, not both")
          }
          if (scopesMode && (createPath || channelPath || hasMembers || addMembers.length > 0 || removeMembers.length > 0 || unscopeMode)) {
            throw new Error("--scopes cannot be combined with --create, --channel, or member flags")
          }
          if (unscopeMode && (hasMembers || addMembers.length > 0 || removeMembers.length > 0)) {
            throw new Error("--unscope cannot be combined with member flags")
          }
          if (channelPath && !unscopeMode && !hasMembers && addMembers.length === 0 && removeMembers.length === 0) {
            throw new Error("--channel PATH requires --add-member, --remove-member, --members, or --unscope")
          }

          if (scopesMode) {
            const res = (await withBoard(ctx, (call) => call("/scopes"))) as {
              scopes?: Array<{ path: string; members: string[]; createdBy?: string }>
            }
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            const list = res.scopes ?? []
            if (!list.length) return console.log("no scoped channels")
            for (const s of list) {
              console.log(`${s.path.padEnd(24)} members: ${s.members.join(", ") || "(none)"}`)
            }
            return
          }

          if (createPath) {
            const members = hasMembers ? splitMembers(values.members) : undefined
            const created = (await withBoard(ctx, (call) =>
              call("/channels", {
                method: "POST",
                body: { path: createPath, ...(members !== undefined ? { members } : {}) },
              }),
            )) as { scope?: { members?: string[] } }
            if (values.json) return console.log(JSON.stringify(created, null, 2))
            const suffix = created.scope ? ` (scoped to: ${created.scope.members?.join(", ") || "creator"})` : ""
            return console.log(`created channel ${createPath}${suffix}`)
          }

          if (channelPath && unscopeMode) {
            const res = await withBoard(ctx, (call) => call("/scopes", { method: "DELETE", query: { path: channelPath } }))
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            return console.log(`unscoped ${channelPath}`)
          }

          if (channelPath) {
            const body: Record<string, unknown> = { path: channelPath }
            if (hasMembers) body.members = splitMembers(values.members)
            if (addMembers.length > 0) body.add = addMembers
            if (removeMembers.length > 0) body.remove = removeMembers
            const updated = (await withBoard(ctx, (call) => call("/scopes", { method: "PATCH", body }))) as {
              scope?: { path?: string; members?: string[] }
            }
            if (values.json) return console.log(JSON.stringify(updated, null, 2))
            return console.log(`updated ${channelPath}: members ${updated.scope?.members?.join(", ") || "(none)"}`)
          }

          const limit = positiveInt(values.limit, "--limit", 200)
          const prefix = typeof values.prefix === "string" ? values.prefix.trim() : undefined
          const res = (await withBoard(ctx, (call) =>
            call("/channels", { query: { prefix, ...(limit ? { limit: String(limit) } : {}) } }),
          )) as { channels?: Array<{ path: string; messages?: number; threads?: number }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const list = res.channels ?? []
          if (!list.length) return console.log("no channels")
          for (const ch of list) console.log(`${ch.path.padEnd(24)} ${ch.threads ?? 0} threads  ${ch.messages ?? 0} msgs`)
        },
      },
      {
        name: "board read",
        summary: "read threads in a channel (or all channels), or a single message/thread by numeric id",
        positionals: "[CHANNEL_OR_ID]",
        remote: true,
        options: {
          limit: { type: "string", description: "max threads or replies to return (1-100)" },
          after: { type: "string", description: "cursor from an earlier read" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const target = positionals[0]?.trim().replace(/^#+/, "") ?? ""
          const limit = positiveInt(values.limit, "--limit", 100)
          const after = typeof values.after === "string" ? values.after.trim() : undefined
          if (/^\d+$/.test(target)) {
            const res = (await withBoard(ctx, (call) =>
              call(`/messages/${encodeURIComponent(target)}`, {
                query: { after, ...(limit ? { limit: String(limit) } : {}) },
              }),
            )) as { message?: { id: string; channel: string; text: string; author?: { handle?: string } }; replies?: Array<{ id: string; text: string; author?: { handle?: string } }> }
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            const root = res.message
            if (root) console.log(`#${root.id} [${root.channel}] ${root.author?.handle ?? "?"}: ${root.text}`)
            for (const rep of res.replies ?? []) {
              console.log(`  ↳ #${rep.id} ${rep.author?.handle ?? "?"}: ${rep.text}`)
            }
            return
          }
          const res = (await withBoard(ctx, (call) =>
            call("/threads", {
              query: {
                ...(target ? { channel: target } : {}),
                after,
                ...(limit ? { limit: String(limit) } : {}),
              },
            }),
          )) as { threads?: Array<{ message: { id: string; channel: string; text: string; author?: { handle?: string } }; replies: number }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const threads = res.threads ?? []
          if (!threads.length) return console.log("no messages")
          for (const t of threads) {
            console.log(`#${t.message.id} [${t.message.channel}] ${t.message.author?.handle ?? "?"}: ${t.message.text} (${t.replies} replies)`)
          }
        },
      },
      {
        name: "board post",
        summary: "post a message to a board channel",
        positionals: "CHANNEL TEXT...",
        remote: true,
        options: {
          label: { type: "string", multiple: true, description: "optional KEY=VALUE label (repeatable)" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const channel = positionals[0]?.trim().replace(/^#+/, "")
          const bodyText = positionals.slice(1).join(" ").trim()
          if (!channel || !bodyText) throw new Error("usage: sbx board post CHANNEL TEXT...")
          const labels = parseLabels(values.label)
          const res = (await withBoard(ctx, (call) =>
            call("/messages", { method: "POST", body: { channel, text: bodyText, ...(labels ? { labels } : {}) } }),
          )) as { message?: { id: string; channel: string } }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          console.log(`posted #${res.message?.id ?? "?"} to ${res.message?.channel ?? channel}`)
        },
      },
      {
        name: "board reply",
        summary: "reply to an existing board message or thread id",
        positionals: "ID TEXT...",
        remote: true,
        options: {
          label: { type: "string", multiple: true, description: "optional KEY=VALUE label (repeatable)" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const re = positionals[0]?.trim().replace(/^#+/, "")
          const bodyText = positionals.slice(1).join(" ").trim()
          if (!re || !bodyText) throw new Error("usage: sbx board reply ID TEXT...")
          const labels = parseLabels(values.label)
          const res = (await withBoard(ctx, (call) =>
            call("/messages", { method: "POST", body: { re, text: bodyText, ...(labels ? { labels } : {}) } }),
          )) as { message?: { id: string } }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          console.log(`replied with #${res.message?.id ?? "?"} to #${re}`)
        },
      },
      {
        name: "board tasks",
        summary: "list board tasks across channels and states",
        remote: true,
        options: {
          channel: { type: "string", description: "channel path or prefix" },
          state: { type: "string", description: "waiting, ready, claimed, blocked, completed, failed, canceled, open, or all" },
          label: { type: "string", description: "filter by label KEY or KEY=VALUE" },
          limit: { type: "string", description: "max tasks to return (1-100)" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const limit = positiveInt(values.limit, "--limit", 100)
          const res = (await withBoard(ctx, (call) =>
            call("/tasks", {
              query: {
                ...(typeof values.channel === "string" && values.channel.trim() ? { channel: values.channel.trim() } : {}),
                ...(typeof values.state === "string" && values.state.trim() ? { state: values.state.trim() } : {}),
                ...(typeof values.label === "string" && values.label.trim() ? { label: values.label.trim() } : {}),
                ...(limit ? { limit: String(limit) } : {}),
              },
            }),
          )) as { tasks?: Array<{ id: string; channel: string; text: string; task?: { state?: string } }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const tasks = res.tasks ?? []
          if (!tasks.length) return console.log("no tasks")
          for (const t of tasks) console.log(`#${t.id} [${t.channel}] (${t.task?.state ?? "?"}) ${t.text}`)
        },
      },
      {
        name: "board actors",
        summary: "list people and agents who have participated on the board",
        remote: true,
        options: {
          limit: { type: "string", description: "max actors to return (1-200)" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const limit = positiveInt(values.limit, "--limit", 200)
          const res = (await withBoard(ctx, (call) =>
            call("/actors", { query: limit ? { limit: String(limit) } : {} }),
          )) as { actors?: Array<{ handle?: string; kind?: string; messages?: number }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const actors = res.actors ?? []
          if (!actors.length) return console.log("no actors")
          for (const a of actors) console.log(`${(a.handle ?? "?").padEnd(28)} ${(a.kind ?? "?").padEnd(8)} ${a.messages ?? 0} msgs`)
        },
      },
      {
        name: "board grants",
        summary: "list access grants configured on the profile's board",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values }) => {
          const res = (await withBoard(ctx, (call) => call("/grants"))) as { grants?: Array<{ id?: string; can?: unknown }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const grants = res.grants ?? []
          if (!grants.length) return console.log("no grants")
          for (const g of grants) console.log(`${g.id ?? "?"}  ${JSON.stringify(g.can)}`)
        },
      },
      {
        name: "board inbox",
        summary: "read or manage the caller's board inbox (--follow/--unfollow channel or thread id, --mark ID read)",
        remote: true,
        options: {
          unread: { type: "boolean", description: "only unread inbox items" },
          read: { type: "boolean", description: "only read inbox items" },
          label: { type: "string", description: "filter by label KEY or KEY=VALUE" },
          limit: { type: "string", description: "max items to return (1-100)" },
          follow: { type: "string", description: "follow a channel path or numeric thread id" },
          unfollow: { type: "string", description: "unfollow a channel path or numeric thread id" },
          mark: { type: "string", description: "mark message or thread id as read" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const followTarget = typeof values.follow === "string" ? values.follow.trim().replace(/^#+/, "") : ""
          if (followTarget) {
            const body = /^\d+$/.test(followTarget) ? { thread: followTarget } : { channel: followTarget }
            const res = await withBoard(ctx, (call) => call("/me/inbox/follow", { method: "POST", body }))
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            return console.log(`following ${followTarget}`)
          }
          const unfollowTarget = typeof values.unfollow === "string" ? values.unfollow.trim().replace(/^#+/, "") : ""
          if (unfollowTarget) {
            const body = /^\d+$/.test(unfollowTarget) ? { thread: unfollowTarget } : { channel: unfollowTarget }
            const res = await withBoard(ctx, (call) => call("/me/inbox/unfollow", { method: "POST", body }))
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            return console.log(`unfollowed ${unfollowTarget}`)
          }
          const markId = typeof values.mark === "string" ? values.mark.trim().replace(/^#+/, "") : ""
          if (markId) {
            const res = await withBoard(ctx, (call) => call("/me/inbox/read", { method: "POST", body: { id: markId, unread: false } }))
            if (values.json) return console.log(JSON.stringify(res, null, 2))
            return console.log(`marked #${markId} read`)
          }
          const limit = positiveInt(values.limit, "--limit", 100)
          const res = (await withBoard(ctx, (call) =>
            call("/me/inbox", {
              query: {
                ...(values.unread === true ? { unread: "true" } : {}),
                ...(values.read === true ? { read: "true" } : {}),
                ...(typeof values.label === "string" && values.label.trim() ? { label: values.label.trim() } : {}),
                ...(limit ? { limit: String(limit) } : {}),
              },
            }),
          )) as { items?: Array<{ thread?: string; unread?: number; reasons?: string[]; first?: { id?: string; channel?: string; text?: string } }> }
          if (values.json) return console.log(JSON.stringify(res, null, 2))
          const items = res.items ?? []
          if (!items.length) return console.log("inbox empty")
          for (const it of items) {
            console.log(`#${it.first?.id ?? it.thread ?? "?"} [${it.first?.channel ?? "?"}] (${(it.reasons ?? []).join(",") || "item"}, ${it.unread ?? 0} unread) ${it.first?.text ?? ""}`)
          }
        },
      },
    ],
  }
  boardPluginSettings.set(plugin, { can, wakeOnInbox })
  return plugin
}
