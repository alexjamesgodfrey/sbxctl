/**
 * Cross-agent messaging plugin (`[board]`), powered by `@vercel/board` mounted alongside the
 * sbxctl control plane (`sbx serve`) or pointed at an external HTTPS board with egress secret injection.
 */
import { DEFAULT_SANDBOX_CAN, sanitizeBoardProfile, validateSandboxCan } from "../../control/board-token.ts"
import { envOf } from "../../core/context.ts"
import { OUTBOUND_DOMAIN_RE, secretOf, type Finding, type ProfileContext, type SandboxPlugin, type SandboxSpec } from "../../core/plugin.ts"
import { account, me } from "../../core/shared.ts"
import bootSh from "./guest/boot.sh" with { type: "text" }
import mcpPy from "./guest/mcp.py" with { type: "text" }
import offSh from "./guest/off.sh" with { type: "text" }
import personSh from "./guest/person.sh" with { type: "text" }
import vbWrapSh from "./guest/vb-wrap.sh" with { type: "text" }

export type BoardSteerTarget = "latest" | "new"

export interface BoardOptions {
  readonly url?: string
  readonly secret?: string
  readonly can?: string
  readonly channels?: ReadonlyArray<string>
  readonly mcp?: boolean
  readonly cli?: boolean
  readonly wakeOnInbox?: boolean
  readonly steerOnInbox?: boolean
  readonly steerTarget?: BoardSteerTarget
}

const boardPluginSettings = new WeakMap<SandboxPlugin, { readonly can: string; readonly wakeOnInbox: boolean; readonly channels: ReadonlyArray<string> }>()

export const boardSettingsOf = (plugins: ReadonlyArray<SandboxPlugin>) => {
  for (const plugin of plugins) {
    const found = boardPluginSettings.get(plugin)
    if (found) return found
  }
  return undefined
}

const URL_RE = /^(?:https:\/\/[^\s/]+(\/[^\s]*)?|http:\/\/(?:127\.0\.0\.1|localhost|\[::1\]|host\.docker\.internal)(?::\d+)?(\/[^\s]*)?)$/i
const jsonOpt = { json: { type: "boolean", description: "print result as JSON" } } as const
const trimStr = (v: unknown) => (typeof v === "string" ? v.trim() : "")
const cleanPath = (v: unknown) => trimStr(v).replace(/^#+/, "")

const splitMembers = (raw: unknown): string[] =>
  (Array.isArray(raw) ? raw : typeof raw === "string" ? [raw] : []).flatMap((v) => String(v).split(",")).map((m) => m.trim()).filter(Boolean)

const parseLabels = (raw: unknown): Record<string, string> | undefined => {
  if (!Array.isArray(raw) || !raw.length) return undefined
  const out: Record<string, string> = {}
  for (const item of raw) {
    const s = String(item)
    const eq = s.indexOf("=")
    const [k, v] = [s.slice(0, eq).trim(), s.slice(eq + 1).trim()]
    if (eq <= 0 || !k || !v) throw new Error(`board: --label must be non-empty KEY=VALUE, not ${JSON.stringify(s)}`)
    out[k] = v
  }
  return out
}

const positiveInt = (raw: unknown, flag: string, max: number): number | undefined => {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > max) throw new Error(`${flag} must be an integer between 1 and ${max}, not ${JSON.stringify(raw)}`)
  return n
}

const render = (values: Record<string, unknown>, data: unknown, fallback: () => void) =>
  values.json ? console.log(JSON.stringify(data, null, 2)) : fallback()

export const board = (options: BoardOptions = {}): SandboxPlugin => {
  const configuredUrl = options.url?.trim().replace(/\/+$/, "") ?? ""
  if (configuredUrl && !URL_RE.test(configuredUrl)) {
    throw new Error(`board: url must be https://..., or http://127.0.0.1|localhost|host.docker.internal[:PORT], not ${JSON.stringify(options.url)}`)
  }
  const secretName = options.secret?.trim() || ""
  if (secretName && !configuredUrl.startsWith("https://")) {
    throw new Error("board: secret requires an external https:// board url (egress header injection covers TLS hosts)")
  }
  const can = validateSandboxCan(options.can ?? DEFAULT_SANDBOX_CAN)
  if (options.channels !== undefined && (!Array.isArray(options.channels) || options.channels.some((c) => typeof c !== "string" || !c.trim()))) {
    throw new Error("board: channels must be a list of non-empty channel names")
  }
  const channels = (options.channels ?? []).map(cleanPath).filter(Boolean)
  const useMcp = options.mcp ?? true
  const useCli = options.cli ?? true
  const wakeOnInbox = options.wakeOnInbox ?? true
  const steerOnInbox = options.steerOnInbox ?? true
  const steerTarget: BoardSteerTarget = options.steerTarget ?? "latest"
  if (steerTarget !== "latest" && steerTarget !== "new") {
    throw new Error(`board: steerTarget must be "latest" or "new", not ${JSON.stringify(options.steerTarget)}`)
  }

  const effectiveUrl = (ctx: ProfileContext): string => {
    if (configuredUrl) return configuredUrl
    const base = (ctx.profile.sandboxUrl ?? ctx.profile.controlUrl)?.trim().replace(/\/+$/, "")
    return base ? `${base}/v1/board/${encodeURIComponent(ctx.profile.name)}` : ""
  }

  const hostOfUrl = (url: string): string | null => {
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
      return vals ? vals.BOARD_TOKEN || vals.TOKEN || Object.values(vals)[0] || null : null
    } catch {
      return null
    }
  }

  type CallInit = { method?: string; query?: Record<string, string | undefined>; body?: unknown }

  const withBoard = async <A>(
    ctx: { readonly profile: ProfileContext["profile"]; readonly provider: ProfileContext["provider"] },
    fn: (call: (path: string, init?: CallInit) => Promise<unknown>) => Promise<A>,
  ): Promise<A> => {
    const parseRes = async (res: Response): Promise<unknown> => {
      const text = await res.text()
      let parsed: unknown = {}
      try {
        parsed = text ? JSON.parse(text) : {}
      } catch {
        parsed = { raw: text }
      }
      if (!res.ok) {
        const err = (parsed as { error?: { message?: string } | string })?.error
        throw new Error(`board: ${typeof err === "string" ? err : err?.message ?? `HTTP ${res.status}`}`)
      }
      return parsed
    }
    const reqArgs = (base: string, path: string, init: CallInit = {}, token?: string) => {
      const params = new URLSearchParams()
      for (const [k, v] of Object.entries(init.query ?? {})) if (v) params.set(k, v)
      const qs = params.toString() ? `?${params.toString()}` : ""
      return {
        url: `${base}${path}${qs}`,
        init: {
          method: init.method ?? "GET",
          headers: {
            accept: "application/json",
            ...(token ? { authorization: `Bearer ${token}` } : {}),
            ...(init.body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        },
      }
    }

    const internalUrl = envOf("SBX_BOARD_INTERNAL_URL")?.trim().replace(/\/+$/, "")
    const internalToken = envOf("SBX_BOARD_INTERNAL_TOKEN")?.trim()
    if (internalUrl && internalToken) {
      return fn(async (path, init) => {
        const r = reqArgs(internalUrl, path, init, internalToken)
        return parseRes(await fetch(r.url, r.init))
      })
    }
    if (configuredUrl) {
      const token = envOf("SBX_BOARD_TOKEN")?.trim() || envOf("BOARD_TOKEN")?.trim() || (await readSecretToken(ctx))
      if (!token) {
        throw new Error(secretName ? `board: no token in BOARD_TOKEN/SBX_BOARD_TOKEN or provider secret ${secretOf(secretName, account())}` : `board: set BOARD_TOKEN to reach external board ${configuredUrl}`)
      }
      return fn(async (path, init) => {
        const r = reqArgs(configuredUrl, path, init, token)
        return parseRes(await fetch(r.url, r.init))
      })
    }

    const boardDir = envOf("SBX_BOARD_DIR")?.trim()
    const { createBoardHost } = await import("../../control/board-host.ts")
    const host = createBoardHost({ ...(boardDir ? { dir: boardDir } : {}), resolvePublicChannels: () => channels })
    try {
      return await fn(async (path, init) => {
        const r = reqArgs(`http://127.0.0.1/v1/board/${ctx.profile.name}`, path, init)
        return parseRes(await host.handleRequest(ctx.profile.name, new Request(r.url, r.init), { kind: "user", person: me(), admin: true }))
      })
    } finally {
      await host.close()
    }
  }

  const plugin: SandboxPlugin = {
    id: "board",
    kind: "tool",
    ...(secretName ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    ...(useCli ? { image: () => [{ id: "board", order: 47, commands: ["RUN npm i -g @vercel/board && rm -rf /root/.npm"] }] } : {}),

    register: (ctx) => {
      // Read here, where the credentials are, for the board's own calls.
      if (secretName) (ctx.registry.usedSecrets ??= []).push(secretName)
      if (useMcp && effectiveUrl(ctx)) ctx.registry.mcpServers.push({ name: "board", command: "python3", args: ["/run/sbx/board/mcp.py"], ...(configuredUrl ? { env: { SBX_BOARD_TOKEN_FILE: "none" } } : {}) })
    },

    doctor: async (ctx): Promise<Finding[]> => {
      const url = effectiveUrl(ctx)
      const findings: Finding[] = [{
        level: "info",
        label: url
          ? `board: ${url} (${secretName ? `external egress secret ${secretName}` : `per-boot token, scope ${can}`})`
          : "board: set [control] url (built-in control plane) or [board] url to connect sandboxes",
      }]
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
      const host = url ? hostOfUrl(url) : null
      const allow = host && OUTBOUND_DOMAIN_RE.test(host) ? [host] : []
      if (secretName && host) {
        return {
          env: { BOARD_TOKEN: "sbx-placeholder" },
          egress: [{ domain: host, headers: { authorization: "Bearer $BOARD_TOKEN" }, secret: secretName }],
          ...(allow.length ? { outbound: { allow } } : {}),
        }
      }
      return allow.length ? { outbound: { allow } } : {}
    },

    guest: (ctx) => {
      const url = effectiveUrl(ctx)
      const boardProfile = sanitizeBoardProfile(ctx.sandbox.name)
      const guestPart = steerOnInbox && url
        ? [{
            path: "/run/sbx/guest.d/board.json",
            content: `${JSON.stringify({ url, profile: boardProfile, tokenFile: configuredUrl ? "none" : "/run/sbx/token", steerTarget, workdir: ctx.sandbox.workdir }, null, 2)}\n`,
            mode: "644",
          }]
        : []
      return {
        env: { SBX_BOARD_URL: url, ...(url ? { BOARD_URL: url } : {}), ...(configuredUrl ? { SBX_BOARD_TOKEN_FILE: "none" } : {}), SBX_BOARD_PROFILE: boardProfile, BOARD_PROFILE: boardProfile, SBX_BOARD_CHANNELS: channels.join(",") },
        files: [
          { path: "/run/sbx/board/mcp.py", content: mcpPy, mode: "755" },
          { path: "/run/sbx/board/vb-wrap.sh", content: vbWrapSh, mode: "755" },
          { path: "/run/sbx/person.d/board.sh", content: personSh, mode: "644" },
          ...guestPart,
        ],
        steps: [{ kind: "boot", order: 16, name: "board", script: bootSh }, { kind: "off", name: "board", script: offSh }],
      }
    },

    info: (ctx) => [effectiveUrl(ctx) ? `board → ${effectiveUrl(ctx)} (can ${can})` : "board (local control-plane only until [control] url or [board] url is set)"],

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
          render(values, data, () => {
            const m = data.me as { actor?: string; handle?: string; kind?: string }
            const d = data.discovery as { version?: string; url?: string }
            console.log(`board ${ctx.profile.name}: ${d.url ?? data.url} (v${d.version ?? "?"})\n  caller: ${m.actor ?? "-"} (${m.handle ?? "-"}, ${m.kind ?? "-"})`)
          })
        },
      },
      {
        name: "board channels",
        summary: "list board channels, or create/update ad-hoc channels (private by default unless --public; --create PATH [--members a,b|--public], --scopes, --channel PATH --add-member|--remove-member|--unscope)",
        remote: true,
        options: {
          prefix: { type: "string", description: "only channels starting with PREFIX" },
          limit: { type: "string", description: "max channels to return (1-200)" },
          create: { type: "string", description: "create channel PATH (private by default)" },
          members: { type: "string", description: "comma-separated sandbox members allowed in the channel" },
          public: { type: "boolean", description: "create a public channel visible to everyone on the profile (default: private)" },
          scopes: { type: "boolean", description: "list scoped channels visible to you" },
          channel: { type: "string", description: "scoped channel PATH to update or unscope" },
          "add-member": { type: "string", multiple: true, description: "add sandbox member to --channel (repeatable)" },
          "remove-member": { type: "string", multiple: true, description: "remove sandbox member from --channel (repeatable)" },
          text: { type: "string", description: "opening message for --create or invite note when adding members" },
          unscope: { type: "boolean", description: "remove membership restrictions from --channel (makes it public)" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const [scopesMode, unscopeMode, hasMembers, isPublic] = [values.scopes === true, values.unscope === true, typeof values.members === "string", values.public === true]
          const [createPath, channelPath, inviteText] = [cleanPath(values.create), cleanPath(values.channel), trimStr(values.text)]
          const [addMembers, removeMembers] = [splitMembers(values["add-member"]), splitMembers(values["remove-member"])]

          if ((addMembers.length || removeMembers.length || unscopeMode) && !channelPath) throw new Error("--add-member, --remove-member, and --unscope require --channel PATH")
          if (hasMembers && !createPath && !channelPath) throw new Error("--members requires --create PATH or --channel PATH")
          if (isPublic && !createPath) throw new Error("--public requires --create PATH")
          if (isPublic && (hasMembers || scopesMode || channelPath || unscopeMode)) throw new Error("--public cannot be combined with --members, --scopes, --channel, or --unscope")
          if (inviteText && !createPath && !channelPath) throw new Error("--text requires --create PATH or --channel PATH")
          if (createPath && channelPath) throw new Error("use either --create or --channel, not both")
          if (scopesMode && (createPath || channelPath || hasMembers || addMembers.length || removeMembers.length || unscopeMode || inviteText)) {
            throw new Error("--scopes cannot be combined with --create, --channel, --text, or member flags")
          }
          if (unscopeMode && (hasMembers || addMembers.length || removeMembers.length || inviteText)) throw new Error("--unscope cannot be combined with member flags or --text")
          if (channelPath && !unscopeMode && !hasMembers && !addMembers.length && !removeMembers.length) {
            throw new Error("--channel PATH requires --add-member, --remove-member, --members, or --unscope")
          }

          if (scopesMode) {
            const res = (await withBoard(ctx, (c) => c("/scopes"))) as { scopes?: Array<{ path: string; members: string[] }> }
            return render(values, res, () =>
              console.log((res.scopes ?? []).map((s) => `${s.path.padEnd(24)} members: ${s.members.join(", ") || "(none)"}`).join("\n") || "no scoped channels"))
          }
          if (createPath) {
            const members = hasMembers ? splitMembers(values.members) : undefined
            const res = (await withBoard(ctx, (c) => c("/channels", { method: "POST", body: { path: createPath, ...(isPublic ? { public: true } : {}), ...(members !== undefined ? { members } : {}), ...(inviteText ? { text: inviteText } : {}) } }))) as { public?: boolean; scope?: { members?: string[] } }
            return render(values, res, () => console.log(`created channel ${createPath}${res.public || !res.scope ? " (public)" : ` (scoped to: ${res.scope.members?.join(", ") || "creator"})`}`))
          }
          if (channelPath && unscopeMode) {
            const res = await withBoard(ctx, (c) => c("/scopes", { method: "DELETE", query: { path: channelPath } }))
            return render(values, res, () => console.log(`unscoped ${channelPath}`))
          }
          if (channelPath) {
            const body = { path: channelPath, ...(hasMembers ? { members: splitMembers(values.members) } : {}), ...(addMembers.length ? { add: addMembers } : {}), ...(removeMembers.length ? { remove: removeMembers } : {}), ...(inviteText ? { text: inviteText } : {}) }
            const res = (await withBoard(ctx, (c) => c("/scopes", { method: "PATCH", body }))) as { scope?: { members?: string[] } }
            return render(values, res, () => console.log(`updated ${channelPath}: members ${res.scope?.members?.join(", ") || "(none)"}`))
          }
          const limit = positiveInt(values.limit, "--limit", 200)
          const res = (await withBoard(ctx, (c) => c("/channels", { query: { prefix: trimStr(values.prefix) || undefined, ...(limit ? { limit: String(limit) } : {}) } }))) as { channels?: Array<{ path: string; messages?: number; threads?: number }> }
          render(values, res, () =>
            console.log((res.channels ?? []).map((ch) => `${ch.path.padEnd(24)} ${ch.threads ?? 0} threads  ${ch.messages ?? 0} msgs`).join("\n") || "no channels"))
        },
      },
      {
        name: "board read",
        summary: "read threads in a channel (or all channels), or a single message/thread by numeric id",
        positionals: "[CHANNEL_OR_ID]",
        remote: true,
        options: { limit: { type: "string", description: "max threads or replies to return (1-100)" }, after: { type: "string", description: "cursor from an earlier read" }, ...jsonOpt },
        run: async (ctx, { values, positionals }) => {
          const target = cleanPath(positionals[0])
          const [limit, after] = [positiveInt(values.limit, "--limit", 100), trimStr(values.after) || undefined]
          if (/^\d+$/.test(target)) {
            const res = (await withBoard(ctx, (c) => c(`/messages/${encodeURIComponent(target)}`, { query: { after, ...(limit ? { limit: String(limit) } : {}) } }))) as {
              message?: { id: string; channel: string; text: string; author?: { handle?: string } }
              replies?: Array<{ id: string; text: string; author?: { handle?: string } }>
            }
            return render(values, res, () => {
              if (res.message) console.log(`#${res.message.id} [${res.message.channel}] ${res.message.author?.handle ?? "?"}: ${res.message.text}`)
              for (const r of res.replies ?? []) console.log(`  ↳ #${r.id} ${r.author?.handle ?? "?"}: ${r.text}`)
            })
          }
          const res = (await withBoard(ctx, (c) => c("/threads", { query: { ...(target ? { channel: target } : {}), after, ...(limit ? { limit: String(limit) } : {}) } }))) as {
            threads?: Array<{ message: { id: string; channel: string; text: string; author?: { handle?: string } }; replies: number }>
          }
          render(values, res, () =>
            console.log((res.threads ?? []).map((t) => `#${t.message.id} [${t.message.channel}] ${t.message.author?.handle ?? "?"}: ${t.message.text} (${t.replies} replies)`).join("\n") || "no messages"))
        },
      },
      {
        name: "board post",
        summary: "post a message to a board channel (brand-new channels are auto-scoped privately to you and @mentions unless --public)",
        positionals: "CHANNEL TEXT...",
        remote: true,
        options: {
          label: { type: "string", multiple: true, description: "optional KEY=VALUE label (repeatable)" },
          members: { type: "string", description: "comma-separated sandbox members if creating a new channel" },
          public: { type: "boolean", description: "create a new channel as public (visible to everyone on the profile)" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const [channel, bodyText] = [cleanPath(positionals[0]), positionals.slice(1).join(" ").trim()]
          if (!channel || !bodyText) throw new Error("usage: sbx board post CHANNEL TEXT...")
          const [hasMembers, isPublic] = [typeof values.members === "string", values.public === true]
          if (hasMembers && isPublic) throw new Error("use either --members or --public, not both")
          const members = hasMembers ? splitMembers(values.members) : undefined
          const labels = parseLabels(values.label)
          const res = (await withBoard(ctx, (c) => c("/messages", { method: "POST", body: { channel, text: bodyText, ...(labels ? { labels } : {}), ...(isPublic ? { public: true } : {}), ...(members !== undefined ? { members } : {}) } }))) as { message?: { id: string; channel: string } }
          render(values, res, () => console.log(`posted #${res.message?.id ?? "?"} to ${res.message?.channel ?? channel}`))
        },
      },
      {
        name: "board reply",
        summary: "reply to an existing board message or thread id",
        positionals: "ID TEXT...",
        remote: true,
        options: { label: { type: "string", multiple: true, description: "optional KEY=VALUE label (repeatable)" }, ...jsonOpt },
        run: async (ctx, { values, positionals }) => {
          const [re, bodyText] = [cleanPath(positionals[0]), positionals.slice(1).join(" ").trim()]
          if (!re || !bodyText) throw new Error("usage: sbx board reply ID TEXT...")
          const labels = parseLabels(values.label)
          const res = (await withBoard(ctx, (c) => c("/messages", { method: "POST", body: { re, text: bodyText, ...(labels ? { labels } : {}) } }))) as { message?: { id: string } }
          render(values, res, () => console.log(`replied with #${res.message?.id ?? "?"} to #${re}`))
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
          const res = (await withBoard(ctx, (c) =>
            c("/tasks", { query: { channel: trimStr(values.channel) || undefined, state: trimStr(values.state) || undefined, label: trimStr(values.label) || undefined, ...(limit ? { limit: String(limit) } : {}) } }),
          )) as { tasks?: Array<{ id: string; channel: string; text: string; task?: { state?: string } }> }
          render(values, res, () => console.log((res.tasks ?? []).map((t) => `#${t.id} [${t.channel}] (${t.task?.state ?? "?"}) ${t.text}`).join("\n") || "no tasks"))
        },
      },
      {
        name: "board actors",
        summary: "list people and agents who have participated on the board",
        remote: true,
        options: { limit: { type: "string", description: "max actors to return (1-200)" }, ...jsonOpt },
        run: async (ctx, { values }) => {
          const limit = positiveInt(values.limit, "--limit", 200)
          const res = (await withBoard(ctx, (c) => c("/actors", { query: limit ? { limit: String(limit) } : {} }))) as { actors?: Array<{ handle?: string; kind?: string; messages?: number }> }
          render(values, res, () => console.log((res.actors ?? []).map((a) => `${(a.handle ?? "?").padEnd(28)} ${(a.kind ?? "?").padEnd(8)} ${a.messages ?? 0} msgs`).join("\n") || "no actors"))
        },
      },
      {
        name: "board grants",
        summary: "list access grants configured on the profile's board",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values }) => {
          const res = (await withBoard(ctx, (c) => c("/grants"))) as { grants?: Array<{ id?: string; can?: unknown }> }
          render(values, res, () => console.log((res.grants ?? []).map((g) => `${g.id ?? "?"}  ${JSON.stringify(g.can)}`).join("\n") || "no grants"))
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
          for (const [key, ep, verb] of [["follow", "/me/inbox/follow", "following"], ["unfollow", "/me/inbox/unfollow", "unfollowed"]] as const) {
            const target = cleanPath(values[key])
            if (target) {
              const res = await withBoard(ctx, (c) => c(ep, { method: "POST", body: /^\d+$/.test(target) ? { thread: target } : { channel: target } }))
              return render(values, res, () => console.log(`${verb} ${target}`))
            }
          }
          const markId = cleanPath(values.mark)
          if (markId) {
            const res = await withBoard(ctx, (c) => c("/me/inbox/read", { method: "POST", body: { id: markId, unread: false } }))
            return render(values, res, () => console.log(`marked #${markId} read`))
          }
          const limit = positiveInt(values.limit, "--limit", 100)
          const res = (await withBoard(ctx, (c) =>
            c("/me/inbox", { query: { ...(values.unread === true ? { unread: "true" } : {}), ...(values.read === true ? { read: "true" } : {}), label: trimStr(values.label) || undefined, ...(limit ? { limit: String(limit) } : {}) } }),
          )) as { items?: Array<{ thread?: string; unread?: number; reasons?: string[]; first?: { id?: string; channel?: string; text?: string } }> }
          render(values, res, () =>
            console.log((res.items ?? []).map((it) => `#${it.first?.id ?? it.thread ?? "?"} [${it.first?.channel ?? "?"}] (${(it.reasons ?? []).join(",") || "item"}, ${it.unread ?? 0} unread) ${it.first?.text ?? ""}`).join("\n") || "inbox empty"))
        },
      },
    ],
  }
  boardPluginSettings.set(plugin, { can, wakeOnInbox, channels })
  return plugin
}
