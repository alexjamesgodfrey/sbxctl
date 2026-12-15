/**
 * OpenCode as an agent, with the model providers you declare (any OpenAI-compatible API, Morph
 * for one). A provider's key is never in the sandbox: OpenCode sends a placeholder, and the
 * provider replaces the Authorization header with the key from a provider secret as requests
 * leave the sandbox (`sbx secret opencode NAME`).
 *
 * Which providers and which model are yours, like a model proxy: in a shared profile they come
 * from your own config and are only given to sandboxes you made, so that waking a teammate's
 * sandbox never hands it your key.
 */
import { readStdinText } from "../../core/context.ts"
import { secretOf, type EgressRule, type Finding, type SandboxContext, type SandboxPlugin } from "../../core/plugin.ts"
import { account, makersOwn } from "../../core/shared.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import postRefresh from "./guest/post-refresh.sh" with { type: "text" }
import config from "./guest/config.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import sessionsRestore from "./guest/sessions-restore.py" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

/** What OpenCode sends as its key. It is replaced at the egress. */
export const PLACEHOLDER_KEY = "sbx-placeholder"
/** The key in a provider's secret. */
export const OPENCODE_KEY = "API_KEY"
export const OPENCODE_VERSION = "latest"

/** One of OpenCode's own provider blocks, as in its opencode.json, plus `secret`. */
export type OpenCodeProvider = Readonly<Record<string, unknown>> & { readonly secret?: string; readonly options?: Readonly<Record<string, unknown>> }

export interface OpenCodeOptions {
  /** The OpenCode release installed (GitHub releases of anomalyco/opencode). */
  readonly version?: string
  /** "provider/model", OpenCode's default model, for its first-boot pane and thread. */
  readonly model?: string
  /** Providers by OpenCode's id for them: OpenCode's provider block, with `secret` naming the
   * provider secret whose API_KEY is added at the egress (needs `options.baseURL`). When there
   * are any, OpenCode uses only these. */
  readonly providers?: Readonly<Record<string, OpenCodeProvider>>
}

const isTable = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

export const opencode = (options: OpenCodeOptions = {}): SandboxPlugin => {
  const version = options.version || OPENCODE_VERSION
  if (version !== "latest" && !/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`opencode: version is a release like "2.4.4" or "latest", not ${JSON.stringify(version)}`)
  const release = version === "latest" ? "latest/download" : `download/v${version}`
  const model = options.model || undefined
  if (model && !/^[^/\s]+\/\S+$/.test(model)) throw new Error(`opencode: model is "provider/model", like "morph/morph-kimik3", not ${JSON.stringify(model)}`)
  const providers = options.providers ?? {}
  if (!isTable(providers)) throw new Error("opencode: providers is a table of providers: [opencode.providers.NAME]")
  /** Where each provider with a secret has its key added: the host of its base URL. */
  const keyed: Array<{ id: string; secret: string; baseUrl: string; host: string }> = []
  for (const [id, provider] of Object.entries(providers)) {
    if (!/^[A-Za-z0-9_-]+$/.test(id)) throw new Error(`opencode: a provider's name is letters, digits, - and _, not ${JSON.stringify(id)}`)
    if (!isTable(provider)) throw new Error(`opencode: [opencode.providers.${id}] is a table, OpenCode's provider block`)
    if (provider.secret === undefined) continue
    if (typeof provider.secret !== "string" || !provider.secret) throw new Error(`opencode: [opencode.providers.${id}] secret is the name of a provider secret`)
    const baseUrl = isTable(provider.options) ? provider.options.baseURL : undefined
    let host: string
    try {
      host = new URL(String(baseUrl)).hostname
    } catch {
      throw new Error(`opencode: [opencode.providers.${id}] has a secret, so it needs options.baseURL, the https address its key is added to`)
    }
    keyed.push({ id, secret: provider.secret, baseUrl: String(baseUrl).replace(/\/+$/, ""), host })
  }

  /** What sbx writes into OpenCode's config: OpenCode's own keys only. Your providers and
   * model go into the sandboxes you made, and are kept with them for whoever wakes one later. */
  const settings = (ctx: SandboxContext) => makersOwn(ctx, "settings", own()) ?? {}
  const own = () => {
    const provider = Object.fromEntries(
      Object.entries(providers).map(([id, { secret, ...block }]) => [
        id,
        secret ? { ...block, options: { ...(isTable(block.options) ? block.options : {}), apiKey: PLACEHOLDER_KEY } } : block,
      ]),
    )
    // Declared providers are the only ones: OpenCode would otherwise also offer every provider it
    // finds credentials for in the sandbox (Bedrock, with the aws plugin's).
    return { ...(model ? { model } : {}), ...(Object.keys(provider).length ? { provider, enabled_providers: Object.keys(provider) } : {}) }
  }

  return {
    id: "opencode",
    kind: "harness",
    ...(keyed.length ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    register: (ctx) => {
      // The TUI takes the welcome prompt with --prompt; its model is the config's default.
      ctx.registry.sessionSources.push({ harness: "opencode", command: "python3 /run/sbx/sessions.d/opencode.py", restore: "python3 /run/sbx/sessions.d/opencode-restore.py" })
      ctx.registry.agents.push({ id: "opencode", name: "OpenCode", command: "opencode --prompt", ...(model ? { model } : {}) })
    },
    doctor: async (ctx): Promise<Finding[]> =>
      Promise.all(
        keyed.map(async ({ id, secret }): Promise<Finding> =>
          (await ctx.provider.hasSecret(secretOf(secret, account())))
            ? { level: "ok", label: `${id} key (OpenCode)` }
            : { level: "fix", label: `${id} key (OpenCode)`, fix: `sbx secret opencode ${id} -p ${ctx.profile.base} < key-file` },
        ),
      ),
    commands: [
      {
        name: "secret opencode",
        summary: "store the API key of one of OpenCode's providers (key on stdin); it is added at the egress, never inside a sandbox",
        positionals: "PROVIDER",
        run: async (ctx, { positionals }) => {
          const id = positionals[0]
          const target = keyed.find((k) => k.id === id)
          if (!target) {
            throw new Error(
              keyed.length
                ? `${id ? `${id} is not` : "say which provider: one of"} ${keyed.map((k) => k.id).join(", ")}${id ? ", the providers with a secret in [opencode.providers]" : ""}`
                : `no provider in [opencode.providers] has a secret; add one with secret = "..." first (sbx skill show config)`,
            )
          }
          const key = (await readStdinText()).trim()
          if (!key) throw new Error("no key on stdin")
          const check = await fetch(`${target.baseUrl}/models`, { headers: { Authorization: `Bearer ${key}` }, signal: AbortSignal.timeout(15_000) }).catch(() => null)
          if (check && (check.status === 401 || check.status === 403)) throw new Error(`${target.host} rejected the key (HTTP ${check.status}); nothing stored`)
          await ctx.provider.putSecret(secretOf(target.secret, account()), { [OPENCODE_KEY]: key })
          ctx.say(`stored the ${id} key as ${ctx.provider.description} secret ${secretOf(target.secret, account())}${check?.ok ? ` (${target.host} accepted it)` : ""}`)
        },
      },
    ],
    image: () => [
      {
        id: "opencode",
        order: 46,
        commands: [
          `RUN a=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/') && curl -fsSL https://github.com/anomalyco/opencode/releases/${release}/opencode-linux-$a.tar.gz | tar -xz -C /usr/local/bin opencode && opencode --version`,
        ],
      },
    ],
    // The keys that are added are those of whoever made the sandbox (see `settings`).
    sandbox: (ctx) => {
      const kept = makersOwn(ctx, "egress", keyed.length ? keyed.map(({ host, secret }) => ({ host, secret })) : undefined)
      if (!kept?.length) return {}
      return {
        egress: kept.map(({ host, secret }): EgressRule => ({ domain: host, secret, headers: { Authorization: `Bearer $${OPENCODE_KEY}` } })),
      }
    },
    guest: (ctx) => ({
      env: { SBX_OPENCODE_VERSION: version, SBX_OPENCODE_RELEASE: release },
      files: [
        { path: "/run/sbx/opencode/config.json", content: JSON.stringify(settings(ctx)) },
        // Your settings and the registry's MCP servers into one account's opencode.json (the boot step and the per-person step run it).
        { path: "/run/sbx/opencode/config.sh", content: config, mode: "700" },
        // For people's own accounts (plugins/ssh).
        { path: "/run/sbx/person.d/opencode.sh", content: person },
        { path: "/run/sbx/sessions.d/opencode.py", content: sessions },
        { path: "/run/sbx/sessions.d/opencode-restore.py", content: sessionsRestore },
      ],
      steps: [
        { kind: "boot", order: 27, name: "opencode", script: boot },
        { kind: "post", order: 82, name: "opencode-refresh", script: postRefresh },
        { kind: "off", name: "opencode", script: off },
        { kind: "activity", name: "opencode", script: activity },
      ],
    }),
  }
}
