/**
 * Codex as an agent, authenticated one of two ways, neither of which puts a key in the sandbox:
 * - "proxy": through the profile's model proxy on the tailnet, which holds the key or login
 * - "api-key": straight to api.openai.com; the key is a provider secret added at the egress
 */
import { readStdinText } from "../../core/context.ts"
import { modelsFor } from "../../core/shared.ts"
import type { Finding, SandboxPlugin } from "../../core/plugin.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import npmHarness from "../npm-harness.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import mcp from "./guest/mcp.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export interface CodexOptions {
  /** Model for the first-boot pane and thread. */
  readonly model?: string
  /** "proxy" (the default): through the model proxy. "api-key": straight to OpenAI. */
  readonly auth?: "proxy" | "api-key"
  /** For "api-key": the provider secret holding OPENAI_API_KEY (`sbx secret openai`). Default "sbx-openai". */
  readonly secret?: string
  /** For "proxy": an OpenAI-compatible endpoint. Default: the profile's model proxy. */
  readonly baseUrl?: string
}

/**
 * Codex's own program is an optional dependency of its npm package, one per platform, and npm
 * passes over an optional dependency it could not fetch without a word: the install succeeds and
 * `codex` then fails with "Missing optional dependency". So the image is only built with a Codex
 * that runs, trying once more before giving up.
 */
const CODEX_INSTALL = "RUN npm i -g @openai/codex@latest && (codex --version || (sleep 15 && npm i -g --force @openai/codex@latest && codex --version)) && rm -rf /root/.npm && mkdir -p /opt/sbx && touch /opt/sbx/.codex-ok"

export const CODEX_MODEL = "gpt-6.3-astra"

export const codex = (options: CodexOptions = {}): SandboxPlugin => {
  const model = options.model ?? CODEX_MODEL
  const auth = options.auth ?? "proxy"
  if (auth !== "proxy" && auth !== "api-key") throw new Error(`codex: auth is "proxy" or "api-key", not ${JSON.stringify(auth)}`)
  const secret = options.secret ?? "sbx-openai"
  return {
    id: "codex",
    kind: "harness",
    ...(auth === "api-key" ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    register: (ctx) => {
      ctx.registry.sessionSources.push({ harness: "codex", command: "python3 /run/sbx/sessions.d/codex.py" })
      ctx.registry.agents.push({ id: "codex", name: "Codex", command: `codex -m ${model}`, model })
    },
    doctor: async (ctx): Promise<Finding[]> => {
      if (auth !== "api-key") return []
      return (await ctx.provider.hasSecret(secret))
        ? [{ level: "ok", label: "OpenAI API key (Codex)" }]
        : [{ level: "fix", label: "OpenAI API key (Codex)", fix: `sbx secret openai ${ctx.profile.flags}   (key on stdin)` }]
    },
    commands: [
      {
        name: "secret openai",
        summary: "store the OpenAI API key for Codex (key on stdin); it is added at the egress, never inside a sandbox",
        run: async (ctx) => {
          const key = (await readStdinText()).trim()
          if (!key) throw new Error("no key on stdin")
          const check = await fetch("https://api.openai.com/v1/models", { headers: { Authorization: `Bearer ${key}` } })
          if (!check.ok) throw new Error(`OpenAI rejected the key (HTTP ${check.status}); nothing stored`)
          await ctx.provider.putSecret(secret, { OPENAI_API_KEY: key })
          ctx.say(`stored the OpenAI API key as ${ctx.provider.description} secret ${secret}`)
        },
      },
    ],
    image: () => [{ id: "codex", order: 42, commands: [CODEX_INSTALL] }],
    sandbox: () =>
      auth === "api-key"
        ? { env: { OPENAI_API_KEY: "sbx-placeholder" }, egress: [{ domain: "api.openai.com", headers: { Authorization: "Bearer $OPENAI_API_KEY" }, secret }] }
        : {},
    guest: (ctx) => ({
      env: { SBX_CODEX_AUTH: auth, SBX_OPENAI_BASE_URL: auth === "proxy" ? (options.baseUrl ?? modelsFor(ctx)?.openaiBaseUrl ?? "") : "" },
      // For people's own accounts (plugins/ssh).
      files: [
        { path: "/run/sbx/person.d/codex.sh", content: person },
        { path: "/run/sbx/sessions.d/codex.py", content: sessions },
        // The registry's MCP servers into one config.toml (the boot step and the per-person step run it).
        { path: "/run/sbx/codex/mcp.sh", content: mcp, mode: "700" },
      ],
      steps: [
        { kind: "boot", order: 26, name: "codex", script: `# sbx-parallel: harnesses\n${npmHarness}\n${boot}` },
        { kind: "post", order: 81, name: "codex-refresh", script: `${npmHarness}\nrefresh_npm_harness codex @openai/codex\n` },
        { kind: "off", name: "codex", script: off },
        { kind: "activity", name: "codex", script: activity },
      ],
    }),
  }
}
