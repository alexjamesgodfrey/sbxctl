/**
 * Claude Code as an agent. Two ways to reach a model:
 * - "proxy" (the default): a model proxy that holds the real key or login; the sandbox only has
 *   a placeholder token. Without a proxy it is installed but has no credentials.
 * - "api-key": straight to api.anthropic.com; the key is a provider secret added at the egress,
 *   and the sandbox sends a placeholder in its place.
 */
import type { Finding, SandboxPlugin, SandboxSpec } from "../../core/plugin.ts"
import { modelsFor } from "../../core/shared.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import npmHarness from "../npm-harness.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import mcp from "./guest/mcp.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import sessionsRestore from "./guest/sessions-restore.py" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export interface ClaudeOptions {
  /** Model for the first-boot pane and thread. */
  readonly model?: string
  /** "proxy" (the default): through the model proxy. "api-key": straight to Anthropic. */
  readonly auth?: "proxy" | "api-key"
  /** For "api-key": the provider secret holding ANTHROPIC_API_KEY (`sbx secret anthropic`). Default "sbx-anthropic". */
  readonly secret?: string
  /** For "proxy": an Anthropic-compatible endpoint. Default: the profile's model proxy. */
  readonly baseUrl?: string
}

export const claude = (options: ClaudeOptions = {}): SandboxPlugin => {
  const model = options.model ?? "claude-opus-5-5"
  const auth = options.auth ?? "proxy"
  if (auth !== "proxy" && auth !== "api-key") throw new Error(`claude: auth is "proxy" or "api-key", not ${JSON.stringify(auth)}`)
  const secret = options.secret ?? "sbx-anthropic"
  return {
    id: "claude",
    kind: "harness",
    ...(auth === "api-key" ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    doctor: async (ctx): Promise<Finding[]> => {
      if (auth !== "api-key") return []
      return (await ctx.provider.hasSecret(secret))
        ? [{ level: "ok", label: "Anthropic API key (Claude Code)" }]
        : [{ level: "fix", label: "Anthropic API key (Claude Code)", fix: `sbx secret anthropic ${ctx.profile.flags}   (key on stdin)` }]
    },
    commands:
      auth === "api-key"
        ? [
            {
              name: "secret anthropic",
              summary: "store the Anthropic API key for Claude Code (key on stdin); it is added at the egress, never inside a sandbox",
              run: async (ctx) => {
                const key = (await Bun.stdin.text()).trim()
                if (!key) throw new Error("no key on stdin")
                const check = await fetch("https://api.anthropic.com/v1/models", { headers: { "x-api-key": key, "anthropic-version": "2023-06-01" } })
                if (!check.ok) throw new Error(`Anthropic rejected the key (HTTP ${check.status}); nothing stored`)
                await ctx.provider.putSecret(secret, { ANTHROPIC_API_KEY: key })
                ctx.say(`stored the Anthropic API key as ${ctx.provider.description} secret ${secret}`)
              },
            },
          ]
        : [],
    register: (ctx) => {
      ctx.registry.sessionSources.push({ harness: "claude", command: "python3 /run/sbx/sessions.d/claude.py", restore: "python3 /run/sbx/sessions.d/claude-restore.py" })
      ctx.registry.agents.push({ id: "claude", name: "Claude", command: `claude --model ${model}`, model })
    },
    image: () => [{ id: "claude", order: 44, commands: ["RUN npm i -g @anthropic-ai/claude-code@latest && rm -rf /root/.npm && mkdir -p /opt/sbx && touch /opt/sbx/.claude-ok"] }],
    sandbox: (ctx): Partial<SandboxSpec> => {
      // Claude Code refuses its skip-permissions mode (T3's full-access mode) as root unless
      // told it runs in a sandbox, which it does.
      if (auth === "api-key") {
        // The placeholder is what Claude Code sends as x-api-key; the provider puts the key in its place.
        return { env: { IS_SANDBOX: "1", ANTHROPIC_API_KEY: "sbx-placeholder" }, egress: [{ domain: "api.anthropic.com", headers: { "x-api-key": "$ANTHROPIC_API_KEY" }, secret }] }
      }
      const baseUrl = options.baseUrl ?? modelsFor(ctx)?.anthropicBaseUrl
      return { env: { IS_SANDBOX: "1", ...(baseUrl ? { ANTHROPIC_BASE_URL: baseUrl, ANTHROPIC_AUTH_TOKEN: "sbx-placeholder" } : {}) } }
    },
    guest: () => ({
      // For people's own accounts (plugins/ssh).
      files: [
        { path: "/run/sbx/person.d/claude.sh", content: person },
        { path: "/run/sbx/sessions.d/claude.py", content: sessions },
        { path: "/run/sbx/sessions.d/claude-restore.py", content: sessionsRestore },
        // The registry's MCP servers into one account's ~/.claude.json (the boot step and the per-person step run it).
        { path: "/run/sbx/claude/mcp.sh", content: mcp, mode: "700" },
      ],
      steps: [
        { kind: "boot", order: 25, name: "claude", script: `# sbx-parallel: harnesses\n${npmHarness}\n${boot}` },
        { kind: "post", order: 80, name: "claude-refresh", script: `${npmHarness}\nrefresh_npm_harness claude @anthropic-ai/claude-code\n` },
        { kind: "off", name: "claude", script: off },
        { kind: "activity", name: "claude", script: activity },
      ],
    }),
  }
}
