/**
 * Claude Code as an agent. It talks to a model proxy on the tailnet that holds the real key or
 * login; the sandbox only has a placeholder token. Without one it is installed but has no
 * credentials.
 */
import type { SandboxPlugin } from "../../core/plugin.ts"
import { modelsFor } from "../../core/shared.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import mcp from "./guest/mcp.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import sessionsRestore from "./guest/sessions-restore.py" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export interface ClaudeOptions {
  /** Model for the first-boot pane and thread. */
  readonly model?: string
  /** Anthropic-compatible endpoint. Default: the profile's model proxy. */
  readonly baseUrl?: string
}

export const claude = (options: ClaudeOptions = {}): SandboxPlugin => {
  const model = options.model ?? "claude-opus-5-5"
  return {
    id: "claude",
    kind: "harness",
    register: (ctx) => {
      ctx.registry.sessionSources.push({ harness: "claude", command: "python3 /run/sbx/sessions.d/claude.py", restore: "python3 /run/sbx/sessions.d/claude-restore.py" })
      ctx.registry.agents.push({ id: "claude", name: "Claude", command: `claude --model ${model}`, model })
    },
    image: () => [{ id: "claude", order: 44, commands: ["RUN npm i -g @anthropic-ai/claude-code"] }],
    sandbox: (ctx) => {
      const baseUrl = options.baseUrl ?? modelsFor(ctx)?.anthropicBaseUrl
      return {
        env: {
          // Claude Code refuses its skip-permissions mode (T3's full-access mode) as root unless
          // told it runs in a sandbox, which it does.
          IS_SANDBOX: "1",
          ...(baseUrl ? { ANTHROPIC_BASE_URL: baseUrl, ANTHROPIC_AUTH_TOKEN: "sbx-placeholder" } : {}),
        },
      }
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
        { kind: "boot", order: 25, name: "claude", script: boot },
        { kind: "off", name: "claude", script: off },
        { kind: "activity", name: "claude", script: activity },
      ],
    }),
  }
}
