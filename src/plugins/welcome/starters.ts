/**
 * Built-in starter scripts for the first-boot welcome layout.
 *
 * Each starter is a plain shell script that can be selected by name (`welcome.starter`) or
 * copied and modified (`sbx welcome show NAME > welcome.sh && sbx welcome set --file welcome.sh`).
 */
import agentShell from "./guest/starters/agent-shell.sh" with { type: "text" }
import agentsOnly from "./guest/starters/agents-only.sh" with { type: "text" }
import cleanShell from "./guest/starters/clean-shell.sh" with { type: "text" }
import defaultLayout from "./guest/starters/default.sh" with { type: "text" }
import editorFocus from "./guest/starters/editor-focus.sh" with { type: "text" }
import multiWindow from "./guest/starters/multi-window.sh" with { type: "text" }
import workbench from "./guest/starters/workbench.sh" with { type: "text" }

export interface WelcomeStarter {
  readonly name: string
  readonly summary: string
  readonly layout: string
  readonly script: string
}

/** Maximum size for an inline `welcome.script` stored in config or control-plane state (64 KiB). */
export const MAX_WELCOME_SCRIPT_BYTES = 64 * 1024

export const STARTERS: ReadonlyArray<WelcomeStarter> = [
  {
    name: "default",
    summary: "enabled agents stacked on the left, full-height editor on the right",
    layout: "┌ agent 1 ┬              ┐\n├ agent 2 ┤    editor    │\n└─────────┴──────────────┘",
    script: defaultLayout,
  },
  {
    name: "editor-focus",
    summary: "wide editor on the left (65%), primary agent and shell stacked on the right",
    layout: "┌                ┬ agent ┐\n│     editor     ├───────┤\n└────────────────┴ shell ┘",
    script: editorFocus,
  },
  {
    name: "agent-shell",
    summary: "primary agent on the left, interactive shell on the right (no editor)",
    layout: "┌         ┬         ┐\n│  agent  │  shell  │\n└─────────┴─────────┘",
    script: agentShell,
  },
  {
    name: "agents-only",
    summary: "enabled agents side-by-side or in a 2-column grid (no editor)",
    layout: "┌ agent 1 ┬ agent 2 ┐\n├ agent 3 ┼ agent 4 ┤\n└─────────┴─────────┘",
    script: agentsOnly,
  },
  {
    name: "multi-window",
    summary: "separate Rex windows for editor, agents, and one shell pane per repo",
    layout: "[editor]  full-screen editor\n[agents]  enabled agents stacked\n[shell]   one shell per repo",
    script: multiWindow,
  },
  {
    name: "workbench",
    summary: "editor + lazygit on the left, primary agent + shell on the right",
    layout: "┌  editor  ┬  agent  ┐\n├──────────┼─────────┤\n│ lazygit  │  shell  │\n└──────────┴─────────┘",
    script: workbench,
  },
  {
    name: "clean-shell",
    summary: "named Rex session with a single interactive shell (no agents or editor)",
    layout: "┌                   ┐\n│       shell       │\n└───────────────────┘",
    script: cleanShell,
  },
]

export const STARTER_NAMES: ReadonlyArray<string> = STARTERS.map((s) => s.name)

/** Valid starter slug for built-in and plugin-registered starters. */
export const STARTER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/

export const allStarters = (extra?: ReadonlyArray<WelcomeStarter>): ReadonlyArray<WelcomeStarter> => {
  if (!extra?.length) return STARTERS
  const byName = new Map<string, WelcomeStarter>(STARTERS.map((s) => [s.name, s]))
  for (const one of extra) byName.set(one.name, one)
  return [...byName.values()]
}

export const starterByName = (name: string, extra?: ReadonlyArray<WelcomeStarter>): WelcomeStarter | undefined =>
  allStarters(extra).find((s) => s.name === name)

export const validateWelcomeStarter = (
  value: unknown,
  extra?: ReadonlyArray<WelcomeStarter>,
  allowUnregistered = false,
): string => {
  if (typeof value !== "string") {
    throw new Error(`welcome.starter must be one of ${allStarters(extra).map((s) => s.name).join(", ")}, not ${JSON.stringify(value)}`)
  }
  const trimmed = value.trim()
  if (!trimmed) return "default"
  const list = allStarters(extra)
  if (list.some((s) => s.name === trimmed)) return trimmed
  if (allowUnregistered && STARTER_NAME_RE.test(trimmed)) return trimmed
  throw new Error(`welcome.starter must be one of ${list.map((s) => s.name).join(", ")}, not ${JSON.stringify(value)}`)
}

export const validateWelcomeScript = (value: unknown): string => {
  if (typeof value !== "string") throw new Error(`welcome.script must be a shell script string, not ${JSON.stringify(value)}`)
  const bytes = Buffer.byteLength(value, "utf8")
  if (bytes > MAX_WELCOME_SCRIPT_BYTES) {
    throw new Error(`welcome.script is ${bytes} bytes (max ${MAX_WELCOME_SCRIPT_BYTES} bytes)`)
  }
  return value
}
