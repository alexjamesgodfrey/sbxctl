/**
 * `sbx skill setup | remove | status`: the skill that teaches a coding agent (Claude Code, Codex,
 * OpenCode, Pi) to drive sbx, in each agent's skills directory.
 *
 * What is installed is a stub of a few lines: it tells the agent to run `sbx skill show` and
 * follow the guide that prints. The guide therefore always comes from the sbxctl that is
 * installed (in a repo that pins one, from that one), and updating sbxctl updates what agents
 * are told without installing anything again. This is how Rex ships its skill (`rex skill`).
 *
 * Everything is a function of a home directory, an environment and a working directory, so the
 * tests run it against a temp directory; nothing here reads the configuration.
 */
import { spawnSync } from "node:child_process"
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, rmdirSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { delimiter, join } from "node:path"

export const SKILL_NAME = "sbxctl"
/** Goes up when the stub's text changes, which is what makes an installed one "outdated". */
export const STUB_VERSION = "4"
const MARKER = "sbxctl-stub:"

export const STUB = `---
name: ${SKILL_NAME}
description: Make and manage cloud dev machines (sandboxes, dev boxes, remote VMs) with the sbx CLI (sbxctl). Create one with one or more repos, wake or sleep it, run commands in it, read its state as JSON, preview a branch, and read or change sbxctl's profiles and configuration. Use it for any task about sbx, sbxctl, a sandbox, or a remote or cloud dev box.
metadata:
  ${MARKER} "${STUB_VERSION}"
---
<!-- Installed by "sbx skill setup". Remove it with "sbx skill remove". -->

Run \`sbx skill show\` and follow the guide it prints. The guide comes from the installed sbxctl,
so it describes the commands available in that version. Run it by itself: read together with
another command it is longer than a tool shows, and is cut off. \`sbx skill show config WORDS\` prints
what the reference for the configuration says about something (\`sbx skill show config sleep\`).

Where \`sbx\` is not on PATH, the command may be \`sbxctl\`, or a launcher in the repo: \`./sbx\`.
When none is there, sbxctl is not installed: \`curl -fsSL https://sbxctl.dev/install | bash\`
installs it, when the person wants that.

If \`sbx skill show\` fails, the installed sbxctl predates the guide. Start with \`sbx help\`,
then \`sbx ls\` and \`sbx profile ls\`.
`

export type AgentId = "claude" | "codex" | "opencode" | "pi"

export interface Where {
  readonly home: string
  readonly env: Readonly<Record<string, string | undefined>>
  /** The repository to set up, for `--project`. */
  readonly cwd: string
}

interface Agent {
  readonly id: AgentId
  readonly name: string
  /** Its configuration directory: there when the agent was ever run on this machine. */
  readonly config: (at: Where) => string
  readonly bin: string
  /** Its skills directory for the account, and inside a repository. */
  readonly user: (at: Where) => string
  readonly project: string
}

/** Most agents read the same directory; Claude Code reads its own. */
const shared = (at: Where) => join(at.home, ".agents", "skills")
const claudeDir = (at: Where) => at.env.CLAUDE_CONFIG_DIR || join(at.home, ".claude")

export const AGENTS: ReadonlyArray<Agent> = [
  { id: "claude", name: "Claude Code", config: claudeDir, bin: "claude", user: (at) => join(claudeDir(at), "skills"), project: join(".claude", "skills") },
  { id: "codex", name: "Codex", config: (at) => at.env.CODEX_HOME || join(at.home, ".codex"), bin: "codex", user: shared, project: join(".agents", "skills") },
  { id: "opencode", name: "OpenCode", config: (at) => join(at.env.XDG_CONFIG_HOME || join(at.home, ".config"), "opencode"), bin: "opencode", user: shared, project: join(".agents", "skills") },
  { id: "pi", name: "Pi", config: (at) => join(at.home, ".pi"), bin: "pi", user: shared, project: join(".agents", "skills") },
]

export const isAgent = (id: string): id is AgentId => AGENTS.some((agent) => agent.id === id)

export const here = (): Where => ({ home: process.env.HOME || homedir(), env: process.env, cwd: process.cwd() })

const onPath = (bin: string, at: Where) => (at.env.PATH ?? "").split(delimiter).some((dir) => dir && existsSync(join(dir, bin)))

const detected = (agent: Agent, at: Where) => existsSync(agent.config(at)) || onPath(agent.bin, at)

/** The repository `cwd` is in, else `cwd` itself. */
const projectRoot = (at: Where) => {
  const r = spawnSync("git", ["-C", at.cwd, "rev-parse", "--show-toplevel"], { encoding: "utf8" })
  return r.status === 0 && r.stdout.trim() ? r.stdout.trim() : at.cwd
}

export type Scope = "user" | "project"

/** Where an agent's copy of the skill is: a directory holding SKILL.md. */
const skillDir = (agent: Agent, scope: Scope, at: Where) => join(scope === "project" ? join(projectRoot(at), agent.project) : agent.user(at), SKILL_NAME)

/**
 * - current: installed and up to date
 * - outdated: installed by another sbxctl, or edited since
 * - missing: not installed
 * - foreign: a skill of the same name that sbx did not install
 * - unreadable: the file could not be read
 */
export type State = "current" | "outdated" | "missing" | "foreign" | "unreadable"

export const stateOf = (dir: string): State => {
  let entry: ReturnType<typeof lstatSync>
  try {
    entry = lstatSync(dir)
  } catch {
    return "missing"
  }
  // sbx only ever makes a directory of its own: a file or a link under that name is someone's.
  if (!entry.isDirectory()) return "foreign"
  try {
    const file = join(dir, "SKILL.md")
    if (!existsSync(file)) return readdirSync(dir).length > 0 ? "foreign" : "missing"
    const text = readFileSync(file, "utf8")
    return text === STUB ? "current" : text.includes(MARKER) ? "outdated" : "foreign"
  } catch {
    return "unreadable"
  }
}

export interface Status {
  readonly scope: Scope
  readonly agents: ReadonlyArray<{ readonly id: AgentId; readonly name: string; readonly detected: boolean; readonly path: string; readonly state: State }>
}

export const status = (scope: Scope, at: Where = here()): Status => ({
  scope,
  agents: AGENTS.map((agent) => {
    const path = skillDir(agent, scope, at)
    return { id: agent.id, name: agent.name, detected: detected(agent, at), path, state: stateOf(path) }
  }),
})

export type Change = "created" | "updated" | "replaced" | "unchanged" | "removed" | "absent" | "conflict" | "failed"

export interface Step {
  /** The agents that read this directory. */
  readonly agents: ReadonlyArray<AgentId>
  readonly path: string
  readonly change: Change
  readonly reason?: string
}

export interface Result {
  readonly action: "setup" | "remove"
  readonly scope: Scope
  readonly dryRun: boolean
  readonly steps: ReadonlyArray<Step>
  /** false when a step was a conflict or failed. */
  readonly ok: boolean
}

export interface Options {
  readonly scope: Scope
  /** Only these agents. Default for setup: the ones found on this machine. For remove: every one. */
  readonly agents?: ReadonlyArray<AgentId>
  readonly dryRun?: boolean
  /** Replace a skill of the same name that sbx did not install. */
  readonly force?: boolean
}

/**
 * The directories to act on for these agents, each with every agent that reads it: a directory
 * several agents share is changed for all of them, whichever was named.
 */
const targets = (agents: ReadonlyArray<Agent>, scope: Scope, at: Where) =>
  [...new Set(agents.map((agent) => skillDir(agent, scope, at)))].map((path) => ({ path, agents: AGENTS.filter((agent) => skillDir(agent, scope, at) === path).map((agent) => agent.id) }))

const done = (action: Result["action"], options: Options, steps: Step[]): Result => ({
  action,
  scope: options.scope,
  dryRun: options.dryRun ?? false,
  steps,
  ok: steps.every((step) => step.change !== "conflict" && step.change !== "failed"),
})

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

export const setup = (options: Options, at: Where = here()): Result => {
  const named = options.agents ? AGENTS.filter((agent) => options.agents!.includes(agent.id)) : AGENTS.filter((agent) => detected(agent, at))
  // No agent found: the directory most of them read, for the one installed later.
  const chosen = named.length ? named : AGENTS.filter((agent) => agent.id !== "claude")
  const steps = targets(chosen, options.scope, at).map(({ path, agents }): Step => {
    const state = stateOf(path)
    if (state === "current") return { agents, path, change: "unchanged" }
    if (state === "unreadable") return { agents, path, change: "failed", reason: `${join(path, "SKILL.md")} could not be read` }
    if (state === "foreign" && !options.force) {
      return { agents, path, change: "conflict", reason: `a skill named ${SKILL_NAME} is there that sbx did not install; --force replaces it` }
    }
    const change: Change = state === "missing" ? "created" : state === "outdated" ? "updated" : "replaced"
    if (!options.dryRun) {
      try {
        if (state === "foreign") rmSync(path, { recursive: true, force: true })
        mkdirSync(path, { recursive: true })
        writeFileSync(join(path, "SKILL.md"), STUB)
      } catch (cause) {
        return { agents, path, change: "failed", reason: text(cause) }
      }
    }
    return { agents, path, change }
  })
  return done("setup", options, steps)
}

/** Only what sbx installed goes: a skill of the same name that it did not install is left. */
export const remove = (options: Options, at: Where = here()): Result => {
  const chosen = options.agents ? AGENTS.filter((agent) => options.agents!.includes(agent.id)) : AGENTS
  const steps = targets(chosen, options.scope, at).map(({ path, agents }): Step => {
    const state = stateOf(path)
    if (state === "missing") return { agents, path, change: "absent" }
    if (state === "foreign" || state === "unreadable") return { agents, path, change: "unchanged", reason: `a skill named ${SKILL_NAME} that sbx did not install: left as it is` }
    if (!options.dryRun) {
      try {
        rmSync(join(path, "SKILL.md"))
        // The directory too, unless something else was put in it. Nothing above it: a skills
        // directory may be empty and still be someone's.
        if (readdirSync(path).length === 0) rmdirSync(path)
      } catch (cause) {
        return { agents, path, change: "failed", reason: text(cause) }
      }
    }
    return { agents, path, change: "removed" }
  })
  return done("remove", options, steps)
}

// ---------------------------------------------------------------- for people

const short = (path: string, at: Where) => (path.startsWith(`${at.home}/`) ? `~${path.slice(at.home.length)}` : path)
const names = (ids: ReadonlyArray<AgentId>) => ids.map((id) => AGENTS.find((agent) => agent.id === id)!.name).join(", ")

export const statusText = (report: Status, prog: string, at: Where = here()): string => {
  const lines = report.agents.flatMap((agent) => [`${agent.name} (${agent.detected ? "found" : "not found"})`, `  skill  ${agent.state.padEnd(11)} ${short(agent.path, at)}`, ""])
  const wanted = report.agents.some((agent) => agent.detected && agent.state !== "current")
  return [...lines, wanted ? `Run "${prog} skill setup${report.scope === "project" ? " --project" : ""}" to install or update the skill.` : "The skill is installed and up to date."].join("\n")
}

export const resultText = (result: Result, at: Where = here()): string =>
  [
    ...(result.dryRun ? ["Dry run: nothing was changed. This is what would happen.", ""] : []),
    ...result.steps.flatMap((step) => [names(step.agents), `  skill  ${step.change.padEnd(11)} ${short(step.path, at)}${step.reason ? `\n         ${step.reason}` : ""}`, ""]),
  ]
    .join("\n")
    .trimEnd()
