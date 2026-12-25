/**
 * `sbx skill` and `sbx version`: the guide a coding agent follows to drive sbx, and the commands
 * that install it (install.ts).
 *
 * The guide is guide.md, what an agent reads first and short enough to read whole, and topics
 * read when a task is about one: commands.md (every option, every --json), profiles.md,
 * schedules.md, webhooks.md, images.md, and config.md, the reference for the configuration. The table of settings in config.md is made
 * from the settings themselves (core/settings.ts), so it cannot name one that does not exist.
 */
import { parseArgs } from "node:util"
import pkg from "../../package.json" with { type: "json" }
import { ownCommit } from "../core/pin.ts"
import { settingsReference } from "../core/settings.ts"
import { MACHINE_ONLY } from "../core/toml.ts"
import commandsText from "./commands.md" with { type: "text" }
import configText from "./config.md" with { type: "text" }
import guideText from "./guide.md" with { type: "text" }
import imagesText from "./images.md" with { type: "text" }
import profilesText from "./profiles.md" with { type: "text" }
import schedulesText from "./schedules.md" with { type: "text" }
import webhooksText from "./webhooks.md" with { type: "text" }
import { AGENTS, here, isAgent, remove, resultText, setup, status, statusText, type AgentId, type Scope } from "./install.ts"

/** What `sbx skill show TOPIC` prints; the guide itself is the one without a name. */
export const TOPICS: Readonly<Record<string, () => string>> = {
  guide: () => guideText,
  commands: () => commandsText,
  profiles: () => profilesText,
  schedules: () => schedulesText,
  webhooks: () => webhooksText,
  images: () => imagesText,
  config: () => configText.replace("{{settings}}", settingsReference()).replace("{{machine_only}}", MACHINE_ONLY.map((key) => `\`${key}\``).join(", ")),
}

export const guide = (topic = "guide"): string | undefined => TOPICS[topic]?.()

class Usage extends Error {}

const agentsOf = (given: unknown): AgentId[] | undefined => {
  const list = (given as string[] | undefined) ?? []
  for (const id of list) if (!isAgent(id)) throw new Usage(`--agent is one of ${AGENTS.map((agent) => agent.id).join(", ")}, not ${id}`)
  return list.length ? (list as AgentId[]) : undefined
}

export const runSkill = (rest: string[], prog: string): number => {
  const usage = `usage: ${prog} skill show [${Object.keys(TOPICS).filter((t) => t !== "guide").join("|")}] | status [--project] [--json] | setup [--agent A] [--project] [--dry-run] [--force] [--json] | remove [--agent A] [--project] [--dry-run] [--json]`
  const [action, ...args] = rest
  try {
    if (action === "show") {
      const { positionals } = parseArgs({ args, options: {}, allowPositionals: true, strict: true })
      const found = guide(positionals[0])
      if (found === undefined) throw new Usage(`no topic called ${positionals[0]}: there is ${Object.keys(TOPICS).join(", ")}`)
      process.stdout.write(found.endsWith("\n") ? found : `${found}\n`)
      return 0
    }
    if (action === "status") {
      const { values } = parseArgs({ args, options: { project: { type: "boolean" }, json: { type: "boolean" } }, strict: true })
      const report = status(values.project ? "project" : "user")
      console.log(values.json ? JSON.stringify(report, null, 2) : statusText(report, prog))
      return 0
    }
    if (action === "setup" || action === "remove") {
      const { values } = parseArgs({
        args,
        options: { agent: { type: "string", multiple: true }, project: { type: "boolean" }, "dry-run": { type: "boolean" }, force: { type: "boolean" }, json: { type: "boolean" } },
        strict: true,
      })
      if (action === "remove" && values.force) throw new Usage("--force is for setup")
      const scope: Scope = values.project ? "project" : "user"
      const agents = agentsOf(values.agent)
      const options = { scope, ...(agents ? { agents } : {}), dryRun: values["dry-run"] ?? false, force: values.force ?? false }
      const result = action === "setup" ? setup(options) : remove(options)
      console.log(values.json ? JSON.stringify(result, null, 2) : resultText(result, here()))
      return result.ok ? 0 : 1
    }
  } catch (cause) {
    // An option that does not exist, or a value that is not one: say how it is used.
    if (cause instanceof Usage || (cause as { code?: string }).code?.startsWith("ERR_PARSE_ARGS")) {
      process.stderr.write(`${prog}: ${(cause as Error).message}\n${usage}\n`)
      return 2
    }
    throw cause
  }
  process.stderr.write(`${usage}\n`)
  return 2
}

export const runVersion = (rest: string[]): number => {
  const commit = ownCommit()
  // Set when a repo's pin made another sbxctl run this one (core/pin.ts).
  const pinned = process.env.SBXCTL_PINNED
  // An option it does not have is refused (exit 2), as everywhere.
  if (parseArgs({ args: rest, options: { json: { type: "boolean" } }, strict: true }).values.json) console.log(JSON.stringify({ name: pkg.name, version: pkg.version, commit: commit ?? null, pinned: Boolean(pinned) }, null, 2))
  else console.log(`${pkg.name} ${pkg.version}${commit ? ` (${commit.slice(0, 12)})` : ""}${pinned ? ", the one this repo pins" : ""}`)
  return 0
}
