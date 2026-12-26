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

/**
 * What a coding agent's shell tool shows of one command's output: more than this is kept in a file,
 * and the agent sees the first lines of it. What is longer is printed in parts.
 */
export const READABLE = 24_000

/** A topic as its headings divide it: each part with the headings it is under. Not in a code block, where # is a comment. */
const partsOf = (text: string) => {
  const parts: Array<{ readonly under: string[]; readonly title: string; readonly level: number; text: string }> = []
  const path: string[] = []
  let code = false
  for (const line of text.split("\n")) {
    if (line.startsWith("```")) code = !code
    const heading = code ? null : /^(#{1,3}) (.+)$/.exec(line)
    if (heading) {
      const level = heading[1]!.length
      path.length = Math.min(path.length, level - 1)
      parts.push({ under: [...path], title: heading[2]!, level, text: line })
      path[level - 1] = heading[2]!
    } else if (parts.length) parts.at(-1)!.text += `\n${line}`
    else parts.push({ under: [], title: "", level: 0, text: line })
  }
  return parts
}

/** The blocks of a part (paragraphs, tables, code) that have one of the words, a table with its head. */
const about = (part: string, has: (text: string) => boolean): string =>
  part
    .split(/\n\n(?=\S)/)
    .slice(1)
    .flatMap((block) => {
      if (!has(block)) return []
      if (!block.startsWith("|")) return [block]
      const [head = "", rule = "", ...rows] = block.split("\n")
      return [[head, rule, ...rows.filter(has)].join("\n")]
    })
    .join("\n\n")

/** The parts of a topic about these words: those named after one whole, and of the others the blocks that have one. */
export const guideAbout = (topic: string, words: ReadonlyArray<string>): string | undefined => {
  const whole = guide(topic)
  if (whole === undefined) return undefined
  const wanted = words.join(" ").toLowerCase().split(/[\s.]+/).filter(Boolean)
  const phrase = wanted.join(" ")
  const parts = partsOf(whole)
  const plain = (title: string) => title.toLowerCase().replace(/[`[\]]/g, "")
  const named = parts.filter((part) => part.level > 1 && (plain(part.title).includes(phrase) || wanted.every((word) => plain(part.title).split(/[\s,.]+/).includes(word))))
  const has = (text: string) => wanted.every((word) => text.toLowerCase().includes(word))
  const found: string[] = named.map((part) => part.text.trim())
  let size = found.join("\n\n").length
  let left = 0
  for (const part of parts) {
    if (named.includes(part) || part.level < 1) continue
    const text = about(part.text, (block) => has(block) || (part.level > 2 && has(`${plain(part.title)} ${block}`)))
    if (!text) continue
    if (size + text.length > READABLE - 1_000) left++
    else {
      found.push(`${"#".repeat(Math.max(part.level, 2))} ${part.title}\n\n${text}`)
      size += text.length
    }
  }
  if (!found.length) return ""
  return `${found.join("\n\n")}\n${left ? `\n(${left} more parts have these words: give more of them.)\n` : ""}`
}

/** What a topic too long to be read at once prints in its place: how it starts, and what is in it. */
const contents = (topic: string, whole: string, prog: string): string => {
  const parts = partsOf(whole)
  const listed = parts.filter((part) => part.level === 2).map((part) => {
    const inside = parts.filter((other) => other.level === 3 && other.under.includes(part.title)).map((other) => other.title.replace(/[[\]]/g, ""))
    return `- ${part.title}${inside.length ? `: ${inside.join(", ")}` : ""}`
  })
  return (
    `${parts.filter((part) => part.level < 2).map((part) => part.text.trim()).filter(Boolean).join("\n\n")}\n\n` +
    `This topic is ${Math.round(whole.length / 1000)} KB, more than a tool shows of one command, so it is read in parts:\n\n` +
    `    ${prog} skill show ${topic} WORDS     the parts about WORDS: a title below, a setting, a command\n` +
    `    ${prog} skill show ${topic} --all     all of it (into a file: > /tmp/${topic}.md)\n\n${listed.join("\n")}\n`
  )
}

export const guide = (topic = "guide"): string | undefined => TOPICS[topic]?.()

class Usage extends Error {}

const agentsOf = (given: unknown): AgentId[] | undefined => {
  const list = (given as string[] | undefined) ?? []
  for (const id of list) if (!isAgent(id)) throw new Usage(`--agent is one of ${AGENTS.map((agent) => agent.id).join(", ")}, not ${id}`)
  return list.length ? (list as AgentId[]) : undefined
}

export const runSkill = (rest: string[], prog: string): number => {
  const usage = `usage: ${prog} skill show [${Object.keys(TOPICS).filter((t) => t !== "guide").join("|")}] [WORDS...] [--all] | status [--project] [--json] | setup [--agent A] [--project] [--dry-run] [--force] [--json] | remove [--agent A] [--project] [--dry-run] [--json]`
  const [action, ...args] = rest
  try {
    if (action === "show") {
      const { positionals, values } = parseArgs({ args, options: { all: { type: "boolean" } }, allowPositionals: true, strict: true })
      const [topic, ...words] = positionals
      const whole = guide(topic)
      if (whole === undefined) {
        // Not a topic: what all of them say about it, each as far as there is room.
        let room = READABLE
        const said = Object.keys(TOPICS).flatMap((one) => {
          const part = guideAbout(one, positionals)
          if (!part || part.length > room) return part ? [`(\`${prog} skill show ${one} ${positionals.join(" ")}\` has more.)`] : []
          room -= part.length
          return [`<!-- ${one} -->\n${part}`]
        })
        if (!said.length || values.all) throw new Usage(`no topic called ${topic}: there is ${Object.keys(TOPICS).join(", ")}`)
        process.stdout.write(`${said.join("\n")}\n`)
        return 0
      }
      const found = words.length ? guideAbout(topic!, words)! : topic && topic !== "guide" && !values.all && whole.length > READABLE ? contents(topic, whole, prog) : whole
      if (!found) throw new Usage(`nothing in ${topic} has the words ${words.join(" ")}: \`${prog} skill show ${topic}\` lists what is in it`)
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
