#!/usr/bin/env bun
/**
 * sbxctl's command line, also installed as the short alias `sbx`.
 *
 * Every command runs in one profile. Commands on an existing sandbox use that sandbox's
 * profile; otherwise `-p/--profile`, else the default profile: the repo's, inside a repo that has
 * a sandbox config of its own (.sbxctl/), else your configuration's.
 */
import { homedir } from "node:os"
import { basename } from "node:path"
import { helpText, usageText } from "./commands.ts"
import { runPinned } from "./core/pin.ts"
import { knownAsleep, tryCachedProxy, tryFastForward } from "./plugins/ssh/fast.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"

const HELP = helpText(PROG)

interface Parsed {
  profile?: string
  command?: string
  rest: string[]
}

/** `-p/--profile` is accepted before or after the command, up to a `--`. */
const split = (argv: string[]): Parsed => {
  const rest: string[] = []
  let profile: string | undefined
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--") {
      rest.push(...argv.slice(i))
      break
    }
    if (arg === "-p" || arg === "--profile") profile = argv[++i]
    else if (arg.startsWith("--profile=")) profile = arg.slice("--profile=".length)
    else rest.push(arg)
  }
  const [command, ...more] = rest
  return { ...(profile ? { profile } : {}), ...(command ? { command } : {}), rest: more }
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const main = async (argv: string[]): Promise<number> => {
  // Started from a directory that was since deleted: nothing here depends on where it runs.
  try {
    process.cwd()
  } catch {
    process.chdir(homedir())
  }
  // A repo that pins another sbxctl is run with that one (core/pin.ts).
  const pinned = runPinned(argv)
  if (pinned !== undefined) return pinned
  const parsed = split(argv)
  const { command, rest } = parsed
  if (!command || command === "help" || command === "-h" || command === "--help") {
    process.stdout.write(HELP)
    return 0
  }
  // `sbx COMMAND --help`: how that command is used. Up to a `--`; and for `run`, whose words are
  // the sandbox's own command, only right after it.
  const own = rest.slice(0, command === "run" ? 1 : rest.includes("--") ? rest.indexOf("--") : rest.length)
  if (own.includes("--help") || own.includes("-h")) {
    const usage = usageText(PROG, [command, ...rest.filter((a) => !a.startsWith("-"))])
    if (usage) {
      process.stdout.write(usage)
      return 0
    }
  }
  // Neither needs a configuration: the guide for agents has to print on a machine that has none yet.
  if (command === "skill") return (await import("./skill/index.ts")).runSkill(rest, PROG)
  if (command === "version" || command === "--version") return (await import("./skill/index.ts")).runVersion(rest)
  if (command === "ssh-proxy") {
    const target = rest.find((a) => !a.startsWith("-"))
    // An app's connection, which tries again every few seconds: a sandbox just seen asleep is
    // not asked about again (see fast.ts).
    if (target && rest.includes("--remember-asleep") && knownAsleep(target)) {
      process.stderr.write(`sbx: ${target} is asleep\n`)
      return 255
    }
    if (target && (await tryCachedProxy(target))) return 0
  }
  if (command === "ssh-forward") {
    const target = rest.find((a) => !a.startsWith("-"))
    if (target) {
      const code = await tryFastForward(target)
      if (code !== null) return code
    }
  }
  // Before the configuration is loaded, so a broken one shows inside the TUI. Imported only here:
  // OpenTUI's native library stays out of every other command.
  if (command === "tui") {
    await (await import("./tui/main.ts")).runTui()
    return 0
  }
  const { runCli } = await import("./cli-main.ts")
  return runCli({ ...parsed, command }, PROG, HELP)
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error) => {
    // An option or an argument that this command does not have (node:util parseArgs): exit 2,
    // with how the command is used in place of parseArgs's own advice.
    if (String((error as { code?: unknown })?.code).startsWith("ERR_PARSE_ARGS")) {
      const words = split(process.argv.slice(2))
      process.stderr.write(`${PROG}: ${text(error).split(". To specify")[0]}\n${usageText(PROG, [words.command ?? "", ...words.rest.filter((a) => !a.startsWith("-"))])}`)
      process.exit(2)
    }
    process.stderr.write(`${PROG}: ${text(error)}\n`)
    process.exit(1)
  },
)
