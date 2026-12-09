#!/usr/bin/env bun
/**
 * sbxctl's command line, also installed as the short alias `sbx`.
 *
 * Every command runs in one profile. Commands on an existing sandbox use that sandbox's
 * profile; otherwise `-p/--profile`, else the default profile: the repo's, inside a repo that has
 * a sandbox config of its own (.sbxctl/), else your configuration's.
 *
 * A profile with several sandbox providers runs a command on one of them: the one an existing
 * sandbox was made on; otherwise `--provider`, else the profile's own.
 */
import { homedir } from "node:os"
import { basename } from "node:path"
import { helpText, usageText } from "./commands.ts"
import { runPinned } from "./core/pin.ts"
import { releaseHeld } from "./core/shared.ts"
import { knownAsleep, tryCachedProxy, tryFastForward } from "./plugins/ssh/fast.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"

const HELP = helpText(PROG)

interface Parsed {
  profile?: string
  provider?: string
  command?: string
  rest: string[]
}

/** `-p/--profile` and `--provider` are accepted before or after the command, up to a `--`. */
const split = (argv: string[]): Parsed => {
  const rest: string[] = []
  let profile: string | undefined
  let provider: string | undefined
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--") {
      rest.push(...argv.slice(i))
      break
    }
    if (arg === "-p" || arg === "--profile") profile = argv[++i]
    else if (arg.startsWith("--profile=")) profile = arg.slice("--profile=".length)
    else if (arg === "--provider") provider = argv[++i] ?? ""
    else if (arg.startsWith("--provider=")) provider = arg.slice("--provider=".length)
    else rest.push(arg)
  }
  const [command, ...more] = rest
  return { ...(profile ? { profile } : {}), ...(provider !== undefined ? { provider } : {}), ...(command ? { command } : {}), rest: more }
}

// Not about one provider of a profile: `--provider` given to one of these is refused, never passed over.
const NO_PROVIDER = new Set(["skill", "version", "--version", "tui", "trust", "config", "commands", "ls", "profile", "doorman", "serve", "login", "logout", "whoami", "state", "uninstall", "update", "bridge", "team"])

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const main = async (argv: string[]): Promise<number> => {
  // Started from a directory that was since deleted: nothing here depends on where it runs.
  try {
    process.cwd()
  } catch {
    process.chdir(homedir())
  }
  const parsed = split(argv)
  // A repo that pins another sbxctl is run with that one (core/pin.ts); not `update`, which is
  // about the sbx installed on this machine.
  const pinned = parsed.command === "update" ? undefined : runPinned(argv)
  if (pinned !== undefined) return pinned
  const { command, rest } = parsed
  if (!command || command === "help" || command === "-h" || command === "--help") {
    process.stdout.write(HELP)
    return 0
  }
  // `sbx COMMAND --help`: how that command is used. Up to a `--`; and for `run` without `--`,
  // everything after the sandbox name belongs to the command inside the sandbox.
  const own = rest.slice(0, rest.includes("--") ? rest.indexOf("--") : command === "run" ? 1 : rest.length)
  if (own.includes("--help") || own.includes("-h")) {
    const usage = usageText(PROG, [command, ...rest.filter((a) => !a.startsWith("-"))])
    if (usage) {
      process.stdout.write(usage)
      return 0
    }
  }
  // `profile add --provider P`: which provider the new profile's sandboxes run on.
  if (parsed.provider !== undefined && NO_PROVIDER.has(command) && !(command === "profile" && rest[0] === "add")) {
    process.stderr.write(`${PROG}: ${command} takes no --provider: that is for a command that runs on one of a profile's sandbox providers (up, plan, preview, doctor, and a plugin's own such as init)\n`)
    return 2
  }
  // Neither needs a configuration: the guide for agents has to print on a machine that has none yet.
  if (command === "skill") return (await import("./skill/index.ts")).runSkill(rest, PROG)
  if (command === "version" || command === "--version") return (await import("./skill/index.ts")).runVersion(rest)
  if (command === "ssh-proxy") {
    const target = rest.find((a) => !a.startsWith("-"))
    const envNoWake = process.env.SBX_SSH_NO_WAKE === "1"
    // An app's connection, which tries again every few seconds: a sandbox just seen asleep is
    // not asked about again (see fast.ts).
    if (target && (rest.includes("--remember-asleep") || envNoWake) && knownAsleep(target)) {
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
  // Interrupted while holding a shared sandbox's lock: give it back, so nobody waits for it.
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
      void releaseHeld().finally(() => process.exit(130))
    })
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
