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
import { exitWith } from "./core/flush.ts"
import { homedir } from "node:os"
import { basename } from "node:path"
import { NO_PROVIDER, splitCliArgv } from "./cli-parse.ts"
import { helpText, usageText } from "./commands.ts"
import { runPinned } from "./core/pin.ts"
import { knownAsleep, tryCachedProxy, tryFastForward } from "./plugins/ssh/fast.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"

const HELP = helpText(PROG)

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const main = async (argv: string[]): Promise<number> => {
  // Started from a directory that was since deleted: nothing here depends on where it runs.
  try {
    process.cwd()
  } catch {
    process.chdir(homedir())
  }
  // Shell tab completion and its detached cache refresh stay on the minimal fast path: before
  // argv splitting, repo pins, or config loading, so Tab never blocks or alters user flags.
  if (argv[0] === "_complete") return (await import("./completion/index.ts")).runComplete(argv.slice(1))
  if (argv[0] === "_refresh-config") return (await import("./completion/index.ts")).runRefreshConfig()
  const parsed = splitCliArgv(argv)
  // A repo that pins another sbxctl is run with that one (core/pin.ts); not `update` or
  // `completion`, which are about the sbx installed on this machine.
  const pinned = parsed.command === "update" || parsed.command === "completion" ? undefined : runPinned(argv)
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
      process.stdout.write(usage + (await import("./control/api/shape.ts")).shapeText([command, ...rest.filter((a) => !a.startsWith("-"))]))
      return 0
    }
  }
  // `profile add --provider P` and `welcome run NAME --provider P` target a provider; other subcommands do not.
  if (parsed.provider !== undefined && NO_PROVIDER.has(command) && !(command === "profile" && rest[0] === "add") && !(command === "welcome" && rest[0] === "run")) {
    process.stderr.write(`${PROG}: ${command} takes no --provider: that is for a command that runs on one of a profile's sandbox providers (up, plan, preview, doctor, and a plugin's own such as init)\n`)
    return 2
  }
  // None of these needs a configuration: they work on a machine that has none yet.
  if (command === "skill") return (await import("./skill/index.ts")).runSkill(rest, PROG)
  if (command === "version" || command === "--version") return (await import("./skill/index.ts")).runVersion(rest)
  if (command === "completion") return (await import("./completion/index.ts")).runCompletion(rest, PROG)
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
  const { runCli } = await import("./cli-main.ts")
  return runCli({ ...parsed, command }, PROG, HELP)
}

main(process.argv.slice(2)).then(
  (code) => exitWith(code),
  async (error) => {
    // An option or an argument that this command does not have (node:util parseArgs): exit 2,
    // with how the command is used in place of parseArgs's own advice.
    if (String((error as { code?: unknown })?.code).startsWith("ERR_PARSE_ARGS")) {
      const words = splitCliArgv(process.argv.slice(2))
      process.stderr.write(`${PROG}: ${text(error).split(". To specify")[0]}\n${usageText(PROG, [words.command ?? "", ...words.rest.filter((a) => !a.startsWith("-"))])}`)
      return exitWith(2)
    }
    process.stderr.write(`${PROG}: ${text(error)}\n`)
    return exitWith(1)
  },
)
