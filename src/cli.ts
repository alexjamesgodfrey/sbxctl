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
import { runPinned } from "./core/pin.ts"
import { tryCachedProxy, tryFastForward } from "./plugins/ssh/fast.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"

const HELP = `usage: ${PROG} [-p PROFILE] COMMAND ...

Sleepable cloud dev sandboxes for T3 Code and Rex

sandboxes
  up NAME [--repo URL] [--branch B] [--base-image REF] [--prebuilt-image ID] [--image-cmd CMD]... [--pair] [--no-open]   create (in PROFILE) or wake
  sleep NAME                                               snapshot and stop
  rm NAME [MORE...] [--force] [--keep-snapshot]            delete sandboxes and what they registered
  ls [--local] [--json]                                     all sandboxes, every profile (shared ones: everyone's)
  pair NAME [--no-open]                                    introduce it to T3 Code again
  logs NAME [-n LINES]                                     boot, T3 and network logs
  run NAME -- COMMAND...                                   run a command in a sandbox
  setup NAME                                               re-run the setup scripts now
  plan NAME [--repo URL] [--base-image REF] [--prebuilt-image ID] [--image-cmd CMD]... [--json]   what it would be made of
  image build [--base-image REF] [--image-cmd CMD]... [--json]   build base image snapshot
  image bake [--base-image REF] [--image-cmd CMD]... [--repo URL] [--branch B] [--setup-cmd CMD] [--json]   bake repo+deps image snapshot
  activity NAME [--json]                                   what is in use in it, and whether it would sleep
  url NAME                                                 where it and its published ports are reached
  preview [BRANCH] [--name N] [--pair] [--comment]         a sandbox for one branch, at that branch's head
  preview ls | preview rm NAME... | preview rm --closed    list previews; remove some, or those of closed PRs
  tui                                                      sandboxes, profiles and their actions, in the terminal

profiles
  profile ls [--json] | profile show NAME | profile rm NAME  list profiles, show one resolved, or remove one of yours
  profile settings NAME                                    every setting, where it comes from, and which are yours to change
  profile set NAME SECTION.KEY VALUE | unset NAME KEY      change a setting of yours (written to your config.toml)
  doctor                                                   check that a profile is ready
  trust [--base PROFILE] [--revoke]                        use this repo's sandbox config (.sbxctl/) on this machine

elsewhere
  doorman [--port N]                                       serve links that wake a sandbox when opened (on an always-on host)
`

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
  if (command === "ssh-proxy") {
    const target = rest.find((a) => !a.startsWith("-"))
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
    process.stderr.write(`${PROG}: ${text(error)}\n`)
    process.exit(1)
  },
)
