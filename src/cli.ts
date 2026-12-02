#!/usr/bin/env bun
/**
 * sbxctl's command line, also installed as the short alias `sbx`.
 *
 * Every command runs in one profile. Commands on an existing workspace use that workspace's
 * profile; otherwise `-p/--profile`, else the configuration's default profile.
 */
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { basename, join } from "node:path"
import { parseArgs } from "node:util"
import { Cause, Effect, Exit } from "effect"
import { loadRoot, type Root } from "./core/config.ts"
import { makeEngine, type Engine } from "./core/engine.ts"
import { CONFIG_DIR, expandHome, say } from "./core/host.ts"
import type { PluginCommand } from "./core/plugin.ts"
import { fail, SandboxProvider, SbxError } from "./core/provider.ts"
import { Store } from "./core/state.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"
const WORKSPACE_COMMANDS = new Set(["up", "sleep", "rm", "pair", "logs", "run", "setup", "plan"])

const HELP = `usage: ${PROG} [-p PROFILE] COMMAND ...

Sleepable cloud dev sandboxes for T3 Code and Rex

workspaces
  up NAME [--repo URL] [--branch B] [--pair] [--no-open]   create (in PROFILE) or wake
  sleep NAME                                               snapshot and stop
  rm NAME [MORE...] [--force] [--keep-snapshot]            delete workspaces and what they registered
  ls                                                       all workspaces, every profile
  pair NAME [--no-open]                                    introduce it to T3 Code again
  logs NAME [-n LINES]                                     boot, T3 and network logs
  run NAME -- COMMAND...                                   run a command in a workspace
  setup NAME                                               re-run the setup scripts now
  plan NAME [--repo URL] [--json]                          what its sandbox would be made of
  reap                                                     sleep idle workspaces (all profiles unless -p)
  tui                                                      workspaces, profiles and their actions, in the terminal

profiles
  profile ls | profile show NAME                           list profiles, or show one resolved
  doctor                                                   check that a profile is ready

elsewhere
  gateway [--upstream URL] [--port N] [--key-file PATH]    run the model gateway, next to your model proxy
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

/** Run an Effect to the end; an SbxError becomes its message, anything else is shown in full. */
const execute = async <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect)
  if (Exit.isSuccess(exit)) return exit.value
  const error = Cause.squash(exit.cause)
  throw error instanceof SbxError ? error : new Error(Cause.pretty(exit.cause))
}

const withEngine = <A>(root: Root, store: Store, profileName: string, use: (engine: Engine) => Effect.Effect<A, SbxError>) =>
  Effect.gen(function* () {
    const profile = yield* Effect.try({ try: () => root.profile(profileName), catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)) })
    return yield* Effect.gen(function* () {
      const engine = yield* makeEngine(profile, store)
      // `finish` also runs when the command fails part-way, so what did happen is flushed.
      return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
    }).pipe(Effect.provide(profile.provider.layer))
  })

/** The first positional argument, skipping options and the values of those that take one. */
const VALUE_OPTIONS = new Set(["--repo", "--branch", "-n"])
const firstPositional = (args: ReadonlyArray<string>): string | undefined => {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--") return undefined
    if (VALUE_OPTIONS.has(arg)) i++
    else if (!arg.startsWith("-")) return arg
  }
  return undefined
}

/** An existing workspace's own profile wins; else --profile; else the default. */
const pickProfile = (root: Root, store: Store, parsed: Parsed): string => {
  const name = firstPositional(parsed.rest)
  if (parsed.command && WORKSPACE_COMMANDS.has(parsed.command) && name) {
    const ws = store.get(name)
    if (ws) {
      if (parsed.profile && parsed.profile !== ws.profile) throw fail(`${name} belongs to profile ${ws.profile}, not ${parsed.profile}`)
      return ws.profile
    }
  }
  const chosen = parsed.profile ?? root.defaultProfile
  if (!chosen) throw fail("no profile given and no default profile in the configuration (see `sbx profile ls`)")
  return chosen
}

const since = (seconds: number | null) => {
  if (!seconds) return "-"
  const d = new Date(seconds * 1000)
  const two = (n: number) => String(n).padStart(2, "0")
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

const main = async (argv: string[]): Promise<number> => {
  // Started from a directory that was since deleted: nothing here depends on where it runs.
  try {
    process.cwd()
  } catch {
    process.chdir(homedir())
  }
  const parsed = split(argv)
  const { command, rest } = parsed
  if (!command || command === "help" || command === "-h" || command === "--help") {
    process.stdout.write(HELP)
    return 0
  }
  // Before the configuration is loaded, so a broken one shows inside the TUI. Imported only here:
  // OpenTUI's native library stays out of every other command.
  if (command === "tui") {
    await (await import("./tui/main.ts")).runTui()
    return 0
  }

  // The gateway runs on the host that has the model proxy, which needs no profiles: its settings
  // are flags, else [defaults.gateway] of a config.toml if there is one, else the built-in ones.
  if (command === "gateway") {
    const { DEFAULTS } = await import("./core/toml.ts")
    const { parse } = await import("smol-toml")
    const { serve } = await import("./plugins/gateway/server.ts")
    const path = join(CONFIG_DIR, "config.toml")
    const file = existsSync(path) ? (parse(readFileSync(path, "utf8")) as { defaults?: { gateway?: Record<string, unknown> } }) : {}
    const settings = { ...DEFAULTS.gateway, ...file.defaults?.gateway } as { upstream: string; port: number; key_file: string }
    const flags = parseArgs({ args: rest, options: { upstream: { type: "string" }, port: { type: "string" }, "key-file": { type: "string" } }, strict: true }).values
    await serve({ upstream: flags.upstream ?? settings.upstream, port: Number(flags.port ?? settings.port), keyFile: expandHome(flags["key-file"] ?? settings.key_file) })
    return 0
  }

  const root = await loadRoot()
  const store = new Store()
  const values = <T extends Record<string, { type: "string" | "boolean"; short?: string; multiple?: boolean }>>(options: T) =>
    parseArgs({ args: rest, options, allowPositionals: true, strict: true })

  switch (command) {
    case "ls": {
      console.log(`${"NAME".padEnd(18)} ${"PROFILE".padEnd(12)} ${"STATUS".padEnd(8)} ${"SINCE".padEnd(12)} REPO`)
      for (const ws of store.all()) {
        const when = ws.status === "awake" ? ws.wokeAt : (ws.sleptAt ?? ws.createdAt)
        console.log(`${ws.name.padEnd(18)} ${ws.profile.padEnd(12)} ${ws.status.padEnd(8)} ${since(when).padEnd(12)} ${ws.repo ?? "-"}`)
      }
      return 0
    }

    case "profile": {
      const [action, name] = rest
      if (action === "ls") {
        const counts = new Map<string, number>()
        for (const ws of store.all()) counts.set(ws.profile, (counts.get(ws.profile) ?? 0) + 1)
        console.log(`${"PROFILE".padEnd(14)} ${"PROVIDER".padEnd(28)} ${"WORKSPACES".padEnd(11)} PLUGINS`)
        for (const profileName of root.names) {
          const mark = profileName === root.defaultProfile ? "*" : " "
          try {
            const p = root.profile(profileName)
            console.log(`${mark}${profileName.padEnd(13)} ${p.provider.description.padEnd(28)} ${String(counts.get(profileName) ?? 0).padEnd(11)} ${p.plugins.map((x) => x.id).join(", ")}`)
          } catch (e) {
            console.log(`${mark}${profileName.padEnd(13)} ${text(e)}`)
          }
        }
        console.log("\n* default profile")
        return 0
      }
      if (action === "show" && (name ?? parsed.profile)) {
        const p = root.profile((name ?? parsed.profile)!)
        console.log(JSON.stringify({ profile: p.name, dir: p.dir, provider: p.provider.description, plugins: p.plugins.map((x) => `${x.id} (${x.kind})`), settings: p.settings }, null, 2))
        return 0
      }
      throw fail(`usage: ${PROG} profile ls | ${PROG} profile show NAME`)
    }

    case "reap": {
      // All profiles that have something awake, unless one is named. One failing doesn't stop the rest.
      const awake = new Set(store.all().filter((ws) => ws.status === "awake").map((ws) => ws.profile))
      const names = parsed.profile ? [parsed.profile] : [...awake]
      let failed = 0
      await Promise.all(
        names.map((profileName) =>
          execute(withEngine(root, store, profileName, (engine) => engine.reap)).catch((e) => {
            failed++
            say(`reap for profile ${profileName} failed: ${text(e)}`)
          }),
        ),
      )
      return failed ? 1 : 0
    }
  }

  const profileName = pickProfile(root, store, parsed)
  const name = () => {
    const first = firstPositional(rest)
    if (!first) throw fail(`usage: ${PROG} ${command} NAME`)
    return first
  }
  const engine = <A>(use: (engine: Engine) => Effect.Effect<A, SbxError>) => execute(withEngine(root, store, profileName, use))

  switch (command) {
    case "up": {
      const v = values({ repo: { type: "string" }, branch: { type: "string" }, pair: { type: "boolean" }, "no-open": { type: "boolean" } }).values
      await engine((e) =>
        e.up(name(), {
          ...(v.repo ? { repo: v.repo } : {}),
          ...(v.branch ? { branch: v.branch } : {}),
          pair: v.pair ?? false,
          open: !v["no-open"],
        }),
      )
      return 0
    }
    case "sleep":
      await engine((e) => e.sleep(name()))
      return 0
    case "rm": {
      const v = values({ force: { type: "boolean" }, "keep-snapshot": { type: "boolean" } })
      if (!v.positionals.length) throw fail(`usage: ${PROG} rm NAME [MORE...]`)
      await engine((e) => Effect.forEach(v.positionals, (n) => e.rm(n, { force: v.values.force ?? false, keepSnapshot: v.values["keep-snapshot"] ?? false }), { discard: true }))
      return 0
    }
    case "pair": {
      const v = values({ "no-open": { type: "boolean" } }).values
      await engine((e) => e.pair(name(), { open: !v["no-open"] }))
      return 0
    }
    case "logs": {
      const v = values({ n: { type: "string", short: "n" } }).values
      await engine((e) => e.logs(name(), Number(v.n ?? 60)))
      return 0
    }
    case "run": {
      const dashes = rest.indexOf("--")
      const words = dashes >= 0 ? rest.slice(dashes + 1) : rest.slice(1)
      if (!words.length) throw fail(`usage: ${PROG} run NAME -- COMMAND...`)
      // One word is taken as a shell command line; several are quoted as given.
      const line = words.length === 1 ? words[0]! : words.map((w) => `'${w.replaceAll("'", `'\\''`)}'`).join(" ")
      return engine((e) => e.run(name(), line))
    }
    case "setup":
      return engine((e) => e.setup(name()))
    case "plan": {
      const v = values({ repo: { type: "string" }, json: { type: "boolean" } }).values
      const plan = await engine((e) => e.plan(name(), v.repo ? { repo: v.repo } : {}))
      if (v.json) {
        console.log(JSON.stringify(plan, null, 2))
        return 0
      }
      console.log(`${plan.workspace} (profile ${plan.profile}, ${plan.provider})`)
      console.log(`  ${plan.resources.cpu} CPU, ${plan.resources.memoryMiB} MiB, runtime ${plan.sandbox.runtime ?? "default"}, up to ${plan.resources.timeoutHours} h`)
      console.log(`  image: ${plan.image.base} + ${plan.image.steps.map((s) => s.id).join(", ")}`)
      console.log(`  environment: ${Object.keys(plan.sandbox.env).sort().join(", ")}`)
      console.log(`  egress headers added for: ${plan.sandbox.egress.map((r) => r.domain).join(", ") || "none"}`)
      console.log(`  sidecars: ${plan.sandbox.sidecars.map((s) => `${s.name} (${s.memoryMiB} MiB${s.identityToken ? ", own identity" : ""})`).join(", ") || "none"}`)
      const steps = (kind: string) => plan.guest.files.filter((f) => f.startsWith(`/run/sbx/${kind}.d/`)).map((f) => f.slice(`/run/sbx/${kind}.d/`.length, -3)).join(" ")
      console.log(`  boot steps: ${steps("boot")}`)
      console.log(`  after ready: ${steps("post") || "none"}`)
      console.log(`  before sleep: ${steps("stop") || "none"}`)
      console.log(`  one-shot values minted at boot: ${plan.guest.oneShot.join(", ") || "none"}`)
      return 0
    }
    case "doctor": {
      const profile = root.profile(profileName)
      console.log(`profile ${profile.name}: ${profile.provider.description}`)
      const findings = await engine((e) => e.doctor)
      for (const f of findings) {
        const tag = f.level === "ok" ? "ok " : f.level === "fix" ? "FIX" : "-- "
        console.log(`  ${tag}  ${f.label}${f.level === "fix" && f.fix ? `\n         → ${f.fix}` : ""}`)
      }
      const broken = findings.some((f) => f.level === "fix")
      console.log(broken ? "\nnot ready: fix the items above" : "\nready")
      return broken ? 1 : 0
    }
    // Internal: print a provider secret as JSON, for commands that copy one between profiles.
    case "_export-secret": {
      const secret = name()
      const out = await execute(
        Effect.gen(function* () {
          const provider = yield* SandboxProvider
          return yield* provider.readSecret(secret)
        }).pipe(Effect.provide(root.profile(profileName).provider.layer)),
      )
      process.stdout.write(JSON.stringify(out))
      return 0
    }
  }

  // A command contributed by one of the profile's plugins, e.g. `secret github`, `aws-setup`.
  const profile = root.profile(profileName)
  const commands = profile.plugins.flatMap((p) => p.commands ?? [])
  const all = [command, ...rest]
  const match = (c: PluginCommand) => c.name.split(" ").every((word, i) => all[i] === word)
  const found = commands.filter(match).sort((a, b) => b.name.length - a.name.length)[0]
  if (!found) {
    const extra = commands.length ? `\nfrom profile ${profileName}'s plugins:\n${commands.map((c) => `  ${c.name.padEnd(24)} ${c.summary}`).join("\n")}\n` : ""
    process.stderr.write(`${PROG}: unknown command "${command}"\n\n${HELP}${extra}`)
    return 2
  }
  const args = parseArgs({ args: all.slice(found.name.split(" ").length), options: { ...found.options }, allowPositionals: true, strict: true })
  const code = await engine((e) =>
    Effect.tryPromise({
      try: async () => {
        const out = found.run(e.context, { values: args.values, positionals: args.positionals })
        return Effect.isEffect(out) ? await Effect.runPromise(out as Effect.Effect<void | number>) : await out
      },
      catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
    }),
  )
  return typeof code === "number" ? code : 0
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error) => {
    process.stderr.write(`${PROG}: ${text(error)}\n`)
    process.exit(1)
  },
)
