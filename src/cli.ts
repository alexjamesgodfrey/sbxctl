#!/usr/bin/env bun
/**
 * sbxctl's command line, also installed as the short alias `sbx`.
 *
 * Every command runs in one profile. Commands on an existing sandbox use that sandbox's
 * profile; otherwise `-p/--profile`, else the default profile: the repo's, inside a repo that has
 * a sandbox config of its own (.sbxctl/), else your configuration's.
 */
import { homedir } from "node:os"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { basename, dirname, join } from "node:path"
import { parse } from "smol-toml"
import { parseArgs } from "node:util"
import { Cause, Effect, Exit } from "effect"
import { loadRepo, loadRoot, loadUser, profileDir, type Root } from "./core/config.ts"
import { makeEngine, type Engine } from "./core/engine.ts"
import { CONFIG_DIR, duration, repoUrl, say } from "./core/host.ts"
import type { PluginCommand } from "./core/plugin.ts"
import { commentBody, currentBranch, localHead, previewName, pullRequestFor, pullRequestState, remoteHead, upsertComment } from "./core/preview.ts"
import { fail, SandboxProvider, SbxError } from "./core/provider.ts"
import { findRepo, forget, linkIn, pinnedBecause, trust, trustOf } from "./core/repo.ts"
import { runPinned } from "./core/pin.ts"
import { MACHINE_ONLY, withoutProfile, withSetting } from "./core/toml.ts"
import { releaseHeld } from "./core/shared.ts"
import { Store } from "./core/state.ts"

// The name it was run as: shells leave the invoked path in `_`; a compiled binary is its own name.
const PROG = [process.env.SBXCTL_PROG, basename(process.env._ ?? ""), basename(process.argv[1] ?? ""), basename(process.execPath)].find((n) => n === "sbx" || n === "sbxctl") ?? "sbxctl"
const SANDBOX_COMMANDS = new Set(["up", "sleep", "rm", "pair", "logs", "run", "setup", "plan", "activity", "url"])

const HELP = `usage: ${PROG} [-p PROFILE] COMMAND ...

Sleepable cloud dev sandboxes for T3 Code and Rex

sandboxes
  up NAME [--repo URL] [--branch B] [--pair] [--no-open]   create (in PROFILE) or wake
  sleep NAME                                               snapshot and stop
  rm NAME [MORE...] [--force] [--keep-snapshot]            delete sandboxes and what they registered
  ls                                                       all sandboxes, every profile (shared ones: everyone's)
  pair NAME [--no-open]                                    introduce it to T3 Code again
  logs NAME [-n LINES]                                     boot, T3 and network logs
  run NAME -- COMMAND...                                   run a command in a sandbox
  setup NAME                                               re-run the setup scripts now
  plan NAME [--repo URL] [--json]                          what it would be made of
  activity NAME [--json]                                   what is in use in it, and whether it would sleep
  url NAME                                                 where it and its published ports are reached
  preview [BRANCH] [--name N] [--pair] [--comment]         a sandbox for one branch, at that branch's head
  preview ls | preview rm NAME... | preview rm --closed    list previews; remove some, or those of closed PRs
  reap                                                     sleep idle sandboxes (all profiles unless -p)
  tui                                                      sandboxes, profiles and their actions, in the terminal

profiles
  profile ls | profile show NAME | profile rm NAME          list profiles, show one resolved, or remove one of yours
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

/** An existing sandbox's own profile wins; else --profile; else the default. */
const pickProfile = (root: Root, store: Store, parsed: Parsed): string => {
  const name = firstPositional(parsed.rest)
  if (parsed.command && SANDBOX_COMMANDS.has(parsed.command) && name) {
    const sandbox = store.get(name)
    if (sandbox) {
      if (parsed.profile && parsed.profile !== sandbox.profile) throw fail(`${name} belongs to profile ${sandbox.profile}, not ${parsed.profile}`)
      return sandbox.profile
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
  // A repo that pins another sbxctl is run with that one (core/pin.ts).
  const pinned = runPinned(argv)
  if (pinned !== undefined) return pinned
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

  const values = <T extends Record<string, { type: "string" | "boolean"; short?: string; multiple?: boolean }>>(options: T) =>
    parseArgs({ args: rest, options, allowPositionals: true, strict: true })

  // Before the configuration is loaded: this is what lets a repo's config be loaded at all.
  if (command === "trust") {
    const v = values({ base: { type: "string" }, revoke: { type: "boolean" } }).values
    const source = findRepo()
    if (!source) throw fail("no repo config here: trust is for a repo that has .sbxctl/config.toml or .sbxctl/config.ts")
    if (v.revoke) {
      say(forget(source.root) ? `${source.root} is no longer trusted; its profiles are gone from this machine's list` : `${source.root} was not trusted`)
      return 0
    }
    // Before anything of it is read: a link's target is not part of the repo's config.
    const link = linkIn(source)
    if (link) throw fail(`${link} is a link. What it points at could change without the config looking any different, so a repo's config has to be files of its own`)
    const pinned = pinnedBecause(source)
    // Read it as trusted, to say what is being agreed to; nothing is remembered if that fails.
    process.env.SBX_TRUST = "1"
    const repo = await loadRepo(source, await loadUser())
    delete process.env.SBX_TRUST
    const only = repo.names.length === 1 ? repo.names[0]! : undefined
    const given = v.base?.includes("=") ? Object.fromEntries(v.base.split(",").map((pair) => pair.split("=") as [string, string])) : v.base && only ? { [only]: v.base } : undefined
    if (v.base && !given) throw fail(`this config has several profiles (${repo.names.join(", ")}): say which builds on what, --base ${repo.names[0]}=PROFILE`)
    trust(source, repo.names, given)
    const after = await loadRepo(source, await loadUser())
    console.log(`trusted ${source.file}`)
    for (const profileName of after.names) {
      try {
        const p = after.profile(profileName)
        const built = p.base === p.name ? "" : `, built on your profile ${p.base}`
        console.log(`  ${profileName}: ${p.provider.description}${built}${p.shared ? ", shared" : ""}; plugins: ${p.plugins.map((x) => x.id).join(", ")}`)
      } catch (e) {
        console.log(`  ${profileName}: not usable yet: ${text(e)}`)
      }
    }
    console.log(
      pinned === null
        ? "\nIt only sets what stays inside the sandbox, so this holds for the clone and its worktrees, whatever the config changes to within that."
        : `\nBecause ${pinned}, this holds for the config as it is now: when a file under .sbxctl/ changes, sbx asks again.`,
    )
    return 0
  }

  const root = await loadRoot()
  if (root.untrusted && command !== "ls" && !(command === "profile" && rest[0] === "ls")) {
    const changed = trustOf(root.untrusted) === "changed"
    throw fail(
      `this repo has a sandbox config, ${root.untrusted.file}, that ${changed ? "changed since you trusted it" : "this machine has not been told to trust"}. ` +
        `It decides what runs in your sandboxes, with your profile's credentials${root.untrusted.kind === "ts" ? ", and it is code that runs on this machine" : ""}. ` +
        `Read it, then \`${PROG} trust\`. (SBX_REPO=off runs a command without it.)`,
    )
  }
  const store = new Store()

  /** For the shared profiles this machine knows: read what teammates did since. */
  const syncShared = async () => {
    const shared = root.names.filter((profileName) => {
      try {
        return root.profile(profileName).shared
      } catch {
        return false
      }
    })
    await Promise.all(shared.map((profileName) => execute(withEngine(root, store, profileName, (engine) => engine.sync)).catch((e) => say(`warning: ${profileName}: ${text(e)}`))))
    return shared
  }

  switch (command) {
    case "doorman": {
      const v = values({ port: { type: "string" } }).values
      const { doorman } = await import("./core/doorman.ts")
      const profileOf = async (name: string) => {
        // One this machine never saw may be a teammate's: read the registries, then look again.
        if (!store.get(name)) await syncShared()
        const sandbox = store.get(name)
        if (!sandbox) throw fail(`no sandbox named ${name}`)
        return sandbox.profile
      }
      const handle = doorman({
        urls: async (name) => execute(withEngine(root, store, await profileOf(name), (e) => e.urls(name))),
        // Never touches this machine's apps: it runs unattended.
        wake: async (name) => execute(withEngine(root, store, await profileOf(name), (e) => e.up(name, { open: false }))),
        list: async () => {
          await syncShared()
          return store.all()
        },
      })
      const server = Bun.serve({ hostname: "127.0.0.1", port: Number(v.port ?? 8320), idleTimeout: 120, fetch: (request) => handle(request).catch((e) => new Response(`${text(e)}\n`, { status: 500 })) })
      say(`doorman on http://127.0.0.1:${server.port}: a sandbox's link is /NAME. Publish it to the people who may wake them, e.g. tailscale serve --bg --https=${server.port} http://127.0.0.1:${server.port}`)
      await new Promise(() => {})
      return 0
    }
    case "ls": {
      const v = values({ local: { type: "boolean" } }).values
      if (!v.local) await syncShared()
      if (root.untrusted) say(`note: this repo's sandbox config (${root.untrusted.file}) is not trusted on this machine; \`${PROG} trust\` to use it`)
      const all = store.all()
      const wide = Math.max(18, ...all.map((sandbox) => sandbox.name.length))
      console.log(`${"NAME".padEnd(wide)} ${"PROFILE".padEnd(12)} ${"STATUS".padEnd(8)} ${"SINCE".padEnd(12)} ${"BY".padEnd(10)} REPO`)
      for (const sandbox of all) {
        const when = sandbox.status === "awake" ? sandbox.wokeAt : (sandbox.sleptAt ?? sandbox.createdAt)
        const what = `${sandbox.repo ?? "-"}${sandbox.kind === "preview" ? `  (preview of ${sandbox.branch})` : ""}`
        console.log(`${sandbox.name.padEnd(wide)} ${sandbox.profile.padEnd(12)} ${sandbox.status.padEnd(8)} ${since(when).padEnd(12)} ${(sandbox.owner || "-").padEnd(10)} ${what}`)
      }
      return 0
    }

    case "profile": {
      const [action, name] = rest
      if (action === "ls") {
        const counts = new Map<string, number>()
        for (const sandbox of store.all()) counts.set(sandbox.profile, (counts.get(sandbox.profile) ?? 0) + 1)
        console.log(`${"PROFILE".padEnd(14)} ${"PROVIDER".padEnd(28)} ${"SANDBOXES".padEnd(11)} PLUGINS`)
        const fromRepos: string[] = []
        for (const profileName of root.names) {
          const mark = profileName === root.defaultProfile ? "*" : " "
          try {
            const p = root.profile(profileName)
            console.log(`${mark}${profileName.padEnd(13)} ${p.provider.description.padEnd(28)} ${String(counts.get(profileName) ?? 0).padEnd(11)} ${p.plugins.map((x) => x.id).join(", ")}`)
            if (p.repo) fromRepos.push(`  ${profileName}: from ${p.source}${p.base === p.name ? "" : `, built on ${p.base}`}${p.shared ? ", shared" : ""}`)
          } catch (e) {
            console.log(`${mark}${profileName.padEnd(13)} ${text(e)}`)
          }
        }
        console.log(`\n* default profile${root.repo ? " (in this repo)" : ""}`)
        if (fromRepos.length) console.log(fromRepos.join("\n"))
        if (root.untrusted) console.log(`\nthis repo's sandbox config (${root.untrusted.file}) is not trusted on this machine; \`${PROG} trust\` to use it`)
        return 0
      }
      if (action === "show" && (name ?? parsed.profile)) {
        const p = root.profile((name ?? parsed.profile)!)
        console.log(
          JSON.stringify(
            {
              profile: p.name, source: p.source, ...(p.base === p.name ? {} : { builtOn: p.base }), shared: p.shared, dir: p.dir,
              provider: p.provider.description, plugins: p.plugins.map((x) => `${x.id} (${x.kind})`), settings: p.settings,
              ...(p.ignored?.length ? { ignoredOfYours: p.ignored } : {}),
            },
            null,
            2,
          ),
        )
        return 0
      }
      if (action === "settings" && name) {
        if (!root.describe) throw fail(`${name}'s settings can't be listed: the configuration is code`)
        const settings = root.describe(name)
        if (rest.includes("--json")) {
          console.log(JSON.stringify(settings, null, 2))
          return 0
        }
        const shown = (value: unknown) => {
          const text = typeof value === "string" ? JSON.stringify(value) : JSON.stringify(value) ?? String(value)
          return text.length > 70 ? `${text.slice(0, 67)}…` : text
        }
        console.log(`${name}  (${settings.repo ? `the repo at ${settings.repo}` : settings.source}${settings.shared ? ", shared" : ""})`)
        console.log(
          settings.repo && settings.shared
            ? "  * yours to change, for this machine: `sbx profile set NAME SECTION.KEY VALUE`; the rest is the repo's\n"
            : "  * yours to change: `sbx profile set NAME SECTION.KEY VALUE`\n",
        )
        for (const section of settings.sections) {
          console.log(section.name ? `[${section.name}]` : "(top level)")
          const wide = Math.max(...section.entries.map((e) => e.key.length + shown(e.value).length + 3), 20)
          for (const entry of section.entries) {
            const text = `${entry.key} = ${shown(entry.value)}`
            console.log(`  ${entry.changeable ? "*" : " "} ${text.padEnd(wide)}  ${entry.from}`)
          }
        }
        if (settings.ignored.length) {
          console.log(`\nyours, ignored here (a shared profile's sandboxes are everyone's; the repo decides): ${settings.ignored.join(", ")}`)
        }
        return 0
      }
      if ((action === "set" || action === "unset") && name) {
        const key = rest[2]
        const value = rest[3]
        if (!key || !/^([a-z_]+\.)?[a-z_]+$/.test(key) || (action === "set" && value === undefined)) {
          throw fail(`usage: ${PROG} profile set NAME SECTION.KEY VALUE | ${PROG} profile unset NAME SECTION.KEY`)
        }
        if (!root.names.includes(name)) throw fail(`no profile called ${name} (see \`${PROG} profile ls\`)`)
        const settings = root.describe?.(name)
        if (!settings) throw fail(`${name} is defined in code: change it there`)
        const entry = settings.sections.find((s) => s.name === (key.includes(".") ? key.split(".")[0] : ""))?.entries.find((e) => e.key === key.split(".").pop())
        if (!entry && !(settings.repo && settings.shared ? MACHINE_ONLY.includes(key) : true)) throw fail(`${name} has no setting ${key} (see \`${PROG} profile settings ${name}\`)`)
        if (settings.repo && settings.shared && !MACHINE_ONLY.includes(key)) {
          throw fail(`${key} shapes ${name}'s sandboxes, which are everyone's: only the repo's config changes it. Yours to change: ${MACHINE_ONLY.join(", ")}`)
        }
        // A TOML value as given (false, 16384, "x"), else the text as a string.
        let literal: string | undefined
        if (action === "set") {
          try {
            parse(`v = ${value}`)
            literal = value!
          } catch {
            literal = JSON.stringify(value)
          }
        }
        const user = await loadUser()
        if (user && !user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): change it there`)
        const path = user?.path ?? join(CONFIG_DIR, "config.toml")
        const before = existsSync(path) ? readFileSync(path, "utf8") : ""
        const after = withSetting(before, name, key, literal)
        if (after === before) {
          say(`${key} of ${name} was already ${action === "set" ? value : "unset"}`)
          return 0
        }
        mkdirSync(dirname(path), { recursive: true })
        if (before) writeFileSync(`${path}.bak-${new Date().toISOString().replace(/[-:]/g, "").slice(0, 15)}`, before, { mode: 0o600 })
        writeFileSync(path, after, { mode: 0o600 })
        say(action === "set" ? `${name}: ${key} = ${literal} (in ${path})` : `${name}: ${key} unset (in ${path})`)
        return 0
      }
      if (action === "rm" && name) {
        let fromRepo: string | undefined
        try {
          fromRepo = root.profile(name).repo
        } catch {
          // A profile of yours that doesn't resolve can still be removed.
        }
        if (fromRepo) throw fail(`${name} is the profile of the repo at ${fromRepo}, not one of yours: \`${PROG} trust --revoke\` there stops using it on this machine`)
        const user = await loadUser()
        if (!user?.names.includes(name)) throw fail(`no profile of yours is called ${name} (see \`${PROG} profile ls\`)`)
        if (!user.path.endsWith(".toml")) throw fail(`${name} is in ${user.path}, which is code: remove it there`)
        const left = store.all().filter((sandbox) => sandbox.profile === name)
        if (left.length) {
          throw fail(`${name} still has sandboxes: ${left.map((s) => s.name).join(", ")}. Remove them first (\`${PROG} rm ${left.map((s) => s.name).join(" ")}\`), or they'd be left with no profile to wake or remove them with`)
        }
        const before = readFileSync(user.path, "utf8")
        const after = withoutProfile(before, name)
        const backup = `${user.path}.bak-${new Date().toISOString().replace(/[-:]/g, "").slice(0, 15)}`
        writeFileSync(backup, before, { mode: 0o600 })
        writeFileSync(user.path, after, { mode: 0o600 })
        say(`removed profile ${name} from ${user.path} (the old file is ${backup})`)
        const dir = profileDir(name)
        if (existsSync(dir)) {
          rmSync(dir, { recursive: true, force: true })
          say(`removed ${dir}`)
        }
        say("not touched: anything it set up with its provider or cloud accounts (secrets, roles, tailnet tags), which other profiles may share")
        return 0
      }
      throw fail(`usage: ${PROG} profile ls | show NAME | settings NAME | set NAME SECTION.KEY VALUE | unset NAME SECTION.KEY | rm NAME`)
    }

    case "reap": {
      // All profiles that have something awake, unless one is named. One failing doesn't stop the rest.
      // A shared profile is always looked at: a teammate may have woken something since.
      const awake = new Set(store.all().filter((sandbox) => sandbox.status === "awake").map((sandbox) => sandbox.profile))
      for (const profileName of root.names) {
        try {
          if (root.profile(profileName).shared) awake.add(profileName)
        } catch {
          // A profile that doesn't resolve has nothing to sweep.
        }
      }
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
      console.log(`${plan.sandbox} (profile ${plan.profile}, ${plan.provider})`)
      console.log(`  ${plan.resources.cpu} CPU, ${plan.resources.memoryMiB} MiB, runtime ${plan.spec.runtime ?? "default"}, up to ${plan.resources.timeoutHours} h`)
      console.log(`  image: ${plan.image.base} + ${plan.image.steps.map((s) => s.id).join(", ")}`)
      console.log(`  environment: ${Object.keys(plan.spec.env).sort().join(", ")}`)
      console.log(`  egress headers added for: ${plan.spec.egress.map((r) => r.domain).join(", ") || "none"}`)
      console.log(`  sidecars: ${plan.spec.sidecars.map((s) => `${s.name} (${s.memoryMiB} MiB${s.identityToken ? ", own identity" : ""})`).join(", ") || "none"}`)
      const steps = (kind: string) => plan.guest.files.filter((f) => f.startsWith(`/run/sbx/${kind}.d/`)).map((f) => f.slice(`/run/sbx/${kind}.d/`.length, -3)).join(" ")
      console.log(`  boot steps: ${steps("boot")}`)
      console.log(`  after ready: ${steps("post") || "none"}`)
      console.log(`  before sleep: ${steps("stop") || "none"}`)
      console.log(`  watched for use: ${steps("activity") || "terminals only"}`)
      console.log(`  one-shot values minted at boot: ${plan.guest.oneShot.join(", ") || "none"}`)
      return 0
    }
    case "activity": {
      const v = values({ json: { type: "boolean" } }).values
      const report = await engine((e) => e.activity(name()))
      if (v.json) {
        console.log(JSON.stringify(report, null, 2))
        return 0
      }
      const awake = report.wokeAt ? `, awake ${duration(Date.now() - report.wokeAt.getTime())}` : ""
      console.log(`${report.sandbox}${awake}`)
      if (!report.probed) console.log("  (what is in use could not be read: /run/sbx/activity.sh failed in it)")
      const width = Math.max(8, ...report.sources.map((s) => s.name.length))
      for (const source of report.sources) {
        console.log(`  ${source.name.padEnd(width)}  ${source.use === "busy" ? "in use" : `${duration(Date.now() - source.use.getTime())} ago`}`)
      }
      console.log("sleep" in report.verdict ? `would sleep now: ${report.verdict.sleep}` : `stays awake: ${report.verdict.keep}`)
      return 0
    }
    case "url": {
      for (const { name: label, url } of await engine((e) => e.urls(name()))) console.log(`${label.padEnd(12)} ${url}`)
      return 0
    }
    case "preview": {
      const profile = root.profile(profileName)
      const previews = () => store.all().filter((sandbox) => sandbox.profile === profileName && sandbox.kind === "preview")
      const slug = (url: string | null) => /github\.com[:/]([^/]+\/[^/]+?)(?:\.git)?$/.exec(url ?? "")?.[1]
      const noted = (sandbox: string) => (store.plugin(sandbox, "core").get().preview ?? {}) as { branch?: string; pr?: number }

      if (rest[0] === "ls") {
        await engine((e) => e.sync)
        console.log(`${"NAME".padEnd(28)} ${"STATUS".padEnd(8)} ${"SINCE".padEnd(12)} ${"BY".padEnd(10)} ${"PR".padEnd(6)} BRANCH`)
        for (const preview of previews()) {
          const when = preview.status === "awake" ? preview.wokeAt : (preview.sleptAt ?? preview.createdAt)
          const pr = noted(preview.name).pr
          console.log(`${preview.name.padEnd(28)} ${preview.status.padEnd(8)} ${since(when).padEnd(12)} ${(preview.owner || "-").padEnd(10)} ${(pr ? `#${pr}` : "-").padEnd(6)} ${preview.branch ?? "-"}`)
        }
        return 0
      }

      if (rest[0] === "rm") {
        const v = parseArgs({ args: rest.slice(1), options: { closed: { type: "boolean" } }, allowPositionals: true, strict: true })
        await engine((e) => e.sync)
        let doomed = v.positionals
        if (v.values.closed) {
          // Previews of pull requests that were merged or closed. One that can't be asked about stays.
          doomed = []
          for (const preview of previews()) {
            const pr = noted(preview.name).pr
            const repo = slug(preview.repo)
            const state = pr && repo ? await pullRequestState(repo, pr) : ""
            if (state === "MERGED" || state === "CLOSED") doomed.push(preview.name)
          }
          if (!doomed.length) say("no preview belongs to a closed pull request")
        } else if (!doomed.length) throw fail(`usage: ${PROG} preview rm NAME... | ${PROG} preview rm --closed`)
        for (const sandbox of doomed) {
          if (store.get(sandbox)?.kind !== "preview") throw fail(`${sandbox} is not a preview; \`${PROG} rm ${sandbox}\` removes a sandbox`)
        }
        // A preview is made again from its branch at any time: no question about threads in it.
        await engine((e) => Effect.forEach(doomed, (sandbox) => e.rm(sandbox, { force: true }), { discard: true }))
        return 0
      }

      const v = values({ name: { type: "string" }, pr: { type: "string" }, pair: { type: "boolean" }, comment: { type: "boolean" }, "no-open": { type: "boolean" } })
      if (!profile.settings.repo) throw fail(`profile ${profileName} has no repo to preview: give it one ([sandbox] repo), or run this in a repo that has a sandbox config`)
      const here = root.repo?.root ?? process.cwd()
      const branch = v.positionals[0] ?? (await currentBranch(here))
      if (!branch) throw fail(`which branch? \`${PROG} preview BRANCH\`, or run it in a checkout that is on one`)
      const head = await remoteHead(repoUrl(profile.settings.repo), branch)
      if (!head) throw fail(`${branch} is not on ${profile.settings.repo}: a preview is made from what was pushed, so push the branch first`)
      if (!v.positionals[0] && (await localHead(here)) !== head) say(`note: your checkout of ${branch} differs from what is pushed (${head.slice(0, 7)}); the preview shows what is pushed`)
      const repo = slug(repoUrl(profile.settings.repo))
      const pr = v.values.pr ? Number(v.values.pr) : repo ? (await pullRequestFor(repo, branch))?.number : undefined
      const sandbox = v.values.name ?? previewName(branch, pr)
      await engine((e) => e.preview(sandbox, { branch, head, ...(pr ? { pr } : {}), pair: v.values.pair ?? false, open: !v.values["no-open"] }))
      const urls = await engine((e) => e.urls(sandbox))
      const wakeUrl = profile.settings.preview.wakeUrl
      if (wakeUrl) console.log(`  a link that wakes it: ${wakeUrl}/${sandbox}`)
      if (v.values.comment) {
        if (!pr || !repo) say(`no comment written: ${branch} has no open pull request on GitHub`)
        else {
          const idle = profile.settings.preview.idleMinutes ?? profile.settings.idleMinutes
          const problem = await upsertComment(repo, pr, commentBody({ name: sandbox, branch, head, urls, idleMinutes: idle, ...(wakeUrl ? { wakeUrl } : {}) }))
          say(problem ? `warning: could not comment on #${pr}: ${problem}` : `commented on #${pr}`)
        }
      }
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
      if (profile.ignored?.length) {
        console.log(`  --   yours, ignored here (a shared profile's sandboxes are everyone's): ${profile.ignored.join(", ")}`)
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
  const commands = profile.plugins.flatMap((p) => (p.commands ?? []).map((c) => ({ ...c, plugin: p.id })))
  const all = [command, ...rest]
  const match = (c: PluginCommand) => c.name.split(" ").every((word, i) => all[i] === word)
  const found = commands.filter(match).sort((a, b) => b.name.length - a.name.length)[0]
  if (!found) {
    const listed = commands.filter((c) => !c.internal)
    const extra = listed.length ? `\nfrom profile ${profileName}'s plugins:\n${listed.map((c) => `  ${c.name.padEnd(24)} ${c.summary}`).join("\n")}\n` : ""
    process.stderr.write(`${PROG}: unknown command "${command}"\n\n${HELP}${extra}`)
    return 2
  }
  const args = parseArgs({ args: all.slice(found.name.split(" ").length), options: { ...found.options }, allowPositionals: true, strict: true })
  const code = await engine((e) =>
    Effect.tryPromise({
      try: async () => {
        const out = found.run(e.commandContext(e.plugins.find((p) => p.id === found.plugin)!), { values: args.values, positionals: args.positionals })
        return Effect.isEffect(out) ? await Effect.runPromise(out as Effect.Effect<void | number>) : await out
      },
      catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
    }),
  )
  return typeof code === "number" ? code : 0
}

// Interrupted while holding a shared sandbox's lock: give it back, so nobody waits for it.
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    void releaseHeld().finally(() => process.exit(130))
  })
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error) => {
    process.stderr.write(`${PROG}: ${text(error)}\n`)
    process.exit(1)
  },
)
