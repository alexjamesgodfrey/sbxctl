/**
 * Full CLI execution path, loaded on demand by `cli.ts` when fast-path commands don't apply.
 */
import { givenLiteral } from "./core/literal.ts"
import { currentSandboxRequestContext } from "./core/context.ts"
import { delegationOfContext, sameDelegation } from "./core/delegation.ts"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { dirname, isAbsolute, join, relative, resolve } from "node:path"
import { parse } from "smol-toml"
import { parseArgs } from "node:util"
import { Cause, Effect, Exit } from "effect"
import { COMMANDS, commandLine, helpText, rowsFor, usageText } from "./commands.ts"
import { NO_PROVIDER, splitCliArgv } from "./cli-parse.ts"
import { checkConfig, configPaths, lockedProblems, meantCommand, meantSetting } from "./core/check.ts"
import { PROFILE_NAME_RULE, PROFILE_RE } from "./core/names.ts"
import { accessOf, closedTo, loadRepo, loadRoot, loadUser, onProvider, profileDir, providersOf, type LoadOptions, type ProfileConfig, type Root } from "./core/config.ts"
import { currentRequestContext, envOf, readStdinText } from "./core/context.ts"
import { parseEnvFlag, validateExecEnv, validateExecUser } from "./core/exec.ts"
import { makeEngine, type Engine, type WakeOutcome, type WakeRun } from "./core/engine.ts"
import { CONFIG_DIR, duration, parseDurationSeconds, repoDirname, repoUrl, reposOf, say } from "./core/host.ts"
import { EXTERNAL, isExternalCommand, isGitCloneMode, publishedPorts, type Finding, type GitCloneMode, type PluginCommand, type SandboxPlugin } from "./core/plugin.ts"
import { gatewayUrls } from "./control/gateway.ts"
import { commentBody, currentBranch, localHead, previewName, pullRequestFor, pullRequestState, remoteHead, upsertComment } from "./core/preview.ts"
import { fail, SandboxProvider, SbxError, type SandboxProviderShape } from "./core/provider.ts"
import { findRepo, forget, linkIn, pinnedBecause, rebaseRepos, trust, trustOf } from "./core/repo.ts"
import { moveProfileFiles, renamePins } from "./core/rename.ts"
import { parseS3MountFlag, parseVolumeFlag, pushDatasetLocal, resolveModalDatasetOptions } from "./core/mounts.ts"
import { formatGpu, parseCpu, parseGpu, parseMemoryMiB } from "./core/resources.ts"
import { profilesOf, sandboxReport, sandboxReportOf, scheduleReport, wakeReport, type ProfileInfo } from "./core/report.ts"
import { controlOff, runWithQuietStdout, sandboxCaller, served, servedAdmin, servedUser, servedWakeFor } from "./core/served.ts"
import { readPersonSettings, writePersonSetting } from "./core/person-settings.ts"
import { readTeamLog } from "./core/team-settings.ts"
import { ABOUT, BEYOND_DEFAULTS, isSetting, PROFILE_KEYS, SETTABLE } from "./core/settings.ts"
import { earlierNames, isLocked, MACHINE_ONLY, ownSecretValue, parseExternalPluginEntry, PERSON_ONLY, todaysName, tomlPluginPolicyFor, validateAndPreloadProfilePlugins, withAwsProfile, withDefault, withImported, withoutPlugin, withoutProfile, withPlugin, withRenamedProfile, withSetting } from "./core/toml.ts"
import { assertPluginAllowed, DEFAULT_PLUGIN_POLICY, defaultPluginName, instantiatePreloadedPlugin, loadExternalPlugin, parsePluginSource, PLUGIN_DECL_NAME_RE, pluginPolicyProblems, pluginPolicyViolation, preloadExternalPlugin, readCachedMeta, readCachedSubpathVersion, remoteCacheDir, type ExternalPluginSpec } from "./core/external-plugins.ts"
import { isFinishing, me, releaseHeld, sandboxVisibleToCurrentCaller, whenFinished } from "./core/shared.ts"
import { Store, type Sandbox } from "./core/state.ts"
import { configTagKeyProblem, configTagValueProblem, parseTag, tagKey, tagsLine } from "./core/tags.ts"
import { checkZone, parseCron, parseWhen, scheduleOf } from "./core/wake.ts"
import { resolveWelcome, STARTER_NAMES, STARTERS, starterByName, validateWelcomeScript, validateWelcomeStarter } from "./plugins/welcome/index.ts"

export interface CliParsed {
  profile?: string
  /** `--provider`: which of the profile's sandbox providers, for what is not an existing sandbox. */
  provider?: string
  command: string
  rest: string[]
}

export interface UpStreamResult {
  readonly sandbox: Sandbox
  readonly firstBoot: boolean
  readonly urls?: ReadonlyArray<{ readonly name: string; readonly url: string }>
}

/**
 * Execution host overrides when `runCli` runs inside `sbx serve` (in-process) rather than a
 * standalone CLI process: avoids spawning child `bun` processes and keeps every request isolated.
 */
export interface CliHost {
  readonly root: Root
  readonly store: Store
  readonly stdin?: string
  readonly runWithEngine: <A>(profileName: string, use: (engine: Engine) => Effect.Effect<A, SbxError>, providerName?: string) => Promise<A>
  readonly runWithProvider: <A>(profileName: string, use: (provider: SandboxProviderShape) => Effect.Effect<A, SbxError>, providerName?: string) => Promise<A>
  readonly onUpResult?: (result: UpStreamResult) => void
  readonly onSandboxMutated?: (profileName: string, sandboxName: string) => void
  readonly findInstance?: (profileName: string, instanceId: string) => Promise<Sandbox>
}

/** How long a control plane that starts waits for its profiles' external plugins. */
const PLUGINS_AT_START_MS = 30_000

const SANDBOX_COMMANDS = new Set(["up", "sleep", "rm", "spawn", "children", "snapshot", "restore", "resize", "pair", "logs", "run", "setup", "plan", "activity", "url", "inspect", "wake", "tag", "repos"])

/**
 * Keep a config file as it was, beside it, before it is changed. Never over a copy that is
 * already there: two changes in the same instant each keep their own.
 */
const keepCopy = (path: string, before: string): string => {
  const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 19)
  let copy = `${path}.bak-${stamp}`
  for (let n = 2; existsSync(copy); n++) copy = `${path}.bak-${stamp}-${n}`
  writeFileSync(copy, before, { mode: 0o600 })
  return copy
}

/**
 * Where a sandbox is reached, for a program: `url` is an address, or null with `note` where a
 * network has words in its place (a port that is not forwarded to this machine yet).
 */
const addresses = (urls: ReadonlyArray<{ name: string; url: string }>) =>
  urls.map(({ name, url }) => (/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? { name, url } : { name, url: null, note: url.replace(/^\(|\)$/g, "") }))

/** A result for a program to read: one JSON document on stdout. */
const printJson = (value: unknown) => console.log(JSON.stringify(value, null, 2))

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const resolveRoot = (host?: CliHost, options: LoadOptions = {}) => (host ? Promise.resolve(host.root) : currentRequestContext()?.root ? Promise.resolve(currentRequestContext()!.root!) : loadRoot(undefined, options))

/** Run an Effect to the end; an SbxError becomes its message, anything else is shown in full. */
const execute = async <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect)
  if (Exit.isSuccess(exit)) return exit.value
  const error = Cause.squash(exit.cause)
  throw error instanceof SbxError ? error : new Error(Cause.pretty(exit.cause))
}

/** The profile's engine on one of its providers: its own, unless another is named. */
const withEngine = <A>(root: Root, store: Store, profileName: string, use: (engine: Engine) => Effect.Effect<A, SbxError>, providerName?: string) =>
  Effect.gen(function* () {
    const profile = yield* Effect.try({ try: () => onProvider(root.profile(profileName), providerName), catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)) })
    return yield* Effect.gen(function* () {
      const engine = yield* makeEngine(profile, store)
      // `finish` also runs when the command fails part-way, so what did happen is flushed.
      return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
    }).pipe(Effect.provide(profile.provider.layer))
  })

/**
 * The commands of what is off unless a profile turns it on: the setting that does, what to set it
 * to, and whose commands they are. `provider`: they are that provider's, for a profile that has it.
 */
const OPT_IN_COMMANDS: Readonly<Record<string, { readonly setting: string; readonly on: string; readonly of: string; readonly provider?: string; readonly remote?: boolean }>> = {
  image: { setting: "image.enabled", on: "true", of: "the image plugin", remote: true },
  sessions: { setting: "sessions.enabled", on: "true", of: "the sessions plugin", remote: true },
  browse: { setting: "browse.enabled", on: "true", of: "the browse plugin" },
  board: { setting: "board.enabled", on: "true", of: "the board plugin", remote: true },
  telemetry: { setting: "telemetry.enabled", on: "true", of: "the telemetry plugin", remote: true },
  "t3-link": { setting: "t3_link.sandboxes", on: "true", of: "the t3-link plugin (its links between sandboxes; `t3_link.enabled true` links T3 Code on this machine instead)" },
  runs: { setting: "start.command", on: "COMMAND", of: "the start plugin", remote: true },
  reserve: { setting: "nitro.reserve", on: "N (how many sandboxes' worth of room may be held at once)", of: "holding room ahead of time", provider: "nitro", remote: true },
}

/** The commands a profile's plugins add, and those its providers add (ProviderDefinition.commands). */
const addedCommands = (profile: ProfileConfig) => [
  ...profile.plugins.flatMap((p) => (p.commands ?? []).map((c) => ({ ...c, plugin: p.id, provider: undefined as string | undefined }))),
  ...providersOf(profile).flatMap((d) => (d.commands ?? []).map((c) => ({ ...c, plugin: d.name, provider: d.name as string | undefined }))),
]

/** The first positional argument, skipping options and the values of those that take one. */
const VALUE_OPTIONS = new Set(["--repo", "--branch", "--snapshot", "--reserve-key", "--cpu", "--memory", "-n", "--cron", "--tz", "--at", "--rm", "--tag", "--cwd", "--timeout", "--starter", "--file"])
const firstPositional = (args: ReadonlyArray<string>): string | undefined => {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--") return undefined
    if (VALUE_OPTIONS.has(arg)) i++
    else if (!arg.startsWith("-")) return arg
  }
  return undefined
}

/** Sandbox name argument for commands that operate on an existing sandbox. */
const sandboxArgOf = (command: string | undefined, rest: ReadonlyArray<string>): string | undefined => {
  if (!command) return undefined
  if (command === "welcome" && rest[0] === "run") return firstPositional(rest.slice(1))
  return SANDBOX_COMMANDS.has(command) ? firstPositional(rest) : undefined
}

/** An existing sandbox's own profile wins; else --profile; else the default. */
const pickProfile = (root: Root, store: Store, parsed: CliParsed): string => {
  const name = sandboxArgOf(parsed.command, parsed.rest)
  if (name) {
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

/**
 * The provider that reaches a sandbox: the one it was made on, while its profile still has it.
 * Otherwise nothing, which is the profile's own: that one says what to do about such a sandbox.
 */
const madeOn = (root: Root, store: Store, name: string): string | undefined => {
  const sandbox = store.get(name)
  const made = sandbox?.plugins.core?.provider
  if (!sandbox || typeof made !== "string") return undefined
  try {
    return providersOf(root.profile(sandbox.profile)).some((p) => p.name === made) ? made : undefined
  } catch {
    return undefined
  }
}

const since = (seconds: number | null) => {
  if (!seconds) return "-"
  const d = new Date(seconds * 1000)
  const two = (n: number) => String(n).padStart(2, "0")
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

let waiting = false
let signalsRegistered = false
const ensureCliSignalHandlers = () => {
  if (signalsRegistered) return
  signalsRegistered = true
  // Interrupted while holding a shared sandbox's lock: give it back, so nobody waits for it.
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
      if (isFinishing() && !waiting) {
        waiting = true
        say("finishing the sleep first: stopped here it would leave the sandbox stopped with no snapshot (again to leave anyway)")
        void whenFinished().then(releaseHeld).finally(() => process.exit(130))
        return
      }
      void releaseHeld().finally(() => process.exit(130))
    })
  }
}

export const runCli = async (parsed: CliParsed, prog: string, help: string, host?: CliHost): Promise<number> => {
  const { command, rest } = parsed
  if (!host && !currentRequestContext() && command !== "_connect") ensureCliSignalHandlers()
  const readStdin = () => (host ? Promise.resolve(host.stdin ?? "") : readStdinText())
  const values = <T extends Record<string, { type: "string" | "boolean"; short?: string; multiple?: boolean }>>(options: T) =>
    parseArgs({ args: rest, options, allowPositionals: true, strict: true })

  // Built-in welcome starters need no configuration: list or inspect them on any machine.
  if (command === "welcome" && rest[0] === "starters") {
    const given = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
    if (given.positionals.length) throw fail(`usage: ${prog} welcome starters [--json]`)
    if (given.values.json) {
      printJson({ starters: STARTERS })
      return 0
    }
    for (const s of STARTERS) {
      console.log(`${s.name}  — ${s.summary}`)
      for (const line of s.layout.split("\n")) console.log(`  ${line}`)
      console.log()
    }
    console.log(`Use one with: ${prog} welcome set --starter NAME`)
    console.log(`Customize one: ${prog} welcome show NAME > welcome.sh && ${prog} welcome set --file welcome.sh`)
    return 0
  }
  if (command === "welcome" && rest[0] === "show") {
    const given = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
    if (given.positionals.length > 1) throw fail(`usage: ${prog} welcome show [STARTER] [--json]`)
    if (given.positionals.length === 1) {
      const want = given.positionals[0]!
      const found = starterByName(want)
      if (!found) throw fail(`unknown welcome starter ${JSON.stringify(want)}: choose one of ${STARTER_NAMES.join(", ")} (see \`${prog} welcome starters\`)`)
      if (given.values.json) {
        printJson({ source: "built-in", starter: found.name, summary: found.summary, layout: found.layout, script: found.script })
        return 0
      }
      process.stdout.write(found.script.endsWith("\n") ? found.script : `${found.script}\n`)
      return 0
    }
  }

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
    const repo = await loadRepo(source, await loadUser({ preload: "none" }), { preload: "all" })
    delete process.env.SBX_TRUST
    const only = repo.names.length === 1 ? repo.names[0]! : undefined
    const given = v.base?.includes("=") ? Object.fromEntries(v.base.split(",").map((pair) => pair.split("=") as [string, string])) : v.base && only ? { [only]: v.base } : undefined
    if (v.base && !given) throw fail(`this config has several profiles (${repo.names.join(", ")}): say which builds on what, --base ${repo.names[0]}=PROFILE`)
    trust(source, repo.names, given)
    const after = await loadRepo(source, await loadUser({ preload: "none" }), { preload: "all" })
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

  // A profile made on a control plane, for everyone there: on it (served), or sent to it from here.
  if (command === "profile" && rest[0] === "add" && (served() || rest.includes("--control"))) {
    const { NEW_PROFILE_FLAGS } = await import("./core/new-profile.ts")
    const mine = NEW_PROFILE_FLAGS.filter((flag) => flag !== "provider" && rest.some((word) => word === `--${flag}` || word.startsWith(`--${flag}=`)))
    if (mine.length) throw fail(`--${mine[0]} is about the credentials on this machine, and a profile made on a control plane uses the control plane's: leave it out`)
    if (rest.some((word) => word === "--plugins" || word.startsWith("--plugins="))) throw fail("--plugins is for a profile of your own: on a control plane, turn one on or off with --set (--set t3.enabled=false)")
    const given = parseArgs({
      args: rest.slice(1),
      options: { json: { type: "boolean" }, "dry-run": { type: "boolean" }, default: { type: "boolean" }, control: { type: "boolean" }, repo: { type: "string" }, like: { type: "string" }, set: { type: "string", multiple: true }, settings: { type: "string" } },
      allowPositionals: true,
      strict: true,
    })
    const [name, extra] = given.positionals
    const v = given.values
    if (!name || extra !== undefined) throw fail(`usage: ${prog} profile add NAME --control [--provider modal|exe|nitro] [--repo R] [--like PROFILE] [--set SECTION.KEY=VALUE]... [--settings FILE] [--default] [--dry-run] [--json]`)
    const manage = await import("./control/manage.ts")
    if (served()) {
      // Only what the request carries: a file on the control plane is not the person's to read.
      if (v.settings !== undefined && v.settings !== "-") throw fail("--settings is - here: what the request carries on stdin")
      if (v.default) throw fail("--default is about a person's own machine: set it there, `sbx profile default NAME`")
      return manage.addServed(await resolveRoot(host), {
        name, ...(parsed.provider !== undefined ? { provider: parsed.provider } : {}), ...(v.repo !== undefined ? { repo: v.repo } : {}), ...(v.like !== undefined ? { like: v.like } : {}),
        set: v.set ?? [], ...(v.settings !== undefined ? { settings: await readStdin() } : {}), dryRun: v["dry-run"] ?? false, json: v.json ?? false,
      })
    }
    const here = await resolveRoot(host).catch(() => null)
    const url = await manage.controlPlaneFor(here, parsed.profile)
    const settings = v.settings === undefined ? undefined : v.settings === "-" ? await readStdin() : readFileSync(v.settings, "utf8")
    const argv = [
      "profile", "add", name, ...(parsed.provider !== undefined ? ["--provider", parsed.provider] : []), ...(v.repo !== undefined ? ["--repo", v.repo] : []), ...(v.like !== undefined ? ["--like", v.like] : []),
      ...(v.set ?? []).flatMap((one) => ["--set", one]), ...(settings !== undefined ? ["--settings", "-"] : []), ...(v["dry-run"] ? ["--dry-run"] : []), ...(v.json ? ["--json"] : []),
    ]
    const { fetchConfig, runRemote } = await import("./control/client.ts")
    const exit = await runRemote(url, { argv, ...(settings !== undefined ? { stdin: settings } : {}) }, { stdout: (chunk) => void process.stdout.write(chunk), stderr: (chunk) => void process.stderr.write(chunk) })
    if (exit !== 0 || v["dry-run"]) return exit
    // This machine has it from the next command on.
    await fetchConfig(url).catch((cause) => say(`warning: ${text(cause)}`))
    if (v.default) {
      const path = join(CONFIG_DIR, "config.toml")
      const before = existsSync(path) ? readFileSync(path, "utf8") : ""
      mkdirSync(dirname(path), { recursive: true })
      writeFileSync(path, withDefault(before, name), { mode: 0o600 })
      say(`${name} is the default profile (in ${path})`)
    }
    return exit
  }

  // Who may sign in to a control plane, and its team's settings: on it (served), or asked of it from here.
  if (command === "team") {
    const given = values({
      json: { type: "boolean" }, admin: { type: "boolean" }, "not-admin": { type: "boolean" }, name: { type: "string" }, into: { type: "string" },
      "dry-run": { type: "boolean" }, off: { type: "boolean" },
    })
    const v = given.values
    const words = given.positionals
    // The action is one word, or two: `email add`, `email rm`.
    const two = words[0] === "email" && words.length > 1
    const action = two ? `${words[0]} ${words[1]}` : (words[0] ?? "")
    const rest_ = words.slice(two ? 2 : 1)
    const [first, second] = rest_
    // Each action: how many words follow it (least, most), and the options it takes besides --json.
    const shapes: Record<string, { readonly words: readonly [number, number]; readonly options: ReadonlyArray<string>; readonly usage: string }> = {
      ls: { words: [0, 0], options: [], usage: "ls" },
      add: { words: [1, 1], options: ["name", "admin"], usage: "add EMAIL [--name NAME] [--admin]" },
      change: { words: [1, 1], options: ["admin", "not-admin"], usage: "change NAME [--admin] [--not-admin]" },
      rm: { words: [1, 1], options: [], usage: "rm NAME" },
      "email add": { words: [2, 2], options: [], usage: "email add NAME EMAIL" },
      "email rm": { words: [1, 1], options: [], usage: "email rm EMAIL" },
      merge: { words: [1, 1], options: ["into", "dry-run"], usage: "merge NAME --into NAME [--dry-run]" },
      domain: { words: [0, 1], options: ["off"], usage: "domain [DOMAIN] [--off]" },
      settings: { words: [0, 0], options: [], usage: "settings" },
      set: { words: [2, 2], options: [], usage: "set SECTION.KEY VALUE" },
      unset: { words: [1, 1], options: [], usage: "unset SECTION.KEY" },
      history: { words: [0, 0], options: [], usage: "history" },
      recover: { words: [1, 1], options: ["name"], usage: "recover EMAIL [--name NAME]" },
    }
    const shape = Object.hasOwn(shapes, action) ? shapes[action]! : undefined
    if (!shape) throw fail(`usage: ${prog} team ${Object.values(shapes).map((one) => one.usage).join(" | ")}  [--json]`)
    if (rest_.length < shape.words[0] || rest_.length > shape.words[1]) throw fail(`usage: ${prog} team ${shape.usage} [--json]`)
    const extra = Object.entries(v).find(([key, value]) => key !== "json" && value !== undefined && !shape.options.includes(key))
    if (extra) {
      say(`team ${action} has no option --${extra[0]}: \`${prog} team ${shape.usage} [--json]\``)
      return 2
    }
    if (v.admin && v["not-admin"]) throw fail("--admin or --not-admin, not both")
    if (action === "merge" && v.into === undefined) throw fail(`--into NAME says whom to merge them into: \`${prog} team merge NAME --into NAME\``)
    if (action === "domain" && v.off && first !== undefined) throw fail("a domain or --off, not both")
    const json = v.json ?? false
    const people = await import("./control/people.ts")
    const manage = await import("./control/manage.ts")

    /**
     * The control plane whose machine this is: its configuration, for its service's user alone (who
     * owns its state directory). Undefined anywhere else.
     */
    const itsHost = async (here: Root | null): Promise<Root | undefined> => {
      const defaults = here?.toml?.defaults
      if (!here || here.repo || !here.path.endsWith(".toml") || !defaults?.state?.provider || !defaults?.auth?.provider || defaults?.control?.url) return undefined
      const { checkItsUser } = await import("./control/host-catalog.ts")
      checkItsUser(here.path)
      return here
    }
    const operator = `operator@${hostname().split(".")[0]}`

    // Written straight to its database, on its own machine: never asked of it, by anyone.
    if (action === "recover") {
      if (served()) throw fail(`team ${action} runs on the control plane's own machine only, as its service's user: never through it`)
      const here = await itsHost(
        await resolveRoot(host).catch((cause) => {
          throw fail(`team ${action} runs on the control plane's own machine only, as its service's user, with its configuration: ${text(cause)}`)
        }),
      )
      if (!here) throw fail(`team ${action} runs on the control plane's own machine only, as its service's user: this machine's configuration is not a control plane's ([defaults.state] and [defaults.auth])`)
      const state = manage.catalogOf(here)
      return people.recover(state, people.programsIn(here.toml).map((one) => one.name), { email: first!, ...(v.name !== undefined ? { name: v.name } : {}), json }, `recover@${hostname().split(".")[0]}`)
    }

    const run = async (root: Root): Promise<number> => {
      switch (action) {
        case "merge": {
          // One person merged into another: their emails, and what was kept under their old name.
          const store = host?.store ?? currentRequestContext()?.store ?? new Store()
          const { mergeServed } = await import("./control/person-merge.ts")
          return mergeServed(
            root,
            { person: first!, into: v.into!, dryRun: v["dry-run"] ?? false, json },
            {
              store,
              runEngine: (pName, use, on) => (host ? host.runWithEngine(pName, use, on) : execute(withEngine(root, store, pName, use, on))),
              runProvider: (pName, use, on) =>
                host
                  ? host.runWithProvider(pName, use, on)
                  : execute(
                      Effect.gen(function* () {
                        const provider = yield* SandboxProvider
                        return yield* use(provider)
                      }).pipe(Effect.provide(onProvider(root.profile(pName), on).provider.layer)),
                    ),
              providerOf: (name) => madeOn(root, store, name),
            },
          )
        }
        case "settings":
        case "set":
        case "unset":
        case "history":
          return manage.teamSettingsServed(root, {
            action,
            ...(action === "set" || action === "unset" ? { setting: first! } : {}),
            ...(action === "set" ? { value: second! } : {}),
            json,
          })
        case "email add":
          return people.teamServed(root, { action, name: first!, email: second!, json })
        case "add":
          return people.teamServed(root, { action, email: first!, ...(v.name !== undefined ? { name: v.name } : {}), ...(v.admin ? { admin: true } : {}), json })
        case "email rm":
          return people.teamServed(root, { action, email: first!, json })
        case "domain":
          return people.teamServed(root, { action, ...(v.off ? { domain: null } : first !== undefined ? { domain: first } : {}), json })
        default:
          return people.teamServed(root, { action: action as "ls" | "change" | "rm", ...(first !== undefined ? { name: first } : {}), ...(v.admin ? { admin: true } : v["not-admin"] ? { admin: false } : {}), json })
      }
    }
    if (served()) return run(await resolveRoot(host))
    // On the control plane's own machine, as its service's user, what it keeps can be read (not
    // changed: a change is an admin's, signed in, through the control plane).
    const here = await resolveRoot(host).catch(() => null)
    const itself = action === "ls" || action === "history" || action === "settings" ? await itsHost(here) : undefined
    if (itself) {
      const { runWithServedContext } = await import("./core/served.ts")
      // This process's own output, as it is before the request's context redirects it.
      const out = process.stdout.write.bind(process.stdout)
      const err = process.stderr.write.bind(process.stderr)
      return runWithServedContext({ served: true, user: operator, admin: false, stdout: (chunk) => void out(chunk), stderr: (chunk) => void err(chunk) }, () => run(itself))
    }
    const url = await manage.controlPlaneFor(here, parsed.profile)
    const { runRemote } = await import("./control/client.ts")
    // One that was there before a command was: said so, and not that there is none of that name.
    const older = async (): Promise<string | undefined> => {
      const { about } = await import("./control/client.ts")
      const operation = `team_${action.replace(" ", "_")}`
      const known = await fetch(`${url}/v1/openapi.json`, { signal: AbortSignal.timeout(10_000) }).then((response) => (response.ok ? response.text() : "")).catch(() => "")
      if (!known || known.includes(`"${operation}"`)) return undefined
      const version = await about(url).then((one) => one.version).catch(() => undefined)
      return `the control plane at ${url} is older than this sbx${version ? ` (v${version})` : ""}, and does not know \`${prog} team ${action}\`: whoever runs it updates it`
    }
    try {
      const exit = await runRemote(url, { argv: ["team", ...rest] }, { stdout: (chunk) => void process.stdout.write(chunk), stderr: (chunk) => void process.stderr.write(chunk) })
      const why = exit === 0 ? undefined : await older()
      if (why) say(why)
      return exit
    } catch (cause) {
      const why = await older()
      if (why) throw fail(why)
      throw cause
    }
  }

  // A new profile of the person's own. Before the configuration is loaded: there may be none yet.
  if (command === "profile" && rest[0] === "add") {
    const control = ["--like", "--set", "--settings"].find((flag) => rest.some((word) => word === flag || word.startsWith(`${flag}=`)))
    if (control) throw fail(`${control} is for a profile made on a control plane: add --control`)
    const { NEW_PROFILE_FLAGS, newProfile, pluginsGiven } = await import("./core/new-profile.ts")
    const given = parseArgs({
      args: rest.slice(1),
      options: { json: { type: "boolean" }, default: { type: "boolean" }, "dry-run": { type: "boolean" }, repo: { type: "string" }, plugins: { type: "string" }, ...Object.fromEntries(NEW_PROFILE_FLAGS.map((flag) => [flag, { type: "string" as const }])) },
      allowPositionals: true,
      strict: true,
    })
    const [name, extra] = given.positionals
    const v = given.values as Record<string, string | boolean | undefined>
    const usage = `usage: ${prog} profile add NAME [--provider modal|exe|nitro] [--modal-profile P] [--environment E] [--ssh-key FILE] [--region R] [--aws-profile P] [--repo R] [--plugins LIST] [--default] [--dry-run] [--json]`
    if (!name || extra !== undefined) throw fail(usage)
    if (!PROFILE_RE.test(name)) throw fail(`"${name}" is not a profile name: ${PROFILE_NAME_RULE}`)
    const repo = v.repo as string | undefined
    if (repo !== undefined && !/^[\w.-]+\/[\w.-]+$/.test(repo) && !/^(https?:\/\/|git@|ssh:\/\/)/.test(repo)) throw fail(`--repo is "owner/name" on GitHub or a git URL, not ${JSON.stringify(repo)}`)
    if (existsSync(join(CONFIG_DIR, "sbxctl.config.ts"))) throw fail(`your configuration is code (${join(CONFIG_DIR, "sbxctl.config.ts")}): add the profile to it there`)
    let made: ReturnType<typeof newProfile>
    try {
      const plugins = v.plugins === undefined ? undefined : pluginsGiven(v.plugins as string)
      made = newProfile(name, parsed.provider, Object.fromEntries(NEW_PROFILE_FLAGS.map((flag) => [flag, v[flag] as string | undefined])), repo, plugins)
    } catch (cause) {
      throw fail(text(cause))
    }
    const path = join(CONFIG_DIR, "config.toml")
    const before = existsSync(path) ? readFileSync(path, "utf8") : ""
    let imported: ReturnType<typeof withImported>
    try {
      imported = withImported(before, made.toml)
    } catch (cause) {
      const said = text(cause)
      throw fail(said.startsWith("you have a profile called") ? `you have a profile called ${name} already: choose another name, or \`${prog} profile rm ${name}\` first` : `${name} not added: ${said}`)
    }
    let after = imported.text.replace(`# ---- ${name}: imported`, `# ---- ${name}: added`)
    if (v.default) after = withDefault(after, name)
    const defaultProfile = v.default ? name : imported.defaultProfile
    const dryRun = (v["dry-run"] as boolean | undefined) ?? false
    let copy: string | undefined
    if (!dryRun) {
      mkdirSync(dirname(path), { recursive: true })
      copy = before ? keepCopy(path, before) : undefined
      writeFileSync(path, after, { mode: 0o600 })
    }
    const settings = Object.entries(made.section).map(([key, value]) => `${key} ${JSON.stringify(value)}`).join(", ")
    say(`${dryRun ? "would add" : "added"} ${name}, on ${made.provider.label} (${settings || "its defaults"})${repo ? `, repo ${repo}` : ""}, with ${made.plugins.join(", ")}, to ${path}${copy ? `; the old file is ${copy}` : ""}`)
    if (defaultProfile === name) say(`${name} ${dryRun ? "would be" : "is"} the default profile`)
    for (const note of made.notes) say(`note: ${note}`)
    if (!dryRun) say(`next: \`${prog} doctor -p ${name}\` says what it still needs`)
    if (v.json) printJson({ profile: name, provider: made.provider.id, settings: made.section, network: "ssh", plugins: made.plugins, repo: repo ?? null, defaultProfile, notes: made.notes, file: path, dryRun, ...(copy ? { copy } : {}) })
    return 0
  }

  // Also before it is loaded: these are what say why it does not load.
  if (command === "config") {
    const [action, ...more] = rest
    // Questions for a person at a terminal, each answer an sbx command (config-setup.ts).
    if (action === "setup") return (await import("./config-setup.ts")).runConfigSetup(prog, more)
    // A configuration someone gave the person: its profiles added to theirs.
    if (action === "import") {
      const given = parseArgs({ args: more, options: { json: { type: "boolean" }, replace: { type: "boolean" }, "dry-run": { type: "boolean" }, repo: { type: "string" } }, allowPositionals: true, strict: true })
      const [from, extra] = given.positionals
      const v = given.values
      if (!from || extra !== undefined) throw fail(`usage: ${prog} config import FILE [--repo R] [--replace] [--dry-run] [--json] (FILE - reads it from stdin)`)
      if (existsSync(join(CONFIG_DIR, "sbxctl.config.ts"))) throw fail(`your configuration is code (${join(CONFIG_DIR, "sbxctl.config.ts")}), which import does not change: add the profiles to it there`)
      if (from !== "-" && !existsSync(from)) throw fail(`there is no file ${from}`)
      const text = from === "-" ? await readStdin() : readFileSync(from, "utf8")
      const path = join(CONFIG_DIR, "config.toml")
      const before = existsSync(path) ? readFileSync(path, "utf8") : ""
      let made: ReturnType<typeof withImported>
      try {
        made = withImported(before, text, v.replace ?? false, v.repo)
      } catch (cause) {
        throw fail(`nothing imported from ${from === "-" ? "stdin" : from}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
      const dryRun = v["dry-run"] ?? false
      let copy: string | undefined
      if (!dryRun) {
        mkdirSync(dirname(path), { recursive: true })
        copy = before ? keepCopy(path, before) : undefined
        writeFileSync(path, made.text, { mode: 0o600 })
      }
      const did = dryRun ? "would add" : "added"
      say(`${did} ${made.profiles.join(", ")} to ${path}${made.replaced.length ? ` (in place of your ${made.replaced.join(", ")})` : ""}${copy ? `; the old file is ${copy}` : ""}`)
      if (made.defaultSet) say(`${made.defaultProfile} is the default profile`)
      if (v.repo) say(`its main repo is ${v.repo}, whose own .sbxctl/setup.sh runs in its sandboxes (sandbox.repo_setup)`)
      for (const left of made.dropped) say(`left out: ${left}`)
      for (const note of made.notes) say(`note: ${note}`)
      if (!dryRun) say(`next: \`${prog} config check\`, then \`${prog} doctor -p ${made.profiles[0]}\` for what is still needed`)
      if (v.json) printJson({ profiles: made.profiles, replaced: made.replaced, defaultProfile: made.defaultProfile, repo: v.repo ?? null, dropped: made.dropped, notes: made.notes, file: path, dryRun, ...(copy ? { copy } : {}) })
      return 0
    }
    // The person's AWS sign-in on this machine, said once for every profile (`aws_profile`).
    if (action === "aws-profile") {
      const given = parseArgs({ args: more, options: { json: { type: "boolean" }, unset: { type: "boolean" } }, allowPositionals: true, strict: true })
      const [name, extra] = given.positionals
      const unset = given.values.unset ?? false
      const json = given.values.json ?? false
      if (extra !== undefined || (unset && name !== undefined)) throw fail(`usage: ${prog} config aws-profile [NAME] [--unset] [--json]`)
      const code = join(CONFIG_DIR, "sbxctl.config.ts")
      if (existsSync(code)) throw fail(`your configuration is code (${code}): name the AWS profile there, where it makes the providers (awsSecrets({ profile }), nitro({ awsProfile }))`)
      const path = join(CONFIG_DIR, "config.toml")
      const before = existsSync(path) ? readFileSync(path, "utf8") : ""
      type Table = Record<string, unknown>
      const table = (value: unknown): Table => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Table) : {})
      let file: Table
      try {
        file = parse(before) as Table
      } catch (cause) {
        throw fail(`${path} is not valid TOML: ${text(cause).split("\n")[0]}`)
      }
      const current = typeof file.aws_profile === "string" && file.aws_profile ? file.aws_profile : null
      const { awsProfiles } = await import("./core/found.ts")
      const onThisMachine = awsProfiles()
      // A profile that names a sign-in of its own keeps it: say which, so that nobody wonders.
      const own = Object.entries(table(file.profiles)).flatMap(([profile, sections]) =>
        ["secrets.profile", "state.profile", "nitro.aws_profile", "knowledge.aws_profile"].flatMap((key) =>
          [key, ...earlierNames(key)].flatMap((written) => {
            const [section, setting] = written.split(".") as [string, string]
            const value = table(table(sections)[section])[setting]
            return typeof value === "string" && value ? [{ profile, setting: written, value }] : []
          }),
        ),
      )
      if (name === undefined && !unset) {
        if (json) printJson({ awsProfile: current, file: path, awsProfiles: onThisMachine, own })
        else {
          console.log(current ?? "none: sbx signs in to AWS with the aws CLI's default sign-in")
          if (onThisMachine.length) console.log(`the aws CLI on this machine has: ${onThisMachine.join(", ")}`)
          for (const o of own) console.log(`${o.profile} names its own: ${o.setting} = ${o.value}`)
        }
        return 0
      }
      if (name !== undefined && !/^[^\s"'\\[\]#=]+$/.test(name)) throw fail(`an AWS profile's name has no spaces or quotes in it, and ${JSON.stringify(name)} does${onThisMachine.length ? ` (the aws CLI on this machine has: ${onThisMachine.join(", ")})` : ""}`)
      const after = withAwsProfile(before, name)
      const changed = after !== before
      let copy: string | undefined
      if (changed) {
        mkdirSync(dirname(path), { recursive: true })
        copy = before ? keepCopy(path, before) : undefined
        writeFileSync(path, after, { mode: 0o600 })
      }
      const found = name === undefined || onThisMachine.includes(name)
      if (name === undefined) say(changed ? `aws_profile taken out of ${path}: sbx signs in to AWS with the aws CLI's default sign-in` : "there was no aws_profile to take out")
      else say(changed ? `sbx signs in to AWS as the profile ${name}, for every profile (aws_profile in ${path})` : `aws_profile was ${name} already`)
      if (!found) say(`note: the aws CLI on this machine has no profile called ${name}${onThisMachine.length ? ` (it has: ${onThisMachine.join(", ")})` : ""}: \`aws configure sso --profile ${name}\` makes one`)
      for (const o of name === undefined ? [] : own) {
        say(o.value === name ? `note: ${o.profile} says the same itself (${o.setting}), which it no longer needs: \`${prog} profile unset ${o.profile} ${o.setting}\`` : `note: ${o.profile} names its own (${o.setting} = ${o.value}) and keeps it: \`${prog} profile unset ${o.profile} ${o.setting}\` to use ${name} there too`)
      }
      if (json) printJson({ awsProfile: name ?? null, changed, file: path, ...(copy ? { copy } : {}), ...(name === undefined ? {} : { found, own }) })
      return 0
    }
    const v = parseArgs({ args: more, options: { json: { type: "boolean" } }, strict: true }).values
    if (action === "path") {
      const paths = configPaths()
      if (v.json) printJson(paths)
      else {
        console.log(`configuration  ${paths.configDir}`)
        for (const file of paths.files) console.log(`  ${file.whose === "repo" ? "this repo's" : "yours"}  ${file.path}${file.trust && file.trust !== "trusted" ? `  (${file.trust === "changed" ? "changed since it was trusted" : "not trusted on this machine"})` : ""}`)
        if (!paths.files.some((file) => file.whose === "yours")) console.log(`  yours  none yet: ${paths.configToml} is where to write one`)
        console.log(`profiles' own files  ${paths.profilesDir}/NAME/`)
        console.log(`state  ${paths.stateDir}`)
      }
      return 0
    }
    if (action === "check") {
      const report = await checkConfig()
      if (v.json) printJson(report)
      else {
        for (const file of report.files) {
          const untrusted = file.trust && file.trust !== "trusted" ? `; ${file.trust === "changed" ? "changed since it was trusted" : "not trusted on this machine"}, so its profiles are not read (\`${prog} trust\`, after reading it)` : ""
          console.log(`${file.path}  (${file.whose === "repo" ? "this repo's" : "yours"}${untrusted})`)
        }
        for (const profile of report.profiles) console.log(`  ${profile.ok ? "ok " : "ERR"}  ${profile.name}${profile.name === report.defaultProfile ? "  (default)" : ""}`)
        for (const problem of report.problems) console.log(`  ${problem.level === "error" ? "ERR" : "-- "}  ${problem.message}`)
        console.log(report.ok ? "\nok" : "\nnot ok: see the lines above")
      }
      return report.ok ? 0 : 1
    }
    throw fail(`usage: ${prog} config path [--json] | ${prog} config check [--json] | ${prog} config aws-profile [NAME] [--unset] [--json] | ${prog} config import FILE [--repo R] [--replace] [--dry-run] [--json] | ${prog} config setup`)
  }

  /** On a control plane's own machine, a command that reads finds its profiles in its database: its file names none. */
  const keptHere = async (): Promise<LoadOptions> => {
    if (host || currentRequestContext()?.root || served()) return {}
    const { hostCatalog, readsHere } = await import("./control/host-catalog.ts")
    const kept = readsHere([command, ...rest.filter((word) => !word.startsWith("-"))]) ? await hostCatalog() : undefined
    return kept ? { kept } : {}
  }

  // The commands a profile's plugins and providers add: those this machine loads, and, through a
  // control plane, those of plugins only it loads (it keeps `[plugins]` to itself), as it lists
  // them. An external plugin's are under `sbx external` (EXTERNAL), wherever it is loaded.
  type Listed = { name: string; args: string; summary: string; plugin: string; options: string[]; external: boolean }
  const pluginCommandsOf = async (): Promise<{ from?: { profile: string; commands: Listed[] }; note?: string }> => {
    let from: { profile: string; commands: Listed[] } | undefined
    let note: string | undefined
    try {
      const loaded = await resolveRoot(host, await keptHere())
      const profileName = parsed.profile ?? loaded.defaultProfile
      await loaded.preloadProfile?.(profileName)
      from = {
        profile: profileName,
        commands: addedCommands(loaded.profile(profileName))
          .filter((c) => !c.internal)
          .map((c) => ({ name: c.name, args: c.positionals ?? "", summary: c.summary, plugin: c.plugin, options: Object.keys(c.options ?? {}).map((o) => `--${o}`), external: isExternalCommand(c.name) })),
      }
      const controlUrl = controlOff() ? undefined : (loaded.handed?.[profileName] ?? loaded.profile(profileName).control?.url)
      if (controlUrl) {
        try {
          const { commandsAt } = await import("./control/client.ts")
          const there = await commandsAt(controlUrl, profileName)
          const known = new Set(from.commands.map((c) => c.name))
          for (const c of there.pluginCommands ?? []) {
            if (!known.has(c.name)) from.commands.push({ name: c.name, args: c.args, summary: c.summary, plugin: c.plugin, options: c.options, external: isExternalCommand(c.name) })
          }
        } catch (e) {
          note = `the commands of plugins only the control plane loads are not listed: ${text(e)}`
        }
      }
    } catch (e) {
      note = `the commands of a profile's plugins are not listed: ${text(e)}`
    }
    return { ...(from ? { from } : {}), ...(note ? { note } : {}) }
  }

  // Every command there is. With a configuration, also those of the profile's plugins.
  if (command === "commands") {
    const v = values({ json: { type: "boolean" } }).values
    const { from, note } = await pluginCommandsOf()
    if (v.json) {
      printJson({ commands: COMMANDS, ...(from ? { profile: from.profile, pluginCommands: from.commands } : { profile: null, pluginCommands: [] }), ...(note ? { note } : {}) })
      return 0
    }
    process.stdout.write(help)
    if (from?.commands.length) {
      console.log(`\nfrom profile ${from.profile}'s plugins`)
      for (const c of from.commands) console.log(commandLine({ name: c.name, args: [c.args, ...c.options.map((o) => `[${o}]`)].filter(Boolean).join(" "), summary: c.summary }))
    }
    if (note) say(note)
    return 0
  }

  // `sbx external` alone: the commands of the profile's external plugins. With words after it,
  // it is one of them, run below as any plugin's command is.
  if (command === "external" && !rest.some((word) => !word.startsWith("-"))) {
    const v = values({ json: { type: "boolean" } }).values
    const { from, note } = await pluginCommandsOf()
    if (!from) throw fail(note ?? "the configuration did not load")
    const theirs = from.commands.filter((c) => c.external)
    if (v.json) {
      printJson({ profile: from.profile, commands: theirs, ...(note ? { note } : {}) })
      return 0
    }
    if (!theirs.length) say(`profile ${from.profile} has no external plugin with commands (\`${prog} plugin ls\` lists its external plugins)`)
    else {
      console.log(`the commands of profile ${from.profile}'s external plugins`)
      for (const c of theirs) console.log(commandLine({ name: c.name, args: [c.args, ...c.options.map((o) => `[${o}]`)].filter(Boolean).join(" "), summary: `${c.summary} (${c.plugin})` }))
    }
    if (note) say(note)
    return 0
  }

  // sbx itself, updated where the install script put it. It needs no configuration.
  if (command === "update") {
    const { values: v, positionals } = values({ json: { type: "boolean" }, "dry-run": { type: "boolean" }, version: { type: "string" } })
    if (positionals.length) throw fail(`update takes no arguments (got ${positionals.join(" ")}): \`${prog} update --version V\` for a given release`)
    const { update } = await import("./update.ts")
    let done: Awaited<ReturnType<typeof update>>
    try {
      done = await update({ dryRun: v["dry-run"] ?? false, ...(v.version ? { version: v.version } : {}) })
    } catch (cause) {
      throw fail(text(cause))
    }
    if (done.from === done.to) say(`sbx is already ${done.to} (${done.path})`)
    else if (done.dryRun) say(`would update ${done.path} from ${done.from} to ${done.to}`)
    else say(`updated ${done.path} from ${done.from} to ${done.to}`)
    if (v.json) printJson(done)
    return 0
  }

  // What the install script put here, taken away again. It needs no configuration.
  if (command === "uninstall") {
    const v = values({ json: { type: "boolean" }, "dry-run": { type: "boolean" } }).values
    const { uninstall } = await import("./uninstall.ts")
    let done: Awaited<ReturnType<typeof uninstall>>
    try {
      done = uninstall({ dryRun: v["dry-run"] ?? false })
    } catch (cause) {
      throw fail(text(cause))
    }
    for (const path of done.removed) say(`${done.dryRun ? "would remove" : "removed"} ${path}`)
    for (const path of done.kept) say(`kept ${path}`)
    if (!done.dryRun) say(`to install it again: curl -fsSL https://sbxctl.dev/install | bash. To remove the configuration too: rm -rf ${CONFIG_DIR}`)
    if (v.json) printJson(done)
    return 0
  }

  // A sign-in to a control plane: the one at URL, which needs no configuration here, or the
  // profile's own ([control] url).
  if (command === "login" || command === "logout" || command === "whoami") {
    const given = values({ json: { type: "boolean" }, ...(command === "login" ? { "token-stdin": { type: "boolean" }, "setup-code-stdin": { type: "boolean" }, name: { type: "string" }, "no-open": { type: "boolean" } } : {}) })
    const v = given.values as { json?: boolean; "token-stdin"?: boolean; "setup-code-stdin"?: boolean; name?: string; "no-open"?: boolean }
    if (v["token-stdin"] && v["setup-code-stdin"]) throw fail("--token-stdin and --setup-code-stdin both read stdin: with the setup code, sign in at the issuer (leave --token-stdin out)")
    if (v.name !== undefined && !v["setup-code-stdin"]) throw fail("--name is what the first admin is called in sandboxes: it goes with --setup-code-stdin")
    if (given.positionals.length > 1) throw fail(`usage: ${prog} ${command} [URL]`)
    const client = await import("./control/client.ts")
    let url = given.positionals[0]
    if (!url) {
      const loaded = await resolveRoot(host)
      const profileName = parsed.profile ?? loaded.defaultProfile
      if (!profileName) throw fail(`no profile given and no default profile: \`${prog} ${command} URL\`, with the address of a control plane`)
      await loaded.preloadProfile?.(profileName)
      const control = loaded.profile(profileName).direct?.control
      if (!control) throw fail(`profile ${profileName} has no control plane ([control] url): it is used with its provider's own credentials, and there is nothing to sign in to. For another one: \`${prog} ${command} URL\``)
      url = control.url
    }
    url = client.controlUrl(url)
    if (command === "logout") {
      const signedOut = client.logout(url)
      say(signedOut ? `signed out of ${url} on this machine` : `this machine was not signed in to ${url}`)
      if (v.json) printJson({ url, signedOut })
      return 0
    }
    if (command === "login") {
      const { run } = await import("./core/host.ts")
      /** One line of it at a terminal (pasted, then Enter); all of stdin from a program. */
      const setupCode = async (): Promise<string> => {
        if (host || !process.stdin.isTTY) return (await readStdin()).trim()
        say("the setup code (from the control plane's log), then Enter:")
        const decoder = new TextDecoder()
        let given = ""
        for await (const chunk of Bun.stdin.stream()) {
          given += decoder.decode(chunk, { stream: true })
          if (given.includes("\n")) break
        }
        return given.split("\n")[0]!.trim()
      }
      const me = await client.login(url, {
        ...(v["token-stdin"] ? { token: await readStdin() } : {}),
        ...(v["setup-code-stdin"] ? { setup: { code: await setupCode(), ...(v.name !== undefined ? { name: v.name } : {}) } } : {}),
        say,
        // Opened for a person at a terminal; a program reads the address from stderr.
        ...(!v["no-open"] && process.stderr.isTTY && process.platform === "darwin" ? { open: (address: string) => void run("open", [address]) } : {}),
      })
      say(me.signedIn ? `signed in to ${url} as ${me.person}${me.email ? ` (${me.email})` : ""}${me.admin ? ", an admin" : ""}` : `${url} asks for no sign-in: it runs on this machine, as ${me.person}`)
      // Its profiles, as it hands them to this person: usable from here on, with no config of one's own.
      let profiles: ReadonlyArray<string> = []
      try {
        const handed = await client.fetchConfig(url)
        profiles = Object.keys(handed.profiles)
        if (profiles.length) say(`its profiles are yours to use from this machine: ${profiles.join(", ")} (\`${prog} profile ls\`)`)
      } catch (cause) {
        say(`its profiles were not handed over (${text(cause)}): use them with a config of your own that names it ([control] url)`)
      }
      if (v.json) printJson({ ...me, profiles })
      return 0
    }
    const me = await client.whoami(url)
    const kept = client.signedIn(url)
    if (v.json) printJson({ url, ...me, kept })
    else {
      console.log(me.signedIn ? `${me.person}${me.email ? `  (${me.email})` : ""}${me.admin ? "  admin" : ""}` : `${me.person}  (no sign-in: ${url} runs on this machine)`)
      if (kept?.expiresAt) console.log(`  this machine's sign-in ${kept.renews ? "renews itself; the token it has now ends" : "ends"} ${new Date(kept.expiresAt * 1000).toISOString()}`)
    }
    return 0
  }

  // Long-lived JSON-RPC bridge over stdio, used by SDKs (e.g. Python). Config loads lazily per request.
  if (command === "bridge") {
    const given = values({ stdio: { type: "boolean" } })
    if (given.positionals.length) throw fail(`usage: ${prog} bridge [--stdio]`)
    return await (await import("./bridge.ts")).runBridge()
  }

  let root: Root
  // One that can't be read ends the command here: never answered from the file alone.
  const here = await keptHere()
  if (host) {
    root = host.root
  } else {
    try {
      root = await resolveRoot(undefined, here)
      // A profile someone made on a control plane since this machine last asked it for its profiles.
      const asked = parsed.profile ?? (command === "profile" && ["show", "settings", "set", "unset", "history", "default", "rm", "rename"].includes(rest[0] ?? "") ? rest.slice(1).find((word) => !word.startsWith("-")) : undefined)
      if (!currentRequestContext()?.root && asked && !root.names.includes(asked) && !root.notOpen?.[asked] && !served()) {
        const { signedInUrls } = await import("./control/client.ts")
        if (signedInUrls().length) root = await loadRoot(process.cwd(), { ...here, freshHanded: true })
      }
    } catch (cause) {
      // A command that is not sbx's own may be a plugin's, which only a configuration has. One that
      // is neither is said to be unknown, not that the configuration is missing.
      const own = [...new Set(COMMANDS.map((c) => c.name.split(" ")[0]!))]
      if (!own.includes(command)) {
        process.stderr.write(`${prog}: unknown command "${command}".${meantCommand(command, own)} \`${prog} commands\` lists every command (a profile's plugins add more, and the configuration they come from did not load: ${text(cause).split("\n")[0]})\n`)
        return 2
      }
      throw cause
    }
    if (root.untrusted && command !== "ls" && !(command === "profile" && rest[0] === "ls")) {
      const changed = trustOf(root.untrusted) === "changed"
      throw fail(
        `this repo has a sandbox config, ${root.untrusted.file}, that ${changed ? "changed since you trusted it" : "this machine has not been told to trust"}. ` +
          `It decides what runs in your sandboxes, with your profile's credentials${root.untrusted.kind === "ts" ? ", and it is code that runs on this machine" : ""}. ` +
          `Read it, then \`${prog} trust\`: that is for the person whose machine this is to decide, and no sandbox is made for this repo before it.`,
      )
    }
  }
  const store = host?.store ?? currentRequestContext()?.store ?? new Store()
  const reportOf = sandboxReportOf(root)
  const runEngine = <A>(pName: string, use: (e: Engine) => Effect.Effect<A, SbxError>, on?: string): Promise<A> =>
    host ? host.runWithEngine(pName, use, on) : execute(withEngine(root, store, pName, use, on))
  const runProvider = <A>(pName: string, use: (p: SandboxProviderShape) => Effect.Effect<A, SbxError>, on?: string): Promise<A> =>
    host
      ? host.runWithProvider(pName, use, on)
      : execute(
          Effect.gen(function* () {
            const provider = yield* SandboxProvider
            return yield* use(provider)
          }).pipe(Effect.provide(onProvider(root.profile(pName), on).provider.layer)),
        )

  const sharedProfiles = () =>
    root.names.filter((profileName) => {
      try {
        return root.profile(profileName).shared
      } catch {
        return false
      }
    })
  /** The profiles whose sandboxes could not be read just now, and why: what is shown of them is what this machine last saw. */
  const unread: Array<{ profile: string; why: string }> = []
  const forEachProfile = (names: Iterable<string>, use: (engine: Engine) => Effect.Effect<unknown, SbxError>) =>
    Promise.all(
      [...names].map((profileName) =>
        runEngine(profileName, use).catch((e) => {
          unread.push({ profile: profileName, why: text(e) })
          say(`warning: ${profileName}: ${text(e)}`)
        }),
      ),
    )

  /** For the shared profiles this machine knows: read what teammates did since. */
  const syncShared = () => forEachProfile(sharedProfiles(), (engine) => engine.sync)

  /**
   * Also record the sandboxes that went to sleep by themselves, in every profile with one awake.
   * A profile's own provider first, which also reads what teammates did; then each other provider
   * of it that a sandbox is awake on.
   */
  const checkAll = async () => {
    const awake = () => store.all().filter((sandbox) => sandbox.status === "awake")
    await forEachProfile(new Set([...sharedProfiles(), ...awake().map((sandbox) => sandbox.profile)]), (engine) => engine.check)
    const others = new Map<string, readonly [profile: string, provider: string]>()
    for (const sandbox of awake()) {
      const made = madeOn(root, store, sandbox.name)
      if (made && made !== root.profile(sandbox.profile).provider.name) others.set(`${sandbox.profile} ${made}`, [sandbox.profile, made])
    }
    await Promise.all([...others.values()].map(([profileName, made]) => runEngine(profileName, (engine) => engine.check, made).catch((e) => say(`warning: ${profileName} on ${made}: ${text(e)}`))))
  }

  /** The same for one profile: what a control plane looks at for whoever asks about it. */
  const checkProfile = async (profileName: string) => {
    await runEngine(profileName, (engine) => engine.check).catch((e) => say(`warning: ${profileName}: ${text(e)}`))
    const own = root.profile(profileName).provider.name
    const others = new Set(store.all().filter((sandbox) => sandbox.profile === profileName && sandbox.status === "awake").map((sandbox) => madeOn(root, store, sandbox.name)).filter((made): made is string => !!made && made !== own))
    await Promise.all([...others].map((made) => runEngine(profileName, (engine) => engine.check, made).catch((e) => say(`warning: ${profileName} on ${made}: ${text(e)}`))))
  }

  switch (command) {
    case "serve": {
      const v = values({
        host: { type: "string" },
        port: { type: "string" },
        "telemetry-db": { type: "string" },
        "sessions-db": { type: "string" },
        "board-dir": { type: "string" },
        dashboard: { type: "boolean" },
        "tracking-table": { type: "string" },
      }).values
      const port = Number(v.port ?? 8321)
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw fail(`--port is a port number, not ${JSON.stringify(v.port)}`)
      const { serve } = await import("./control/server.ts")
      // Once its settings are kept in its database, it starts from them, not from its file alone.
      const { servedFileGate, DatabaseUnreadable } = await import("./control/file-gate.ts")
      // Until its database can be read it stays up, answering that, and tries again: it never
      // serves from its file alone, and never takes a failed read for "nothing kept".
      let waiting: ReturnType<typeof Bun.serve> | undefined
      let told = ""
      for (let delay = 2_000; ; delay = Math.min(delay * 2, 60_000)) {
        try {
          root = (await servedFileGate(root, say)) ?? root
          break
        } catch (cause) {
          if (!(cause instanceof DatabaseUnreadable)) throw cause
          told = cause.told
          say(`${cause.message}; trying again in ${Math.round(delay / 1000)}s`)
          waiting ??= Bun.serve({ hostname: v.host ?? "127.0.0.1", port, fetch: () => Response.json({ error: `the control plane is starting: ${told}` }, { status: 503, headers: { "retry-after": "10" } }) })
          await new Promise((ready) => setTimeout(ready, delay))
        }
      }
      waiting?.stop(true)
      // One that takes longer goes on by itself, and is no reason to serve nobody (control/server.ts, take).
      const loading = new Set(root.names)
      const { within } = await import("./core/within.ts")
      await within(PLUGINS_AT_START_MS, "not loaded", () => Promise.all([root.preloadDefaults?.(), ...root.names.map((n) => Promise.resolve(root.preloadProfile?.(n)).finally(() => loading.delete(n)))])).catch(() => {
        say(`the external plugins of ${[...loading].join(", ") || "[defaults]"} are not loaded after ${PLUGINS_AT_START_MS / 1000}s: starting without, and each profile follows once its plugins are there`)
      })
      try {
        serve({
          root,
          host: v.host ?? "127.0.0.1",
          port,
          say,
          ...(v["telemetry-db"] ? { telemetryDb: v["telemetry-db"] } : {}),
          ...(v["sessions-db"] ? { sessionsDb: v["sessions-db"] } : {}),
          ...(v["board-dir"] ? { boardDir: v["board-dir"] } : {}),
          ...(v.dashboard ? { dashboard: true } : {}),
          ...(v["tracking-table"] ? { trackingTable: v["tracking-table"] } : {}),
        })
      } catch (cause) {
        throw fail(text(cause))
      }
      await new Promise(() => {})
      return 0
    }
    case "doorman": {
      const v = values({ port: { type: "string" } }).values
      await Promise.all(root.names.map((n) => root.preloadProfile?.(n)))
      const { doorman } = await import("./core/doorman.ts")
      const profileOf = async (name: string) => {
        // One this machine never saw may be a teammate's: read the registries, then look again.
        if (!store.get(name)) await syncShared()
        const sandbox = store.get(name)
        if (!sandbox) throw fail(`no sandbox named ${name}`)
        return sandbox.profile
      }
      const handle = doorman({
        urls: async (name) => execute(withEngine(root, store, await profileOf(name), (e) => e.urls(name), madeOn(root, store, name))),
        // Never touches this machine's apps: it runs unattended.
        wake: async (name) => execute(withEngine(root, store, await profileOf(name), (e) => e.up(name, { open: false }), madeOn(root, store, name))),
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
      const v = values({ tag: { type: "string", multiple: true }, local: { type: "boolean" }, ephemeral: { type: "boolean" }, all: { type: "boolean" }, json: { type: "boolean" } }).values
      // --tag KEY: it has that tag. --tag KEY=VALUE: and as that value. Several: all of them.
      let wanted: Array<readonly [string, string | undefined]> = []
      try {
        wanted = (v.tag ?? []).map((one) => (one.includes("=") ? parseTag(one) : [tagKey(one), undefined]))
      } catch (cause) {
        throw fail(text(cause))
      }
      const has = (sandbox: Sandbox) => {
        const { tags } = sandboxReport(sandbox)
        return wanted.every(([key, value]) => Object.hasOwn(tags, key) && (value === undefined || tags[key] === value))
      }
      // For someone signed in to a control plane: the profile they asked about, and no other of this machine's.
      const only = served() ? (parsed.profile ?? root.defaultProfile) : undefined
      const visibilityOf = (prof: string): "profile" | "owner" | undefined => {
        try {
          return root.profile(prof).settings.visibility
        } catch {
          return undefined
        }
      }
      const shown = (sandbox: Sandbox) => {
        const isEph = sandbox.plugins.core?.ephemeral === true
        if (!v.all && (v.ephemeral ? !isEph : isEph)) return false
        return (
          has(sandbox) &&
          (only === undefined || sandbox.profile === only) &&
          sandboxVisibleToCurrentCaller(visibilityOf(sandbox.profile), sandbox.owner) &&
          // A delegator's caller lists only the sandboxes made for its delegation.
          ((d) => !d || sameDelegation(d, sandbox.plugins.core?.delegation))(delegationOfContext(currentSandboxRequestContext()))
        )
      }
      const needed = new Set<string>(only !== undefined ? [only] : store.all().map((s) => s.profile))
      if (!v.local && only === undefined) {
        for (const n of root.names) {
          if (root.handed?.[n]) {
            needed.add(n)
            continue
          }
          try {
            const d = root.describe?.(n)
            if (!d || d.shared) needed.add(n)
          } catch {
            needed.add(n)
          }
        }
      }
      await Promise.all([...needed].map((n) => root.preloadProfile?.(n)))
      if (!v.local) await (only === undefined ? checkAll() : checkProfile(only))
      if (v.json) {
        // A profile that could not be read is said in the document too: its sandboxes here are
        // only what this machine last saw, which may be none.
        printJson({ sandboxes: store.all().filter(shown).map(reportOf), ...(unread.length ? { unread } : {}) })
        return 0
      }
      if (root.untrusted) say(`note: this repo's sandbox config (${root.untrusted.file}) is not trusted on this machine; \`${prog} trust\` to use it`)
      const all = store.all().filter(shown)
      const wide = Math.max(18, ...all.map((sandbox) => sandbox.name.length))
      // Which provider each is on, once a profile here has more than one to be on.
      const several = root.names.some((profileName) => {
        try {
          return providersOf(root.profile(profileName)).length > 1
        } catch {
          return false
        }
      })
      const on = (text: string) => (several ? ` ${text.padEnd(8)}` : "")
      const repoOf = (sandbox: (typeof all)[number]) => `${sandbox.repo ?? "-"}${sandbox.kind === "preview" ? `  (preview of ${sandbox.branch})` : ""}`
      // Their tags (`sbx tag`), once one of them has any.
      const tagged = all.some((sandbox) => Object.keys(sandboxReport(sandbox).tags).length > 0)
      const repoWide = Math.max(4, ...all.map((sandbox) => repoOf(sandbox).length))
      const tags = (repo: string, text: string) => (tagged ? `${repo.padEnd(repoWide)}  ${text}`.trimEnd() : repo)
      const profileWide = Math.max(12, ...all.map((sandbox) => sandbox.profile.length))
      console.log(`${"NAME".padEnd(wide)} ${"PROFILE".padEnd(profileWide)}${on("ON")} ${"STATUS".padEnd(8)} ${"SINCE".padEnd(12)} ${"BY".padEnd(10)} ${tags("REPO", "TAGS")}`)
      for (const sandbox of all) {
        const when = sandbox.status === "awake" ? sandbox.wokeAt : (sandbox.sleptAt ?? sandbox.createdAt)
        const report = sandboxReport(sandbox)
        console.log(`${sandbox.name.padEnd(wide)} ${sandbox.profile.padEnd(profileWide)}${on(report.provider ?? "-")} ${sandbox.status.padEnd(8)} ${since(when).padEnd(12)} ${(sandbox.owner || "-").padEnd(10)} ${tags(repoOf(sandbox), tagsLine(report.tags))}`)
      }
      return 0
    }

    case "profile": {
      const [action] = rest
      // --json goes anywhere after the action. A value that starts with a dash goes after `--`.
      const given = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" }, team: { type: "boolean" } }, allowPositionals: true, strict: true })
      // `profile settings -p NAME`, `profile set -p NAME KEY VALUE`: the name, given as every other
      // command takes it. `profile settings` alone: the default profile's.
      const takes = { settings: 1, history: 1, set: 3, unset: 2 }[action ?? ""]
      if (takes !== undefined && given.positionals.length === takes - 1) {
        const meantBy = parsed.profile ?? (action === "settings" ? root.defaultProfile : undefined)
        if (meantBy) {
          given.positionals.unshift(meantBy)
          rest.splice(1, 0, meantBy)
        }
      }
      // `repo.app.panes '[...]'`: the setting is the repo's table, `repo.app`, with its panes in it.
      if (action === "set" && given.positionals.length === 3 && /^repo\..+\.panes$/.test(given.positionals[1]!)) {
        const [, setting = "", panes = ""] = given.positionals
        const now = [setting.slice(0, -".panes".length), `{ panes = ${givenLiteral(panes)} }`]
        rest.splice(rest.indexOf(setting), 1, now[0]!)
        rest.splice(rest.lastIndexOf(panes), 1, now[1]!)
        given.positionals.splice(1, 2, ...now)
      }
      // Taken out by the same name: panes are all that a repo's table holds.
      if (action === "unset" && given.positionals.length === 2 && /^repo\..+\.panes$/.test(given.positionals[1]!)) {
        const setting = given.positionals[1]!
        rest[rest.indexOf(setting)] = given.positionals[1] = setting.slice(0, -".panes".length)
      }
      const [name, asWritten, value] = given.positionals
      const json = given.values.json ?? false
      // Only `set` and `unset` change a setting for everyone; anything else refuses --team, as it would any option it doesn't have.
      if (given.values.team && action !== "set" && action !== "unset") {
        say(`profile ${action ?? ""} has no option --team (only \`profile set\` and \`profile unset\` do)`)
        return 2
      }
      // A profile a control plane handed this machine: its settings, and this person's own, are
      // the control plane's to show and keep.
      const handedBy = name ? (root.handed?.[name] ?? root.notOpen?.[name]?.url) : undefined
      if (handedBy && (action === "settings" || action === "set" || action === "unset" || action === "history" || action === "rm" || action === "rename")) {
        const { fetchConfig, runRemote } = await import("./control/client.ts")
        const exit = await runRemote(
          handedBy,
          { profile: name, argv: ["profile", ...rest] },
          { stdout: (chunk) => void process.stdout.write(chunk), stderr: (chunk) => void process.stderr.write(chunk) },
        )
        // What it hands over has the change in: this machine uses it from the next command on.
        if (exit === 0 && (action === "set" || action === "unset" || action === "rm" || action === "rename")) await fetchConfig(handedBy).catch((cause) => say(`warning: ${text(cause)}`))
        // Renamed there: this machine's own mentions of it (the default, its own settings) follow.
        if (exit === 0 && action === "rename" && asWritten) {
          const user = await loadUser().catch(() => null)
          if (user?.path.endsWith(".toml") && existsSync(user.path)) {
            const before = readFileSync(user.path, "utf8")
            let after = before
            try {
              after = withRenamedProfile(before, name!, asWritten)
            } catch (cause) {
              say(`warning: ${user.path} was left as it was: ${text(cause)}`)
            }
            if (after !== before) {
              const copy = keepCopy(user.path, before)
              writeFileSync(user.path, after, { mode: 0o600 })
              say(`${user.path} now says ${asWritten} where it said ${name} (the old file is ${copy})`)
            }
          }
        }
        return exit
      }
      // On a control plane: one that is not open to who asks is there for an admin, who says whom it is
      // open to; anyone else is told what they'd be told of one that does not exist.
      if (name && action !== "add" && closedTo(root, name) && !servedAdmin()) throw fail(`no profile called ${name} (see \`${prog} profile ls\`)`)
      if (action === "ls") {
        const names = root.names.filter((n) => servedAdmin() || !closedTo(root, n))
        await Promise.all(names.map((n) => root.preloadProfile?.(n)))
        const counts = new Map<string, number>()
        for (const sandbox of store.all()) counts.set(sandbox.profile, (counts.get(sandbox.profile) ?? 0) + 1)
        // Read from this machine's copy, with nothing asked of anyone. A shared profile's sandboxes
        // (a control plane's, a state provider's) are in it once this machine has read them (`ls`,
        // `up`, ...): before that, none here says nothing of how many there are. null: not known.
        const unread = (profileName: string) => {
          if (counts.has(profileName) || store.syncedAt(profileName) !== null) return false
          try {
            return root.profile(profileName).shared
          } catch {
            return false
          }
        }
        const countOf = (profileName: string): number | null => (unread(profileName) ? null : (counts.get(profileName) ?? 0))
        const notRead = names.filter(unread)
        /** On a control plane: the names a profile is open to, where it is not to everyone. */
        const openTo = (profileName: string) => {
          const only = served() ? accessOf(root, profileName) : undefined
          return only ? { access: only, open: !closedTo(root, profileName) } : {}
        }
        if (json) {
          const listed = profilesOf(root, names)
          printJson({
            defaultProfile: names.includes(listed.defaultProfile) || !served() ? listed.defaultProfile || null : (names.find((n) => !closedTo(root, n)) ?? null),
            // Without the on/off settings the TUI lists: `profile settings NAME --json` has every setting.
            profiles: listed.profiles.map(({ switches: _, ...p }: ProfileInfo & { switches?: unknown }) => ({ ...p, sandboxes: countOf(p.name), ...openTo(p.name) })),
            ...(root.notOpen ? { notOpen: Object.entries(root.notOpen).map(([one, { url, open }]) => ({ name: one, open, control: url })) } : {}),
            ...(root.untrusted ? { untrusted: root.untrusted.file } : {}),
          })
          return 0
        }
        // Where a profile's sandboxes run: its own provider, and the names of the others one can be made on.
        const where = (profileName: string) => {
          try {
            const [own, ...more] = providersOf(root.profile(profileName))
            return `${own!.description}${more.length ? ` (or ${more.map((other) => other.name).join(", ")})` : ""}`
          } catch {
            return ""
          }
        }
        const wide = Math.max(28, ...names.map((profileName) => where(profileName).length))
        const nameWide = Math.max(13, ...names.map((profileName) => profileName.length))
        console.log(`${"PROFILE".padEnd(nameWide + 1)} ${"PROVIDER".padEnd(wide)} ${"SANDBOXES".padEnd(11)} PLUGINS`)
        const fromRepos: string[] = []
        for (const profileName of names) {
          const mark = profileName === root.defaultProfile ? "*" : " "
          try {
            const p = root.profile(profileName)
            console.log(`${mark}${profileName.padEnd(nameWide)} ${where(profileName).padEnd(wide)} ${String(countOf(profileName) ?? "-").padEnd(11)} ${p.plugins.map((x) => x.id).join(", ")}`)
            if (p.repo) fromRepos.push(`  ${profileName}: from ${p.source}${p.base === p.name ? "" : `, built on ${p.base}`}${p.shared ? ", shared" : ""}`)
          } catch (e) {
            console.log(`${mark}${profileName.padEnd(nameWide)} ${text(e)}`)
          }
        }
        console.log(`\n* default profile${root.repo ? " (in this repo)" : ""}`)
        if (notRead.length) console.log(`- not read on this machine yet: \`${prog} ls\` reads them`)
        if (fromRepos.length) console.log(fromRepos.join("\n"))
        const others: Array<readonly [string, ReadonlyArray<string>]> = [
          ...names.flatMap((one) => ((only) => (only ? [[one, only] as const] : []))(closedTo(root, one))),
          ...Object.entries(root.notOpen ?? {}).map(([one, { open }]) => [one, open] as const),
        ]
        for (const [one, open] of others) console.log(`${one} is not open to you, only to ${open.join(", ")}: as an admin you may change that (access.people)`)
        if (root.untrusted) console.log(`\nthis repo's sandbox config (${root.untrusted.file}) is not trusted on this machine; \`${prog} trust\` to use it`)
        return 0
      }
      if (action === "show" && (name ?? parsed.profile)) {
        const target = (name ?? parsed.profile)!
        await root.preloadProfile?.(target)
        const p = root.profile(target)
        console.log(
          JSON.stringify(
            {
              profile: p.name, source: p.source, ...(p.base === p.name ? {} : { builtOn: p.base }), shared: p.shared, ...(p.state ? { state: p.state.description } : {}), dir: p.dir,
              provider: p.provider.description, ...(p.provider.credentials ? { credentials: p.provider.credentials } : {}),
              ...(providersOf(p).length > 1 ? { providers: providersOf(p).map((one) => ({ name: one.name, description: one.description })) } : {}), plugins: p.plugins.map((x) => `${x.id} (${x.kind})`), settings: p.settings,
              ...(p.locked?.length ? { locked: p.locked } : {}),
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
        if (json) {
          // `unknown`: written in a config, and not a setting: it is ignored (`sbx config check`).
          const about = (section: string, key: string) => {
            const line = section ? (ABOUT[`${section}.${key}`] ?? (section === "tags" ? ABOUT["tags.<key>"] : undefined)) : PROFILE_KEYS[key]
            return line ? { about: line } : isSetting(section, key) ? {} : { unknown: true }
          }
          // On a control plane, `scope`: where `profile set` would keep a change by the one who
          // asked ("yours", "profile"), or null when it is not theirs to change; and `admin`.
          const admin = servedAdmin()
          const madeThere = served() && (await import("./control/manage.ts")).isStoredSet(root, name)
          const locked = settings.locked ?? []
          const personAllowed = PERSON_ONLY.filter((k) => !isLocked(k, locked))
          const scope = (setting: string, changeable: boolean) => {
            if (!changeable) return null
            // A profile made on the control plane: a change by its maker or an admin is the profile's own.
            if (madeThere && !personAllowed.includes(setting)) return "profile"
            return personAllowed.includes(setting) ? "yours" : null
          }
          // `setting`: the name `profile set` takes, so that one can be found by it.
          const entry = (section: string, e: (typeof settings.sections)[number]["entries"][number]) => {
            const setting = section ? `${section}.${e.key}` : e.key
            return { setting, ...e, ...about(section, e.key), ...(served() ? { scope: scope(setting, e.changeable) } : {}) }
          }
          printJson({ profile: name, ...settings, ...(served() ? { admin } : {}), sections: settings.sections.map((s) => ({ ...s, entries: s.entries.map((e) => entry(s.name, e)) })), named: BEYOND_DEFAULTS.map((setting) => ({ setting, about: ABOUT[setting] })) })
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
            : here.kept
              ? "  kept by the control plane of this machine: an admin changes it through it, signed in (`sbx profile set`)\n"
            : servedAdmin()
              ? "  * yours to change: `sbx profile set NAME SECTION.KEY VALUE`. For one made there, by its maker or an admin, that changes it for everyone, save what is yours alone (--team: for everyone too)\n"
              : "  * yours to change: `sbx profile set NAME SECTION.KEY VALUE`\n",
        )
        for (const section of settings.sections) {
          console.log(section.name ? `[${section.name}]` : "(top level)")
          const wide = Math.max(...section.entries.map((e) => e.key.length + shown(e.value).length + 3), 20)
          for (const entry of section.entries) {
            const text = `${entry.key} = ${shown(entry.value)}`
            const note = !isSetting(section.name, entry.key) ? "  (not a setting sbx knows: ignored)" : entry.locked ? "  (locked)" : ""
            console.log(`  ${entry.changeable ? "*" : " "} ${text.padEnd(wide)}  ${entry.from}${note}`)
          }
        }
        // Settings with a name of your own in them, which no list of what is set can show.
        console.log("\nalso settings, by a name you give:")
        for (const setting of BEYOND_DEFAULTS) console.log(`  ${setting}: ${ABOUT[setting]}`)
        if (settings.ignored.length) {
          const why = !settings.locked?.length
            ? "a shared profile's sandboxes are everyone's; the repo decides"
            : settings.shared
              ? "a shared profile's sandboxes are everyone's, or locked in the config"
              : `locked in ${settings.repo ? "the repo's" : "this"} config`
          console.log(`\nyours, ignored here (${why}): ${settings.ignored.join(", ")}`)
        }
        return 0
      }
      if (action === "history" && name) {
        if (!root.names.includes(name)) throw fail(`no profile called ${name} (see \`${prog} profile ls\`)`)
        await root.preloadProfile?.(name)
        const state = root.profile(name).state
        if (!state) throw fail(`${name} keeps nothing for its team (it has no [state]): it has no team settings, and no history of them`)
        const changes = await readTeamLog(state, name)
        if (json) {
          printJson({ profile: name, changes })
          return 0
        }
        if (!changes.length) {
          console.log(`${name} has not been changed on its control plane`)
          return 0
        }
        const shown = (value: unknown) => (value === null || value === undefined ? "(unset)" : JSON.stringify(value))
        for (const change of changes) console.log(`${change.at}  ${change.person.padEnd(12)} ${change.setting} ${shown(change.before)} -> ${shown(change.after)}`)
        return 0
      }
      if ((action === "set" || action === "unset") && name) {
        // Any name that could stand in the file, for `unset`; `set` is held to the settings below.
        const isTagArg = (s: string) => s.startsWith("tags.") && s.length > 5 && !/[\s=]/.test(s) && !/\p{Cc}/u.test(s)
        if (!asWritten || (!/^[\w-]+(\.[\w.-]+)?$/.test(asWritten) && !isTagArg(asWritten)) || (action === "set" && value === undefined)) {
          throw fail(`usage: ${prog} profile set NAME SECTION.KEY VALUE | ${prog} profile unset NAME SECTION.KEY`)
        }
        // A setting given by a name it had before is written under today's.
        const key = todaysName(asWritten)
        if (key !== asWritten) say(`${asWritten} is ${key} now`)
        if (!root.names.includes(name)) throw fail(`no profile called ${name} (see \`${prog} profile ls\`)`)
        const settings = root.describe?.(name)
        if (!settings) throw fail(`${name} is defined in code: change it there`)
        // A name sbx does not know would be written and then ignored: a typo that does nothing.
        // Taking one out is how such a typo is mended, so `unset` takes any name.
        // A repo's own table is named after the repo: `repo.app '{ panes = [...] }'`.
        // An external plugin is named after the plugin: `plugins.dotfiles '{ source = "..." }'`.
        const repoTable = /^repo\.[\w.-]+$/.test(key)
        const pluginTable = /^plugins\.[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(key)
        const tagSetting = key.startsWith("tags.")
        if (action === "set" && tagSetting) {
          const err = configTagKeyProblem(key.slice("tags.".length))
          if (err) throw fail(err)
        }
        if (action === "set" && !SETTABLE.includes(key) && !repoTable && !pluginTable && !tagSetting) {
          const nested = /^(preview\.repo|mcp\.servers)\./.test(key)
            ? ` ${key.split(".").slice(0, 2).join(".")} is a table of tables: write [profiles.${name}.${key.split(".").slice(0, 3).join(".")}] in the file itself${key.startsWith("mcp.servers.") ? `, or set the whole table: ${prog} profile set ${name} mcp.servers '{ ${key.split(".")[2]} = { url = "https://..." } }'` : ""}.`
            : ""
          throw fail(`there is no setting ${key}.${nested || meantSetting(key, SETTABLE)} \`${prog} profile settings ${name}\` lists them`)
        }
        // Only for `set`: `unset` only ever takes something out of your own file.
        const locked = settings.locked ?? []
        if (action === "set" && settings.repo) {
          if (key === "locked") throw fail(`locked is ${name}'s repo config to say, not yours: change it in ${settings.source}`)
          if (isLocked(key, locked)) throw fail(`${key} is locked in ${name}'s config (${settings.source}): personal settings may not overwrite it`)
          if (settings.shared && !MACHINE_ONLY.includes(key)) {
            const allowed = MACHINE_ONLY.filter((k) => !isLocked(k, locked))
            throw fail(`${key} shapes ${name}'s sandboxes, which are everyone's: only the repo's config changes it.${allowed.length ? ` Yours to change: ${allowed.join(", ")}` : ""}`)
          }
        }
        // A TOML value as given (false, 16384, "x"), a list or a table given as JSON, else the text as a string.
        let literal: string | undefined
        if (action === "set") {
          literal = givenLiteral(value!)
          if (key === "locked") {
            const problems = lockedProblems((parse(`v = ${literal}`) as { v: unknown }).v, `profiles.${name}`)
            if (problems.length) throw fail(problems[0]!.message)
          }
          if (key.startsWith("plugin_policy.")) {
            const subKey = key.slice("plugin_policy.".length)
            const problems = pluginPolicyProblems({ [subKey]: (parse(`v = ${literal}`) as { v: unknown }).v }, `profiles.${name}`)
            if (problems.length) throw fail(problems[0]!.message)
          }
          if (key === "welcome.starter") {
            const hasPlugins = (settings.sections.find((s) => s.name === "plugins")?.entries.length ?? 0) > 0
            try {
              validateWelcomeStarter((parse(`v = ${literal}`) as { v: unknown }).v, undefined, hasPlugins)
            } catch (cause) {
              throw fail(text(cause))
            }
          }
          if (key === "welcome.script") {
            try {
              validateWelcomeScript((parse(`v = ${literal}`) as { v: unknown }).v)
            } catch (cause) {
              throw fail(text(cause))
            }
          }
          if (tagSetting) {
            const subKey = key.slice("tags.".length)
            const parsedVal = (parse(`v = ${literal}`) as { v: unknown }).v
            if (typeof parsedVal !== "string") {
              throw fail(`tag ${JSON.stringify(subKey)} value must be a string (quote numbers or booleans, e.g. ${JSON.stringify(JSON.stringify(String(parsedVal)))}), not ${JSON.stringify(parsedVal)}`)
            }
            const err = configTagValueProblem(subKey, parsedVal)
            if (err) throw fail(err)
          }
        }
        if (given.values.team && !served()) throw fail(`--team is for a profile used through its control plane, which keeps what everyone's settings are: ${name}'s are in ${settings.source}, \`${prog} profile set ${name} ${key} ...\` without --team changes that`)
        const admin = servedAdmin()
        const personAllowed = PERSON_ONLY.filter((k) => !isLocked(k, locked))
        if (served()) await root.preloadProfile?.(name)
        // Allow clearing a stale personal setting on a control plane even after it became locked.
        if (served() && action === "unset" && !given.values.team && !admin && !personAllowed.includes(key) && PERSON_ONLY.includes(key)) {
          const state = root.profile(name).state
          if (state) {
            const existing = await readPersonSettings(state, name, envOf("SBX_USER")!)
            const dot = key.indexOf(".")
            const [sec, sub] = dot < 0 ? ["", key] : [key.slice(0, dot), key.slice(dot + 1)]
            if (sec && existing[sec]?.[sub] !== undefined) {
              await writePersonSetting(state, name, envOf("SBX_USER")!, key, undefined)
              say(`${name}: ${key} unset (yours, kept by the control plane)`)
              if (json) printJson({ profile: name, setting: key, value: null, changed: true, kept: "control plane" })
              return 0
            }
          }
        }
        // On a control plane: a person's own setting is kept for them, and anything else is the
        // profile's, for everyone, changed by its maker or an admin (with --team, a person's own too).
        if (served() && !(personAllowed.includes(key) && !given.values.team)) {
          const manage = await import("./control/manage.ts")
          if (!manage.isStoredSet(root, name)) throw fail(`${name} is in the control plane's config file, not made on it: only that file changes ${key}`)
          return manage.setStoredServed(root, name, key, literal === undefined ? undefined : manage.valueOf(literal), json)
        }
        // On a control plane, for the person who asked: kept for them there, not in a file.
        if (served()) {
          const state = root.profile(name).state
          if (!state) throw fail(`${name} keeps nothing for its people (it has no [state]): your settings for it can't be kept here`)
          const person = servedUser()!
          const now = literal === undefined ? undefined : (parse(`v = ${literal}`) as { v: unknown }).v
          if (now !== undefined && !ownSecretValue(key, now, envOf("SBX_USER")!)) {
            throw fail(
              key === "opencode.providers"
                ? `each of your OpenCode providers names its secret, one of yours here: secret = "p.{person}.NAME" (keep it with \`${prog} secret set NAME\`, API_KEY=... on stdin)`
                : key === "mcp.servers"
                  ? `an MCP server of yours that has a secret names one of yours here: secret = "p.{person}.NAME" (keep it with \`${prog} secret set NAME\`), or has none`
                  : `${key} names a provider secret, which has to be one of yours here: "p.{person}.NAME" (keep it with \`${prog} secret set NAME\`)`,
            )
          }
          const changed = await writePersonSetting(state, name, person, key, now)
          say(changed ? (action === "set" ? `${name}: ${key} = ${literal} (yours, kept by the control plane)` : `${name}: ${key} unset (yours, kept by the control plane)`) : `${key} of ${name} was already ${action === "set" ? value : "unset"}`)
          if (json) printJson({ profile: name, setting: key, value: now ?? null, changed, kept: "control plane" })
          return 0
        }
        const user = await loadUser()
        if (user && !user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): change it there`)
        const path = user?.path ?? join(CONFIG_DIR, "config.toml")
        const before = existsSync(path) ? readFileSync(path, "utf8") : ""
        let after: string
        try {
          // The names it had before go from the file, so that the one written is the one that counts.
          after = withSetting(earlierNames(key).reduce((text, old) => withSetting(text, name, old, undefined), before), name, key, literal)
        } catch (cause) {
          // Say, a table of the same name written out further down the file.
          throw fail(`${key} can't be ${action === "set" ? "set" : "unset"} this way: ${path} would no longer be valid TOML (${text(cause).split("\n")[0]}). Change it in the file itself`)
        }
        // What it is now, as a value: for --json.
        const now = literal === undefined ? null : (parse(`v = ${literal}`) as { v: unknown }).v
        if (after === before) {
          say(`${key} of ${name} was already ${action === "set" ? value : "unset"}`)
          if (json) printJson({ profile: name, setting: key, value: now, changed: false, file: path })
          return 0
        }
        const resolves = async () => {
          try {
            const loaded = await loadRoot()
            await loaded.preloadProfile?.(name)
            loaded.profile(name)
            return undefined
          } catch (cause) {
            return text(cause).split("\n")[0]!
          }
        }
        const worked = action === "set" && (await resolves()) === undefined
        mkdirSync(dirname(path), { recursive: true })
        const copy = before ? keepCopy(path, before) : undefined
        writeFileSync(path, after, { mode: 0o600 })
        // A value of the wrong kind stops every command of the profile, so it is not kept. One that
        // did not resolve before is being mended: a step of that is kept, whatever is left to do.
        const broken = worked ? await resolves() : undefined
        if (broken !== undefined) {
          writeFileSync(path, before, { mode: 0o600 })
          throw fail(`${key} = ${literal} was not kept: with it ${broken}`)
        }
        say(action === "set" ? `${name}: ${key} = ${literal} (in ${path})` : `${name}: ${key} unset (in ${path})`)
        if (json) printJson({ profile: name, setting: key, value: now, changed: true, file: path, ...(copy ? { copy } : {}) })
        return 0
      }
      if (action === "default" && name) {
        if (!root.names.includes(name)) throw fail(`no profile called ${name} (see \`${prog} profile ls\`)`)
        const user = await loadUser()
        if (user && !user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): set its default there`)
        const path = user?.path ?? join(CONFIG_DIR, "config.toml")
        const before = existsSync(path) ? readFileSync(path, "utf8") : ""
        const after = withDefault(before, name)
        const changed = after !== before
        let copy: string | undefined
        if (changed) {
          mkdirSync(dirname(path), { recursive: true })
          copy = before ? keepCopy(path, before) : undefined
          writeFileSync(path, after, { mode: 0o600 })
        }
        say(changed ? `${name} is the default profile (in ${path})` : `${name} was the default profile already`)
        if (json) printJson({ defaultProfile: name, changed, file: path, ...(copy ? { copy } : {}) })
        return 0
      }
      if (action === "rename") {
        const to = asWritten
        if (!name || !to || value !== undefined) throw fail(`usage: ${prog} profile rename NAME NEW_NAME [--json]`)
        if (!PROFILE_RE.test(to)) throw fail(`"${to}" is not a profile name: ${PROFILE_NAME_RULE}`)
        if (to === name) throw fail(`${name} is called that already`)
        await root.preloadProfile?.(name)
        const sandboxesOf = (profileName: string) => store.all().filter((sandbox) => sandbox.profile === profileName).map((sandbox) => sandbox.name)
        // On a control plane: one made there.
        if (served()) {
          const manage = await import("./control/manage.ts")
          return manage.renameServed(
            root,
            name,
            to,
            async () => {
              await checkProfile(name)
              return sandboxesOf(name)
            },
            json,
          )
        }
        let fromRepo: string | undefined
        try {
          fromRepo = root.profile(name).repo
        } catch {
          // A profile of yours that doesn't resolve can still be renamed.
        }
        if (fromRepo) throw fail(`${name} is the profile of the repo at ${fromRepo}, not one of yours: its name is the repo's (.sbxctl/config.toml)`)
        const user = await loadUser()
        if (!user?.names.includes(name)) throw fail(`no profile of yours is called ${name} (see \`${prog} profile ls\`)`)
        if (!user.path.endsWith(".toml")) throw fail(`${name} is in ${user.path}, which is code: rename it there`)
        if (root.names.includes(to)) throw fail(`there is a profile called ${to} already: choose another name (\`${prog} profile ls\`)`)
        // A shared profile: what teammates made since this machine last looked counts too.
        let shared = false
        try {
          shared = root.profile(name).shared
        } catch {
          // One that doesn't resolve has no store to read.
        }
        if (shared) {
          await execute(withEngine(root, store, name, (engine) => engine.pull)).catch((cause) => {
            throw fail(`${name} is shared, and its sandboxes could not be read just now (${text(cause)}), so whether it has any is not known: try again when they can be`)
          })
        }
        let after: string
        try {
          after = withRenamedProfile(readFileSync(user.path, "utf8"), name, to)
        } catch (cause) {
          throw fail(text(cause))
        }
        const left = sandboxesOf(name)
        if (left.length) {
          throw fail(`${name} still has sandboxes: ${left.join(", ")}. A sandbox keeps the name of the profile it was made with, so remove them first (\`${prog} rm ${left.join(" ")}\`), or keep the name`)
        }
        const pins = renamePins(root.describe?.(name), name)
        const before = readFileSync(user.path, "utf8")
        for (const pin of pins) after = withSetting(after, to, pin.setting, JSON.stringify(pin.value))
        const copy = keepCopy(user.path, before)
        writeFileSync(user.path, after, { mode: 0o600 })
        const moved = moveProfileFiles(name, to, profileDir)
        const repos = rebaseRepos(name, to)
        const wasDefault = root.defaultProfile === name
        say(`renamed profile ${name} to ${to} in ${user.path} (the old file is ${copy})${wasDefault ? `; ${to} is the default profile` : ""}`)
        for (const pin of pins) say(`kept: ${pin.setting} = ${JSON.stringify(pin.value)}, ${pin.why}, made under the old name`)
        for (const path of moved) say(`moved to ${path}`)
        for (const repo of repos) say(`the repo at ${repo} builds on ${to} on this machine now (its own config still says ${name})`)
        say(`kept under the old name ${name}: sessions and history recorded under it, and what it set up with its provider or cloud accounts (secrets, roles)`)
        if (json) printJson({ renamed: name, to, file: user.path, copy, defaultProfile: wasDefault ? to : root.defaultProfile || null, pinned: Object.fromEntries(pins.map((p) => [p.setting, p.value])), moved, repos })
        return 0
      }
      if (action === "rm" && name) {
        await root.preloadProfile?.(name)
        // On a control plane: one made there.
        if (served()) {
          const manage = await import("./control/manage.ts")
          return manage.rmServed(
            root,
            name,
            async () => {
              await checkProfile(name)
              return store.all().filter((sandbox) => sandbox.profile === name).map((sandbox) => sandbox.name)
            },
            json,
          )
        }
        let fromRepo: string | undefined
        try {
          fromRepo = root.profile(name).repo
        } catch {
          // A profile of yours that doesn't resolve can still be removed.
        }
        if (fromRepo) throw fail(`${name} is the profile of the repo at ${fromRepo}, not one of yours: \`${prog} trust --revoke\` there stops using it on this machine`)
        const user = await loadUser()
        if (!user?.names.includes(name)) throw fail(`no profile of yours is called ${name} (see \`${prog} profile ls\`)`)
        if (!user.path.endsWith(".toml")) throw fail(`${name} is in ${user.path}, which is code: remove it there`)
        const left = store.all().filter((sandbox) => sandbox.profile === name)
        if (left.length) {
          throw fail(`${name} still has sandboxes: ${left.map((s) => s.name).join(", ")}. Remove them first (\`${prog} rm ${left.map((s) => s.name).join(" ")}\`), or they'd be left with no profile to wake or remove them with`)
        }
        const before = readFileSync(user.path, "utf8")
        const after = withoutProfile(before, name)
        const backup = keepCopy(user.path, before)
        writeFileSync(user.path, after, { mode: 0o600 })
        say(`removed profile ${name} from ${user.path} (the old file is ${backup})`)
        const dir = profileDir(name)
        if (existsSync(dir)) {
          rmSync(dir, { recursive: true, force: true })
          say(`removed ${dir}`)
        }
        say("not touched: anything it set up with its provider or cloud accounts (secrets, roles, tailnet tags), which other profiles may share")
        if (json) printJson({ removed: name, file: user.path, copy: backup })
        return 0
      }
      throw fail(`usage: ${prog} profile ls | add NAME | show NAME | settings NAME | set NAME SECTION.KEY VALUE [--team] | unset NAME SECTION.KEY [--team] | history NAME | default NAME | rename NAME NEW_NAME | rm NAME`)
    }

    case "plugin": {
      const [action, ...subRest] = rest
      if (action === "ls") {
        const given = parseArgs({ args: subRest, options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
        if (given.positionals.length) throw fail(`usage: ${prog} plugin ls [--json]`)
        const json = given.values.json
        const profileName = parsed.profile ?? root.defaultProfile
        if (!profileName) throw fail("no profile given and no default profile in the configuration (see `sbx profile ls`)")
        if (!root.names.includes(profileName)) throw fail(`unknown profile "${profileName}" (see \`${prog} profile ls\`)`)
        const handedBy = root.handed?.[profileName]
        const rawControlUrl = handedBy ?? (!controlOff()
          ? (root.toml
              ? (root.toml.profiles?.[profileName]?.control?.url ?? root.toml.defaults?.control?.url)
              : (() => {
                  try {
                    return root.profile(profileName).control?.url
                  } catch {
                    return undefined
                  }
                })())
          : undefined)
        const controlUrl = typeof rawControlUrl === "string" && rawControlUrl.trim() ? rawControlUrl.trim() : undefined
        if (!served() && controlUrl) {
          const { runRemote } = await import("./control/client.ts")
          return await runRemote(
            controlUrl,
            { profile: profileName, argv: ["plugin", "ls", ...(json ? ["--json"] : [])] },
            { stdout: (chunk) => void process.stdout.write(chunk), stderr: (chunk) => void process.stderr.write(chunk) },
          )
        }
        const entries = root.externalPlugins?.(profileName) ?? []
        const policy = root.pluginPolicy?.(profileName) ?? DEFAULT_PLUGIN_POLICY

        const items: Array<Record<string, unknown>> = []
        for (const { name, raw, from, baseDir } of entries) {
          let spec: ExternalPluginSpec | null = null
          let parseError: string | undefined
          try {
            spec = parseExternalPluginEntry(name, raw, (m) => {
              throw new Error(m)
            })
          } catch (cause) {
            parseError = text(cause)
          }
          if (parseError) {
            items.push({ name, source: "", sourceKind: "unknown", enabled: policy.enabled, from, pluginId: null, kind: null, error: parseError })
            continue
          }
          if (!spec) {
            const rawSource = typeof raw === "object" && raw !== null && typeof (raw as Record<string, unknown>).source === "string" ? ((raw as Record<string, unknown>).source as string) : ""
            let sourceKind = "unknown"
            if (rawSource) {
              try {
                sourceKind = parsePluginSource(rawSource, baseDir).kind
              } catch {}
            }
            items.push({ name, source: rawSource, sourceKind, enabled: false, from, pluginId: null, kind: null })
            continue
          }
          let parsedSource: ReturnType<typeof parsePluginSource>
          try {
            parsedSource = parsePluginSource(spec.source, baseDir, spec.path)
          } catch (cause) {
            items.push({ name, source: spec.source, sourceKind: "unknown", enabled: policy.enabled, from, pluginId: null, kind: null, error: text(cause) })
            continue
          }
          if (!policy.enabled) {
            items.push({
              name,
              source: spec.source,
              sourceKind: parsedSource.kind,
              enabled: false,
              disabledByPolicy: true,
              from,
              pluginId: null,
              kind: null,
            })
            continue
          }
          const violation = pluginPolicyViolation(policy, name, spec, parsedSource)
          if (violation) {
            items.push({
              name,
              source: spec.source,
              sourceKind: parsedSource.kind,
              enabled: true,
              blockedByPolicy: true,
              from,
              pluginId: null,
              kind: null,
              error: violation,
            })
            continue
          }
          const cached = readCachedMeta(parsedSource)
          try {
            // `plugin ls` is read-only (`effect: "read"`): inspect local and already-cached remote
            // plugins without fetching from the network or running `bun install`.
            const meta = await preloadExternalPlugin(spec, baseDir, { name, policy, cachedOnly: true })
            if (!meta) {
              items.push({
                name,
                source: spec.source,
                sourceKind: parsedSource.kind,
                enabled: true,
                cached: false,
                from,
                pluginId: null,
                kind: null,
                ...(spec.path ? { path: spec.path } : {}),
                ...(spec.export ? { export: spec.export } : {}),
              })
              continue
            }
            const plugin = instantiatePreloadedPlugin(name, spec, baseDir, { policy })
            if (!plugin) throw new Error(`plugin ${name} (${spec.source}) could not be instantiated`)
            items.push({
              name,
              source: spec.source,
              sourceKind: parsedSource.kind,
              enabled: true,
              ...(meta.kind !== "local" ? { cached: true } : {}),
              from,
              pluginId: plugin.id,
              kind: plugin.kind,
              entry: meta.entry,
              ...(spec.path ? { path: spec.path } : {}),
              ...(spec.export ? { export: spec.export } : {}),
              ...(meta.commit ? { commit: meta.commit } : {}),
              ...(meta.ref ? { ref: meta.ref } : {}),
              ...(meta.version ? { version: meta.version } : {}),
              ...(meta.description ? { description: meta.description } : {}),
              ...(meta.kind !== "local" ? { cacheDir: meta.cacheDir } : {}),
            })
          } catch (cause) {
            items.push({
              name,
              source: spec.source,
              sourceKind: parsedSource.kind,
              enabled: true,
              from,
              pluginId: null,
              kind: null,
              ...(cached?.commit ? { commit: cached.commit } : {}),
              ...(cached?.version ? { version: cached.version } : {}),
              ...(cached?.description ? { description: cached.description } : {}),
              error: text(cause),
            })
          }
        }
        const policyOut = { enabled: policy.enabled, allowDomains: policy.allowDomains, allowPlugins: policy.allowPlugins }
        if (json) {
          printJson({ profile: profileName, pluginPolicy: policyOut, plugins: items })
          return 0
        }
        if (!policy.enabled) {
          console.log(`external plugins are disabled for profile ${profileName} ([plugin_policy] enabled = false)`)
        }
        if (!items.length) {
          if (policy.enabled) console.log(`no external plugins configured for profile ${profileName}`)
          return 0
        }
        for (const item of items) {
          const status = item.error
            ? `error: ${item.error}`
            : item.disabledByPolicy
              ? "disabled (by plugin_policy)"
              : item.enabled === false
                ? "disabled"
                : item.cached === false
                  ? "not cached yet"
                  : `${item.pluginId} (${item.kind})`
          const detail = [item.commit ? String(item.commit).slice(0, 12) : undefined, item.version ? `v${item.version}` : undefined, item.from ? `from ${item.from}` : undefined].filter(Boolean).join(", ")
          console.log(`  ${String(item.name).padEnd(18)} ${String(item.sourceKind).padEnd(8)} ${status}${detail ? `  [${detail}]` : ""}`)
          if (item.description) console.log(`    ${item.description}`)
          if (item.source) console.log(`    source: ${item.source}`)
        }
        return 0
      }

      if (action === "add") {
        const given = parseArgs({
          args: subRest,
          options: {
            name: { type: "string" },
            path: { type: "string" },
            export: { type: "string" },
            options: { type: "string" },
            defaults: { type: "boolean" },
            "dry-run": { type: "boolean" },
            json: { type: "boolean" },
          },
          allowPositionals: true,
          strict: true,
        })
        const sourceInput = given.positionals[0]
        if (!sourceInput || given.positionals.length > 1) {
          throw fail(`usage: ${prog} plugin add SOURCE [--name NAME] [--path SUBDIR] [--export NAME] [--options TOML] [--defaults] [--dry-run] [--json]`)
        }
        const json = given.values.json
        const dryRun = given.values["dry-run"] ?? false
        const toDefaults = given.values.defaults ?? false
        const user = await loadUser({ preload: "none" })
        if (user && !user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): add plugins there`)
        const configPath = user?.path ?? join(CONFIG_DIR, "config.toml")
        const configDir = dirname(configPath)
        const profileName = toDefaults ? null : (parsed.profile ?? root.defaultProfile)
        if (!toDefaults) {
          if (!profileName) throw fail("no profile given and no default profile in the configuration (pass -p PROFILE or --defaults)")
          if (!user?.names.includes(profileName)) throw fail(`no profile of yours is called ${profileName} (see \`${prog} profile ls\`; or pass --defaults)`)
        }

        // Parse `--options` as JSON or TOML inline table.
        let pluginOptions: Record<string, unknown> | undefined
        if (given.values.options !== undefined) {
          const rawOpts = given.values.options.trim()
          let parsedOpts: unknown
          try {
            parsedOpts = JSON.parse(rawOpts)
          } catch {
            try {
              parsedOpts = (parse(`v = ${rawOpts}`) as { v: unknown }).v
            } catch (cause) {
              throw fail(`--options must be a TOML table (e.g. '{ repo = "you/dotfiles" }') or JSON object: ${text(cause).split("\n")[0]}`)
            }
          }
          if (!parsedOpts || typeof parsedOpts !== "object" || Array.isArray(parsedOpts)) {
            throw fail(`--options must be a table/object, got ${JSON.stringify(parsedOpts)}`)
          }
          pluginOptions = parsedOpts as Record<string, unknown>
        }

        // Resolve local relative source paths (including `file:./...` and `file:sub`) against cwd so config.toml finds them from any directory.
        const parsedFromCwd = parsePluginSource(sourceInput, process.cwd(), given.values.path)
        let storedSource = sourceInput.trim()
        const isRelativeLocal =
          storedSource.startsWith("./") ||
          storedSource.startsWith("../") ||
          storedSource === "." ||
          storedSource === ".." ||
          (storedSource.startsWith("file:") && !storedSource.startsWith("file://") && !storedSource.startsWith("file:/") && !storedSource.startsWith("file:~"))
        if (parsedFromCwd.kind === "local" && isRelativeLocal) {
          const relToConfig = relative(configDir, parsedFromCwd.path)
          storedSource = !relToConfig.startsWith("..") && !isAbsolute(relToConfig) ? `./${relToConfig}` : parsedFromCwd.path
        }

        const declName = (given.values.name ?? defaultPluginName(sourceInput, given.values.path)).trim()
        if (!PLUGIN_DECL_NAME_RE.test(declName)) {
          throw fail(`plugin name "${declName}" must be letters, digits, dots, dashes or underscores, starting with a letter or digit`)
        }
        const entry: ExternalPluginSpec = {
          source: storedSource,
          ...(given.values.path ? { path: given.values.path } : {}),
          ...(given.values.export ? { export: given.values.export } : {}),
          ...(pluginOptions && Object.keys(pluginOptions).length ? { options: pluginOptions } : {}),
        }
        const policy = toDefaults
          ? tomlPluginPolicyFor(user?.toml ?? {})
          : (root.pluginPolicy?.(profileName!) ?? DEFAULT_PLUGIN_POLICY)
        assertPluginAllowed(policy, declName, entry, parsePluginSource(entry.source, configDir, entry.path))

        if (dryRun) {
          // Validate that options can be serialized as TOML even on --dry-run.
          withPlugin("", toDefaults ? "defaults" : { profile: profileName! }, declName, entry)
          const out = {
            name: declName,
            profile: profileName,
            defaults: toDefaults,
            source: storedSource,
            sourceKind: parsedFromCwd.kind,
            ...(entry.path ? { path: entry.path } : {}),
            ...(entry.export ? { export: entry.export } : {}),
            ...(entry.options ? { options: entry.options } : {}),
            file: configPath,
            dryRun: true,
          }
          if (json) printJson(out)
          else say(`would add plugin ${declName} (${storedSource}) to ${toDefaults ? "[defaults]" : `profile ${profileName}`} in ${configPath}`)
          return 0
        }

        // Install and validate the plugin (including policy & sbx-plugin.toml manifest) before changing config.toml.
        const { plugin, meta } = await loadExternalPlugin(declName, entry, configDir, { policy, say })
        const before = existsSync(configPath) ? readFileSync(configPath, "utf8") : ""
        const after = withPlugin(before, toDefaults ? "defaults" : { profile: profileName! }, declName, entry)
        mkdirSync(configDir, { recursive: true })
        const copy = before ? keepCopy(configPath, before) : undefined
        writeFileSync(configPath, after, { mode: 0o600 })
        say(`added plugin ${declName} (${plugin.id}, ${plugin.kind}, v${meta.manifest.version}) to ${toDefaults ? "[defaults]" : `profile ${profileName}`} in ${configPath}`)
        if (json) {
          printJson({
            name: declName,
            profile: profileName,
            defaults: toDefaults,
            source: storedSource,
            sourceKind: parsedFromCwd.kind,
            pluginId: plugin.id,
            pluginKind: plugin.kind,
            entry: meta.entry,
            ...(meta.commit ? { commit: meta.commit } : {}),
            ...(meta.ref ? { ref: meta.ref } : {}),
            ...(meta.version ? { version: meta.version } : {}),
            ...(meta.description ? { description: meta.description } : {}),
            ...(entry.path ? { path: entry.path } : {}),
            ...(entry.export ? { export: entry.export } : {}),
            ...(entry.options ? { options: entry.options } : {}),
            file: configPath,
            ...(copy ? { copy } : {}),
            dryRun: false,
          })
        }
        return 0
      }

      if (action === "update") {
        const given = parseArgs({ args: subRest, options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
        if (given.positionals.length > 1) throw fail(`usage: ${prog} plugin update [NAME] [--json]`)
        const onlyName = given.positionals[0]
        const json = given.values.json
        const profileName = parsed.profile ?? root.defaultProfile
        if (!profileName) throw fail("no profile given and no default profile in the configuration (see `sbx profile ls`)")
        if (!root.names.includes(profileName)) throw fail(`unknown profile "${profileName}" (see \`${prog} profile ls\`)`)
        const entries = root.externalPlugins?.(profileName) ?? []
        const policy = root.pluginPolicy?.(profileName) ?? DEFAULT_PLUGIN_POLICY
        if (!policy.enabled) {
          throw fail(`external plugins are disabled for profile ${profileName} ([plugin_policy] enabled = false)`)
        }
        const allNames = entries.map((e) => e.name)
        if (onlyName && !allNames.includes(onlyName)) {
          throw fail(`profile ${profileName} has no external plugin called "${onlyName}" (configured: ${allNames.join(", ") || "none"})`)
        }
        const targets = onlyName ? entries.filter((e) => e.name === onlyName) : entries
        // Parse, policy-check, and snapshot every target's pre-update commit/digest/subpath-version
        // BEFORE refreshing any shared monorepo cache directory.
        const prepared = targets.map(({ name: pluginName, raw, baseDir }) => {
          const spec = parseExternalPluginEntry(pluginName, raw, (m) => {
            throw fail(m)
          })
          if (!spec) return { pluginName, baseDir, spec: null as ExternalPluginSpec | null }
          const parsedSource = parsePluginSource(spec.source, baseDir, spec.path)
          assertPluginAllowed(policy, pluginName, spec, parsedSource)
          const beforeMeta = readCachedMeta(parsedSource)
          const beforeVersion = readCachedSubpathVersion(parsedSource)
          return { pluginName, baseDir, spec, parsedSource, beforeMeta, beforeVersion }
        })
        const refreshedDirs = new Set<string>()
        const results: Array<Record<string, unknown>> = []
        for (const item of prepared) {
          if (!item.spec || !item.parsedSource) {
            results.push({ name: item.pluginName, source: "", sourceKind: "unknown", updated: false, skipped: true, reason: "disabled" })
            continue
          }
          const { pluginName, baseDir, spec, parsedSource, beforeMeta, beforeVersion } = item
          if (parsedSource.kind === "local") {
            results.push({ name: pluginName, source: spec.source, sourceKind: "local", updated: false, skipped: true, reason: "local path is always loaded directly from disk" })
            continue
          }
          const cacheKey = remoteCacheDir(parsedSource)
          const shouldRefresh = !cacheKey || !refreshedDirs.has(cacheKey)
          const { plugin, meta } = await loadExternalPlugin(pluginName, spec, baseDir, { policy, refresh: shouldRefresh, say })
          if (cacheKey) refreshedDirs.add(cacheKey)
          const versionAfter = meta.manifest.version
          const changed =
            !beforeMeta ||
            beforeMeta.commit !== meta.commit ||
            beforeMeta.digest !== meta.digest ||
            beforeVersion !== versionAfter
          results.push({
            name: pluginName,
            source: spec.source,
            sourceKind: parsedSource.kind,
            pluginId: plugin.id,
            updated: true,
            changed,
            ...(beforeMeta?.commit ? { commitBefore: beforeMeta.commit } : {}),
            ...(meta.commit ? { commitAfter: meta.commit } : {}),
            ...(beforeVersion ? { versionBefore: beforeVersion } : {}),
            ...(versionAfter ? { versionAfter } : {}),
          })
          say(`updated plugin ${pluginName} (${plugin.id})${meta.commit ? ` at ${meta.commit.slice(0, 12)}` : versionAfter ? ` v${versionAfter}` : ""}`)
        }
        if (json) {
          printJson({ profile: profileName, updated: results })
          return 0
        }
        if (!results.length) console.log(`no external plugins configured for profile ${profileName}`)
        return 0
      }

      if (action === "rm") {
        const given = parseArgs({ args: subRest, options: { defaults: { type: "boolean" }, json: { type: "boolean" } }, allowPositionals: true, strict: true })
        const pluginName = given.positionals[0]
        if (!pluginName || given.positionals.length > 1) throw fail(`usage: ${prog} plugin rm NAME [--defaults] [--json]`)
        const json = given.values.json
        const fromDefaults = given.values.defaults ?? false
        const user = await loadUser({ preload: "none" })
        if (!user) throw fail(`no configuration in ${CONFIG_DIR}`)
        if (!user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): remove plugins there`)
        const profileName = fromDefaults ? null : (parsed.profile ?? root.defaultProfile)
        if (!fromDefaults && !profileName) throw fail("no profile given and no default profile in the configuration (pass -p PROFILE or --defaults)")
        const before = readFileSync(user.path, "utf8")
        const after = withoutPlugin(before, fromDefaults ? "defaults" : { profile: profileName! }, pluginName)
        if (after === before) {
          const inDefaults = !fromDefaults && user.toml?.defaults?.plugins && pluginName in (user.toml.defaults.plugins as Record<string, unknown>)
          const hint = inDefaults ? ` (it is declared in [defaults.plugins]: pass --defaults to remove it for every profile, or set [profiles.${profileName}.plugins.${pluginName}] enabled = false)` : ""
          throw fail(`no external plugin called "${pluginName}" in ${fromDefaults ? "[defaults.plugins]" : `profile ${profileName}`}${hint}`)
        }
        const copy = keepCopy(user.path, before)
        writeFileSync(user.path, after, { mode: 0o600 })
        say(`removed plugin ${pluginName} from ${fromDefaults ? "[defaults]" : `profile ${profileName}`} in ${user.path}`)
        if (json) printJson({ name: pluginName, profile: profileName, defaults: fromDefaults, removed: true, file: user.path, copy })
        return 0
      }

      throw fail(`usage: ${prog} plugin add SOURCE [--name NAME] [--path SUBDIR] [--export NAME] [--options TOML] [--defaults] [--dry-run] [--json] | ls [--json] | update [NAME] [--json] | rm NAME [--defaults] [--json]`)
    }
  }

  const profileName = pickProfile(root, store, parsed)
  await root.preloadProfile?.(profileName)
  const name = () => {
    const first = firstPositional(rest)
    if (!first) throw fail(`usage: ${prog} ${command} NAME`)
    return first
  }
  const asked = parsed.provider
  if (asked !== undefined && !providersOf(root.profile(profileName)).some((p) => p.name === asked)) {
    throw fail(`profile ${profileName} has no provider called ${JSON.stringify(asked)}: --provider is ${providersOf(root.profile(profileName)).map((p) => p.name).join(" or ")}`)
  }
  /**
   * Which of the profile's providers a command runs on: the one an existing sandbox was made on,
   * as its profile is its own; else --provider; else the profile's own (nothing).
   */
  const providerFor = (sandbox: string | undefined, strict = true): string | undefined => {
    const existing = sandbox ? store.get(sandbox) : undefined
    if (!existing || existing.profile !== profileName) return asked
    const noted = existing.plugins.core?.provider
    const made = typeof noted === "string" ? noted : root.profile(profileName).provider.name
    if (asked !== undefined && asked !== made) {
      if (!strict) return asked
      throw fail(`${existing.name} runs on ${made}, not ${asked}: a sandbox stays on the provider it was made on`)
    }
    return madeOn(root, store, existing.name)
  }
  // A sandbox this machine never saw may be a teammate's, on another of the profile's providers
  // than its own: read the shared ones before deciding where a command on it runs.
  const about = sandboxArgOf(command, rest) ?? firstPositional(rest)
  if (about && !store.get(about)) {
    const profile = root.profile(profileName)
    if (profile.state && providersOf(profile).length > 1) await runEngine(profileName, (e) => e.sync).catch((e) => say(`warning: ${text(e)}`))
  }
  /** Run with the profile's engine: on the provider of the sandbox the command is about (its first argument), unless one is given. */
  const engine = <A>(use: (engine: Engine) => Effect.Effect<A, SbxError>, on: string | undefined = providerFor(sandboxArgOf(command, rest))) =>
    runEngine(profileName, use, on)
  /**
   * The same for several sandboxes, which may be of other profiles and on different providers: each
   * group through its own. A control plane was asked about one profile, and stays with it.
   */
  const engineEach = async (sandboxes: ReadonlyArray<string>, use: (engine: Engine, sandbox: string) => Effect.Effect<unknown, SbxError>) => {
    const groups = new Map<string, { of: string; on: string | undefined; names: string[] }>()
    for (const sandbox of sandboxes) {
      const of = (served() ? undefined : store.get(sandbox)?.profile) ?? profileName
      if (parsed.profile && of !== parsed.profile) throw fail(`${sandbox} belongs to profile ${of}, not ${parsed.profile}`)
      if (of !== profileName) await root.preloadProfile?.(of)
      const on = of === profileName ? providerFor(sandbox) : madeOn(root, store, sandbox)
      if (asked !== undefined && on !== asked) throw fail(`${sandbox} runs on ${on}, not ${asked}`)
      const key = JSON.stringify([of, on])
      groups.set(key, { of, on, names: [...(groups.get(key)?.names ?? []), sandbox] })
    }
    for (const { of, on, names } of groups.values()) await runEngine(of, (e) => Effect.forEach(names, (sandbox) => use(e, sandbox), { discard: true }), on)
  }
  /** With --json, what a command prints for people while it works goes to stderr, so that stdout is its result alone. */
  const quietly = async <A>(json: boolean | undefined, work: () => Promise<A>): Promise<A> => {
    if (!json) return work()
    const quiet = runWithQuietStdout(work)
    if (quiet !== undefined) return quiet
    const log = console.log
    console.log = (...args: unknown[]) => console.error(...args)
    try {
      return await work()
    } finally {
      console.log = log
    }
  }
  /** A sandbox after `up`: what it is now, and where it is reached. */
  const result = async (sandbox: string, opts?: { readonly refresh?: boolean }) => ({
    sandbox: reportOf(store.get(sandbox)!),
    urls: addresses(await engine((e) => e.urls(sandbox, opts), providerFor(sandbox))),
  })

  /**
   * For a profile that is used through its control plane (core/served.ts): run this command there,
   * as it was typed, and show what it prints. What it needs is the profile's credentials, and
   * nothing of this machine.
   */
  const control = root.profile(profileName).control
  const forward = async (): Promise<number> => {
    const { fetchConfig, runRemote } = await import("./control/client.ts")
    const own = rest.includes("--") ? rest.slice(0, rest.indexOf("--")) : rest
    let forwardArgv = [...(asked !== undefined ? ["--provider", asked] : []), command, ...rest]
    // `--stdin`: what this machine is given goes with the command (`sbx run --stdin`, and a
    // plugin's command that reads it, such as a token piped in).
    let stdin = own.includes("--stdin") || (command === "webhook" && own.includes("--secret-stdin")) ? await readStdin() : undefined
    if (command === "welcome" && rest[0] === "set") {
      const given = parseArgs({
        args: rest.slice(1),
        options: { starter: { type: "string" }, file: { type: "string" }, stdin: { type: "boolean" }, team: { type: "boolean" }, json: { type: "boolean" } },
        allowPositionals: true,
        strict: true,
      })
      if (given.positionals.length) throw fail(`usage: ${prog} welcome set [--starter NAME] [--file FILE] [--stdin] [--team] [--json]`)
      const v = given.values
      const sources = [v.starter !== undefined, v.file !== undefined, v.stdin === true].filter(Boolean).length
      if (sources !== 1) throw fail(`give one of --starter NAME, --file FILE, or --stdin (usage: ${prog} welcome set [--starter NAME] [--file FILE] [--stdin] [--team] [--json])`)
      if (v.starter !== undefined) {
        let starterName: string
        try {
          // Allow valid plugin-starter slugs through to the control plane, which validates against its loaded plugins.
          starterName = validateWelcomeStarter(v.starter, undefined, true)
        } catch (cause) {
          throw fail(text(cause))
        }
        forwardArgv = ["welcome", "set", "--starter", starterName, ...(v.team ? ["--team"] : []), ...(v.json ? ["--json"] : [])]
      } else {
        let content: string
        if (v.stdin || v.file === "-") content = await readStdin()
        else {
          try {
            content = readFileSync(v.file!, "utf8")
          } catch (cause) {
            throw fail(`cannot read ${v.file}: ${text(cause)}`)
          }
        }
        if (!content.trim()) throw fail("welcome script is empty")
        try {
          validateWelcomeScript(content)
        } catch (cause) {
          throw fail(text(cause))
        }
        stdin = content
        forwardArgv = ["welcome", "set", "--stdin", ...(v.team ? ["--team"] : []), ...(v.json ? ["--json"] : [])]
      }
    }
    const exit = await runRemote(
      control!.url,
      { profile: profileName, argv: forwardArgv, ...(stdin !== undefined ? { stdin } : {}) },
      { stdout: (chunk) => void process.stdout.write(chunk), stderr: (chunk) => void process.stderr.write(chunk) },
    )
    if (exit === 0 && command === "welcome" && (rest[0] === "set" || rest[0] === "unset") && root.handed?.[profileName]) {
      await fetchConfig(root.handed[profileName]!).catch((cause) => say(`warning: ${text(cause)}`))
    }
    return exit
  }
  if (control) {
    const rows = rowsFor([command, ...rest.filter((word) => !word.startsWith("-"))])
    if (rows.length === 1 && rows[0]!.control === "forward") return forward()
    // In this profile's sandboxes the person is who its control plane says they are: their
    // account there has that name. Set `SBX_USER` in-process before resolving profile plugins
    // and engines (`memoizeProfile` keys on `me()`), avoiding a second Bun process spawn.
    if (!host && !envOf("SBX_USER")) {
      const { personAt } = await import("./control/client.ts")
      const person = await personAt(control.url)
      if (person && person !== me()) {
        process.env.SBX_USER = person
      }
    }
  }
  /** The sandbox of this profile that runs as the instance `id`, for what a control plane is asked about one. */
  const runningAs = async (id: string): Promise<Sandbox> => {
    if (host?.findInstance) return host.findInstance(profileName, id)
    const find = () => store.all().find((sandbox) => sandbox.profile === profileName && sandbox.instanceId === id)
    // One this machine has not seen run yet: a teammate woke it.
    if (!find()) await runEngine(profileName, (e) => e.sync).catch((e) => say(`warning: ${text(e)}`))
    const found = find()
    if (!found) throw fail(`no sandbox of profile ${profileName} runs as ${id}: it went to sleep or was removed (\`${prog} up\` it again)`)
    return found
  }

  switch (command) {
    // Internal, for a control plane (control/server.ts) and the machines that use a profile
    // through one: this profile's sandboxes as they are kept, whole.
    case "_records": {
      const given = values({ check: { type: "boolean" } })
      const only = given.positionals[0]
      if (only) await engine((e) => e.refresh(only), providerFor(only, false))
      else if (given.values.check) await checkProfile(profileName)
      else await engine((e) => e.sync)
      const visibility = (() => {
        try {
          return root.profile(profileName).settings.visibility
        } catch {
          return undefined
        }
      })()
      printJson({
        sandboxes: store
          .all()
          .filter((sandbox) => sandbox.profile === profileName && (only === undefined || sandbox.name === only) && sandboxVisibleToCurrentCaller(visibility, sandbox.owner)),
      })
      return 0
    }
    // Internal: what the provider is, for a machine that only reaches it through a control plane.
    case "_provider": {
      values({})
      printJson(await engine((e) => Effect.succeed(e.facts)))
      return 0
    }
    // Internal: build or remove an ad-hoc custom image (for HTTP SDK control-plane transport).
    case "_image": {
      const given = values({})
      const sub = given.positionals[0]
      if (sub === "build") {
        let spec: { base?: string; commands?: string[] }
        try {
          const parsed = JSON.parse((await readStdin()) || "{}")
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object")
          spec = parsed as { base?: string; commands?: string[] }
        } catch {
          throw fail("_image build reads a JSON spec on stdin")
        }
        if (spec.base !== undefined && typeof spec.base !== "string") throw fail("_image build: base must be a string")
        if (spec.commands !== undefined && (!Array.isArray(spec.commands) || spec.commands.some((c) => typeof c !== "string"))) {
          throw fail("_image build: commands must be a string array")
        }
        const built = await quietly(true, () => engine((e) => e.buildCustomImage(spec)))
        printJson(built)
        return 0
      }
      if (sub === "rm") {
        const imageId = given.positionals[1]
        if (!imageId) throw fail("usage: _image rm IMAGE_ID")
        const res = await quietly(true, () => engine((e) => e.rmCustomImage(imageId)))
        printJson(res)
        return 0
      }
      throw fail("usage: sbx _image build|rm ...")
    }
    // Internal: something asked of a running instance by its id (stdin: the request, as JSON).
    case "_instance": {
      values({})
      let request: { id: string; action: string; command?: string; stdin?: string; timeoutSeconds?: number; port?: number; metadata?: string }
      try {
        request = JSON.parse(await readStdin()) as typeof request
      } catch {
        throw fail("_instance reads a JSON request on stdin")
      }
      if (typeof request?.id !== "string" || typeof request.action !== "string") throw fail('_instance reads { "id": ..., "action": ... } on stdin')
      const sandbox = await runningAs(request.id)
      printJson(await engine((e) => e.instance(sandbox.name, request), madeOn(root, store, sandbox.name)))
      return 0
    }
    // Internal, only ever started by a control plane: a way in to a port of an instance, printed
    // as one line. One that lives with the process that asked (`held`) keeps this one running.
    case "_connect": {
      const given = values({ port: { type: "string" }, metadata: { type: "string" } })
      const id = given.positionals[0]
      if (!id || !given.values.port) throw fail("usage: _connect INSTANCE --port N [--metadata JSON]")
      const sandbox = await runningAs(id)
      const port = Number(given.values.port)
      const metadata = given.values.metadata ?? "{}"
      await engine(
        (e) =>
          Effect.gen(function* () {
            const made = (yield* e.instance(sandbox.name, { id, action: "connect", port, metadata })) as { url: string; token: string; header?: string }
            const held = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/.test(made.url)
            process.stdout.write(`${JSON.stringify({ ...made, ...(held ? { held: true } : {}) })}\n`)
            if (!held) return
            // Keep the provider scope alive (e.g. Nitro's loopback tunnel/port-forward)
            // until whoever started this ends it, or is gone itself.
            const parent = process.ppid
            yield* Effect.promise(
              () =>
                new Promise<void>((done) => {
                  const finish = () => {
                    clearInterval(timer)
                    process.off("SIGTERM", finish)
                    process.off("SIGINT", finish)
                    done()
                  }
                  const timer = setInterval(() => {
                    if (process.ppid !== parent) finish()
                  }, 5_000)
                  process.on("SIGTERM", finish)
                  process.on("SIGINT", finish)
                }),
            )
          }),
        madeOn(root, store, sandbox.name),
      )
      return 0
    }
    // Internal, only ever started by a control plane: keep a provider secret, look for one, or
    // take one away (stdin: the request, as JSON). Nothing of a secret is printed.
    case "_secret": {
      values({})
      let request: { action?: unknown; name?: unknown; values?: unknown }
      try {
        request = JSON.parse(await readStdin()) as typeof request
      } catch {
        throw fail("_secret reads a JSON request on stdin")
      }
      if (typeof request?.name !== "string" || (request.action !== "has" && request.action !== "put" && request.action !== "rm")) {
        throw fail('a secret is asked about with { "action": "has" | "put" | "rm", "name": NAME }')
      }
      const secretName = request.name
      const secretValues = request.values as Record<string, string> | undefined
      if (request.action !== "has" && !(await engine((e) => Effect.succeed(e.mayKeep(secretName))))) {
        throw fail(`${secretName} is not a secret of your own, and only an admin of the control plane keeps the team's (\`${prog} team ls\` says who they are)`)
      }
      const answer = await runProvider(
        profileName,
        (provider) =>
          Effect.gen(function* () {
            if (request.action === "has") return { has: yield* provider.hasSecret(secretName) }
            if (request.action === "rm") {
              if (!provider.deleteSecret) return yield* Effect.fail(new SbxError({ message: `${provider.description} can't take a secret away` }))
              return { removed: yield* provider.deleteSecret(secretName) }
            }
            yield* provider.putSecret(secretName, secretValues ?? {})
            return { has: true }
          }),
        asked,
      )
      printJson(answer)
      return 0
    }
    case "up": {
      const v = values({ repo: { type: "string", multiple: true }, branch: { type: "string" }, clone: { type: "string" }, snapshot: { type: "string" }, "image-id": { type: "string" }, volume: { type: "string", multiple: true }, "s3-mount": { type: "string", multiple: true }, "reserve-key": { type: "string" }, cpu: { type: "string" }, memory: { type: "string" }, gpu: { type: "string" }, timeout: { type: "string" }, "idle-minutes": { type: "string" }, workdir: { type: "string" }, "block-network": { type: "boolean" }, "egress-allow": { type: "string", multiple: true }, ephemeral: { type: "boolean" }, "no-snapshot": { type: "boolean" }, ttl: { type: "string" }, tag: { type: "string", multiple: true }, "wait-setup": { type: "boolean" }, "no-start": { type: "boolean" }, pair: { type: "boolean" }, "no-open": { type: "boolean" }, json: { type: "boolean" } }).values
      if (v.clone !== undefined && !isGitCloneMode(v.clone)) throw fail(`--clone is "full", "thin" or "blobless", not ${JSON.stringify(v.clone)}`)
      const clone: GitCloneMode | undefined = v.clone
      const volumes = (v.volume ?? []).map((spec) => { try { return parseVolumeFlag(spec) } catch (cause) { throw fail(text(cause)) } })
      const s3Mounts = (v["s3-mount"] ?? []).map((spec) => { try { return parseS3MountFlag(spec) } catch (cause) { throw fail(text(cause)) } })
      const cpu = v.cpu !== undefined ? parseCpu(v.cpu) : undefined
      const memoryMiB = v.memory !== undefined ? parseMemoryMiB(v.memory) : undefined
      if (v.gpu !== undefined) {
        try { parseGpu(v.gpu) } catch (cause) { throw fail(text(cause)) }
      }
      let timeoutSeconds: number | undefined
      if (v.timeout !== undefined) {
        try { timeoutSeconds = parseDurationSeconds(v.timeout) } catch (cause) { throw fail(text(cause)) }
      }
      let idleMinutes: number | undefined
      if (v["idle-minutes"] !== undefined) {
        const parsed = Number(v["idle-minutes"].trim())
        if (!v["idle-minutes"].trim() || !Number.isFinite(parsed) || parsed < 0) {
          throw fail(`--idle-minutes must be 0 or greater (0 disables idle sleep), not ${JSON.stringify(v["idle-minutes"])}`)
        }
        idleMinutes = parsed
      }
      let ttlSeconds: number | undefined
      if (v.ttl !== undefined) {
        try {
          ttlSeconds = parseDurationSeconds(v.ttl)
        } catch (cause) {
          throw fail(text(cause))
        }
      }
      let tags: Record<string, string> = {}
      try {
        tags = Object.fromEntries((v.tag ?? []).map(parseTag))
      } catch (cause) {
        throw fail(text(cause))
      }
      const sandboxName = name()
      let firstBoot = false
      const initialProvider = providerFor(sandboxName)
      const effectiveInitial = initialProvider ?? root.profile(profileName).provider.name
      const wantUrls = Boolean(v.json || host?.onUpResult)
      let urls = await quietly(v.json, () =>
        engine(
          (e) =>
            Effect.gen(function* () {
              yield* e.up(sandboxName, {
                // The first --repo is its main repo; each one after it is cloned next to it.
                ...(v.repo?.length ? { repo: v.repo[0]! } : {}),
                ...(v.repo && v.repo.length > 1 ? { repos: v.repo.slice(1) } : {}),
                ...(v.branch ? { branch: v.branch } : {}),
                ...(clone ? { clone } : {}),
                ...(v.snapshot !== undefined ? { snapshot: v.snapshot } : {}),
                ...(v["image-id"] !== undefined ? { image: v["image-id"] } : {}),
                ...(volumes.length ? { volumes } : {}),
                ...(s3Mounts.length ? { s3Mounts } : {}),
                ...(v["reserve-key"] !== undefined ? { reserveKey: v["reserve-key"] } : {}),
                ...(cpu !== undefined ? { cpu } : {}),
                ...(memoryMiB !== undefined ? { memoryMiB } : {}),
                ...(v.gpu !== undefined ? { gpu: v.gpu } : {}),
                ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
                ...(idleMinutes !== undefined ? { idleMinutes } : {}),
                ...(v.workdir !== undefined ? { workdir: v.workdir } : {}),
                ...(v["block-network"] ? { blockNetwork: true } : {}),
                ...(v["egress-allow"]?.length ? { egressAllow: v["egress-allow"] } : {}),
                ...(v.ephemeral ? { ephemeral: true } : {}),
                ...(v["no-snapshot"] ? { noSnapshot: true } : {}),
                ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
                ...(v.tag?.length ? { tags } : {}),
                ...(v["wait-setup"] ? { waitSetup: true } : {}),
                ...(v["no-start"] ? { start: false } : {}),
                pair: v.pair ?? false,
                open: !v["no-open"],
                onFirstBoot: (value) => { firstBoot = value },
              })
              if (!wantUrls) return null
              const adoptedProvider = madeOn(root, store, sandboxName)
              return yield* e.urls(sandboxName, { refresh: false }).pipe(
                Effect.catch((err) => {
                  if (adoptedProvider && adoptedProvider !== effectiveInitial) return Effect.succeed(undefined)
                  return v.json ? Effect.fail(err) : Effect.succeed(null)
                }),
              )
            }),
          initialProvider,
        ),
      )
      if (wantUrls && urls === undefined) {
        const adoptedProvider = madeOn(root, store, sandboxName)
        urls = await quietly(v.json, () =>
          engine(
            (e) =>
              v.json
                ? e.urls(sandboxName, { refresh: false })
                : e.urls(sandboxName, { refresh: false }).pipe(Effect.catch(() => Effect.succeed(null))),
            adoptedProvider,
          ),
        )
      }
      const updated = store.get(sandboxName)
      if (updated) {
        host?.onSandboxMutated?.(profileName, sandboxName)
        host?.onUpResult?.({ sandbox: updated, firstBoot, ...(urls ? { urls } : {}) })
      }
      if (v.json && updated && urls) printJson({ sandbox: reportOf(updated), urls: addresses(urls) })
      return 0
    }
    case "sleep": {
      const v = values({ until: { type: "string" }, tz: { type: "string" }, json: { type: "boolean" } }).values
      // --until: wake again by itself then, once; a cron line it has stays.
      if (v.tz !== undefined && v.until === undefined) throw fail(`--tz says which zone --until is in: give --until with it`)
      let until: number | undefined
      if (v.until !== undefined) {
        const now = Date.now() / 1000
        try {
          if (v.tz !== undefined) checkZone(v.tz)
          until = parseWhen(v.until, now, v.tz)
        } catch (cause) {
          throw fail(text(cause))
        }
        if (until <= now) throw fail(`--until ${v.until} is in the past`)
      }
      const sandboxName = name()
      await quietly(v.json, () => engine((e) => e.sleep(sandboxName, "", until)))
      host?.onSandboxMutated?.(profileName, sandboxName)
      if (v.json) printJson({ sandbox: reportOf(store.get(sandboxName)!) })
      return 0
    }
    case "rm": {
      const v = values({ force: { type: "boolean" }, forget: { type: "boolean" }, "keep-snapshot": { type: "boolean" }, tree: { type: "boolean" }, json: { type: "boolean" } })
      if (!v.positionals.length) throw fail(`usage: ${prog} rm NAME [MORE...]`)
      const options = { force: v.values.force ?? false, forget: v.values.forget ?? false, keepSnapshot: v.values["keep-snapshot"] ?? false }
      if (v.values.tree) {
        if (v.positionals.length !== 1) throw fail(`usage: ${prog} rm NAME --tree`)
        const targetName = v.positionals[0]!
        // A child spawned on another of the profile's providers is removed by that provider's engine.
        const elsewhere = (sandbox: string, provider: string) =>
          Effect.tryPromise({ try: () => runEngine(profileName, (e) => e.rm(sandbox, options), provider), catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)) })
        const removed = await quietly(v.values.json, () => engine((e) => e.rmTree(targetName, { ...options, elsewhere }), providerFor(targetName)))
        if (v.values.json) printJson({ removed })
        return 0
      }
      // Of several profiles, a name that is no sandbox is said before any is removed, not with half of them gone.
      const missing = v.positionals.filter((n) => !store.get(n))
      if (missing.length && !served() && new Set(v.positionals.flatMap((n) => store.get(n)?.profile ?? [])).size > 1) {
        throw fail(`no sandbox named ${missing.join(", ")}: nothing was removed (\`${prog} ls\` lists them)`)
      }
      const owners = v.positionals.map((n) => store.get(n)?.profile ?? profileName)
      await quietly(v.values.json, () => engineEach(v.positionals, (e, n) => e.rm(n, options)))
      v.positionals.forEach((removed, i) => host?.onSandboxMutated?.(owners[i]!, removed))
      if (v.values.json) printJson({ removed: v.positionals })
      return 0
    }
    case "spawn": {
      const given = values({
        name: { type: "string" },
        prompt: { type: "string" },
        tag: { type: "string", multiple: true },
        harness: { type: "string" },
        "wait-setup": { type: "boolean" },
        json: { type: "boolean" },
      })
      let parentName = given.positionals[0]
      if (given.positionals.length > 1) throw fail(`usage: ${prog} spawn [PARENT] [options]`)
      if (!parentName) {
        const callerRaw = envOf("SBX_SANDBOX_CALLER")
        if (callerRaw) {
          try {
            const parsedCaller = JSON.parse(callerRaw) as { sandbox?: unknown }
            if (typeof parsedCaller?.sandbox === "string" && parsedCaller.sandbox) parentName = parsedCaller.sandbox
          } catch {
            // Validated below if missing.
          }
        }
      }
      if (!parentName) throw fail(`usage: ${prog} spawn PARENT [options]`)
      let tags: Record<string, string> | undefined
      if (given.values.tag?.length) {
        try {
          tags = Object.fromEntries(given.values.tag.map(parseTag))
        } catch (cause) {
          throw fail(text(cause))
        }
      }
      const out = await quietly(given.values.json, () =>
        engine(
          (e) =>
            e.spawn(parentName!, {
              ...(given.values.name !== undefined ? { name: given.values.name } : {}),
              ...(given.values.prompt !== undefined ? { prompt: given.values.prompt } : {}),
              ...(given.values.harness !== undefined ? { harness: given.values.harness } : {}),
              ...(tags ? { tags } : {}),
              ...(given.values["wait-setup"] !== undefined ? { waitSetup: given.values["wait-setup"] } : {}),
            }),
          // The child is made on --provider when given, else on its parent's.
          asked ?? providerFor(parentName!),
        ),
      )
      if (given.values.json) {
        printJson({
          parent: out.parent,
          root: out.root,
          depth: out.depth,
          ...(out.boardChannel ? { boardChannel: out.boardChannel } : {}),
          sandbox: reportOf(out.sandbox),
        })
      } else {
        console.log(`${out.sandbox.name} (parent ${out.parent}, root ${out.root}, depth ${out.depth})`)
      }
      return 0
    }
    case "children": {
      const given = values({ json: { type: "boolean" } })
      let parentName = given.positionals[0]
      if (given.positionals.length > 1) throw fail(`usage: ${prog} children [PARENT] [--json]`)
      if (!parentName) {
        const callerRaw = envOf("SBX_SANDBOX_CALLER")
        if (callerRaw) {
          try {
            const parsedCaller = JSON.parse(callerRaw) as { sandbox?: unknown }
            if (typeof parsedCaller?.sandbox === "string" && parsedCaller.sandbox) parentName = parsedCaller.sandbox
          } catch {
            // Validated below if missing.
          }
        }
      }
      if (!parentName) throw fail(`usage: ${prog} children PARENT [--json]`)
      const list = await quietly(given.values.json, () => engine((e) => e.children(parentName!), providerFor(parentName!)))
      const reports = list.map(reportOf)
      if (given.values.json) printJson({ parent: parentName, children: reports })
      else {
        for (const r of reports) console.log(`${r.name}\t${r.status}\t${r.owner || "-"}`)
      }
      return 0
    }
    case "snapshot": {
      const given = values({ ls: { type: "boolean" }, json: { type: "boolean" } })
      const v = given.values
      const [sandboxName, extra] = given.positionals
      if (!sandboxName || extra !== undefined) throw fail(`usage: ${prog} snapshot NAME [--ls] [--json]`)
      if (v.ls) {
        const listed = await engine((e) => e.snapshots(sandboxName))
        if (v.json) printJson(listed)
        else {
          console.log(`${listed.sandbox}: current ${listed.current ?? "none"}`)
          if (listed.history.length) console.log(`  history: ${listed.history.join(", ")}`)
        }
        return 0
      }
      const took = await quietly(v.json, () => engine((e) => e.snapshot(sandboxName)))
      if (v.json) printJson(took)
      else console.log(took.snapshotId)
      return 0
    }
    case "restore": {
      const given = values({ "no-wake": { type: "boolean" }, "wait-setup": { type: "boolean" }, json: { type: "boolean" } })
      const v = given.values
      const [sandboxName, snapshotId, extra] = given.positionals
      if (!sandboxName || extra !== undefined) throw fail(`usage: ${prog} restore NAME [SNAPSHOT] [--no-wake] [--wait-setup] [--json]`)
      const wake = !v["no-wake"]
      const restored = await quietly(v.json, () =>
        engine((e) =>
          e.restore(sandboxName, {
            ...(snapshotId !== undefined ? { snapshotId } : {}),
            wake,
            ...(v["wait-setup"] ? { waitSetup: true } : {}),
          }),
        ),
      )
      host?.onSandboxMutated?.(profileName, sandboxName)
      if (v.json) {
        printJson({
          sandbox: reportOf(store.get(sandboxName)!),
          snapshotId: restored.snapshotId,
          urls: restored.status === "awake" ? addresses(await engine((e) => e.urls(sandboxName, { refresh: false }), providerFor(sandboxName))) : [],
        })
      }
      return 0
    }
    case "resize": {
      const given = values({
        cpu: { type: "string" },
        memory: { type: "string" },
        gpu: { type: "string" },
        reset: { type: "boolean" },
        "no-wake": { type: "boolean" },
        "wait-setup": { type: "boolean" },
        "no-open": { type: "boolean" },
        json: { type: "boolean" },
      })
      const v = given.values
      const [sandboxName, extra] = given.positionals
      if (!sandboxName || extra !== undefined) {
        throw fail(`usage: ${prog} resize NAME [--cpu N] [--memory M] [--gpu SPEC] [--reset] [--no-wake] [--wait-setup] [--no-open] [--json]`)
      }
      if (v.reset && (v.cpu !== undefined || v.memory !== undefined || v.gpu !== undefined)) {
        throw fail(`--reset returns ${sandboxName} to its profile's default size; leave out --cpu, --memory, and --gpu with it`)
      }
      if (!v.reset && v.cpu === undefined && v.memory === undefined && v.gpu === undefined) {
        throw fail(`give --cpu, --memory, --gpu, or --reset to change ${sandboxName}'s size`)
      }
      const cpu = v.cpu !== undefined ? parseCpu(v.cpu) : undefined
      const memoryMiB = v.memory !== undefined ? parseMemoryMiB(v.memory) : undefined
      if (v.gpu !== undefined) {
        try { parseGpu(v.gpu) } catch (cause) { throw fail(text(cause)) }
      }
      const wake = !v["no-wake"]
      const resized = await quietly(v.json, () =>
        engine((e) =>
          e.resize(sandboxName, {
            ...(cpu !== undefined ? { cpu } : {}),
            ...(memoryMiB !== undefined ? { memoryMiB } : {}),
            ...(v.gpu !== undefined ? { gpu: v.gpu } : {}),
            ...(v.reset ? { reset: true } : {}),
            wake,
            ...(v["wait-setup"] ? { waitSetup: true } : {}),
            open: !v["no-open"],
          }),
        ),
      )
      host?.onSandboxMutated?.(profileName, sandboxName)
      if (v.json) {
        printJson({
          sandbox: reportOf(store.get(sandboxName)!),
          before: resized.before,
          resources: resized.resources,
          changed: resized.changed,
          snapshotId: resized.snapshotId,
          urls: resized.status === "awake" ? addresses(await engine((e) => e.urls(sandboxName, { refresh: false }), providerFor(sandboxName))) : [],
        })
      }
      return 0
    }
    case "dataset": {
      const [sub, ...subRest] = rest
      if (sub !== "push") throw fail(`usage: ${prog} dataset push LOCAL_DIR TARGET [--format rafs|raw] [--json]`)
      const parsed = parseArgs({
        args: subRest,
        strict: true,
        allowPositionals: true,
        options: { format: { type: "string" }, json: { type: "boolean" } },
      })
      const [localDir, target, extra] = parsed.positionals
      if (!localDir || !target || extra !== undefined) {
        throw fail(`usage: ${prog} dataset push LOCAL_DIR TARGET [--format rafs|raw] [--json]`)
      }
      const rawFmt = parsed.values.format
      if (rawFmt !== undefined && rawFmt !== "rafs" && rawFmt !== "raw") {
        throw fail(`--format is "rafs" or "raw", not ${JSON.stringify(rawFmt)}`)
      }
      const modalOpts = target.trim().startsWith("modal-volume://") ? resolveModalDatasetOptions(profileName) : undefined
      const pushed = await pushDatasetLocal(localDir, target, {
        ...(rawFmt ? { format: rawFmt } : {}),
        ...(modalOpts ? { modal: modalOpts } : {}),
      })
      if (parsed.values.json) printJson(pushed)
      else console.log(`pushed ${pushed.localDir} -> ${pushed.uri} (${pushed.format})`)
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
      const runUsage = `usage: ${prog} run NAME [--cwd DIR] [--timeout SECONDS] [--env K=V] [--user USER] [--stdin] -- COMMAND...`
      const runOpts = { cwd: { type: "string" }, timeout: { type: "string" }, stdin: { type: "boolean" }, env: { type: "string", multiple: true }, user: { type: "string" } } as const
      let sandbox: string
      let words: string[]
      let cwd: string | undefined
      let timeoutSeconds: number | undefined
      let useStdin = false
      let env: Record<string, string> | undefined
      let user: string | undefined
      if (dashes >= 0) {
        const before = parseArgs({ args: rest.slice(0, dashes), options: runOpts, allowPositionals: true, strict: true })
        if (before.positionals.length !== 1) throw fail(runUsage)
        sandbox = before.positionals[0]!
        words = rest.slice(dashes + 1)
        cwd = before.values.cwd
        useStdin = before.values.stdin ?? false
        if (cwd !== undefined && cwd === "") throw fail("--cwd must not be empty")
        if (before.values.timeout !== undefined) {
          const parsedTimeout = Number(before.values.timeout)
          if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
            throw fail(`--timeout must be a positive number of seconds, not ${JSON.stringify(before.values.timeout)}`)
          }
          timeoutSeconds = parsedTimeout
        }
        if (before.values.env?.length) {
          env = {}
          for (const raw of before.values.env) {
            const [k, val] = parseEnvFlag(raw)
            env[k] = val
          }
          env = validateExecEnv(env)
        }
        if (before.values.user !== undefined) {
          user = validateExecUser(before.values.user)
        }
      } else {
        if (rest[0]?.startsWith("-")) {
          parseArgs({ args: rest, options: runOpts, allowPositionals: true, strict: true })
          throw fail(`${runUsage} (put -- before the command when passing options)`)
        }
        sandbox = rest[0] ?? ""
        words = rest.slice(1)
        // `sbx run NAME --help` asks sbx, not the sandbox; any other dash-word first is not run's.
        if (words[0] === "--help" || words[0] === "-h") {
          process.stdout.write(usageText(prog, ["run"]) ?? `${runUsage}\n`)
          return 0
        }
        if (words[0]?.startsWith("-")) {
          process.stderr.write(`${prog}: ${words[0]} is not an option of run here: its options go before --, and a command that starts with a dash goes after it (${runUsage.replace("usage: ", "")})\n`)
          return 2
        }
      }
      if (!sandbox || !words.length) throw fail(runUsage)
      // One word is taken as a shell command line; several are quoted as given.
      const line = words.length === 1 ? words[0]! : words.map((w) => `'${w.replaceAll("'", `'\\''`)}'`).join(" ")
      const stdin = useStdin ? await readStdin() : undefined
      return engine((e) =>
        e.run(sandbox, line, {
          ...(cwd !== undefined ? { cwd } : {}),
          ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
          ...(env !== undefined ? { env } : {}),
          ...(user !== undefined ? { user } : {}),
          ...(stdin !== undefined ? { stdin } : {}),
        }),
      )
    }
    case "setup":
      values({}) // it takes no option: one that is given is refused, not passed over
      return engine((e) => e.setup(name()))
    case "welcome": {
      const action = rest[0]
      /** Write one or more [welcome] settings (welcome.starter, welcome.script) following profile set/unset rules. */
      const applyWelcomeChanges = async (
        changes: ReadonlyArray<{ readonly key: "welcome.starter" | "welcome.script"; readonly value: string | undefined }>,
        opts: { readonly team: boolean },
      ): Promise<{ readonly changed: boolean; readonly file?: string; readonly copy?: string; readonly kept?: string; readonly layer?: "profile" }> => {
        const settings = root.describe?.(profileName)
        if (!settings) throw fail(`${profileName} is defined in code: change it there`)
        const locked = settings.locked ?? []
        if (settings.repo) {
          for (const { key, value } of changes) {
            if (value !== undefined && isLocked(key, locked)) {
              throw fail(`${key} is locked in ${profileName}'s config (${settings.source}): personal settings may not overwrite it`)
            }
          }
        }
        if (opts.team && !served()) {
          throw fail(`--team is for a profile used through its control plane, which keeps what everyone's settings are: ${profileName}'s are in ${settings.source}, \`${prog} welcome ${action} ...\` without --team changes that`)
        }
        if (served()) {
          const admin = servedAdmin()
          const personAllowed = PERSON_ONLY.filter((k) => !isLocked(k, locked))
          const state = root.profile(profileName).state
          let anyChanged = false
          let layerOut: "profile" | undefined
          for (const { key, value } of changes) {
            // Allow clearing a stale personal setting on a control plane even after it became locked.
            if (value === undefined && !opts.team && !admin && !personAllowed.includes(key) && PERSON_ONLY.includes(key)) {
              if (state) {
                const existing = await readPersonSettings(state, profileName, envOf("SBX_USER")!)
                const sub = key.slice("welcome.".length)
                if (existing.welcome?.[sub] !== undefined) {
                  await writePersonSetting(state, profileName, envOf("SBX_USER")!, key, undefined)
                  anyChanged = true
                  continue
                }
              }
            }
            if (!personAllowed.includes(key) || opts.team) {
              const manage = await import("./control/manage.ts")
              if (!manage.isStoredSet(root, profileName)) throw fail(`${profileName} is in the control plane's config file, not made on it: only that file changes ${key}`)
              const res = await manage.writeStoredSetting(root, profileName, key, value)
              if (res.changed) anyChanged = true
              layerOut = "profile"
              continue
            }
            if (!state) throw fail(`${profileName} keeps nothing for its people (it has no [state]): your settings for it can't be kept here`)
            if (await writePersonSetting(state, profileName, servedUser()!, key, value)) anyChanged = true
          }
          return { changed: anyChanged, kept: "control plane", ...(layerOut ? { layer: layerOut } : {}) }
        }
        const user = await loadUser()
        if (user && !user.path.endsWith(".toml")) throw fail(`your configuration is code (${user.path}): change it there`)
        const path = user?.path ?? join(CONFIG_DIR, "config.toml")
        const before = existsSync(path) ? readFileSync(path, "utf8") : ""
        let after = before
        for (const { key, value } of changes) {
          const literal = value === undefined ? undefined : JSON.stringify(value)
          try {
            after = withSetting(after, profileName, key, literal)
          } catch (cause) {
            throw fail(`${key} can't be updated this way: ${path} would no longer be valid TOML (${text(cause).split("\n")[0]}). Change it in the file itself`)
          }
        }
        if (after === before) return { changed: false, file: path }
        const copy = existsSync(path) ? keepCopy(path, before) : undefined
        mkdirSync(dirname(path), { recursive: true })
        writeFileSync(path, after, { mode: 0o600 })
        return { changed: true, file: path, ...(copy ? { copy } : {}) }
      }

      /** Extra starters contributed by plugins via `registry.welcomeStarters`. */
      const pluginStarters = async () => {
        const p = root.profile(profileName)
        if (!p.plugins.some((pl) => typeof pl.register === "function")) return undefined
        try {
          return await engine((e) => Effect.succeed(e.context.registry.welcomeStarters ?? []))
        } catch {
          return undefined
        }
      }

      /**
       * Whether any layer *below* the one being written supplies a non-empty `welcome.script`.
       * Evaluated independently of the target layer so re-selecting a starter (or switching from a
       * personal custom script to a starter) preserves the `""` mask over a team/defaults/repo script.
       */
      const hasInheritedWelcomeScript = async (forTeam: boolean): Promise<boolean> => {
        const scriptOf = (section: unknown): string | undefined => {
          const w = (section as { welcome?: { script?: unknown } } | undefined)?.welcome
          return typeof w?.script === "string" ? w.script : undefined
        }
        const firstString = (candidates: ReadonlyArray<string | undefined>): string =>
          candidates.find((v) => v !== undefined) ?? ""
        const file = root.toml as { defaults?: unknown; profiles?: Record<string, unknown> } | undefined
        if (served()) {
          if (forTeam) {
            return firstString([scriptOf(file?.profiles?.[profileName]), scriptOf(file?.defaults)]).trim() !== ""
          }
          return firstString([scriptOf(file?.profiles?.[profileName]), scriptOf(file?.defaults)]).trim() !== ""
        }
        const settings = root.describe?.(profileName)
        if (settings?.repo) {
          let repoToml: { defaults?: unknown; profiles?: Record<string, unknown> } | undefined
          try {
            if (existsSync(settings.source)) repoToml = parse(readFileSync(settings.source, "utf8")) as { defaults?: unknown; profiles?: Record<string, unknown> }
          } catch {
            // Fall through to user defaults.
          }
          const user = await loadUser().catch(() => null)
          const userToml = user?.toml as { defaults?: unknown; profiles?: Record<string, unknown> } | undefined
          const baseName = root.profile(profileName).base
          return (
            firstString([
              scriptOf(repoToml?.profiles?.[profileName]),
              scriptOf(repoToml?.defaults),
              scriptOf(userToml?.profiles?.[baseName]),
              scriptOf(userToml?.defaults),
            ]).trim() !== ""
          )
        }
        return firstString([scriptOf(file?.defaults)]).trim() !== ""
      }

      if (action === "show") {
        const given = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
        if (given.positionals.length > 1) throw fail(`usage: ${prog} welcome show [STARTER] [--json]`)
        const p = root.profile(profileName)
        const extra = !starterByName(p.settings.welcome.starter ?? "default") ? await pluginStarters() : undefined
        const resolved = resolveWelcome(p.settings.welcome, p.dir, extra)
        const described = root.describe?.(profileName)
        const threadsEntry = described?.sections.find((s) => s.name === "welcome")?.entries.find((e) => e.key === "threads")
        const threads = threadsEntry?.value === true
        if (given.values.json) {
          printJson({
            profile: profileName,
            enabled: p.settings.welcome.enabled,
            prompt: p.settings.welcome.prompt,
            threads,
            source: resolved.source,
            starter: resolved.starter,
            ...(resolved.file ? { file: resolved.file } : {}),
            overridesRepo: resolved.overridesRepo,
            script: resolved.script,
          })
          return 0
        }
        if (!p.settings.welcome.enabled) say(`welcome is disabled for profile ${profileName} (welcome.enabled = false); showing its configured script`)
        say(`profile ${profileName}: ${resolved.source === "script" ? "custom welcome.script" : resolved.source === "file" ? resolved.file! : `starter "${resolved.starter}"`}`)
        process.stdout.write(resolved.script.endsWith("\n") ? resolved.script : `${resolved.script}\n`)
        return 0
      }

      if (action === "set") {
        const given = parseArgs({
          args: rest.slice(1),
          options: { starter: { type: "string" }, file: { type: "string" }, stdin: { type: "boolean" }, team: { type: "boolean" }, json: { type: "boolean" } },
          allowPositionals: true,
          strict: true,
        })
        if (given.positionals.length) throw fail(`usage: ${prog} welcome set [--starter NAME] [--file FILE] [--stdin] [--team] [--json]`)
        const v = given.values
        const sources = [v.starter !== undefined, v.file !== undefined, v.stdin === true].filter(Boolean).length
        if (sources !== 1) throw fail(`give one of --starter NAME, --file FILE, or --stdin (usage: ${prog} welcome set [--starter NAME] [--file FILE] [--stdin] [--team] [--json])`)
        const json = v.json ?? false
        const team = v.team ?? false
        if (v.starter !== undefined) {
          const extra = !starterByName(v.starter.trim()) ? await pluginStarters() : undefined
          let starterName: string
          try {
            starterName = validateWelcomeStarter(v.starter, extra)
          } catch (cause) {
            throw fail(text(cause))
          }
          const inheritedScript = await hasInheritedWelcomeScript(team)
          const res = await applyWelcomeChanges(
            [
              { key: "welcome.starter", value: starterName },
              { key: "welcome.script", value: inheritedScript ? "" : undefined },
            ],
            { team },
          )
          const where = res.kept ? (res.layer ? `the ${res.layer}'s, kept by the control plane` : "yours, kept by the control plane") : res.file!
          say(res.changed ? `${profileName}: welcome starter set to "${starterName}" (${where})` : `${profileName}: welcome starter was already "${starterName}"`)
          if (!served()) {
            const localFile = join(root.profile(profileName).dir, "welcome.sh")
            if (existsSync(localFile)) say(`note: ${localFile} exists and takes precedence over welcome.starter until removed`)
          }
          if (json) printJson({ profile: profileName, mode: "starter", starter: starterName, ...res })
          return 0
        }
        let content: string
        if (v.stdin || v.file === "-") content = await readStdin()
        else {
          try {
            content = readFileSync(v.file!, "utf8")
          } catch (cause) {
            throw fail(`cannot read ${v.file}: ${text(cause)}`)
          }
        }
        if (!content.trim()) throw fail("welcome script is empty")
        try {
          validateWelcomeScript(content)
        } catch (cause) {
          throw fail(text(cause))
        }
        const res = await applyWelcomeChanges([{ key: "welcome.script", value: content }], { team })
        const bytes = Buffer.byteLength(content, "utf8")
        const where = res.kept ? (res.layer ? `the ${res.layer}'s, kept by the control plane` : "yours, kept by the control plane") : res.file!
        say(res.changed ? `${profileName}: custom welcome script saved (${bytes} bytes; ${where})` : `${profileName}: custom welcome script was already identical`)
        if (json) printJson({ profile: profileName, mode: "script", starter: root.profile(profileName).settings.welcome.starter ?? "default", bytes, ...res })
        return 0
      }

      if (action === "unset") {
        const given = parseArgs({ args: rest.slice(1), options: { team: { type: "boolean" }, json: { type: "boolean" } }, allowPositionals: true, strict: true })
        if (given.positionals.length) throw fail(`usage: ${prog} welcome unset [--team] [--json]`)
        const res = await applyWelcomeChanges(
          [
            { key: "welcome.script", value: undefined },
            { key: "welcome.starter", value: undefined },
          ],
          { team: given.values.team ?? false },
        )
        const where = res.kept ? (res.layer ? `the ${res.layer}'s, kept by the control plane` : "yours, kept by the control plane") : res.file!
        say(res.changed ? `${profileName}: welcome script and starter cleared (${where})` : `${profileName}: welcome script and starter were already unset`)
        if (given.values.json) printJson({ profile: profileName, unset: ["welcome.script", "welcome.starter"], ...res })
        return 0
      }

      if (action === "run") {
        const given = parseArgs({ args: rest.slice(1), options: { reset: { type: "boolean" }, json: { type: "boolean" } }, allowPositionals: true, strict: true })
        if (given.positionals.length !== 1) throw fail(`usage: ${prog} welcome run NAME [--reset] [--json]`)
        const sandboxName = given.positionals[0]!
        const res = await engine((e) => e.runWelcome(sandboxName, { reset: given.values.reset === true }), providerFor(sandboxName))
        if (res.code !== 0) {
          if (!given.values.json && res.log) console.error(res.log)
          const tail = res.log.split("\n").filter((l) => l.trim() && !l.startsWith("=====")).pop()
          throw fail(`welcome on ${sandboxName} failed (exit ${res.code})${tail ? `: ${tail}` : ""}; see /var/log/sbx-welcome.log`)
        }
        if (given.values.json) {
          printJson({ sandbox: sandboxName, profile: profileName, code: res.code, source: res.source, starter: res.starter, reset: res.reset, log: res.log })
          return 0
        }
        if (res.log) console.log(res.log)
        return 0
      }

      throw fail(
        `usage: ${prog} welcome starters [--json] | show [STARTER] [--json] | set [--starter NAME | --file FILE | --stdin] [--team] [--json] | unset [--team] [--json] | run NAME [--reset] [--json]`,
      )
    }
    case "plan": {
      const v = values({ repo: { type: "string", multiple: true }, clone: { type: "string" }, "image-id": { type: "string" }, volume: { type: "string", multiple: true }, "s3-mount": { type: "string", multiple: true }, gpu: { type: "string" }, timeout: { type: "string" }, "idle-minutes": { type: "string" }, workdir: { type: "string" }, "block-network": { type: "boolean" }, "egress-allow": { type: "string", multiple: true }, tag: { type: "string", multiple: true }, json: { type: "boolean" } }).values
      // Held to what `up` takes, so that a plan answers for the `up` with the same arguments.
      let tags: Record<string, string> | undefined
      try {
        tags = v.tag?.length ? Object.fromEntries(v.tag.map(parseTag)) : undefined
      } catch (cause) {
        throw fail(text(cause))
      }
      if (v.clone !== undefined && !isGitCloneMode(v.clone)) throw fail(`--clone is "full", "thin" or "blobless", not ${JSON.stringify(v.clone)}`)
      const clone: GitCloneMode | undefined = v.clone
      const volumes = (v.volume ?? []).map((spec) => { try { return parseVolumeFlag(spec) } catch (cause) { throw fail(text(cause)) } })
      const s3Mounts = (v["s3-mount"] ?? []).map((spec) => { try { return parseS3MountFlag(spec) } catch (cause) { throw fail(text(cause)) } })
      if (v.gpu !== undefined) {
        try { parseGpu(v.gpu) } catch (cause) { throw fail(text(cause)) }
      }
      let timeoutSeconds: number | undefined
      if (v.timeout !== undefined) {
        try { timeoutSeconds = parseDurationSeconds(v.timeout) } catch (cause) { throw fail(text(cause)) }
      }
      let idleMinutes: number | undefined
      if (v["idle-minutes"] !== undefined) {
        const parsed = Number(v["idle-minutes"].trim())
        if (!v["idle-minutes"].trim() || !Number.isFinite(parsed) || parsed < 0) {
          throw fail(`--idle-minutes must be 0 or greater (0 disables idle sleep), not ${JSON.stringify(v["idle-minutes"])}`)
        }
        idleMinutes = parsed
      }
      const plan = await engine((e) =>
        e.plan(name(), {
          ...(v.repo?.length ? { repo: v.repo[0]! } : {}),
          ...(v.repo && v.repo.length > 1 ? { repos: v.repo.slice(1) } : {}),
          ...(clone ? { clone } : {}),
          ...(v["image-id"] !== undefined ? { image: v["image-id"] } : {}),
          ...(volumes.length ? { volumes } : {}),
          ...(s3Mounts.length ? { s3Mounts } : {}),
          ...(v.gpu !== undefined ? { gpu: v.gpu } : {}),
          ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
          ...(idleMinutes !== undefined ? { idleMinutes } : {}),
          ...(v.workdir !== undefined ? { workdir: v.workdir } : {}),
          ...(v["block-network"] ? { blockNetwork: true } : {}),
          ...(v["egress-allow"]?.length ? { egressAllow: v["egress-allow"] } : {}),
        }),
      )
      if (v.json) {
        console.log(JSON.stringify({ ...plan, ...(tags ? { tags } : {}) }, null, 2))
        return 0
      }
      console.log(`${plan.sandbox} (profile ${plan.profile}, ${plan.provider})`)
      const cloneNote = plan.guest.env.SBX_GIT_CLONE && plan.guest.env.SBX_GIT_CLONE !== "full" ? ` (clone: ${plan.guest.env.SBX_GIT_CLONE})` : ""
      console.log(`  repos: ${plan.repo ?? "none"}${plan.repos.length ? `, and next to it ${plan.repos.join(", ")}` : ""}${cloneNote}`)
      if (tags) console.log(`  tags: ${Object.entries(tags).map(([key, value]) => `${key}=${value}`).join(", ")}`)
      const gpuNote = plan.resources.gpu ? `, GPU ${formatGpu(plan.resources)}` : ""
      const idleNote = plan.resources.idleMinutes !== undefined ? `, idle ${plan.resources.idleMinutes === 0 ? "off" : `${plan.resources.idleMinutes} m`}` : ""
      console.log(`  ${plan.resources.cpu} CPU, ${plan.resources.memoryMiB} MiB${gpuNote}, runtime ${plan.spec.runtime ?? "default"}${plan.resources.lifetimeLimit ? `, up to ${plan.resources.timeoutHours} h` : ""}${idleNote}`)
      const layers = plan.image.steps.map((s) => s.id).join(", ")
      console.log(
        plan.image.prebuilt !== undefined
          ? `  image: prebuilt, ${plan.image.prebuilt}\n    ${layers ? `it lacks ${plan.image.steps.length === 1 ? "the layer" : "the layers"} ${layers} of this profile, added on top (\`${prog} image bake\` makes an image that has them)` : "it has every layer of this profile"}`
          : `  image: ${plan.image.base} + ${layers}`,
      )
      console.log(`  environment: ${Object.keys(plan.spec.env).sort().join(", ")}`)
      console.log(`  egress headers added for: ${plan.spec.egress.map((r) => r.domain).join(", ") || "none"}`)
      if (plan.spec.outbound?.only) console.log(`  reaches only: ${[...plan.spec.outbound.allow, ...plan.spec.egress.map((r) => r.domain)].join(", ") || "nothing"}`)
      console.log(`  sidecars: ${plan.spec.sidecars.map((s) => `${s.name} (${s.memoryMiB} MiB${s.identityToken ? ", own identity" : ""})`).join(", ") || "none"}`)
      console.log(`  volumes: ${(plan.spec.volumes ?? []).map((v) => `${v.name}${v.subPath ? ` (its ${v.subPath})` : ""} at ${v.mountPath}${v.readOnly ? ", read-only" : ""}`).join(", ") || "none"}`)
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
      const rule = report.verdict
      const ago = rule ? duration(rule.seconds * 1000) : ""
      console.log(
        !rule ? "idle sleep is off (no sleep plugin)"
        : rule.state === "busy" ? `stays awake: in use (${rule.source})`
        : rule.state === "idle" ? `sleeps in ${duration(Math.max(0, rule.idleSeconds - rule.seconds) * 1000)} unless it is used: last used ${ago} ago (${rule.source}), and it sleeps after ${Math.floor(rule.idleSeconds / 60)}m without use`
        : rule.state === "sleep" ? `going to sleep: idle ${ago} (last use: ${rule.source})`
        : `going to sleep: awake ${ago}, close to the provider's lifetime limit`,
      )
      return 0
    }
    case "url": {
      const v = values({ json: { type: "boolean" } }).values
      // With the profile's gateway on, each port is also at an address of the control plane's,
      // which works while the sandbox sleeps (opening it wakes it).
      const gatewayOf = root.profile(profileName).gateway
      const record = gatewayOf ? store.all().find((sandbox) => sandbox.profile === profileName && sandbox.name === name()) : undefined
      const gateway = gatewayOf && record ? gatewayUrls(gatewayOf, record.name, publishedPorts(root.profile(profileName).settings, record.kind)) : []
      let urls: Array<{ name: string; url: string }> = []
      try {
        urls = await engine((e) => e.urls(name()))
      } catch (cause) {
        if (!gateway.length) throw cause
      }
      if (v.json) printJson({ sandbox: name(), urls: addresses(urls), ...(gatewayOf ? { gateway } : {}) })
      else {
        for (const { name: label, url } of urls) console.log(`${label.padEnd(12)} ${url}`)
        for (const { name: label, url } of gateway) console.log(`${`${label} (gateway)`.padEnd(12)} ${url}`)
      }
      return 0
    }
    case "inspect": {
      const v = values({ json: { type: "boolean" } }).values
      const details = await engine((e) => e.inspect(name()))
      if (v.json) {
        printJson({ sandbox: name(), ...details })
        return 0
      }
      console.log(`${name()}: boot ${details.boot ?? "state unknown"}`)
      console.log(`  setup scripts: ${details.setup ? `${details.setup.exitCode === 0 ? "succeeded" : `failed (exit ${details.setup.exitCode})`} at ${details.setup.at}` : "not run yet"}`)
      if (details.threads === null) console.log("  T3 threads: T3 did not answer, or is not in this sandbox")
      else {
        console.log(`  T3 threads: ${details.threads.length || "none"}`)
        for (const thread of details.threads) console.log(`    ${thread.status.padEnd(10)} ${thread.title}${thread.archived ? "  (archived)" : ""}`)
      }
      if (details.containers === null) console.log("  Docker: not in this sandbox")
      else {
        console.log(`  Docker containers: ${details.containers.length || "none"}`)
        for (const container of details.containers) console.log(`    ${container.name.padEnd(20)} ${container.image}  ${container.status}`)
      }
      return 0
    }
    case "preview": {
      const profile = root.profile(profileName)
      const previews = () => store.all().filter((sandbox) => sandbox.profile === profileName && sandbox.kind === "preview")
      const slug = (url: string | null) => /github\.com[:/]([^/]+\/[^/]+?)(?:\.git)?$/.exec(url ?? "")?.[1]
      const noted = (sandbox: string) => (store.plugin(sandbox, "core").get().preview ?? {}) as { branch?: string; pr?: number }

      if (rest[0] === "ls") {
        const listing = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" } }, strict: true }).values
        await engine((e) => e.sync)
        if (listing.json) {
          printJson({ profile: profileName, previews: previews().map((preview) => ({ ...reportOf(preview), pr: noted(preview.name).pr ?? null })) })
          return 0
        }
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
        } else if (!doomed.length) throw fail(`usage: ${prog} preview rm NAME... | ${prog} preview rm --closed`)
        for (const sandbox of doomed) {
          if (store.get(sandbox)?.kind !== "preview") throw fail(`${sandbox} is not a preview; \`${prog} rm ${sandbox}\` removes a sandbox`)
        }
        // A preview is made again from its branch at any time: no question about threads in it.
        await engineEach(doomed, (e, sandbox) => e.rm(sandbox, { force: true }))
        for (const sandbox of doomed) host?.onSandboxMutated?.(profileName, sandbox)
        return 0
      }

      const v = values({ name: { type: "string" }, pr: { type: "string" }, pair: { type: "boolean" }, comment: { type: "boolean" }, "no-open": { type: "boolean" }, json: { type: "boolean" } })
      if (!profile.settings.repo) throw fail(`profile ${profileName} has no repo to preview: give it one ([sandbox] repo), or run this in a repo that has a sandbox config`)
      const here = root.repo?.root ?? process.cwd()
      const branch = v.positionals[0] ?? (await currentBranch(here))
      if (!branch) throw fail(`which branch? \`${prog} preview BRANCH\`, or run it in a checkout that is on one`)
      const head = await remoteHead(repoUrl(profile.settings.repo), branch)
      if (!head) throw fail(`${branch} is not on ${profile.settings.repo}: a preview is made from what was pushed, so push the branch first`)
      if (!v.positionals[0] && (await localHead(here)) !== head) say(`note: your checkout of ${branch} differs from what is pushed (${head.slice(0, 7)}); the preview shows what is pushed`)
      const repo = slug(repoUrl(profile.settings.repo))
      const pr = v.values.pr ? Number(v.values.pr) : repo ? (await pullRequestFor(repo, branch))?.number : undefined
      const sandbox = v.values.name ?? previewName(branch, pr)
      // A preview that exists is brought up to date where it is; a new one is made on --provider, else the profile's own.
      await quietly(v.values.json, () => engine((e) => e.preview(sandbox, { branch, head, ...(pr ? { pr } : {}), pair: v.values.pair ?? false, open: !v.values["no-open"] }), providerFor(sandbox)))
      host?.onSandboxMutated?.(profileName, sandbox)
      const urls = await engine((e) => e.urls(sandbox, { refresh: false }), providerFor(sandbox))
      const wakeUrl = profile.settings.preview.wakeUrl
      if (v.values.json) printJson({ sandbox: reportOf(store.get(sandbox)!), urls: addresses(urls), branch, head, pr: pr ?? null, ...(wakeUrl ? { wakeUrl: `${wakeUrl}/${sandbox}` } : {}) })
      else if (wakeUrl) console.log(`  a link that wakes it: ${wakeUrl}/${sandbox}`)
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
      const v = values({ json: { type: "boolean" } }).values
      const profile = onProvider(root.profile(profileName), asked)
      // A note, never something to fix: whether this machine's coding agents know how to drive sbx.
      const skill = async (): Promise<Finding[]> => {
        const { status } = await import("./skill/install.ts")
        const found = (() => {
          try {
            return status("user").agents.filter((agent) => agent.detected)
          } catch {
            return []
          }
        })()
        const behind = found.filter((agent) => agent.state !== "current")
        if (!found.length) return []
        const names = (list: typeof found) => list.map((agent) => agent.name).join(", ")
        return [{ level: "info", label: behind.length ? `coding agents on this machine: the sbxctl skill is not installed, or is out of date, for ${names(behind)}: \`${prog} skill setup\` installs or updates it, when you want that` : `coding agents on this machine: the sbxctl skill is installed for ${names(found)}` }]
      }
      // A profile with several providers is checked on each of them, unless one is asked for.
      // Whether it is ready is about the one asked for, else the one a new sandbox is made on.
      const others = asked === undefined ? providersOf(profile).slice(1) : []
      const [mine, ...theirs] = await Promise.all([
        engine((e) => e.doctor),
        ...others.map((other) => engine((e) => e.doctor, other.name).catch((e): ReadonlyArray<Finding> => [{ level: "fix", label: `${other.description}: check failed`, fix: text(e) }])),
      ])
      // On a control plane that makes each person's AWS roles, and a profile that takes one: how they stand.
      const roles = async (): Promise<Finding[]> => {
        if (!served() || !root.toml) return []
        const { rolesEnv } = await import("./control/person-roles.ts")
        const path = rolesEnv().path
        const toml = root.toml as Record<string, any>
        const arn = String(toml.profiles?.[profileName]?.aws?.role_arn ?? toml.defaults?.aws?.role_arn ?? "")
        if (typeof path !== "string" || !path || !arn.includes(`:role${path}`)) return []
        const { catalogStateOf } = await import("./core/toml.ts")
        const { readRolesStatus } = await import("./control/person-roles.ts")
        const state = catalogStateOf(toml, root.path)
        const status = state ? await readRolesStatus(state).catch(() => undefined) : undefined
        if (!status) return [{ level: "fix", label: `AWS roles for each person (${path}): not made yet`, fix: "the control plane makes them when it starts and every 10 minutes: its log says why it has not (`sbx team settings` too)" }]
        if (status.ok) return [{ level: "ok", label: `AWS roles for each person: ${status.roles.length} under ${path} (${status.at})` }]
        return [{ level: "fix", label: `AWS roles for each person (${path}): IAM refused the control plane`, fix: `${status.errors.slice(0, 3).join("; ")}${status.errors.length > 3 ? ` and ${status.errors.length - 3} more` : ""}. Its role needs to make roles under ${path} (\`sbx team settings\` lists every refusal)` }]
      }
      const findings = [...mine!, ...(await roles()), ...(await skill())]
      const ready = !findings.some((f) => f.level === "fix")
      // Under another provider: only what differs from the profile's own (its credentials, its setup, its secrets).
      const told = (f: Finding) => findings.some((own) => own.level === f.level && own.label === f.label && own.fix === f.fix)
      const elsewhere = others.map((other, i) => ({ name: other.name, provider: other.description, ready: !theirs[i]!.some((f) => f.level === "fix"), findings: theirs[i]!.filter((f) => !told(f)) }))
      if (v.json) {
        printJson({
          profile: profile.name, provider: profile.provider.description, ready, findings,
          ...(elsewhere.length ? { otherProviders: elsewhere } : {}),
          ...(profile.ignored?.length ? { ignoredOfYours: profile.ignored } : {}),
        })
        return ready ? 0 : 1
      }
      const list = (found: ReadonlyArray<Finding>) => {
        for (const f of found) {
          const tag = f.level === "ok" ? "ok " : f.level === "fix" ? "FIX" : "-- "
          console.log(`  ${tag}  ${f.label}${f.level === "fix" && f.fix ? `\n         → ${f.fix}` : ""}`)
        }
      }
      console.log(`profile ${profile.name}: ${profile.provider.description}`)
      list(findings)
      for (const other of elsewhere) {
        console.log(`with --provider ${other.name}: ${other.provider}`)
        list(other.findings)
      }
      if (profile.ignored?.length) {
        const why = !profile.locked?.length
          ? "a shared profile's sandboxes are everyone's"
          : profile.shared
            ? "a shared profile's sandboxes are everyone's, or locked in its config"
            : "locked in its config"
        console.log(`  --   yours, ignored here (${why}): ${profile.ignored.join(", ")}`)
      }
      const unready = elsewhere.filter((other) => !other.ready).map((other) => `--provider ${other.name}`)
      console.log(!ready ? "\nnot ready: fix the items above" : unready.length ? `\nready, but not with ${unready.join(" or ")}: fix the items under it` : "\nready")
      return ready ? 0 : 1
    }
    case "wake": {
      const given = values({ cron: { type: "string" }, tz: { type: "string" }, at: { type: "string" }, off: { type: "boolean" }, due: { type: "boolean" }, run: { type: "boolean" }, json: { type: "boolean" } })
      const v = given.values
      const [sandbox, extra] = given.positionals
      const usage = `usage: ${prog} wake NAME [--cron "M H DOM MON DOW"] [--at TIME] [--tz ZONE] | ${prog} wake NAME --off | ${prog} wake [--json] | ${prog} wake --due | ${prog} wake --run`
      if (extra !== undefined) throw fail(usage)
      const setting = v.cron !== undefined || v.at !== undefined
      const now = Date.now() / 1000
      const ago = (run: WakeRun) => `${duration((now - run.at) * 1000)} ago, by ${run.by} on ${run.host}`
      /** Whether anything acts on the profile's schedules: the last run of `wake --due`, if it is recent. */
      const acting = async (of: string, on?: string): Promise<WakeRun | null> => {
        const run = await runEngine(of, (e) => e.lastRun, on).catch(() => null)
        return run && now - run.at < 300 ? run : null
      }
      const unwatched = (of: string) => {
        let has = false
        let shared = false
        try {
          has = root.profile(of).cron !== undefined
          shared = root.profile(of).shared
        } catch {}
        // Through a control plane, which acts on the schedules of the shared profiles it serves itself.
        if (served() && shared && !has) return `profile ${of}'s control plane acts on its schedules every minute, but has not for the last 5 minutes, so they are kept and not acted on now: whoever runs the control plane finds why in its log`
        const how = has
          ? `\`${prog} cron setup -p ${of}\` sets up its cron, and \`${prog} cron status -p ${of}\` says why one that is set up does not run`
          : shared
            ? `give the profile a cron provider (cron.provider, then \`${prog} cron setup -p ${of}\`), or run that command every minute from the cron of a machine that is always on`
            : `profile ${of} is not shared, so only this machine knows its sandboxes: run that command every minute from this machine's own cron, which has to be on at the time`
        return `nothing runs \`${prog} wake --due -p ${of}\` right now, so its schedules are kept but not acted on: ${how}`
      }

      // A run of the profile's own schedule, now, beside its cron line.
      if (v.run) {
        if (sandbox !== undefined || setting || v.off || v.due || v.tz) throw fail(`--run takes no sandbox and no schedule: it makes one run of profile ${profileName}'s [schedule] now`)
        const plan = root.profile(profileName).settings.schedule
        if (!plan) throw fail(`profile ${profileName} has no [schedule] to run: \`${prog} profile set ${profileName} schedule.cron "0 3 * * *"\` gives it one (\`${prog} skill show schedules\`)`)
        if (served()) {
          const { account } = await import("./core/shared.ts")
          // A run is made with its owner's sign-ins: nobody else's hand starts one.
          if (!plan.owner || account(plan.owner) !== account(servedUser() ?? "")) throw fail(plan.owner ? `profile ${profileName}'s runs are ${plan.owner}'s (schedule.owner), so only they start one` : `profile ${profileName}'s runs are nobody's: schedule.owner says whose they are, and they start one`)
        }
        const outcomes = await quietly(true, () => runEngine(profileName, (e) => e.scheduledRuns(now, { asked: true })))
        // The run asked for is the last thing said: before it come old runs' sandboxes, removed or not.
        const made = outcomes.at(-1)
        const { runEnds } = await import("./core/wake.ts")
        const next = made?.outcome === "made" ? runEnds(prog, profileName, made.sandbox) : undefined
        if (v.json) printJson({ profile: profileName, outcomes, ...(next ? { next } : {}) })
        else if (made) console.log(`${made.sandbox}  ${made.outcome}${made.error ? `  ${made.error}` : ""}`)
        if (next && !v.json) say(next)
        if (made?.outcome === "busy") say(`the last run, ${made.sandbox}, is still going: ask again when it is over`)
        return made?.outcome === "made" ? 0 : 1
      }

      // Wake what is due: what a cron runs every minute. On each of the profile's providers.
      if (v.due) {
        if (sandbox !== undefined || setting || v.off) throw fail(`--due takes no sandbox and no schedule: it wakes whichever sandboxes of profile ${profileName} are due now`)
        const profile = root.profile(profileName)
        const outcomes: WakeOutcome[] = []
        // Run by a control plane: one maker's sandboxes, as them (control/server.ts).
        const { WAKE_UNOWNED } = await import("./core/served.ts")
        const { account } = await import("./core/shared.ts")
        const maker = servedWakeFor()
        const only = maker === undefined ? undefined : (s: Sandbox) => (s.owner ? account(s.owner) === maker : maker === WAKE_UNOWNED)
        await quietly(true, async () => {
          for (const one of providersOf(profile)) {
            try {
              outcomes.push(...(await runEngine(profileName, (e) => e.wakeDue(now, only), one.name)))
            } catch (e) {
              // A provider this machine cannot reach is said, and the others still get their turn.
              if (!store.all().some((s) => s.profile === profileName && s.plugins.core?.wake && (s.plugins.core?.provider ?? profile.provider.name) === one.name)) continue
              outcomes.push({ sandbox: `(${one.name})`, outcome: "failed", error: text(e).split("\n")[0]! })
              say(`${one.name}: ${text(e).split("\n")[0]}`)
            }
          }
          // The profile's own runs ([schedule]), on its own provider, as the person they are for.
          const plan = profile.settings.schedule
          if (maker === undefined || maker === (plan?.owner ? account(plan.owner) : WAKE_UNOWNED)) {
            try {
              outcomes.push(...(await runEngine(profileName, (e) => e.scheduledRuns(now))))
            } catch (e) {
              outcomes.push({ sandbox: `(${profileName} schedule)`, outcome: "failed", error: text(e).split("\n")[0]! })
              say(`${profileName}'s schedule: ${text(e).split("\n")[0]}`)
            }
          }
        })
        if (v.json) printJson({ profile: profileName, outcomes })
        else if (!outcomes.length) console.log(`nothing is due in profile ${profileName}`)
        else for (const o of outcomes) console.log(`${o.sandbox}  ${o.outcome}${o.error ? `  ${o.error}` : ""}`)
        return outcomes.some((o) => o.outcome === "failed") ? 1 : 0
      }

      // Every sandbox with a schedule, of every profile.
      if (sandbox === undefined) {
        if (setting || v.off || v.tz) throw fail(usage)
        await Promise.all(root.names.map((n) => root.preloadProfile?.(n)))
        await syncShared()
        const scheduled = store.all().filter((s) => wakeReport(s) !== null)
        // And the profiles that make a sandbox for each run ([schedule]): theirs is no sandbox's.
        const schedules = root.names.flatMap((name) => {
          if (closedTo(root, name) && !servedAdmin()) return []
          try {
            const plan = scheduleReport(root.profile(name).settings.schedule, now)
            return plan ? [{ profile: name, ...plan }] : []
          } catch {
            return []
          }
        })
        const profiles = [...new Set([...scheduled.map((s) => s.profile), ...schedules.map((s) => s.profile)])]
        const runs = await Promise.all(profiles.map(async (of) => ({ profile: of, run: await acting(of) })))
        if (v.json) {
          printJson({
            wakes: scheduled.map((s) => ({ sandbox: s.name, profile: s.profile, status: s.status, ...wakeReport(s)! })),
            // Profiles whose scheduled job gets a new sandbox each time.
            schedules,
            // For each profile with a schedule: whether something acts on it.
            profiles: runs.map(({ profile: of, run }) => ({ profile: of, acting: run !== null, lastRun: run ? { at: new Date(run.at * 1000).toISOString(), by: run.by, host: run.host } : null })),
          })
          return 0
        }
        for (const s of schedules) console.log(`profile ${s.profile} makes a sandbox for its job on "${s.cron}" (${s.tz})${s.owner ? `, as ${s.owner}` : ""}; next: ${s.next ? since(Date.parse(s.next) / 1000) : "never"}. Now: \`${prog} wake --run -p ${s.profile}\``)
        if (!scheduled.length && !schedules.length) {
          console.log(`no sandbox wakes on a schedule. \`${prog} wake NAME --cron "0 8 * * 1-5" --tz America/Los_Angeles\` gives one a schedule`)
          return 0
        }
        const wide = Math.max(18, ...scheduled.map((s) => s.name.length))
        const profileWide = Math.max(12, ...scheduled.map((s) => s.profile.length))
        if (scheduled.length) console.log(`${"NAME".padEnd(wide)} ${"PROFILE".padEnd(profileWide)} ${"STATUS".padEnd(8)} ${"NEXT".padEnd(12)} SCHEDULE`)
        for (const s of scheduled) {
          const w = wakeReport(s)!
          const what = [w.cron ? `${w.cron} (${w.tz})` : "", w.at ? `once at ${since(Date.parse(w.at) / 1000)}` : ""].filter(Boolean).join(", ")
          console.log(`${s.name.padEnd(wide)} ${s.profile.padEnd(profileWide)} ${s.status.padEnd(8)} ${(w.next ? since(Date.parse(w.next) / 1000) : "-").padEnd(12)} ${what}${w.error ? `  (last time: ${w.error})` : ""}`)
        }
        for (const { profile: of, run } of runs) say(run ? `profile ${of}: \`${prog} wake --due\` last ran ${ago(run)}` : unwatched(of))
        return 0
      }

      if (!store.get(sandbox)) await runEngine(profileName, (e) => e.sync).catch(() => {})
      if (v.off && setting) throw fail(`--off takes the schedule away; leave out --cron and --at with it`)
      if (v.tz !== undefined && !setting) throw fail(`--tz says which zone --cron or --at is in: give one of them with it`)
      let change: { cron?: string; tz?: string; at?: number } | null | undefined
      if (v.off) change = null
      else if (setting) {
        try {
          if (v.tz !== undefined) checkZone(v.tz)
          if (v.cron !== undefined) parseCron(v.cron)
          const at = v.at !== undefined ? parseWhen(v.at, now, v.tz) : undefined
          if (at !== undefined && at <= now) throw new Error(`--at ${v.at} is in the past`)
          // Each option changes what it names; the rest of the schedule stays (a cron line keeps a
          // single time that is still to come, and the other way round).
          const had = scheduleOf(store.get(sandbox)?.plugins.core?.wake)
          const cron = v.cron !== undefined ? { cron: v.cron.trim().split(/\s+/).join(" "), tz: v.tz ?? "UTC" } : had?.cron ? { cron: had.cron, tz: had.tz ?? "UTC" } : {}
          const once = at ?? (had?.at !== undefined && had.at > now ? had.at : undefined)
          change = { ...cron, ...(once !== undefined ? { at: once } : {}) }
        } catch (cause) {
          throw fail(text(cause))
        }
      }
      // A sandbox setting its own schedule (its own sbx, through the control plane): noted as its.
      const caller = sandboxCaller()?.sandbox
      if (caller && caller !== sandbox) throw fail(`a sandbox sets its own schedule only, not ${sandbox}'s`)
      if (change !== undefined) await engine((e) => e.schedule(sandbox, change!, caller ? `sandbox ${caller}` : undefined), providerFor(sandbox))
      else await engine((e) => e.sync.pipe(Effect.andThen(Effect.sync(() => {}))), providerFor(sandbox))
      const now_ = store.get(sandbox)
      if (!now_) throw fail(`no sandbox named ${sandbox}`)
      const report = wakeReport(now_)
      const run = await acting(now_.profile, providerFor(sandbox))
      // In this machine's zone, and as a moment anyone can read.
      const here = Intl.DateTimeFormat().resolvedOptions().timeZone || "this machine's zone"
      const when = (iso: string | null) => (iso ? `${since(Date.parse(iso) / 1000)} ${here} (${iso})` : "never")
      const line = !report
        ? `${sandbox} has no scheduled wake: it wakes when someone wakes it (\`${prog} up ${sandbox}\` does that now)`
        : `${sandbox} wakes ${[report.cron ? `on "${report.cron}" (${report.tz})` : "", report.at ? `once at ${when(report.at)}` : ""].filter(Boolean).join(", and ")}; next: ${when(report.next)}`
      if (change !== undefined) say(change === null ? `${sandbox}: its schedule is taken away` : line)
      if (report && !run) say(`note: ${unwatched(now_.profile)}`)
      if (v.json) printJson({ sandbox, wake: report, acting: run !== null })
      else if (change === undefined) {
        console.log(line)
        if (report?.last) console.log(`  last acted on: ${when(report.last)}${report.error ? `; it failed: ${report.error}` : ""}`)
        if (run) console.log(`  \`${prog} wake --due\` last ran ${ago(run)}`)
      }
      return 0
    }
    // A secret kept with the profile's provider: a person's own (`p.<account>.NAME`), or with
    // --team one for everyone. Anything else after `secret` is a plugin's (`secret github`).
    case "secret": {
      // What each provider kept, moved into the one store of sandbox secrets, and taken away there.
      if (rest[0] === "migrate") {
        const given = parseArgs({ args: rest.slice(1), options: { "dry-run": { type: "boolean" }, "keep-copies": { type: "boolean" }, json: { type: "boolean" } }, allowPositionals: false, strict: true })
        const keepCopies = given.values["keep-copies"] === true
        const profile = root.profile(profileName)
        // Before the store is turned on, copies may go into it (so that no sandbox finds it empty
        // when it is); taking them away from the providers waits until it is on.
        const store = profile.secretStore ?? (keepCopies ? profile.secretStoreAt : undefined)
        if (!store) {
          throw fail(
            profile.secretStoreAt
              ? `profile ${profileName} does not use the one store of sandbox secrets yet: first copy what its providers keep into it (\`${prog} secret migrate --keep-copies --dry-run\`, then without --dry-run), then turn it on (\`${prog} profile set ${profileName} sandbox_secrets.store aws\`), then move them (\`${prog} secret migrate\`)`
              : `profile ${profileName} has no one store of sandbox secrets ([sandbox_secrets]): its sandboxes' secrets are its providers'`,
          )
        }
        if (served() && !servedAdmin()) throw fail(`moving profile ${profileName}'s secrets is for an admin of the control plane (\`${prog} team ls\` says who they are)`)
        // A provider another profile uses without the store still gives sandboxes its copies.
        const mine = new Set(providersOf(profile).map((one) => one.description))
        const sharing: string[] = []
        for (const other of root.names) {
          if (other === profileName) continue
          let theirs: ProfileConfig
          try {
            theirs = root.profile(other)
          } catch (cause) {
            // One that can't be read here may well use the same provider: its copies stay.
            if (!keepCopies) throw fail(`profile ${other} can't be read here (${text(cause)}), so whether it still reads these providers' copies is not known: put it right first, or copy them into the store and leave them: \`${prog} secret migrate --keep-copies\``)
            continue
          }
          if (!theirs.secretStore && providersOf(theirs).some((one) => mine.has(one.description))) sharing.push(other)
        }
        if (sharing.length && !keepCopies) {
          throw fail(`profile${sharing.length > 1 ? "s" : ""} ${sharing.join(", ")} use${sharing.length > 1 ? "" : "s"} the same provider without the one store, and ${sharing.length > 1 ? "their" : "its"} sandboxes still read the copies this would take away: turn the store on for ${sharing.length > 1 ? "them" : "it"} first (\`${prog} profile set NAME sandbox_secrets.store aws\`), or copy them into the store and leave them there for now: \`${prog} secret migrate --keep-copies\``)
        }
        const { migrateSecrets } = await import("./core/migrate-secrets.ts")
        const { secretOwner } = await import("./core/plugin.ts")
        const { personSecret } = await import("./plugins/github/index.ts")
        const { account } = await import("./core/shared.ts")
        // The team's that sbx uses: what sandboxes are given, and what plugins read where the
        // credentials are (S3 Connect's link secret).
        const used = new Set([...(await engine((e) => Effect.promise(() => e.edgeSecretNames()))), ...(await engine((e) => Effect.succeed(e.context.registry.usedSecrets ?? [])))])
        const personal = await engine((e) => Effect.succeed([...(e.context.registry.personSecrets ?? []), personSecret]))
        const whose = (name: string): "team" | "person" | null => {
          const of = secretOwner(name, account(), personal)
          if (of !== "team") return "person"
          return used.has(name) ? "team" : null
        }
        // Without the store yet, the providers' own calls are their copies.
        const providers = providersOf(profile).map((def) => ({
          name: def.name,
          within: <A,>(use: (copies: import("./core/migrate-secrets.ts").ProviderCopies) => Promise<A>) =>
            runProvider(
              profileName,
              (provider) => {
                const copies = provider.providerCopies ?? (provider.secretStore ? undefined : { description: provider.description, ...(provider.listSecrets ? { list: provider.listSecrets } : {}), has: provider.hasSecret, read: provider.readSecret, ...(provider.deleteSecret ? { remove: provider.deleteSecret } : {}) })
                if (!copies) return Effect.fail(fail(`${def.description} keeps no secrets of its own here`))
                const run = <B,>(effect: Effect.Effect<B, SbxError>) => Effect.runPromise(effect)
                return Effect.tryPromise({
                  try: () =>
                    use({
                      ...(copies.list ? { list: () => run(copies.list!) } : {}),
                      ...(copies.has ? { has: (name: string) => run(copies.has!(name)) } : {}),
                      read: (name: string) => run(copies.read(name)),
                      ...(copies.remove ? { remove: (name: string) => run(copies.remove!(name)) } : {}),
                    }),
                  catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
                })
              },
              def.name,
            ),
        }))
        const drops = await engine((e) => Effect.succeed(e.context.registry.migrateDrop ?? []))
        const drop = { applies: (name: string) => drops.some((one) => one.applies(name)), why: (name: string, values: Readonly<Record<string, string>>) => drops.map((one) => (one.applies(name) ? one.why(name, values) : null)).find(Boolean) ?? null }
        const report = await migrateSecrets({ store, providers, whose, drop, dryRun: given.values["dry-run"] === true, keepCopies })
        if (given.values.json) printJson({ profile: profileName, ...report })
        else {
          const verb = report.dryRun ? "would" : "did"
          for (const one of report.secrets) {
            const where = one.providers.join(", ")
            if (one.error) say(`${one.name}: left where it was (${where}): ${one.error}`)
            else {
              const what =
                one.action === "moved" ? `moved into the store from ${where}`
                : one.action === "in store" ? "already in the store"
                : one.action === "would move" ? `would move into the store from ${where}`
                : one.action === "would keep the store's" ? "the store already has it; would keep the store's"
                : `${one.action === "dropped" ? "not kept in the store" : "would not be kept in the store"}: ${one.reason}`
              say(`${one.name} (${one.whose === "person" ? "a person's" : "the team's"}): ${what}${one.removed.length ? `; ${report.dryRun ? "would take away" : "took away"} the copy with ${one.removed.join(", ")}` : report.keepCopies ? `; the copy with ${where} is left there` : ""}`)
            }
          }
          if (!report.secrets.length) say(`nothing to move: no provider of ${profileName} keeps a copy of a sandbox secret`)
          if (report.leftAlone) say(`${report.leftAlone} other secret${report.leftAlone === 1 ? "" : "s"} the providers keep ${report.leftAlone === 1 ? "is" : "are"} not one this profile uses, and ${verb === "would" ? "would be" : "were"} left as ${report.leftAlone === 1 ? "it is" : "they are"}: ${report.others.join(", ")} (one another profile on the same provider uses is moved by migrating that one)`)
          if (report.unlisted.length) say(`${report.unlisted.join(", ")} can't list what ${report.unlisted.length > 1 ? "they keep" : "it keeps"}: move ${report.unlisted.length > 1 ? "their" : "its"} copies by hand`)
          if (report.dryRun && report.secrets.length) say(`run it without --dry-run to do it`)
        }
        return report.secrets.some((one) => one.error) ? 1 : 0
      }
      if (rest[0] !== "set" && rest[0] !== "has" && rest[0] !== "rm") break
      const given = parseArgs({ args: rest.slice(1), options: { team: { type: "boolean" }, json: { type: "boolean" } }, allowPositionals: true, strict: true })
      const [secretName, ...more] = given.positionals
      if (!secretName || more.length) throw fail(`usage: ${prog} secret ${rest[0]} NAME [--team] [--json]`)
      if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,60}$/.test(secretName)) throw fail(`a secret's name is letters, digits, dashes and underscores, not ${JSON.stringify(secretName)}`)
      const { ownSecret } = await import("./core/plugin.ts")
      const { account } = await import("./core/shared.ts")
      const kept = given.values.team ? secretName : ownSecret(account(), secretName)
      const whose = given.values.team ? "the team's" : "yours"
      // With every provider the profile makes sandboxes on, or the one --provider names: a sandbox
      // reads its secrets where it runs, so one kept with only the first is missing on the others.
      const profile = root.profile(profileName)
      const known = providersOf(profile)
      // With the one store of sandbox secrets it is kept there, once, whichever provider a sandbox runs on.
      const store = profile.secretStore
      const targets = store ? known.slice(0, 1) : asked !== undefined ? known.filter((p) => p.name === asked) : known
      const onEach = async <A>(act: (provider: Engine["context"]["provider"]) => Promise<A>) => {
        const done: Array<{ provider: string; description: string; value: A }> = []
        for (const target of targets) {
          const value = await engine((e) => Effect.tryPromise({ try: () => act(e.context.provider), catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)) }), target.name)
          done.push(store ? { provider: "store", description: store.description, value } : { provider: target.name, description: target.description, value })
        }
        return done
      }
      const where = (list: ReadonlyArray<{ description: string }>) => list.map((p) => p.description).join(" and ")
      if (rest[0] === "has") {
        const each = await onEach((provider) => provider.hasSecret(kept))
        const has = each.every((p) => p.value)
        const missing = each.filter((p) => !p.value)
        if (given.values.json) printJson({ profile: profileName, name: secretName, team: given.values.team ?? false, secret: kept, has, providers: each.map((p) => ({ provider: p.provider, has: p.value })) })
        else console.log(has ? `${kept} is kept (${whose}) with ${where(each)}` : missing.length < each.length ? `${kept} is kept with ${where(each.filter((p) => p.value))}, not with ${where(missing)}: \`${prog} secret set ${secretName}\` keeps it with all of them` : `${kept} is not kept`)
        return has ? 0 : 1
      }
      if (rest[0] === "rm") {
        const each = await onEach((provider) => {
          if (!provider.deleteSecret) throw fail(`${provider.description} can't take a secret away: remove ${kept} there yourself`)
          return provider.deleteSecret(kept)
        })
        const removed = each.some((p) => p.value)
        say(removed ? `removed ${kept} (${whose}) from ${where(each.filter((p) => p.value))}; a sandbox already running keeps what it was given` : `${kept} is not kept: nothing to remove`)
        if (given.values.json) printJson({ profile: profileName, name: secretName, team: given.values.team ?? false, secret: kept, removed, providers: each.map((p) => ({ provider: p.provider, removed: p.value })) })
        return 0
      }
      const values: Record<string, string> = {}
      for (const line of (await readStdin()).split("\n")) {
        if (!line.trim()) continue
        const found = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line)
        if (!found) throw fail(`a secret is given on stdin as KEY=VALUE lines (KEY: letters, digits and underscores); this line is not one, and nothing was kept`)
        values[found[1]!] = found[2]!
      }
      if (!Object.keys(values).length) throw fail(`nothing on stdin: a secret is given as KEY=VALUE lines, e.g. printf 'LINEAR_API_KEY=%s\\n' "$KEY" | ${prog} secret set ${secretName}`)
      const each = await onEach((provider) => provider.putSecret(kept, values))
      say(`kept ${Object.keys(values).join(", ")} as ${kept} (${whose}) with ${where(each)}${given.values.team ? "" : `; a profile names it "p.{person}.${secretName}"`}`)
      if (given.values.json) printJson({ profile: profileName, name: secretName, team: given.values.team ?? false, secret: kept, keys: Object.keys(values), providers: each.map((p) => p.provider) })
      return 0
    }
    case "webhook": {
      const { runWebhookCommand } = await import("./control/webhook-commands.ts")
      const { webhookVerifiersOf } = await import("./plugins/webhooks/index.ts")
      return runWebhookCommand({
        verifiers: webhookVerifiersOf(root.profile(profileName).plugins),
        ...(root.describe ? {} : { code: root.path }),
        receive: async (hooks, id, request) => (await import("./control/webhooks.ts")).receiveWebhook(hooks, id, request, () => webhookVerifiersOf(root.profile(profileName).plugins), say, () => {}, { test: true }),
        prog,
        profile: profileName,
        rest,
        readStdin,
        takesRuns: () => root.profile(profileName).settings.endpoint !== undefined,
        schedule: () => root.profile(profileName).settings.schedule,
        sandbox: async (wanted) => {
          await runEngine(profileName, (e) => e.sync)
          const found = store.get(wanted)
          if (!found || found.profile !== profileName) return undefined
          // Where each sees only their own, someone else's is not there to wake.
          const { sandboxVisibleToCurrentCaller } = await import("./core/shared.ts")
          if (!sandboxVisibleToCurrentCaller(root.profile(profileName).settings.visibility, found.owner)) return undefined
          return { owner: found.owner }
        },
      })
    }
    case "tag": {
      const given = values({ rm: { type: "string", multiple: true }, json: { type: "boolean" } })
      const [sandbox, ...pairs] = given.positionals
      if (!sandbox) throw fail(`usage: ${prog} tag NAME [KEY=VALUE...] [--rm KEY] [--json]`)
      let set: Record<string, string> = {}
      const remove = given.values.rm ?? []
      try {
        set = Object.fromEntries(pairs.map(parseTag))
        for (const key of remove) {
          if (Object.hasOwn(set, tagKey(key))) throw new Error(`tag ${key} is both set and taken away: which is it?`)
        }
      } catch (cause) {
        throw fail(text(cause))
      }
      const changing = pairs.length > 0 || remove.length > 0
      // One this machine never saw may be a teammate's: read the shared ones first.
      if (!store.get(sandbox)) await runEngine(profileName, (e) => e.sync).catch(() => {})
      if (changing) await engine((e) => e.tag(sandbox, set, remove), providerFor(sandbox))
      else await engine((e) => e.sync.pipe(Effect.andThen(Effect.sync(() => {}))), providerFor(sandbox))
      const now_ = store.get(sandbox)
      if (!now_) throw fail(`no sandbox named ${sandbox}`)
      const { tags } = sandboxReport(now_)
      const line = Object.keys(tags).length ? `${sandbox}: ${tagsLine(tags)}` : `${sandbox} has no tags (\`${prog} tag ${sandbox} KEY=VALUE\` gives it one)`
      if (changing) say(line)
      if (given.values.json) printJson({ sandbox, tags })
      else if (!changing) console.log(line)
      return 0
    }
    case "repos": {
      const given = values({ add: { type: "string", multiple: true }, rm: { type: "string", multiple: true }, json: { type: "boolean" } })
      const [sandbox, extra] = given.positionals
      if (!sandbox || extra !== undefined) throw fail(`usage: ${prog} repos NAME [--add REPO[#BRANCH]]... [--rm REPO]... [--json]`)
      const add = given.values.add ?? []
      const remove = given.values.rm ?? []
      // One this machine never saw may be a teammate's: read the shared ones first.
      if (!store.get(sandbox)) await execute(withEngine(root, store, profileName, (e) => e.sync)).catch(() => {})
      const changing = add.length > 0 || remove.length > 0
      const done = changing ? await engine((e) => e.repos(sandbox, add, remove), providerFor(sandbox)) : null
      if (!changing) await engine((e) => e.sync.pipe(Effect.andThen(Effect.sync(() => {}))), providerFor(sandbox))
      const now_ = store.get(sandbox)
      if (!now_) throw fail(`no sandbox named ${sandbox}`)
      const report = sandboxReportOf(root)(now_)
      const own = reposOf(now_)
      if (given.values.json) {
        printJson({ sandbox, repo: report.repo, own, repos: report.repos, ...(done ? { added: done.added, removed: done.removed, cloned: done.cloned } : {}) })
      } else if (!changing) {
        console.log(`${sandbox}: ${report.repo ?? "no main repo"} in ${report.workdir}`)
        for (const spec of report.repos) console.log(`  ${spec}  /work/${repoDirname(spec)}${own.includes(spec) ? "" : "  (the profile's)"}`)
        if (!report.repos.length) console.log(`  nothing next to it (\`${prog} repos ${sandbox} --add REPO\` adds one)`)
      }
      return 0
    }
    case "cron": {
      const given = values({ json: { type: "boolean" } })
      const v = given.values
      const action = given.positionals.join(" ")
      if (!["setup", "status", "rm"].includes(action)) throw fail(`usage: ${prog} cron setup [--json] | ${prog} cron status [--json] | ${prog} cron rm [--json]`)
      const profile = root.profile(profileName)
      const cron = profile.cron
      const now = Date.now() / 1000
      const lastRun = async () => {
        const runs = await Promise.all(providersOf(profile).map((one) => runEngine(profileName, (e) => e.lastRun, one.name).catch(() => null)))
        return runs.filter((run): run is WakeRun => run !== null).sort((a, b) => b.at - a.at)[0] ?? null
      }
      const scheduled = () => store.all().filter((s) => s.profile === profileName && wakeReport(s) !== null).length
      // A control plane acts on the schedules of the shared profiles it serves (control/server.ts).
      const byControl = !cron && served() && profile.shared
      const CONTROL_PLANE = "control plane (sbx serve)"
      if (action === "status") {
        await runEngine(profileName, (e) => e.sync).catch((e) => say(`warning: ${text(e)}`))
        let status: { deployed: boolean; said: string } | null = null
        // One that cannot be asked about is still reported on: when it last ran is known without it.
        let problem: string | undefined
        if (cron) {
          try {
            status = await cron.status()
          } catch (e) {
            problem = `could not ask about ${cron.description}: ${text(e).split("\n")[0]}`
          }
        }
        const run = await lastRun()
        const fresh = run !== null && now - run.at < 300
        if (v.json) {
          printJson({
            profile: profileName, cron: cron?.description ?? (byControl ? CONTROL_PLANE : null), deployed: status?.deployed ?? null, ...(problem ? { problem } : {}), acting: fresh,
            lastRun: run ? { at: new Date(run.at * 1000).toISOString(), by: run.by, host: run.host } : null,
            // The last few things it did, newest first: most runs find nothing due.
            recent: (run?.recent ?? []).map(({ at, ...o }) => ({ ...o, at: new Date(at * 1000).toISOString() })),
            scheduled: scheduled(),
            // The profile's own job, which gets a new sandbox each time ([schedule]).
            schedule: scheduleReport(profile.settings.schedule, now),
          })
          return 0
        }
        if (problem) console.log(problem)
        else console.log(status ? status.said : byControl ? `profile ${profileName}'s schedules are acted on by its ${CONTROL_PLANE}, every minute` : `profile ${profileName} has no cron provider ([cron] provider): its schedules are acted on only where a machine's own cron runs \`${prog} wake --due -p ${profileName}\``)
        console.log(run ? `\`${prog} wake --due\` last ran ${duration((now - run.at) * 1000)} ago, by ${run.by} on ${run.host}${fresh ? "" : ": too long ago, so nothing is acting on the schedules now"}` : `nothing has run \`${prog} wake --due\` for this profile yet`)
        for (const o of run?.recent ?? []) console.log(`  ${since(o.at)}  ${o.sandbox}  ${o.outcome}${o.outcome === "removed" && o.exit !== undefined ? ` (its run ${o.exit === null ? "never ended" : `ended with exit ${o.exit}`})` : ""}${o.error ? `  ${o.error}` : ""}`)
        console.log(`${scheduled()} of its sandboxes ${scheduled() === 1 ? "has" : "have"} a schedule (\`${prog} wake\`)`)
        const own = scheduleReport(profile.settings.schedule, now)
        if (own) console.log(`it makes a sandbox for its job on "${own.cron}" (${own.tz}); next: ${own.next ? since(Date.parse(own.next) / 1000) : "never"}. Now: \`${prog} wake --run -p ${profileName}\``)
        return 0
      }
      if (!cron) {
        throw fail(
          `profile ${profileName} has no cron provider to ${action === "rm" ? "take away" : "set up"}. ` +
            `Give it one first: [profiles.${profileName}.cron] provider = "modal". Without one, a machine that is always on can run \`${prog} wake --due -p ${profileName}\` every minute from its own cron`,
        )
      }
      if (action === "rm") {
        let done: { removed: boolean; said: string }
        try {
          done = await cron.remove()
        } catch (e) {
          throw fail(`could not take away ${cron.description}: ${text(e)}`)
        }
        if (v.json) printJson({ profile: profileName, cron: cron.description, removed: done.removed })
        else console.log(done.said)
        return 0
      }
      const { cronJob } = await import("./core/cron-provider.ts")
      const job = await cronJob(root, profile)
      say(`setting up ${cron.description} for profile ${profileName} (the first time builds its image, which takes a few minutes)`)
      let done: { said: string }
      try {
        done = await cron.setup(job, (line) => say(`  ${line}`))
      } catch (e) {
        throw fail(`could not set up ${cron.description}: ${text(e)}`)
      }
      const identity = await cron.identity?.().catch(() => undefined)
      if (identity) say(`it signs in to AWS as ${identity.role}, which has to trust ${identity.issuer} for the subject ${identity.subject} (audience ${identity.audience})`)
      say(`\`${prog} cron status\` says whether it runs: its first run is within a minute or two`)
      if (v.json) printJson({ profile: profileName, cron: cron.description, runs: `sbx ${job.args.join(" ")}`, ...(identity ? { identity } : {}) })
      else console.log(done.said)
      return 0
    }
    case "state": {
      const given = values({ json: { type: "boolean" } })
      const v = given.values
      if (given.positionals.join(" ") !== "setup") throw fail(`usage: ${prog} state setup [--json]`)
      const profile = root.profile(profileName)
      if (!profile.state) {
        throw fail(`profile ${profile.name} keeps its sandboxes on each machine: it has no state provider to set up. Give it one first: [profiles.${profile.name}.state] provider = "aws" or "cloudflare"`)
      }
      say(`setting up ${profile.state.description} for profile ${profile.name}`)
      let done: { made: boolean; said: string }
      try {
        done = await profile.state.setup()
      } catch (e) {
        throw fail(`could not set up ${profile.state.description}: ${text(e)}`)
      }
      if (v.json) printJson({ profile: profile.name, state: profile.state.description, made: done.made })
      else console.log(done.said)
      return 0
    }
    // Internal: print a provider secret as JSON, for commands that copy one between profiles.
    case "_export-secret": {
      const secret = name()
      const out = await runProvider(profileName, (provider) => provider.readSecret(secret), asked)
      process.stdout.write(JSON.stringify(out))
      return 0
    }
  }

  // A command contributed by one of the profile's plugins, e.g. `secret github`, `aws-setup`, or
  // by one of its providers (`reserve`).
  const profile = root.profile(profileName)
  const commands = addedCommands(profile)
  const all = [command, ...rest]
  const match = (c: PluginCommand) => c.name.split(" ").every((word, i) => all[i] === word)
  const found = commands.filter(match).sort((a, b) => b.name.length - a.name.length)[0]
  if (!found) {
    // One line, as every failure is: the list itself is `sbx commands`.
    const known = [...new Set([...COMMANDS.map((c) => c.name.split(" ")[0]!), ...commands.filter((c) => !c.internal).map((c) => c.name.split(" ")[0]!)])]
    const spaced = /\s/.test(command) ? " It was given as one word: a command and its options are separate arguments." : ""
    // The first word of some of the profile's plugin commands, with nothing that matches after it.
    // sbx's own commands of that first word (`secret set`), then the profile's plugins' (`secret github`).
    // `sbx external ...` that none of the plugins this machine loads has: through a control plane,
    // one of a plugin only it loads (it keeps `[plugins]` to itself), its to run or refuse.
    if (command === "external") {
      if (control) return forward()
      const options = rest.findIndex((word) => word.startsWith("-"))
      const typed = [EXTERNAL, ...rest.slice(0, options < 0 ? rest.length : options)].join(" ")
      const near = commands.filter((c) => !c.internal && c.name.startsWith(`${typed} `)).map((c) => `\`${prog} ${c.name}\``)
      if (near.length) process.stderr.write(`${prog}: \`${prog} ${typed}\` is ${near.join(", ")}: say which. \`${prog} external\` lists what each does\n`)
      else process.stderr.write(`${prog}: profile ${profileName} has no external command "${typed.slice(EXTERNAL.length + 1)}": \`${prog} external\` lists those of its external plugins\n`)
      return 2
    }
    const family = [...COMMANDS.filter((c) => c.name.includes(" ") && c.name.split(" ")[0] === command).map((c) => `\`${prog} ${c.name}\``), ...commands.filter((c) => !c.internal && c.name.split(" ")[0] === command).map((c) => `\`${prog} ${c.name}\``)]
    if (family.length) {
      process.stderr.write(`${prog}: \`${prog} ${command}\` is ${family.join(", ")}: say which. \`${prog} commands\` lists what each does\n`)
      return 2
    }
    // If a profile uses a control plane whose team settings may have enabled an opt-in remote
    // command (`image`, `reserve`, `sessions`, `board`, `telemetry`), forward so the control plane
    // decides authoritatively.
    const off = OPT_IN_COMMANDS[command]
    if (control && off?.remote && (!off.provider || providersOf(profile).some((d) => d.name === off.provider))) {
      if (off.provider && asked !== undefined && asked !== off.provider) {
        throw fail(`\`${prog} ${command}\` is the ${off.provider} provider's: it does not take --provider ${asked}`)
      }
      return forward()
    }
    // A command of a plugin that is off unless a profile turns it on: say that, not "unknown".
    if (off?.provider && !providersOf(profile).some((d) => d.name === off.provider)) {
      process.stderr.write(`${prog}: \`${prog} ${command}\` is the ${off.provider} provider's, which profile ${profileName} does not have (it is on ${providersOf(profile).map((d) => d.name).join(" and ")})\n`)
      return 2
    }
    if (off) {
      process.stderr.write(`${prog}: \`${prog} ${command}\` comes with ${off.of}, which is off in profile ${profileName}: \`${prog} profile set ${profileName} ${off.setting} ${off.on}\` turns it on, which is the person's decision\n`)
      return 2
    }
    // An external plugin's command typed without `external` before it: say how it is run. Its
    // plugin may be one only the profile's control plane loads, so it is asked too.
    let externals = commands.filter((c) => !c.internal && isExternalCommand(c.name)).map((c) => c.name)
    if (control && !controlOff()) {
      try {
        const { commandsAt } = await import("./control/client.ts")
        externals = [...externals, ...((await commandsAt(control.url, profileName)).pluginCommands ?? []).map((c) => c.name).filter(isExternalCommand)]
      } catch {
        // Not reached: it is an unknown command as far as this machine can tell.
      }
    }
    const theirs = [...new Set(externals.filter((name) => name.split(" ")[1] === command))].map((name) => `\`${prog} ${name}\``)
    if (theirs.length) {
      process.stderr.write(`${prog}: \`${prog} ${command}\` is an external plugin's: ${theirs.join(", ")}. An external plugin's commands are run under \`${prog} external\`, which lists them\n`)
      return 2
    }
    // A plugin's command that another profile has: `-p` is all that is missing.
    const having = root.names.filter((other) => {
      if (other === profileName) return false
      try {
        return addedCommands(root.profile(other)).some((c) => !c.internal && c.name.split(" ")[0] === command)
      } catch {
        return false
      }
    })
    const elsewhere = having.length ? ` It is there in profile ${having.join(", ")}: \`${prog} -p ${having[0]} ${command} ...\`.` : ""
    process.stderr.write(`${prog}: unknown command "${command}".${spaced}${elsewhere || meantCommand(command, known)} \`${prog} commands\` lists every command, with those of profile ${profileName}'s plugins\n`)
    return 2
  }
  const own = all.slice(found.name.split(" ").length)
  // `sbx secret opencode --help`: how a plugin's command is used, as for sbx's own. Not after a
  // `--`: what follows it is the sandbox's command (`sbx ssh api -- df -h`).
  const ownOptions = own.includes("--") ? own.slice(0, own.indexOf("--")) : own
  if (ownOptions.includes("--help") || ownOptions.includes("-h")) {
    const options = Object.entries(found.options ?? {}).map(([name, o]) => ` [--${name}${o.type === "string" ? ` ${name.toUpperCase()}` : ""}]`).join("")
    process.stdout.write(`usage: ${prog} ${found.name}${found.positionals ? ` ${found.positionals}` : ""}${options} [-p PROFILE] [--provider P]\n  ${found.summary}\n`)
    return 0
  }
  const args = parseArgs({ args: own, options: { ...found.options }, allowPositionals: true, strict: true })
  // A provider's own command runs on that provider, and on no other.
  if (found.provider && asked !== undefined && asked !== found.provider) throw fail(`\`${prog} ${found.name}\` is the ${found.provider} provider's: it does not take --provider ${asked}`)
  // One that needs the profile's credentials and nothing of this machine: its control plane runs it.
  if (control && found.remote) return forward()
  // A plugin's command is about a sandbox when its first argument names one of the profile's
  // (`sbx ssh NAME`) or when the control plane runs it for a sandbox (`SBX_SANDBOX_CALLER`):
  // it runs on that sandbox's provider. --provider, when given, is what it runs on.
  let callerSandbox: string | undefined
  if (!args.positionals[0]) {
    try {
      const parsedCaller = JSON.parse(envOf("SBX_SANDBOX_CALLER") ?? "null") as { sandbox?: unknown } | null
      if (typeof parsedCaller?.sandbox === "string" && parsedCaller.sandbox) callerSandbox = parsedCaller.sandbox
    } catch {
      // Ignore malformed caller env; the command itself validates SBX_SANDBOX_CALLER.
    }
  }
  const code = await engine(
    (e) =>
      Effect.suspend(() => {
        const owner: SandboxPlugin = found.provider ? { id: found.provider, kind: "core" } : e.plugins.find((p) => p.id === found.plugin)!
        let out: void | number | Promise<void | number> | Effect.Effect<void | number, unknown>
        try {
          out = found.run(e.commandContext(owner), { values: args.values, positionals: args.positionals })
        } catch (cause) {
          return Effect.fail(cause instanceof SbxError ? cause : fail(text(cause), cause))
        }
        if (Effect.isEffect(out)) {
          return (out as Effect.Effect<void | number, unknown>).pipe(
            Effect.mapError((cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause))),
          )
        }
        return Effect.tryPromise({
          try: () => Promise.resolve(out),
          catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
        })
      }),
    found.provider ?? providerFor(args.positionals[0] ?? callerSandbox, false),
  )
  return typeof code === "number" ? code : 0
}

/**
 * Dispatch full `sbx` CLI argv in-process without calling `process.exit`, used by the
 * control plane for `POST /v1/call` inside an isolated `RequestContext`.
 */
export const runCliArgv = async (argv: ReadonlyArray<string>, prog = "sbx", host?: CliHost): Promise<number> => {
  const help = helpText(prog)
  const parsed = splitCliArgv(argv)
  try {
    const { command, rest } = parsed
    if (!command || command === "help" || command === "-h" || command === "--help") {
      process.stdout.write(help)
      return 0
    }
    const own = rest.slice(0, rest.includes("--") ? rest.indexOf("--") : command === "run" ? 1 : rest.length)
    if (own.includes("--help") || own.includes("-h")) {
      const usage = usageText(prog, [command, ...rest.filter((a) => !a.startsWith("-"))])
      if (usage) {
        process.stdout.write(usage + (await import("./control/api/shape.ts")).shapeText([command, ...rest.filter((a) => !a.startsWith("-"))]))
        return 0
      }
    }
    if (parsed.provider !== undefined && NO_PROVIDER.has(command) && !(command === "profile" && rest[0] === "add")) {
      process.stderr.write(`${prog}: ${command} takes no --provider: that is for a command that runs on one of a profile's sandbox providers (up, plan, preview, doctor, and a plugin's own such as init)\n`)
      return 2
    }
    if (command === "skill") return (await import("./skill/index.ts")).runSkill(rest, prog)
    if (command === "version" || command === "--version") return (await import("./version.ts")).runVersion(rest)
    return await runCli({ ...parsed, command }, prog, help, host)
  } catch (error) {
    if (String((error as { code?: unknown })?.code).startsWith("ERR_PARSE_ARGS")) {
      process.stderr.write(`${prog}: ${text(error).split(". To specify")[0]}\n${usageText(prog, [parsed.command ?? "", ...parsed.rest.filter((a) => !a.startsWith("-"))])}`)
      return 2
    }
    process.stderr.write(`${prog}: ${text(error)}\n`)
    return 1
  }
}
