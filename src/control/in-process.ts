/**
 * In-process command executor for the control plane (`sbx serve`).
 *
 * Eliminates per-request `Bun.spawn(["bun", "src/cli.ts", ...])` cold starts by reusing a warm
 * `Root`, shared WAL-mode SQLite `Store`, and cached `ManagedRuntime`s per `(profile, provider)`.
 *
 * Every request runs inside an isolated `AsyncLocalStorage` context (`core/served.ts`) so
 * concurrent requests never share or mutate `process.env`, stdout/stderr, lock scopes, or boot
 * event sinks. Request aborts interrupt the running Effect fiber directly.
 */
import { parseArgs } from "node:util"
import { format } from "node:util"
import { Cause, Effect, Exit, Fiber, ManagedRuntime } from "effect"
import type { Identity } from "../core/auth.ts"
import { onProvider, providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { makeEngine, type Engine } from "../core/engine.ts"
import { duration, say } from "../core/host.ts"
import type { Sections } from "../core/person-settings.ts"
import type { PluginCommand, SandboxPlugin } from "../core/plugin.ts"
import { fail, SandboxProvider, SbxError } from "../core/provider.ts"
import { sandboxReport } from "../core/report.ts"
import { currentServedContext, runWithServedContext, WAKE_UNOWNED, withControlBootEventSink, type PersonInfo } from "../core/served.ts"
import { account } from "../core/shared.ts"
import { Store, type Sandbox } from "../core/state.ts"
import { parseTag, tagKey, tagsLine } from "../core/tags.ts"
import type { TeamSections } from "../core/team-settings.ts"
import { checkZone, parseCron, parseWhen } from "../core/wake.ts"
import { getInProcessNitroScheduler } from "../providers/nitro/scheduler.ts"
import type { ProviderFacts } from "./provider.ts"

/** Caller info passed from `server.ts` into the in-process runner. */
export interface InProcessCaller {
  readonly profile: ProfileConfig
  readonly identity: Identity | null
  readonly person: PersonInfo
  readonly settings?: Sections
  readonly team?: TeamSections
}

export interface UpStreamResult {
  readonly sandbox: Sandbox
  readonly firstBoot: boolean
  readonly urls?: ReadonlyArray<{ readonly name: string; readonly url: string }>
}

export interface InProcessCallbacks {
  readonly stdout: (chunk: string) => void
  readonly stderr: (chunk: string) => void
  readonly onEvent?: (event: string) => void
  readonly onResult?: (result: UpStreamResult) => void
  readonly signal?: AbortSignal
  readonly wakeFor?: string
}

export interface InProcessResult {
  readonly exit: number
  readonly stdout: string
  readonly stderr: string
  readonly document: unknown
  readonly result?: UpStreamResult
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const addresses = (urls: ReadonlyArray<{ name: string; url: string }>) =>
  urls.map(({ name, url }) => (/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? { name, url } : { name, url: null, note: url.replace(/^\(|\)$/g, "") }))

const since = (seconds: number | null) => {
  if (!seconds) return "-"
  const d = new Date(seconds * 1000)
  const two = (n: number) => String(n).padStart(2, "0")
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

/** Direct (unproxied) providers for a profile, falling back to `profile` when already direct. */
export const directProvidersOf = (profile: ProfileConfig) =>
  providersOf(profile.direct ? { provider: profile.direct.providers[0]!, providers: profile.direct.providers } : profile)

/** Plugin and provider commands defined for a profile, preserving their owning plugin/provider id. */
export const profileCommands = (profile: ProfileConfig): ReadonlyArray<{ readonly command: PluginCommand; readonly plugin: string; readonly provider?: string }> => [
  ...profile.plugins.flatMap((plugin) => (plugin.commands ?? []).map((command) => ({ command, plugin: plugin.id }))),
  ...directProvidersOf(profile).flatMap((provider) => (provider.commands ?? []).map((command) => ({ command, plugin: provider.name, provider: provider.name }))),
]

/** Commands handled directly in-process without spawning a child `bun` CLI. */
const IN_PROCESS_COMMANDS = new Set([
  "_records",
  "_instance",
  "_provider",
  "_secret",
  "up",
  "sleep",
  "rm",
  "ls",
  "inspect",
  "activity",
  "logs",
  "plan",
  "run",
  "setup",
  "tag",
  "wake",
  "doctor",
  "snapshot",
  "restore",
])

let stdioInstalled = false
const installStdioMultiplexer = () => {
  if (stdioInstalled) return
  stdioInstalled = true
  const rawConsoleLog = console.log.bind(console)
  const rawConsoleError = console.error.bind(console)
  const rawStdoutWrite = process.stdout.write.bind(process.stdout)
  const rawStderrWrite = process.stderr.write.bind(process.stderr)

  console.log = (...args: unknown[]) => {
    const sink = currentServedContext()?.stdout
    if (sink) sink(`${format(...args)}\n`)
    else rawConsoleLog(...args)
  }
  console.error = (...args: unknown[]) => {
    const sink = currentServedContext()?.stderr
    if (sink) sink(`${format(...args)}\n`)
    else rawConsoleError(...args)
  }
  process.stdout.write = ((chunk: string | Uint8Array, encoding?: any, cb?: any) => {
    const sink = currentServedContext()?.stdout
    if (sink) {
      sink(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"))
      const done = typeof encoding === "function" ? encoding : cb
      if (typeof done === "function") done()
      return true
    }
    return rawStdoutWrite(chunk as any, encoding, cb)
  }) as typeof process.stdout.write
  process.stderr.write = ((chunk: string | Uint8Array, encoding?: any, cb?: any) => {
    const sink = currentServedContext()?.stderr
    if (sink) {
      sink(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"))
      const done = typeof encoding === "function" ? encoding : cb
      if (typeof done === "function") done()
      return true
    }
    return rawStderrWrite(chunk as any, encoding, cb)
  }) as typeof process.stderr.write
}

const VALUE_OPTIONS = new Set(["--repo", "--branch", "--snapshot", "--reserve-key", "-n", "--cron", "--tz", "--at", "--rm", "--tag", "--cwd", "--timeout"])
const firstPositional = (args: ReadonlyArray<string>): string | undefined => {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--") return undefined
    if (VALUE_OPTIONS.has(arg)) i++
    else if (!arg.startsWith("-")) return arg
  }
  return undefined
}

const splitProviderFlag = (argv: ReadonlyArray<string>): { readonly provider?: string; readonly command: string; readonly rest: string[] } => {
  let provider: string | undefined
  const out: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--") {
      out.push(...argv.slice(i))
      break
    }
    if (arg === "--provider") provider = argv[++i] ?? ""
    else if (arg.startsWith("--provider=")) provider = arg.slice("--provider=".length)
    else out.push(arg)
  }
  const [command = "", ...rest] = out
  return { ...(provider !== undefined ? { provider } : {}), command, rest }
}

/** Extract static ProviderFacts from a direct provider definition without I/O. */
export const extractProviderFacts = async (profile: ProfileConfig): Promise<Record<string, ProviderFacts>> => {
  const out: Record<string, ProviderFacts> = {}
  for (const def of directProvidersOf(profile)) {
    const svc = await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          return yield* SandboxProvider
        }).pipe(Effect.provide(def.layer)),
      ),
    )
    out[def.name] = {
      name: svc.name,
      description: svc.description,
      app: svc.app,
      capabilities: [...svc.capabilities].sort(),
      lifetimeLimit: svc.lifetimeLimit !== false,
    }
  }
  return out
}

export interface InProcessRunner {
  /** Whether `argv` can be executed directly in-process for `who`. */
  readonly canHandle: (who: InProcessCaller, argv: ReadonlyArray<string>) => boolean
  /** Execute `argv` in-process, streaming stdout/stderr/events via `cb`. Returns exit code. */
  readonly run: (who: InProcessCaller, argv: ReadonlyArray<string>, stdin: string | undefined, cb: InProcessCallbacks) => Promise<number>
  /** Execute `argv` in-process to completion and parse any JSON stdout document. */
  readonly complete: (who: InProcessCaller, argv: ReadonlyArray<string>, stdin: string | undefined, wakeFor?: string) => Promise<InProcessResult>
  /** Cached ProviderFacts per profile -> provider, computed once on demand without I/O. */
  readonly providerFactsFor: (profiles: ReadonlyMap<string, ProfileConfig>) => Promise<Record<string, Record<string, ProviderFacts>>>
  /** Clear cached runtimes/profiles when team settings change for `profileName`. */
  readonly invalidateProfile: (profileName: string) => void
  /** Dispose all cached ManagedRuntimes and close the shared Store if owned. */
  readonly dispose: () => Promise<void>
}

export const createInProcessRunner = (options: {
  readonly root: Root
  readonly store?: Store
  readonly schedulerEnv?: { readonly url: string; readonly token: string }
}): InProcessRunner => {
  const { root } = options
  const ownsStore = !options.store
  const store = options.store ?? new Store()
  const runtimes = new Map<string, ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>>()
  const retiredRuntimes = new Set<ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>>()
  const factsCache = new Map<string, Promise<Record<string, ProviderFacts>>>()
  const resolvedProfiles = new Map<string, ProfileConfig>()
  /** Fast lookup of running instanceId -> sandbox name so `_instance` avoids full-table Scan. */
  const instanceIndex = new Map<string, { readonly profile: string; readonly name: string }>()
  const activeFibers = new Set<Fiber.Fiber<unknown, SbxError>>()
  let didSetSchedulerEnv = false

  const indexSandbox = (sandbox: Sandbox | null | undefined) => {
    if (!sandbox) return
    if (sandbox.instanceId && sandbox.status === "awake") {
      instanceIndex.set(sandbox.instanceId, { profile: sandbox.profile, name: sandbox.name })
    }
  }

  /** Resolve the caller's effective ProfileConfig (including per-person settings on TOML roots). */
  const callerProfile = (who: InProcessCaller): ProfileConfig => {
    if (!root.toml || !who.identity || !who.settings || !Object.keys(who.settings).length) return who.profile
    const key = `${who.profile.name}\0${who.identity.person}\0${JSON.stringify(who.team ?? {})}\0${JSON.stringify(who.settings)}`
    let cached = resolvedProfiles.get(key)
    if (!cached) {
      if (resolvedProfiles.size > 512) resolvedProfiles.clear()
      const resolved = root.profile(who.profile.name)
      // Preserve auth and state from the served profile (never overridden by person/team settings).
      cached = { ...resolved, auth: who.profile.auth, state: who.profile.state }
      resolvedProfiles.set(key, cached)
    }
    return cached
  }

  const runtimeFor = (profile: ProfileConfig, providerName?: string, team?: TeamSections) => {
    const effective = onProvider(profile, providerName)
    const direct = effective.direct ? onProvider({ ...effective, provider: effective.direct.providers[0]!, providers: effective.direct.providers }, providerName) : effective
    const teamKey = team && Object.keys(team).length ? JSON.stringify(team) : ""
    const key = `${profile.name}\0${direct.provider.name}\0${teamKey}`
    let rt = runtimes.get(key)
    if (!rt) {
      rt = ManagedRuntime.make(direct.provider.layer)
      runtimes.set(key, rt)
    }
    return { profile: direct, runtime: rt }
  }

  const withEngine = async <A>(
    who: InProcessCaller,
    use: (engine: Engine) => Effect.Effect<A, SbxError>,
    providerName?: string,
    signal?: AbortSignal,
  ): Promise<A> => {
    const profile = callerProfile(who)
    const { profile: target, runtime } = runtimeFor(profile, providerName, who.team)
    const effect = Effect.gen(function* () {
      const engine = yield* makeEngine(target, store)
      return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
    })
    const fiber = runtime.runFork(effect)
    activeFibers.add(fiber)
    const onAbort = () => void Effect.runPromise(Fiber.interrupt(fiber)).catch(() => {})
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })
    try {
      const exit = await Effect.runPromise(Fiber.await(fiber))
      if (Exit.isSuccess(exit)) return exit.value
      if (Cause.hasInterruptsOnly(exit.cause)) throw fail("request cancelled")
      const squashed = Cause.squash(exit.cause)
      throw squashed instanceof SbxError ? squashed : new Error(Cause.pretty(exit.cause))
    } finally {
      activeFibers.delete(fiber)
      signal?.removeEventListener("abort", onAbort)
      if (activeFibers.size === 0 && retiredRuntimes.size > 0) {
        const toDispose = [...retiredRuntimes]
        retiredRuntimes.clear()
        void Promise.allSettled(toDispose.map((rt) => rt.dispose()))
      }
    }
  }

  const madeOn = (profile: ProfileConfig, sandboxName: string): string | undefined => {
    const sb = store.get(sandboxName)
    const made = sb?.plugins.core?.provider
    if (!sb || typeof made !== "string") return undefined
    return directProvidersOf(profile).some((p) => p.name === made) ? made : undefined
  }

  const providerFor = (profile: ProfileConfig, asked: string | undefined, sandboxName: string | undefined, strict = true): string | undefined => {
    const existing = sandboxName ? store.get(sandboxName) : undefined
    if (!existing || existing.profile !== profile.name) return asked
    const noted = existing.plugins.core?.provider
    const made = typeof noted === "string" ? noted : directProvidersOf(profile)[0]!.name
    if (asked !== undefined && asked !== made) {
      if (!strict) return asked
      throw fail(`${existing.name} runs on ${made}, not ${asked}: a sandbox stays on the provider it was made on`)
    }
    return madeOn(profile, existing.name)
  }

  const findPluginCommand = (profile: ProfileConfig, command: string, rest: ReadonlyArray<string>) => {
    const all = [command, ...rest]
    return profileCommands(profile)
      .filter((entry) => entry.command.name.split(" ").every((word, i) => all[i] === word))
      .sort((a, b) => b.command.name.length - a.command.name.length)[0]
  }

  const canHandle = (who: InProcessCaller, argv: ReadonlyArray<string>): boolean => {
    const { command, rest } = splitProviderFlag(argv)
    if (IN_PROCESS_COMMANDS.has(command)) return true
    if (command === "preview" && (rest[0] === "ls" || rest[0] === "rm")) return true
    // Plugin/provider remote commands (e.g. `reserve`, `image build`, `image bake`).
    return findPluginCommand(who.profile, command, rest) !== undefined
  }

  const executeInContext = async (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    cb: InProcessCallbacks,
  ): Promise<number> => {
    const { provider: asked, command, rest } = splitProviderFlag(argv)
    const profile = callerProfile(who)
    const allProviders = directProvidersOf(profile)
    if (asked !== undefined && !allProviders.some((p) => p.name === asked)) {
      throw fail(`profile ${profile.name} has no provider called ${JSON.stringify(asked)}: --provider is ${allProviders.map((p) => p.name).join(" or ")}`)
    }

    const values = <T extends Record<string, { type: "string" | "boolean"; short?: string; multiple?: boolean }>>(opts: T) =>
      parseArgs({ args: rest, options: opts, allowPositionals: true, strict: true })
    const needName = () => {
      const first = firstPositional(rest)
      if (!first) throw fail(`usage: sbx ${command} NAME`)
      return first
    }
    const writeJson = (value: unknown) => cb.stdout(`${JSON.stringify(value, null, 2)}\n`)
    const engine = <A>(use: (e: Engine) => Effect.Effect<A, SbxError>, on?: string) =>
      withEngine(who, use, on ?? providerFor(profile, asked, firstPositional(rest)), cb.signal)

    const runningAs = async (id: string): Promise<Sandbox> => {
      const indexed = instanceIndex.get(id)
      if (indexed && indexed.profile === profile.name) {
        const sb = store.get(indexed.name)
        if (sb && sb.profile === profile.name && sb.instanceId === id) return sb
      }
      const find = () => store.all().find((sb) => sb.profile === profile.name && sb.instanceId === id)
      let found = find()
      if (!found) {
        await engine((e) => e.sync, asked).catch((e) => say(`warning: ${text(e)}`))
        found = find()
      }
      if (!found) throw fail(`no sandbox of profile ${profile.name} runs as ${id}: it went to sleep or was removed (\`sbx up\` it again)`)
      indexSandbox(found)
      return found
    }

    const checkProfile = async () => {
      await engine((e) => e.check, asked).catch((e) => say(`warning: ${profile.name}: ${text(e)}`))
      const own = allProviders[0]!.name
      const others = new Set(
        store
          .all()
          .filter((sb) => sb.profile === profile.name && sb.status === "awake")
          .map((sb) => madeOn(profile, sb.name))
          .filter((m): m is string => Boolean(m) && m !== own),
      )
      await Promise.all([...others].map((m) => engine((e) => e.check, m).catch((e) => say(`warning: ${profile.name} on ${m}: ${text(e)}`))))
    }

    const quietly = async <A>(jsonMode: boolean | undefined, work: () => Promise<A>): Promise<A> => {
      if (!jsonMode) return work()
      const ctx = currentServedContext()!
      return runWithServedContext({ ...ctx, stdout: cb.stderr }, work)
    }

    switch (command) {
      case "_provider": {
        values({})
        writeJson(await engine((e) => Effect.succeed(e.facts), asked))
        return 0
      }
      case "_records": {
        const given = values({ check: { type: "boolean" } })
        const only = given.positionals[0]
        if (only) await engine((e) => e.refresh(only), providerFor(profile, asked, only, false))
        else if (given.values.check) await checkProfile()
        else await engine((e) => e.sync, asked)
        const sandboxes = store.all().filter((sb) => sb.profile === profile.name && (only === undefined || sb.name === only))
        for (const sb of sandboxes) indexSandbox(sb)
        writeJson({ sandboxes })
        return 0
      }
      case "_instance": {
        values({})
        let request: { id: string; action: string; command?: string; stdin?: string; timeoutSeconds?: number; port?: number }
        try {
          request = JSON.parse(stdin ?? "") as typeof request
        } catch {
          throw fail("_instance reads a JSON request on stdin")
        }
        if (typeof request?.id !== "string" || typeof request.action !== "string") throw fail('_instance reads { "id": ..., "action": ... } on stdin')
        const sandbox = await runningAs(request.id)
        writeJson(await engine((e) => e.instance(sandbox.name, request), madeOn(profile, sandbox.name)))
        return 0
      }
      case "_secret": {
        values({})
        const request = JSON.parse(stdin ?? "") as { action: "has" | "put"; name: string; values?: Record<string, string> }
        if (request.action === "put") {
          const allowed = !who.identity || who.identity.admin || (await engine((e) => Effect.succeed(e.mayKeep(request.name)), asked))
          if (!allowed) {
            throw fail(`${request.name} is not a secret of your own, and you are not among profile ${profile.name}'s admins ([auth] admins), who keep the team's`)
          }
        }
        const { runtime } = runtimeFor(profile, asked, who.team)
        const has = await runtime.runPromise(
          Effect.gen(function* () {
            const prov = yield* SandboxProvider
            if (request.action === "has") return yield* prov.hasSecret(request.name)
            yield* prov.putSecret(request.name, request.values ?? {})
            return true
          }),
        )
        writeJson({ has })
        return 0
      }
      case "up": {
        const v = values({
          repo: { type: "string" },
          branch: { type: "string" },
          snapshot: { type: "string" },
          "reserve-key": { type: "string" },
          tag: { type: "string", multiple: true },
          "wait-setup": { type: "boolean" },
          pair: { type: "boolean" },
          "no-open": { type: "boolean" },
          json: { type: "boolean" },
        }).values
        const sandboxName = needName()
        let tags: Record<string, string> = {}
        try {
          tags = Object.fromEntries((v.tag ?? []).map(parseTag))
        } catch (cause) {
          throw fail(text(cause))
        }
        const before = store.get(sandboxName)
        const startedAt = Date.now() / 1000
        const runUp = () =>
          quietly(v.json, () =>
            engine((e) =>
              Effect.gen(function* () {
                yield* e.up(sandboxName, {
                  ...(v.repo ? { repo: v.repo } : {}),
                  ...(v.branch ? { branch: v.branch } : {}),
                  ...(v.snapshot !== undefined ? { snapshot: v.snapshot } : {}),
                  ...(v["reserve-key"] !== undefined ? { reserveKey: v["reserve-key"] } : {}),
                  ...(v.tag?.length ? { tags } : {}),
                  ...(v["wait-setup"] ? { waitSetup: true } : {}),
                  pair: v.pair ?? false,
                  open: !v["no-open"],
                })
                const after = store.get(sandboxName)
                if (!after) return null
                const urls =
                  cb.onResult || v.json
                    ? yield* e.urls(sandboxName, { refresh: false }).pipe(Effect.catch(() => Effect.succeed([] as Array<{ name: string; url: string }>)))
                    : []
                return { after, urls }
              }),
            ),
          )
        const done = await (cb.onEvent ? withControlBootEventSink(cb.onEvent, runUp) : runUp())
        if (done) {
          const { after, urls } = done
          indexSandbox(after)
          const firstBoot =
            after.snapshotId === null &&
            before?.status !== "awake" &&
            after.wokeAt !== before?.wokeAt &&
            (after.wokeAt ?? 0) >= startedAt - 1
          cb.onResult?.({ sandbox: after, firstBoot, urls })
          if (v.json) writeJson({ sandbox: sandboxReport(after), urls: addresses(urls) })
        }
        return 0
      }
      case "sleep": {
        const v = values({ json: { type: "boolean" } }).values
        const sandboxName = needName()
        await quietly(v.json, () => engine((e) => e.sleep(sandboxName)))
        const after = store.get(sandboxName)
        if (v.json && after) writeJson({ sandbox: sandboxReport(after) })
        return 0
      }
      case "rm": {
        const v = values({ force: { type: "boolean" }, "keep-snapshot": { type: "boolean" }, json: { type: "boolean" } })
        if (!v.positionals.length) throw fail("usage: sbx rm NAME [MORE...]")
        await quietly(v.values.json, async () => {
          for (const sb of v.positionals) {
            await engine((e) => e.rm(sb, { force: v.values.force ?? false, keepSnapshot: v.values["keep-snapshot"] ?? false }), providerFor(profile, asked, sb))
          }
        })
        if (v.values.json) writeJson({ removed: v.positionals })
        return 0
      }
      case "ls": {
        const v = values({ tag: { type: "string", multiple: true }, local: { type: "boolean" }, json: { type: "boolean" } }).values
        let wanted: Array<readonly [string, string | undefined]> = []
        try {
          wanted = (v.tag ?? []).map((one) => (one.includes("=") ? parseTag(one) : [tagKey(one), undefined]))
        } catch (cause) {
          throw fail(text(cause))
        }
        if (!v.local) await checkProfile()
        const shown = store.all().filter((sb) => {
          if (sb.profile !== profile.name) return false
          const { tags } = sandboxReport(sb)
          return wanted.every(([k, val]) => Object.hasOwn(tags, k) && (val === undefined || tags[k] === val))
        })
        for (const sb of shown) indexSandbox(sb)
        if (v.json) {
          writeJson({ sandboxes: shown.map(sandboxReport) })
          return 0
        }
        const wide = Math.max(18, ...shown.map((sb) => sb.name.length))
        const tagged = shown.some((sb) => Object.keys(sandboxReport(sb).tags).length > 0)
        cb.stdout(`${"NAME".padEnd(wide)} ${"PROFILE".padEnd(12)} ${"STATUS".padEnd(8)} ${"SINCE".padEnd(12)} ${"BY".padEnd(10)} REPO${tagged ? "  TAGS" : ""}\n`)
        for (const sb of shown) {
          const when = sb.status === "awake" ? sb.wokeAt : (sb.sleptAt ?? sb.createdAt)
          const report = sandboxReport(sb)
          cb.stdout(`${sb.name.padEnd(wide)} ${sb.profile.padEnd(12)} ${sb.status.padEnd(8)} ${since(when).padEnd(12)} ${(sb.owner || "-").padEnd(10)} ${sb.repo ?? "-"}${tagged ? `  ${tagsLine(report.tags)}` : ""}\n`)
        }
        return 0
      }
      case "inspect": {
        const v = values({ json: { type: "boolean" } }).values
        const sandboxName = needName()
        const details = await engine((e) => e.inspect(sandboxName))
        if (v.json) writeJson({ sandbox: sandboxName, ...details })
        else cb.stdout(`${sandboxName}: boot ${details.boot ?? "state unknown"}\n`)
        return 0
      }
      case "activity": {
        const v = values({ json: { type: "boolean" } }).values
        const sandboxName = needName()
        const report = await engine((e) => e.activity(sandboxName))
        if (v.json) writeJson(report)
        else cb.stdout(`${report.sandbox}${report.wokeAt ? `, awake ${duration(Date.now() - report.wokeAt.getTime())}` : ""}\n`)
        return 0
      }
      case "logs": {
        const v = values({ n: { type: "string", short: "n" } }).values
        await engine((e) => e.logs(needName(), Number(v.n ?? 60)))
        return 0
      }
      case "plan": {
        const v = values({ repo: { type: "string" }, json: { type: "boolean" } }).values
        const plan = await engine((e) => e.plan(needName(), v.repo ? { repo: v.repo } : {}))
        if (v.json) writeJson(plan)
        else cb.stdout(`${plan.sandbox} (profile ${plan.profile}, ${plan.provider})\n`)
        return 0
      }
      case "run": {
        const dashes = rest.indexOf("--")
        const runUsage = "usage: sbx run NAME [--cwd DIR] [--timeout SECONDS] [--stdin] -- COMMAND..."
        const runOpts = { cwd: { type: "string" }, timeout: { type: "string" }, stdin: { type: "boolean" } } as const
        let sandboxName: string
        let words: string[]
        let cwd: string | undefined
        let timeoutSeconds: number | undefined
        let readStdin = false
        if (dashes >= 0) {
          const before = parseArgs({ args: rest.slice(0, dashes), options: runOpts, allowPositionals: true, strict: true })
          if (before.positionals.length !== 1) throw fail(runUsage)
          sandboxName = before.positionals[0]!
          words = rest.slice(dashes + 1)
          cwd = before.values.cwd
          readStdin = before.values.stdin ?? false
          if (cwd !== undefined && cwd === "") throw fail("--cwd must not be empty")
          if (before.values.timeout !== undefined) {
            const parsedTimeout = Number(before.values.timeout)
            if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) throw fail(`--timeout must be a positive number of seconds, not ${JSON.stringify(before.values.timeout)}`)
            timeoutSeconds = parsedTimeout
          }
        } else {
          if (rest[0]?.startsWith("-")) {
            parseArgs({ args: rest, options: runOpts, allowPositionals: true, strict: true })
            throw fail(`${runUsage} (put -- before the command when passing options)`)
          }
          sandboxName = rest[0] ?? ""
          words = rest.slice(1)
        }
        if (!sandboxName || !words.length) throw fail(runUsage)
        const line = words.length === 1 ? words[0]! : words.map((w) => `'${w.replaceAll("'", `'\\''`)}'`).join(" ")
        return await engine(
          (e) =>
            e.run(sandboxName, line, {
              ...(cwd !== undefined ? { cwd } : {}),
              ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
              ...(readStdin && stdin !== undefined ? { stdin } : {}),
            }),
          providerFor(profile, asked, sandboxName),
        )
      }
      case "setup": {
        values({})
        return await engine((e) => e.setup(needName()))
      }
      case "tag": {
        const given = values({ rm: { type: "string", multiple: true }, json: { type: "boolean" } })
        const [sandboxName, ...pairs] = given.positionals
        if (!sandboxName) throw fail("usage: sbx tag NAME [KEY=VALUE...] [--rm KEY] [--json]")
        const set: Record<string, string> = {}
        for (const pair of pairs) {
          const [k, val] = parseTag(pair)
          set[k] = val
        }
        const remove = (given.values.rm ?? []).map(tagKey)
        const tags = await engine((e) => e.tag(sandboxName, set, remove), providerFor(profile, asked, sandboxName))
        if (given.values.json) writeJson({ sandbox: sandboxName, tags })
        else cb.stdout(`${tagsLine(tags) || "(no tags)"}\n`)
        return 0
      }
      case "doctor": {
        const v = values({ json: { type: "boolean" } }).values
        const findings = await engine((e) => e.doctor, asked)
        const ready = !findings.some((f) => f.level === "fix")
        if (v.json) writeJson({ profile: profile.name, provider: profile.provider.description, ready, findings })
        else {
          for (const f of findings) cb.stdout(`  ${f.level === "ok" ? "ok " : f.level === "fix" ? "FIX" : "-- "}  ${f.label}\n`)
        }
        return ready ? 0 : 1
      }
      case "snapshot": {
        const given = values({ ls: { type: "boolean" }, json: { type: "boolean" } })
        const [sandboxName, extra] = given.positionals
        if (!sandboxName || extra !== undefined) throw fail("usage: sbx snapshot NAME [--ls] [--json]")
        if (given.values.ls) {
          const listed = await engine((e) => e.snapshots(sandboxName), providerFor(profile, asked, sandboxName))
          if (given.values.json) writeJson(listed)
          else cb.stdout(`${listed.sandbox}: current ${listed.current ?? "none"}\n`)
          return 0
        }
        const took = await quietly(given.values.json, () => engine((e) => e.snapshot(sandboxName), providerFor(profile, asked, sandboxName)))
        if (given.values.json) writeJson(took)
        else cb.stdout(`${took.snapshotId}\n`)
        return 0
      }
      case "restore": {
        const given = values({ "no-wake": { type: "boolean" }, "wait-setup": { type: "boolean" }, json: { type: "boolean" } })
        const [sandboxName, snapshotId, extra] = given.positionals
        if (!sandboxName || extra !== undefined) throw fail("usage: sbx restore NAME [SNAPSHOT] [--no-wake] [--wait-setup] [--json]")
        const wake = !given.values["no-wake"]
        const restored = await quietly(given.values.json, () =>
          engine(
            (e) => e.restore(sandboxName, { ...(snapshotId !== undefined ? { snapshotId } : {}), wake, ...(given.values["wait-setup"] ? { waitSetup: true } : {}) }),
            providerFor(profile, asked, sandboxName),
          ),
        )
        if (given.values.json) {
          const urls = restored.status === "awake" ? addresses(await engine((e) => e.urls(sandboxName), providerFor(profile, asked, sandboxName)).catch(() => [])) : []
          writeJson({ sandbox: sandboxReport(store.get(sandboxName)!), snapshotId: restored.snapshotId, urls })
        }
        return 0
      }
      case "wake": {
        const given = values({ cron: { type: "string" }, tz: { type: "string" }, at: { type: "string" }, off: { type: "boolean" }, due: { type: "boolean" }, json: { type: "boolean" } })
        const v = given.values
        const [sandboxName, extra] = given.positionals
        if (extra !== undefined) throw fail('usage: sbx wake NAME [--cron "..."] [--at TIME] [--tz ZONE] | sbx wake NAME --off | sbx wake --due')
        if (v.due) {
          const maker = cb.wakeFor
          const only =
            maker === WAKE_UNOWNED
              ? (sb: Sandbox) => !sb.owner
              : maker
                ? (sb: Sandbox) => Boolean(sb.owner) && account(sb.owner) === maker
                : () => true
          const outcomes = await quietly(v.json, () => engine((e) => e.wakeDue(Date.now() / 1000, only), asked))
          if (v.json) writeJson({ profile: profile.name, outcomes })
          return 0
        }
        if (!sandboxName) throw fail("usage: sbx wake NAME [--cron ...] [--at ...] [--off] | sbx wake --due")
        if (v.off) {
          const sched = await engine((e) => e.schedule(sandboxName, null), providerFor(profile, asked, sandboxName))
          if (v.json) writeJson({ sandbox: sandboxName, wake: sched })
          return 0
        }
        if (v.cron !== undefined || v.at !== undefined) {
          if (v.tz) checkZone(v.tz)
          if (v.cron) parseCron(v.cron)
          const at = v.at ? parseWhen(v.at, Math.floor(Date.now() / 1000), v.tz) : undefined
          const sched = await engine(
            (e) => e.schedule(sandboxName, { ...(v.cron ? { cron: v.cron } : {}), ...(v.tz ? { tz: v.tz } : {}), ...(at !== undefined ? { at } : {}) }),
            providerFor(profile, asked, sandboxName),
          )
          if (v.json) writeJson({ sandbox: sandboxName, wake: sched })
          return 0
        }
        const sb = store.get(sandboxName)
        if (v.json) writeJson({ sandbox: sandboxName, wake: sb?.plugins.core?.wake ?? null })
        return 0
      }
      case "preview": {
        if (rest[0] === "ls") {
          const listing = parseArgs({ args: rest.slice(1), options: { json: { type: "boolean" } }, strict: true }).values
          await engine((e) => e.sync, asked)
          const previews = store.all().filter((sb) => sb.profile === profile.name && sb.kind === "preview")
          if (listing.json) writeJson({ profile: profile.name, previews: previews.map((p) => ({ ...sandboxReport(p), pr: ((p.plugins.core?.preview ?? {}) as { pr?: number }).pr ?? null })) })
          return 0
        }
        if (rest[0] === "rm") {
          const v = parseArgs({ args: rest.slice(1), options: { closed: { type: "boolean" } }, allowPositionals: true, strict: true })
          await engine((e) => e.sync, asked)
          for (const sb of v.positionals) await engine((e) => e.rm(sb, { force: true }), providerFor(profile, asked, sb))
          return 0
        }
        throw fail(`unsupported preview subcommand: ${rest[0] ?? ""}`)
      }
      default: {
        const found = findPluginCommand(profile, command, rest)
        if (!found) throw fail(`unknown command "${command}" in profile ${profile.name}`)
        const wordsCount = found.command.name.split(" ").length
        const cmdArgs = [command, ...rest].slice(wordsCount)
        const parsedCmd = parseArgs({
          args: cmdArgs,
          options: found.command.options ?? {},
          allowPositionals: true,
          strict: true,
        })
        const targetProvider = found.provider ?? asked ?? (parsedCmd.positionals[0] ? madeOn(profile, parsedCmd.positionals[0]) : undefined)
        const code = await engine(
          (e) =>
            Effect.tryPromise({
              try: async () => {
                const owner: SandboxPlugin = found.provider ? { id: found.provider, kind: "core" } : e.plugins.find((p) => p.id === found.plugin)!
                const out = found.command.run(e.commandContext(owner), { values: parsedCmd.values, positionals: [...parsedCmd.positionals] })
                const resolved = Effect.isEffect(out) ? await Effect.runPromise(out as Effect.Effect<void | number>) : await out
                return typeof resolved === "number" ? resolved : 0
              },
              catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
            }),
          targetProvider,
        )
        return code
      }
    }
  }

  const run = async (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    cb: InProcessCallbacks,
  ): Promise<number> => {
    installStdioMultiplexer()
    // Fall back to loopback scheduler env only when no in-process NitroSchedulerRegistry is wired.
    if (options.schedulerEnv && !getInProcessNitroScheduler() && !process.env.SBX_NITRO_SCHEDULER_URL) {
      process.env.SBX_NITRO_SCHEDULER_URL = options.schedulerEnv.url
      process.env.SBX_NITRO_SCHEDULER_TOKEN = options.schedulerEnv.token
      didSetSchedulerEnv = true
    }
    const ctx = {
      served: who.identity !== null,
      ...(who.identity ? { user: who.identity.person, admin: who.identity.admin, ...(who.identity.email ? { email: who.identity.email } : {}) } : {}),
      person: who.person,
      ...(cb.wakeFor ? { wakeFor: cb.wakeFor } : {}),
      ...(who.identity
        ? {
            personSettings: { profile: who.profile.name, sections: who.settings ?? {} },
            teamSettings: { profile: who.profile.name, sections: who.team ?? {} },
          }
        : {}),
      ...(cb.onEvent ? { onBootEvent: cb.onEvent } : {}),
      stdout: cb.stdout,
      stderr: cb.stderr,
    }
    return runWithServedContext(ctx, async () => {
      try {
        return await executeInContext(who, argv, stdin, cb)
      } catch (cause) {
        if (String((cause as { code?: unknown })?.code).startsWith("ERR_PARSE_ARGS")) {
          cb.stderr(`sbx: ${text(cause).split(". To specify")[0]}\n`)
          return 2
        }
        cb.stderr(`sbx: ${text(cause)}\n`)
        return 1
      }
    })
  }

  const complete = async (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    wakeFor?: string,
  ): Promise<InProcessResult> => {
    let stdout = ""
    let stderr = ""
    let result: UpStreamResult | undefined
    const exit = await run(who, argv, stdin, {
      stdout: (chunk) => {
        stdout += chunk
      },
      stderr: (chunk) => {
        stderr += chunk
      },
      onResult: (r) => {
        result = r
      },
      ...(wakeFor ? { wakeFor } : {}),
    })
    let document: unknown
    try {
      document = JSON.parse(stdout)
    } catch {
      document = null
    }
    return { exit, stdout, stderr, document, ...(result ? { result } : {}) }
  }

  const providerFactsFor = async (profiles: ReadonlyMap<string, ProfileConfig>): Promise<Record<string, Record<string, ProviderFacts>>> => {
    const entries = await Promise.all(
      [...profiles.entries()].map(async ([name, profile]) => {
        let p = factsCache.get(name)
        if (!p) {
          p = extractProviderFacts(profile)
          factsCache.set(name, p)
        }
        return [name, await p] as const
      }),
    )
    return Object.fromEntries(entries)
  }

  const invalidateProfile = (profileName: string) => {
    factsCache.delete(profileName)
    for (const key of [...resolvedProfiles.keys()]) {
      if (key.startsWith(`${profileName}\0`)) resolvedProfiles.delete(key)
    }
    for (const [key, rt] of [...runtimes.entries()]) {
      if (key.startsWith(`${profileName}\0`)) {
        runtimes.delete(key)
        retiredRuntimes.add(rt)
      }
    }
    if (activeFibers.size === 0 && retiredRuntimes.size > 0) {
      const toDispose = [...retiredRuntimes]
      retiredRuntimes.clear()
      void Promise.allSettled(toDispose.map((rt) => rt.dispose()))
    }
  }

  const dispose = async () => {
    for (const fiber of activeFibers) {
      void Effect.runPromise(Fiber.interrupt(fiber)).catch(() => {})
    }
    activeFibers.clear()
    const all = [...runtimes.values(), ...retiredRuntimes.values()]
    runtimes.clear()
    retiredRuntimes.clear()
    await Promise.allSettled(all.map((rt) => rt.dispose()))
    if (didSetSchedulerEnv && options.schedulerEnv && process.env.SBX_NITRO_SCHEDULER_URL === options.schedulerEnv.url) {
      delete process.env.SBX_NITRO_SCHEDULER_URL
      delete process.env.SBX_NITRO_SCHEDULER_TOKEN
      didSetSchedulerEnv = false
    }
    if (ownsStore) {
      try {
        store.db.close()
      } catch {
        // Already closed.
      }
    }
  }

  return { canHandle, run, complete, providerFactsFor, invalidateProfile, dispose }
}
