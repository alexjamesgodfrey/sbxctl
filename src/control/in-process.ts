/**
 * In-process command executor for the control plane (`sbx serve`).
 *
 * Reuses a warm `Root`, shared single-writer SQLite `Store`, warm telemetry / session-search stores,
 * and cached `ManagedRuntime`s per `(profile, provider)` instead of spawning child `bun`
 * processes for every HTTP request.
 *
 * Delegates all command parsing and execution to `runCli(..., host)` inside `withRequestContext`
 * (`src/core/context.ts`) so concurrent requests stay isolated without mutating `process.env`,
 * stdio, lock scopes, or boot event streams, and HTTP client aborts interrupt running Effect fibers.
 */
import { Cause, Effect, Exit, Fiber, ManagedRuntime } from "effect"
import { runCli, type CliHost, type UpStreamResult } from "../cli-main.ts"
import { helpText, usageText } from "../commands.ts"
import type { Identity } from "../core/auth.ts"
import { onProvider, providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { currentRequestContext, withRequestContext } from "../core/context.ts"
import { makeEngine, type Engine } from "../core/engine.ts"
import type { Sections } from "../core/person-settings.ts"
import type { PluginCommand } from "../core/plugin.ts"
import { fail, SandboxProvider, SbxError, type DirectTunnel, type SandboxProviderShape } from "../core/provider.ts"
import { WAKE_FOR, type PersonInfo } from "../core/served.ts"
import { stampContext } from "../core/delegation.ts"
import { me } from "../core/shared.ts"
import { Store, type Sandbox } from "../core/state.ts"
import type { SessionSearchStore } from "../sessions/sql.ts"
import type { ProviderFacts } from "./provider.ts"
import type { TelemetryStore } from "./telemetry-db.ts"

export type { UpStreamResult }

/** Caller info passed from `server.ts` (or tests) into the in-process runner. */
export interface InProcessCaller {
  readonly profile: ProfileConfig
  readonly identity: Identity | null
  readonly person: PersonInfo
  readonly settings?: Sections
  readonly requestContext?: Readonly<Record<string, string>>
}

export interface InProcessCallbacks {
  readonly stdout: (chunk: string) => void
  readonly stderr: (chunk: string) => void
  readonly onEvent?: (event: string) => void
  readonly onCreated?: (sandbox: Sandbox, firstBoot: boolean) => void
  readonly onResult?: (result: UpStreamResult) => void
  readonly signal?: AbortSignal
  readonly wakeFor?: string
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface InProcessResult {
  readonly exit: number
  readonly stdout: string
  readonly stderr: string
  readonly document: unknown
  readonly result?: UpStreamResult
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** The last line an sbx command said on stderr: why it failed. */
export const lastSaid = (stderr: string): string => stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") ?? ""

/** Direct (unproxied) providers for a profile, falling back to `profile` when already direct. */
export const directProvidersOf = (profile: ProfileConfig) =>
  providersOf(profile.direct ? { provider: profile.direct.providers[0]!, providers: profile.direct.providers } : profile)

/** Plugin and provider commands defined for a profile, preserving their owning plugin/provider id. */
export const profileCommands = (profile: ProfileConfig): ReadonlyArray<{ readonly command: PluginCommand; readonly plugin: string; readonly provider?: string }> => [
  ...profile.plugins.flatMap((plugin) => (plugin.commands ?? []).map((command) => ({ command, plugin: plugin.id }))),
  ...directProvidersOf(profile).flatMap((provider) => (provider.commands ?? []).map((command) => ({ command, plugin: provider.name, provider: provider.name }))),
]

/** Commands handled outside `runCli` (fast-path in `cli.ts`, interactive, servers, or long-held tunnels). */
const NON_IN_PROCESS = new Set([
  "",
  "help",
  "-h",
  "--help",
  "skill",
  "version",
  "--version",
  "tui",
  "serve",
  "doorman",
  "bridge",
  "ssh-proxy",
  "ssh-forward",
  "_connect",
  "_export-secret",
])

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

const defaultEnvOf = (who: InProcessCaller, extra?: Readonly<Record<string, string | undefined>>, wakeFor?: string): Record<string, string | undefined> => ({
  SBXCTL_PROG: "sbx",
  SBX_TOKEN: undefined,
  [WAKE_FOR]: wakeFor,
  ...(who.identity
    ? {
        SBX_SERVED: "1",
        SBX_USER: who.identity.person,
        SBX_PERSON: JSON.stringify(who.person),
        SBX_PERSON_ADMIN: who.identity.admin ? "1" : undefined,
        SBX_EMAIL: who.identity.email,
        SBX_NO_PIN: "1",
        SBX_PERSON_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.settings ?? {} }),
      }
    : {
        SBX_SERVED: undefined,
        SBX_PERSON: undefined,
        SBX_PERSON_ADMIN: undefined,
        SBX_EMAIL: undefined,
        SBX_PERSON_SETTINGS: undefined,
      }),
  ...extra,
})

const MAX_INSTANCE_INDEX = 500
/** How long a way in may take to make here before a process of its own is asked for it. */
const WAY_IN_WITHIN_MS = 10_000
/** After one took longer: how long that instance's are asked of a process of their own at once. */
const WAY_IN_SLOW_MS = 60_000
const LOOPBACK_URL = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/
const HELP = helpText("sbx")
const NO_PROVIDER = new Set(["skill", "version", "--version", "tui", "trust", "config", "commands", "ls", "profile", "doorman", "serve", "login", "logout", "whoami", "state", "uninstall", "update", "bridge", "team", "welcome"])

export interface InProcessRunner {
  /** Whether `argv` can be executed directly in-process for `who`. */
  readonly canHandle: (who: InProcessCaller, argv: ReadonlyArray<string>) => boolean
  /** Execute `argv` in-process, streaming stdout/stderr/events via `cb`. Returns exit code. */
  readonly run: (who: InProcessCaller, argv: ReadonlyArray<string>, stdin: string | undefined, cb: InProcessCallbacks) => Promise<number>
  /** Execute `argv` in-process to completion and parse any JSON stdout document. */
  readonly complete: (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    more?: string | Readonly<Record<string, string>>,
    opts?: AbortSignal | { readonly signal?: AbortSignal; readonly progress?: (line: string) => void },
  ) => Promise<InProcessResult>
  /** Cached ProviderFacts per profile -> provider, computed once on demand without I/O. */
  readonly providerFactsFor: (profiles: ReadonlyMap<string, ProfileConfig>) => Promise<Record<string, Record<string, ProviderFacts>>>
  /** Resolve an instance id belonging to `who.profile`, syncing shared state once if absent locally. */
  readonly findInstance: (who: InProcessCaller, instanceId: string, providerName?: string) => Promise<Sandbox>
  /** Open a direct in-process tunnel to `port` using the warm provider runtime (skipping `_connect` subprocess). */
  readonly openDirectTunnel: (
    who: InProcessCaller,
    instanceId: string,
    port: number,
    providerName?: string,
  ) => Promise<{ readonly first: DirectTunnel; readonly openTunnel: () => Promise<DirectTunnel | null> } | null>
  /** Mint an in-process connect token for a non-loopback provider (e.g. Modal), skipping `_connect` subprocesses. */
  readonly connectToken: (
    who: InProcessCaller,
    instanceId: string,
    port: number,
    metadata: string,
    providerName?: string,
  ) => Promise<{ readonly url: string; readonly token: string; readonly header?: string } | null>
  /**
   * What the `_connect` process would answer, made here by the same commands and engine
   * (`_instance`), for a provider whose way in doesn't live with the process that asked. Null:
   * ask that process, because the provider's does, or because anything went otherwise than
   * expected. `refused`: the instance is gone, in the words that process would have used.
   */
  readonly wayIn: (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    request: { readonly instance: string; readonly port: number; readonly metadata: string },
  ) => Promise<{ readonly url: string; readonly token: string; readonly header?: string } | { readonly refused: string } | null>
  /** Clear cached runtimes/profiles when `profileName` changed. */
  readonly invalidateProfile: (profileName: string) => void
  /** Stream a binary upload into a sandbox file using the warm provider runtime. */
  readonly writeFileFromStream: (
    who: InProcessCaller,
    sandboxName: string,
    filePath: string,
    body: ReadableStream<Uint8Array>,
    opts?: { readonly provider?: string; readonly user?: string; readonly mode?: string; readonly mkdir?: boolean; readonly timeoutSeconds?: number; readonly signal?: AbortSignal; readonly extraEnv?: Readonly<Record<string, string>> },
  ) => Promise<{ readonly size: number }>
  /** Stream a binary download from a sandbox file using the warm provider runtime (rejects before returning if open fails). */
  readonly readFileAsStream: (
    who: InProcessCaller,
    sandboxName: string,
    filePath: string,
    opts?: { readonly provider?: string; readonly user?: string; readonly timeoutSeconds?: number; readonly signal?: AbortSignal; readonly extraEnv?: Readonly<Record<string, string>> },
  ) => Promise<ReadableStream<Uint8Array>>
  /** Clear all cached runtimes/profiles when the served catalog reloads. */
  readonly invalidateAll: () => void
  /** Flush any queued Store writes to SQLite before spawning external child processes. */
  readonly flushStore: () => void
  /** Dispose all cached ManagedRuntimes and close the shared Store if owned. */
  readonly dispose: () => Promise<void>
}

export const createInProcessRunner = (options: {
  readonly root?: Root
  readonly getRoot?: () => Root
  readonly store?: Store
  readonly buildEnv?: (who: InProcessCaller, argv: ReadonlyArray<string>, more?: Record<string, string>) => Record<string, string | undefined>
  readonly sessionSearchStore?: (url?: string, stateDir?: string) => SessionSearchStore
  readonly telemetryStore?: (url?: string, retentionHours?: number) => TelemetryStore
  /** Default: WAY_IN_WITHIN_MS. */
  readonly wayInWithinMs?: number
}): InProcessRunner => {
  const currentRoot = () => (options.getRoot ? options.getRoot() : options.root!)
  const ownsStore = !options.store
  const store = options.store ?? new Store(undefined, { singleWriter: true })
  const runtimes = new Map<string, ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>>()
  const retiredRuntimes = new Set<ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>>()
  const factsCache = new Map<string, Promise<Record<string, ProviderFacts>>>()
  const resolvedProfiles = new Map<string, ProfileConfig>()
  /** Bounded lookup of `${profileName}\0${instanceId}` -> sandboxName to avoid full-table scans. */
  const instanceIndex = new Map<string, string>()
  const activeFibers = new Set<Fiber.Fiber<unknown, unknown>>()
  /** Instances whose way in took too long here, and until when they are not tried here. */
  const slowWays = new Map<string, number>()
  /** Providers (`profile\0provider`) that gave a loopback way in without saying it lives with its process. */
  const loopbackWays = new Set<string>()

  const retireRuntimes = (keys: Iterable<string>) => {
    for (const key of keys) {
      const rt = runtimes.get(key)
      if (!rt) continue
      runtimes.delete(key)
      retiredRuntimes.add(rt)
    }
    if (activeFibers.size === 0 && retiredRuntimes.size > 0) {
      const toDispose = [...retiredRuntimes]
      retiredRuntimes.clear()
      void Promise.allSettled(toDispose.map((rt) => rt.dispose()))
    }
  }

  const indexSandbox = (sandbox: Sandbox | null | undefined) => {
    if (!sandbox || !sandbox.instanceId || sandbox.status !== "awake") return
    const key = `${sandbox.profile}\0${sandbox.instanceId}`
    instanceIndex.delete(key)
    if (instanceIndex.size >= MAX_INSTANCE_INDEX) {
      const oldest = instanceIndex.keys().next().value
      if (oldest !== undefined) instanceIndex.delete(oldest)
    }
    instanceIndex.set(key, sandbox.name)
  }

  const invalidateSandboxIndex = (profileName: string, sandboxName?: string) => {
    for (const [k, name] of instanceIndex) {
      if (k.startsWith(`${profileName}\0`) && (sandboxName === undefined || name === sandboxName)) instanceIndex.delete(k)
    }
    if (sandboxName) indexSandbox(store.get(sandboxName))
  }

  /**
   * Resolve caller's effective ProfileConfig inside the active ALS context so personal
   * settings are layered over the profile.
   */
  const callerProfile = (who: InProcessCaller, profileName = who.profile.name): ProfileConfig => {
    const root = currentRoot()
    if (profileName !== who.profile.name) return root.profile(profileName)
    if (!who.identity || !root.toml || !root.names.includes(profileName)) return who.profile
    const key = `${profileName}\0${me()}\0${JSON.stringify(who.settings ?? null)}`
    let cached = resolvedProfiles.get(key)
    if (!cached) {
      if (resolvedProfiles.size >= 512) resolvedProfiles.clear()
      cached = { ...root.profile(profileName), auth: who.profile.auth, state: who.profile.state }
      resolvedProfiles.set(key, cached)
    }
    return cached
  }

  const runtimeFor = (profile: ProfileConfig, providerName?: string) => {
    const effective = onProvider(profile, providerName)
    const direct = effective.direct ? onProvider({ ...effective, provider: effective.direct.providers[0]!, providers: effective.direct.providers }, providerName) : effective
    const key = `${profile.name}\0${direct.provider.name}`
    let rt = runtimes.get(key)
    if (!rt) {
      rt = ManagedRuntime.make(direct.provider.layer)
      runtimes.set(key, rt)
    }
    return { effective: direct, rt }
  }

  const runEffect = async <A>(eff: Effect.Effect<A, SbxError, SandboxProvider>, rt: ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>, signal?: AbortSignal): Promise<A> => {
    const fiber = rt.runFork(eff)
    activeFibers.add(fiber)
    const onAbort = () => {
      void Effect.runPromise(Fiber.interrupt(fiber)).catch(() => {})
    }
    if (signal) {
      if (signal.aborted) onAbort()
      else signal.addEventListener("abort", onAbort, { once: true })
    }
    try {
      const exit = await Effect.runPromise(Fiber.await(fiber))
      if (Exit.isSuccess(exit)) return exit.value
      const error = Cause.squash(exit.cause)
      throw error instanceof SbxError ? error : new Error(Cause.pretty(exit.cause))
    } finally {
      activeFibers.delete(fiber)
      signal?.removeEventListener("abort", onAbort)
      if (activeFibers.size === 0 && retiredRuntimes.size > 0) {
        const toDispose = [...retiredRuntimes]
        retiredRuntimes.clear()
        void Promise.allSettled(toDispose.map((old) => old.dispose()))
      }
    }
  }

  const runWithEngineFor = <A>(
    profile: ProfileConfig,
    use: (e: Engine) => Effect.Effect<A, SbxError>,
    providerName?: string,
    signal?: AbortSignal,
  ): Promise<A> => {
    const { effective, rt } = runtimeFor(profile, providerName)
    return runEffect(
      Effect.gen(function* () {
        const engine = yield* makeEngine(effective, store)
        return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
      }),
      rt,
      signal,
    )
  }

  const runWithProviderFor = <A>(
    profile: ProfileConfig,
    use: (p: SandboxProviderShape) => Effect.Effect<A, SbxError>,
    providerName?: string,
    signal?: AbortSignal,
  ): Promise<A> => {
    const { rt } = runtimeFor(profile, providerName)
    return runEffect(
      Effect.gen(function* () {
        return yield* use(yield* SandboxProvider)
      }),
      rt,
      signal,
    )
  }

  const buildRequestEnv = (who: InProcessCaller, argv: ReadonlyArray<string>, cb: Partial<InProcessCallbacks> = {}): Record<string, string | undefined> => {
    const extra: Record<string, string> = {}
    if (cb.wakeFor) extra[WAKE_FOR] = cb.wakeFor
    if (cb.env) {
      for (const [k, v] of Object.entries(cb.env)) {
        if (v !== undefined) extra[k] = v
      }
    }
    return options.buildEnv ? options.buildEnv(who, argv, extra) : defaultEnvOf(who, cb.env, cb.wakeFor)
  }

  const lookupInstance = async (who: InProcessCaller, id: string, providerName?: string, signal?: AbortSignal): Promise<Sandbox> => {
    const profileName = who.profile.name
    const cachedName = instanceIndex.get(`${profileName}\0${id}`)
    if (cachedName) {
      const s = store.get(cachedName)
      if (s && s.profile === profileName && s.instanceId === id && s.status === "awake") return s
      instanceIndex.delete(`${profileName}\0${id}`)
    }
    const local = store.all().find((s) => s.profile === profileName && s.instanceId === id)
    if (local) {
      indexSandbox(local)
      return local
    }
    await runWithEngineFor(callerProfile(who), (e) => e.sync, providerName, signal).catch(() => {})
    const after = store.all().find((s) => s.profile === profileName && s.instanceId === id)
    if (after) {
      indexSandbox(after)
      return after
    }
    throw fail(`no sandbox of profile ${profileName} runs as ${id}: it went to sleep or was removed (\`sbx up\` it again)`)
  }

  const runWithCallerCtx = <A>(who: InProcessCaller, argv: ReadonlyArray<string>, fn: () => Promise<A>): Promise<A> =>
    currentRequestContext()
      ? fn()
      : withRequestContext(
          {
            env: buildRequestEnv(who, argv),
            stdout: [],
            stderr: [],
            scope: {},
            store,
            ...(options.sessionSearchStore ? { sessionSearchStore: options.sessionSearchStore } : {}),
            ...(options.telemetryStore ? { telemetryStore: options.telemetryStore } : {}),
          },
          fn,
        )

  const findInstance = (who: InProcessCaller, id: string, providerName?: string): Promise<Sandbox> =>
    runWithCallerCtx(who, ["_instance"], () => lookupInstance(who, id, providerName))

  const openDirectTunnel = (
    who: InProcessCaller,
    instanceId: string,
    port: number,
    providerName?: string,
  ): Promise<{ readonly first: DirectTunnel; readonly openTunnel: () => Promise<DirectTunnel | null> } | null> =>
    runWithCallerCtx(who, ["_connect"], async () => {
      const profile = callerProfile(who)
      const defs = directProvidersOf(profile).filter((def) => !providerName || def.name === providerName)
      for (const def of defs) {
        try {
          const found = await runWithProviderFor(profile, (prov) => prov.find(instanceId), def.name)
          if (!found) continue
          if (!found.openDirectTunnel) return null
          const first = await found.openDirectTunnel(port)
          if (!first) return null
          return { first, openTunnel: () => runWithCallerCtx(who, ["_connect"], () => found.openDirectTunnel!(port)) }
        } catch (cause) {
          if ((cause as { status?: unknown } | null | undefined)?.status === 403) throw cause
          // Fall back cleanly to `_connect` subprocess on any lookup/tunnel failure.
        }
      }
      return null
    })

  const connectToken = (
    who: InProcessCaller,
    instanceId: string,
    port: number,
    metadata: string,
    providerName?: string,
  ): Promise<{ readonly url: string; readonly token: string; readonly header?: string } | null> =>
    runWithCallerCtx(who, ["_connect"], async () => {
      const profile = callerProfile(who)
      const directProfile = profile.direct ? { ...profile, provider: profile.direct.providers[0]!, providers: profile.direct.providers } : profile
      const targetName = providerName ?? directProfile.provider.name
      const res = await runWithProviderFor(
        profile,
        (prov) => (prov.connectTokenById ? prov.connectTokenById(instanceId, port, metadata) : Effect.succeed(undefined)),
        targetName,
      )
      if (res === undefined) return null
      if (res === null) {
        throw fail(`no sandbox of profile ${profile.name} runs as ${instanceId}: it went to sleep or was removed (\`sbx up\` it again)`)
      }
      if (LOOPBACK_URL.test(res.url)) return null
      return res
    })

  const canHandle = (_who: InProcessCaller, argv: ReadonlyArray<string>): boolean => {
    const { command, rest } = splitProviderFlag(argv)
    if (NON_IN_PROCESS.has(command)) return false
    const own = rest.includes("--") ? rest.slice(0, rest.indexOf("--")) : command === "run" ? rest.slice(0, 1) : rest
    if (own.includes("--help") || own.includes("-h")) return false
    return true
  }

  const run = async (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    cb: InProcessCallbacks,
  ): Promise<number> => {
    const parsed = splitProviderFlag(argv)
    if (parsed.provider !== undefined && NO_PROVIDER.has(parsed.command) && !(parsed.command === "profile" && parsed.rest[0] === "add") && !(parsed.command === "welcome" && parsed.rest[0] === "run")) {
      cb.stderr(`sbx: ${parsed.command} takes no --provider: that is for a command that runs on one of a profile's sandbox providers (up, plan, preview, doctor, and a plugin's own such as init)\n`)
      return 2
    }
    const root = currentRoot()
    const hostRoot: Root = {
      ...root,
      profile: (name) => callerProfile(who, name),
    }
    const host: CliHost = {
      root: hostRoot,
      store,
      stdin: stdin ?? "",
      runWithEngine: (profileName, use, providerName) =>
        runWithEngineFor(callerProfile(who, profileName), use, providerName, cb.signal),
      runWithProvider: (profileName, use, providerName) =>
        runWithProviderFor(callerProfile(who, profileName), use, providerName, cb.signal),
      ...(cb.onResult ? { onUpResult: cb.onResult } : {}),
      onSandboxMutated: (profileName, sandboxName) => invalidateSandboxIndex(profileName, sandboxName),
      findInstance: (profileName, instanceId) =>
        profileName === who.profile.name
          ? lookupInstance(who, instanceId, parsed.provider, cb.signal)
          : lookupInstance({ ...who, profile: hostRoot.profile(profileName) }, instanceId, parsed.provider, cb.signal),
    }

    return await withRequestContext(
      {
        env: buildRequestEnv(who, argv, cb),
        ...(stdin !== undefined ? { stdin } : {}),
        stdout: [],
        stderr: [],
        scope: {},
        root: hostRoot,
        store,
        ...(options.sessionSearchStore ? { sessionSearchStore: options.sessionSearchStore } : {}),
        ...(options.telemetryStore ? { telemetryStore: options.telemetryStore } : {}),
        onStdout: cb.stdout,
        onStderr: cb.stderr,
        ...(cb.onEvent ? { onBootEvent: cb.onEvent } : {}),
        ...(cb.onCreated ? { onCreated: cb.onCreated } : {}),
        ...((stamped) => (stamped ? { requestContext: stamped } : {}))(stampContext(who.requestContext, who.identity)),
      },
      async () => {
        try {
          return await runCli({ ...parsed, profile: who.profile.name }, "sbx", HELP, host)
        } catch (cause) {
          if (String((cause as { code?: unknown })?.code).startsWith("ERR_PARSE_ARGS")) {
            cb.stderr(`sbx: ${text(cause).split(". To specify")[0]}\n${usageText("sbx", [parsed.command, ...parsed.rest.filter((a) => !a.startsWith("-"))])}`)
            return 2
          }
          cb.stderr(`sbx: ${text(cause)}\n`)
          return 1
        }
      },
    )
  }

  const complete = async (
    who: InProcessCaller,
    argv: ReadonlyArray<string>,
    stdin: string | undefined,
    more?: string | Readonly<Record<string, string>>,
    opts?: AbortSignal | { readonly signal?: AbortSignal; readonly progress?: (line: string) => void },
  ): Promise<InProcessResult> => {
    let stdout = ""
    let stderr = ""
    let result: UpStreamResult | undefined
    const wakeFor = typeof more === "string" ? more : more?.[WAKE_FOR]
    const extraEnv = typeof more === "object" && more !== null ? more : undefined
    const signal = opts && "aborted" in opts ? opts : opts?.signal
    const progress = opts && !("aborted" in opts) ? opts.progress : undefined
    let partial = ""
    const exit = await run(who, argv, stdin, {
      stdout: (chunk) => {
        stdout += chunk
      },
      stderr: (chunk) => {
        stderr += chunk
        if (progress) {
          partial += chunk
          const lines = partial.split("\n")
          partial = lines.pop() ?? ""
          for (const line of lines) if (line.trim()) progress(line.replace(/^sbx(ctl)?: /, ""))
        }
      },
      onResult: (r) => {
        result = r
      },
      ...(wakeFor ? { wakeFor } : {}),
      ...(extraEnv ? { env: extraEnv } : {}),
      ...(signal ? { signal } : {}),
    })
    if (progress && partial.trim()) progress(partial.replace(/^sbx(ctl)?: /, ""))
    let document: unknown
    try {
      document = JSON.parse(stdout)
    } catch {
      document = null
    }
    return { exit, stdout, stderr, document, ...(result ? { result } : {}) }
  }

  const wayIn: InProcessRunner["wayIn"] = async (who, argv, { instance, port, metadata }) => {
    const profileName = who.profile.name
    const record = () => store.all().find((s) => s.profile === profileName && s.instanceId === instance && s.status === "awake")
    const slowKey = `${profileName}\0${instance}`
    try {
      if ((slowWays.get(slowKey) ?? 0) > Date.now()) return null
      slowWays.delete(slowKey)
      const sandbox = record()
      if (!sandbox) return null
      const made = sandbox.plugins.core?.provider
      const own = directProvidersOf(who.profile)
      const provider = own.find((def) => def.name === made)?.name ?? own[0]!.name
      const providerKey = `${profileName}\0${provider}`
      if (loopbackWays.has(providerKey)) return null
      const carries = await runWithCallerCtx(who, ["_connect"], () =>
        runWithProviderFor(callerProfile(who), (prov) => Effect.succeed(prov.capabilities.has("connectTokens") && !prov.ephemeralConnectTokens), provider),
      )
      if (!carries) return null

      const over = new AbortController()
      let timer: ReturnType<typeof setTimeout> | undefined
      const late = new Promise<null>((resolve) => {
        timer = setTimeout(() => {
          for (const [key, until] of slowWays) if (until <= Date.now()) slowWays.delete(key)
          slowWays.set(slowKey, Date.now() + WAY_IN_SLOW_MS)
          over.abort()
          resolve(null)
        }, options.wayInWithinMs ?? WAY_IN_WITHIN_MS)
      })
      const asked = complete(who, [...argv, "_instance"], JSON.stringify({ id: instance, action: "connect", port, metadata }), undefined, over.signal)
      asked.catch(() => undefined)
      const done = await Promise.race([asked, late]).finally(() => clearTimeout(timer))
      if (!done) return null
      if (done.exit !== 0) {
        // Seen to have stopped, and noted: the process would now find no such sandbox, and say less.
        const refused = record() ? "" : lastSaid(done.stderr)
        return refused ? { refused } : null
      }
      const way = done.document as { url?: unknown; token?: unknown; header?: unknown } | null
      if (typeof way?.url !== "string" || typeof way.token !== "string") return null
      if (LOOPBACK_URL.test(way.url)) {
        loopbackWays.add(providerKey)
        return null
      }
      return { url: way.url, token: way.token, ...(typeof way.header === "string" ? { header: way.header } : {}) }
    } catch {
      return null
    }
  }

  const providerFactsFor = async (profiles: ReadonlyMap<string, ProfileConfig>): Promise<Record<string, Record<string, ProviderFacts>>> => {
    const entries = await Promise.all(
      [...profiles.entries()].map(async ([name, profile]) => {
        let p = factsCache.get(name)
        if (!p) {
          if (factsCache.size >= 256) factsCache.clear()
          p = extractProviderFacts(profile).catch((err) => {
            if (factsCache.get(name) === p) factsCache.delete(name)
            throw err
          })
          factsCache.set(name, p)
        }
        return [name, await p] as const
      }),
    )
    return Object.fromEntries(entries)
  }

  const invalidateProfile = (profileName: string) => {
    for (const key of [...factsCache.keys()]) {
      if (key === profileName || key.startsWith(`${profileName}\0`)) factsCache.delete(key)
    }
    invalidateSandboxIndex(profileName)
    for (const key of [...resolvedProfiles.keys()]) {
      if (key.startsWith(`${profileName}\0`)) resolvedProfiles.delete(key)
    }
    retireRuntimes([...runtimes.keys()].filter((key) => key.startsWith(`${profileName}\0`)))
  }

  const invalidateAll = () => {
    factsCache.clear()
    resolvedProfiles.clear()
    instanceIndex.clear()
    loopbackWays.clear()
    retireRuntimes([...runtimes.keys()])
  }

  const flushStore = () => {
    store.flush()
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
    if (ownsStore) {
      try {
        store.close()
      } catch {
        // Already closed.
      }
    } else {
      try {
        store.flush()
      } catch {
        // Already closed.
      }
    }
  }

  const writeFileFromStream: InProcessRunner["writeFileFromStream"] = async (who, sandboxName, filePath, body, opts = {}) => {
    const root = currentRoot()
    const profile = callerProfile(who)
    const hostRoot: Root = { ...root, profile: (name) => callerProfile(who, name) }
    const record = store.get(sandboxName)
    const made = record?.profile === profile.name && typeof record.plugins.core?.provider === "string"
      ? record.plugins.core.provider
      : undefined
    const effProvider = opts.provider ?? made
    return withRequestContext(
      { env: buildRequestEnv(who, ["_file"], { env: opts.extraEnv }), stdout: [], stderr: [], scope: {}, root: hostRoot, store },
      () =>
        runWithEngineFor(
          profile,
          (engine) =>
            Effect.gen(function* () {
              const stream = yield* engine.openFileWrite(sandboxName, filePath, {
                mkdir: opts.mkdir ?? true,
                ...(opts.mode ? { mode: opts.mode } : {}),
                ...(opts.user ? { user: opts.user } : {}),
                ...(opts.timeoutSeconds !== undefined ? { timeoutSeconds: opts.timeoutSeconds } : {}),
              })
              return yield* Effect.tryPromise({
                try: async () => {
                  const reader = body.getReader()
                  try {
                    for (;;) {
                      const { value, done } = await reader.read()
                      if (done) break
                      if (value && value.byteLength > 0) await stream.write(value)
                    }
                    return await stream.close()
                  } catch (cause) {
                    await stream.abort().catch(() => {})
                    await reader.cancel(cause).catch(() => {})
                    throw cause
                  }
                },
                catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: cause instanceof Error ? cause.message : String(cause) })),
              })
            }),
          effProvider,
          opts.signal,
        ),
    )
  }

  const readFileAsStream: InProcessRunner["readFileAsStream"] = async (who, sandboxName, filePath, opts = {}) => {
    if (opts.signal?.aborted) {
      throw new SbxError({ message: "aborted" })
    }
    const root = currentRoot()
    const profile = callerProfile(who)
    const hostRoot: Root = { ...root, profile: (name) => callerProfile(who, name) }
    const record = store.get(sandboxName)
    const made = record?.profile === profile.name && typeof record.plugins.core?.provider === "string"
      ? record.plugins.core.provider
      : undefined
    const effProvider = opts.provider ?? made
    let resolveReady!: (stream: ReadableStream<Uint8Array>) => void
    let rejectReady!: (err: unknown) => void
    let settled = false
    const ready = new Promise<ReadableStream<Uint8Array>>((res, rej) => {
      resolveReady = (s) => {
        if (!settled) {
          settled = true
          res(s)
        }
      }
      rejectReady = (e) => {
        if (!settled) {
          settled = true
          rej(e)
        }
      }
    })
    void withRequestContext(
      { env: buildRequestEnv(who, ["_file"], { env: opts.extraEnv }), stdout: [], stderr: [], scope: {}, root: hostRoot, store },
      () =>
        runWithEngineFor(
          profile,
          (engine) =>
            Effect.gen(function* () {
              const inner = yield* engine.readFileStream(sandboxName, filePath, {
                ...(opts.user ? { user: opts.user } : {}),
                ...(opts.timeoutSeconds !== undefined ? { timeoutSeconds: opts.timeoutSeconds } : {}),
              })
              const reader = inner.getReader()
              let doneOnce = false
              let finishStream: (() => void) | undefined
              const onAbort = () => {
                void reader.cancel(opts.signal?.reason).catch(() => {})
                finish()
              }
              const finish = () => {
                if (!doneOnce) {
                  doneOnce = true
                  opts.signal?.removeEventListener("abort", onAbort)
                  finishStream?.()
                }
              }
              yield* Effect.tryPromise({
                try: () =>
                  new Promise<void>((resolve) => {
                    finishStream = resolve
                    if (opts.signal?.aborted) {
                      void reader.cancel(opts.signal.reason).catch(() => {})
                      rejectReady(new SbxError({ message: "aborted" }))
                      finish()
                      return
                    }
                    opts.signal?.addEventListener("abort", onAbort, { once: true })
                    const wrapped = new ReadableStream<Uint8Array>({
                      async pull(controller) {
                        try {
                          const { value, done } = await reader.read()
                          if (done) {
                            controller.close()
                            finish()
                            return
                          }
                          if (value && value.byteLength > 0) controller.enqueue(value)
                        } catch (err) {
                          controller.error(err)
                          finish()
                        }
                      },
                      async cancel(reason) {
                        await reader.cancel(reason).catch(() => {})
                        finish()
                      },
                    })
                    resolveReady(wrapped)
                  }),
                catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: cause instanceof Error ? cause.message : String(cause) })),
              }).pipe(
                Effect.onInterrupt(() =>
                  Effect.promise(() => reader.cancel().catch(() => {})).pipe(Effect.ensuring(Effect.sync(finish))),
                ),
              )
            }),
          effProvider,
          opts.signal,
        ),
    )
      .catch((err) => rejectReady(err))
      .finally(() => rejectReady(new SbxError({ message: "file read stream ended before opening" })))
    return ready
  }

  return { canHandle, run, complete, providerFactsFor, findInstance, openDirectTunnel, connectToken, wayIn, writeFileFromStream, readFileAsStream, invalidateProfile, invalidateAll, flushStore, dispose }
}
