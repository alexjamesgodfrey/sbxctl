/**
 * Persistent stdio JSON-RPC 2.0 server (`sbx bridge --stdio`).
 *
 * Keeps a single Bun process, SQLite store, config root, and cached provider runtimes warm
 * across requests from external SDKs (such as sdk/python). Everything written to stdout by
 * engine/plugin helpers is captured or redirected to stderr so stdout carries strictly valid
 * newline-delimited JSON-RPC frames.
 */
import { AsyncLocalStorage } from "node:async_hooks"
import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import { format } from "node:util"
import { Cause, Effect, Exit, Fiber, ManagedRuntime } from "effect"
import pkg from "../package.json" with { type: "json" }
import { loadRoot, onProvider, providersOf, type ProfileConfig, type Root } from "./core/config.ts"
import { runRemote } from "./control/client.ts"
import { makeEngine, type CustomImageSpec, type Engine } from "./core/engine.ts"
import { validateExecEnv, validateExecUser } from "./core/exec.ts"
import { parseDurationSeconds, sq } from "./core/host.ts"
import { normalizeS3Mount, pushDatasetLocal, resolveModalDatasetOptions } from "./core/mounts.ts"
import { ownCommit } from "./core/pin.ts"
import { isGitCloneMode, type Finding, type GitCloneMode, type PluginCommand, type S3MountSpec, type SandboxPlugin, type VolumeMountSpec } from "./core/plugin.ts"
import { fail, SandboxProvider, SbxError, type FileWriteStream } from "./core/provider.ts"
import { profilesOf, sandboxReport, sandboxReportOf } from "./core/report.ts"
import { parseCpu, parseGpu, parseMemoryMiB } from "./core/resources.ts"
import { releaseHeld } from "./core/shared.ts"
import { Store } from "./core/state.ts"
import { parseTag, tagKey, tagsOf } from "./core/tags.ts"

export const PROTOCOL_VERSION = 1

type RpcId = string | number

export type ErrorKind = "invalid_params" | "not_found" | "not_awake" | "timeout" | "unsupported" | "config" | "cancelled" | "sbx"

class BridgeRpcError extends Error {
  readonly code: number
  readonly kind: ErrorKind
  constructor(code: number, kind: ErrorKind, message: string) {
    super(message)
    this.code = code
    this.kind = kind
  }
}

const rpcError = (code: number, kind: ErrorKind, message: string) => new BridgeRpcError(code, kind, message)

const text = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause))

const asObject = (value: unknown, what = "params"): Record<string, unknown> => {
  if (value === undefined) return {}
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw rpcError(-32602, "invalid_params", `${what} must be a JSON object`)
  }
  return value as Record<string, unknown>
}

const needString = (params: Record<string, unknown>, key: string): string => {
  const v = params[key]
  if (typeof v !== "string" || v.length === 0) {
    throw rpcError(-32602, "invalid_params", `${key} must be a non-empty string`)
  }
  return v
}

const optString = (params: Record<string, unknown>, key: string): string | undefined => {
  const v = params[key]
  if (v === undefined || v === null) return undefined
  if (typeof v !== "string") throw rpcError(-32602, "invalid_params", `${key} must be a string`)
  return v
}

const optBool = (params: Record<string, unknown>, key: string): boolean | undefined => {
  const v = params[key]
  if (v === undefined || v === null) return undefined
  if (typeof v !== "boolean") throw rpcError(-32602, "invalid_params", `${key} must be a boolean`)
  return v
}

const optNumber = (params: Record<string, unknown>, key: string): number | undefined => {
  const v = params[key]
  if (v === undefined || v === null) return undefined
  if (typeof v !== "number" || !Number.isFinite(v)) throw rpcError(-32602, "invalid_params", `${key} must be a finite number`)
  return v
}

const optStringArray = (params: Record<string, unknown>, key: string): string[] | undefined => {
  const v = params[key]
  if (v === undefined || v === null) return undefined
  if (!Array.isArray(v) || !v.every((item) => typeof item === "string")) {
    throw rpcError(-32602, "invalid_params", `${key} must be an array of strings`)
  }
  return v
}

const optExecEnv = (params: Record<string, unknown>, key = "env"): Record<string, string> | undefined => {
  const v = params[key]
  if (v === undefined || v === null) return undefined
  if (typeof v !== "object" || Array.isArray(v)) {
    throw rpcError(-32602, "invalid_params", `${key} must be an object mapping strings to strings`)
  }
  const out: Record<string, string> = {}
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (typeof val !== "string") throw rpcError(-32602, "invalid_params", `${key}.${k} must be a string`)
    out[k] = val
  }
  try {
    return validateExecEnv(out)
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optExecUser = (params: Record<string, unknown>): string | undefined => {
  const v = optString(params, "user")
  if (v === undefined) return undefined
  try {
    return validateExecUser(v)
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optCpuParam = (params: Record<string, unknown>): number | undefined => {
  const v = params.cpu
  if (v === undefined || v === null) return undefined
  if (typeof v !== "number" && typeof v !== "string") throw rpcError(-32602, "invalid_params", "cpu must be a number or numeric string")
  try {
    return parseCpu(v)
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optMemoryParam = (params: Record<string, unknown>): number | undefined => {
  const v = params.memoryMiB ?? params.memory
  if (v === undefined || v === null) return undefined
  if (typeof v !== "number" && typeof v !== "string") throw rpcError(-32602, "invalid_params", "memory must be a number (MiB) or size string (e.g. 16G)")
  try {
    return parseMemoryMiB(v)
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optGpuParam = (params: Record<string, unknown>): string | undefined => {
  const v = optString(params, "gpu")
  if (v === undefined) return undefined
  try {
    parseGpu(v)
    return v
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optTimeoutSecondsParam = (params: Record<string, unknown>): number | undefined => {
  const raw = params.timeoutSeconds ?? params.timeout
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== "number" && typeof raw !== "string") {
    throw rpcError(-32602, "invalid_params", "timeout must be a duration string (e.g. 30m) or positive number of seconds")
  }
  try {
    return parseDurationSeconds(raw)
  } catch (cause) {
    throw rpcError(-32602, "invalid_params", text(cause))
  }
}

const optIdleMinutesParam = (params: Record<string, unknown>): number | undefined => {
  const hasMinutes = params.idleMinutes !== undefined && params.idleMinutes !== null
  const rawTimeout = params.idleTimeout ?? params.idleTimeoutSeconds
  const hasTimeout = rawTimeout !== undefined && rawTimeout !== null
  if (hasMinutes && hasTimeout) {
    throw rpcError(-32602, "invalid_params", "pass either idleMinutes or idleTimeout/idleTimeoutSeconds, not both")
  }
  if (hasMinutes) {
    const v = params.idleMinutes
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
      throw rpcError(-32602, "invalid_params", "idleMinutes must be a non-negative finite number")
    }
    return v
  }
  if (hasTimeout) {
    if (rawTimeout === 0) return 0
    if (typeof rawTimeout === "string" && /^0(?:\.0+)?(?:s|m|h)?$/i.test(rawTimeout.trim())) return 0
    if (typeof rawTimeout !== "number" && typeof rawTimeout !== "string") {
      throw rpcError(-32602, "invalid_params", "idleTimeout must be 0, a duration string (e.g. 10m), or non-negative seconds")
    }
    try {
      return parseDurationSeconds(rawTimeout) / 60
    } catch (cause) {
      throw rpcError(-32602, "invalid_params", text(cause))
    }
  }
  return undefined
}

const formatUrls = (urls: ReadonlyArray<{ name: string; url: string }>) =>
  urls.map(({ name, url }) => (/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? { name, url } : { name, url: null, note: url.replace(/^\(|\)$/g, "") }))

const addedCommands = (profile: ProfileConfig) => [
  ...profile.plugins.flatMap((p) => (p.commands ?? []).map((c) => ({ ...c, plugin: p.id, provider: undefined as string | undefined }))),
  ...providersOf(profile).flatMap((d) => (d.commands ?? []).map((c) => ({ ...c, plugin: d.name, provider: d.name as string | undefined }))),
]

const OPT_IN_COMMANDS: Readonly<Record<string, { readonly setting: string; readonly on: string; readonly of: string; readonly provider?: string }>> = {
  image: { setting: "image.enabled", on: "true", of: "the image plugin" },
  sessions: { setting: "sessions.enabled", on: "true", of: "the sessions plugin" },
  browse: { setting: "browse.enabled", on: "true", of: "the browse plugin" },
  board: { setting: "board.enabled", on: "true", of: "the board plugin" },
  telemetry: { setting: "telemetry.enabled", on: "true", of: "the telemetry plugin" },
  "t3-link": { setting: "t3_link.sandboxes", on: "true", of: "the t3-link plugin (its links between sandboxes; `t3_link.enabled true` links T3 Code on this machine instead)" },
  runs: { setting: "start.command", on: "COMMAND", of: "the start plugin" },
  reserve: { setting: "nitro.reserve", on: "N (how many sandboxes' worth of room may be held at once)", of: "holding room ahead of time", provider: "nitro" },
}

const classifyError = (cause: unknown): { readonly code: number; readonly kind: ErrorKind; readonly message: string } => {
  if (cause instanceof BridgeRpcError) {
    return { code: cause.code, kind: cause.kind, message: cause.message }
  }
  const message = text(cause)
  const lower = message.toLowerCase()
  if (lower.includes("no configuration:") || lower.includes("not trusted") || lower.includes("changed since you trusted")) {
    return { code: -32005, kind: "config", message }
  }
  if (lower.includes("is asleep") || lower.includes("not awake")) {
    return { code: -32002, kind: "not_awake", message }
  }
  if (lower.includes("timed out") || lower.includes("timeout")) {
    return { code: -32003, kind: "timeout", message }
  }
  if (
    lower.includes("does not support") ||
    lower.includes("cannot roll back") ||
    lower.includes("cannot fork a new sandbox") ||
    lower.includes("has no images") ||
    lower.includes("does not have (\"") ||
    lower.includes("which is off in profile") ||
    lower.includes("is off in profile") ||
    lower.includes("is the nitro provider's") ||
    lower.includes("only supported on providers") ||
    lower.includes("does not have\n") ||
    lower.includes("doesn't offer") ||
    lower.includes("which profile") && lower.includes("does not have")
  ) {
    return { code: -32004, kind: "unsupported", message }
  }
  if (lower.includes("no sandbox named") || lower.includes("unknown profile") || lower.includes("no profile called")) {
    return { code: -32001, kind: "not_found", message }
  }
  if (lower.includes("no profile given") || lower.includes("not a sandbox name") || lower.includes("must be") || lower.includes("must not be empty")) {
    return { code: -32602, kind: "invalid_params", message }
  }
  return { code: -32000, kind: "sbx", message }
}

const parseTagFilter = (raw: unknown): ReadonlyArray<readonly [string, string | undefined]> => {
  if (raw === undefined || raw === null) return []
  if (Array.isArray(raw)) {
    const out: Array<readonly [string, string | undefined]> = []
    for (const item of raw) {
      if (typeof item !== "string") throw rpcError(-32602, "invalid_params", "tag filter list entries must be strings")
      const eq = item.indexOf("=")
      if (eq < 0) out.push([tagKey(item), undefined])
      else {
        const [k, v] = parseTag(item)
        out.push([k, v])
      }
    }
    return out
  }
  if (typeof raw === "object") {
    const out: Array<readonly [string, string | undefined]> = []
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (v === null || v === undefined) out.push([tagKey(k), undefined])
      else if (typeof v === "string") {
        const [pk, pv] = parseTag(`${k}=${v}`)
        out.push([pk, pv])
      } else {
        throw rpcError(-32602, "invalid_params", `tag filter value for ${k} must be string or null`)
      }
    }
    return out
  }
  throw rpcError(-32602, "invalid_params", "tag filter must be an object or array of strings")
}

export const runBridge = async (): Promise<number> => {
  const rawStdoutWrite = process.stdout.write.bind(process.stdout)
  const rawConsoleLog = console.log
  const captureStore = new AsyncLocalStorage<string[]>()

  console.log = (...args: unknown[]) => {
    const bag = captureStore.getStore()
    const line = format(...args)
    if (bag) bag.push(line)
    else process.stderr.write(`${line}\n`)
  }
  process.stdout.write = ((chunk: string | Uint8Array, encoding?: any, cb?: any) => {
    const bag = captureStore.getStore()
    if (bag) {
      bag.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"))
      const done = typeof encoding === "function" ? encoding : cb
      if (typeof done === "function") done()
      return true
    }
    return process.stderr.write(chunk as any, encoding, cb)
  }) as typeof process.stdout.write

  let writeChain = Promise.resolve()
  const sendFrame = (frame: unknown): Promise<void> => {
    const line = `${JSON.stringify(frame)}\n`
    writeChain = writeChain.then(
      () =>
        new Promise<void>((resolve) => {
          rawStdoutWrite(line, () => resolve())
        }),
    )
    return writeChain
  }

  const sendResult = (id: RpcId, result: unknown) => sendFrame({ jsonrpc: "2.0", id, result })
  const sendError = (id: RpcId | null, code: number, message: string, kind?: ErrorKind) =>
    sendFrame({
      jsonrpc: "2.0",
      id,
      error: { code, message, ...(kind ? { data: { kind } } : {}) },
    })
  const sendStream = (id: RpcId, stream: "stdout" | "stderr" | "data", data: string) =>
    sendFrame({ jsonrpc: "2.0", method: "stream", params: { id, stream, data } })

  const store = new Store()
  let cachedRoot: Root | null = null
  const runtimes = new Map<string, ManagedRuntime.ManagedRuntime<SandboxProvider, SbxError>>()
  const activeFibers = new Map<string, Fiber.Fiber<unknown, SbxError>>()
  const activeAborts = new Map<string, AbortController>()
  const openFileWrites = new Map<string, { readonly path: string; readonly stream: FileWriteStream; nextSeq: number; received: number; chain: Promise<void>; timer: ReturnType<typeof setTimeout> }>()
  const ephemeralOwned = new Set<string>()
  const FILE_WRITE_IDLE_MS = 5 * 60_000
  const armWriteTimer = (handleId: string, entry: { readonly stream: FileWriteStream; timer: ReturnType<typeof setTimeout> }) => {
    clearTimeout(entry.timer)
    entry.timer = setTimeout(() => {
      if (openFileWrites.delete(handleId)) void entry.stream.abort().catch(() => {})
    }, FILE_WRITE_IDLE_MS)
    entry.timer.unref?.()
  }
  const inFlight = new Set<Promise<void>>()
  let shuttingDown = false
  let doneResolve!: (code: number) => void
  const donePromise = new Promise<number>((resolve) => {
    doneResolve = resolve
  })

  const idKey = (id: RpcId) => `${typeof id}:${String(id)}`

  const getRoot = async (): Promise<Root> => {
    if (!cachedRoot) cachedRoot = await loadRoot(undefined, { preload: "all" })
    return cachedRoot
  }

  const disposeRuntimes = async () => {
    const all = [...runtimes.values()]
    runtimes.clear()
    await Promise.allSettled(all.map((rt) => rt.dispose()))
  }

  const getRuntime = (profile: ProfileConfig) => {
    const key = `${profile.name}\0${profile.provider.name}`
    let rt = runtimes.get(key)
    if (!rt) {
      rt = ManagedRuntime.make(profile.provider.layer)
      runtimes.set(key, rt)
    }
    return rt
  }

  const pickProfile = (root: Root, requestedProfile: string | undefined, sandboxName?: string): string => {
    if (sandboxName) {
      const sb = store.get(sandboxName)
      if (sb) {
        if (requestedProfile && requestedProfile !== sb.profile) {
          throw fail(`${sandboxName} belongs to profile ${sb.profile}, not ${requestedProfile}`)
        }
        return sb.profile
      }
    }
    const chosen = requestedProfile || root.defaultProfile
    if (!chosen) throw fail("no profile given and no default profile in the configuration (see `sbx profile ls`)")
    return chosen
  }

  const madeOn = (root: Root, sandboxName: string): string | undefined => {
    const sb = store.get(sandboxName)
    const made = sb?.plugins.core?.provider
    if (!sb || typeof made !== "string") return undefined
    try {
      return providersOf(root.profile(sb.profile)).some((p) => p.name === made) ? made : undefined
    } catch {
      return undefined
    }
  }

  const withEngine = async <A>(
    root: Root,
    profileName: string,
    use: (engine: Engine) => Effect.Effect<A, SbxError>,
    providerName?: string,
    rpcId?: RpcId,
  ): Promise<A> => {
    const profile = onProvider(root.profile(profileName), providerName)
    const rt = getRuntime(profile)
    const effect = Effect.gen(function* () {
      const engine = yield* makeEngine(profile, store)
      return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
    })
    const fiber = rt.runFork(effect)
    const key = rpcId !== undefined ? idKey(rpcId) : undefined
    if (key) activeFibers.set(key, fiber)
    try {
      const exit = await Effect.runPromise(Fiber.await(fiber))
      if (Exit.isSuccess(exit)) return exit.value
      if (Cause.hasInterruptsOnly(exit.cause)) {
        throw rpcError(-32000, "cancelled", "request cancelled")
      }
      const squashed = Cause.squash(exit.cause)
      throw squashed instanceof SbxError ? squashed : new Error(Cause.pretty(exit.cause))
    } finally {
      if (key) activeFibers.delete(key)
    }
  }

  const syncProfiles = async (root: Root, profileFilter?: string) => {
    const names = profileFilter ? [profileFilter] : root.names
    const shared: string[] = []
    for (const pName of names) {
      try {
        if (root.profile(pName).shared) shared.push(pName)
      } catch {
        // Broken profiles surface in profile.list / doctor, not here.
      }
    }
    await Promise.all(
      shared.map((pName) => withEngine(root, pName, (e) => e.sync).catch(() => undefined)),
    )
  }

  const resultReport = async (root: Root, name: string, profileName: string, opts?: { readonly refresh?: boolean }) => {
    const sb = store.get(name)!
    const urls = await withEngine(root, profileName, (e) => e.urls(name, opts), madeOn(root, name)).catch(() => [])
    return { sandbox: sandboxReportOf(root)(sb), urls: formatUrls(urls) }
  }

  const invokePluginCommand = async (
    root: Root,
    profileName: string,
    words: ReadonlyArray<string>,
    positionals: ReadonlyArray<string>,
    values: Record<string, string | boolean | undefined>,
    askedProvider?: string,
    rpcId?: RpcId,
  ): Promise<{ readonly exitCode: number; readonly output: string; readonly json: unknown }> => {
    const profile = root.profile(profileName)
    const commands = addedCommands(profile)
    const match = (c: PluginCommand) => c.name === words.join(" ")
    const found = commands.find(match)
    const forwardReserve = !found && Boolean(profile.control) && words[0] === "reserve" && providersOf(profile).some((d) => d.name === "nitro")
    if (!found && !forwardReserve) {
      const family = words[0]!
      const off = OPT_IN_COMMANDS[family]
      if (off?.provider && !providersOf(profile).some((d) => d.name === off.provider)) {
        throw rpcError(
          -32004,
          "unsupported",
          `\`sbx ${family}\` is the ${off.provider} provider's, which profile ${profileName} does not have (it is on ${providersOf(profile).map((d) => d.name).join(" and ")})`,
        )
      }
      if (off) {
        throw rpcError(
          -32004,
          "unsupported",
          `\`sbx ${family}\` comes with ${off.of}, which is off in profile ${profileName}: \`sbx profile set ${profileName} ${off.setting} ${off.on}\` turns it on, which is the person's decision`,
        )
      }
      throw rpcError(-32004, "unsupported", `unknown or disabled command "${words.join(" ")}" in profile ${profileName}`)
    }
    const targetCmdProvider = found?.provider ?? (forwardReserve ? "nitro" : undefined)
    if (targetCmdProvider && askedProvider !== undefined && askedProvider !== targetCmdProvider) {
      throw rpcError(-32602, "invalid_params", `\`sbx ${found?.name ?? words.join(" ")}\` is the ${targetCmdProvider} provider's: it does not take --provider ${askedProvider}`)
    }
    // Validate option keys strictly against found.options (or pass through when forwarding uncached reserve to control plane)
    const cleanedValues: Record<string, string | boolean | undefined> = {}
    if (found) {
      const allowed = found.options ?? {}
      for (const [k, v] of Object.entries(values)) {
        if (v === undefined) continue
        const spec = allowed[k]
        if (!spec) {
          throw rpcError(-32602, "invalid_params", `unknown option --${k} for command "${found.name}"`)
        }
        if (spec.type === "string" && typeof v !== "string") {
          throw rpcError(-32602, "invalid_params", `option --${k} for "${found.name}" must be a string`)
        }
        if (spec.type === "boolean" && typeof v !== "boolean") {
          throw rpcError(-32602, "invalid_params", `option --${k} for "${found.name}" must be a boolean`)
        }
        cleanedValues[k] = v
      }
    } else {
      for (const [k, v] of Object.entries(values)) {
        if (v !== undefined) cleanedValues[k] = v
      }
    }

    if (profile.control && (found?.remote || forwardReserve)) {
      const flagArgs = Object.entries(cleanedValues).flatMap(([k, v]) =>
        v === true ? [`--${k}`] : typeof v === "string" ? [`--${k}`, v] : [],
      )
      const argv = [...(askedProvider ? ["--provider", askedProvider] : []), ...words, ...flagArgs, ...positionals]
      const ac = new AbortController()
      const key = rpcId !== undefined ? idKey(rpcId) : undefined
      if (key) activeAborts.set(key, ac)
      let out = ""
      let err = ""
      try {
        const exitCode = await runRemote(
          profile.control.url,
          { profile: profileName, argv },
          {
            stdout: (chunk) => {
              out += chunk
            },
            stderr: (chunk) => {
              err += chunk
              process.stderr.write(chunk)
            },
            signal: ac.signal,
          },
        )
        const trimmedOut = out.trim()
        if (exitCode !== 0) {
          const lastErr =
            err
              .trim()
              .split("\n")
              .reverse()
              .find((l) => l.trim().length > 0)
              ?.trim() ?? `command "${words.join(" ")}" failed (exit ${exitCode})`
          const cleanMsg = lastErr.replace(/^sbx(?:ctl)?:\s*/, "")
          if (/(?:is off in profile|does not have|comes with|only supported on)/i.test(cleanMsg)) {
            throw rpcError(-32004, "unsupported", cleanMsg)
          }
          throw fail(cleanMsg)
        }
        let parsed: unknown = null
        if (trimmedOut) {
          try {
            parsed = JSON.parse(trimmedOut)
          } catch {
            parsed = null
          }
        }
        return { exitCode, output: trimmedOut, json: parsed }
      } catch (cause) {
        if (ac.signal.aborted || (cause instanceof Error && cause.name === "AbortError")) {
          throw rpcError(-32000, "cancelled", "request cancelled")
        }
        if (cause instanceof BridgeRpcError || cause instanceof SbxError) throw cause
        throw fail(text(cause), cause)
      } finally {
        if (key) activeAborts.delete(key)
      }
    }

    if (!found) {
      throw rpcError(-32004, "unsupported", `unknown or disabled command "${words.join(" ")}" in profile ${profileName}`)
    }

    const bag: string[] = []
    const targetProvider = found.provider ?? askedProvider ?? (positionals[0] ? madeOn(root, positionals[0]) : undefined)
    const exitCode = await captureStore.run(bag, () =>
      withEngine(
        root,
        profileName,
        (e) =>
          Effect.tryPromise({
            try: async () => {
              const owner: SandboxPlugin = found.provider ? { id: found.provider, kind: "core" } : e.plugins.find((p) => p.id === found.plugin)!
              const out = found.run(e.commandContext(owner), { values: cleanedValues, positionals: [...positionals] })
              const resolved = Effect.isEffect(out) ? await Effect.runPromise(out as Effect.Effect<void | number>) : await out
              return typeof resolved === "number" ? resolved : 0
            },
            catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
          }),
        targetProvider,
        rpcId,
      ),
    )
    const output = bag.join("\n").trim()
    let parsed: unknown = null
    if (output) {
      try {
        parsed = JSON.parse(output)
      } catch {
        parsed = null
      }
    }
    return { exitCode, output, json: parsed }
  }

  const handleMethod = async (id: RpcId, method: string, rawParams: unknown): Promise<unknown> => {
    const params = asObject(rawParams)
    switch (method) {
      case "ping": {
        return {
          protocolVersion: PROTOCOL_VERSION,
          version: pkg.version,
          pid: process.pid,
          capabilities: ["file.stream", "exec.env", "exec.user", "exec.stdinBase64", "sandbox.ephemeral"],
        }
      }
      case "version": {
        return {
          protocolVersion: PROTOCOL_VERSION,
          name: pkg.name,
          version: pkg.version,
          commit: ownCommit() ?? null,
          pinned: Boolean(process.env.SBXCTL_PINNED),
        }
      }
      case "config.reload": {
        await disposeRuntimes()
        cachedRoot = null
        const root = await getRoot()
        return { ok: true, defaultProfile: root.defaultProfile, profiles: root.names }
      }
      case "shutdown": {
        shuttingDown = true
        return { ok: true }
      }
      case "profile.list": {
        const root = await getRoot()
        return profilesOf(root)
      }
      case "profile.show": {
        const root = await getRoot()
        const name = optString(params, "profile") ?? root.defaultProfile
        if (!name) throw rpcError(-32602, "invalid_params", "no profile given and no default profile")
        const p = root.profile(name)
        return {
          profile: p.name,
          source: p.source,
          ...(p.base === p.name ? {} : { builtOn: p.base }),
          shared: p.shared,
          ...(p.state ? { state: p.state.description } : {}),
          dir: p.dir,
          provider: p.provider.description,
          ...(p.provider.credentials ? { credentials: p.provider.credentials } : {}),
          ...(providersOf(p).length > 1 ? { providers: providersOf(p).map((one) => ({ name: one.name, description: one.description })) } : {}),
          plugins: p.plugins.map((x) => `${x.id} (${x.kind})`),
          settings: p.settings,
          ...(p.locked?.length ? { locked: p.locked } : {}),
          ...(p.ignored?.length ? { ignoredOfYours: p.ignored } : {}),
        }
      }
      case "doctor": {
        const root = await getRoot()
        const profileName = pickProfile(root, optString(params, "profile"))
        const asked = optString(params, "provider")
        const profile = onProvider(root.profile(profileName), asked)
        const others = asked === undefined ? providersOf(profile).slice(1) : []
        const [mine, ...theirs] = await Promise.all([
          withEngine(root, profileName, (e) => e.doctor, asked, id),
          ...others.map((other) =>
            withEngine(root, profileName, (e) => e.doctor, other.name, id).catch(
              (e): ReadonlyArray<Finding> => [{ level: "fix", label: `${other.description}: check failed`, fix: text(e) }],
            ),
          ),
        ])
        const findings = [...mine]
        const ready = !findings.some((f) => f.level === "fix")
        const told = (f: Finding) => findings.some((own) => own.level === f.level && own.label === f.label && own.fix === f.fix)
        const elsewhere = others.map((other, i) => ({
          name: other.name,
          provider: other.description,
          ready: !theirs[i]!.some((f) => f.level === "fix"),
          findings: theirs[i]!.filter((f) => !told(f)),
        }))
        return {
          profile: profile.name,
          provider: profile.provider.description,
          ready,
          findings,
          ...(elsewhere.length ? { otherProviders: elsewhere } : {}),
          ...(profile.ignored?.length ? { ignoredOfYours: profile.ignored } : {}),
        }
      }
      case "sandbox.list": {
        const root = await getRoot()
        const profileFilter = optString(params, "profile")
        const local = optBool(params, "local") ?? false
        const includeEphemeral = optBool(params, "includeEphemeral") ?? false
        const wantedTags = parseTagFilter(params.tag ?? params.tags)
        if (!local) await syncProfiles(root, profileFilter)
        const sandboxes = store
          .all()
          .filter((s) => !profileFilter || s.profile === profileFilter)
          .filter((s) => includeEphemeral || s.plugins.core?.ephemeral !== true)
          .filter((s) => {
            if (!wantedTags.length) return true
            const tags = tagsOf(s.plugins.core?.tags)
            return wantedTags.every(([k, v]) => (v === undefined ? Object.hasOwn(tags, k) : tags[k] === v))
          })
          .map(sandboxReportOf(root))
        return { sandboxes }
      }
      case "sandbox.get": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileFilter = optString(params, "profile")
        const local = optBool(params, "local") ?? false
        if (!store.get(name) && !local) {
          await syncProfiles(root, profileFilter)
        }
        const sb = store.get(name)
        if (!sb) return { sandbox: null }
        if (profileFilter && sb.profile !== profileFilter) {
          throw fail(`${name} belongs to profile ${sb.profile}, not ${profileFilter}`)
        }
        return { sandbox: sandboxReportOf(root)(sb) }
      }
      case "sandbox.check": {
        const root = await getRoot()
        const profileFilter = optString(params, "profile")
        const askedProvider = optString(params, "provider")
        const profileNames = profileFilter ? [profileFilter] : [...new Set([...root.names, ...store.all().map((s) => s.profile)])]
        await Promise.all(
          profileNames.map(async (pName) => {
            let p: ProfileConfig
            try {
              p = root.profile(pName)
            } catch {
              return
            }
            const providers = askedProvider ? [askedProvider] : providersOf(p).map((d) => d.name)
            await Promise.all(
              providers.map((prov) =>
                withEngine(root, pName, (e) => e.check, prov, id).catch(() => undefined),
              ),
            )
          }),
        )
        const sandboxes = store
          .all()
          .filter((s) => !profileFilter || s.profile === profileFilter)
          .map(sandboxReportOf(root))
        return { sandboxes }
      }
      case "sandbox.up": {
        const root = await getRoot()
        const name = needString(params, "name")
        const requestedProfile = optString(params, "profile")
        const askedProvider = optString(params, "provider")
        const profileName = pickProfile(root, requestedProfile, name)
        const repo = optString(params, "repo")
        const branch = optString(params, "branch")
        const rawClone = optString(params, "clone")
        if (rawClone !== undefined && !isGitCloneMode(rawClone)) {
          throw rpcError(-32602, "invalid_params", `clone must be "full", "thin", or "blobless", got ${JSON.stringify(rawClone)}`)
        }
        const clone: GitCloneMode | undefined = rawClone
        const snapshot = optString(params, "snapshot")
        const rawImage = params.image
        let image: string | CustomImageSpec | undefined
        if (rawImage !== undefined && rawImage !== null) {
          if (typeof rawImage === "string") {
            image = rawImage
          } else if (typeof rawImage === "object" && !Array.isArray(rawImage)) {
            const obj = rawImage as Record<string, unknown>
            const base = optString(obj, "base")
            const commands = optStringArray(obj, "commands")
            image = { ...(base !== undefined ? { base } : {}), ...(commands !== undefined ? { commands } : {}) }
          } else {
            throw rpcError(-32602, "invalid_params", "image must be a string image ID or { base?, commands? } object")
          }
        }
        const rawVolumes = params.volumes
        let volumes: VolumeMountSpec[] | undefined
        if (rawVolumes !== undefined && rawVolumes !== null) {
          if (!Array.isArray(rawVolumes)) throw rpcError(-32602, "invalid_params", "volumes must be an array")
          volumes = rawVolumes.map((item) => {
            const o = asObject(item, "volume")
            return {
              name: needString(o, "name"),
              mountPath: needString(o, "mountPath"),
              ...(optBool(o, "readOnly") !== undefined ? { readOnly: optBool(o, "readOnly") } : {}),
              ...(optString(o, "subPath") !== undefined ? { subPath: optString(o, "subPath") } : {}),
            }
          })
        }
        const rawS3 = params.s3Mounts
        let s3Mounts: S3MountSpec[] | undefined
        if (rawS3 !== undefined && rawS3 !== null) {
          if (!Array.isArray(rawS3)) throw rpcError(-32602, "invalid_params", "s3Mounts must be an array")
          s3Mounts = rawS3.map((item) => {
            const o = asObject(item, "s3Mount")
            const fmt = optString(o, "format")
            if (fmt !== undefined && fmt !== "auto" && fmt !== "rafs" && fmt !== "raw") {
              throw rpcError(-32602, "invalid_params", `s3Mount.format must be auto, rafs, or raw, got ${JSON.stringify(fmt)}`)
            }
            return normalizeS3Mount({
              bucket: needString(o, "bucket"),
              mountPath: needString(o, "mountPath"),
              readOnly: optBool(o, "readOnly") ?? true,
              ...(optString(o, "prefix") !== undefined ? { prefix: optString(o, "prefix") } : {}),
              ...(optString(o, "key") !== undefined ? { key: optString(o, "key") } : {}),
              ...(optString(o, "secret") !== undefined ? { secret: optString(o, "secret") } : {}),
              ...(fmt ? { format: fmt } : {}),
            })
          })
        }
        const reserveKey = optString(params, "reserveKey")
        const waitSetup = optBool(params, "waitSetup") ?? false
        const pair = optBool(params, "pair") ?? false
        const open = optBool(params, "open") ?? false
        const cpu = optCpuParam(params)
        const memoryMiB = optMemoryParam(params)
        const gpu = optGpuParam(params)
        const timeoutSeconds = optTimeoutSecondsParam(params)
        const idleMinutes = optIdleMinutesParam(params)
        const workdir = optString(params, "workdir")
        const blockNetwork = optBool(params, "blockNetwork")
        const egressAllow = optStringArray(params, "egressAllow")
        const ephemeral = optBool(params, "ephemeral")
        const noSnapshot = optBool(params, "noSnapshot")
        const rawTtl = params.ttlSeconds ?? params.ttl
        let ttlSeconds: number | undefined
        if (rawTtl !== undefined && rawTtl !== null) {
          if (typeof rawTtl !== "number" && typeof rawTtl !== "string") {
            throw rpcError(-32602, "invalid_params", "ttl must be a duration string (e.g. 30m) or positive number of seconds")
          }
          try {
            ttlSeconds = parseDurationSeconds(rawTtl)
          } catch (cause) {
            throw rpcError(-32602, "invalid_params", text(cause))
          }
        }
        const reapOnExit = optBool(params, "reapOnExit") ?? (ephemeral === true)
        let tags: Record<string, string> | undefined
        if (params.tags !== undefined && params.tags !== null) {
          if (typeof params.tags !== "object" || Array.isArray(params.tags)) {
            throw rpcError(-32602, "invalid_params", "tags must be an object mapping keys to strings")
          }
          tags = {}
          for (const [k, v] of Object.entries(params.tags as Record<string, unknown>)) {
            if (typeof v !== "string") throw rpcError(-32602, "invalid_params", `tag ${k} value must be a string`)
            const [pk, pv] = parseTag(`${k}=${v}`)
            tags[pk] = pv
          }
        }
        const initialProvider = store.get(name) ? (askedProvider ?? madeOn(root, name)) : askedProvider
        let needAdoptedUrls = false
        const upRes = await withEngine(
          root,
          profileName,
          (e) =>
            Effect.gen(function* () {
              yield* e.up(name, {
                ...(repo ? { repo } : {}),
                ...(branch ? { branch } : {}),
                ...(clone ? { clone } : {}),
                ...(snapshot !== undefined ? { snapshot } : {}),
                ...(image !== undefined ? { image } : {}),
                ...(volumes?.length ? { volumes } : {}),
                ...(s3Mounts?.length ? { s3Mounts } : {}),
                ...(reserveKey !== undefined ? { reserveKey } : {}),
                ...(cpu !== undefined ? { cpu } : {}),
                ...(memoryMiB !== undefined ? { memoryMiB } : {}),
                ...(gpu !== undefined ? { gpu } : {}),
                ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
                ...(idleMinutes !== undefined ? { idleMinutes } : {}),
                ...(workdir !== undefined ? { workdir } : {}),
                ...(blockNetwork !== undefined ? { blockNetwork } : {}),
                ...(egressAllow !== undefined ? { egressAllow } : {}),
                ...(ephemeral !== undefined ? { ephemeral } : {}),
                ...(noSnapshot !== undefined ? { noSnapshot } : {}),
                ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
                ...(tags && Object.keys(tags).length ? { tags } : {}),
                ...(waitSetup ? { waitSetup: true } : {}),
                pair,
                open,
              })
              const urls = yield* e.urls(name, { refresh: false }).pipe(
                Effect.catch(() => {
                  needAdoptedUrls = true
                  return Effect.succeed([] as Array<{ name: string; url: string }>)
                }),
              )
              return { sandbox: sandboxReport(store.get(name)!), urls: formatUrls(urls) }
            }),
          initialProvider,
          id,
        )
        if (reapOnExit) ephemeralOwned.add(name)
        const adoptedProvider = madeOn(root, name)
        const effectiveInitial = initialProvider ?? root.profile(profileName).provider.name
        if (needAdoptedUrls && adoptedProvider && adoptedProvider !== effectiveInitial) {
          const urls = await withEngine(
            root,
            profileName,
            (e) => e.urls(name, { refresh: false }).pipe(Effect.catch(() => Effect.succeed([] as Array<{ name: string; url: string }>))),
            adoptedProvider,
            id,
          )
          return { ...upRes, urls: formatUrls(urls) }
        }
        return upRes
      }
      case "sandbox.sleep": {
        const root = await getRoot()
        const name = needString(params, "name")
        const requestedProfile = optString(params, "profile")
        const profileName = pickProfile(root, requestedProfile, name)
        await withEngine(root, profileName, (e) => e.sleep(name), madeOn(root, name), id)
        return { sandbox: sandboxReportOf(root)(store.get(name)!) }
      }
      case "sandbox.rm": {
        const root = await getRoot()
        const names = optStringArray(params, "names") ?? (params.name ? [needString(params, "name")] : undefined)
        if (!names || !names.length) throw rpcError(-32602, "invalid_params", "names must be a non-empty array of strings")
        const requestedProfile = optString(params, "profile")
        const force = optBool(params, "force") ?? false
        const keepSnapshot = optBool(params, "keepSnapshot") ?? false
        for (const name of names) {
          if (!store.get(name)) await syncProfiles(root, requestedProfile)
          const profileName = pickProfile(root, requestedProfile, name)
          await withEngine(root, profileName, (e) => e.rm(name, { force, keepSnapshot }), madeOn(root, name), id)
          ephemeralOwned.delete(name)
        }
        return { removed: names }
      }
      case "sandbox.snapshot": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        return await withEngine(root, profileName, (e) => e.snapshot(name), madeOn(root, name), id)
      }
      case "sandbox.snapshots": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        return await withEngine(root, profileName, (e) => e.snapshots(name), madeOn(root, name), id)
      }
      case "sandbox.restore": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const snapshotId = optString(params, "snapshotId")
        const wake = optBool(params, "wake") ?? true
        const waitSetup = optBool(params, "waitSetup") ?? false
        const restored = await withEngine(
          root,
          profileName,
          (e) =>
            e.restore(name, {
              ...(snapshotId !== undefined ? { snapshotId } : {}),
              wake,
              ...(waitSetup ? { waitSetup: true } : {}),
            }),
          madeOn(root, name),
          id,
        )
        const urls =
          restored.status === "awake"
            ? formatUrls(await withEngine(root, profileName, (e) => e.urls(name), madeOn(root, name)).catch(() => []))
            : []
        return { sandbox: sandboxReportOf(root)(store.get(name)!), snapshotId: restored.snapshotId, urls }
      }
      case "sandbox.resize": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const cpu = optCpuParam(params)
        const memoryMiB = optMemoryParam(params)
        const gpu = optGpuParam(params)
        const reset = optBool(params, "reset") ?? false
        const wake = optBool(params, "wake") ?? true
        const waitSetup = optBool(params, "waitSetup") ?? false
        if (reset && (cpu !== undefined || memoryMiB !== undefined || gpu !== undefined)) {
          throw rpcError(-32602, "invalid_params", "reset cannot be combined with cpu, memory, or gpu")
        }
        if (!reset && cpu === undefined && memoryMiB === undefined && gpu === undefined) {
          throw rpcError(-32602, "invalid_params", "give cpu, memory, gpu, or reset: true")
        }
        const resized = await withEngine(
          root,
          profileName,
          (e) =>
            e.resize(name, {
              ...(cpu !== undefined ? { cpu } : {}),
              ...(memoryMiB !== undefined ? { memoryMiB } : {}),
              ...(gpu !== undefined ? { gpu } : {}),
              ...(reset ? { reset: true } : {}),
              wake,
              ...(waitSetup ? { waitSetup: true } : {}),
              open: false,
            }),
          madeOn(root, name),
          id,
        )
        const urls =
          resized.status === "awake"
            ? formatUrls(await withEngine(root, profileName, (e) => e.urls(name, { refresh: false }), madeOn(root, name)).catch(() => []))
            : []
        return {
          sandbox: sandboxReportOf(root)(store.get(name)!),
          before: resized.before,
          resources: resized.resources,
          changed: resized.changed,
          snapshotId: resized.snapshotId,
          urls,
        }
      }
      case "sandbox.url": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const urls = await withEngine(root, profileName, (e) => e.urls(name), madeOn(root, name), id)
        return { sandbox: name, urls: formatUrls(urls) }
      }
      case "sandbox.inspect": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const details = await withEngine(root, profileName, (e) => e.inspect(name), madeOn(root, name), id)
        return { sandbox: name, ...details }
      }
      case "sandbox.activity": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        return await withEngine(root, profileName, (e) => e.activity(name), madeOn(root, name), id)
      }
      case "sandbox.logs": {
        const root = await getRoot()
        const name = needString(params, "name")
        const lines = optNumber(params, "lines") ?? 60
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const logs = await withEngine(root, profileName, (e) => e.readLogs(name, lines), madeOn(root, name), id)
        return { sandbox: name, logs }
      }
      case "sandbox.plan": {
        const root = await getRoot()
        const name = needString(params, "name")
        const repo = optString(params, "repo")
        const image = optString(params, "image")
        const rawVolumes = params.volumes
        const volumes: VolumeMountSpec[] | undefined = Array.isArray(rawVolumes)
          ? rawVolumes.map((item) => {
              const o = asObject(item, "volume")
              return {
                name: needString(o, "name"),
                mountPath: needString(o, "mountPath"),
                ...(optBool(o, "readOnly") !== undefined ? { readOnly: optBool(o, "readOnly") } : {}),
                ...(optString(o, "subPath") !== undefined ? { subPath: optString(o, "subPath") } : {}),
              }
            })
          : undefined
        const rawS3 = params.s3Mounts
        const s3Mounts: S3MountSpec[] | undefined = Array.isArray(rawS3)
          ? rawS3.map((item) => {
              const o = asObject(item, "s3Mount")
              const fmt = optString(o, "format")
              if (fmt !== undefined && fmt !== "auto" && fmt !== "rafs" && fmt !== "raw") {
                throw rpcError(-32602, "invalid_params", `s3Mount.format must be auto, rafs, or raw, got ${JSON.stringify(fmt)}`)
              }
              return normalizeS3Mount({
                bucket: needString(o, "bucket"),
                mountPath: needString(o, "mountPath"),
                readOnly: optBool(o, "readOnly") ?? true,
                ...(optString(o, "prefix") !== undefined ? { prefix: optString(o, "prefix") } : {}),
                ...(optString(o, "key") !== undefined ? { key: optString(o, "key") } : {}),
                ...(optString(o, "secret") !== undefined ? { secret: optString(o, "secret") } : {}),
                ...(fmt ? { format: fmt } : {}),
              })
            })
          : undefined
        const gpu = optGpuParam(params)
        const timeoutSeconds = optTimeoutSecondsParam(params)
        const idleMinutes = optIdleMinutesParam(params)
        const workdir = optString(params, "workdir")
        const blockNetwork = optBool(params, "blockNetwork")
        const egressAllow = optStringArray(params, "egressAllow")
        const askedProvider = optString(params, "provider")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const providerName = store.get(name) ? (askedProvider ?? madeOn(root, name)) : askedProvider
        return await withEngine(
          root,
          profileName,
          (e) =>
            e.plan(name, {
              ...(repo ? { repo } : {}),
              ...(image !== undefined ? { image } : {}),
              ...(volumes?.length ? { volumes } : {}),
              ...(s3Mounts?.length ? { s3Mounts } : {}),
              ...(gpu !== undefined ? { gpu } : {}),
              ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
              ...(idleMinutes !== undefined ? { idleMinutes } : {}),
              ...(workdir !== undefined ? { workdir } : {}),
              ...(blockNetwork !== undefined ? { blockNetwork } : {}),
              ...(egressAllow !== undefined ? { egressAllow } : {}),
            }),
          providerName,
          id,
        )
      }
      case "sandbox.setup": {
        const root = await getRoot()
        const name = needString(params, "name")
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const res = await withEngine(root, profileName, (e) => e.runSetup(name), madeOn(root, name), id)
        return { sandbox: name, exitCode: res.code, output: res.log }
      }
      case "sandbox.tag": {
        const root = await getRoot()
        const name = needString(params, "name")
        const requestedProfile = optString(params, "profile")
        if (!store.get(name)) await syncProfiles(root, requestedProfile)
        const profileName = pickProfile(root, requestedProfile, name)
        const remove = optStringArray(params, "remove") ?? []
        let set: Record<string, string> = {}
        if (params.set !== undefined && params.set !== null) {
          if (typeof params.set !== "object" || Array.isArray(params.set)) {
            throw rpcError(-32602, "invalid_params", "set must be an object mapping keys to strings")
          }
          for (const [k, v] of Object.entries(params.set as Record<string, unknown>)) {
            if (typeof v !== "string") throw rpcError(-32602, "invalid_params", `tag ${k} value must be a string`)
            const [pk, pv] = parseTag(`${k}=${v}`)
            set[pk] = pv
          }
        }
        for (const k of remove) {
          if (Object.hasOwn(set, tagKey(k))) {
            throw rpcError(-32602, "invalid_params", `tag ${k} is both set and removed`)
          }
        }
        if (Object.keys(set).length > 0 || remove.length > 0) {
          await withEngine(root, profileName, (e) => e.tag(name, set, remove), madeOn(root, name), id)
        } else {
          await withEngine(root, profileName, (e) => e.sync, madeOn(root, name), id)
        }
        const now_ = store.get(name)
        if (!now_) throw rpcError(-32001, "not_found", `no sandbox named ${name}`)
        return { sandbox: name, tags: sandboxReport(now_).tags }
      }
      case "sandbox.exec": {
        const root = await getRoot()
        const name = needString(params, "name")
        const command = needString(params, "command")
        const cwd = optString(params, "cwd")
        const timeoutSeconds = optNumber(params, "timeoutSeconds")
        const stdinText = optString(params, "stdin")
        const stdinBase64 = optString(params, "stdinBase64")
        if (stdinText !== undefined && stdinBase64 !== undefined) {
          throw rpcError(-32602, "invalid_params", "pass either stdin or stdinBase64, not both")
        }
        const stdin: string | Uint8Array | undefined =
          stdinBase64 !== undefined ? new Uint8Array(Buffer.from(stdinBase64, "base64")) : stdinText
        const env = optExecEnv(params)
        const user = optExecUser(params)
        const stream = optBool(params, "stream") ?? false
        if (cwd !== undefined && cwd === "") throw rpcError(-32602, "invalid_params", "cwd must not be empty")
        if (timeoutSeconds !== undefined && timeoutSeconds <= 0) {
          throw rpcError(-32602, "invalid_params", "timeoutSeconds must be positive")
        }
        const profileName = pickProfile(root, optString(params, "profile"), name)
        let streamedAny = false
        const out = await withEngine(
          root,
          profileName,
          (e) =>
            e.exec(name, command, {
              ...(cwd !== undefined ? { cwd } : {}),
              ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
              ...(env !== undefined ? { env } : {}),
              ...(user !== undefined ? { user } : {}),
              ...(stdin !== undefined ? { stdin } : {}),
              ...(stream
                ? {
                    onStdout: (chunk: string) => {
                      if (!chunk) return
                      streamedAny = true
                      void sendStream(id, "stdout", chunk)
                    },
                  }
                : {}),
            }),
          madeOn(root, name),
          id,
        )
        if (stream) {
          if (!streamedAny && out.stdout) await sendStream(id, "stdout", out.stdout)
          if (out.stderr) await sendStream(id, "stderr", out.stderr)
        }
        return { code: out.code, stdout: out.stdout, stderr: out.stderr }
      }
      case "file.read": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 120
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const script =
          `p=${sq(path)}\n` +
          `if [ -d "$p" ]; then exit 67; fi\n` +
          `if [ ! -e "$p" ]; then exit 66; fi\n` +
          `base64 < "$p" | tr -d '\\n'`
        const out = await withEngine(
          root,
          profileName,
          (e) => e.exec(name, script, { timeoutSeconds, ...(user !== undefined ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        if (out.code === 66) throw rpcError(-32001, "not_found", `no such file in ${name}: ${path}`)
        if (out.code === 67) throw rpcError(-32602, "invalid_params", `path in ${name} is a directory: ${path}`)
        if (out.code !== 0) {
          throw fail(`reading ${path} in ${name}: ${(out.stderr || out.stdout).trim() || `exit ${out.code}`}`)
        }
        const contentBase64 = out.stdout.replace(/\s+/g, "")
        const size = Buffer.from(contentBase64, "base64").length
        return { path, contentBase64, size }
      }
      case "file.write": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const rawB64 = params.contentBase64
        if (typeof rawB64 !== "string") throw rpcError(-32602, "invalid_params", "contentBase64 must be a string")
        const mode = optString(params, "mode")
        if (mode !== undefined && !/^[0-7]{3,4}$/.test(mode)) {
          throw rpcError(-32602, "invalid_params", `mode must be octal like "644" or "0755", not ${JSON.stringify(mode)}`)
        }
        const mkdir = optBool(params, "mkdir") ?? true
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 120
        const decoded = Buffer.from(rawB64, "base64")
        const cleanB64 = decoded.toString("base64")
        const dirStep = mkdir ? `mkdir -p "$(dirname "$p")" && ` : ""
        const chmodStep = mode ? ` && chmod ${mode} "$p"` : ""
        const script = `p=${sq(path)}\n${dirStep}base64 -d > "$p"${chmodStep}`
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const out = await withEngine(
          root,
          profileName,
          (e) => e.exec(name, script, { stdin: cleanB64, timeoutSeconds, ...(user !== undefined ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        if (out.code !== 0) {
          throw fail(`writing ${path} in ${name}: ${(out.stderr || out.stdout).trim() || `exit ${out.code}`}`)
        }
        return { path, size: decoded.length }
      }
      case "file.stat": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 60
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const script =
          `p=${sq(path)}\n` +
          `if [ -d "$p" ]; then printf 'dir|0\\n'\n` +
          `elif [ -f "$p" ]; then printf 'file|%s\\n' "$(wc -c < "$p" | tr -d ' ')"\n` +
          `elif [ -e "$p" ] || [ -L "$p" ]; then printf 'other|0\\n'\n` +
          `else printf 'missing|0\\n'\n` +
          `fi`
        const out = await withEngine(
          root,
          profileName,
          (e) => e.exec(name, script, { timeoutSeconds, ...(user !== undefined ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        if (out.code !== 0) {
          throw fail(`stating ${path} in ${name}: ${(out.stderr || out.stdout).trim() || `exit ${out.code}`}`)
        }
        const line = out.stdout.trim().split("\n").pop() ?? "missing|0"
        const [kind, sizeStr] = line.split("|")
        const size = Number(sizeStr) || 0
        return {
          path,
          exists: kind !== "missing",
          isFile: kind === "file",
          isDir: kind === "dir",
          size,
        }
      }
      case "file.list": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 60
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const script =
          `p=${sq(path)}\n` +
          `if [ ! -e "$p" ]; then exit 66; fi\n` +
          `if [ ! -d "$p" ]; then exit 67; fi\n` +
          `for f in "$p"/* "$p"/.[!.]* "$p"/..?*; do\n` +
          `  [ -e "$f" ] || [ -L "$f" ] || continue\n` +
          `  n=\${f##*/}\n` +
          `  if [ -d "$f" ]; then\n` +
          `    printf 'd\\t0\\t%s\\n' "$n"\n` +
          `  elif [ -f "$f" ]; then\n` +
          `    printf 'f\\t%s\\t%s\\n' "$(wc -c < "$f" | tr -d ' ')" "$n"\n` +
          `  else\n` +
          `    printf 'o\\t0\\t%s\\n' "$n"\n` +
          `  fi\n` +
          `done`
        const out = await withEngine(
          root,
          profileName,
          (e) => e.exec(name, script, { timeoutSeconds, ...(user !== undefined ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        if (out.code === 66) throw rpcError(-32001, "not_found", `no such directory in ${name}: ${path}`)
        if (out.code === 67) throw rpcError(-32602, "invalid_params", `path in ${name} is not a directory: ${path}`)
        if (out.code !== 0) {
          throw fail(`listing ${path} in ${name}: ${(out.stderr || out.stdout).trim() || `exit ${out.code}`}`)
        }
        const entries: Array<{ name: string; isDir: boolean; size: number }> = []
        for (const raw of out.stdout.split("\n")) {
          if (!raw) continue
          const t1 = raw.indexOf("\t")
          const t2 = t1 >= 0 ? raw.indexOf("\t", t1 + 1) : -1
          if (t1 < 0 || t2 < 0) continue
          const kind = raw.slice(0, t1)
          const size = Number(raw.slice(t1 + 1, t2)) || 0
          const entryName = raw.slice(t2 + 1)
          entries.push({ name: entryName, isDir: kind === "d", size })
        }
        entries.sort((a, b) => a.name.localeCompare(b.name))
        return { path, entries }
      }
      case "file.rm": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        if (path === "/") throw rpcError(-32602, "invalid_params", "refusing to remove /")
        const recursive = optBool(params, "recursive") ?? false
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 60
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const script =
          `p=${sq(path)}\n` +
          `if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf '0\\n'; exit 0; fi\n` +
          `rm -${recursive ? "rf" : "f"} "$p" && printf '1\\n'`
        const out = await withEngine(
          root,
          profileName,
          (e) => e.exec(name, script, { timeoutSeconds, ...(user !== undefined ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        if (out.code !== 0) {
          throw fail(`removing ${path} in ${name}: ${(out.stderr || out.stdout).trim() || `exit ${out.code}`}`)
        }
        const removed = out.stdout.trim().split("\n").pop() === "1"
        return { path, removed }
      }
      case "file.write.open": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const mode = optString(params, "mode")
        if (mode !== undefined && !/^[0-7]{3,4}$/.test(mode)) {
          throw rpcError(-32602, "invalid_params", `mode must be octal like "644" or "0755", not ${JSON.stringify(mode)}`)
        }
        const mkdir = optBool(params, "mkdir") ?? true
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 600
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const stream = await withEngine(
          root,
          profileName,
          (e) => e.openFileWrite(name, path, { mkdir, timeoutSeconds, ...(mode ? { mode } : {}), ...(user ? { user } : {}) }),
          madeOn(root, name),
          id,
        )
        const handleId = randomBytes(12).toString("hex")
        const entry = {
          path,
          stream,
          nextSeq: 0,
          received: 0,
          chain: Promise.resolve(),
          timer: setTimeout(() => {
            if (openFileWrites.delete(handleId)) void stream.abort().catch(() => {})
          }, FILE_WRITE_IDLE_MS),
        }
        entry.timer.unref?.()
        openFileWrites.set(handleId, entry)
        return { handleId }
      }
      case "file.write.chunk": {
        const handleId = needString(params, "handleId")
        const entry = openFileWrites.get(handleId)
        if (!entry) throw rpcError(-32001, "not_found", `no open file write handle: ${handleId}`)
        const seq = params.seq
        if (typeof seq !== "number" || !Number.isInteger(seq) || seq !== entry.nextSeq) {
          throw rpcError(-32602, "invalid_params", `expected chunk seq ${entry.nextSeq}, got ${JSON.stringify(seq)}`)
        }
        const rawB64 = params.dataBase64
        if (typeof rawB64 !== "string") throw rpcError(-32602, "invalid_params", "dataBase64 must be a string")
        const chunk = new Uint8Array(Buffer.from(rawB64, "base64"))
        entry.nextSeq++
        entry.received += chunk.byteLength
        const received = entry.received
        armWriteTimer(handleId, entry)
        const writeTask = entry.chain.then(() => entry.stream.write(chunk))
        entry.chain = writeTask.catch(() => {})
        await writeTask
        return { ok: true, received }
      }
      case "file.write.close": {
        const handleId = needString(params, "handleId")
        const entry = openFileWrites.get(handleId)
        if (!entry) throw rpcError(-32001, "not_found", `no open file write handle: ${handleId}`)
        openFileWrites.delete(handleId)
        clearTimeout(entry.timer)
        const abort = optBool(params, "abort") ?? false
        if (abort) {
          await entry.chain.catch(() => {})
          await entry.stream.abort().catch(() => {})
          return { path: entry.path, size: 0, aborted: true }
        }
        await entry.chain
        const res = await entry.stream.close()
        return { path: entry.path, size: res.size, aborted: false }
      }
      case "file.read.stream": {
        const root = await getRoot()
        const name = needString(params, "name")
        const path = needString(params, "path")
        const user = optExecUser(params)
        const timeoutSeconds = optNumber(params, "timeoutSeconds") ?? 600
        const chunkSize = Math.max(4096, Math.min(1024 * 1024, Math.floor(optNumber(params, "chunkSize") ?? 256 * 1024)))
        const profileName = pickProfile(root, optString(params, "profile"), name)
        const ac = new AbortController()
        const key = idKey(id)
        activeAborts.set(key, ac)
        try {
          const readable = await withEngine(
            root,
            profileName,
            (e) => e.readFileStream(name, path, { timeoutSeconds, ...(user ? { user } : {}) }),
            madeOn(root, name),
            id,
          )
          const reader = readable.getReader()
          let total = 0
          let pending = new Uint8Array(0)
          try {
            for (;;) {
              if (ac.signal.aborted) {
                await reader.cancel().catch(() => {})
                throw rpcError(-32000, "cancelled", "request cancelled")
              }
              const { value, done } = await reader.read()
              if (value && value.byteLength > 0) {
                const merged = new Uint8Array(pending.byteLength + value.byteLength)
                merged.set(pending, 0)
                merged.set(value, pending.byteLength)
                let off = 0
                while (merged.byteLength - off >= chunkSize) {
                  const slice = merged.subarray(off, off + chunkSize)
                  await sendStream(id, "data", Buffer.from(slice).toString("base64"))
                  total += slice.byteLength
                  off += chunkSize
                }
                pending = merged.subarray(off)
              }
              if (done) {
                if (pending.byteLength > 0) {
                  await sendStream(id, "data", Buffer.from(pending).toString("base64"))
                  total += pending.byteLength
                }
                break
              }
            }
          } finally {
            reader.releaseLock()
          }
          return { path, size: total }
        } catch (cause) {
          const msg = text(cause)
          if (msg.includes("no such file")) throw rpcError(-32001, "not_found", msg)
          if (msg.includes("is a directory")) throw rpcError(-32602, "invalid_params", msg)
          throw cause
        } finally {
          activeAborts.delete(key)
        }
      }
      case "command.run": {
        const root = await getRoot()
        const commandStr = needString(params, "command")
        const words = commandStr.trim().split(/\s+/).filter(Boolean)
        if (!words.length) throw rpcError(-32602, "invalid_params", "command must not be empty")
        const profileName = pickProfile(root, optString(params, "profile"))
        const provider = optString(params, "provider")
        const positionals = optStringArray(params, "args") ?? []
        const valuesObj: Record<string, string | boolean | undefined> = {}
        if (params.values !== undefined && params.values !== null) {
          if (typeof params.values !== "object" || Array.isArray(params.values)) {
            throw rpcError(-32602, "invalid_params", "values must be an object")
          }
          for (const [k, v] of Object.entries(params.values as Record<string, unknown>)) {
            if (typeof v === "string" || typeof v === "boolean" || v === undefined) {
              valuesObj[k] = v
            } else {
              throw rpcError(-32602, "invalid_params", `command option ${k} must be a string or boolean`)
            }
          }
        }
        return await invokePluginCommand(root, profileName, words, positionals, valuesObj, provider, id)
      }
      case "image.build": {
        const root = await getRoot()
        const profileName = pickProfile(root, optString(params, "profile"))
        const providerName = optString(params, "provider")
        const base = optString(params, "base")
        const commands = optStringArray(params, "commands")
        return await withEngine(
          root,
          profileName,
          (e) =>
            e.buildCustomImage({
              ...(base !== undefined ? { base } : {}),
              ...(commands !== undefined ? { commands } : {}),
            }),
          providerName,
          id,
        )
      }
      case "image.rm": {
        const root = await getRoot()
        const profileName = pickProfile(root, optString(params, "profile"))
        const providerName = optString(params, "provider")
        const imageId = needString(params, "imageId")
        return await withEngine(root, profileName, (e) => e.rmCustomImage(imageId), providerName, id)
      }
      case "dataset.push": {
        const localDir = needString(params, "localDir")
        const target = needString(params, "target")
        const fmt = optString(params, "format")
        if (fmt !== undefined && fmt !== "rafs" && fmt !== "raw") {
          throw rpcError(-32602, "invalid_params", `format must be "rafs" or "raw", got ${JSON.stringify(fmt)}`)
        }
        const modalOpts = target.trim().startsWith("modal-volume://") ? resolveModalDatasetOptions(optString(params, "profile")) : undefined
        return await pushDatasetLocal(localDir, target, {
          ...(fmt ? { format: fmt } : {}),
          ...(modalOpts ? { modal: modalOpts } : {}),
        })
      }
      case "reserve.create": {
        const root = await getRoot()
        const count = params.count
        if (typeof count !== "number" || !Number.isInteger(count) || count < 1) {
          throw rpcError(-32602, "invalid_params", "count must be a positive integer")
        }
        const ttl = optString(params, "ttl")
        const wait = optBool(params, "wait") ?? false
        const warm = optBool(params, "warm") ?? false
        const key = optString(params, "key")
        const noImage = optBool(params, "noImage") ?? false
        const providerName = optString(params, "provider")
        const profileName = pickProfile(root, optString(params, "profile"))
        let imageId: string | undefined
        if (params.image !== undefined && params.image !== null) {
          if (typeof params.image === "string") {
            imageId = params.image
          } else if (typeof params.image === "object" && !Array.isArray(params.image)) {
            const imgObj = params.image as Record<string, unknown>
            const base = optString(imgObj, "base")
            const commands = optStringArray(imgObj, "commands")
            const built = await withEngine(
              root,
              profileName,
              (e) => e.buildCustomImage({ ...(base !== undefined ? { base } : {}), ...(commands !== undefined ? { commands } : {}) }),
              providerName,
              id,
            )
            imageId = built.imageId
          } else {
            throw rpcError(-32602, "invalid_params", "image must be an image ID string or { base?, commands? } object")
          }
        }
        const res = await invokePluginCommand(
          root,
          profileName,
          ["reserve"],
          [],
          {
            count: String(count),
            ...(ttl !== undefined ? { ttl } : {}),
            ...(wait ? { wait: true } : {}),
            ...(warm ? { warm: true } : {}),
            ...(key !== undefined ? { key } : {}),
            ...(imageId !== undefined ? { "image-id": imageId } : {}),
            ...(noImage ? { "no-image": true } : {}),
            json: true,
          },
          providerName,
          id,
        )
        if (!res.json || typeof res.json !== "object") {
          throw fail(`reserve returned unexpected output: ${res.output || "(empty)"}`)
        }
        return res.json
      }
      case "reserve.list": {
        const root = await getRoot()
        const profileName = pickProfile(root, optString(params, "profile"))
        const key = optString(params, "key")
        const res = await invokePluginCommand(
          root,
          profileName,
          ["reserve", "ls"],
          [],
          { ...(key !== undefined ? { key } : {}), json: true },
          undefined,
          id,
        )
        if (!res.json || typeof res.json !== "object") {
          throw fail(`reserve ls returned unexpected output: ${res.output || "(empty)"}`)
        }
        return res.json
      }
      case "reserve.rm": {
        const root = await getRoot()
        const ids = optStringArray(params, "ids") ?? []
        const all = optBool(params, "all") ?? false
        const key = optString(params, "key")
        const modes = Number(all) + Number(key !== undefined) + Number(ids.length > 0)
        if (modes !== 1) {
          throw rpcError(-32602, "invalid_params", "pass either ids (non-empty), key, or all=true")
        }
        const profileName = pickProfile(root, optString(params, "profile"))
        const res = await invokePluginCommand(
          root,
          profileName,
          ["reserve", "rm"],
          all || key !== undefined ? [] : ids,
          { ...(all ? { all: true } : {}), ...(key !== undefined ? { key } : {}), json: true },
          undefined,
          id,
        )
        if (!res.json || typeof res.json !== "object") {
          throw fail(`reserve rm returned unexpected output: ${res.output || "(empty)"}`)
        }
        return res.json
      }
      default: {
        throw rpcError(-32601, "unsupported", `unknown RPC method "${method}"`)
      }
    }
  }

  let settled = false
  const finalize = async (exitCode: number) => {
    if (settled) return
    settled = true
    try {
      process.stdin.pause()
    } catch {}
    for (const fiber of activeFibers.values()) {
      void Effect.runPromise(Fiber.interrupt(fiber)).catch(() => undefined)
    }
    for (const ac of activeAborts.values()) {
      ac.abort()
    }
    await Promise.allSettled([...inFlight])
    // Abort any dangling streaming file uploads.
    const writes = [...openFileWrites.values()]
    openFileWrites.clear()
    await Promise.allSettled(
      writes.map((entry) => {
        clearTimeout(entry.timer)
        return entry.stream.abort()
      }),
    )
    // Best-effort reap of ephemeral sandboxes owned by this bridge session (handles client crash/EOF).
    if (ephemeralOwned.size > 0 && cachedRoot) {
      const toReap = [...ephemeralOwned]
      ephemeralOwned.clear()
      await Promise.allSettled(
        toReap.map(async (sbName) => {
          const rec = store.get(sbName)
          if (!rec) return
          await withEngine(cachedRoot!, rec.profile, (e) => e.rm(sbName, { force: true }), madeOn(cachedRoot!, sbName)).catch(() => undefined)
        }),
      )
    }
    await disposeRuntimes()
    await releaseHeld().catch(() => undefined)
    await writeChain.catch(() => undefined)
    console.log = rawConsoleLog
    process.stdout.write = rawStdoutWrite
    doneResolve(exitCode)
  }

  const handleMessage = (line: string) => {
    const trimmed = line.trim()
    if (!trimmed) return
    let msg: unknown
    try {
      msg = JSON.parse(trimmed)
    } catch (cause) {
      void sendError(null, -32700, `invalid JSON: ${text(cause)}`, "invalid_params")
      return
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
      void sendError(null, -32600, "JSON-RPC message must be an object", "invalid_params")
      return
    }
    const obj = msg as Record<string, unknown>
    const rawId = obj.id
    const hasId = rawId !== undefined
    const validId = typeof rawId === "string" || typeof rawId === "number" ? rawId : null
    if (hasId && validId === null) {
      void sendError(null, -32600, "JSON-RPC id must be a string or number", "invalid_params")
      return
    }
    const method = obj.method
    if (typeof method !== "string" || !method) {
      if (hasId) void sendError(validId, -32600, "JSON-RPC method must be a non-empty string", "invalid_params")
      return
    }
    if (!hasId) {
      // Notification (e.g., `cancel`)
      if (method === "cancel") {
        const params = obj.params && typeof obj.params === "object" ? (obj.params as Record<string, unknown>) : {}
        const target = params.id
        if (typeof target === "string" || typeof target === "number") {
          const fiber = activeFibers.get(idKey(target))
          if (fiber) void Effect.runPromise(Fiber.interrupt(fiber)).catch(() => undefined)
          const ac = activeAborts.get(idKey(target))
          if (ac) ac.abort()
        }
      }
      return
    }

    const reqId = validId!
    const task = (async () => {
      try {
        const result = await handleMethod(reqId, method, obj.params)
        await sendResult(reqId, result)
      } catch (cause) {
        const err = classifyError(cause)
        await sendError(reqId, err.code, err.message, err.kind)
      }
    })()
    inFlight.add(task)
    void task.finally(() => {
      inFlight.delete(task)
      if (shuttingDown && !settled) {
        void finalize(0)
      }
    })
  }

  let buffer = ""
  process.stdin.setEncoding("utf8")
  process.stdin.on("data", (chunk: string) => {
    // `buffer` has no newline in it: only the new chunk is searched. Searching all of it at every
    // chunk joins it anew each time, which made a large message take the square of its size.
    let nl = chunk.indexOf("\n")
    if (nl >= 0) nl += buffer.length
    buffer += chunk
    while (nl >= 0) {
      const line = buffer.slice(0, nl)
      buffer = buffer.slice(nl + 1)
      handleMessage(line)
      nl = buffer.indexOf("\n")
    }
  })
  process.stdin.on("end", () => {
    if (buffer.trim()) handleMessage(buffer)
    buffer = ""
    void (async () => {
      if (!shuttingDown) await Promise.allSettled([...inFlight])
      await finalize(0)
    })()
  })
  process.stdin.on("error", () => {
    void finalize(1)
  })
  process.stdin.resume()

  return await donePromise
}
