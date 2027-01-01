/**
 * An in-memory sandbox provider for tests. Nothing leaves the process: instances are records
 * that run until terminated, commands are answered by a script, snapshots are ids.
 *
 *   const provider = fakeProvider()
 *   const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))
 *   provider.instances[0]!.request   // what the engine asked for
 *
 * It is as strict as a real provider where the engine depends on it: a name can be held by one
 * running instance only, a snapshot must exist to be restored, a stopped instance runs nothing.
 */
import { Effect, Layer } from "effect"
import type { Capability, ExecResult, ImageSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type PreparedInstance, type PrepareRequest, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../src/core/provider.ts"
import type { StateProvider } from "../src/core/state-provider.ts"

/** Everything a provider can do. Every provider snapshots an instance as it exits. */
export const ALL_CAPABILITIES: ReadonlyArray<Capability> = ["egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "runtime.vm", "secrets", "volumes", "volumes.subPath", "mounts.s3", "egress.allowlist", "tunnels", "connectTokens", "images", "gpu"]

export interface ExecCall {
  /** The instance's id. */
  readonly instance: string
  readonly command: string
  readonly stdin?: string | Uint8Array
  readonly env?: Readonly<Record<string, string>>
  readonly user?: string
  readonly timeoutSeconds?: number
}

/**
 * Answers a command run in an instance. What it leaves out is exit code 0 and no output; returning
 * nothing gives the default answer (see `defaultExec`); throwing makes the exec itself fail.
 */
export type ExecScript = (command: string, call: ExecCall) => Partial<ExecResult> | undefined | void

/** Boots complete: the state file says "ready". Everything else succeeds silently. */
export const defaultExec: ExecScript = (command) => (command.includes("cat /run/sbx/state") ? { stdout: "ready\n" } : {})

export interface UploadedFile {
  readonly content: string
  readonly mode: string
}

/** What a script made by `uploadScript` (core/guest.ts) would write, read back from its text. */
export const readUpload = (script: string): { readonly files: Map<string, UploadedFile>; readonly flag: string | null; readonly clears: boolean } => {
  const unquote = (quoted: string) => quoted.slice(1, -1).replaceAll(`'\\''`, "'")
  const files = new Map<string, UploadedFile>()
  const block = /^base64 -d > ('.*') <<'SBX_B64'\n([A-Za-z0-9+/=]*)\nSBX_B64\nchmod ([0-7]+) ('.*')$/gm
  for (const [, path, encoded, mode] of script.matchAll(block)) files.set(unquote(path!), { content: Buffer.from(encoded!, "base64").toString("utf8"), mode: mode! })
  const flag = /^touch ('.*')\n$/m.exec(script.slice(script.lastIndexOf("\ntouch ") + 1))
  return { files, flag: flag ? unquote(flag[1]!) : null, clears: /^rm -rf \/run\/sbx\/\*/m.test(script) }
}

export interface FakeInstance {
  readonly id: string
  /** What it was created with. */
  readonly request: CreateRequest
  running: boolean
  readonly execs: ExecCall[]
  /** Files written by upload scripts piped to `bash -s`, as the last upload left them. */
  readonly files: Map<string, UploadedFile>
  /** Snapshots taken of it, oldest first. */
  readonly snapshots: string[]
}

export interface FakeProviderOptions {
  readonly name?: string
  readonly description?: string
  readonly app?: string
  /** Default: ALL_CAPABILITIES. */
  readonly capabilities?: Iterable<Capability>
  readonly exec?: ExecScript
  readonly secrets?: Readonly<Record<string, Readonly<Record<string, string>>>>
  /** Share one store of shared sandboxes between several fakes: several people on one team. */
  readonly registry?: Map<string, string>
}

export interface FakeProvider {
  readonly layer: Layer.Layer<SandboxProvider>
  /** For a profile's `provider`, as `modal({...})` would be. */
  readonly definition: ProviderDefinition
  /** Change it at any time; the engine reads it when it is made. */
  readonly capabilities: Set<Capability>
  /** Every create call, including the refused ones. */
  readonly requests: CreateRequest[]
  /** Every pre-staging call (`prepare`), oldest first. */
  readonly preparedCalls: PrepareRequest[]
  /** How many unconsumed prepared tokens were released cleanly. */
  releasedPrepared: number
  /** Every image built ahead of a sandbox (`buildImage`), oldest first: `built-1` is the first. */
  readonly builds: ImageSpec[]
  /** Every instance created, oldest first; running or not. */
  readonly instances: FakeInstance[]
  /** Every command run, in any instance, in order. */
  readonly execs: ExecCall[]
  /** Every command run in a sidecar, in order. */
  readonly sidecarCalls: Array<{ readonly instance: string; readonly sidecar: string; readonly command: string; readonly stdin?: string }>
  /** Snapshots that exist now. */
  readonly snapshots: Set<string>
  readonly deletedSnapshots: string[]
  /** The snapshot each stopped instance left, by instance id. */
  readonly exitSnapshots: Map<string, string>
  readonly secrets: Map<string, Readonly<Record<string, string>>>
  /** What `state` keeps: the shared sandboxes everyone on the team sees. */
  readonly registry: Map<string, string>
  /** A state provider over `registry`, for a shared profile's `state`. */
  readonly state: StateProvider
  /**
   * One line per thing the provider did, in order: "create sbx-a", "exec sb-1: <command>",
   * "snapshot sb-1 -> im-1", "terminate sb-1", "delete im-1", "exit sb-1 -> im-2" (the snapshot
   * a stopped instance left), "discard exit sb-1". Tests may push their own lines
   * (from plugin hooks) to see what happened around them.
   */
  readonly timeline: string[]
  /** Replace to script what commands answer. */
  exec: ExecScript
  /** The next N creates fail with NameInUse, as when the previous instance is still shutting down. */
  nameInUse: number
  /** When set, the credentials check fails with this message. */
  checkError: string | null
  /** While an operation has a message here, it fails with it (and does nothing). */
  readonly failing: { prepare?: string; snapshot?: string; terminate?: string; deleteSnapshot?: string; exitSnapshot?: string; registry?: string }
  readonly running: () => FakeInstance[]
  readonly instance: (id: string | null | undefined) => FakeInstance | undefined
  /** The instance crashes: it stops and leaves nothing behind. */
  readonly kill: (id: string) => void
  /** The instance's main process ends, as when it puts itself to sleep or reaches the provider's
   * lifetime limit. It leaves a snapshot. */
  readonly exit: (id: string) => void
}

export const fakeProvider = (options: FakeProviderOptions = {}): FakeProvider => {
  const name = options.name ?? "fake"
  let instanceCount = 0
  let snapshotCount = 0
  const fake: FakeProvider = {
    layer: undefined as never, // set below: the service needs `fake`
    definition: undefined as never,
    capabilities: new Set(options.capabilities ?? ALL_CAPABILITIES),
    requests: [],
    preparedCalls: [],
    releasedPrepared: 0,
    builds: [],
    instances: [],
    execs: [],
    sidecarCalls: [],
    snapshots: new Set(),
    deletedSnapshots: [],
    exitSnapshots: new Map(),
    registry: options.registry ?? new Map(),
    state: undefined as never, // set below: it needs `fake`
    secrets: new Map(Object.entries(options.secrets ?? {})),
    timeline: [],
    exec: options.exec ?? defaultExec,
    nameInUse: 0,
    checkError: null,
    failing: {},
    running: () => fake.instances.filter((s) => s.running),
    instance: (id) => fake.instances.find((s) => s.id === id),
    kill: (id) => {
      const instance = fake.instance(id)
      if (!instance) throw new Error(`no fake instance ${id}`)
      instance.running = false
    },
    exit: (id) => {
      const instance = fake.instance(id)
      if (!instance) throw new Error(`no fake instance ${id}`)
      stop(instance)
    },
  }

  /** An instance stops, by itself or terminated: it leaves a snapshot. */
  const stop = (instance: FakeInstance) => {
    if (!instance.running) return
    instance.running = false
    const id = `im-${++snapshotCount}`
    fake.snapshots.add(id)
    fake.exitSnapshots.set(instance.id, id)
    fake.timeline.push(`exit ${instance.id} -> ${id}`)
  }

  /** While `failing.registry` is set, the store of shared sandboxes can't be reached. */
  const down = async () => {
    if (fake.failing.registry !== undefined) throw new Error(fake.failing.registry)
  }
  ;(fake as { state: StateProvider }).state = {
    kind: "state",
    name: "fake",
    description: `${name} registry`,
    list: async (prefix) => (await down(), [...fake.registry].filter(([key]) => key.startsWith(prefix)).map(([key, value]) => ({ key, value }))),
    get: async (key) => (await down(), fake.registry.get(key) ?? null),
    put: async (key, value, opts) => {
      await down()
      if (opts?.ifAbsent && fake.registry.has(key)) return false
      if (opts?.ifValueEquals !== undefined && fake.registry.get(key) !== opts.ifValueEquals) return false
      fake.registry.set(key, value)
      return true
    },
    delete: async (key) => void (await down(), fake.registry.delete(key)),
    setup: async () => ({ made: false, said: "there already" }),
  }
  const stopped = (instance: FakeInstance, what: string) => new SbxError({ message: `${name} ${what}: instance ${instance.id} is not running` })

  const wrap = (instance: FakeInstance): ProviderInstance => ({
    id: instance.id,
    exec: (command, opts) =>
      Effect.suspend(() => {
        if (!instance.running) return Effect.fail(stopped(instance, "exec"))
        const call: ExecCall = {
          instance: instance.id,
          command,
          ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}),
          ...(opts?.env !== undefined ? { env: opts.env } : {}),
          ...(opts?.user !== undefined ? { user: opts.user } : {}),
          ...(opts?.timeoutSeconds !== undefined ? { timeoutSeconds: opts.timeoutSeconds } : {}),
        }
        instance.execs.push(call)
        fake.execs.push(call)
        fake.timeline.push(`exec ${instance.id}: ${command}`)
        let answer: Partial<ExecResult>
        try {
          answer = fake.exec(command, call) ?? defaultExec(command, call) ?? {}
        } catch (cause) {
          return Effect.fail(new SbxError({ message: `${name} exec: ${cause instanceof Error ? cause.message : String(cause)}`, cause }))
        }
        const result: ExecResult = { code: answer.code ?? 0, stdout: answer.stdout ?? "", stderr: answer.stderr ?? "" }
        if (command === "bash -s" && typeof call.stdin === "string" && result.code === 0) {
          const upload = readUpload(call.stdin)
          if (upload.clears) for (const path of [...instance.files.keys()]) if (path.startsWith("/run/sbx/")) instance.files.delete(path)
          for (const [path, file] of upload.files) instance.files.set(path, file)
          if (upload.flag) instance.files.set(upload.flag, { content: "", mode: "600" })
        }
        return Effect.succeed(result)
      }),
    alive: Effect.sync(() => instance.running),
    snapshot: Effect.suspend(() => {
      if (fake.failing.snapshot !== undefined) return Effect.fail(new SbxError({ message: `${name} snapshot: ${fake.failing.snapshot}` }))
      if (!instance.running) return Effect.fail(stopped(instance, "snapshot"))
      const id = `im-${++snapshotCount}`
      fake.snapshots.add(id)
      instance.snapshots.push(id)
      fake.timeline.push(`snapshot ${instance.id} -> ${id}`)
      return Effect.succeed(id)
    }),
    terminate: Effect.suspend(() => {
      if (fake.failing.terminate !== undefined) return Effect.fail(new SbxError({ message: `${name} terminate: ${fake.failing.terminate}` }))
      fake.timeline.push(`terminate ${instance.id}`)
      stop(instance)
      return Effect.void
    }),
    tunnelUrl: (port) =>
      Effect.suspend(() =>
        fake.capabilities.has("tunnels") && instance.request.spec.ports?.includes(port)
          ? Effect.succeed(`https://${instance.id}-${port}.${name}.test`)
          : Effect.fail(new SbxError({ message: `${name} tunnels: port ${port} is not published` })),
      ),
    connectToken: (port, metadata) =>
      Effect.suspend(() => {
        if (!instance.running) return Effect.fail(stopped(instance, "connect token"))
        fake.timeline.push(`connect token ${instance.id}:${port} ${metadata}`)
        return Effect.succeed({ url: `https://${instance.id}-${port}.connect.${name}.test`, token: `token-${instance.id}-${port}` })
      }),
    sidecarExec: (sidecar, command, options) =>
      Effect.suspend(() => {
        if (!instance.running) return Effect.fail(stopped(instance, "sidecar exec"))
        fake.sidecarCalls.push({ instance: instance.id, sidecar, command, ...(options?.stdin !== undefined ? { stdin: options.stdin } : {}) })
        return Effect.succeed({ code: 0, stdout: "", stderr: "" })
      }),
  })

  const FAKE_PREPARED_TAG = Symbol("fake-prepared")
  interface FakePreparedToken {
    readonly tag: typeof FAKE_PREPARED_TAG
    readonly name: string
    consumed: boolean
  }

  const service: SandboxProviderShape = {
    name,
    description: options.description ?? `Fake ${name}`,
    app: options.app ?? "sbx-test",
    capabilities: fake.capabilities,
    check: Effect.suspend(() => (fake.checkError === null ? Effect.void : Effect.fail(new SbxError({ message: fake.checkError })))),
    prepare: (request) =>
      Effect.suspend((): Effect.Effect<PreparedInstance | null, SbxError> => {
        fake.preparedCalls.push(request)
        if (fake.failing.prepare !== undefined) return Effect.fail(new SbxError({ message: `${name} prepare: ${fake.failing.prepare}` }))
        fake.timeline.push(`prepare ${request.name} (${request.cpu}cpu ${request.memoryMiB}MiB)`)
        const token: FakePreparedToken = { tag: FAKE_PREPARED_TAG, name: request.name, consumed: false }
        let released = false
        return Effect.succeed({
          token,
          release: Effect.sync(() => {
            if (!token.consumed && !released) {
              released = true
              fake.releasedPrepared++
              fake.timeline.push(`release prepare ${request.name}`)
            }
          }),
        })
      }),
    create: (request) =>
      Effect.suspend((): Effect.Effect<ProviderInstance, SbxError | NameInUse> => {
        fake.requests.push(request)
        if (fake.nameInUse > 0) {
          fake.nameInUse--
          fake.timeline.push(`create ${request.name}: name in use`)
          return Effect.fail(new NameInUse({ name: request.name }))
        }
        if (fake.running().some((s) => s.request.name === request.name)) {
          fake.timeline.push(`create ${request.name}: name in use`)
          return Effect.fail(new NameInUse({ name: request.name }))
        }
        if ("snapshot" in request.image && !fake.snapshots.has(request.image.snapshot)) {
          return Effect.fail(new SbxError({ message: `${name} create: no snapshot ${request.image.snapshot}` }))
        }
        const tok = request.prepared?.token as Partial<FakePreparedToken> | undefined
        const usedPrepared = Boolean(tok && tok.tag === FAKE_PREPARED_TAG && tok.name === request.name && !tok.consumed)
        if (usedPrepared) (tok as FakePreparedToken).consumed = true
        const instance: FakeInstance = { id: `sb-${++instanceCount}`, request, running: true, execs: [], files: new Map(), snapshots: [] }
        fake.instances.push(instance)
        fake.timeline.push(`create ${request.name}${usedPrepared ? " (prepared)" : ""}`)
        return Effect.succeed(wrap(instance))
      }),
    // Only used while the capability `images` is there, as with a real provider.
    buildImage: (spec) =>
      Effect.sync(() => {
        fake.builds.push(spec)
        fake.timeline.push(`build built-${fake.builds.length}`)
        return `built-${fake.builds.length}`
      }),
    find: (id) =>
      Effect.sync(() => {
        const instance = fake.instance(id)
        return instance?.running ? wrap(instance) : null
      }),
    deleteSnapshot: (id) =>
      Effect.suspend(() => {
        if (fake.failing.deleteSnapshot !== undefined) return Effect.fail(new SbxError({ message: `${name} delete snapshot: ${fake.failing.deleteSnapshot}` }))
        if (!fake.snapshots.delete(id)) return Effect.fail(new SbxError({ message: `${name} delete snapshot: no snapshot ${id}` }))
        fake.deletedSnapshots.push(id)
        fake.timeline.push(`delete ${id}`)
        return Effect.void
      }),
    // While `failing.exitSnapshot` is set, the snapshot is "still being written".
    exitSnapshot: (id) =>
      Effect.suspend(() => {
        if (fake.failing.exitSnapshot !== undefined) return Effect.fail(new SbxError({ message: `${name} exit snapshot: ${fake.failing.exitSnapshot}` }))
        const snapshot = fake.exitSnapshots.get(id)
        return Effect.succeed(snapshot && fake.snapshots.has(snapshot) ? { snapshot } : { none: "it left none" })
      }),
    discardExitSnapshot: (id) =>
      Effect.suspend(() => {
        if (fake.failing.exitSnapshot !== undefined) return Effect.fail(new SbxError({ message: `${name} exit snapshot: ${fake.failing.exitSnapshot}` }))
        const snapshot = fake.exitSnapshots.get(id)
        if (snapshot && fake.snapshots.delete(snapshot)) {
          fake.deletedSnapshots.push(snapshot)
          fake.timeline.push(`discard exit ${id}`)
        }
        return Effect.void
      }),
    hasSecret: (secret) => Effect.sync(() => fake.secrets.has(secret)),
    putSecret: (secret, values) => Effect.sync(() => void fake.secrets.set(secret, { ...values })),
    deleteSecret: (secret) => Effect.sync(() => fake.secrets.delete(secret)),
    readSecret: (secret) =>
      Effect.suspend(() => {
        const values = fake.secrets.get(secret)
        return values ? Effect.succeed(values) : Effect.fail(new SbxError({ message: `${name} secrets: no secret named ${secret}` }))
      }),
    identity: (sidecar) =>
      Effect.succeed({ issuer: `https://oidc.${name}.test`, audience: `${name}-audience`, subjects: [`${name}:${service.app}:${sidecar}`], account: `${name}-account` }),
  }

  const layer = Layer.succeed(SandboxProvider, service)
  Object.assign(fake, { layer, definition: { kind: "provider", name, description: service.description, layer } satisfies ProviderDefinition })
  return fake
}
