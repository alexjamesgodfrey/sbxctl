/**
 * Local Docker as the sandbox provider: an instance is a container on this machine, a snapshot is
 * a committed image, and a container that stopped by itself can still be committed. It costs nothing and needs no cloud account, so it is the provider for
 * trying sbxctl out and for its tests, and it shows what a provider has to implement.
 *
 * Everyone using the same Docker daemon shares its sandboxes: the registry is kept there too, as
 * labels on empty volumes. It has few capabilities otherwise: no egress header injection, no sidecars, no secrets. Plugins that keep
 * credentials outside the sandbox (GitHub, AWS) therefore refuse to run on it, which is the point
 * of declaring capabilities.
 */
import { createHash, randomBytes } from "node:crypto"
import { Effect, Layer } from "effect"
import { run } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ImageSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"

export interface DockerOptions {
  /** The docker CLI to use. */
  readonly command?: string
  /** e.g. "linux/amd64" to match the cloud provider's architecture (slow under emulation). */
  readonly platform?: string
}

const CAPABILITIES: ReadonlySet<Capability> = new Set(["snapshots", "registry"])

export const dockerLocal = (options: DockerOptions = {}): ProviderDefinition => {
  const cli = options.command ?? "docker"
  const platform = options.platform ? ["--platform", options.platform] : []

  const docker = (what: string, args: ReadonlyArray<string>, extra: { input?: string; timeoutMs?: number } = {}) =>
    Effect.tryPromise({
      try: async () => {
        const r = await run(cli, args, extra)
        if (r.code !== 0) throw new Error(r.stderr.trim().split("\n").pop() || `exit ${r.code}`)
        return r.stdout.trim()
      },
      catch: (cause) => new SbxError({ message: `docker ${what}: ${(cause as Error).message}`, cause }),
    })

  /** Build the image unless a previous build of the same steps is still there. */
  const build = (spec: ImageSpec, announce: (message: string) => void) =>
    Effect.gen(function* () {
      if (spec.prebuilt || spec.steps.length === 0) return spec.base
      const dockerfile = [`FROM ${spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"
      const tag = `sbxctl-image:${createHash("sha256").update(dockerfile + (options.platform ?? "")).digest("hex").slice(0, 16)}`
      const present = yield* Effect.promise(() => run(cli, ["image", "inspect", tag]))
      if (present.code !== 0) {
        announce("building the image (the first build takes several minutes)")
        yield* docker("build", ["build", ...platform, "-t", tag, "-"], { input: dockerfile })
      }
      return tag
    })

  const commit = (id: string) =>
    Effect.gen(function* () {
      const image = yield* docker("commit", ["commit", id])
      // A tag keeps `docker image prune` from collecting it.
      yield* docker("tag", ["tag", image, `sbxctl-snapshot:${image.replace("sha256:", "").slice(0, 16)}`])
      return image
    })

  const wrap = (id: string): ProviderInstance => ({
    id,
    exec: (command, opts) =>
      Effect.promise(() =>
        run(cli, ["exec", "-i", id, "bash", "-c", command], { input: opts?.stdin ?? "", timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000 }),
      ),
    alive: Effect.promise(async () => (await run(cli, ["inspect", "-f", "{{.State.Running}}", id])).stdout.trim() === "true"),
    snapshot: commit(id),
    terminate: docker("rm", ["rm", "-f", id]).pipe(Effect.asVoid),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the docker provider has no public tunnels" })),
    connectToken: () => Effect.fail(new SbxError({ message: "the docker provider has no connect tokens" })),
    sidecarExec: () => Effect.fail(new SbxError({ message: "the docker provider has no sidecars" })),
  })

  const unsupported = (what: string) => Effect.fail(new SbxError({ message: `the docker provider has no ${what}` }))

  // The registry: one empty volume per key, with the key and value as labels. A volume's labels
  // are set when it is created and never change, so creating one that exists changes nothing,
  // and the value it has afterwards says who was first.
  const volume = (key: string) => `sbxctl-kv-${createHash("sha256").update(key).digest("hex").slice(0, 24)}`
  const b64 = (text: string) => Buffer.from(text).toString("base64")
  const unb64 = (text: string) => Buffer.from(text, "base64").toString("utf8")
  const LABELS = '{{index .Labels "sbxctl.key"}} {{index .Labels "sbxctl.value"}} {{index .Labels "sbxctl.writer"}}'
  const entry = (name: string) =>
    Effect.promise(async () => {
      const r = await run(cli, ["volume", "inspect", name, "--format", LABELS])
      const [key, value, writer] = r.stdout.trim().split(" ")
      return r.code === 0 && key ? { key: unb64(key), value: unb64(value ?? ""), writer: writer ?? "" } : null
    })
  const kv: SandboxProviderShape["kv"] = {
    list: (prefix) =>
      Effect.gen(function* () {
        const names = (yield* docker("volume ls", ["volume", "ls", "--filter", "label=sbxctl.kv", "--format", "{{.Name}}"])).split("\n").filter(Boolean)
        const found: Array<{ key: string; value: string }> = []
        for (const name of names) {
          const e = yield* entry(name)
          if (e?.key.startsWith(prefix)) found.push({ key: e.key, value: e.value })
        }
        return found
      }),
    get: (key) => entry(volume(key)).pipe(Effect.map((e) => e?.value ?? null)),
    put: (key, value, options) =>
      Effect.gen(function* () {
        const name = volume(key)
        const writer = randomBytes(8).toString("hex")
        if (!options?.ifAbsent) yield* Effect.promise(() => run(cli, ["volume", "rm", "-f", name]))
        yield* docker("volume create", ["volume", "create", "--label", "sbxctl.kv=1", "--label", `sbxctl.key=${b64(key)}`, "--label", `sbxctl.value=${b64(value)}`, "--label", `sbxctl.writer=${writer}`, name])
        return (yield* entry(name))?.writer === writer
      }),
    delete: (key) => Effect.promise(() => run(cli, ["volume", "rm", "-f", volume(key)])).pipe(Effect.asVoid),
  }

  const layer = Layer.succeed(SandboxProvider, {
    name: "docker",
    description: "local Docker",
    app: "sbx",
    capabilities: CAPABILITIES,
    check: docker("info", ["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.asVoid),
    buildImage: (spec, { announceBuild }) => build(spec, announceBuild),

    create: (request, { announceBuild }) =>
      Effect.gen(function* () {
        const { spec } = request
        if (spec.egress.length || spec.sidecars.length) return yield* unsupported("egress rules or sidecars")
        const image = "snapshot" in request.image ? request.image.snapshot : yield* build(request.image.spec, announceBuild)
        const taken = yield* Effect.promise(() => run(cli, ["inspect", "-f", "{{.State.Running}}", request.name]))
        if (taken.code === 0 && taken.stdout.trim() === "true") return yield* new NameInUse({ name: request.name })
        if (taken.code === 0) yield* docker("rm", ["rm", "-f", request.name]) // a stopped leftover
        const id = yield* docker("run", [
          "run", "-d", ...platform, "--name", request.name, "--hostname", request.name.replace(/^sbx-/, ""), "--label", "sbxctl=1",
          "--cpus", String(request.cpu), "--memory", `${request.memoryMiB}m`,
          ...Object.entries(spec.env).flatMap(([k, v]) => ["-e", `${k}=${v}`]),
          image, ...request.command,
        ])
        return wrap(id)
      }),

    find: (id) => Effect.promise(async () => ((await run(cli, ["inspect", "-f", "{{.State.Running}}", id])).stdout.trim() === "true" ? wrap(id) : null)),
    deleteSnapshot: (id) => docker("rmi", ["rmi", "-f", id]).pipe(Effect.asVoid),
    // A container whose main process ended is still there, stopped, with its filesystem.
    exitSnapshot: (id) =>
      Effect.gen(function* () {
        const state = yield* Effect.promise(() => run(cli, ["inspect", "-f", "{{.State.Status}}", id]))
        if (state.code !== 0) return { none: "the container is gone" }
        if (state.stdout.trim() !== "exited") return yield* new SbxError({ message: `docker: container ${id.slice(0, 12)} is ${state.stdout.trim()}, not stopped yet` })
        const snapshot = yield* commit(id)
        yield* docker("rm", ["rm", id])
        return { snapshot }
      }),
    // `terminate` removes the container, so an instance that was snapshotted and stopped leaves nothing.
    discardExitSnapshot: () => Effect.void,
    kv,
    hasSecret: () => Effect.succeed(false),
    putSecret: () => unsupported("secrets"),
    readSecret: () => unsupported("secrets"),
    identity: () => unsupported("sidecar identity"),
  })
  return { kind: "provider", name: "docker", description: "local Docker", layer }
}
