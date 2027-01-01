/**
 * Local Docker as the sandbox provider: an instance is a container on this machine, a snapshot is
 * a committed image, and a container that stopped by itself can still be committed. It costs nothing and needs no cloud account, so it is the provider for
 * trying sbxctl out and for its tests, and it shows what a provider has to implement.
 *
 * It has few capabilities: no egress header injection, no sidecars, no secrets. Plugins that keep
 * credentials outside the sandbox (GitHub, AWS) therefore refuse to run on it, which is the point
 * of declaring capabilities.
 *
 * A volume is a named Docker volume (`docker volume ls`), which outlives the containers that mount
 * it and is in no snapshot. `sbx rm` leaves it; `docker volume rm NAME` removes it.
 */
import { createHash } from "node:crypto"
import { Effect, Layer } from "effect"
import { validateExecEnv, validateExecUser } from "../../core/exec.ts"
import { run } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ImageSpec, VolumeMountSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance } from "../../core/provider.ts"

export interface DockerOptions {
  /** The docker CLI to use. */
  readonly command?: string
  /** e.g. "linux/amd64" to match the cloud provider's architecture (slow under emulation). */
  readonly platform?: string
}

const CAPABILITIES: ReadonlySet<Capability> = new Set(["snapshots", "volumes", "images"])

/** Mounting one directory of a volume came with Docker Engine 26 (API 1.45). */
const SUBPATH_API = [1, 45] as const

/** `docker run` arguments that mount the volumes. */
export const volumeArgs = (volumes: ReadonlyArray<VolumeMountSpec>): string[] =>
  volumes.flatMap((v) =>
    v.subPath
      ? ["--mount", `type=volume,src=${v.name},dst=${v.mountPath},volume-subpath=${v.subPath}${v.readOnly ? ",readonly" : ""}`]
      : ["-v", `${v.name}:${v.mountPath}${v.readOnly ? ":ro" : ""}`],
  )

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

  /** One field of a container; null when there is no such container. A Docker that can't be reached
   * exits with the same code, and says nothing about the container: that is a failure. */
  const inspect = (id: string, field: string) =>
    Effect.promise(() => run(cli, ["inspect", "-f", `{{${field}}}`, id])).pipe(
      Effect.flatMap((r) => {
        if (r.code === 0) return Effect.succeed(r.stdout.trim())
        if (/no such (object|container)/i.test(r.stderr)) return Effect.succeed(null)
        return Effect.fail(new SbxError({ message: `docker inspect: ${r.stderr.trim().split("\n").pop() || `exit ${r.code}`}` }))
      }),
    )
  const runs = (id: string) => inspect(id, ".State.Running").pipe(Effect.map((state) => state === "true"))

  const snapshotTag = (image: string) => `sbxctl-snapshot:${image.replace("sha256:", "").slice(0, 16)}`
  /** What `FROM` takes for an image of this provider's own: one `build` tagged, or one `commit`
   * made. A build can't start from a bare image id, so a commit goes by the tag it was given. */
  const named = (prebuilt: string) => (prebuilt.startsWith("sha256:") ? snapshotTag(prebuilt) : prebuilt)

  /** Build the image unless a previous build of the same steps is still there. */
  const build = (spec: ImageSpec, announce: (message: string) => void) =>
    Effect.gen(function* () {
      // An image of its own with nothing to add is that image.
      if (spec.prebuilt && spec.steps.length === 0) return spec.prebuilt
      const dockerfile = [`FROM ${spec.prebuilt ? named(spec.prebuilt) : spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"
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
      yield* docker("tag", ["tag", image, snapshotTag(image)])
      return image
    })

  /**
   * Docker mounts a directory of a volume only when it is there already, so make it: in a
   * container of the sandbox's own image that does nothing else.
   */
  const prepareSubPaths = (image: string, volumes: ReadonlyArray<VolumeMountSpec>) =>
    Effect.gen(function* () {
      const parts = volumes.filter((v) => v.subPath)
      if (!parts.length) return
      const api = yield* docker("version", ["version", "--format", "{{.Server.APIVersion}}"])
      const [major = 0, minor = 0] = api.split(".").map(Number)
      if (major < SUBPATH_API[0] || (major === SUBPATH_API[0] && minor < SUBPATH_API[1])) {
        const first = parts[0]!
        return yield* new SbxError({
          message: `docker: mounting one directory of a volume (${first.subPath} of ${first.name}) needs Docker Engine 26 or later; this one speaks API ${api || "?"}. Update Docker, or mount the whole volume`,
        })
      }
      for (const v of parts) {
        yield* docker(`volume ${v.name}`, ["run", "--rm", ...platform, "--entrypoint", "mkdir", "-v", `${v.name}:/sbx-volume`, image, "-p", `/sbx-volume/${v.subPath}`])
      }
    })

  const wrap = (id: string): ProviderInstance => ({
    id,
    exec: (command, opts) =>
      Effect.try({
        try: () => ({ env: validateExecEnv(opts?.env), user: validateExecUser(opts?.user) }),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: String(cause), cause })),
      }).pipe(
        Effect.flatMap(({ env, user }) =>
          Effect.promise(() =>
            run(
              cli,
              [
                "exec",
                "-i",
                ...(user ? ["-u", user] : []),
                ...Object.entries(env ?? {}).flatMap(([k, v]) => ["-e", `${k}=${v}`]),
                id,
                "bash",
                "-c",
                command,
              ],
              {
                input: opts?.stdin ?? "",
                timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000,
                ...(opts?.onStdout ? { onStdout: opts.onStdout, onlyStream: opts.onlyStream === true } : {}),
              },
            ),
          ),
        ),
      ),
    alive: runs(id),
    snapshot: commit(id),
    terminate: docker("rm", ["rm", "-f", id]).pipe(Effect.asVoid),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the docker provider has no public tunnels" })),
    connectToken: () => Effect.fail(new SbxError({ message: "the docker provider has no connect tokens" })),
    sidecarExec: () => Effect.fail(new SbxError({ message: "the docker provider has no sidecars" })),
  })

  const unsupported = (what: string) => Effect.fail(new SbxError({ message: `the docker provider has no ${what}` }))

  const layer = Layer.succeed(SandboxProvider, {
    name: "docker",
    description: "local Docker",
    app: "sbx",
    capabilities: CAPABILITIES,
    check: docker("info", ["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.asVoid),

    // An image is a tag on this machine, and a snapshot a commit: either starts any number of containers.
    buildImage: (spec, { announceBuild }) => build(spec, announceBuild),

    prepare: (request) =>
      request.spec.egress.length || request.spec.sidecars.length ? unsupported("egress rules or sidecars") : Effect.succeed(null),

    create: (request, { announceBuild }) =>
      Effect.gen(function* () {
        const { spec } = request
        if (spec.egress.length || spec.sidecars.length) return yield* unsupported("egress rules or sidecars")
        const image = "snapshot" in request.image ? request.image.snapshot : yield* build(request.image.spec, announceBuild)
        const taken = yield* Effect.promise(() => run(cli, ["inspect", "-f", "{{.State.Running}}", request.name]))
        if (taken.code === 0 && taken.stdout.trim() === "true") return yield* new NameInUse({ name: request.name })
        if (taken.code === 0) yield* docker("rm", ["rm", "-f", request.name]) // a stopped leftover
        yield* prepareSubPaths(image, spec.volumes ?? [])
        const id = yield* docker("run", [
          "run", "-d", ...platform, "--name", request.name, "--hostname", request.name.replace(/^sbx-/, ""), "--label", "sbxctl=1",
          "--cpus", String(request.cpu), "--memory", `${request.memoryMiB}m`,
          ...Object.entries(spec.env).flatMap(([k, v]) => ["-e", `${k}=${v}`]),
          ...volumeArgs(spec.volumes ?? []),
          image, ...request.command,
        ])
        return wrap(id)
      }),

    find: (id) => runs(id).pipe(Effect.map((up) => (up ? wrap(id) : null))),
    deleteSnapshot: (id) => docker("rmi", ["rmi", "-f", id]).pipe(Effect.asVoid),
    // A container whose main process ended is still there, stopped, with its filesystem.
    exitSnapshot: (id) =>
      Effect.gen(function* () {
        const state = yield* inspect(id, ".State.Status")
        if (state === null) return { none: "the container is gone" }
        if (state !== "exited") return yield* new SbxError({ message: `docker: container ${id.slice(0, 12)} is ${state}, not stopped yet` })
        const snapshot = yield* commit(id)
        yield* docker("rm", ["rm", id])
        return { snapshot }
      }),
    // `terminate` removes the container, so an instance that was snapshotted and stopped leaves nothing.
    discardExitSnapshot: () => Effect.void,
    hasSecret: () => Effect.succeed(false),
    putSecret: () => unsupported("secrets"),
    readSecret: () => unsupported("secrets"),
    identity: () => unsupported("sidecar identity"),
  })
  return { kind: "provider", name: "docker", description: "local Docker", layer }
}
