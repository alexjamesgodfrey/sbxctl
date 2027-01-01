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
import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync } from "node:fs"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { validateExecEnv, validateExecUser } from "../../core/exec.ts"
import { run, sq, STATE_DIR } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ImageSpec, S3MountSpec, VolumeMountSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type FileReadStreamOptions, type FileWriteOptions, type FileWriteStream, type ProviderDefinition, type ProviderInstance } from "../../core/provider.ts"

export interface DockerOptions {
  /** The docker CLI to use. */
  readonly command?: string
  /** e.g. "linux/amd64" to match the cloud provider's architecture (slow under emulation). */
  readonly platform?: string
}

const CAPABILITIES: ReadonlySet<Capability> = new Set(["snapshots", "volumes", "volumes.subPath", "mounts.s3", "images", "gpu"])

/** `docker run` bind-mount arguments for locally synced S3 mount cache directories. */
export const s3BindArgs = (mounts: ReadonlyArray<{ readonly hostDir: string; readonly mountPath: string; readonly readOnly: boolean }>): string[] =>
  mounts.flatMap((m) => ["-v", `${m.hostDir}:${m.mountPath}${m.readOnly ? ":ro" : ""}`])

const dockerGpuArgs = (gpu: string | undefined): string[] => {
  if (!gpu) return []
  const [kind = "", rawCount] = gpu.split(":")
  const count = rawCount ? Number(rawCount) : 1
  if (kind.toLowerCase() === "any" && (!rawCount || count === 1)) return ["--gpus", "all"]
  return ["--gpus", `count=${count}`]
}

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
    openFileWrite: (filePath: string, opts?: FileWriteOptions): Effect.Effect<FileWriteStream, SbxError> =>
      Effect.try({
        try: () => {
          const user = validateExecUser(opts?.user)
          if (opts?.mode !== undefined && !/^[0-7]{3,4}$/.test(opts.mode)) {
            throw new SbxError({ message: `invalid file mode ${JSON.stringify(opts.mode)}` })
          }
          const mkdir = opts?.mkdir ?? true
          const tmp = `${filePath}.sbx-tmp-${randomBytes(6).toString("hex")}`
          const dirStep = mkdir ? `mkdir -p "$(dirname "$p")" && ` : ""
          const chmodStep = opts?.mode ? ` && chmod ${opts.mode} "$t"` : ""
          const script = `p=${sq(filePath)}; t=${sq(tmp)}; ${dirStep}cat > "$t"${chmodStep}`
          const args = ["exec", "-i", ...(user ? ["-u", user] : []), id, "bash", "-c", script]
          const child = spawn(cli, args, { stdio: ["pipe", "ignore", "pipe"] })
          let stderr = ""
          let size = 0
          let finished = false
          let stdinErr: Error | null = null
          let timedOut = false
          let timer: ReturnType<typeof setTimeout> | undefined
          if (opts?.timeoutSeconds && opts.timeoutSeconds > 0) {
            timer = setTimeout(() => {
              timedOut = true
              stdinErr = new SbxError({ message: `docker write ${filePath}: timed out after ${opts.timeoutSeconds}s` })
              try { child.kill("SIGKILL") } catch {}
            }, opts.timeoutSeconds * 1000)
            timer.unref?.()
          }
          child.stdin.on("error", (err) => {
            stdinErr ??= err instanceof Error ? err : new Error(String(err))
          })
          child.stderr.on("data", (d) => { stderr += String(d) })
          const exited = new Promise<number>((res, rej) => {
            child.on("error", rej)
            child.on("close", (code) => {
              if (timer) clearTimeout(timer)
              res(code ?? 1)
            })
          })
          const cleanupTmp = () =>
            run(cli, ["exec", ...(user ? ["-u", user] : []), id, "rm", "-f", tmp]).catch(() => {})
          return {
            write: (chunk: Uint8Array) =>
              new Promise<void>((res, rej) => {
                if (finished) return rej(new SbxError({ message: "file write stream is closed" }))
                if (stdinErr) return rej(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || stdinErr.message}` }))
                size += chunk.byteLength
                let settled = false
                const done = (err?: Error) => {
                  if (settled) return
                  settled = true
                  child.stdin.off("drain", onDrain)
                  child.stdin.off("error", onErr)
                  child.stdin.off("close", onClose)
                  if (err) rej(err)
                  else res()
                }
                const onDrain = () => done()
                const onErr = (err: Error) => {
                  stdinErr ??= err
                  done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || err.message}` }))
                }
                const onClose = () => {
                  if (!finished) {
                    exited.then(
                      (code) => done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || `stream closed early (exit ${code})`}` })),
                      (err) => done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || String(err)}` })),
                    )
                  }
                }
                let ok = false
                try {
                  ok = child.stdin.write(chunk)
                } catch (err) {
                  return done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || String(err)}` }))
                }
                if (ok) return done()
                child.stdin.once("drain", onDrain)
                child.stdin.once("error", onErr)
                child.stdin.once("close", onClose)
                void exited.then(
                  (code) => done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || `exit ${code}`}` })),
                  (err) => done(new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || String(err)}` })),
                )
              }),
            close: async () => {
              if (finished) return { size }
              finished = true
              await new Promise<void>((res) => {
                let done = false
                const finish = () => {
                  if (!done) {
                    done = true
                    res()
                  }
                }
                try {
                  child.stdin.end(finish)
                } catch {
                  finish()
                }
                void exited.then(finish, finish)
              })
              const code = await exited
              if (timer) clearTimeout(timer)
              if (timedOut) {
                await cleanupTmp()
                throw stdinErr ?? new SbxError({ message: `docker write ${filePath}: timed out after ${opts?.timeoutSeconds}s` })
              }
              if (code !== 0) {
                await cleanupTmp()
                throw new SbxError({ message: `docker write ${filePath}: ${stderr.trim() || stdinErr?.message || `exit ${code}`}` })
              }
              const mv = await run(cli, ["exec", ...(user ? ["-u", user] : []), id, "mv", "-f", tmp, filePath])
              if (mv.code !== 0) {
                await cleanupTmp()
                throw new SbxError({ message: `docker commit ${filePath}: ${mv.stderr.trim() || `exit ${mv.code}`}` })
              }
              return { size }
            },
            abort: async () => {
              if (finished) return
              finished = true
              if (timer) clearTimeout(timer)
              try { child.kill("SIGKILL") } catch {}
              await exited.catch(() => {})
              await cleanupTmp()
            },
          }
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `docker openFileWrite: ${String(cause)}`, cause })),
      }),
    readFileStream: (filePath: string, opts?: FileReadStreamOptions): Effect.Effect<ReadableStream<Uint8Array>, SbxError> =>
      Effect.try({
        try: () => {
          const user = validateExecUser(opts?.user)
          const script = `p=${sq(filePath)}; if [ -d "$p" ]; then exit 67; fi; if [ ! -e "$p" ]; then exit 66; fi; cat "$p"`
          const args = ["exec", ...(user ? ["-u", user] : []), id, "bash", "-c", script]
          const child = spawn(cli, args, { stdio: ["ignore", "pipe", "pipe"] })
          let stderr = ""
          let settled = false
          let timer: ReturnType<typeof setTimeout> | undefined
          child.stderr.on("data", (d) => { stderr += String(d) })
          const clearTimer = () => {
            if (timer) {
              clearTimeout(timer)
              timer = undefined
            }
          }
          return new ReadableStream<Uint8Array>({
            start(controller) {
              if (opts?.timeoutSeconds && opts.timeoutSeconds > 0) {
                timer = setTimeout(() => {
                  if (settled) return
                  settled = true
                  try { child.kill("SIGKILL") } catch {}
                  controller.error(new SbxError({ message: `docker read ${filePath}: timed out after ${opts.timeoutSeconds}s` }))
                }, opts.timeoutSeconds * 1000)
                timer.unref?.()
              }
              child.stdout.on("data", (chunk: Buffer) => {
                if (settled) return
                controller.enqueue(new Uint8Array(chunk))
                if ((controller.desiredSize ?? 0) <= 0) child.stdout.pause()
              })
              child.on("error", (err) => {
                clearTimer()
                if (settled) return
                settled = true
                controller.error(err)
              })
              child.on("close", (code) => {
                clearTimer()
                if (settled) return
                settled = true
                if (code === 66) controller.error(new SbxError({ message: `no such file: ${filePath}` }))
                else if (code === 67) controller.error(new SbxError({ message: `path is a directory: ${filePath}` }))
                else if (code !== 0) controller.error(new SbxError({ message: `docker read ${filePath}: ${stderr.trim() || `exit ${code}`}` }))
                else controller.close()
              })
            },
            pull() {
              if (!settled) child.stdout.resume()
            },
            cancel() {
              settled = true
              clearTimer()
              try { child.kill("SIGKILL") } catch {}
            },
          })
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `docker readFileStream: ${String(cause)}`, cause })),
      }),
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
        const s3Binds: Array<{ hostDir: string; mountPath: string; readOnly: boolean }> = []
        for (const m of spec.s3Mounts ?? []) {
          if (!m.readOnly) {
            return yield* new SbxError({ message: `docker S3 mounts are read-only (got readOnly=false for s3://${m.bucket}/${m.key ?? m.prefix ?? ""})` })
          }
          const target = m.key ?? m.prefix ?? ""
          const digest = createHash("sha256").update(`${m.bucket}/${target}`).digest("hex").slice(0, 16)
          const hostDir = join(STATE_DIR, "s3-cache", digest)
          mkdirSync(hostDir, { recursive: true, mode: 0o700 })
          const uri = `s3://${m.bucket}${target ? `/${target}` : ""}`
          const syncArgs = m.key ? ["s3", "cp", uri, hostDir] : ["s3", "sync", uri, hostDir]
          const r = yield* Effect.promise(() => run("aws", syncArgs, { timeoutMs: 600_000 }))
          if (r.code !== 0) {
            return yield* new SbxError({ message: `docker S3 mount sync failed for ${uri}: ${r.stderr.trim().split("\n").pop() || `exit ${r.code}`}` })
          }
          s3Binds.push({ hostDir, mountPath: m.mountPath, readOnly: true })
        }
        const id = yield* docker("run", [
          "run", "-d", ...platform, "--name", request.name, "--hostname", request.name.replace(/^sbx-/, ""), "--label", "sbxctl=1",
          ...(request.ephemeral ? ["--label", "sbxctl.ephemeral=1"] : []),
          ...(request.noSnapshot ? ["--label", "sbxctl.no-snapshot=1"] : []),
          "--cpus", String(request.cpu), "--memory", `${request.memoryMiB}m`,
          ...dockerGpuArgs(request.gpu),
          ...Object.entries(spec.env).flatMap(([k, v]) => ["-e", `${k}=${v}`]),
          ...volumeArgs(spec.volumes ?? []),
          ...s3BindArgs(s3Binds),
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
        const noSnap = yield* inspect(id, 'index .Config.Labels "sbxctl.no-snapshot"')
        if (noSnap === "1") {
          yield* docker("rm", ["rm", "-f", id])
          return { none: "ephemeral sandbox (no snapshot)" }
        }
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
