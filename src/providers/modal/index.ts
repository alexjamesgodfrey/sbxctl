/**
 * Modal as the sandbox provider. Every call to Modal's SDK is in this file.
 *
 * Credentials come from a profile in ~/.modal.toml, so one process can serve several profiles,
 * or from a secret in AWS Secrets Manager, so that a team's repo config works for anyone who can
 * sign in to AWS and has nothing else set up.
 */
import { spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { AlreadyExistsError, App, InvalidError, ModalClient, NotFoundError, OutboundPolicy, OutboundRoute, SnapshotCreationError, type Image, type Sandbox, type Volume } from "modal"
import { parse as parseToml } from "smol-toml"
import { run } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ExecResult, ImageSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ExitSnapshot, type ProviderDefinition, type ProviderInstance } from "../../core/provider.ts"

export interface ModalOptions {
  /** A profile in ~/.modal.toml. */
  readonly profile?: string
  /** Or: a secret in AWS Secrets Manager holding `{"token_id": ..., "token_secret": ...}`, read
   * with whatever AWS sign-in the `aws` CLI finds (AWS_PROFILE, SSO, `aws login`, ...). */
  readonly awsSecret?: { readonly id: string; readonly region?: string; readonly profile?: string }
  /** For people: the Modal workspace, when the credentials don't say (an AWS secret). */
  readonly workspace?: string
  readonly environment?: string
  /** The Modal app that instances (Modal Sandboxes) are created in. Identity policies name it, so change it with care. */
  readonly app?: string
}

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "runtime.vm", "secrets", "volumes", "tunnels", "registry", "connectTokens",
])
const OVERWRITE_IF_EXISTS = 3 // ObjectCreationType.CREATE_OVERWRITE_IF_EXISTS
const CREATE_IF_MISSING = 1 // ObjectCreationType.CREATE_IF_MISSING
const bytes = (text: string) => new TextEncoder().encode(text)
const decoder = new TextDecoder("utf-8", { fatal: false }) // tools can emit invalid UTF-8

/** Credentials read from AWS, once per process. */
const fromAws = new Map<string, { tokenId: string; tokenSecret: string }>()

const clearAwsCache = (secret: NonNullable<ModalOptions["awsSecret"]>) => {
  fromAws.delete(JSON.stringify(secret))
}

const awsCredentials = (secret: NonNullable<ModalOptions["awsSecret"]>) => {
  const key = JSON.stringify(secret)
  const known = fromAws.get(key)
  if (known) return known
  const args = ["secretsmanager", "get-secret-value", "--secret-id", secret.id, "--query", "SecretString", "--output", "text", "--region", secret.region ?? "us-west-2"]
  if (secret.profile) args.push("--profile", secret.profile)
  const out = spawnSync("aws", args, { encoding: "utf8", timeout: 60_000 })
  if (out.error) throw new SbxError({ message: `reading the Modal token from AWS secret ${secret.id} needs the aws CLI (${out.error.message})` })
  if (out.status !== 0) {
    const why = out.stderr.trim().split("\n").pop()?.slice(0, 300) ?? `exit ${out.status}`
    throw new SbxError({ message: `could not read the Modal token from AWS secret ${secret.id} (${why}). Sign in to AWS first (aws login, SSO or AWS_PROFILE)` })
  }
  let value: Record<string, unknown>
  try {
    value = JSON.parse(out.stdout) as Record<string, unknown>
  } catch {
    throw new SbxError({ message: `AWS secret ${secret.id} is not JSON` })
  }
  if (typeof value.token_id !== "string" || typeof value.token_secret !== "string") throw new SbxError({ message: `AWS secret ${secret.id} has no token_id and token_secret` })
  const found = { tokenId: value.token_id, tokenSecret: value.token_secret }
  fromAws.set(key, found)
  return found
}

const credentials = (profile: string) => {
  let config: Record<string, any>
  try {
    config = parseToml(readFileSync(`${homedir()}/.modal.toml`, "utf8")) as Record<string, any>
  } catch (cause) {
    throw new SbxError({ message: `can't read ~/.modal.toml (run \`modal token new --profile ${profile}\`)`, cause })
  }
  const entry = config[profile]
  if (!entry?.token_id || !entry?.token_secret) {
    throw new SbxError({ message: `no Modal profile "${profile}" in ~/.modal.toml (run \`modal token new --profile ${profile}\`)` })
  }
  return { tokenId: entry.token_id as string, tokenSecret: entry.token_secret as string }
}

const message = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)

const isSafeVolumeSegment = (segment: string) =>
  segment.length > 0 && segment !== "." && segment !== ".." && !segment.includes("/") && !segment.includes("\\") && !segment.includes("\0")

const findModalCli = (): string => {
  const candidates = [
    process.env.MODAL_BIN?.trim(),
    join(homedir(), ".local", "bin", "modal"),
    "/opt/homebrew/bin/modal",
    "/usr/local/bin/modal",
  ].filter((c): c is string => Boolean(c))
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  const which = spawnSync("which", ["modal"], { encoding: "utf8" })
  const found = which.status === 0 ? which.stdout.trim().split("\n")[0]?.trim() : ""
  if (found && existsSync(found)) return found
  throw new SbxError({ message: "modal CLI was not found on PATH (install modal or set MODAL_BIN)" })
}

const readStreamWithCallback = async (
  stream: ReadableStream<Uint8Array>,
  onStdout: (text: string) => void,
  stopOnLine?: string,
): Promise<{ readonly bytes: Uint8Array; readonly stopped: boolean }> => {
  const chunks: Uint8Array[] = []
  const streamDecoder = new TextDecoder("utf-8", { fatal: false })
  const reader = stream.getReader()
  let stopped = false
  let lineBuf = ""
  const hasStopLine = (chunk: string) => {
    if (!stopOnLine) return false
    lineBuf += chunk
    const nl = lineBuf.lastIndexOf("\n")
    if (nl < 0) return false
    const matched = lineBuf.slice(0, nl).split("\n").some((line) => line.trim() === stopOnLine)
    lineBuf = lineBuf.slice(nl + 1)
    return matched
  }
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (value) {
        chunks.push(value)
        const text = streamDecoder.decode(value, { stream: true })
        if (text) {
          onStdout(text)
          if (hasStopLine(text)) {
            stopped = true
            await reader.cancel().catch(() => {})
            break
          }
        }
      }
      if (done) {
        const tail = streamDecoder.decode()
        if (tail) {
          onStdout(tail)
          if (hasStopLine(`${tail}\n`)) stopped = true
        }
        break
      }
    }
  } finally {
    reader.releaseLock()
  }
  const total = chunks.reduce((n, c) => n + c.byteLength, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return { bytes: out, stopped }
}

export const modal = (options: ModalOptions): ProviderDefinition => {
  const environment = options.environment ?? "dev"
  const appName = options.app ?? "sbx"
  if (!options.profile && !options.awsSecret) throw new SbxError({ message: "modal: needs a profile in ~/.modal.toml, or an AWS secret that holds the token" })
  const description = `Modal ${options.profile ?? options.workspace ?? options.awsSecret!.id}/${environment}`
  const token = () => (options.profile ? credentials(options.profile) : awsCredentials(options.awsSecret!))

  const layer = Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      // Made on first use: reading the token can mean asking AWS, which a command that never
      // talks to Modal (an ssh connection with a token it already has) shouldn't wait for.
      let made: ModalClient | undefined
      const client = () => (made ??= new ModalClient({ ...token(), environment }))
      yield* Effect.addFinalizer(() => Effect.sync(() => made?.close()))
      let appPromise: ReturnType<ModalClient["apps"]["fromName"]> | undefined
      let dictPromise: Promise<string> | undefined
      const resetOnAuthError = (cause: unknown) => {
        if (options.awsSecret && /UNAUTHENTICATED|invalid.*token|auth/i.test(message(cause))) {
          clearAwsCache(options.awsSecret)
          made?.close()
          made = undefined
          appPromise = undefined
          dictPromise = undefined
        }
      }
      const attempt = <A>(what: string, f: () => Promise<A>) =>
        Effect.tryPromise({
          try: f,
          catch: (cause) => {
            resetOnAuthError(cause)
            return new SbxError({ message: `Modal ${what}: ${message(cause)}`, cause })
          },
        })

      const app = () => (appPromise ??= client().apps.fromName(appName, { createIfMissing: true }))
      const dict = () =>
        (dictPromise ??= client()
          .cpClient.dictGetOrCreate({ deploymentName: `${appName}-sandboxes`, environmentName: environment, objectCreationType: CREATE_IF_MISSING, data: [] })
          .then((r) => r.dictId))
      const withApp = async <A>(fn: (resolved: App) => Promise<A>): Promise<A> => fn(await app())
      const withDict = async <A>(fn: (dictId: string) => Promise<A>): Promise<A> => fn(await dict())

      const build = async (spec: ImageSpec): Promise<Image> => {
        if (spec.base.startsWith("im-")) {
          let image = await client().images.fromId(spec.base)
          if (spec.prebuilt || spec.steps.length === 0) return image
          for (const step of orderedSteps(spec)) image = image.dockerfileCommands([...step.commands])
          return withApp((resolved) => image.build(resolved))
        }
        let image = client().images.fromRegistry(spec.base)
        for (const step of orderedSteps(spec)) image = image.dockerfileCommands([...step.commands])
        return withApp((resolved) => image.build(resolved))
      }

      type SidecarOutcome = { readonly ok: true } | { readonly ok: false; readonly cause: unknown }

      const wrap = (sb: Sandbox, sidecarsPromise?: Promise<SidecarOutcome>): ProviderInstance => ({
        id: sb.sandboxId,
        exec: (command, opts) =>
          attempt("exec", async (): Promise<ExecResult> => {
            const p = await sb.exec(["bash", "-c", command], { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000 })
            if (opts?.onStdout) {
              const writePromise =
                opts.stdin !== undefined
                  ? (async () => {
                      await p.stdin.writeBytes(new TextEncoder().encode(opts.stdin!))
                      await p.stdin.close()
                    })().catch(() => {})
                  : Promise.resolve()
              const errPromise = p.stderr.readBytes().catch(() => new Uint8Array())
              const { bytes: outBytes, stopped } = await readStreamWithCallback(p.stdout, opts.onStdout, opts.stopOnLine)
              if (stopped) {
                await writePromise
                return { code: 0, stdout: decoder.decode(outBytes), stderr: "" }
              }
              const [err, code] = await Promise.all([errPromise, p.wait(), writePromise]).then(([e, c]) => [e, c] as const)
              return { code, stdout: decoder.decode(outBytes), stderr: decoder.decode(err) }
            }
            if (opts?.stdin !== undefined) {
              await p.stdin.writeBytes(new TextEncoder().encode(opts.stdin))
              await p.stdin.close()
            }
            const [out, err] = await Promise.all([p.stdout.readBytes(), p.stderr.readBytes()])
            const code = await p.wait()
            return { code, stdout: decoder.decode(out), stderr: decoder.decode(err) }
          }),
        alive: attempt("poll", async () => (await sb.poll()) === null),
        streamBoot: (payload, onLine, opts) =>
          attempt("boot stream", async () => {
            const timeoutMs = (opts?.timeoutSeconds ?? 600) * 1000
            let buf = ""
            let settled: { ok: boolean; eof?: boolean; error?: string } | undefined
            const streamDecoder = new TextDecoder("utf-8", { fatal: false })
            const emitChunk = (textChunk: string) => {
              if (settled) return
              buf += textChunk
              const nl = buf.lastIndexOf("\n")
              if (nl < 0) return
              for (const raw of buf.slice(0, nl).split("\n")) {
                const line = raw.replace(/\r$/, "")
                if (!line) continue
                onLine(line)
                if (line === "S:ready") {
                  settled = { ok: true }
                  break
                }
                if (line.startsWith("S:failed")) {
                  settled = { ok: false, error: line.slice(2) }
                  break
                }
              }
              buf = buf.slice(nl + 1)
            }
            const reader = sb.stdout.getReader()
            let writeError: unknown
            const writePromise = (async () => {
              const CHUNK = 262_144
              for (let off = 0; off < payload.length; off += CHUNK) {
                await sb.stdin.writeText(payload.slice(off, off + CHUNK))
              }
              await sb.stdin.close()
            })().catch((err) => {
              writeError = err
              void reader.cancel().catch(() => {})
            })
            const timer = setTimeout(() => void reader.cancel().catch(() => {}), timeoutMs)
            try {
              for (;;) {
                const { value, done } = await reader.read()
                if (value !== undefined) {
                  const textChunk = typeof value === "string" ? value : streamDecoder.decode(value as Uint8Array, { stream: true })
                  if (textChunk) emitChunk(textChunk)
                  if (settled) {
                    await reader.cancel().catch(() => {})
                    break
                  }
                }
                if (done) {
                  const tail = streamDecoder.decode()
                  if (tail) emitChunk(tail)
                  if (!settled && buf.trim()) emitChunk("\n")
                  break
                }
              }
            } finally {
              clearTimeout(timer)
              reader.releaseLock()
            }
            await writePromise
            if (writeError) throw writeError
            return settled ?? { ok: false, eof: true, error: "boot stream ended before ready" }
          }),
        ...(sidecarsPromise
          ? {
              awaitSidecars: attempt("sidecars", async () => {
                const outcome = await sidecarsPromise
                if (!outcome.ok) {
                  await sb.terminate().catch(() => {})
                  throw outcome.cause
                }
              }),
            }
          : {}),
        snapshot: attempt("snapshot", async () => (await sb.snapshotFilesystem({ timeoutMs: 600_000, ttlMs: null })).imageId),
        // No waiting for Modal to finish stopping it (about 30 s for a VM): a wake that comes
        // before the name is free again is retried by the engine.
        terminate: attempt("terminate", () => sb.terminate()),
        tunnelUrl: (port) =>
          attempt("tunnels", async () => {
            const tunnel = (await sb.tunnels())[port]
            if (!tunnel) throw new Error(`port ${port} is not published`)
            return tunnel.url
          }),
        connectToken: (port, metadata) => attempt("connect token", async () => {
          const made = await sb.createConnectToken({ port, userMetadata: metadata })
          return { url: made.url, token: made.token }
        }),
        sidecarExec: (sidecar, command, opts) =>
          attempt(`exec in ${sidecar}`, async (): Promise<ExecResult> => {
            const side = await sb.experimentalSidecars.get(sidecar)
            const p = await side.exec(["bash", "-c", command], { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 60) * 1000 })
            if (opts?.stdin !== undefined) {
              await p.stdin.writeBytes(new TextEncoder().encode(opts.stdin))
              await p.stdin.close()
            }
            const [out, err] = await Promise.all([p.stdout.readBytes(), p.stderr.readBytes()])
            const code = await p.wait()
            return { code, stdout: decoder.decode(out), stderr: decoder.decode(err) }
          }),
        reloadVolumes: attempt("reload volumes", () => sb.reloadVolumes()),
      })

      return {
        name: "modal",
        description,
        app: appName,
        capabilities: CAPABILITIES,
        supportsStdinBoot: true,
        check: attempt("credentials", async () => void (await client().cpClient.tokenInfoGet({}))),

        buildImage: (spec, { announceBuild }) =>
          attempt("build image", async () => {
            const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
            try {
              return (await build(spec)).imageId
            } finally {
              clearTimeout(slow)
            }
          }),

        create: (request, { announceBuild }) =>
          Effect.tryPromise({
            try: async () => {
              const { spec } = request
              const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
              let appResolved: Awaited<ReturnType<ModalClient["apps"]["fromName"]>>
              let image: Image
              let routes: OutboundRoute[]
              let volumeEntries: Array<readonly [string, Volume]>
              let sidecarPreps: Array<{
                readonly side: (typeof spec.sidecars)[number]
                readonly image: Image
                readonly secrets: Awaited<ReturnType<ModalClient["secrets"]["fromName"]>>[]
              }>
              try {
                ;[appResolved, image, routes, volumeEntries, sidecarPreps] = await Promise.all([
                  app(),
                  "snapshot" in request.image ? client().images.fromId(request.image.snapshot) : build(request.image.spec),
                  Promise.all(
                    spec.egress.map(async (rule) =>
                      OutboundRoute.https({
                        domains: [rule.domain],
                        headerReplacements: [{ headers: { ...rule.headers }, ...(rule.secret ? { secret: await client().secrets.fromName(rule.secret) } : {}) }],
                      }),
                    ),
                  ),
                  Promise.all(
                    (spec.volumes ?? []).map(async (mount) => {
                      let volume = await client().volumes.fromName(mount.name, { createIfMissing: true, version: mount.version ?? 2 })
                      if (mount.readOnly !== undefined || mount.subPath !== undefined) {
                        volume = volume.withMountOptions({
                          ...(mount.readOnly !== undefined ? { readOnly: mount.readOnly } : {}),
                          ...(mount.subPath !== undefined ? { subPath: mount.subPath } : {}),
                        })
                      }
                      return [mount.mountPath, volume] as const
                    }),
                  ),
                  Promise.all(
                    spec.sidecars.map(async (side) => ({
                      side,
                      image: await build(side.image),
                      secrets: await Promise.all((side.secrets ?? []).map((s) => client().secrets.fromName(s))),
                    })),
                  ),
                ])
              } finally {
                clearTimeout(slow)
              }
              const volumesMap = Object.fromEntries(volumeEntries)
              // On a VM a sidecar's memory comes out of a reserve declared up front, itself part of
              // the sandbox's memory.
              const reserve = spec.runtime === "vm" ? spec.sidecars.reduce((n, s) => n + s.memoryMiB, 0) : 0
              const sb = await withApp((resolved) =>
                client().sandboxes.create(resolved, image, {
                  command: [...request.command],
                  name: request.name,
                  env: { ...spec.env },
                  cpu: request.cpu,
                  memoryMiB: request.memoryMiB,
                  timeoutMs: request.timeoutSeconds * 1000,
                  ...(request.region ? { regions: [request.region] } : {}),
                  ...(spec.runtime ? { runtime: spec.runtime } : {}),
                  ...(Object.keys(volumesMap).length ? { volumes: volumesMap } : {}),
                  ...(routes.length ? { outboundPolicy: new OutboundPolicy({ allowTlsDecryption: true, routes: [...routes, OutboundRoute.any()] }) } : {}),
                  ...(spec.ports?.length ? { encryptedPorts: [...spec.ports] } : {}),
                  ...(spec.inboundCidrs?.length ? { inboundCidrAllowlist: [...spec.inboundCidrs] } : {}),
                  // Snapshot the filesystem whenever the instance exits, which is what lets a
                  // sandbox put itself to sleep (see `exitSnapshot`).
                  experimentalOptions: { enable_exit_snapshot: true, ...(reserve ? { vm_sidecar_memory_reserve_mib: String(reserve) } : {}) },
                }),
              )
              const sidecarsPromise: Promise<SidecarOutcome> | undefined = sidecarPreps.length
                ? Promise.all(
                    sidecarPreps.map(({ side, image: sideImg, secrets }) =>
                      sb.experimentalSidecars.create(side.name, sideImg, {
                        command: [...side.command],
                        env: { ...side.env },
                        secrets,
                        includeOidcIdentityToken: side.identityToken ?? false,
                        ...(spec.runtime === "vm" ? { experimentalMemoryReserveConsumeMiB: side.memoryMiB } : {}),
                      }),
                    ),
                  ).then(
                    () => ({ ok: true as const }),
                    (cause) => ({ ok: false as const, cause }),
                  )
                : undefined
              return wrap(sb, sidecarsPromise)
            },
            catch: (cause) => {
              resetOnAuthError(cause)
              return cause instanceof AlreadyExistsError ? new NameInUse({ name: request.name }) : new SbxError({ message: `Modal create: ${message(cause)}`, cause })
            },
          }),

        find: (id) =>
          Effect.tryPromise({
            try: async () => {
              const sb = await client().sandboxes.fromId(id)
              return (await sb.poll()) === null ? wrap(sb) : null
            },
            catch: (cause) => cause,
          }).pipe(Effect.catch(() => Effect.succeed(null))),

        deleteSnapshot: (id) => attempt("delete snapshot", () => client().images.delete(id)),

        exitSnapshot: (id, { waitSeconds }) =>
          attempt("exit snapshot", async (): Promise<ExitSnapshot> => {
            let image: Image
            try {
              image = await (await client().sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: waitSeconds * 1000 })
            } catch (cause) {
              if (cause instanceof NotFoundError) return { none: "Modal no longer knows the instance" }
              if (cause instanceof InvalidError) return { none: "it was created without a snapshot on exit" }
              if (cause instanceof SnapshotCreationError) return { none: `Modal could not snapshot it: ${message(cause)}` }
              throw cause // not written yet
            }
            // Modal does not say how long it keeps an exit snapshot, and snapshots have a 30 day
            // lifetime unless asked otherwise. An image built on top of it is an ordinary image.
            try {
              return { snapshot: (await image.dockerfileCommands(["RUN true"]).build(await app())).imageId }
            } catch {
              return { snapshot: image.imageId }
            }
          }),

        discardExitSnapshot: (id) =>
          attempt("discard exit snapshot", async () => {
            let image: Image
            try {
              image = await (await client().sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: 0 })
            } catch (cause) {
              if (cause instanceof NotFoundError || cause instanceof InvalidError || cause instanceof SnapshotCreationError) return // there is none
              throw cause
            }
            await client().images.delete(image.imageId)
          }),

        // A Modal Dict in the environment. The SDK has no class for one, only the calls. Modal
        // drops an entry nobody has read or written for 7 days, which core/shared.ts allows for.
        kv: {
          list: (prefix) =>
            attempt("registry", () =>
              withDict(async (dictId) => {
                const found: Array<{ key: string; value: string }> = []
                for await (const entry of client().cpClient.dictContents({ dictId, keys: true, values: true })) {
                  const key = decoder.decode(entry.key)
                  if (key.startsWith(prefix)) found.push({ key, value: decoder.decode(entry.value) })
                }
                return found
              }),
            ),
          get: (key) =>
            attempt("registry", () =>
              withDict(async (dictId) => {
                const got = await client().cpClient.dictGet({ dictId, key: bytes(key) })
                return got.found && got.value ? decoder.decode(got.value) : null
              }),
            ),
          put: (key, value, options) =>
            attempt("registry", () =>
              withDict(async (dictId) => {
                const ifNotExists = options?.ifAbsent ?? false
                const done = await client().cpClient.dictUpdate({ dictId, updates: [{ key: bytes(key), value: bytes(value) }], ifNotExists })
                return ifNotExists ? done.created : true
              }),
            ),
          delete: (key) => attempt("registry", () => withDict(async (dictId) => void (await client().cpClient.dictPop({ dictId, key: bytes(key) })))),
        },

        hasSecret: (name) =>
          Effect.tryPromise({
            try: async () => {
              await client().secrets.fromName(name)
              return true
            },
            catch: (cause) => cause,
          }).pipe(
            Effect.catch((cause) =>
              cause instanceof NotFoundError ? Effect.succeed(false) : Effect.fail(new SbxError({ message: `Modal secret ${name}: ${message(cause)}`, cause })),
            ),
          ),

        // The SDK has no public call to create a named secret; this is the RPC its own
        // `secrets.fromObject` uses, with a name and overwrite.
        putSecret: (name, values) =>
          attempt(`secret ${name}`, async () => {
            await client().cpClient.secretGetOrCreate({
              deploymentName: name, environmentName: environment, objectCreationType: OVERWRITE_IF_EXISTS,
              envDict: { ...values }, appId: "", requiredKeys: [],
            })
          }),

        // Secrets can't be read through the API: start a small Modal Sandbox that has the secret and
        // print the variables it adds.
        readSecret: (name) =>
          attempt(`reading secret ${name}`, async () => {
            const image = client().images.fromRegistry("debian:bookworm-slim")
            // NUL-separated, so values with newlines (a PEM key) come back whole.
            const base = await client().sandboxes.create(await app(), image, { command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000 })
            const withSecret = await client().sandboxes.create(await app(), image, {
              command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000, secrets: [await client().secrets.fromName(name)],
            })
            const read = async (sb: Sandbox) => {
              const out = await sb.stdout.readText()
              await sb.wait()
              return new Map(out.split("\0").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)] as const))
            }
            const [plain, secret] = await Promise.all([read(base), read(withSecret)])
            return Object.fromEntries([...secret].filter(([k, v]) => plain.get(k) !== v && !k.startsWith("MODAL_")))
          }),

        identity: (sidecar) =>
          attempt("token info", async () => {
            const info = await client().cpClient.tokenInfoGet({})
            const base = `modal:workspace_id:${info.workspaceId}:environment_name:${environment}:app_name:${appName}`
            return {
              issuer: "oidc.modal.com",
              audience: "oidc.modal.com",
              account: `Modal workspace ${info.workspaceName} (${info.workspaceId})`,
              // The subject names the Modal Sandbox and the container, so only this sidecar of a
              // sandbox's instance (`sbx-<name>`) matches.
              subjects: [`${base}:sandbox_name:sbx-*:container_name:${sidecar}:container_id:*`],
            }
          }),

        ensureVolume: (name, volumeOpts) =>
          attempt(`volume ${name}`, async () => {
            await client().volumes.fromName(name, { createIfMissing: true, version: volumeOpts?.version ?? 2 })
          }),

        syncVolumeDir: (syncOpts) =>
          attempt(`volume sync (${syncOpts.volume})`, async () => {
            await client().volumes.fromName(syncOpts.volume, { createIfMissing: true, version: syncOpts.version ?? 2 })
            const modalCli = findModalCli()
            const creds = token()
            const cliEnv = {
              MODAL_TOKEN_ID: creds.tokenId,
              MODAL_TOKEN_SECRET: creds.tokenSecret,
              MODAL_ENVIRONMENT: environment,
            }
            const runVolume = async (args: ReadonlyArray<string>, timeoutMs = 120_000) => {
              const result = await run(modalCli, ["volume", ...args], { env: cliEnv, timeoutMs })
              return result
            }
            mkdirSync(syncOpts.localDir, { recursive: true })
            const uploaded: string[] = []
            const downloaded: string[] = []

            if (!syncOpts.pullOnly && syncOpts.ownEnvId) {
              if (!isSafeVolumeSegment(syncOpts.ownEnvId)) {
                throw new Error(`unsafe own environment id ${JSON.stringify(syncOpts.ownEnvId)}`)
              }
              const localOwnDir = join(syncOpts.localDir, syncOpts.ownEnvId)
              if (existsSync(localOwnDir) && readdirSync(localOwnDir).length > 0) {
                const put = await runVolume(["put", "--force", "-e", environment, syncOpts.volume, localOwnDir, `/${syncOpts.ownEnvId}`])
                if (put.code !== 0) {
                  throw new Error(`modal volume put failed: ${(put.stderr || put.stdout).trim()}`)
                }
                uploaded.push(syncOpts.ownEnvId)
              }
            }

            if (!syncOpts.pushOnly) {
              const ls = await runVolume(["ls", "--json", "-e", environment, syncOpts.volume, "/"], 30_000)
              if (ls.code !== 0) {
                throw new Error(`modal volume ls failed: ${(ls.stderr || ls.stdout).trim()}`)
              }
              let entries: Array<{ filename?: string; type?: string }> = []
              const rawJson = ls.stdout.trim()
              if (rawJson) {
                const parsed = JSON.parse(rawJson)
                if (Array.isArray(parsed)) entries = parsed
              }
              for (const entry of entries) {
                if (entry.type !== "dir" || typeof entry.filename !== "string") continue
                const envId = entry.filename.replace(/^\/+|\/+$/g, "")
                if (!isSafeVolumeSegment(envId) || envId === syncOpts.ownEnvId || envId.startsWith(".")) continue
                const tmpContainer = join(syncOpts.localDir, `.sync-tmp-${randomBytes(6).toString("hex")}`)
                mkdirSync(tmpContainer, { recursive: true })
                try {
                  const get = await runVolume(["get", "--force", "-e", environment, syncOpts.volume, `/${envId}`, tmpContainer])
                  if (get.code !== 0) {
                    throw new Error(`modal volume get /${envId} failed: ${(get.stderr || get.stdout).trim()}`)
                  }
                  const fetchedDir = join(tmpContainer, envId)
                  if (!existsSync(fetchedDir)) continue
                  const destDir = join(syncOpts.localDir, envId)
                  const backupDir = join(syncOpts.localDir, `.sync-bak-${randomBytes(6).toString("hex")}`)
                  if (existsSync(destDir)) {
                    renameSync(destDir, backupDir)
                    try {
                      renameSync(fetchedDir, destDir)
                      rmSync(backupDir, { recursive: true, force: true })
                    } catch (swapError) {
                      if (!existsSync(destDir) && existsSync(backupDir)) renameSync(backupDir, destDir)
                      throw swapError
                    }
                  } else {
                    renameSync(fetchedDir, destDir)
                  }
                  downloaded.push(envId)
                } finally {
                  rmSync(tmpContainer, { recursive: true, force: true })
                }
              }
            }

            return { uploaded, downloaded }
          }),
      }
    }),
  )
  return { kind: "provider", name: "modal", description, layer }
}
