/**
 * Modal as the sandbox provider. Every call to Modal's SDK is in this file.
 *
 * Credentials come from a profile in ~/.modal.toml, so one process can serve several profiles,
 * or from a secret in AWS Secrets Manager, so that a team's repo config works for anyone who can
 * sign in to AWS and has nothing else set up.
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { Effect, Layer } from "effect"
import { AlreadyExistsError, App, InvalidError, ModalClient, NotFoundError, OutboundPolicy, OutboundRoute, SnapshotCreationError, type Image, type Sandbox } from "modal"
import { parse as parseToml } from "smol-toml"
import { STATE_DIR } from "../../core/host.ts"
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
  "egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "runtime.vm", "secrets", "tunnels", "registry", "connectTokens",
])
const OVERWRITE_IF_EXISTS = 3 // ObjectCreationType.CREATE_OVERWRITE_IF_EXISTS
const CREATE_IF_MISSING = 1 // ObjectCreationType.CREATE_IF_MISSING
const AWS_CACHE_TTL_MS = 15 * 60_000
const bytes = (text: string) => new TextEncoder().encode(text)
const decoder = new TextDecoder("utf-8", { fatal: false }) // tools can emit invalid UTF-8

/** Credentials read from AWS, once per process (and cached briefly on disk with 0600 permissions). */
const fromAws = new Map<string, { tokenId: string; tokenSecret: string }>()

const awsCachePath = (key: string) => {
  const digest = createHash("sha256").update(key).digest("hex").slice(0, 16)
  return join(STATE_DIR, "cache", `modal-aws-${digest}.json`)
}

const clearAwsCache = (secret: NonNullable<ModalOptions["awsSecret"]>) => {
  const key = JSON.stringify(secret)
  fromAws.delete(key)
  rmSync(awsCachePath(key), { force: true })
}

const awsCredentials = (secret: NonNullable<ModalOptions["awsSecret"]>) => {
  const key = JSON.stringify(secret)
  const known = fromAws.get(key)
  if (known) return known
  const cacheFile = awsCachePath(key)
  if (process.env.SBX_NO_CACHE !== "1" && existsSync(cacheFile)) {
    try {
      const cached = JSON.parse(readFileSync(cacheFile, "utf8")) as { expiresAt?: number; tokenId?: string; tokenSecret?: string }
      if (typeof cached.expiresAt === "number" && Date.now() < cached.expiresAt && cached.tokenId && cached.tokenSecret) {
        const found = { tokenId: cached.tokenId, tokenSecret: cached.tokenSecret }
        fromAws.set(key, found)
        return found
      }
    } catch {
      // ignore corrupt cache and refresh from AWS
    }
  }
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
  if (process.env.SBX_NO_CACHE !== "1") {
    try {
      mkdirSync(dirname(cacheFile), { recursive: true, mode: 0o700 })
      const tmp = `${cacheFile}.tmp-${process.pid}`
      writeFileSync(tmp, JSON.stringify({ expiresAt: Date.now() + AWS_CACHE_TTL_MS, ...found }), { mode: 0o600 })
      renameSync(tmp, cacheFile)
    } catch {
      // non-fatal
    }
  }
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

const readStreamWithCallback = async (stream: ReadableStream<Uint8Array>, onStdout: (text: string) => void): Promise<Uint8Array> => {
  const chunks: Uint8Array[] = []
  const streamDecoder = new TextDecoder("utf-8", { fatal: false })
  const reader = stream.getReader()
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (value) {
        chunks.push(value)
        const text = streamDecoder.decode(value, { stream: true })
        if (text) onStdout(text)
      }
      if (done) {
        const tail = streamDecoder.decode()
        if (tail) onStdout(tail)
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
  return out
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

      const idsCachePath = () => join(STATE_DIR, "cache", "modal-ids.json")
      const idsCacheKey = `${description}|${appName}`
      type CachedIds = { appId?: string; dictId?: string }
      const readIdsCache = (): Record<string, CachedIds> => {
        try {
          return JSON.parse(readFileSync(idsCachePath(), "utf8")) as Record<string, CachedIds>
        } catch {
          return {}
        }
      }
      const updateIdsCache = (patch: Partial<Record<"appId" | "dictId", string | null>>) => {
        if (process.env.SBX_NO_CACHE === "1") return
        try {
          const path = idsCachePath()
          mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
          const all = readIdsCache()
          const cur: CachedIds = { ...(all[idsCacheKey] ?? {}) }
          if (patch.appId === null) delete cur.appId
          else if (patch.appId !== undefined) cur.appId = patch.appId
          if (patch.dictId === null) delete cur.dictId
          else if (patch.dictId !== undefined) cur.dictId = patch.dictId
          const tmp = `${path}.tmp-${process.pid}`
          writeFileSync(tmp, JSON.stringify({ ...all, [idsCacheKey]: cur }, null, 2), { mode: 0o600 })
          renameSync(tmp, path)
        } catch {
          // non-fatal
        }
      }

      let appFromCache = false
      const app = (): Promise<App> => {
        if (appPromise) return appPromise
        const cached = process.env.SBX_NO_CACHE === "1" ? undefined : readIdsCache()[idsCacheKey]?.appId
        if (cached) {
          appFromCache = true
          return (appPromise = Promise.resolve(new App(cached, appName, environment, client())))
        }
        appFromCache = false
        return (appPromise = client()
          .apps.fromName(appName, { createIfMissing: true })
          .then((found) => {
            updateIdsCache({ appId: found.appId })
            return found
          }))
      }
      const withApp = async <A>(fn: (resolved: App) => Promise<A>): Promise<A> => {
        const wasCached = appFromCache || (!appPromise && process.env.SBX_NO_CACHE !== "1" && !!readIdsCache()[idsCacheKey]?.appId)
        try {
          return await fn(await app())
        } catch (cause) {
          if (wasCached && (cause instanceof NotFoundError || cause instanceof InvalidError || /not.?found|app/i.test(message(cause)))) {
            appPromise = undefined
            appFromCache = false
            updateIdsCache({ appId: null })
            return await fn(await app())
          }
          throw cause
        }
      }

      let dictFromCache = false
      const dict = (): Promise<string> => {
        if (dictPromise) return dictPromise
        const cached = process.env.SBX_NO_CACHE === "1" ? undefined : readIdsCache()[idsCacheKey]?.dictId
        if (cached) {
          dictFromCache = true
          return (dictPromise = Promise.resolve(cached))
        }
        dictFromCache = false
        return (dictPromise = client()
          .cpClient.dictGetOrCreate({ deploymentName: `${appName}-sandboxes`, environmentName: environment, objectCreationType: CREATE_IF_MISSING, data: [] })
          .then((r) => {
            updateIdsCache({ dictId: r.dictId })
            return r.dictId
          }))
      }
      const withDict = async <A>(fn: (dictId: string) => Promise<A>): Promise<A> => {
        const wasCached = dictFromCache || (!dictPromise && process.env.SBX_NO_CACHE !== "1" && !!readIdsCache()[idsCacheKey]?.dictId)
        try {
          return await fn(await dict())
        } catch (cause) {
          if (wasCached && (cause instanceof NotFoundError || cause instanceof InvalidError || /not.?found|invalid|dict/i.test(message(cause)))) {
            dictPromise = undefined
            dictFromCache = false
            updateIdsCache({ dictId: null })
            return await fn(await dict())
          }
          throw cause
        }
      }

      const build = async (spec: ImageSpec): Promise<Image> => {
        let image = client().images.fromRegistry(spec.base)
        for (const step of orderedSteps(spec)) image = image.dockerfileCommands([...step.commands])
        return withApp((resolved) => image.build(resolved))
      }

      const imageCachePath = () => join(STATE_DIR, "cache", "modal-images.json")
      const readImageCache = (): Record<string, string> => {
        try {
          return JSON.parse(readFileSync(imageCachePath(), "utf8")) as Record<string, string>
        } catch {
          return {}
        }
      }
      const writeImageCache = (key: string, imageId: string) => {
        try {
          const path = imageCachePath()
          mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
          const next = { ...readImageCache(), [key]: imageId }
          const tmp = `${path}.tmp-${process.pid}`
          writeFileSync(tmp, JSON.stringify(next, null, 2), { mode: 0o600 })
          renameSync(tmp, path)
        } catch {
          // non-fatal
        }
      }
      const resolveImage = async (spec: ImageSpec): Promise<Image> => {
        if (process.env.SBX_NO_CACHE === "1") return build(spec)
        const key = createHash("sha256")
          .update(JSON.stringify({ desc: description, app: appName, base: spec.base, steps: orderedSteps(spec) }))
          .digest("hex")
        const cached = readImageCache()[key]
        if (cached) {
          try {
            return await client().images.fromId(cached)
          } catch {
            // evicted or missing: rebuild below
          }
        }
        const built = await build(spec)
        writeImageCache(key, built.imageId)
        return built
      }

      type SidecarOutcome = { readonly ok: true } | { readonly ok: false; readonly cause: unknown }

      const wrap = (sb: Sandbox, sidecarsPromise?: Promise<SidecarOutcome>): ProviderInstance => ({
        id: sb.sandboxId,
        exec: (command, opts) =>
          attempt("exec", async (): Promise<ExecResult> => {
            const p = await sb.exec(["bash", "-c", command], { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000 })
            if (opts?.stdin !== undefined) {
              await p.stdin.writeBytes(new TextEncoder().encode(opts.stdin))
              await p.stdin.close()
            }
            const stdoutPromise = opts?.onStdout ? readStreamWithCallback(p.stdout, opts.onStdout) : p.stdout.readBytes()
            const [out, err] = await Promise.all([stdoutPromise, p.stderr.readBytes()])
            const code = await p.wait()
            return { code, stdout: decoder.decode(out), stderr: decoder.decode(err) }
          }),
        alive: attempt("poll", async () => (await sb.poll()) === null),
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
      })

      return {
        name: "modal",
        description,
        app: appName,
        capabilities: CAPABILITIES,
        check: attempt("credentials", async () => void (await client().cpClient.tokenInfoGet({}))),

        create: (request, { announceBuild }) =>
          Effect.tryPromise({
            try: async () => {
              const { spec } = request
              const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
              let appResolved: Awaited<ReturnType<ModalClient["apps"]["fromName"]>>
              let image: Image
              let routes: OutboundRoute[]
              let sidecarPreps: Array<{
                readonly side: (typeof spec.sidecars)[number]
                readonly image: Image
                readonly secrets: Awaited<ReturnType<ModalClient["secrets"]["fromName"]>>[]
              }>
              try {
                ;[appResolved, image, routes, sidecarPreps] = await Promise.all([
                  app(),
                  "snapshot" in request.image ? client().images.fromId(request.image.snapshot) : resolveImage(request.image.spec),
                  Promise.all(
                    spec.egress.map(async (rule) =>
                      OutboundRoute.https({
                        domains: [rule.domain],
                        headerReplacements: [{ headers: { ...rule.headers }, ...(rule.secret ? { secret: await client().secrets.fromName(rule.secret) } : {}) }],
                      }),
                    ),
                  ),
                  Promise.all(
                    spec.sidecars.map(async (side) => ({
                      side,
                      image: await resolveImage(side.image),
                      secrets: await Promise.all((side.secrets ?? []).map((s) => client().secrets.fromName(s))),
                    })),
                  ),
                ])
              } finally {
                clearTimeout(slow)
              }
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
      }
    }),
  )
  return { kind: "provider", name: "modal", description, layer }
}
