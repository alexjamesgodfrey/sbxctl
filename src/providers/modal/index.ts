/**
 * Modal as the sandbox provider. Every call to Modal's SDK is in this file.
 *
 * Credentials come from a profile in ~/.modal.toml, so one process can serve several profiles.
 */
import { readFileSync } from "node:fs"
import { homedir } from "node:os"
import { Effect, Layer } from "effect"
import { AlreadyExistsError, InvalidError, ModalClient, NotFoundError, OutboundPolicy, OutboundRoute, SnapshotCreationError, type Image, type Sandbox } from "modal"
import { parse as parseToml } from "smol-toml"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ExecResult, ImageSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ExitSnapshot, type ProviderDefinition, type ProviderInstance } from "../../core/provider.ts"

export interface ModalOptions {
  /** A profile in ~/.modal.toml. */
  readonly profile: string
  readonly environment?: string
  /** The Modal app that instances (Modal Sandboxes) are created in. Identity policies name it, so change it with care. */
  readonly app?: string
}

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "snapshots.onExit", "runtime.vm", "secrets", "tunnels", "registry",
])
const OVERWRITE_IF_EXISTS = 3 // ObjectCreationType.CREATE_OVERWRITE_IF_EXISTS
const CREATE_IF_MISSING = 1 // ObjectCreationType.CREATE_IF_MISSING
const bytes = (text: string) => new TextEncoder().encode(text)
const decoder = new TextDecoder("utf-8", { fatal: false }) // tools can emit invalid UTF-8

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

export const modal = (options: ModalOptions): ProviderDefinition => {
  const environment = options.environment ?? "dev"
  const appName = options.app ?? "sbx"

  const layer = Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      const client = yield* Effect.acquireRelease(
        Effect.try({
          try: () => new ModalClient({ ...credentials(options.profile), environment }),
          catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `Modal: ${message(cause)}`, cause })),
        }),
        (c) => Effect.sync(() => c.close()),
      )
      const attempt = <A>(what: string, f: () => Promise<A>) =>
        Effect.tryPromise({ try: f, catch: (cause) => new SbxError({ message: `Modal ${what}: ${message(cause)}`, cause }) })

      let appPromise: ReturnType<typeof client.apps.fromName> | undefined
      const app = () => (appPromise ??= client.apps.fromName(appName, { createIfMissing: true }))

      let dictPromise: Promise<string> | undefined
      const dict = () =>
        (dictPromise ??= client.cpClient
          .dictGetOrCreate({ deploymentName: `${appName}-sandboxes`, environmentName: environment, objectCreationType: CREATE_IF_MISSING, data: [] })
          .then((r) => r.dictId))

      const build = async (spec: ImageSpec): Promise<Image> => {
        let image = client.images.fromRegistry(spec.base)
        for (const step of orderedSteps(spec)) image = image.dockerfileCommands([...step.commands])
        return image.build(await app())
      }

      const wrap = (sb: Sandbox): ProviderInstance => ({
        id: sb.sandboxId,
        exec: (command, opts) =>
          attempt("exec", async (): Promise<ExecResult> => {
            const p = await sb.exec(["bash", "-c", command], { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000 })
            if (opts?.stdin !== undefined) {
              await p.stdin.writeBytes(new TextEncoder().encode(opts.stdin))
              await p.stdin.close()
            }
            const [out, err] = await Promise.all([p.stdout.readBytes(), p.stderr.readBytes()])
            const code = await p.wait()
            return { code, stdout: decoder.decode(out), stderr: decoder.decode(err) }
          }),
        alive: attempt("poll", async () => (await sb.poll()) === null),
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
      })

      return {
        name: "modal",
        description: `Modal ${options.profile}/${environment}`,
        app: appName,
        capabilities: CAPABILITIES,
        check: attempt("credentials", async () => void (await client.cpClient.tokenInfoGet({}))),

        create: (request, { announceBuild }) =>
          Effect.tryPromise({
            try: async () => {
              const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
              let image: Image
              try {
                image = "snapshot" in request.image ? await client.images.fromId(request.image.snapshot) : await build(request.image.spec)
              } finally {
                clearTimeout(slow)
              }
              const { spec } = request
              const routes = await Promise.all(
                spec.egress.map(async (rule) =>
                  OutboundRoute.https({
                    domains: [rule.domain],
                    headerReplacements: [{ headers: { ...rule.headers }, ...(rule.secret ? { secret: await client.secrets.fromName(rule.secret) } : {}) }],
                  }),
                ),
              )
              // On a VM a sidecar's memory comes out of a reserve declared up front, itself part of
              // the sandbox's memory.
              const reserve = spec.runtime === "vm" ? spec.sidecars.reduce((n, s) => n + s.memoryMiB, 0) : 0
              const sb = await client.sandboxes.create(await app(), image, {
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
              })
              try {
                for (const side of spec.sidecars) {
                  await sb.experimentalSidecars.create(side.name, await build(side.image), {
                    command: [...side.command],
                    env: { ...side.env },
                    secrets: await Promise.all((side.secrets ?? []).map((s) => client.secrets.fromName(s))),
                    includeOidcIdentityToken: side.identityToken ?? false,
                    ...(spec.runtime === "vm" ? { experimentalMemoryReserveConsumeMiB: side.memoryMiB } : {}),
                  })
                }
              } catch (cause) {
                await sb.terminate().catch(() => {})
                throw cause
              }
              return wrap(sb)
            },
            catch: (cause) =>
              cause instanceof AlreadyExistsError ? new NameInUse({ name: request.name }) : new SbxError({ message: `Modal create: ${message(cause)}`, cause }),
          }),

        find: (id) =>
          Effect.tryPromise({
            try: async () => {
              const sb = await client.sandboxes.fromId(id)
              return (await sb.poll()) === null ? wrap(sb) : null
            },
            catch: (cause) => cause,
          }).pipe(Effect.catch(() => Effect.succeed(null))),

        deleteSnapshot: (id) => attempt("delete snapshot", () => client.images.delete(id)),

        exitSnapshot: (id, { waitSeconds }) =>
          attempt("exit snapshot", async (): Promise<ExitSnapshot> => {
            let image: Image
            try {
              image = await (await client.sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: waitSeconds * 1000 })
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
              image = await (await client.sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: 0 })
            } catch (cause) {
              if (cause instanceof NotFoundError || cause instanceof InvalidError || cause instanceof SnapshotCreationError) return // there is none
              throw cause
            }
            await client.images.delete(image.imageId)
          }),

        // A Modal Dict in the environment. The SDK has no class for one, only the calls. Modal
        // drops an entry nobody has read or written for 7 days, which core/shared.ts allows for.
        kv: {
          list: (prefix) =>
            attempt("registry", async () => {
              const found: Array<{ key: string; value: string }> = []
              for await (const entry of client.cpClient.dictContents({ dictId: await dict(), keys: true, values: true })) {
                const key = decoder.decode(entry.key)
                if (key.startsWith(prefix)) found.push({ key, value: decoder.decode(entry.value) })
              }
              return found
            }),
          get: (key) =>
            attempt("registry", async () => {
              const got = await client.cpClient.dictGet({ dictId: await dict(), key: bytes(key) })
              return got.found && got.value ? decoder.decode(got.value) : null
            }),
          put: (key, value, options) =>
            attempt("registry", async () => {
              const ifNotExists = options?.ifAbsent ?? false
              const done = await client.cpClient.dictUpdate({ dictId: await dict(), updates: [{ key: bytes(key), value: bytes(value) }], ifNotExists })
              return ifNotExists ? done.created : true
            }),
          delete: (key) => attempt("registry", async () => void (await client.cpClient.dictPop({ dictId: await dict(), key: bytes(key) }))),
        },

        hasSecret: (name) =>
          Effect.tryPromise({
            try: async () => {
              await client.secrets.fromName(name)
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
            await client.cpClient.secretGetOrCreate({
              deploymentName: name, environmentName: environment, objectCreationType: OVERWRITE_IF_EXISTS,
              envDict: { ...values }, appId: "", requiredKeys: [],
            })
          }),

        // Secrets can't be read through the API: start a small Modal Sandbox that has the secret and
        // print the variables it adds.
        readSecret: (name) =>
          attempt(`reading secret ${name}`, async () => {
            const image = client.images.fromRegistry("debian:bookworm-slim")
            // NUL-separated, so values with newlines (a PEM key) come back whole.
            const base = await client.sandboxes.create(await app(), image, { command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000 })
            const withSecret = await client.sandboxes.create(await app(), image, {
              command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000, secrets: [await client.secrets.fromName(name)],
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
            const info = await client.cpClient.tokenInfoGet({})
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
  return { kind: "provider", name: "modal", description: `Modal ${options.profile}/${environment}`, layer }
}
