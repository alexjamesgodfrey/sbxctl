/**
 * Modal as the sandbox provider. Every call to Modal's SDK is in this file.
 *
 * Credentials come from a profile in ~/.modal.toml, so one process can serve several profiles,
 * or from a secret of the profile's secret provider (core/secrets.ts), so that a team's repo
 * config works for anyone who can sign in there and has nothing else set up.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import type { App, Image, ModalClient, OutboundRoute, Sandbox } from "modal"
import { parse as parseToml } from "smol-toml"
import { stdinToBytes, validateExecEnv, validateExecUser, wrapExecArgv } from "../../core/exec.ts"
import { sq, STATE_DIR } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, ExecResult, ImageSpec } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ExitSnapshot, type PreparedInstance, type PrepareRequest, type ProviderDefinition, type ProviderInstance } from "../../core/provider.ts"
import { describeSecret, forgetSecret, secretFields, type SecretRef } from "../../core/secrets.ts"
import { awsSecrets } from "../../secrets/aws.ts"

export interface ModalOptions {
  /** A profile in ~/.modal.toml. */
  readonly profile?: string
  /** Or: a secret of a secret provider, with the fields `token_id` and `token_secret`:
   * `{ from: awsSecrets({ region }), name: "team/dev/modal" }`. */
  readonly secret?: SecretRef
  /** The same in AWS Secrets Manager, as it was written before secret providers. */
  readonly awsSecret?: { readonly id: string; readonly region?: string; readonly profile?: string }
  /** For people: the Modal workspace, when the credentials don't say (a secret). */
  readonly workspace?: string
  readonly environment?: string
  /** The Modal app that instances (Modal Sandboxes) are created in. Identity policies name it, so change it with care. */
  readonly app?: string
  /** How many of a sandbox's CPUs are kept for it, and billed all the time it is awake; the rest it uses when it needs them. Default: all. */
  readonly cpuReserved?: number
}

/** How far over its reserved CPUs Modal lets a sandbox go when it is given no limit. */
const MODAL_BURST_CPUS = 16

/** The CPUs asked of Modal: with fewer reserved than a sandbox has, the most it may use stays what it was. */
export const modalCpu = (cpu: number, reserved: number | undefined, runtime?: string): { readonly cpu: number; readonly cpuLimit?: number } =>
  !reserved || reserved >= cpu || runtime === "vm" ? { cpu } : { cpu: reserved, cpuLimit: cpu + MODAL_BURST_CPUS }

/**
 * The end of a sandbox's outbound routes. Held to a list: the listed domains as TLS on port 443,
 * never decrypted, the listed CIDRs on any port, and everything else blocked. Not held: anything.
 * The header rules, which go before these, are reached either way.
 */
export const outboundRoutes = (
  route: { tls: (p: { domains: string[] }) => OutboundRoute; ip: (p: { cidrs: string[] }) => OutboundRoute; any: () => OutboundRoute },
  outbound: { readonly only?: boolean; readonly allow: ReadonlyArray<string> } | undefined,
): OutboundRoute[] => {
  if (!outbound?.only) return [route.any()]
  const cidrs = outbound.allow.filter((entry) => entry.includes("/"))
  const domains = outbound.allow.filter((entry) => !entry.includes("/"))
  return [...(domains.length ? [route.tls({ domains })] : []), ...(cidrs.length ? [route.ip({ cidrs })] : []), route.any().block()]
}

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "runtime.vm", "secrets", "volumes", "mounts.s3", "tunnels", "connectTokens", "images", "egress.allowlist", "gpu",
])

const OVERWRITE_IF_EXISTS = 3 // ObjectCreationType.CREATE_OVERWRITE_IF_EXISTS
const decoder = new TextDecoder("utf-8", { fatal: false }) // tools can emit invalid UTF-8

type ModalSdk = typeof import("modal")
let modalSdkPromise: Promise<ModalSdk> | undefined
let modalSdk: ModalSdk | undefined
const loadModal = async (): Promise<ModalSdk> => {
  if (modalSdk) return modalSdk
  modalSdkPromise ??= import("modal")
  modalSdk = await modalSdkPromise
  return modalSdk
}

export const credentials = (profile: string) => {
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

const readStreamWithCallback = async (
  stream: ReadableStream<Uint8Array>,
  onStdout: (text: string) => void,
  stopOnLine?: string,
  onlyStream = false,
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
        if (!onlyStream) chunks.push(value)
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

/** How many instances' connections are kept at hand: the last ones used. */
const KEPT_INSTANCES = 200

/** How long Modal can hold a stopped instance's name (0.7 to 2.7 s, measured 2026-12-24). */
const NAME_HELD_MS = 15_000

/** gRPC's FAILED_PRECONDITION and NOT_FOUND: how Modal refuses a command for an instance that is
 * stopping or gone. Such a command never ran. */
const NEVER_RAN = new Set([9, 5])

/** gRPC's codes that are about the call and not about the instance asked after: CANCELLED, UNKNOWN,
 * DEADLINE_EXCEEDED, PERMISSION_DENIED, RESOURCE_EXHAUSTED ("too many requests"), INTERNAL,
 * UNAVAILABLE and UNAUTHENTICATED. */
const NO_ANSWER = new Set([1, 2, 4, 7, 8, 13, 14, 16])
/** Whether Modal's refusal says that it has no such instance running. */
const saysGone = (cause: unknown) => {
  if (modalSdk && (cause instanceof modalSdk.NotFoundError || cause instanceof modalSdk.InvalidError)) return true
  const code = (cause as { code?: unknown } | null)?.code
  return typeof code === "number" && !NO_ANSWER.has(code)
}

/** How many built images' ids are kept: a few profiles' last ones. */
const KEPT_IMAGES = 64

/**
 * The ids of images built in one Modal environment, on disk, by what they were built from: so that
 * a new process (every command, on a person's machine) needn't walk an image's layers again. Only
 * a shortcut: an id Modal no longer has is forgotten, and a file that can't be used is no file.
 */
export const keptImageIds = (place: string, directory = join(STATE_DIR, "modal")) => {
  const file = join(directory, `images-${createHash("sha256").update(place).digest("hex").slice(0, 12)}.json`)
  const hash = (key: string) => createHash("sha256").update(key).digest("hex").slice(0, 32)
  const read = (): Record<string, string> => {
    try {
      const found: unknown = JSON.parse(readFileSync(file, "utf8"))
      return found && typeof found === "object" && !Array.isArray(found) ? (found as Record<string, string>) : {}
    } catch {
      return {}
    }
  }
  const write = (ids: Record<string, string>) => {
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      const temporary = `${file}.${process.pid}.${randomBytes(3).toString("hex")}`
      writeFileSync(temporary, JSON.stringify(ids), { mode: 0o600 })
      renameSync(temporary, file)
    } catch {
      // Not kept: the next process asks Modal for every layer, as it would without this.
    }
  }
  return {
    get: (key: string): string | undefined => {
      const id = read()[hash(key)]
      return typeof id === "string" && id.startsWith("im-") ? id : undefined
    },
    keep: (key: string, id: string) => {
      const { [hash(key)]: _before, ...others } = read()
      write(Object.fromEntries([...Object.entries(others), [hash(key), id]].slice(-KEPT_IMAGES)))
    },
    forget: (key: string) => {
      const { [hash(key)]: gone, ...others } = read()
      if (gone !== undefined) write(others)
    },
    clear: () => write({}),
  }
}

export const modal = (options: ModalOptions): ProviderDefinition => {
  const reserved = options.cpuReserved
  if (reserved !== undefined && !(typeof reserved === "number" && Number.isFinite(reserved) && reserved >= 0)) {
    throw new Error(`cpu_reserved is how many of a sandbox's CPUs Modal keeps for it, like 1 or 0.5 (0: all of them), not ${JSON.stringify(reserved)}`)
  }
  const environment = options.environment ?? "dev"
  const appName = options.app ?? "sbx"
  const secret: SecretRef | undefined =
    options.secret ?? (options.awsSecret ? { from: awsSecrets({ ...(options.awsSecret.region ? { region: options.awsSecret.region } : {}), ...(options.awsSecret.profile ? { profile: options.awsSecret.profile } : {}) }), name: options.awsSecret.id } : undefined)
  if (!options.profile && !secret) throw new SbxError({ message: "modal: needs a profile in ~/.modal.toml, or a secret that holds the token" })
  const description = `Modal ${options.profile ?? options.workspace ?? secret!.name}/${environment}`
  const token = async () => {
    if (options.profile) return credentials(options.profile)
    const found = await secretFields(secret!, "the Modal token", ["token_id", "token_secret"])
    return { tokenId: found.token_id, tokenSecret: found.token_secret }
  }

  const layer = Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      // Made on first use: reading the token can mean asking the secret provider, which a command
      // that never talks to Modal (an ssh connection with a token it already has) shouldn't wait for.
      let made: Promise<ModalClient> | undefined
      const close = (client: Promise<ModalClient> | undefined) => void client?.then((c) => c.close(), () => {})
      const client = () => {
        if (made) return made
        const making: Promise<ModalClient> = Promise.all([token(), loadModal()]).then(([found, sdk]) => new sdk.ModalClient({ ...found, environment }))
        // A token that couldn't be read isn't kept: signing in and trying again must work.
        making.catch(() => made === making && (made = undefined))
        return (made = making)
      }
      yield* Effect.addFinalizer(() => Effect.sync(() => close(made)))
      let appPromise: ReturnType<ModalClient["apps"]["fromName"]> | undefined
      const secretCache = new Map<string, Promise<Readonly<Record<string, string>>>>()
      const secretRefCache = new Map<string, Promise<Awaited<ReturnType<ModalClient["secrets"]["fromName"]>>>>()
      const imageByIdCache = new Map<string, Promise<Image>>()
      const builtImageCache = new Map<string, Promise<Image>>()
      const keptImages = keptImageIds(`${options.profile ?? options.workspace ?? secret!.name}/${environment}`)
      const resetOnAuthError = (cause: unknown) => {
        if (secret && !options.profile && /UNAUTHENTICATED|invalid.*token|auth/i.test(message(cause))) {
          forgetSecret(secret)
          close(made)
          made = undefined
          appPromise = undefined
          instances.clear()
          secretCache.clear()
          secretRefCache.clear()
          imageByIdCache.clear()
          builtImageCache.clear()
        }
      }
      /**
       * The instances last used, by id. An instance's object has the connection to it, which costs
       * two requests and a TLS handshake to open (0.4 s from another part of the world): a control
       * plane runs many commands in one. `name` is what the engine called it, when made here.
       */
      const instances = new Map<string, { readonly sb: Sandbox; readonly name?: string }>()
      const remember = (sb: Sandbox, name?: string) => {
        const known = instances.get(sb.sandboxId)
        instances.delete(sb.sandboxId)
        const called = name ?? known?.name
        instances.set(sb.sandboxId, { sb, ...(called ? { name: called } : {}) })
        if (instances.size > KEPT_INSTANCES) instances.delete(instances.keys().next().value!)
      }
      /** Names whose instance was stopped here, and when: Modal frees such a name a moment later. */
      const stoppedNames = new Map<string, number>()
      const terminate = async (sb: Sandbox) => {
        await sb.terminate()
        const name = instances.get(sb.sandboxId)?.name
        instances.delete(sb.sandboxId)
        for (const [old, at] of stoppedNames) if (Date.now() - at > NAME_HELD_MS) stoppedNames.delete(old)
        if (name) stoppedNames.set(name, Date.now())
      }
      const attempt = <A>(what: string, f: () => Promise<A>) =>
        Effect.tryPromise({
          try: f,
          catch: (cause) => {
            resetOnAuthError(cause)
            return new SbxError({ message: `Modal ${what}: ${message(cause)}`, cause })
          },
        })

      const app = () => (appPromise ??= client().then((c) => c.apps.fromName(appName, { createIfMissing: true })))
      const withApp = async <A>(fn: (resolved: App) => Promise<A>): Promise<A> => fn(await app())
      const getSecretRef = (name: string) => {
        const cached = secretRefCache.get(name)
        if (cached) return cached
        const p = client().then((c) => c.secrets.fromName(name))
        p.catch(() => secretRefCache.get(name) === p && secretRefCache.delete(name))
        secretRefCache.set(name, p)
        return p
      }
      const getImageById = (id: string) => {
        const cached = imageByIdCache.get(id)
        if (cached) return cached
        const p = client().then((c) => c.images.fromId(id))
        p.catch(() => imageByIdCache.get(id) === p && imageByIdCache.delete(id))
        imageByIdCache.set(id, p)
        return p
      }

      /** The image a spec describes: from a registry, or from an image of this environment's own
       * (one built here, or a snapshot), with the steps on top. Modal builds each layer once. */
      const build = (spec: ImageSpec): Promise<Image> => {
        const steps = orderedSteps(spec)
        if (spec.prebuilt && steps.length === 0) return getImageById(spec.prebuilt)
        const key = JSON.stringify({
          prebuilt: spec.prebuilt ?? null,
          base: spec.base,
          steps: steps.map((step) => [step.id, step.commands]),
        })
        const cached = builtImageCache.get(key)
        if (cached) return cached
        const work = (async () => {
          const modal = await client()
          // Asking Modal for an image it has built is a request per layer, one after another. The
          // id of the last one is enough, for as long as Modal still has it.
          const kept = keptImages.get(key)
          if (kept) {
            try {
              return await modal.images.fromId(kept)
            } catch {
              keptImages.forget(key)
            }
          }
          let image = spec.prebuilt ? await getImageById(spec.prebuilt) : modal.images.fromRegistry(spec.base)
          for (const step of steps) image = image.dockerfileCommands([...step.commands])
          const built = await withApp((resolved) => image.build(resolved))
          keptImages.keep(key, built.imageId)
          return built
        })()
        work.catch(() => builtImageCache.get(key) === work && builtImageCache.delete(key))
        builtImageCache.set(key, work)
        return work
      }

      type SidecarOutcome = { readonly ok: true } | { readonly ok: false; readonly cause: unknown }

      type ExecIn = { readonly timeoutSeconds?: number; readonly stdin?: string | Uint8Array; readonly env?: Readonly<Record<string, string>>; readonly user?: string; readonly onStdout?: (text: string) => void; readonly onlyStream?: boolean; readonly stopOnLine?: string; readonly onStarted?: () => void }
      const execIn = async (sb: Sandbox, command: string, opts?: ExecIn): Promise<ExecResult> => {
        const env = validateExecEnv(opts?.env)
        const user = validateExecUser(opts?.user)
        const argv = user ? wrapExecArgv(["bash", "-c", command], { user, ...(env ? { env } : {}) }) : ["bash", "-c", command]
        const p = await sb.exec(argv, {
          mode: "binary",
          timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000,
          ...(!user && env ? { env } : {}),
        })
        opts?.onStarted?.()
        if (opts?.onStdout) {
          const writePromise =
            opts.stdin !== undefined
              ? (async () => {
                  await p.stdin.writeBytes(stdinToBytes(opts.stdin!))
                  await p.stdin.close()
                })().catch(() => {})
              : Promise.resolve()
          const errPromise = p.stderr.readBytes().catch(() => new Uint8Array())
          const { bytes: outBytes, stopped } = await readStreamWithCallback(p.stdout, opts.onStdout, opts.stopOnLine, opts.onlyStream)
          if (stopped) {
            await writePromise
            return { code: 0, stdout: decoder.decode(outBytes), stderr: "" }
          }
          const [err, code] = await Promise.all([errPromise, p.wait(), writePromise]).then(([e, c]) => [e, c] as const)
          return { code, stdout: decoder.decode(outBytes), stderr: decoder.decode(err) }
        }
        if (opts?.stdin !== undefined) {
          await p.stdin.writeBytes(stdinToBytes(opts.stdin))
          await p.stdin.close()
        }
        const [out, err] = await Promise.all([p.stdout.readBytes(), p.stderr.readBytes()])
        const code = await p.wait()
        return { code, stdout: decoder.decode(out), stderr: decoder.decode(err) }
      }

      const wrap = (sb: Sandbox, sidecarsPromise?: Promise<SidecarOutcome>): ProviderInstance => ({
        id: sb.sandboxId,
        exec: (command, opts) =>
          attempt("exec", () => execIn(sb, command, opts)),
        openFileWrite: (filePath, opts) =>
          attempt("openFileWrite", async () => {
            const user = validateExecUser(opts?.user)
            if (opts?.mode !== undefined && !/^[0-7]{3,4}$/.test(opts.mode)) {
              throw new Error(`invalid file mode ${JSON.stringify(opts.mode)}`)
            }
            const mkdir = opts?.mkdir ?? true
            const tmp = `${filePath}.sbx-tmp-${randomBytes(6).toString("hex")}`
            const dirStep = mkdir ? `mkdir -p "$(dirname "$p")" && ` : ""
            const chmodStep = opts?.mode ? ` && chmod ${opts.mode} "$t"` : ""
            const script = `p=${sq(filePath)}; t=${sq(tmp)}; ${dirStep}cat > "$t"${chmodStep}`
            const argv = user ? wrapExecArgv(["bash", "-c", script], { user }) : ["bash", "-c", script]
            const p = await sb.exec(argv, { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 600) * 1000 })
            let size = 0
            let closed = false
            return {
              write: async (chunk: Uint8Array) => {
                if (closed) throw new Error("file write stream is closed")
                size += chunk.byteLength
                await p.stdin.writeBytes(chunk)
              },
              close: async () => {
                if (closed) return { size }
                closed = true
                await p.stdin.close()
                const [err, code] = await Promise.all([p.stderr.readBytes().catch(() => new Uint8Array()), p.wait()])
                if (code !== 0) {
                  await execIn(sb, `rm -f ${sq(tmp)}`, { ...(user ? { user } : {}) }).catch(() => {})
                  throw new Error(`writing ${filePath}: ${decoder.decode(err).trim() || `exit ${code}`}`)
                }
                const mv = await execIn(sb, `mv -f ${sq(tmp)} ${sq(filePath)}`, { ...(user ? { user } : {}) })
                if (mv.code !== 0) {
                  await execIn(sb, `rm -f ${sq(tmp)}`, { ...(user ? { user } : {}) }).catch(() => {})
                  throw new Error(`committing ${filePath}: ${(mv.stderr || mv.stdout).trim() || `exit ${mv.code}`}`)
                }
                return { size }
              },
              abort: async () => {
                if (closed) return
                closed = true
                try { await p.stdin.close() } catch {}
                await p.wait().catch(() => {})
                await execIn(sb, `rm -f ${sq(tmp)}`, { ...(user ? { user } : {}) }).catch(() => {})
              },
            }
          }),
        readFileStream: (filePath, opts) =>
          attempt("readFileStream", async () => {
            const user = validateExecUser(opts?.user)
            const script = `p=${sq(filePath)}; if [ -d "$p" ]; then exit 67; fi; if [ ! -e "$p" ]; then exit 66; fi; cat "$p"`
            const argv = user ? wrapExecArgv(["bash", "-c", script], { user }) : ["bash", "-c", script]
            const p = await sb.exec(argv, { mode: "binary", timeoutMs: (opts?.timeoutSeconds ?? 600) * 1000 })
            const reader = (p.stdout as unknown as ReadableStream<Uint8Array>).getReader()
            return new ReadableStream<Uint8Array>({
              async pull(controller) {
                const { value, done } = await reader.read()
                if (value && value.byteLength > 0) controller.enqueue(value instanceof Uint8Array ? value : new Uint8Array(value))
                if (done) {
                  reader.releaseLock()
                  const [err, code] = await Promise.all([p.stderr.readBytes().catch(() => new Uint8Array()), p.wait()])
                  if (code === 66) controller.error(new SbxError({ message: `no such file: ${filePath}` }))
                  else if (code === 67) controller.error(new SbxError({ message: `path is a directory: ${filePath}` }))
                  else if (code !== 0) controller.error(new SbxError({ message: `reading ${filePath}: ${decoder.decode(err).trim() || `exit ${code}`}` }))
                  else controller.close()
                }
              },
              cancel() {
                void reader.cancel().catch(() => {})
              },
            })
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
                  await terminate(sb).catch(() => {})
                  throw outcome.cause
                }
              }),
            }
          : {}),
        snapshot: attempt("snapshot", async () => (await sb.snapshotFilesystem({ timeoutMs: 600_000, ttlMs: null })).imageId),
        // No waiting for Modal to finish stopping it (about 30 s for a VM): a wake that comes
        // before the name is free again is retried by the engine.
        terminate: attempt("terminate", () => terminate(sb)),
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

      const MODAL_PREPARED_TAG = Symbol("modal-prepared")
      interface ModalPrepared {
        readonly tag: typeof MODAL_PREPARED_TAG
        readonly name: string
        readonly cpu: number
        readonly memoryMiB: number
        readonly appResolved: Awaited<ReturnType<ModalClient["apps"]["fromName"]>>
        readonly routes: OutboundRoute[]
        readonly sidecarPreps: ReadonlyArray<{
          readonly side: PrepareRequest["spec"]["sidecars"][number]
          readonly image: Image
          readonly secrets: Awaited<ReturnType<ModalClient["secrets"]["fromName"]>>[]
        }>
      }

      const prepareResources = async (spec: PrepareRequest["spec"], announceBuild: (message: string) => void) => {
        const { OutboundRoute } = await loadModal()
        const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
        try {
          const [appResolved, routes, sidecarPreps] = await Promise.all([
            app(),
            Promise.all(
              spec.egress.map(async (rule) =>
                OutboundRoute.https({
                  domains: [rule.domain],
                  headerReplacements: [{ headers: { ...rule.headers }, ...(rule.secret ? { secret: await getSecretRef(rule.secret) } : {}) }],
                }),
              ),
            ),
            Promise.all(
              spec.sidecars.map(async (side) => ({
                side,
                image: await build(side.image),
                secrets: await Promise.all((side.secrets ?? []).map((s) => getSecretRef(s))),
              })),
            ),
          ])
          return { appResolved, routes, sidecarPreps }
        } finally {
          clearTimeout(slow)
        }
      }

      return {
        name: "modal",
        description,
        app: appName,
        capabilities: CAPABILITIES,
        supportsStdinBoot: true,
        check: attempt("credentials", async () => void (await (await client()).cpClient.tokenInfoGet({}))),

        // A Modal image, built or snapshotted, starts any number of Sandboxes and stays as it was.
        buildImage: (spec, { announceBuild }) =>
          attempt("build image", async () => {
            const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
            try {
              return (await build(spec)).imageId
            } finally {
              clearTimeout(slow)
            }
          }),

        prepare: (request: PrepareRequest, { announceBuild }) =>
          Effect.tryPromise({
            try: async (): Promise<PreparedInstance> => {
              const prepped = await prepareResources(request.spec, announceBuild)
              const token: ModalPrepared = {
                tag: MODAL_PREPARED_TAG,
                name: request.name,
                cpu: request.cpu,
                memoryMiB: request.memoryMiB,
                ...prepped,
              }
              return { token, release: Effect.void }
            },
            catch: (cause) => {
              resetOnAuthError(cause)
              return cause instanceof SbxError ? cause : new SbxError({ message: `Modal prepare: ${message(cause)}`, cause })
            },
          }),

        create: (request, { announceBuild }) =>
          Effect.tryPromise({
            try: async () => {
              const { spec } = request
              if (request.gpu && spec.runtime === "vm") {
                throw new SbxError({ message: `Modal does not support GPUs (${request.gpu}) with runtime = "vm"; remove runtime = "vm" or omit --gpu` })
              }
              if (request.gpu && spec.s3Mounts?.length) {
                throw new SbxError({
                  message: `Modal does not support S3 cloudBucketMounts on GPU sandboxes (${request.gpu}); use a Modal Volume (Mount.from_volume) or omit --gpu`,
                })
              }
              const { OutboundPolicy, OutboundRoute } = await loadModal()
              const tok = request.prepared?.token as Partial<ModalPrepared> | undefined
              const matchingPrepared =
                tok && tok.tag === MODAL_PREPARED_TAG && tok.name === request.name && tok.cpu === request.cpu && tok.memoryMiB === request.memoryMiB
                  ? (tok as ModalPrepared)
                  : null
              const resolveImage = async () => {
                const slow = setTimeout(() => announceBuild("building the image (the first build takes several minutes)"), 5000)
                try {
                  return "snapshot" in request.image
                    ? await getImageById(request.image.snapshot)
                    : await build(request.image.spec)
                } finally {
                  clearTimeout(slow)
                }
              }
              const [initialImage, { routes, sidecarPreps }] = matchingPrepared
                ? [await resolveImage(), matchingPrepared]
                : await Promise.all([resolveImage(), prepareResources(spec, announceBuild)])
              const modalClient = await client()
              const volumesMap: Record<string, Awaited<ReturnType<ModalClient["volumes"]["fromName"]>>> = {}
              for (const v of spec.volumes ?? []) {
                if (v.subPath) {
                  throw new SbxError({ message: `Modal does not support volume subPath mounting (${v.subPath} of ${v.name})` })
                }
                const vol = await modalClient.volumes.fromName(v.name, { createIfMissing: !v.readOnly })
                volumesMap[v.mountPath] = v.readOnly ? vol.withMountOptions({ readOnly: true }) : vol
              }
              const cloudBucketMountsMap: Record<string, ReturnType<ModalClient["cloudBucketMounts"]["create"]>> = {}
              for (const m of spec.s3Mounts ?? []) {
                const keyPrefix = m.key ?? (m.prefix ? `${m.prefix.replace(/\/+$/, "")}/` : undefined)
                cloudBucketMountsMap[m.mountPath] = modalClient.cloudBucketMounts.create(m.bucket, {
                  readOnly: m.readOnly,
                  ...(keyPrefix ? { keyPrefix } : {}),
                  ...(m.secret ? { secret: await getSecretRef(m.secret) } : {}),
                })
              }
              // On a VM a sidecar's memory comes out of a reserve declared up front, itself part of
              // the sandbox's memory.
              const reserve = spec.runtime === "vm" ? spec.sidecars.reduce((n, s) => n + s.memoryMiB, 0) : 0
              // Waking right after a sleep: the instance that was stopped here still holds the name.
              // Another one that starts with it (identity policies go by `sbx-*`) saves the wait.
              // Any other holder of the name is a sandbox that runs, and is refused as ever.
              const held = Date.now() - (stoppedNames.get(request.name) ?? 0) < NAME_HELD_MS
              const createOptions = {
                command: [...request.command],
                name: held ? `${request.name}-${randomBytes(3).toString("hex")}` : request.name,
                env: { ...spec.env },
                ...modalCpu(request.cpu, options.cpuReserved, spec.runtime),
                memoryMiB: request.memoryMiB,
                ...(request.gpu ? { gpu: request.gpu } : {}),
                timeoutMs: request.timeoutSeconds * 1000,
                ...(request.region ? { regions: [request.region] } : {}),
                ...(spec.runtime ? { runtime: spec.runtime } : {}),
                ...(routes.length || spec.outbound
                  ? {
                      outboundPolicy: new OutboundPolicy({
                        // Only header rules are decrypted; a list of destinations alone decrypts nothing.
                        allowTlsDecryption: routes.length > 0,
                        routes: [...routes, ...outboundRoutes(OutboundRoute, spec.outbound)],
                      }),
                    }
                  : {}),
                ...(spec.ports?.length ? { encryptedPorts: [...spec.ports] } : {}),
                ...(spec.inboundCidrs?.length ? { inboundCidrAllowlist: [...spec.inboundCidrs] } : {}),
                ...(Object.keys(volumesMap).length ? { volumes: volumesMap } : {}),
                ...(Object.keys(cloudBucketMountsMap).length ? { cloudBucketMounts: cloudBucketMountsMap } : {}),
                // Snapshot the filesystem whenever the instance exits, which is what lets a
                // sandbox put itself to sleep (see `exitSnapshot`).
                experimentalOptions: { enable_exit_snapshot: !request.noSnapshot, ...(reserve ? { vm_sidecar_memory_reserve_mib: String(reserve) } : {}) },
              }
              const createSandbox = async (img: Image) =>
                withApp(async (resolved) => (await client()).sandboxes.create(resolved, img, createOptions))
              let sb: Sandbox
              try {
                sb = await createSandbox(initialImage)
              } catch (cause) {
                const { NotFoundError } = await loadModal()
                if (!(cause instanceof NotFoundError)) throw cause
                if ("snapshot" in request.image) imageByIdCache.delete(request.image.snapshot)
                else {
                  if (request.image.spec.prebuilt) imageByIdCache.delete(request.image.spec.prebuilt)
                  keptImages.clear()
                  builtImageCache.clear()
                }
                sb = await createSandbox(await resolveImage())
              }
              remember(sb, request.name)
              stoppedNames.delete(request.name)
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
              return modalSdk && cause instanceof modalSdk.AlreadyExistsError ? new NameInUse({ name: request.name }) : new SbxError({ message: `Modal create: ${message(cause)}`, cause })
            },
          }),

        find: (id) =>
          Effect.tryPromise({
            try: async () => {
              const sb = instances.get(id)?.sb ?? (await (await client()).sandboxes.fromId(id))
              if ((await sb.poll()) !== null) {
                instances.delete(id)
                return null
              }
              remember(sb)
              return wrap(sb)
            },
            catch: (cause) => (resetOnAuthError(cause), cause),
          }).pipe(
            Effect.catch((cause) => (saysGone(cause) ? Effect.succeed(null) : Effect.fail(new SbxError({ message: `Modal find: ${message(cause)}`, cause })))),
          ),

        // On an instance whose connection is open: whether it still runs is what the command says.
        directExec: (id, command, opts) =>
          attempt("exec", async () => {
            const sb = instances.get(id)?.sb
            if (!sb) return null
            let started = false
            const onStarted = () => {
              started = true
              opts?.onStarted?.()
            }
            try {
              return await execIn(sb, command, { ...opts, onStarted })
            } catch (cause) {
              const code = (cause as { code?: unknown } | null)?.code
              // The same refusal once it runs is about reading what it said: it did run.
              if (started || typeof code !== "number" || !NEVER_RAN.has(code)) {
                onStarted()
                throw cause
              }
              instances.delete(id)
              return null
            }
          }),

        connectTokenById: (id, port, metadata) =>
          attempt("connect token", async () => {
            const { NotFoundError } = await loadModal()
            try {
              const sb = await (await client()).sandboxes.fromId(id)
              const made = await sb.createConnectToken({ port, ...(metadata !== undefined ? { userMetadata: metadata } : {}) })
              return { url: made.url, token: made.token }
            } catch (cause) {
              if (cause instanceof NotFoundError) return null
              throw cause
            }
          }),

        deleteSnapshot: (id) =>
          attempt("delete snapshot", async () => {
            imageByIdCache.delete(id)
            builtImageCache.clear()
            await (await client()).images.delete(id)
          }),

        exitSnapshot: (id, { waitSeconds }) =>
          attempt("exit snapshot", async (): Promise<ExitSnapshot> => {
            const { InvalidError, NotFoundError, SnapshotCreationError } = await loadModal()
            let image: Image
            try {
              image = await (await (await client()).sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: waitSeconds * 1000 })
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
            const { InvalidError, NotFoundError, SnapshotCreationError } = await loadModal()
            let image: Image
            try {
              image = await (await (await client()).sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: 0 })
            } catch (cause) {
              if (cause instanceof NotFoundError || cause instanceof InvalidError || cause instanceof SnapshotCreationError) return // there is none
              throw cause
            }
            await (await client()).images.delete(image.imageId)
          }),

        hasSecret: (name) =>
          Effect.tryPromise({
            try: async () => {
              await loadModal()
              await getSecretRef(name)
              return true
            },
            catch: (cause) => (resetOnAuthError(cause), cause),
          }).pipe(
            Effect.catch((cause) =>
              modalSdk && cause instanceof modalSdk.NotFoundError ? Effect.succeed(false) : Effect.fail(new SbxError({ message: `Modal secret ${name}: ${message(cause)}`, cause })),
            ),
          ),

        // The SDK has no public call to create a named secret; this is the RPC its own
        // `secrets.fromObject` uses, with a name and overwrite.
        putSecret: (name, values) =>
          attempt(`secret ${name}`, async () => {
            secretCache.delete(name)
            secretRefCache.delete(name)
            await (await client()).cpClient.secretGetOrCreate({
              deploymentName: name, environmentName: environment, objectCreationType: OVERWRITE_IF_EXISTS,
              envDict: { ...values }, appId: "", requiredKeys: [],
            })
            secretCache.set(name, Promise.resolve({ ...values }))
          }),

        deleteSecret: (name) =>
          Effect.tryPromise({
            try: async () => {
              secretCache.delete(name)
              secretRefCache.delete(name)
              await loadModal()
              await (await client()).secrets.delete(name, { environment })
              return true
            },
            catch: (cause) => (resetOnAuthError(cause), cause),
          }).pipe(
            Effect.catch((cause) =>
              modalSdk && cause instanceof modalSdk.NotFoundError ? Effect.succeed(false) : Effect.fail(new SbxError({ message: `removing Modal secret ${name}: ${message(cause)}`, cause })),
            ),
          ),

        // Every secret of the environment, by name (`sbx secret migrate` moves sbx's own into the store).
        listSecrets: attempt("listing secrets", async () => {
          const found = await (await client()).cpClient.secretList({ environmentName: environment, pagination: undefined })
          return found.items.map((item) => item.label).filter(Boolean).sort()
        }),

        // Secrets can't be read through the API: start two small Modal Sandboxes in parallel and
        // diff the variables the secret adds, caching the result for the process's lifetime.
        readSecret: (name) =>
          attempt(`reading secret ${name}`, async () => {
            const cached = secretCache.get(name)
            if (cached) return cached
            const work = (async () => {
              const [c, resolvedApp] = await Promise.all([client(), app()])
              const image = c.images.fromRegistry("debian:trixie-slim")
              const secretRef = await c.secrets.fromName(name)
              // NUL-separated, so values with newlines (a PEM key) come back whole.
              const [base, withSecret] = await Promise.all([
                c.sandboxes.create(resolvedApp, image, { command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000 }),
                c.sandboxes.create(resolvedApp, image, { command: ["env", "-0"], cpu: 0.25, memoryMiB: 256, timeoutMs: 120_000, secrets: [secretRef] }),
              ])
              const read = async (sb: Sandbox) => {
                const out = await sb.stdout.readText()
                await sb.wait()
                return new Map(out.split("\0").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)] as const))
              }
              const [plain, secret] = await Promise.all([read(base), read(withSecret)])
              return Object.fromEntries([...secret].filter(([k, v]) => plain.get(k) !== v && !k.startsWith("MODAL_")))
            })().catch((cause) => {
              if (secretCache.get(name) === work) secretCache.delete(name)
              throw cause
            })
            secretCache.set(name, work)
            return work
          }),

        identity: (sidecar) =>
          attempt("token info", async () => {
            const info = await (await client()).cpClient.tokenInfoGet({})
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
  return { kind: "provider", name: "modal", description, credentials: options.profile ? `profile ${options.profile} in ~/.modal.toml` : describeSecret(secret!), layer }
}
