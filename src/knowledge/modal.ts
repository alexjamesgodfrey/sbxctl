/**
 * A knowledge store that is a Modal Volume (v2): the layout as files in the volume, reached
 * through Modal's control-plane API with the profile's Modal credentials (a profile in
 * ~/.modal.toml or a secret of the profile's secret provider).
 *
 * The volume is created on first use as a Volume v2 when it does not exist yet. Reads are kept
 * in a local copy on this machine keyed by each file's remote mtime and size, so listing and
 * searching many sessions only downloads what changed. Writes upload blocks to the volume and
 * update the local copy.
 */
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import type { ModalClient } from "modal"
import { STATE_DIR } from "../core/host.ts"
import { part, type KnowledgeStore } from "../core/knowledge.ts"
import { forgetSecret, secretFields, type SecretRef } from "../core/secrets.ts"
import { credentials } from "../providers/modal/index.ts"
import { localStore } from "./local.ts"

export interface ModalVolumeStoreOptions {
  /** The Modal Volume's name. Created as a Volume v2 on first use when missing. Default "sbx-knowledge". */
  readonly volume?: string
  /** A profile in ~/.modal.toml. */
  readonly profile?: string
  /** Or: a secret of a secret provider, with the fields `token_id` and `token_secret`. */
  readonly secret?: SecretRef
  /** Or: a function that returns the Modal token directly. */
  readonly token?: () => Promise<{ readonly tokenId: string; readonly tokenSecret: string }>
  /** Modal environment. Default "dev". */
  readonly environment?: string
  /** For people: the Modal workspace, when the credentials don't say (a secret). */
  readonly workspace?: string
}

/** The subset of Modal's control-plane client used for Volume v2 operations. */
export interface ModalVolumeClient {
  readonly volumeGetOrCreate: ModalClient["cpClient"]["volumeGetOrCreate"]
  readonly volumeListFiles2: ModalClient["cpClient"]["volumeListFiles2"]
  readonly volumeGetFile2: ModalClient["cpClient"]["volumeGetFile2"]
  readonly volumePutFiles2: ModalClient["cpClient"]["volumePutFiles2"]
}

/** Stand-ins for Modal's control plane and HTTP block transfer (tests). */
export interface ModalVolumeStoreOverrides {
  readonly cpClient?: ModalVolumeClient
  readonly fetch?: typeof fetch
  readonly dir?: string
  /** Block size in bytes (tests). Default 8 MiB, Modal Volume v2's block size. */
  readonly blockSize?: number
}

const DEFAULT_VOLUME = "sbx-knowledge"
const BLOCK_SIZE = 8 * 1024 * 1024
const OBJECT_CREATION_TYPE_CREATE_IF_MISSING = 1
const VOLUME_FS_VERSION_V1 = 1
const VOLUME_FS_VERSION_V2 = 2
const FILE_TYPE_FILE = 1
const GRPC_NOT_FOUND = 5
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: false })

let modalSdk: typeof import("modal") | undefined
const loadModal = async () => (modalSdk ??= await import("modal"))

const message = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)
const isNotFound = (cause: unknown) =>
  (modalSdk !== undefined && cause instanceof modalSdk.NotFoundError) ||
  (cause instanceof Error && cause.name === "NotFoundError") ||
  (typeof cause === "object" && cause !== null && "code" in cause && (cause as { code?: unknown }).code === GRPC_NOT_FOUND)

const checkKey = (key: string) => {
  if (!key || key.startsWith("/") || key.split("/").some((name) => name === "" || name === "." || name === "..")) {
    throw new Error(`not a key: ${JSON.stringify(key)}`)
  }
  return key
}

const prefixDir = (prefix: string) => {
  if (!prefix) return "/"
  if (prefix.startsWith("/") || prefix.split("/").some((name) => name === "." || name === "..")) {
    throw new Error(`not a key: ${JSON.stringify(prefix)}`)
  }
  const dir = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix.includes("/") ? prefix.slice(0, prefix.lastIndexOf("/")) : ""
  return dir ? checkKey(dir) : "/"
}

const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  if (parts.length === 0) return new Uint8Array(0)
  if (parts.length === 1) return parts[0]!
  const total = parts.reduce((n, p) => n + p.byteLength, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.byteLength
  }
  return out
}

interface FileMeta {
  readonly mtime: number
  readonly size: number
}

export const modalVolumeStore = (options: ModalVolumeStoreOptions, overrides: ModalVolumeStoreOverrides = {}): KnowledgeStore => {
  const volume = (options.volume === undefined ? DEFAULT_VOLUME : options.volume).trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(volume)) {
    throw new Error(`volume is the name of a Modal Volume, not ${JSON.stringify(options.volume)}`)
  }
  if (!overrides.cpClient && !options.profile && !options.secret && !options.token) {
    throw new Error("modal volume store: needs a profile in ~/.modal.toml, a secret, or a token")
  }
  const environment = options.environment || "dev"
  const blockSize = overrides.blockSize ?? BLOCK_SIZE
  const fetchFn = overrides.fetch ?? globalThis.fetch
  const where = options.profile ?? options.workspace
  const description = `Modal volume ${volume} (${where ? `${where}/` : ""}${environment})`
  const dir = overrides.dir ?? join(STATE_DIR, "knowledge-modal", part(environment), volume)
  const copy = localStore({ path: dir })
  const metaPath = join(dir, ".meta.json")

  let metaCache: Record<string, FileMeta> | undefined
  const loadMeta = (): Record<string, FileMeta> => {
    if (metaCache) return metaCache
    try {
      if (existsSync(metaPath)) {
        const parsed = JSON.parse(readFileSync(metaPath, "utf8"))
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return (metaCache = parsed as Record<string, FileMeta>)
      }
    } catch {
      // Corrupt or unreadable cache metadata: start fresh.
    }
    return (metaCache = {})
  }
  const saveMeta = () => {
    if (!metaCache) return
    mkdirSync(dirname(metaPath), { recursive: true, mode: 0o700 })
    const tmp = `${metaPath}.sbx-tmp`
    writeFileSync(tmp, JSON.stringify(metaCache), { mode: 0o600 })
    renameSync(tmp, metaPath)
  }

  let madeClient: Promise<ModalClient> | undefined
  let volumeIdPromise: Promise<string> | undefined
  const closeClient = (client: Promise<ModalClient> | undefined) => void client?.then((c) => c.close(), () => {})
  const resolveToken = async () => {
    if (options.token) return options.token()
    if (options.profile) return credentials(options.profile)
    const found = await secretFields(options.secret!, "the Modal token", ["token_id", "token_secret"])
    return { tokenId: found.token_id!, tokenSecret: found.token_secret! }
  }
  const cp = async (): Promise<ModalVolumeClient> => {
    if (overrides.cpClient) return overrides.cpClient
    if (!madeClient) {
      const making = Promise.all([resolveToken(), loadModal()]).then(([found, sdk]) => new sdk.ModalClient({ ...found, environment }))
      making.catch(() => madeClient === making && (madeClient = undefined))
      madeClient = making
    }
    return (await madeClient).cpClient
  }
  const resetOnAuthError = (cause: unknown) => {
    if (options.secret && !options.profile && /UNAUTHENTICATED|invalid.*token|auth/i.test(message(cause))) {
      forgetSecret(options.secret)
      closeClient(madeClient)
      madeClient = undefined
      volumeIdPromise = undefined
    }
  }
  const volumeId = (): Promise<string> => {
    if (volumeIdPromise) return volumeIdPromise
    const opening = (async () => {
      const client = await cp()
      const resp = await client.volumeGetOrCreate({
        deploymentName: volume,
        environmentName: environment,
        objectCreationType: OBJECT_CREATION_TYPE_CREATE_IF_MISSING,
        appId: "",
        version: VOLUME_FS_VERSION_V2,
      })
      const actualVersion = resp.metadata?.version || resp.version
      if (actualVersion === VOLUME_FS_VERSION_V1) {
        throw new Error(`Modal volume "${volume}" is a v1 volume; the Modal knowledge store requires a v2 volume (use another name, or create one with \`modal volume create --version=2 ${volume}\`)`)
      }
      return resp.volumeId
    })()
    opening.catch(() => volumeIdPromise === opening && (volumeIdPromise = undefined))
    return (volumeIdPromise = opening)
  }
  const attempt = async <A>(what: string, fn: () => Promise<A>): Promise<A> => {
    try {
      return await fn()
    } catch (cause) {
      resetOnAuthError(cause)
      const why = message(cause)
      if (why.startsWith(`Modal volume "${volume}"`)) throw new Error(why)
      throw new Error(`could not ${what} ${description}: ${why}`)
    }
  }

  /** Remote file metadata seen in `list()` during this process, for local-cache validation. */
  const seen = new Map<string, FileMeta>()
  /** Files written via `put()` since the last `list()`, so immediate reads need no round-trip. */
  const written = new Map<string, string>()

  return {
    kind: "knowledge",
    name: "modal",
    description,

    list: async (prefix) => {
      const dirPath = prefixDir(prefix)
      return attempt("read", async () => {
        const client = await cp()
        const id = await volumeId()
        written.clear()
        const keys: string[] = []
        try {
          for await (const page of client.volumeListFiles2({ volumeId: id, path: dirPath, recursive: true })) {
            for (const entry of page.entries) {
              if (entry.type !== FILE_TYPE_FILE) continue
              const key = entry.path.replace(/^\/+/, "")
              seen.set(key, { mtime: entry.mtime, size: entry.size })
              if (key.startsWith(prefix)) keys.push(key)
            }
          }
        } catch (cause) {
          if (isNotFound(cause)) return []
          throw cause
        }
        return keys
      })
    },

    get: async (key) => {
      checkKey(key)
      if (written.has(key)) return written.get(key)!
      const remote = seen.get(key)
      if (remote) {
        const cached = loadMeta()[key]
        if (cached && cached.mtime === remote.mtime && cached.size === remote.size) {
          const hit = await copy.get(key)
          if (hit !== null) return hit
        }
      }
      return attempt("read", async () => {
        const client = await cp()
        const id = await volumeId()
        let resp
        try {
          resp = await client.volumeGetFile2({ volumeId: id, path: key, start: 0, len: 0, clientPadsBlocks: false })
        } catch (cause) {
          if (isNotFound(cause)) return null
          throw cause
        }
        let body = ""
        if (resp.size > 0 && resp.getUrls.length > 0) {
          const parts = await Promise.all(
            resp.getUrls.map(async (url) => {
              const res = await fetchFn(url)
              if (!res.ok) throw new Error(`block download failed (HTTP ${res.status})`)
              return new Uint8Array(await res.arrayBuffer())
            }),
          )
          body = decoder.decode(concat(parts))
        }
        await copy.put(key, body)
        if (remote) {
          loadMeta()[key] = remote
          saveMeta()
        }
        return body
      })
    },

    put: async (key, body) => {
      checkKey(key)
      await attempt("write to", async () => {
        const client = await cp()
        const id = await volumeId()
        const bytes = encoder.encode(body)
        const blocks: Array<{ readonly data: Uint8Array; readonly sha256: Uint8Array; putResponse?: Uint8Array }> = []
        for (let offset = 0; offset < bytes.byteLength; offset += blockSize) {
          const data = bytes.subarray(offset, Math.min(offset + blockSize, bytes.byteLength))
          const sha256 = new Uint8Array(createHash("sha256").update(data).digest())
          blocks.push({ data, sha256 })
        }
        let remaining = 1
        for (let tries = 0; tries < 3; tries++) {
          const resp = await client.volumePutFiles2({
            volumeId: id,
            disallowOverwriteExistingFiles: false,
            files: [
              {
                path: key,
                size: bytes.byteLength,
                blocks: blocks.map((b) => ({
                  contentsSha256: b.sha256,
                  ...(b.putResponse ? { putResponse: b.putResponse } : {}),
                })),
                mode: 0o644,
              },
            ],
          })
          remaining = resp.missingBlocks.length
          if (remaining === 0) break
          await Promise.all(
            resp.missingBlocks.map(async (missing) => {
              const block = blocks[missing.blockIndex]
              if (!block) throw new Error(`Modal requested unknown block ${missing.blockIndex} for ${key}`)
              const res = await fetchFn(missing.putUrl, {
                method: "PUT",
                body: Buffer.from(block.data.buffer, block.data.byteOffset, block.data.byteLength),
                headers: { "Content-Type": "application/octet-stream" },
              })
              if (!res.ok) throw new Error(`block upload failed (HTTP ${res.status})`)
              block.putResponse = new Uint8Array(await res.arrayBuffer())
            }),
          )
        }
        if (remaining > 0) throw new Error(`Modal still reported ${remaining} missing block(s) after upload`)
      })
      await copy.put(key, body)
      seen.delete(key)
      const meta = loadMeta()
      if (key in meta) {
        delete meta[key]
        saveMeta()
      }
      written.set(key, body)
    },
  }
}

/** Upload raw binary files directly to a Modal Volume v2 without UTF-8 encoding/decoding. */
export const modalVolumePutBytes = async (
  options: ModalVolumeStoreOptions,
  files: ReadonlyArray<{ readonly key: string; readonly bytes: Uint8Array }>,
  overrides: ModalVolumeStoreOverrides = {},
): Promise<void> => {
  const volume = (options.volume === undefined ? DEFAULT_VOLUME : options.volume).trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(volume)) {
    throw new Error(`volume is the name of a Modal Volume, not ${JSON.stringify(options.volume)}`)
  }
  const envTokenId = process.env.MODAL_TOKEN_ID?.trim()
  const envTokenSecret = process.env.MODAL_TOKEN_SECRET?.trim()
  const hasEnvToken = Boolean(envTokenId && envTokenSecret)
  if (!overrides.cpClient && !options.profile && !options.secret && !options.token && !hasEnvToken) {
    throw new Error("modal-volume:// upload requires Modal credentials (~/.modal.toml profile, secret, MODAL_TOKEN_ID/MODAL_TOKEN_SECRET, or token)")
  }
  const environment = options.environment || "dev"
  const blockSize = overrides.blockSize ?? BLOCK_SIZE
  const fetchFn = overrides.fetch ?? globalThis.fetch
  const resolveToken = async () => {
    if (options.token) return options.token()
    if (options.profile) return credentials(options.profile)
    if (options.secret) {
      const found = await secretFields(options.secret, "the Modal token", ["token_id", "token_secret"])
      return { tokenId: found.token_id!, tokenSecret: found.token_secret! }
    }
    return { tokenId: envTokenId!, tokenSecret: envTokenSecret! }
  }
  let madeClient: ModalClient | undefined
  try {
    const client: ModalVolumeClient = overrides.cpClient
      ? overrides.cpClient
      : ((madeClient = new (await loadModal()).ModalClient({ ...(await resolveToken()), environment })).cpClient)
    const respVol = await client.volumeGetOrCreate({
      deploymentName: volume,
      environmentName: environment,
      objectCreationType: OBJECT_CREATION_TYPE_CREATE_IF_MISSING,
      appId: "",
      version: VOLUME_FS_VERSION_V2,
    })
    const actualVersion = respVol.metadata?.version || respVol.version
    if (actualVersion === VOLUME_FS_VERSION_V1) {
      throw new Error(`Modal volume "${volume}" is a v1 volume; dataset uploads require a v2 volume`)
    }
    const id = respVol.volumeId
    for (const { key, bytes } of files) {
      checkKey(key)
      const blocks: Array<{ readonly data: Uint8Array; readonly sha256: Uint8Array; putResponse?: Uint8Array }> = []
      for (let offset = 0; offset < bytes.byteLength; offset += blockSize) {
        const data = bytes.subarray(offset, Math.min(offset + blockSize, bytes.byteLength))
        const sha256 = new Uint8Array(createHash("sha256").update(data).digest())
        blocks.push({ data, sha256 })
      }
      let remaining = 1
      for (let tries = 0; tries < 3; tries++) {
        const resp = await client.volumePutFiles2({
          volumeId: id,
          disallowOverwriteExistingFiles: false,
          files: [
            {
              path: key,
              size: bytes.byteLength,
              blocks: blocks.map((b) => ({
                contentsSha256: b.sha256,
                ...(b.putResponse ? { putResponse: b.putResponse } : {}),
              })),
              mode: 0o644,
            },
          ],
        })
        remaining = resp.missingBlocks.length
        if (remaining === 0) break
        await Promise.all(
          resp.missingBlocks.map(async (missing) => {
            const block = blocks[missing.blockIndex]
            if (!block) throw new Error(`Modal requested unknown block ${missing.blockIndex} for ${key}`)
            const res = await fetchFn(missing.putUrl, {
              method: "PUT",
              body: Buffer.from(block.data.buffer, block.data.byteOffset, block.data.byteLength),
              headers: { "Content-Type": "application/octet-stream" },
            })
            if (!res.ok) throw new Error(`block upload failed (HTTP ${res.status})`)
            block.putResponse = new Uint8Array(await res.arrayBuffer())
          }),
        )
      }
      if (remaining > 0) throw new Error(`Modal still reported ${remaining} missing block(s) after upload`)
    }
  } finally {
    madeClient?.close()
  }
}
