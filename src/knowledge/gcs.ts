/**
 * A knowledge store that is a Google Cloud Storage bucket: the layout as objects, reached over
 * the GCS JSON API with ADC, a GCE/Cloud Run metadata token, or `gcloud`.
 *
 * Reads are kept in a local copy on this machine keyed by each object's generation and size, so
 * listing and searching sessions only downloads objects that changed. Writes upload via GCS
 * media upload and update the local copy.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { createGcpAuth, type GcpAuthOptions } from "../core/gcp-auth.ts"
import { STATE_DIR } from "../core/host.ts"
import type { KnowledgeStore } from "../core/knowledge.ts"
import { localStore } from "./local.ts"

export interface GcsStoreOptions {
  /** GCS bucket name. */
  readonly bucket: string
  /** Optional GCP project ID associated with the profile. */
  readonly project?: string
}

/** Stand-ins for GCP auth, HTTP transport, and local cache directory (tests). */
export interface GcsStoreOverrides extends GcpAuthOptions {
  readonly dir?: string
}

interface ObjectMeta {
  readonly generation: string
  readonly size: number
}

const BUCKET_RE = /^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/
const API = "https://storage.googleapis.com/storage/v1"
const UPLOAD_API = "https://storage.googleapis.com/upload/storage/v1"

const checkKey = (key: string): string => {
  if (!key || key.startsWith("/") || key.split("/").some((name) => name === "" || name === "." || name === "..")) {
    throw new Error(`not a key: ${JSON.stringify(key)}`)
  }
  return key
}

const checkPrefix = (prefix: string): string => {
  if (prefix.startsWith("/") || prefix.split("/").some((name) => name === "." || name === "..")) {
    throw new Error(`not a key: ${JSON.stringify(prefix)}`)
  }
  return prefix
}

const extractError = (text: string): string => {
  try {
    const parsed = JSON.parse(text) as { error?: { message?: unknown; status?: unknown } }
    if (typeof parsed.error?.message === "string" && parsed.error.message) return parsed.error.message.replace(/\.$/, "")
    if (typeof parsed.error?.status === "string" && parsed.error.status) return parsed.error.status
  } catch {
    // Non-JSON error body.
  }
  return text.trim().split("\n").pop()?.slice(0, 300) ?? ""
}

const isBucketMissing = (msg: string): boolean => /specified bucket does not exist|no such bucket|bucket .*not found/i.test(msg)

export const gcsStore = (options: GcsStoreOptions, overrides: GcsStoreOverrides = {}): KnowledgeStore => {
  const { bucket } = options
  if (!BUCKET_RE.test(bucket ?? "")) {
    throw new Error(`bucket is the name of a Cloud Storage bucket, not ${JSON.stringify(bucket)}`)
  }

  const auth = createGcpAuth(overrides)
  const send = overrides.fetch ?? ((url, init) => fetch(url, init))
  const dir = overrides.dir ?? join(STATE_DIR, "knowledge-gcs", bucket)
  const copy = localStore({ path: dir })
  const metaPath = join(dir, ".meta.json")
  const description = `GCS bucket ${bucket}`
  const encBucket = encodeURIComponent(bucket)

  let metaCache: Record<string, ObjectMeta> | undefined
  const loadMeta = (): Record<string, ObjectMeta> => {
    if (metaCache) return metaCache
    try {
      if (existsSync(metaPath)) {
        const parsed = JSON.parse(readFileSync(metaPath, "utf8"))
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return (metaCache = parsed as Record<string, ObjectMeta>)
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

  const request = async (
    what: string,
    url: string,
    init: { readonly method: string; readonly headers?: Record<string, string>; readonly body?: string },
  ): Promise<{ readonly status: number; readonly text: string }> => {
    const attempt = async (retried = false): Promise<{ status: number; text: string }> => {
      const { token, quotaProject } = await auth.getToken()
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
        ...(quotaProject ? { "x-goog-user-project": quotaProject } : {}),
        ...(init.headers ?? {}),
      }
      let response
      try {
        response = await send(url, { method: init.method, headers, ...(init.body === undefined ? {} : { body: init.body }) })
      } catch (cause) {
        throw new Error(`could not ${what} ${description}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
      const text = await response.text()
      if (response.status === 401 && !retried) {
        auth.invalidate()
        return attempt(true)
      }
      return { status: response.status, text }
    }

    const res = await attempt()
    if (res.status === 403) {
      const msg = extractError(res.text) || "PERMISSION_DENIED"
      throw new Error(`could not ${what} ${description}: permission denied (${msg}); grant roles/storage.objectUser`)
    }
    return res
  }

  const seen = new Map<string, ObjectMeta>()
  const written = new Map<string, string>()

  return {
    kind: "knowledge",
    name: "gcs",
    description,

    list: async (prefix) => {
      checkPrefix(prefix)
      written.clear()
      const keys: string[] = []
      let pageToken: string | undefined
      do {
        const url = `${API}/b/${encBucket}/o?prefix=${encodeURIComponent(prefix)}${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`
        const res = await request("read", url, { method: "GET" })
        if (res.status === 404) {
          const msg = extractError(res.text) || "NOT_FOUND"
          throw new Error(`could not read ${description}: bucket ${bucket} was not found (${msg})`)
        }
        if (res.status !== 200) {
          const msg = extractError(res.text)
          throw new Error(`could not read ${description}: HTTP ${res.status}${msg ? ` (${msg})` : ""}`)
        }
        const parsed = JSON.parse(res.text || "{}") as {
          items?: Array<{ name?: unknown; generation?: unknown; size?: unknown }>
          nextPageToken?: unknown
        }
        for (const item of parsed.items ?? []) {
          if (typeof item.name !== "string") continue
          const generation = typeof item.generation === "string" || typeof item.generation === "number" ? String(item.generation) : ""
          const size = Number(item.size ?? 0)
          seen.set(item.name, { generation, size: Number.isFinite(size) ? size : 0 })
          if (item.name.startsWith(prefix)) keys.push(item.name)
        }
        pageToken = typeof parsed.nextPageToken === "string" && parsed.nextPageToken ? parsed.nextPageToken : undefined
      } while (pageToken)
      return keys
    },

    get: async (key) => {
      checkKey(key)
      if (written.has(key)) return written.get(key)!
      const remote = seen.get(key)
      if (remote && remote.generation) {
        const cached = loadMeta()[key]
        if (cached && cached.generation === remote.generation && cached.size === remote.size) {
          const hit = await copy.get(key)
          if (hit !== null) return hit
        }
      }

      const url = `${API}/b/${encBucket}/o/${encodeURIComponent(key)}?alt=media`
      const res = await request("read", url, { method: "GET" })
      if (res.status === 404) {
        const msg = extractError(res.text)
        if (isBucketMissing(msg)) {
          throw new Error(`could not read ${description}: bucket ${bucket} was not found (${msg})`)
        }
        return null
      }
      if (res.status !== 200) {
        const msg = extractError(res.text)
        throw new Error(`could not read ${description}: HTTP ${res.status}${msg ? ` (${msg})` : ""}`)
      }

      await copy.put(key, res.text)
      if (remote && remote.generation) {
        loadMeta()[key] = remote
        saveMeta()
      }
      return res.text
    },

    put: async (key, body) => {
      checkKey(key)
      const contentType = key.endsWith(".jsonl") || key.endsWith(".json") ? "application/json" : "text/markdown; charset=utf-8"
      const url = `${UPLOAD_API}/b/${encBucket}/o?uploadType=media&name=${encodeURIComponent(key)}`
      const res = await request("write to", url, {
        method: "POST",
        headers: { "content-type": contentType },
        body,
      })
      if (res.status === 404) {
        const msg = extractError(res.text) || "NOT_FOUND"
        throw new Error(`could not write to ${description}: bucket ${bucket} was not found (${msg})`)
      }
      if (res.status !== 200) {
        const msg = extractError(res.text)
        throw new Error(`could not write to ${description}: HTTP ${res.status}${msg ? ` (${msg})` : ""}`)
      }

      await copy.put(key, body)
      written.set(key, body)

      let uploadedMeta: ObjectMeta | undefined
      try {
        const parsed = JSON.parse(res.text || "{}") as { generation?: unknown; size?: unknown }
        const generation = typeof parsed.generation === "string" || typeof parsed.generation === "number" ? String(parsed.generation) : ""
        const size = Number(parsed.size ?? Buffer.byteLength(body, "utf8"))
        if (generation) uploadedMeta = { generation, size: Number.isFinite(size) ? size : Buffer.byteLength(body, "utf8") }
      } catch {
        uploadedMeta = undefined
      }

      const meta = loadMeta()
      if (uploadedMeta) {
        meta[key] = uploadedMeta
        seen.set(key, uploadedMeta)
        saveMeta()
      } else {
        seen.delete(key)
        if (key in meta) {
          delete meta[key]
          saveMeta()
        }
      }
    },
  }
}
