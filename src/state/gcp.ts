/**
 * A Google Cloud Firestore database as a profile's state provider (see core/state-provider.ts):
 * one collection (`sbx-state`), one document per key with fields `{ k, v }`. Strong consistency
 * and atomic create-if-absent (`POST ?documentId=...`) satisfy sbxctl's lock and list rules.
 *
 * Reached over the Firestore REST API with ADC, a GCE/Cloud Run metadata token, or `gcloud`.
 * `sbx state setup` creates the Firestore Native database when missing.
 */
import { createGcpAuth, type GcpAuthOptions } from "../core/gcp-auth.ts"
import type { StateProvider } from "../core/state-provider.ts"

export interface GcpStateOptions {
  /** GCP project ID. Default: ambient project (env, ADC, metadata, or gcloud). */
  readonly project?: string
  /** Firestore database ID. Default "sbx-state" (`"(default)"` is also valid). */
  readonly database?: string
  /** Collection within the database. Default "sbx-state". */
  readonly collection?: string
  /** Firestore location used when `sbx state setup` creates the database. Default "us-central1". */
  readonly location?: string
}

/** Stand-ins for GCP auth, HTTP transport, and polling delay (tests). */
export interface GcpStateOverrides extends GcpAuthOptions {
  readonly sleep?: (ms: number) => Promise<void>
}

const API = "https://firestore.googleapis.com/v1"
const DATABASE_RE = /^[a-z][a-z0-9-]{2,61}[a-z0-9]$/

interface FirestoreErrorBody {
  readonly error?: {
    readonly code?: number
    readonly message?: string
    readonly status?: string
  }
}

interface FirestoreDocument {
  readonly name?: string
  readonly fields?: {
    readonly k?: { readonly stringValue?: string }
    readonly v?: { readonly stringValue?: string }
  }
}

const docId = (key: string): string => `k_${Buffer.from(key, "utf8").toString("base64url")}`

export const gcpState = (options: GcpStateOptions = {}, overrides: GcpStateOverrides = {}): StateProvider => {
  const database = options.database || "sbx-state"
  const collection = options.collection || "sbx-state"
  const location = options.location || "us-central1"

  if (database !== "(default)" && !DATABASE_RE.test(database)) {
    throw new Error(`gcp: database is a Firestore database ID (4-63 lowercase letters, digits, dashes, or "(default)"), not ${JSON.stringify(database)}`)
  }
  if (!collection || collection.includes("/") || collection === "." || collection === ".." || /^__.*__$/.test(collection)) {
    throw new Error(`gcp: collection is a Firestore collection name, not ${JSON.stringify(collection)}`)
  }

  const auth = createGcpAuth(overrides)
  const send = overrides.fetch ?? ((url, init) => fetch(url, init))
  const wait = overrides.sleep ?? ((ms: number) => Bun.sleep(ms))
  const description = `Firestore database ${database}${options.project ? ` (${options.project})` : ""}`
  const encDb = encodeURIComponent(database)
  const encCol = encodeURIComponent(collection)

  const baseFor = async () => {
    const project = await auth.resolveProject(options.project)
    return {
      project,
      dbPath: `${API}/projects/${encodeURIComponent(project)}/databases/${encDb}`,
      docsPath: `${API}/projects/${encodeURIComponent(project)}/databases/${encDb}/documents/${encCol}`,
    }
  }

  const request = async <A = Record<string, unknown>>(
    project: string,
    method: string,
    url: string,
    body?: unknown,
  ): Promise<{ readonly status: number; readonly data: A; readonly errorStatus: string; readonly errorMessage: string }> => {
    const attempt = async (retried = false): Promise<{ status: number; text: string }> => {
      const { token, quotaProject } = await auth.getToken()
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
        ...(quotaProject ? { "x-goog-user-project": quotaProject } : {}),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      }
      let response
      try {
        response = await send(url, {
          method,
          headers,
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        })
      } catch (cause) {
        throw new Error(`could not reach Firestore in project ${project} (${cause instanceof Error ? cause.message : String(cause)})`)
      }
      const text = await response.text()
      if (response.status === 401 && !retried) {
        auth.invalidate()
        return attempt(true)
      }
      return { status: response.status, text }
    }

    const { status, text } = await attempt()
    let parsed: A & FirestoreErrorBody = {} as A & FirestoreErrorBody
    try {
      parsed = text ? (JSON.parse(text) as A & FirestoreErrorBody) : ({} as A & FirestoreErrorBody)
    } catch {
      parsed = {} as A & FirestoreErrorBody
    }
    const errorStatus = typeof parsed.error?.status === "string" ? parsed.error.status : ""
    const errorMessage = typeof parsed.error?.message === "string" ? parsed.error.message.replace(/\.$/, "") : ""

    if (status === 403) {
      throw new Error(`your GCP sign-in may not use Firestore database ${database} in project ${project} (${errorMessage || errorStatus || "PERMISSION_DENIED"}); grant roles/datastore.user`)
    }
    if (status === 404 && /database .* does not exist/i.test(errorMessage)) {
      throw new Error(`there is no Firestore database ${database} in project ${project}. Make it once, as someone allowed to: sbx state setup`)
    }
    return { status, data: parsed, errorStatus, errorMessage }
  }

  const failUnexpected = (res: { status: number; errorStatus: string; errorMessage: string }) => {
    const detail = res.errorMessage || res.errorStatus || `HTTP ${res.status}`
    throw new Error(detail)
  }

  return {
    kind: "state",
    name: "gcp",
    description,
    list: async (prefix) => {
      const { project, docsPath } = await baseFor()
      const found: Array<{ key: string; value: string }> = []
      let pageToken: string | undefined
      do {
        const url = `${docsPath}?pageSize=300${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`
        const res = await request<{ documents?: FirestoreDocument[]; nextPageToken?: string }>(project, "GET", url)
        if (res.status === 404) break
        if (res.status !== 200) failUnexpected(res)
        for (const doc of res.data.documents ?? []) {
          const k = doc.fields?.k?.stringValue
          const v = doc.fields?.v?.stringValue
          if (typeof k === "string" && typeof v === "string" && k.startsWith(prefix)) found.push({ key: k, value: v })
        }
        pageToken = res.data.nextPageToken
      } while (pageToken)
      return found.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    },
    get: async (key) => {
      const { project, docsPath } = await baseFor()
      const res = await request<FirestoreDocument>(project, "GET", `${docsPath}/${docId(key)}`)
      if (res.status === 404) return null
      if (res.status !== 200) failUnexpected(res)
      return res.data.fields?.v?.stringValue ?? null
    },
    put: async (key, value, opts) => {
      const { project, docsPath } = await baseFor()
      const payload = { fields: { k: { stringValue: key }, v: { stringValue: value } } }
      if (opts?.ifAbsent) {
        const res = await request(project, "POST", `${docsPath}?documentId=${encodeURIComponent(docId(key))}`, payload)
        if (res.status === 200) return true
        if (res.status === 409 || res.errorStatus === "ALREADY_EXISTS" || res.errorStatus === "FAILED_PRECONDITION") return false
        failUnexpected(res)
      }
      const res = await request(project, "PATCH", `${docsPath}/${docId(key)}`, payload)
      if (res.status !== 200) failUnexpected(res)
      return true
    },
    delete: async (key) => {
      const { project, docsPath } = await baseFor()
      const res = await request(project, "DELETE", `${docsPath}/${docId(key)}`)
      if (res.status !== 200 && res.status !== 404) failUnexpected(res)
    },
    setup: async () => {
      const { project, dbPath } = await baseFor()
      const desc = `Firestore database ${database} (${project})`
      const existing = await request<{ type?: string }>(project, "GET", dbPath).catch((cause) => {
        if (cause instanceof Error && cause.message.includes(`there is no Firestore database ${database}`)) return null
        throw cause
      })
      if (existing && existing.status === 200) {
        if (existing.data.type && existing.data.type !== "FIRESTORE_NATIVE") {
          throw new Error(`the Firestore database ${database} in project ${project} is ${existing.data.type}, not FIRESTORE_NATIVE; name another: [state] database`)
        }
        return { made: false, said: `${desc} is there already` }
      }
      if (existing && existing.status !== 404) failUnexpected(existing)

      const createUrl = `${API}/projects/${encodeURIComponent(project)}/databases?databaseId=${encDb}`
      const created = await request<{ name?: string; done?: boolean; error?: { message?: string } }>(project, "POST", createUrl, {
        type: "FIRESTORE_NATIVE",
        locationId: location,
      })
      if (created.status !== 200) {
        if (created.status === 409 || created.errorStatus === "ALREADY_EXISTS") {
          return { made: false, said: `${desc} is there already` }
        }
        failUnexpected(created)
      }

      if (!created.data.done) {
        const opName = created.data.name
        for (let i = 0; i < 60; i++) {
          if (opName) {
            const op = await request<{ done?: boolean; error?: { message?: string } }>(project, "GET", `${API}/${opName.replace(/^\/+/, "")}`)
            if (op.status === 200) {
              if (op.data.error?.message) throw new Error(op.data.error.message)
              if (op.data.done) break
            }
          } else {
            const check = await request(project, "GET", dbPath).catch(() => null)
            if (check && check.status === 200) break
          }
          await wait(1000)
        }
      }
      return { made: true, said: `made ${desc}` }
    },
  }
}
