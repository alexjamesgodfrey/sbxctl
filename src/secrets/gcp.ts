/**
 * GCP Secret Manager as a profile's secret provider (see core/secrets.ts): a secret holds a JSON
 * object of text fields, `{"token_id": "…", "token_secret": "…"}`. Read over the Secret Manager
 * REST API using Application Default Credentials, a GCE/Cloud Run metadata token, or `gcloud`.
 */
import { createGcpAuth, type GcpAuthOptions } from "../core/gcp-auth.ts"
import type { SecretProvider } from "../core/secrets.ts"

export interface GcpSecretsOptions {
  /** GCP project ID holding the secrets. Default: ambient project (env, ADC, metadata, or gcloud). */
  readonly project?: string
}

/** Stand-ins for GCP auth and HTTP transport (tests). */
export type GcpSecretsOverrides = GcpAuthOptions

const FULL_SECRET_RE = /^projects\/([^/]+)\/secrets\/([^/]+)(?:\/versions\/([^/]+))?$/
const SHORT_SECRET_RE = /^([A-Za-z0-9_-]+)(?:\/versions\/([A-Za-z0-9_-]+))?$/
const API = "https://secretmanager.googleapis.com/v1"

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

export const gcpSecrets = (options: GcpSecretsOptions = {}, overrides: GcpSecretsOverrides = {}): SecretProvider => {
  const auth = createGcpAuth(overrides)
  const send = overrides.fetch ?? ((url, init) => fetch(url, init))

  const parseSecret = async (secret: string): Promise<string> => {
    const full = FULL_SECRET_RE.exec(secret)
    if (full) return `projects/${full[1]}/secrets/${full[2]}/versions/${full[3] ?? "latest"}`
    const short = SHORT_SECRET_RE.exec(secret)
    if (short) {
      const project = await auth.resolveProject(options.project)
      return `projects/${project}/secrets/${short[1]}/versions/${short[2] ?? "latest"}`
    }
    throw new Error(
      `GCP Secret Manager secret names use letters, digits, dashes and underscores (or projects/<project>/secrets/<id>), not ${JSON.stringify(secret)}`,
    )
  }

  return {
    kind: "secrets",
    name: "gcp",
    description: options.project ? `GCP Secret Manager (${options.project})` : "GCP Secret Manager",
    read: async (secret) => {
      const resource = await parseSecret(secret)
      const url = `${API}/${resource}:access`

      const call = async (retried = false): Promise<{ status: number; text: string }> => {
        const { token, quotaProject } = await auth.getToken()
        const headers: Record<string, string> = {
          authorization: `Bearer ${token}`,
          ...(quotaProject ? { "x-goog-user-project": quotaProject } : {}),
        }
        let response
        try {
          response = await send(url, { method: "GET", headers })
        } catch (cause) {
          throw new Error(`could not reach GCP Secret Manager (${cause instanceof Error ? cause.message : String(cause)})`)
        }
        const text = await response.text()
        if (response.status === 401 && !retried) {
          auth.invalidate()
          return call(true)
        }
        return { status: response.status, text }
      }

      const { status, text } = await call()
      if (status === 403) {
        const msg = extractError(text) || "PERMISSION_DENIED"
        throw new Error(`GCP Secret Manager refused access to ${resource} (${msg}); grant roles/secretmanager.secretAccessor to this identity`)
      }
      if (status === 404) {
        const msg = extractError(text) || "NOT_FOUND"
        throw new Error(`secret ${resource} was not found in GCP Secret Manager (${msg})`)
      }
      if (status !== 200) {
        const msg = extractError(text)
        throw new Error(`GCP Secret Manager answered HTTP ${status}${msg ? `: ${msg}` : ""}`)
      }

      let payloadData = ""
      try {
        const parsed = JSON.parse(text) as { payload?: { data?: unknown } }
        if (typeof parsed.payload?.data === "string") payloadData = Buffer.from(parsed.payload.data, "base64").toString("utf8")
      } catch {
        payloadData = ""
      }

      let value: unknown
      try {
        value = payloadData ? JSON.parse(payloadData) : undefined
      } catch {
        value = undefined
      }
      if (typeof value !== "object" || value === null || Array.isArray(value)) {
        throw new Error('its value is not a JSON object of fields, like {"name": "value"}')
      }
      return Object.fromEntries(Object.entries(value).filter((entry): entry is [string, string] => typeof entry[1] === "string"))
    },
  }
}
