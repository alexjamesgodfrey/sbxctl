/**
 * Shared GCP authentication and project resolution for Secret Manager, Firestore, and Cloud
 * Storage, with zero third-party dependencies.
 *
 * Token resolution order:
 * 1. GOOGLE_OAUTH_ACCESS_TOKEN (explicit bearer token)
 * 2. GOOGLE_APPLICATION_CREDENTIALS or gcloud Application Default Credentials JSON
 *    (service_account JWT exchange, or authorized_user OAuth refresh token)
 * 3. GCE / Cloud Run Metadata Server (when running on GCP)
 * 4. `gcloud auth application-default print-access-token` / `gcloud auth print-access-token`
 */
import { createSign } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { currentEnv } from "./context.ts"
import { run as runLocal, type RunResult } from "./host.ts"

export interface GcpAccessToken {
  readonly token: string
  readonly expiresAtMs?: number
  readonly quotaProject?: string
}

export interface GcpFetchResponse {
  readonly status: number
  readonly text: () => Promise<string>
  readonly headers?: { get(name: string): string | null }
}

export type GcpFetchFn = (
  url: string,
  init?: {
    readonly method?: string
    readonly headers?: Record<string, string>
    readonly body?: string
    readonly signal?: AbortSignal
  },
) => Promise<GcpFetchResponse>

export type GcpExecFn = (
  command: string,
  args: ReadonlyArray<string>,
  options?: { readonly timeoutMs?: number },
) => Promise<RunResult>

export interface GcpAuthOptions {
  readonly fetch?: GcpFetchFn
  readonly run?: GcpExecFn
  readonly now?: () => number
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly adcPath?: string
  readonly skipMetadata?: boolean
}

export interface GcpAuth {
  readonly getToken: () => Promise<GcpAccessToken>
  readonly invalidate: () => void
  readonly resolveProject: (explicit?: string) => Promise<string>
}

interface AdcCredentials {
  readonly type?: string
  readonly client_email?: string
  readonly private_key?: string
  readonly token_uri?: string
  readonly client_id?: string
  readonly client_secret?: string
  readonly refresh_token?: string
  readonly project_id?: string
  readonly quota_project_id?: string
}

const CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
const DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
const EXPIRING_SOON_MS = 60_000
const METADATA_TIMEOUT_MS = 1500
const GCLOUD_CACHE_TTL_MS = 15 * 60_000

const b64url = (value: string | Buffer): string => Buffer.from(value).toString("base64url")
const lastLine = (text: string): string => text.trim().split("\n").pop()?.slice(0, 300).replace(/\.$/, "") ?? ""

const defaultAdcPath = (env: Readonly<Record<string, string | undefined>>): string => {
  const cloudSdkConfig = env.CLOUDSDK_CONFIG?.trim()
  if (cloudSdkConfig) return join(cloudSdkConfig, "application_default_credentials.json")
  return process.platform === "win32"
    ? join(env.APPDATA || join(homedir(), "AppData", "Roaming"), "gcloud", "application_default_credentials.json")
    : join(env.HOME || homedir(), ".config", "gcloud", "application_default_credentials.json")
}

export const createGcpAuth = (options: GcpAuthOptions = {}): GcpAuth => {
  const customFetch = options.fetch
  const send: GcpFetchFn = customFetch ?? ((url, init) => fetch(url, init))
  const exec: GcpExecFn = options.run ?? runLocal
  const now = options.now ?? (() => Date.now())
  const env = (): Readonly<Record<string, string | undefined>> => options.env ?? currentEnv()

  const readCredentialFile = (strict: boolean): AdcCredentials | undefined => {
    const e = env()
    const explicit = e.GOOGLE_APPLICATION_CREDENTIALS?.trim()
    const path = explicit || (options.adcPath ?? defaultAdcPath(e))
    if (!explicit && !existsSync(path)) return undefined
    let raw: string
    try {
      raw = readFileSync(path, "utf8")
    } catch (cause) {
      if (!explicit && !strict) return undefined
      const msg = cause instanceof Error ? cause.message : String(cause)
      throw new Error(`could not read GCP credentials file ${path}: ${msg}`)
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      if (!explicit && !strict) return undefined
      throw new Error(`GCP credentials file ${path} is not valid JSON`)
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      if (!explicit && !strict) return undefined
      throw new Error(`GCP credentials file ${path} is not a JSON object`)
    }
    return parsed as AdcCredentials
  }

  const exchangeServiceAccount = async (creds: AdcCredentials): Promise<GcpAccessToken> => {
    const clientEmail = creds.client_email
    const privateKey = creds.private_key
    if (typeof clientEmail !== "string" || !clientEmail || typeof privateKey !== "string" || !privateKey) {
      throw new Error("GCP service account credentials lack client_email or private_key")
    }
    const tokenUri = typeof creds.token_uri === "string" && creds.token_uri ? creds.token_uri : DEFAULT_TOKEN_URI
    const iat = Math.floor(now() / 1000)
    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))
    const claims = b64url(
      JSON.stringify({
        iss: clientEmail,
        scope: CLOUD_PLATFORM_SCOPE,
        aud: tokenUri,
        iat,
        exp: iat + 3600,
      }),
    )
    const signingInput = `${header}.${claims}`
    const signature = b64url(createSign("RSA-SHA256").update(signingInput).end().sign(privateKey))
    const assertion = `${signingInput}.${signature}`
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString()
    let response: GcpFetchResponse
    try {
      response = await send(tokenUri, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body,
      })
    } catch (cause) {
      throw new Error(`could not reach ${tokenUri} for GCP service account token (${cause instanceof Error ? cause.message : String(cause)})`)
    }
    const text = await response.text()
    let parsed: { access_token?: unknown; expires_in?: unknown; error?: unknown; error_description?: unknown } = {}
    try {
      parsed = text ? (JSON.parse(text) as typeof parsed) : {}
    } catch {
      parsed = {}
    }
    if (response.status !== 200 || typeof parsed.access_token !== "string" || !parsed.access_token) {
      const detail = typeof parsed.error_description === "string"
        ? parsed.error_description
        : typeof parsed.error === "string"
          ? parsed.error
          : lastLine(text) || `HTTP ${response.status}`
      throw new Error(`GCP service account token exchange failed: ${detail}`)
    }
    const expiresIn = typeof parsed.expires_in === "number" && Number.isFinite(parsed.expires_in) ? parsed.expires_in : 3600
    return { token: parsed.access_token, expiresAtMs: now() + expiresIn * 1000 }
  }

  const refreshAuthorizedUser = async (creds: AdcCredentials): Promise<GcpAccessToken> => {
    const { client_id: clientId, client_secret: clientSecret, refresh_token: refreshToken, quota_project_id: quotaProject } = creds
    if (typeof clientId !== "string" || !clientId || typeof clientSecret !== "string" || !clientSecret || typeof refreshToken !== "string" || !refreshToken) {
      throw new Error("GCP authorized_user credentials lack client_id, client_secret, or refresh_token")
    }
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
    }).toString()
    let response: GcpFetchResponse
    try {
      response = await send(DEFAULT_TOKEN_URI, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body,
      })
    } catch (cause) {
      throw new Error(`could not reach ${DEFAULT_TOKEN_URI} to refresh GCP credentials (${cause instanceof Error ? cause.message : String(cause)})`)
    }
    const text = await response.text()
    let parsed: { access_token?: unknown; expires_in?: unknown; error?: unknown; error_description?: unknown } = {}
    try {
      parsed = text ? (JSON.parse(text) as typeof parsed) : {}
    } catch {
      parsed = {}
    }
    if (response.status !== 200 || typeof parsed.access_token !== "string" || !parsed.access_token) {
      const detail = typeof parsed.error_description === "string"
        ? parsed.error_description
        : typeof parsed.error === "string"
          ? parsed.error
          : lastLine(text) || `HTTP ${response.status}`
      throw new Error(`GCP OAuth token refresh failed (${detail}). Sign in again with \`gcloud auth application-default login\``)
    }
    const expiresIn = typeof parsed.expires_in === "number" && Number.isFinite(parsed.expires_in) ? parsed.expires_in : 3600
    return {
      token: parsed.access_token,
      expiresAtMs: now() + expiresIn * 1000,
      ...(typeof quotaProject === "string" && quotaProject ? { quotaProject } : {}),
    }
  }

  const metadataHost = (): string | null => {
    if (options.skipMetadata) return null
    const raw = env().GCE_METADATA_HOST?.trim()
    if (raw === "off") return null
    return raw || "metadata.google.internal"
  }

  const fetchMetadata = async (path: string): Promise<{ readonly status: number; readonly text: string } | null> => {
    const host = metadataHost()
    if (!host) return null
    try {
      const response = await send(`http://${host}${path}`, {
        method: "GET",
        headers: { "Metadata-Flavor": "Google" },
        ...(customFetch ? {} : { signal: AbortSignal.timeout(METADATA_TIMEOUT_MS) }),
      })
      return { status: response.status, text: await response.text() }
    } catch {
      return null
    }
  }

  const fetchToken = async (): Promise<GcpAccessToken> => {
    const creds = readCredentialFile(true)
    if (creds) {
      if (creds.type === "service_account") return exchangeServiceAccount(creds)
      if (creds.type === "authorized_user") return refreshAuthorizedUser(creds)
    }

    const meta = await fetchMetadata("/computeMetadata/v1/instance/service-accounts/default/token")
    if (meta && meta.status === 200) {
      try {
        const parsed = JSON.parse(meta.text) as { access_token?: unknown; expires_in?: unknown }
        if (typeof parsed.access_token === "string" && parsed.access_token) {
          const expiresIn = typeof parsed.expires_in === "number" && Number.isFinite(parsed.expires_in) ? parsed.expires_in : 3600
          return { token: parsed.access_token, expiresAtMs: now() + expiresIn * 1000 }
        }
      } catch {
        // Ignore malformed metadata response and fall through to gcloud.
      }
    }

    const quotaProject = typeof creds?.quota_project_id === "string" && creds.quota_project_id ? creds.quota_project_id : undefined
    let ran = await exec("gcloud", ["auth", "application-default", "print-access-token"], { timeoutMs: 30_000 })
    if (ran.code === 0 && ran.stdout.trim()) {
      return {
        token: ran.stdout.trim(),
        expiresAtMs: now() + GCLOUD_CACHE_TTL_MS,
        ...(quotaProject ? { quotaProject } : {}),
      }
    }
    if (ran.code !== -1) {
      const userRan = await exec("gcloud", ["auth", "print-access-token"], { timeoutMs: 30_000 })
      if (userRan.code === 0 && userRan.stdout.trim()) {
        return {
          token: userRan.stdout.trim(),
          expiresAtMs: now() + GCLOUD_CACHE_TTL_MS,
          ...(quotaProject ? { quotaProject } : {}),
        }
      }
      if (userRan.stderr || userRan.stdout) ran = userRan
    }

    const why = ran.timedOut
      ? "gcloud timed out"
      : ran.code === -1
        ? `gcloud CLI did not start (${lastLine(ran.stderr) || "is it installed?"})`
        : lastLine(ran.stderr) || lastLine(ran.stdout) || `gcloud exited ${ran.code}`
    throw new Error(
      `could not get GCP credentials (${why}). Sign in with \`gcloud auth application-default login\`, attach a service account to a GCP VM, or set GOOGLE_APPLICATION_CREDENTIALS`,
    )
  }

  let cachedToken: Promise<GcpAccessToken> | undefined
  let cachedProject: Promise<string> | undefined

  const isFresh = (token: GcpAccessToken) => token.expiresAtMs === undefined || token.expiresAtMs - now() > EXPIRING_SOON_MS

  const getToken = async (): Promise<GcpAccessToken> => {
    const direct = env().GOOGLE_OAUTH_ACCESS_TOKEN?.trim()
    if (direct) return { token: direct }

    if (cachedToken) {
      const prev = cachedToken
      const existing = await prev.catch(() => undefined)
      if (existing && isFresh(existing)) return existing
      if (cachedToken === prev) cachedToken = undefined
    }

    const pending = fetchToken().catch((cause) => {
      if (cachedToken === pending) cachedToken = undefined
      throw cause
    })
    cachedToken = pending
    return pending
  }

  const invalidate = () => {
    cachedToken = undefined
  }

  const findProject = async (): Promise<string> => {
    const e = env()
    const fromEnv =
      e.GOOGLE_CLOUD_PROJECT?.trim() ||
      e.GCLOUD_PROJECT?.trim() ||
      e.CLOUDSDK_CORE_PROJECT?.trim() ||
      e.GCP_PROJECT?.trim()
    if (fromEnv) return fromEnv

    const creds = readCredentialFile(false)
    const fromCreds = creds?.project_id?.trim() || creds?.quota_project_id?.trim()
    if (fromCreds) return fromCreds

    const meta = await fetchMetadata("/computeMetadata/v1/project/project-id")
    if (meta && meta.status === 200 && meta.text.trim()) return meta.text.trim()

    const ran = await exec("gcloud", ["config", "get-value", "project"], { timeoutMs: 15_000 })
    const fromGcloud = ran.code === 0 ? ran.stdout.trim() : ""
    if (fromGcloud && fromGcloud !== "(unset)") return fromGcloud

    throw new Error("could not determine the GCP project: set project in config, GOOGLE_CLOUD_PROJECT, or `gcloud config set project PROJECT`")
  }

  const resolveProject = async (explicit?: string): Promise<string> => {
    const trimmed = explicit?.trim()
    if (trimmed) return trimmed
    if (!cachedProject) {
      const pending = findProject().catch((cause) => {
        if (cachedProject === pending) cachedProject = undefined
        throw cause
      })
      cachedProject = pending
    }
    return cachedProject
  }

  return { getToken, invalidate, resolveProject }
}
