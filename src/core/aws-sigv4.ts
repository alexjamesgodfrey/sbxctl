/**
 * Shared AWS SigV4 signing, in-process credential caching (`aws configure export-credentials`),
 * and EKS token presigning (`k8s-aws-v1.`) so callers make direct HTTPS requests without
 * spawning the Python-based `aws` CLI on every operation.
 */
import { createHash, createHmac, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { expandHome, run as runLocal, type RunResult } from "./host.ts"

export interface AwsCredentials {
  readonly AccessKeyId: string
  readonly SecretAccessKey: string
  readonly SessionToken?: string
  readonly Expiration?: string
}

export type AwsExecFn = (
  command: string,
  args: ReadonlyArray<string>,
  options?: { readonly timeoutMs?: number },
) => Promise<RunResult>

export class AwsExportError extends Error {
  readonly code: number
  readonly stderr: string
  readonly timedOut: boolean

  constructor(message: string, details: { readonly code: number; readonly stderr: string; readonly timedOut?: boolean }) {
    super(message)
    this.name = "AwsExportError"
    this.code = details.code
    this.stderr = details.stderr
    this.timedOut = details.timedOut ?? false
  }
}

const sha256 = (data: string) => createHash("sha256").update(data).digest("hex")
const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest()
const amzDate = (now: Date) => now.toISOString().replace(/[-:]|\.\d{3}/g, "")

/** Encode a URI component per RFC 3986 (used for AWS SigV4 canonical query strings and paths). */
export const rfc3986 = (value: string): string =>
  encodeURIComponent(value).replace(/[!'()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`)

/** Standard AWS endpoint DNS suffix for a region. */
export const awsEndpointDomain = (region: string): string => (region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com")

const fileStamp = (filePath: string): string => {
  try {
    const st = statSync(filePath)
    return `${st.mtimeMs}:${st.size}`
  } catch {
    return "none"
  }
}

let caBundleCache: { readonly path: string; readonly stamp: string; readonly pem?: string } | undefined

/**
 * Read and validate the PEM bundle referenced by `AWS_CA_BUNDLE`, cached by resolved path and file
 * stamp so repeated SigV4 HTTPS calls reuse the parsed string while honoring env/file changes.
 */
export const readAwsCaBundle = (): string | undefined => {
  const raw = process.env.AWS_CA_BUNDLE?.trim()
  if (!raw) return undefined
  const path = expandHome(raw)
  const stamp = fileStamp(path)
  if (stamp === "none") return undefined
  if (caBundleCache && caBundleCache.path === path && caBundleCache.stamp === stamp) return caBundleCache.pem
  let pem: string | undefined
  try {
    const content = readFileSync(path, "utf8")
    if (content.includes("BEGIN CERTIFICATE")) pem = content
  } catch {
    pem = undefined
  }
  caBundleCache = { path, stamp, pem }
  return pem
}

/**
 * Whether direct AWS HTTPS calls are safe to use in this process. Custom endpoint overrides stay
 * on the `aws` CLI; `AWS_CA_BUNDLE` is forwarded via `tls.ca` when readable PEM, or falls back
 * to the `aws` CLI if missing/unreadable/invalid.
 */
export const canUseDirectAwsHttp = (): boolean => {
  if (process.env.AWS_ENDPOINT_URL) return false
  if (process.env.AWS_CA_BUNDLE?.trim() && !readAwsCaBundle()) return false
  return true
}

const signingKey = (secretAccessKey: string, day: string, region: string, service: string): Buffer =>
  hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, day), region), service), "aws4_request")

export interface SignAwsRequestOptions {
  readonly method: string
  readonly url: string
  readonly region: string
  readonly service: string
  readonly credentials: AwsCredentials
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly now?: Date
}

/** Sign an AWS HTTP request with Signature Version 4 (Authorization header). */
export const signAwsRequest = (options: SignAwsRequestOptions): { readonly url: string; readonly headers: Record<string, string> } => {
  const parsed = new URL(options.url)
  const method = options.method.toUpperCase()
  const body = options.body ?? ""
  const payloadHash = sha256(body)
  const stamp = amzDate(options.now ?? new Date())
  const day = stamp.slice(0, 8)
  const scope = `${day}/${options.region}/${options.service}/aws4_request`

  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(options.headers ?? {})) headers[k.toLowerCase()] = v
  headers.host = parsed.host
  headers["x-amz-date"] = stamp
  if (options.service === "s3" && !headers["x-amz-content-sha256"]) headers["x-amz-content-sha256"] = payloadHash
  if (options.credentials.SessionToken) headers["x-amz-security-token"] = options.credentials.SessionToken

  const canonicalUri =
    parsed.pathname === "/"
      ? "/"
      : parsed.pathname
          .split("/")
          .map((seg) => rfc3986(decodeURIComponent(seg)))
          .join("/") || "/"

  const queryPairs = [...parsed.searchParams.entries()].sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])))
  const canonicalQuery = queryPairs.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&")

  const names = Object.keys(headers).sort()
  const canonicalHeaders = names.map((name) => `${name}:${headers[name]}\n`).join("")
  const signedHeaders = names.join(";")
  const canonicalRequest = [method, canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n")
  const stringToSign = ["AWS4-HMAC-SHA256", stamp, scope, sha256(canonicalRequest)].join("\n")
  const signature = createHmac("sha256", signingKey(options.credentials.SecretAccessKey, day, options.region, options.service))
    .update(stringToSign)
    .digest("hex")

  headers.authorization = `AWS4-HMAC-SHA256 Credential=${options.credentials.AccessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  return { url: parsed.toString(), headers }
}

/**
 * Presign an EKS bearer token (`k8s-aws-v1.<base64url(sts-presigned-url)>`), matching
 * `aws eks get-token` byte-for-byte without spawning the AWS CLI.
 */
export const presignEksToken = (options: {
  readonly cluster: string
  readonly region: string
  readonly credentials: AwsCredentials
  readonly now?: Date
}): string => {
  const stamp = amzDate(options.now ?? new Date())
  const day = stamp.slice(0, 8)
  const host = `sts.${options.region}.${awsEndpointDomain(options.region)}`
  const scope = `${day}/${options.region}/sts/aws4_request`
  const params: Array<readonly [string, string]> = (
    [
      ["Action", "GetCallerIdentity"],
      ["Version", "2011-06-15"],
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${options.credentials.AccessKeyId}/${scope}`],
      ["X-Amz-Date", stamp],
      ["X-Amz-Expires", "60"],
      ...(options.credentials.SessionToken ? ([["X-Amz-Security-Token", options.credentials.SessionToken]] as const) : []),
      ["X-Amz-SignedHeaders", "host;x-k8s-aws-id"],
    ] as const
  )
    .slice()
    .sort((a, b) => a[0].localeCompare(b[0]))
  const qs = params.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&")
  const canonical = ["GET", "/", qs, `host:${host}\nx-k8s-aws-id:${options.cluster}\n`, "host;x-k8s-aws-id", sha256("")].join("\n")
  const key = signingKey(options.credentials.SecretAccessKey, day, options.region, "sts")
  const sig = createHmac("sha256", key)
    .update(["AWS4-HMAC-SHA256", stamp, scope, sha256(canonical)].join("\n"))
    .digest("hex")
  const presignedUrl = `https://${host}/?${qs}&X-Amz-Signature=${sig}`
  return `k8s-aws-v1.${Buffer.from(presignedUrl, "utf8").toString("base64url")}`
}

/**
 * Presign a virtual-hosted S3 GET URL using AWS SigV4 query-string authentication (`UNSIGNED-PAYLOAD`).
 */
export const presignS3GetUrl = (options: {
  readonly bucket: string
  readonly key: string
  readonly region: string
  readonly credentials: AwsCredentials
  readonly expiresSeconds?: number
  readonly now?: Date
  readonly domain?: string
}): string => {
  const stamp = amzDate(options.now ?? new Date())
  const day = stamp.slice(0, 8)
  const domain = options.domain ?? awsEndpointDomain(options.region)
  const host = `${options.bucket}.s3.${options.region}.${domain}`
  const encodedKey = options.key
    .replace(/^\/+/, "")
    .split("/")
    .map((seg) => rfc3986(seg))
    .join("/")
  const canonicalUri = `/${encodedKey}`
  const scope = `${day}/${options.region}/s3/aws4_request`
  const expires = String(Math.max(1, Math.min(604_800, Math.floor(options.expiresSeconds ?? 300))))
  const params: Array<readonly [string, string]> = (
    [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${options.credentials.AccessKeyId}/${scope}`],
      ["X-Amz-Date", stamp],
      ["X-Amz-Expires", expires],
      ...(options.credentials.SessionToken ? ([["X-Amz-Security-Token", options.credentials.SessionToken]] as const) : []),
      ["X-Amz-SignedHeaders", "host"],
    ] as const
  )
    .slice()
    .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])))
  const qs = params.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&")
  const canonical = ["GET", canonicalUri, qs, `host:${host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n")
  const key = signingKey(options.credentials.SecretAccessKey, day, options.region, "s3")
  const sig = createHmac("sha256", key)
    .update(["AWS4-HMAC-SHA256", stamp, scope, sha256(canonical)].join("\n"))
    .digest("hex")
  return `https://${host}${canonicalUri}?${qs}&X-Amz-Signature=${sig}`
}

const credentialCache = new Map<string, Promise<AwsCredentials>>()
const EXPIRING_SOON_MS = 60_000
const STATIC_CREDS_TTL_MS = 600_000
const DEFAULT_IMDS_ENDPOINT = "http://169.254.169.254"
const IMDS_RETRY_BACKOFF_MS = 60_000

let ec2HostCached: boolean | undefined
let imdsFailedUntil = 0

const isImdsDisabled = (): boolean => process.env.AWS_EC2_METADATA_DISABLED?.toLowerCase() === "true"

/** Best-effort check for EC2 Linux hosts using DMI/hypervisor sysfs files (~0.05ms, zero network). */
const isEc2Host = (): boolean => {
  if (isImdsDisabled()) return false
  if (process.env.AWS_EC2_METADATA_SERVICE_ENDPOINT) return true
  if (ec2HostCached !== undefined) return ec2HostCached
  if (process.platform !== "linux") return (ec2HostCached = false)
  const readTrim = (path: string): string => {
    try {
      return readFileSync(path, "utf8").trim()
    } catch {
      return ""
    }
  }
  const vendor = `${readTrim("/sys/devices/virtual/dmi/id/sys_vendor")} ${readTrim("/sys/devices/virtual/dmi/id/bios_vendor")} ${readTrim("/sys/devices/virtual/dmi/id/board_vendor")}`
  const uuid = readTrim("/sys/devices/virtual/dmi/id/product_uuid") || readTrim("/sys/hypervisor/uuid")
  ec2HostCached = /amazon ec2/i.test(vendor) || /^ec2/i.test(uuid)
  return ec2HostCached
}

/**
 * Fetch temporary IAM role credentials directly from EC2 IMDSv2 over loopback HTTP (~2-5ms),
 * avoiding spawning the Python `aws` CLI on the control plane EC2 instance. Returns null if IMDS
 * is disabled, unreachable, or has no instance role.
 */
export const fetchImdsCredentials = async (
  options: { readonly endpoint?: string; readonly fetchFn?: typeof fetch; readonly timeoutMs?: number } = {},
): Promise<AwsCredentials | null> => {
  if (isImdsDisabled() && !options.endpoint) return null
  const endpoint = (options.endpoint ?? process.env.AWS_EC2_METADATA_SERVICE_ENDPOINT ?? DEFAULT_IMDS_ENDPOINT).replace(/\/+$/, "")
  const get = options.fetchFn ?? fetch
  const tokenTimeout = options.timeoutMs ?? 500
  const metaTimeout = options.timeoutMs ?? 1000
  try {
    const tokenRes = await get(`${endpoint}/latest/api/token`, {
      method: "PUT",
      headers: { "x-aws-ec2-metadata-token-ttl-seconds": "21600" },
      signal: AbortSignal.timeout(tokenTimeout),
    })
    if (!tokenRes.ok) return null
    const token = (await tokenRes.text()).trim()
    if (!token) return null
    const rolesRes = await get(`${endpoint}/latest/meta-data/iam/security-credentials/`, {
      method: "GET",
      headers: { "x-aws-ec2-metadata-token": token },
      signal: AbortSignal.timeout(metaTimeout),
    })
    if (!rolesRes.ok) return null
    const role = (await rolesRes.text())
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find(Boolean)
    if (!role) return null
    const credRes = await get(`${endpoint}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, {
      method: "GET",
      headers: { "x-aws-ec2-metadata-token": token },
      signal: AbortSignal.timeout(metaTimeout),
    })
    if (!credRes.ok) return null
    const raw = (await credRes.json()) as { Code?: string; AccessKeyId?: string; SecretAccessKey?: string; Token?: string; Expiration?: string }
    if (raw.Code && raw.Code !== "Success") return null
    if (!raw.AccessKeyId || !raw.SecretAccessKey) return null
    return {
      AccessKeyId: raw.AccessKeyId,
      SecretAccessKey: raw.SecretAccessKey,
      ...(raw.Token ? { SessionToken: raw.Token } : {}),
      ...(raw.Expiration ? { Expiration: raw.Expiration } : {}),
    }
  } catch {
    return null
  }
}

const ALLOWED_CONTAINER_CRED_HOSTS = new Set([
  "127.0.0.1",
  "localhost",
  "::1",
  "[::1]",
  "169.254.170.2",
  "169.254.170.23",
  "fd00:ec2::23",
  "[fd00:ec2::23]",
])

/**
 * Fetch temporary IAM role credentials directly from ECS/EKS Pod Identity container credential
 * endpoints (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`),
 * avoiding spawning the Python `aws` CLI inside EKS pods.
 */
export const fetchContainerCredentials = async (
  options: {
    readonly fullUri?: string
    readonly relativeUri?: string
    readonly authTokenFile?: string
    readonly authToken?: string
    readonly fetchFn?: typeof fetch
    readonly timeoutMs?: number
  } = {},
): Promise<AwsCredentials | null> => {
  const relUri = options.relativeUri?.trim() || (!options.fullUri ? process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim() : undefined)
  const fullUri = options.fullUri?.trim() || (!relUri ? process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim() : undefined)
  let targetUrl: string | undefined
  if (relUri) {
    if (!relUri.startsWith("/")) return null
    targetUrl = `http://169.254.170.2${relUri}`
  } else if (fullUri) {
    let parsed: URL
    try {
      parsed = new URL(fullUri)
    } catch {
      return null
    }
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && ALLOWED_CONTAINER_CRED_HOSTS.has(parsed.hostname))) {
      return null
    }
    targetUrl = fullUri
  } else {
    return null
  }

  let authHeader: string | undefined
  const tokenFile = options.authTokenFile?.trim() ?? process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE?.trim()
  if (tokenFile) {
    try {
      const content = readFileSync(tokenFile, "utf8").trim()
      if (!content) return null
      authHeader = content
    } catch {
      return null
    }
  } else {
    const inlineToken = (options.authToken ?? process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN)?.trim()
    if (inlineToken) authHeader = inlineToken
  }

  const get = options.fetchFn ?? fetch
  try {
    const res = await get(targetUrl, {
      method: "GET",
      headers: {
        accept: "application/json",
        ...(authHeader ? { Authorization: authHeader } : {}),
      },
      signal: AbortSignal.timeout(options.timeoutMs ?? 2_000),
    })
    if (!res.ok) return null
    const raw = (await res.json()) as {
      AccessKeyId?: string
      SecretAccessKey?: string
      Token?: string
      SessionToken?: string
      Expiration?: string
    }
    if (!raw?.AccessKeyId || !raw?.SecretAccessKey) return null
    const sessionToken = raw.Token ?? raw.SessionToken
    return {
      AccessKeyId: raw.AccessKeyId,
      SecretAccessKey: raw.SecretAccessKey,
      ...(sessionToken ? { SessionToken: sessionToken } : {}),
      ...(raw.Expiration ? { Expiration: raw.Expiration } : {}),
    }
  } catch {
    return null
  }
}

const hasSharedCredentialsFile = (): boolean => fileStamp(expandHome(process.env.AWS_SHARED_CREDENTIALS_FILE ?? "~/.aws/credentials")) !== "none"

/** Whether `~/.aws/config` configures a credential source (SSO, AssumeRole, process, web identity, etc.). */
const hasAwsCredentialConfig = (): boolean => {
  const path = expandHome(process.env.AWS_CONFIG_FILE ?? "~/.aws/config")
  if (fileStamp(path) === "none") return false
  try {
    const body = readFileSync(path, "utf8")
    return /^\s*(sso_|role_arn|credential_process|credential_source|source_profile|web_identity_token_file)\s*=/m.test(body)
  } catch {
    return true
  }
}

const cacheKey = (profile: string | undefined) => profile ?? ""

/** Directory where nitro-related client caches live (`SBX_STATE_DIR` resolved dynamically for test isolation). */
export const awsStateDir = (): string => join(expandHome(process.env.SBX_STATE_DIR ?? "~/.local/state/sbx"), "nitro")

/** Read a best-effort JSON cache file from disk, returning `null` if missing or malformed. */
export const readDiskCache = <T>(filePath: string): T | null => {
  try {
    return JSON.parse(readFileSync(filePath, "utf8")) as T
  } catch {
    return null
  }
}

/** Atomically write a JSON cache file to disk with `0600` permissions, ignoring non-fatal I/O errors. */
export const writeDiskCache = (filePath: string, value: unknown): void => {
  try {
    mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 })
    const tmp = `${filePath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`
    writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 })
    renameSync(tmp, filePath)
  } catch {
    // Disk cache writes are strictly best-effort.
  }
}

const diskCredsPath = (profile: string | undefined): string => {
  const configFile = expandHome(process.env.AWS_CONFIG_FILE ?? "~/.aws/config")
  const credsFile = expandHome(process.env.AWS_SHARED_CREDENTIALS_FILE ?? "~/.aws/credentials")
  const keyHash = sha256(
    JSON.stringify({
      profile: profile ?? process.env.AWS_PROFILE ?? process.env.AWS_DEFAULT_PROFILE ?? "",
      // Left out when unset, so that everyone else's cached credentials keep their name.
      webIdentity: process.env.AWS_WEB_IDENTITY_TOKEN_FILE ? [process.env.AWS_WEB_IDENTITY_TOKEN_FILE, process.env.AWS_ROLE_ARN ?? ""] : undefined,
      configFile,
      configStamp: fileStamp(configFile),
      credsFile,
      credsStamp: fileStamp(credsFile),
      containerUri: process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI ?? process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI ?? "",
    }),
  ).slice(0, 16)
  return join(awsStateDir(), `aws-creds-${keyHash}.json`)
}

const isFresh = (creds: AwsCredentials, now: Date) => !creds.Expiration || Date.parse(creds.Expiration) - now.getTime() > EXPIRING_SOON_MS

const isFreshDiskCreds = (entry: { readonly creds?: AwsCredentials; readonly cachedAt?: number } | null, now: Date): entry is { readonly creds: AwsCredentials; readonly cachedAt: number } => {
  if (!entry?.creds?.AccessKeyId || !entry.creds.SecretAccessKey) return false
  if (entry.creds.Expiration) return isFresh(entry.creds, now)
  return typeof entry.cachedAt === "number" && now.getTime() - entry.cachedAt < STATIC_CREDS_TTL_MS
}

const lastLine = (text: string) => text.trim().split("\n").pop()?.slice(0, 300).replace(/\.$/, "") ?? ""

const runExportCredentials = async (profile: string | undefined, execFn: AwsExecFn): Promise<AwsCredentials> => {
  const args = ["configure", "export-credentials", "--format", "process", ...(profile ? ["--profile", profile] : [])]
  const out = await execFn("aws", args, { timeoutMs: 60_000 })
  if (out.timedOut) {
    throw new AwsExportError("the aws CLI did not answer within a minute", { code: out.code, stderr: out.stderr, timedOut: true })
  }
  if (out.code === -1) {
    throw new AwsExportError(`the aws CLI did not start (${lastLine(out.stderr) || "is it installed?"})`, { code: -1, stderr: out.stderr })
  }
  if (out.code !== 0) {
    throw new AwsExportError(lastLine(out.stderr) || `aws exited ${out.code}`, { code: out.code, stderr: out.stderr })
  }
  let parsed: AwsCredentials
  try {
    parsed = JSON.parse(out.stdout) as AwsCredentials
  } catch {
    throw new AwsExportError("the aws CLI did not print JSON credentials", { code: 1, stderr: out.stdout })
  }
  if (!parsed?.AccessKeyId || !parsed?.SecretAccessKey) {
    throw new AwsExportError("the aws CLI gave no credentials", { code: 1, stderr: out.stderr })
  }
  return parsed
}

/** Forget cached credentials for `profile` (e.g., after AWS refuses them as expired). */
export const invalidateAwsCredentials = (profile?: string): void => {
  credentialCache.delete(cacheKey(profile))
  imdsFailedUntil = 0
  try {
    rmSync(diskCredsPath(profile), { force: true })
  } catch {
    // ignore
  }
}

/**
 * Load AWS credentials in-process and on disk across short-lived CLI invocations. On EC2/EKS hosts
 * without explicit AWS profiles, tries ECS/EKS Pod Identity container credentials or direct IMDSv2
 * HTTP before spawning the Python `aws` CLI. Custom `execFn` callers bypass caches.
 */
export const exportAwsCredentials = async (
  profile?: string,
  execFn?: AwsExecFn,
  options: {
    readonly now?: () => Date
    readonly allowEnv?: boolean
    readonly imdsEndpoint?: string
    readonly imdsFetch?: typeof fetch
  } = {},
): Promise<AwsCredentials> => {
  const nowFn = options.now ?? (() => new Date())
  const now = nowFn()
  const useEnv = options.allowEnv ?? !execFn
  if (useEnv && !profile && process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY) {
    return {
      AccessKeyId: process.env.AWS_ACCESS_KEY_ID,
      SecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
      ...(process.env.AWS_SESSION_TOKEN ? { SessionToken: process.env.AWS_SESSION_TOKEN } : {}),
    }
  }
  const canTryContainer =
    useEnv &&
    !profile &&
    !process.env.AWS_PROFILE &&
    !process.env.AWS_DEFAULT_PROFILE &&
    options.imdsEndpoint === undefined &&
    Boolean(process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim() || process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim())
  const hasExplicitCredSource =
    Boolean(profile) ||
    Boolean(process.env.AWS_PROFILE) ||
    Boolean(process.env.AWS_DEFAULT_PROFILE) ||
    Boolean(process.env.AWS_WEB_IDENTITY_TOKEN_FILE) ||
    Boolean(process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI) ||
    Boolean(process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI) ||
    isImdsDisabled()
  const canTryImds =
    !hasExplicitCredSource &&
    (options.imdsEndpoint !== undefined || (!execFn && now.getTime() >= imdsFailedUntil && isEc2Host() && !hasSharedCredentialsFile() && !hasAwsCredentialConfig()))
  if (execFn) {
    if (canTryContainer) {
      const containerCreds = await fetchContainerCredentials()
      if (containerCreds && isFresh(containerCreds, now)) return containerCreds
    }
    if (canTryImds) {
      const imds = await fetchImdsCredentials({ endpoint: options.imdsEndpoint, fetchFn: options.imdsFetch })
      if (imds && isFresh(imds, now)) return imds
    }
    return runExportCredentials(profile, execFn)
  }
  const key = cacheKey(profile)
  const pending = credentialCache.get(key)
  if (pending) {
    const resolved = await pending.catch(() => undefined)
    if (resolved && isFresh(resolved, now)) return resolved
    if (credentialCache.get(key) === pending) credentialCache.delete(key)
    const current = credentialCache.get(key)
    if (current) return current
  }
  const diskPath = diskCredsPath(profile)
  const loading = (async () => {
    const onDisk = readDiskCache<{ readonly creds?: AwsCredentials; readonly cachedAt?: number }>(diskPath)
    if (isFreshDiskCreds(onDisk, nowFn())) return onDisk.creds
    if (canTryContainer) {
      const containerCreds = await fetchContainerCredentials()
      if (containerCreds && isFresh(containerCreds, nowFn())) {
        writeDiskCache(diskPath, { creds: containerCreds, cachedAt: nowFn().getTime() })
        return containerCreds
      }
    }
    if (canTryImds) {
      const imds = await fetchImdsCredentials({ endpoint: options.imdsEndpoint, fetchFn: options.imdsFetch })
      if (imds && isFresh(imds, nowFn())) {
        writeDiskCache(diskPath, { creds: imds, cachedAt: nowFn().getTime() })
        return imds
      }
      if (!options.imdsEndpoint) imdsFailedUntil = nowFn().getTime() + IMDS_RETRY_BACKOFF_MS
    }
    const exported = await runExportCredentials(profile, runLocal)
    writeDiskCache(diskPath, { creds: exported, cachedAt: nowFn().getTime() })
    return exported
  })().catch((cause) => {
    if (credentialCache.get(key) === loading) credentialCache.delete(key)
    throw cause
  })
  credentialCache.set(key, loading)
  return loading
}
