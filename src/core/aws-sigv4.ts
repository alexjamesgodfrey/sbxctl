/**
 * Shared AWS SigV4 signing, in-process credential caching (`aws configure export-credentials`),
 * and EKS token presigning (`k8s-aws-v1.`) so callers make direct HTTPS requests without
 * spawning the Python-based `aws` CLI on every operation.
 */
import { createHash, createHmac } from "node:crypto"
import { run as runLocal, type RunResult } from "./host.ts"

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

/**
 * Whether direct AWS HTTPS calls are safe to use in this process. Custom endpoint overrides or
 * custom CA bundles stay on the `aws` CLI so we never bypass an operator's proxy or endpoint.
 */
export const canUseDirectAwsHttp = (): boolean => !process.env.AWS_ENDPOINT_URL && !process.env.AWS_CA_BUNDLE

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

const credentialCache = new Map<string, Promise<AwsCredentials>>()
const EXPIRING_SOON_MS = 60_000

const cacheKey = (profile: string | undefined) => profile ?? ""

const isFresh = (creds: AwsCredentials, now: Date) => !creds.Expiration || Date.parse(creds.Expiration) - now.getTime() > EXPIRING_SOON_MS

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
}

/**
 * Load AWS credentials in-process, caching across subsystems within this CLI invocation when using
 * the default local `aws` CLI runner. Custom `execFn` callers bypass the module-level cache so tests
 * stay isolated.
 */
export const exportAwsCredentials = async (
  profile?: string,
  execFn?: AwsExecFn,
  options: { readonly now?: () => Date; readonly allowEnv?: boolean } = {},
): Promise<AwsCredentials> => {
  const now = (options.now ?? (() => new Date()))()
  const useEnv = options.allowEnv ?? !execFn
  if (useEnv && !profile && process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY) {
    return {
      AccessKeyId: process.env.AWS_ACCESS_KEY_ID,
      SecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
      ...(process.env.AWS_SESSION_TOKEN ? { SessionToken: process.env.AWS_SESSION_TOKEN } : {}),
    }
  }
  if (execFn) {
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
  const loading = runExportCredentials(profile, runLocal).catch((cause) => {
    if (credentialCache.get(key) === loading) credentialCache.delete(key)
    throw cause
  })
  credentialCache.set(key, loading)
  return loading
}
