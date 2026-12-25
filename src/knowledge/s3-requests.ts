/**
 * One object of the S3 knowledge store, asked for from this process, so that reading an index
 * doesn't wait for a copy of the whole bucket. It only ever answers what it is sure of. Whatever
 * else happens (a refusal, another region, a proxy's page, a wrong clock, a body cut short, no
 * sign-in) is `undefined`: the `aws` CLI is asked instead, and what it says is what people see.
 */
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { exportAwsCredentials, invalidateAwsCredentials, readAwsCaBundle, rfc3986, signAwsRequest, type AwsExecFn } from "../core/aws-sigv4.ts"
import { currentEnv } from "../core/context.ts"
import { expandHome } from "../core/host.ts"
import { within } from "../core/within.ts"

export type S3Fetch = (url: string, init: RequestInit & { readonly tls?: { readonly ca?: string }; readonly decompress?: boolean }) => Promise<Response>

export interface S3RequestsOptions {
  readonly bucket: string
  readonly region: string
  readonly profile?: string
  /** Stand-ins (tests). */
  readonly run?: AwsExecFn
  readonly fetch?: S3Fetch
  readonly timeoutMs?: number
}

/** How long a request may take before the CLI is asked instead. */
const TIMEOUT_MS = 10_000

const ENV_OF_THE_CLI = ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"]
const CONFIG_OF_THE_CLI = /^\s*(endpoint_url|services|ca_bundle|use_fips_endpoint|use_dualstack_endpoint|use_accelerate_endpoint|addressing_style|signature_version)\s*=/m

/**
 * Whether only the `aws` CLI knows where this bucket is: an endpoint of one's own, FIPS, a CA that
 * isn't a readable AWS_CA_BUNDLE, a region or a bucket with an address of another form. Any
 * profile's settings count, not only the one used.
 */
export const needsCli = (bucket: string, region: string): boolean => {
  if (!/^(af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-\d$/.test(region)) return true
  // A dot isn't covered by S3's certificate; the endings are access points and directory buckets.
  if (bucket.includes(".") || /(-s3alias|--ol-s3|--x-s3)$/.test(bucket)) return true
  const env = currentEnv()
  // A request the control plane answers in its own process can have a sign-in of its own.
  if (Object.keys({ ...env, ...process.env }).some((name) => name.startsWith("AWS_") && env[name] !== process.env[name])) return true
  if (ENV_OF_THE_CLI.some((name) => env[name]?.trim())) return true
  if (env.AWS_CA_BUNDLE?.trim() ? !readAwsCaBundle() : env.REQUESTS_CA_BUNDLE?.trim()) return true
  return [env.AWS_CONFIG_FILE ?? "~/.aws/config", env.AWS_SHARED_CREDENTIALS_FILE ?? "~/.aws/credentials"].some((path) => {
    try {
      return CONFIG_OF_THE_CLI.test(readFileSync(expandHome(path), "utf8"))
    } catch {
      return false
    }
  })
}

/** The keys the layout makes (`part`, core/knowledge.ts). Any other is the CLI's to spell. */
export const isPlainKey = (key: string): boolean => /^v1(\/[A-Za-z0-9_@:+-][A-Za-z0-9._@:+-]*)+$/.test(key)

const md5 = (body: Uint8Array) => createHash("md5").update(body).digest("hex")

export const s3Requests = (options: S3RequestsOptions) => {
  const { bucket, region, profile } = options
  const send: S3Fetch = options.fetch ?? ((url, init) => fetch(url, init as RequestInit))

  const once = async (key: string): Promise<{ readonly status: number; readonly headers: Headers; readonly body: Buffer }> => {
    const credentials = await exportAwsCredentials(profile, options.run, { allowEnv: !options.run })
    // Every sign spelled out: S3 takes a bare "+" for a space.
    const path = key.split("/").map(rfc3986).join("/")
    const { url, headers } = signAwsRequest({ method: "GET", url: `https://${bucket}.s3.${region}.amazonaws.com/${path}`, region, service: "s3", credentials })
    const { host: _host, ...sent } = headers
    const ca = readAwsCaBundle()
    return within(options.timeoutMs ?? TIMEOUT_MS, "S3 did not answer", async (signal) => {
      const response = await send(url, { method: "GET", headers: { ...sent, "accept-encoding": "identity" }, redirect: "manual", decompress: false, signal, ...(ca ? { tls: { ca } } : {}) })
      return { status: response.status, headers: response.headers, body: Buffer.from(await response.arrayBuffer()) }
    })
  }

  return {
    /** The object's text; null when S3 says that there is none; undefined when the CLI has to be asked. */
    get: async (key: string): Promise<string | null | undefined> => {
      for (let tries = 1; tries <= 2; tries++) {
        try {
          const { status, headers, body } = await once(key)
          // Every answer of S3's own has this. A proxy's or a portal's page does not.
          if (!headers.get("x-amz-request-id")) return undefined
          if (status === 200) {
            if (Number(headers.get("content-length") ?? NaN) !== body.byteLength) return undefined
            const etag = (headers.get("etag") ?? "").replace(/"/g, "")
            if (!etag) return undefined
            // The ETag is the body's MD5, but for an object put in parts or encrypted with a key of KMS.
            const plain = /^[0-9a-f]{32}$/.test(etag) && /^(AES256)?$/.test(headers.get("x-amz-server-side-encryption") ?? "") && !headers.has("x-amz-server-side-encryption-customer-algorithm")
            return !plain || md5(body) === etag ? body.toString("utf8") : undefined
          }
          if (status === 404 && body.toString("utf8").includes("<Code>NoSuchKey</Code>")) return null
          // Kept credentials that S3 doesn't take (any more) are not for the next command either.
          if ((status === 400 || status === 403) && !options.run) invalidateAwsCredentials(profile)
          if (status !== 503 && status !== 500) return undefined
        } catch {
          return undefined
        }
        await Bun.sleep(100 + Math.random() * 100)
      }
      return undefined
    },
  }
}
