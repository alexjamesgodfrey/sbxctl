/**
 * The three requests the S3 knowledge store makes (list, get, put), signed and sent from this
 * process, so that none of them starts the `aws` CLI. The CLI is still who signs people in: it
 * hands over the credentials of whatever sign-in it finds, once until they run out
 * (`exportAwsCredentials`).
 *
 * What the CLI does by itself and is done here too: go to the bucket's own region when it is
 * another one, wait and try again when S3 is busy or the connection breaks, ask for new
 * credentials when these ran out, and allow for a clock that is wrong. What isn't done here
 * (`needsCli`) goes on through the CLI.
 */
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { awsEndpointDomain, readAwsCaBundle, rfc3986, signAwsRequest, type AwsCredentials } from "../core/aws-sigv4.ts"
import { expandHome } from "../core/host.ts"

/** An object as a listing or a write names it. `modified` in ms; none for one written just now. */
export interface S3Object {
  readonly etag: string
  readonly size: number
  readonly modified?: number
}

export type S3Fetch = (url: string, init: RequestInit & { readonly tls?: { readonly ca?: string }; readonly decompress?: boolean }) => Promise<Response>

export interface S3RequestsOptions {
  readonly bucket: string
  readonly region: string
  /** The sign-in's credentials; other ones than `refused`, when S3 took those for run out. */
  readonly credentials: (refused?: AwsCredentials) => Promise<AwsCredentials>
  readonly fetch?: S3Fetch
  /** How long S3 may say nothing, in ms. */
  readonly quietMs?: number
  /** The first wait before a request is made again, in ms: each one after is twice as long. */
  readonly waitMs?: number
}

/** S3 said no. `code` is its own name for why: "AccessDenied". */
export class S3Error extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message)
  }
}

const QUIET_MS = 30_000
const TRIES = 5
/** Requests at once: a store of thousands is neither read one by one nor all together. */
const AT_ONCE = 16
/** The slowest upload that is waited for, in bytes a second. */
const SLOWEST = 50_000

const ENV_OF_THE_CLI = ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"]
const CONFIG_OF_THE_CLI = /^\s*(endpoint_url|services|ca_bundle|use_fips_endpoint|use_dualstack_endpoint|use_accelerate_endpoint|addressing_style|signature_version)\s*=/m

/**
 * Whether this machine's AWS settings ask for something only the `aws` CLI does: an endpoint of
 * one's own, FIPS, a CA that isn't a readable AWS_CA_BUNDLE, a partition with names of its own.
 * Any profile's settings count, not only the one used: at worst the CLI does it, as it can.
 */
export const needsCli = (region: string): boolean => {
  if (ENV_OF_THE_CLI.some((name) => process.env[name]?.trim())) return true
  if (process.env.AWS_CA_BUNDLE?.trim() ? !readAwsCaBundle() : process.env.REQUESTS_CA_BUNDLE?.trim()) return true
  if (/iso|^eusc-/.test(region)) return true
  return [process.env.AWS_CONFIG_FILE ?? "~/.aws/config", process.env.AWS_SHARED_CREDENTIALS_FILE ?? "~/.aws/credentials"].some((path) => {
    try {
      return CONFIG_OF_THE_CLI.test(readFileSync(expandHome(path), "utf8"))
    } catch {
      return false
    }
  })
}

const xmlText = (text: string) =>
  text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(lt|gt|quot|apos|amp));/gi, (_, hex, dec, name) =>
    hex ? String.fromCodePoint(parseInt(hex, 16)) : dec ? String.fromCodePoint(Number(dec)) : { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" }[String(name).toLowerCase()]!,
  )
const tag = (xml: string, name: string): string | undefined => {
  const found = new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml)
  return found ? xmlText(found[1]!) : undefined
}
const message = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

export const s3Requests = (options: S3RequestsOptions) => {
  const { bucket } = options
  const send: S3Fetch = options.fetch ?? ((url, init) => fetch(url, init as RequestInit))
  const quietMs = options.quietMs ?? QUIET_MS
  let region = options.region
  let clockOff = 0

  let busy = 0
  const waiting: Array<() => void> = []
  const inTurn = async <A>(work: () => Promise<A>): Promise<A> => {
    if (busy >= AT_ONCE) await new Promise<void>((go) => waiting.push(go))
    else busy++
    try {
      return await work()
    } finally {
      const next = waiting.shift()
      if (next) next()
      else busy--
    }
  }

  /** The bucket's address. One with a dot in its name goes in the path: no certificate covers it as a host. */
  const address = (path: string) => {
    const host = `s3.${region}.${awsEndpointDomain(region)}`
    return bucket.includes(".") ? `https://${host}/${bucket}${path}` : `https://${bucket}.${host}${path}`
  }

  interface Answer {
    readonly status: number
    readonly headers: Headers
    readonly body: Buffer
  }

  /** One request, sent once. It fails when S3 goes quiet, or when the body is cut short. */
  const once = async (method: string, path: string, credentials: AwsCredentials, body?: Buffer, type?: string): Promise<Answer> => {
    const signed = signAwsRequest({
      method,
      url: address(path),
      region,
      service: "s3",
      credentials,
      // The checksum is what a bucket with object lock asks of a write.
      headers: body ? { "content-type": type!, "content-md5": createHash("md5").update(body).digest("base64") } : {},
      ...(body ? { body: body.toString("utf8") } : {}),
      now: new Date(Date.now() + clockOff),
    })
    const { host: _host, ...headers } = signed.headers
    const ca = readAwsCaBundle()
    const over = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    let late!: (why: Error) => void
    const quiet = new Promise<never>((_, reject) => (late = reject))
    quiet.catch(() => {})
    const heard = (ms: number) => {
      clearTimeout(timer)
      timer = setTimeout(() => {
        const why = new Error("S3 stopped answering")
        late(why)
        over.abort(why)
      }, ms)
    }
    const work = async (): Promise<Answer> => {
      const response = await send(signed.url, {
        method,
        headers: { ...headers, "accept-encoding": "identity" },
        redirect: "manual",
        decompress: false,
        signal: over.signal,
        ...(body ? { body: new Uint8Array(body) } : {}),
        ...(ca ? { tls: { ca } } : {}),
      })
      const parts: Uint8Array[] = []
      let size = 0
      if (response.body) {
        const reader = response.body.getReader()
        for (;;) {
          heard(quietMs)
          const { done, value } = await reader.read()
          if (done) break
          parts.push(value)
          size += value.byteLength
        }
      }
      const length = response.headers.get("content-length")
      if (method !== "HEAD" && length !== null && Number(length) !== size) throw new Error(`the connection broke after ${size} of ${length} bytes`)
      return { status: response.status, headers: response.headers, body: Buffer.concat(parts) }
    }
    heard(quietMs + ((body?.byteLength ?? 0) / SLOWEST) * 1000)
    try {
      return await Promise.race([work(), quiet])
    } finally {
      clearTimeout(timer)
    }
  }

  /**
   * One request, made until it is answered. Making a write again is safe: it is the whole object.
   * `whole` says whether a good answer's body is all there, for one that doesn't say its length.
   */
  const request = (method: string, path: string, body?: Buffer, type?: string, whole: (text: Buffer) => boolean = () => true): Promise<Answer> =>
    inTurn(async () => {
      let refused: AwsCredentials | undefined
      let renewed = false
      let moved = false
      let clockSet = false
      for (let tries = 1; ; ) {
        const credentials = await options.credentials(refused)
        refused = undefined
        const asked = region
        let failed: Error
        try {
          const answer = await once(method, path, credentials, body, type)
          const { status } = answer
          if (status >= 200 && status < 300) {
            if (whole(answer.body)) return answer
            throw new Error("the connection broke in the middle of a listing")
          }
          const said = answer.body.toString("utf8")
          const code = tag(said, "Code") ?? `HTTP ${status}`
          failed = new S3Error(code, `${code}${tag(said, "Message") ? `: ${tag(said, "Message")}` : ""}`)
          if (!moved && (status === 301 || status === 302 || status === 307 || code === "AuthorizationHeaderMalformed" || code === "IllegalLocationConstraintException")) {
            moved = true
            let there = answer.headers.get("x-amz-bucket-region") ?? tag(said, "Region")
            // Without a name in the answer: a bucket says its region to whoever asks for its head.
            there ??= (await once("HEAD", bucket.includes(".") ? "" : "/", credentials).catch(() => undefined))?.headers.get("x-amz-bucket-region") ?? undefined
            if (there && there !== asked && /^[a-z]{2}(-[a-z]+)+-\d+$/.test(there)) {
              region = there
              continue
            }
            if (region !== asked) continue
          }
          if (!renewed && /^(ExpiredToken|TokenRefreshRequired|InvalidToken|InvalidAccessKeyId|RequestExpired)/.test(code)) {
            renewed = true
            refused = credentials
            continue
          }
          if (!clockSet && code === "RequestTimeTooSkewed") {
            clockSet = true
            const at = Date.parse(answer.headers.get("date") ?? "")
            if (Number.isFinite(at)) {
              clockOff = at - Date.now()
              continue
            }
          }
          if (status < 500 && status !== 429 && code !== "SlowDown" && code !== "RequestTimeout") throw failed
        } catch (cause) {
          if (cause instanceof S3Error) throw cause
          failed = new Error(`could not reach S3 in ${region} (${message(cause)})`)
        }
        if (tries++ >= TRIES) throw failed
        await Bun.sleep((options.waitMs ?? 200) * 2 ** (tries - 2) * (0.5 + Math.random() / 2))
      }
    })

  const pathOf = (key: string) => `/${key.split("/").map(rfc3986).join("/")}`

  return {
    /** Every object whose key starts with `prefix`, put into `found`, which keeps what it has already. */
    list: async (prefix: string, found: Map<string, S3Object>): Promise<void> => {
      let next: string | undefined
      do {
        const query = [...(next ? [["continuation-token", next]] : []), ["encoding-type", "url"], ["list-type", "2"], ["prefix", prefix]]
        const { body } = await request("GET", `${bucket.includes(".") ? "" : "/"}?${query.map(([k, v]) => `${k}=${rfc3986(v!)}`).join("&")}`, undefined, undefined, (page) => page.includes("</ListBucketResult>"))
        const xml = body.toString("utf8")
        const encoded = tag(xml, "EncodingType") === "url"
        for (const [, one] of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
          const raw = tag(one!, "Key") ?? ""
          const key = encoded ? decodeURIComponent(raw.replace(/\+/g, " ")) : raw
          if (found.has(key)) continue
          found.set(key, { etag: (tag(one!, "ETag") ?? "").replace(/"/g, ""), size: Number(tag(one!, "Size")), modified: Date.parse(tag(one!, "LastModified") ?? "") })
        }
        next = tag(xml, "IsTruncated") === "true" ? tag(xml, "NextContinuationToken") : undefined
      } while (next)
    },
    /** The object at `key`, or null when there is none. */
    get: async (key: string): Promise<{ readonly body: Buffer; readonly modified: number } | null> => {
      try {
        const { body, headers } = await request("GET", pathOf(key))
        return { body, modified: Date.parse(headers.get("last-modified") ?? "") }
      } catch (cause) {
        if (cause instanceof S3Error && cause.code === "NoSuchKey") return null
        throw cause
      }
    },
    put: async (key: string, body: Buffer, type: string): Promise<S3Object> => {
      const { headers } = await request("PUT", pathOf(key), body, type)
      return { etag: (headers.get("etag") ?? "").replace(/"/g, ""), size: body.byteLength }
    },
  }
}
