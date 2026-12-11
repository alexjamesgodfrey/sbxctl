/**
 * A database's sign-in, kept in AWS Secrets Manager or GCP Secret Manager rather than in the URL:
 * `<PREFIX>_SECRET` names the secret (an AWS secret name/ARN, `projects/<project>/secrets/<id>`,
 * or `gcp:<id>`), on the machine that uses the database (a control plane), and `<PREFIX>_URL` says
 * where the database is without a password in it.
 *
 * The secret is either a whole URL, or JSON with `username` and `password` (what RDS keeps when
 * it manages a database's password itself), and `host`, `port`, `dbname` where the URL does not
 * say them. It is read once per process, with the `aws` or `gcloud` CLI and the machine's own
 * identity, so a rotated password is picked up by the next command.
 */
import { spawnSync } from "node:child_process"
import { envOf } from "../core/context.ts"

const read = new Map<string, string>()

export type Run = (args: ReadonlyArray<string>) => { status: number | null; stdout: string; stderr: string }
const aws: Run = (args) => {
  const ran = spawnSync("aws", [...args], { encoding: "utf8", timeout: 30_000 })
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? (ran.error ? ran.error.message : "") }
}
const gcloud: Run = (args) => {
  const ran = spawnSync("gcloud", [...args], { encoding: "utf8", timeout: 30_000 })
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? (ran.error ? ran.error.message : "") }
}

const curlGet = (url: string, headers: ReadonlyArray<string>): string => {
  const args = ["-fsS", "--max-time", "5", ...headers.flatMap((h) => ["-H", h]), url]
  const ran = spawnSync("curl", args, { encoding: "utf8", timeout: 10_000 })
  if (ran.status !== 0) {
    const why = (ran.stderr ?? "").trim().split("\n").pop() || (ran.error ? ran.error.message : `exit ${ran.status}`)
    throw new Error(why)
  }
  return ran.stdout ?? ""
}

const readGcpViaMetadata = (project: string | undefined, secret: string, version: string): string => {
  const metaHost = envOf("GCE_METADATA_HOST")?.trim() || "metadata.google.internal"
  const metaHeader = ["Metadata-Flavor: Google"]
  let token = envOf("GOOGLE_OAUTH_ACCESS_TOKEN")?.trim()
  if (!token) {
    if (metaHost === "off") throw new Error("gcloud CLI is unavailable and GCE_METADATA_HOST=off")
    const tokenRaw = curlGet(`http://${metaHost}/computeMetadata/v1/instance/service-accounts/default/token`, metaHeader)
    const tokenJson = JSON.parse(tokenRaw) as { access_token?: unknown }
    if (typeof tokenJson.access_token !== "string" || !tokenJson.access_token) throw new Error("GCE metadata returned no access_token")
    token = tokenJson.access_token
  }
  const resolvedProject =
    project ||
    envOf("GCP_PROJECT")?.trim() ||
    (metaHost !== "off" ? curlGet(`http://${metaHost}/computeMetadata/v1/project/project-id`, metaHeader).trim() : "")
  if (!resolvedProject) throw new Error("could not determine GCP project for secret")
  const url = `https://secretmanager.googleapis.com/v1/projects/${encodeURIComponent(resolvedProject)}/secrets/${encodeURIComponent(secret)}/versions/${encodeURIComponent(version)}:access`
  const payload = JSON.parse(curlGet(url, [`Authorization: Bearer ${token}`])) as { payload?: { data?: unknown } }
  if (typeof payload.payload?.data !== "string") throw new Error("Secret Manager returned no payload data")
  return Buffer.from(payload.payload.data, "base64").toString("utf8").trim()
}

const GCP_FULL_RE = /^projects\/([^/]+)\/secrets\/([^/]+)(?:\/versions\/([^/]+))?$/
const GCP_SHORT_RE = /^gcp:([A-Za-z0-9_-]+)(?:\/versions\/([A-Za-z0-9_-]+))?$/

/** The URL, with what the secret named by `<prefix>_SECRET` adds; the URL as it was when there is none. */
export const withDatabaseSecret = (prefix: string, url: string | undefined, run?: Run): string | undefined => {
  const name = envOf(`${prefix}_SECRET`)?.trim()
  if (!name) return url
  let value = read.get(name)
  if (value === undefined) {
    const gcpFull = GCP_FULL_RE.exec(name)
    const gcpShort = GCP_SHORT_RE.exec(name)
    if (gcpFull || gcpShort) {
      const project = gcpFull ? gcpFull[1]! : envOf("GOOGLE_CLOUD_PROJECT") ?? envOf("GCLOUD_PROJECT") ?? envOf("CLOUDSDK_CORE_PROJECT")
      const secret = gcpFull ? gcpFull[2]! : gcpShort![1]!
      const version = (gcpFull ? gcpFull[3] : gcpShort![2]) ?? "latest"
      const args = ["secrets", "versions", "access", version, "--secret", secret, ...(project ? ["--project", project] : [])]
      const ran = (run ?? gcloud)(args)
      if (ran.status === 0) {
        value = ran.stdout.trim()
      } else if (!run && ran.status === null) {
        try {
          value = readGcpViaMetadata(project, secret, version)
        } catch (cause) {
          const why = cause instanceof Error ? cause.message : String(cause)
          throw new Error(`${prefix}_SECRET: could not read ${name} from GCP Secret Manager: ${why}`)
        }
      } else {
        const why = ran.stderr.trim().split("\n").pop() || `exit ${ran.status}`
        throw new Error(`${prefix}_SECRET: could not read ${name} from GCP Secret Manager: ${why}`)
      }
    } else {
      const region = /^arn:aws[a-z-]*:secretsmanager:([a-z0-9-]+):/.exec(name)?.[1] ?? envOf("AWS_REGION") ?? envOf("AWS_DEFAULT_REGION")
      const ran = (run ?? aws)(["secretsmanager", "get-secret-value", "--secret-id", name, "--query", "SecretString", "--output", "text", ...(region ? ["--region", region] : [])])
      if (ran.status !== 0) {
        const why = ran.stderr.trim().split("\n").pop() || `exit ${ran.status}`
        throw new Error(`${prefix}_SECRET: could not read ${name} from Secrets Manager: ${why}`)
      }
      value = ran.stdout.trim()
    }
    read.set(name, value)
  }
  if (/^[a-z]+:\/\//i.test(value)) return value
  let parts: { username?: unknown; password?: unknown; host?: unknown; port?: unknown; dbname?: unknown; engine?: unknown }
  try {
    parts = JSON.parse(value) as typeof parts
  } catch {
    throw new Error(`${prefix}_SECRET: ${name} is neither a URL nor JSON with username and password`)
  }
  if (typeof parts.username !== "string" || typeof parts.password !== "string") throw new Error(`${prefix}_SECRET: ${name} has no username and password`)
  const base = url?.trim() || (typeof parts.host === "string" ? `postgres://${parts.host}:${parts.port ?? 5432}/${typeof parts.dbname === "string" ? parts.dbname : "postgres"}` : "")
  if (!base) throw new Error(`${prefix}_URL says where the database is (postgres://HOST:5432/NAME), and ${name} does not`)
  const at = new URL(base)
  at.username = encodeURIComponent(parts.username)
  at.password = encodeURIComponent(parts.password)
  return at.toString()
}
