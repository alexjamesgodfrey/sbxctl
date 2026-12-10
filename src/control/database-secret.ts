/**
 * A database's sign-in, kept in AWS Secrets Manager rather than in the URL: `<PREFIX>_SECRET`
 * names the secret (or its ARN), on the machine that uses the database (a control plane), and
 * `<PREFIX>_URL` says where the database is without a password in it.
 *
 * The secret is either a whole URL, or JSON with `username` and `password` (what RDS keeps when
 * it manages a database's password itself), and `host`, `port`, `dbname` where the URL does not
 * say them. It is read once per process, with the aws CLI and the machine's own role, so a
 * password RDS rotates is picked up by the next command.
 */
import { spawnSync } from "node:child_process"
import { envOf } from "../core/context.ts"

const read = new Map<string, string>()

export type Run = (args: ReadonlyArray<string>) => { status: number | null; stdout: string; stderr: string }
const aws: Run = (args) => {
  const ran = spawnSync("aws", [...args], { encoding: "utf8", timeout: 30_000 })
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? (ran.error ? ran.error.message : "") }
}

/** The URL, with what the secret named by `<prefix>_SECRET` adds; the URL as it was when there is none. */
export const withDatabaseSecret = (prefix: string, url: string | undefined, run: Run = aws): string | undefined => {
  const name = envOf(`${prefix}_SECRET`)?.trim()
  if (!name) return url
  const region = /^arn:aws[a-z-]*:secretsmanager:([a-z0-9-]+):/.exec(name)?.[1] ?? envOf("AWS_REGION") ?? envOf("AWS_DEFAULT_REGION")
  let value = read.get(name)
  if (value === undefined) {
    const ran = run(["secretsmanager", "get-secret-value", "--secret-id", name, "--query", "SecretString", "--output", "text", ...(region ? ["--region", region] : [])])
    if (ran.status !== 0) throw new Error(`${prefix}_SECRET: could not read ${name} from Secrets Manager: ${ran.stderr.trim().split("\n").pop() ?? `exit ${ran.status}`}`)
    value = ran.stdout.trim()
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
