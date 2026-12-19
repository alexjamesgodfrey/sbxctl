#!/usr/bin/env bun
/**
 * Run keys for a matrix config (control.ts): one for each of its profiles, registered there by its
 * digest alone, and handed to whoever starts the runs. Run it signed in to the control plane as an
 * admin who may submit runs on those profiles (`sbx login URL`).
 *
 *   bun test/matrix/keys.ts --config matrix.json --name NAME --to secret     kept in the config's keySecret (AWS)
 *   bun test/matrix/keys.ts --config matrix.json --name NAME --to stdout | gh secret set SBX_MATRIX_RUN_KEY --repo OWNER/REPO
 *   bun test/matrix/keys.ts --config matrix.json --name NAME --revoke
 *
 * NAME tells the holders apart on each profile (a CI job's keys, people's), so that one holder's
 * keys are revoked without touching another's. A name in use is refused unless --rotate, which
 * revokes its keys first. --to stdout writes the keys only into a pipe, never onto a terminal.
 */
import { spawnSync } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"
import { parseArgs } from "node:util"
import { readConfig, type MatrixConfig } from "./control.ts"

/** A new run key: `sbxrun_` and 32 random bytes, base64url. */
export const newRunKey = () => `sbxrun_${randomBytes(32).toString("base64url")}`

export const NAME_RE = /^[a-z][a-z0-9-]{0,47}$/

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex")

/** One request to the control plane's run-key routes, as the signed-in admin. */
export type KeyCall = (method: "PUT" | "DELETE", path: string, body?: unknown) => Promise<{ readonly ok: boolean; readonly status: number; readonly error?: string }>

/** A caller of the control plane with the headers of this machine's sign-in (client.ts). */
export const callerOf =
  (url: string, signIn: Readonly<Record<string, string>>, http: typeof fetch = fetch): KeyCall =>
  async (method, path, body) => {
    const res = await http(`${url.replace(/\/+$/, "")}${path}`, {
      method,
      headers: { ...signIn, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const doc = (await res.json().catch(() => ({}))) as { error?: unknown }
    return { ok: res.ok, status: res.status, ...(typeof doc.error === "string" ? { error: doc.error } : {}) }
  }

const keyPath = (profile: string, name: string) => `/v1/profiles/${encodeURIComponent(profile)}/run-keys/${encodeURIComponent(name)}`

/** Take NAME's key off each profile. One it never had is fine. */
export const revokeKeys = async (config: MatrixConfig, name: string, call: KeyCall): Promise<void> => {
  for (const entry of config.profiles) {
    const res = await call("DELETE", keyPath(entry.profile, name))
    if (!res.ok && res.status !== 404) throw new Error(`${entry.profile}: revoking ${name}: ${res.status} ${res.error ?? ""}`.trim())
  }
}

/**
 * A new key for each profile, registered there as NAME by its SHA-256 (the key itself is never
 * sent). The keys, by profile. A profile that refuses stops it, and says which have the new key.
 */
export const makeKeys = async (config: MatrixConfig, name: string, call: KeyCall, options: { readonly rotate?: boolean } = {}): Promise<Record<string, string>> => {
  if (options.rotate) await revokeKeys(config, name, call)
  const keys: Record<string, string> = {}
  for (const entry of config.profiles) {
    const key = newRunKey()
    const res = await call("PUT", keyPath(entry.profile, name), { sha256: sha256(key) })
    if (!res.ok) {
      const done = Object.keys(keys)
      const hint = res.status === 409 && /in use/i.test(res.error ?? "") ? ` (--rotate replaces ${name}'s keys)` : ""
      throw new Error(`${entry.profile}: ${res.status} ${res.error ?? ""}`.trim() + hint + (done.length ? `; ${done.join(", ")} already have a new key nobody holds: run it again with --rotate` : ""))
    }
    keys[entry.profile] = key
  }
  return keys
}

const lastLine = (text: string) => text.trim().split("\n").pop()?.slice(0, 300) ?? ""

/**
 * Keep the keys as the value of the config's AWS secret, made when it isn't there. The value goes
 * to the aws CLI in a file only this user can read, removed right after: never on its command line.
 */
export const keepInSecret = (secret: NonNullable<MatrixConfig["keySecret"]>, keys: Readonly<Record<string, string>>): "updated" | "created" => {
  const dir = mkdtempSync(join(tmpdir(), "sbx-matrix-keys-"))
  const file = join(dir, "keys.json")
  try {
    writeFileSync(file, JSON.stringify(keys), { mode: 0o600 })
    const where = ["--region", secret.region ?? "us-west-2", ...(secret.profile ? ["--profile", secret.profile] : [])]
    const aws = (args: string[]) => spawnSync("aws", [...args, ...where], { encoding: "utf8" })
    const put = aws(["secretsmanager", "put-secret-value", "--secret-id", secret.name, "--secret-string", `file://${file}`])
    if (put.status === 0) return "updated"
    if (!/ResourceNotFoundException/.test(put.stderr ?? "")) throw new Error(`keeping them in ${secret.name}: ${lastLine(put.stderr ?? "") || `aws exited ${put.status}`}`)
    const made = aws(["secretsmanager", "create-secret", "--name", secret.name, "--description", "Run keys of the plugin matrix (sbxctl test/matrix/keys.ts): each can only start its profile's runs", "--secret-string", `file://${file}`])
    if (made.status !== 0) throw new Error(`making ${secret.name}: ${lastLine(made.stderr ?? "") || `aws exited ${made.status}`}`)
    return "created"
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

if (import.meta.main) {
  const { values } = parseArgs({
    args: Bun.argv.slice(2),
    strict: true,
    options: {
      config: { type: "string" },
      name: { type: "string" },
      to: { type: "string" },
      rotate: { type: "boolean" },
      revoke: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  })
  const usage = () => readFileSync(import.meta.path, "utf8").split("\n").slice(2, 13).map((l) => l.replace(/^ \* ?/, "")).join("\n")
  if (values.help || !values.config || !values.name) {
    console.error(usage())
    process.exit(values.help ? 0 : 2)
  }
  const say = (line: string) => console.error(`matrix keys: ${line}`)
  const fail = (line: string, code = 1): never => {
    say(line)
    process.exit(code)
  }
  const name = values.name
  if (!NAME_RE.test(name)) fail(`--name is lowercase letters, digits and hyphens, up to 48, starting with a letter: not ${JSON.stringify(name)}`, 2)
  const config = await readConfig(isAbsolute(values.config) ? values.config : resolve(process.cwd(), values.config)).catch((cause: unknown) =>
    fail(`--config: ${cause instanceof Error ? cause.message : String(cause)}`, 2),
  )
  if (!values.revoke) {
    if (values.to !== "secret" && values.to !== "stdout") fail("--to secret (the config's keySecret) or --to stdout (into a pipe), or --revoke", 2)
    if (values.to === "stdout" && process.stdout.isTTY) fail("--to stdout writes the keys only into a pipe, as | gh secret set NAME --repo OWNER/REPO: they are never shown", 2)
    if (values.to === "secret" && !config.keySecret) fail(`${values.config} names no keySecret to keep them in`, 2)
  }
  const { signInHeaders } = await import("../../src/control/client.ts")
  const signIn = await signInHeaders(config.url).catch(() => ({}) as Record<string, string>)
  if (!signIn.authorization) fail(`not signed in to ${config.url}: sbx login ${config.url}, as an admin of these profiles`)
  const call = callerOf(config.url, signIn)
  const profiles = config.profiles.map((p) => p.profile).join(", ")
  try {
    if (values.revoke) {
      await revokeKeys(config, name, call)
      say(`revoked ${name} on ${profiles}`)
      process.exit(0)
    }
    const keys = await makeKeys(config, name, call, { rotate: values.rotate === true })
    say(`registered ${name} on ${profiles}`)
    if (values.to === "stdout") process.stdout.write(`${JSON.stringify(keys)}\n`)
    else say(`kept in ${config.keySecret!.name} (${keepInSecret(config.keySecret!, keys)}): control.ts reads it when ${config.keyEnv ?? "SBX_MATRIX_RUN_KEY"} isn't set`)
  } catch (cause) {
    fail(cause instanceof Error ? cause.message : String(cause))
  }
}
