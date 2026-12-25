/**
 * Webhooks: a service on the internet (GitHub, Stripe, a script) wakes a sandbox, or starts a run
 * of a profile, by a request to this control plane. What a schedule (core/wake.ts) does at a time,
 * a webhook does when something happened.
 *
 *   POST /v1/hooks/<id>   signed with the webhook's secret, as the service signs (plugins/webhooks)
 *
 * A request that is what it says is written down before it is answered (202), and acted on after:
 * a wake takes longer than a service waits. It is done as the person who made the webhook, with
 * what they may do at that time: one who is no longer on the team wakes nothing.
 *
 *   wake   the sandbox comes up as on `sbx up NAME` (one that is awake stays so), and then the
 *          webhook's command, if it has one, runs in it with the request in the file $SBX_INPUT.
 *          What arrives for one sandbox is done one at a time, in the order it came.
 *   schedule  one run of the profile's own [schedule], now (`sbx wake --run`). It takes nothing in,
 *          so what arrives while one is going is all served by the next.
 *   run    the request is submitted to the profile's [endpoint] (profile-runs.ts): its command in
 *          a new sandbox of its own, within the profile's limits.
 *
 * Kept in one SQLite file on the control plane's disk, beside the runs. A secret is kept
 * encrypted with a key made from the control plane's signing key, since checking a signature
 * needs the secret itself; it is shown once, when sbx makes it.
 */
import { Database } from "bun:sqlite"
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from "node:crypto"
import { chmodSync, existsSync, mkdirSync } from "node:fs"
import { dirname, join } from "node:path"
import type { Identity } from "../core/auth.ts"
import { envOf } from "../core/context.ts"
import { STATE_DIR } from "../core/host.ts"
import { runEnds } from "../core/wake.ts"
import type { CommandDone } from "./api/kit.ts"
import { webhookBody } from "../plugins/webhooks/verifiers.ts"
import { resolveSigningKey } from "./sandbox-token.ts"
import type { WebhookVerdict, WebhookVerifier } from "../core/plugin.ts"

/** The largest request a webhook takes. GitHub's for a pull request is about 30 KB. */
export const MAX_WEBHOOK_BYTES = 256 * 1024
/** Requests waiting for one webhook: more are refused (429), and the service sends them again. */
const MAX_WAITING = 100
/** What a webhook does in any hour, unless it says otherwise: whoever can have the service send can wake a sandbox, which is billed. */
export const DEFAULT_PER_HOUR = 60
export const MAX_PER_HOUR = 10_000
const HOUR_MS = 3_600_000
/** What is kept of the requests that are over, for each webhook. */
const KEEP = 200
const KEEP_MS = 14 * 86_400_000
/** The end of what a command printed that is kept with its request. */
const OUTPUT_BYTES = 8 * 1024
/** While the schedule's last run is going, the next is asked for this often, for a day. */
const SCHEDULE_EVERY_MS = 60_000
const SCHEDULE_WAIT_MS = 24 * 3600_000
/** A sandbox someone else is changing is tried again this often, this many times. */
const BUSY_EVERY_MS = 15_000
const BUSY_TRIES = 40
const MAX_ACTIVE = 32
export const DEFAULT_TIMEOUT_MINUTES = 15
export const MAX_TIMEOUT_MINUTES = 60

export const WEBHOOK_NAME = /^[a-z][a-z0-9-]{0,47}$/
const ID = /^[A-Za-z0-9_-]{32}$/

/** Set for a command by the control plane that runs it: where its webhooks are, and where they arrive. */
export const WEBHOOKS_DB = "SBX_WEBHOOKS_DB"
export const WEBHOOKS_URL = "SBX_WEBHOOKS_URL"

export type DeliveryStatus = "queued" | "running" | "succeeded" | "failed" | "ignored"

export interface Webhook {
  readonly id: string
  readonly profile: string
  readonly name: string
  /** Whose it is: what it does is done as them. "" on a machine's own control plane, where nobody signs in. */
  readonly person: string
  readonly email: string
  readonly subject: string
  readonly action: "wake" | "run" | "schedule"
  readonly sandbox: string
  readonly command: string
  readonly timeoutMinutes: number
  /** How many requests it acts on in any hour; 0: no limit. */
  readonly perHour: number
  /** Which verifier checks what arrives (WebhookVerifier.id). */
  readonly verify: string
  readonly header: string
  readonly events: ReadonlyArray<string>
  readonly enabled: boolean
  readonly created: number
  readonly updated: number
}

interface HookRow extends Omit<Webhook, "events" | "enabled"> {
  readonly events: string
  readonly enabled: number
  readonly secret: string
  readonly refusedAt: number
  readonly refusedWhy: string
}
interface DeliveryRow {
  readonly id: string
  readonly hook: string
  readonly key: string
  readonly event: string
  readonly status: DeliveryStatus
  readonly error: string | null
  readonly output: string
  readonly run: string | null
  readonly payload: string
  readonly tries: number
  readonly next: number
  readonly received: number
  readonly ended: number
  readonly test: number
}

const sealKey = (signingKey: string) => Buffer.from(hkdfSync("sha256", signingKey, "", "sbx webhook secrets", 32))
const seal = (secret: string, signingKey: string, id: string): string => {
  const iv = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", sealKey(signingKey), iv)
  cipher.setAAD(Buffer.from(id))
  const sealed = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()])
  return Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString("base64")
}
const unseal = (kept: string, signingKey: string, id: string): string => {
  const raw = Buffer.from(kept, "base64")
  const cipher = createDecipheriv("aes-256-gcm", sealKey(signingKey), raw.subarray(0, 12))
  cipher.setAAD(Buffer.from(id))
  cipher.setAuthTag(raw.subarray(12, 28))
  return Buffer.concat([cipher.update(raw.subarray(28)), cipher.final()]).toString("utf8")
}

/** A new secret, in the form the service takes. */
export const newSecret = (verifier: WebhookVerifier): string => verifier.newSecret?.() ?? randomBytes(32).toString("base64url")

const iso = (ms: number) => new Date(ms).toISOString()
const hookOf = (row: HookRow): Webhook => {
  const { secret: _, refusedAt: __, refusedWhy: ___, events, enabled, ...rest } = row
  return { ...rest, events: JSON.parse(events) as string[], enabled: enabled === 1 }
}

/** Why a service on the internet can't send to this control plane at the address it gives; undefined when it can, as far as that says. */
export const unreachable = (base: string): string | undefined => {
  let url: URL
  try {
    url = new URL(base)
  } catch {
    return undefined
  }
  const local = /^(localhost|.*\.(localhost|local|internal)|127\..*|10\..*|192\.168\..*|172\.(1[6-9]|2\d|3[01])\..*|169\.254\..*|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\..*|\[.*\]|0\.0\.0\.0)$/.test(url.hostname)
  if (local) return `${url.host} is an address only this machine or its network reaches: a service on the internet can't send to it. Whoever runs the control plane gives it a public one (SBX_CONTROL_PUBLIC_URL)`
  return url.protocol === "https:" ? undefined : "this address is not https: most services refuse to send to it, and what is sent can be read on the way"
}

export const deliveryReport = (row: DeliveryRow) => ({
  id: row.id,
  event: row.event || null,
  // Sent by `sbx webhook test`, and not by the service.
  ...(row.test ? { test: true } : {}),
  status: row.status,
  error: row.error,
  ...(row.output ? { output: row.output } : {}),
  ...(row.run ? { run: row.run } : {}),
  receivedAt: iso(row.received),
  endedAt: row.ended ? iso(row.ended) : null,
})

export type WebhookChange = Partial<Pick<Webhook, "action" | "sandbox" | "command" | "timeoutMinutes" | "perHour" | "verify" | "header" | "events" | "enabled">> & { readonly secret?: string }

export const webhooksPath = () => envOf(WEBHOOKS_DB) || join(STATE_DIR, "webhooks.sqlite")

/** The webhooks and what arrived for them. Opened by the control plane, and by each command it runs. */
export const openWebhooks = (path = webhooksPath(), signingKey: () => string = resolveSigningKey, now: () => number = Date.now) => {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const db = new Database(path, { create: true, strict: true })
  if (path !== ":memory:") chmodSync(path, 0o600)
  db.exec(`PRAGMA busy_timeout=5000;
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS hooks (
      id TEXT PRIMARY KEY, profile TEXT NOT NULL, name TEXT NOT NULL, person TEXT NOT NULL, email TEXT NOT NULL, subject TEXT NOT NULL,
      action TEXT NOT NULL, sandbox TEXT NOT NULL, command TEXT NOT NULL, timeoutMinutes INTEGER NOT NULL,
      verify TEXT NOT NULL, header TEXT NOT NULL, events TEXT NOT NULL, secret TEXT NOT NULL, enabled INTEGER NOT NULL,
      created INTEGER NOT NULL, updated INTEGER NOT NULL, refusedAt INTEGER NOT NULL DEFAULT 0, refusedWhy TEXT NOT NULL DEFAULT '',
      UNIQUE(profile,name)
    );
    CREATE TABLE IF NOT EXISTS deliveries (
      id TEXT PRIMARY KEY, hook TEXT NOT NULL, key TEXT NOT NULL, event TEXT NOT NULL, status TEXT NOT NULL, error TEXT,
      output TEXT NOT NULL DEFAULT '', run TEXT, payload TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL DEFAULT 0,
      received INTEGER NOT NULL, ended INTEGER NOT NULL DEFAULT 0, UNIQUE(hook,key)
    );
    CREATE TABLE IF NOT EXISTS acted (hook TEXT NOT NULL, at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS actedAt ON acted(hook,at);
    CREATE INDEX IF NOT EXISTS waiting ON deliveries(status,received);
    CREATE INDEX IF NOT EXISTS history ON deliveries(hook,received);`)

  // Columns since the first version. One process adds them while another opens the same file: each looks under the lock.
  db.transaction(() => {
    for (const [table, column, kind] of [["hooks", "perHour", `INTEGER NOT NULL DEFAULT ${DEFAULT_PER_HOUR}`], ["deliveries", "test", "INTEGER NOT NULL DEFAULT 0"]] as const) {
      if (!db.query<{ name: string }, []>(`PRAGMA table_info(${table})`).all().some((one) => one.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${kind}`)
    }
  }).immediate()

  const rowBy = (id: string) => db.query<HookRow, [string]>("SELECT * FROM hooks WHERE id=?").get(id)
  const rowNamed = (profile: string, name: string) => db.query<HookRow, [string, string]>("SELECT * FROM hooks WHERE profile=? AND name=?").get(profile, name)
  const delivery = (id: string) => db.query<DeliveryRow, [string]>("SELECT * FROM deliveries WHERE id=?").get(id)

  /** Write down a request to act on. The same one again is the one that is there, unless that failed or was passed over: then it is acted on anew. */
  const accept = (
    hook: Webhook,
    key: string,
    event: string,
    payload: string,
    test = false,
  ): { readonly id: string; readonly status: DeliveryStatus; readonly duplicate: boolean } | { readonly refused: string; readonly retryAfter: number } =>
    db.transaction(() => {
      const prior = db.query<DeliveryRow, [string, string]>("SELECT * FROM deliveries WHERE hook=? AND key=?").get(hook.id, key)
      if (prior && prior.status !== "failed" && prior.status !== "ignored") return { id: prior.id, status: prior.status, duplicate: true }
      if (db.query("SELECT 1 FROM deliveries WHERE hook=? AND status='queued' LIMIT 1 OFFSET ?").get(hook.id, MAX_WAITING - 1)) return { refused: `${MAX_WAITING} requests are waiting for this webhook already`, retryAfter: 60 }
      // What the webhook's own person tries is neither held back nor counted.
      if (hook.perHour && !test) {
        db.run("DELETE FROM acted WHERE hook=? AND at<=?", [hook.id, now() - HOUR_MS])
        // The one that has to be an hour old before there is room again.
        const oldest = db.query<{ at: number }, [string, number]>("SELECT at FROM acted WHERE hook=? ORDER BY at DESC LIMIT 1 OFFSET ?").get(hook.id, hook.perHour - 1)
        if (oldest) return { refused: `it acts on ${hook.perHour} requests in an hour, and has`, retryAfter: Math.max(1, Math.ceil((oldest.at + HOUR_MS - now()) / 1000)) }
        db.run("INSERT INTO acted(hook,at) VALUES(?,?)", [hook.id, now()])
      }
      if (prior) db.run("DELETE FROM deliveries WHERE id=?", [prior.id])
      const id = randomUUID()
      db.run("INSERT INTO deliveries(id,hook,key,event,status,payload,received,test) VALUES(?,?,?,?,'queued',?,?,?)", [id, hook.id, key, event, payload, now(), test ? 1 : 0])
      return { id, status: "queued" as const, duplicate: false }
    }).immediate()

  const prune = (hook: string) =>
    db.run(
      `DELETE FROM deliveries WHERE hook=?1 AND status IN ('succeeded','failed','ignored') AND (received<?2 OR id NOT IN
        (SELECT id FROM deliveries WHERE hook=?1 AND status IN ('succeeded','failed','ignored') ORDER BY received DESC, rowid DESC LIMIT ?3))`,
      [hook, now() - KEEP_MS, KEEP],
    )

  return {
    db,
    byId: (id: string) => ((row) => (row ? hookOf(row) : undefined))(ID.test(id) ? rowBy(id) : null),
    named: (profile: string, name: string) => ((row) => (row ? hookOf(row) : undefined))(rowNamed(profile, name)),
    list: (profile: string) => db.query<HookRow, [string]>("SELECT * FROM hooks WHERE profile=? ORDER BY name").all(profile).map(hookOf),
    secretOf: (id: string) => unseal(rowBy(id)!.secret, signingKey(), id),
    add: (hook: Omit<Webhook, "id" | "created" | "updated">, secret: string): Webhook => {
      const id = randomBytes(24).toString("base64url")
      const at = now()
      db.run(
        `INSERT INTO hooks(id,profile,name,person,email,subject,action,sandbox,command,timeoutMinutes,perHour,verify,header,events,secret,enabled,created,updated)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [id, hook.profile, hook.name, hook.person, hook.email, hook.subject, hook.action, hook.sandbox, hook.command, hook.timeoutMinutes, hook.perHour, hook.verify, hook.header, JSON.stringify(hook.events), seal(secret, signingKey(), id), hook.enabled ? 1 : 0, at, at],
      )
      return hookOf(rowBy(id)!)
    },
    change: (id: string, change: WebhookChange): Webhook => {
      const { secret, ...rest } = change
      const fields: Array<[string, string | number]> = Object.entries(rest)
        .filter(([, value]) => value !== undefined)
        .map(([key, value]) => [key, Array.isArray(value) ? JSON.stringify(value) : typeof value === "boolean" ? Number(value) : (value as string | number)])
      if (secret !== undefined) fields.push(["secret", seal(secret, signingKey(), id)], ["refusedAt", 0], ["refusedWhy", ""])
      fields.push(["updated", now()])
      db.run(`UPDATE hooks SET ${fields.map(([key]) => `${key}=?`).join(",")} WHERE id=?`, [...fields.map(([, value]) => value), id])
      return hookOf(rowBy(id)!)
    },
    remove: (id: string) =>
      db.transaction(() => {
        db.run("DELETE FROM deliveries WHERE hook=?", [id])
        db.run("DELETE FROM acted WHERE hook=?", [id])
        db.run("DELETE FROM hooks WHERE id=?", [id])
      })(),
    /** A profile's webhooks go with it, or take its new name. */
    removeProfile: (profile: string) =>
      db.transaction(() => {
        db.run("DELETE FROM deliveries WHERE hook IN (SELECT id FROM hooks WHERE profile=?)", [profile])
        db.run("DELETE FROM acted WHERE hook IN (SELECT id FROM hooks WHERE profile=?)", [profile])
        return db.run("DELETE FROM hooks WHERE profile=?", [profile]).changes
      })(),
    renameProfile: (from: string, to: string) => db.run("UPDATE hooks SET profile=? WHERE profile=?", [to, from]).changes,
    /** Two people who are one (`sbx team merge`): theirs are the other's. */
    renamePerson: (from: string, to: string) => db.run("UPDATE hooks SET person=? WHERE person=?", [to, from]).changes,
    countOf: (person: string) => db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM hooks WHERE person=?").get(person)!.n,
    refused: (id: string, why: string) => db.run("UPDATE hooks SET refusedAt=?,refusedWhy=? WHERE id=?", [now(), why, id]),
    accept,
    ignore: (hook: Webhook, key: string, event: string, why: string, test: boolean) => {
      db.run("INSERT OR IGNORE INTO deliveries(id,hook,key,event,status,error,payload,received,ended,test) VALUES(?,?,?,?,'ignored',?,'',?,?,?)", [randomUUID(), hook.id, key, event, why, now(), now(), test ? 1 : 0])
      prune(hook.id)
    },
    delivery,
    deliveries: (hook: string, limit: number) => db.query<DeliveryRow, [string, number]>("SELECT * FROM deliveries WHERE hook=? ORDER BY received DESC, rowid DESC LIMIT ?").all(hook, limit),
    /** A webhook as it is shown: never its secret. */
    report: (hook: Webhook) => {
      const row = rowBy(hook.id)
      const last = db.query<DeliveryRow, [string]>("SELECT * FROM deliveries WHERE hook=? ORDER BY received DESC, rowid DESC LIMIT 1").get(hook.id)
      const base = envOf(WEBHOOKS_URL) ?? ""
      const warning = unreachable(base)
      return {
        name: hook.name,
        profile: hook.profile,
        url: `${base}/v1/hooks/${hook.id}`,
        ...(warning ? { warning } : {}),
        action: hook.action,
        sandbox: hook.sandbox || null,
        command: hook.command || null,
        timeoutMinutes: hook.command ? hook.timeoutMinutes : null,
        perHour: hook.perHour || null,
        verify: hook.verify,
        header: hook.header || null,
        events: hook.events,
        enabled: hook.enabled,
        owner: hook.person || null,
        createdAt: iso(hook.created),
        updatedAt: iso(hook.updated),
        lastDelivery: last ? deliveryReport(last) : null,
        lastRefused: row?.refusedAt ? { at: iso(row.refusedAt), why: row.refusedWhy } : null,
      }
    },
    /** What there is to do, oldest first. */
    waiting: () => db.query<DeliveryRow, []>("SELECT * FROM deliveries WHERE status='queued' ORDER BY received,rowid").all(),
    following: () => db.query<DeliveryRow, []>("SELECT * FROM deliveries WHERE status='running' AND run IS NOT NULL").all(),
    begin: (id: string) => db.run("UPDATE deliveries SET status='running',tries=tries+1 WHERE id=? AND status='queued'", [id]).changes === 1,
    again: (id: string, at: number) => db.run("UPDATE deliveries SET status='queued',next=? WHERE id=? AND status='running'", [at, id]),
    submitted: (id: string, run: string) => db.run("UPDATE deliveries SET run=?,payload='' WHERE id=? AND status='running'", [run, id]),
    end: (id: string, status: "succeeded" | "failed", error: string | null, output = "") => {
      db.run("UPDATE deliveries SET status=?,error=?,output=?,payload='',ended=? WHERE id=? AND status='running'", [status, error, output, now(), id])
      const row = delivery(id)
      if (row) prune(row.hook)
    },
    /** Those of a webhook that were waiting before one was begun: done with it, when it is a run that takes nothing in. */
    endWaiting: (hook: string, before: number, output: string) => db.run("UPDATE deliveries SET status='succeeded',output=?,payload='',ended=? WHERE hook=? AND status='queued' AND received<=?", [output, now(), hook, before]),
    interrupted: () => db.query<DeliveryRow, []>("SELECT * FROM deliveries WHERE status='running' AND run IS NULL").all(),
    close: () => db.close(),
  }
}
export type Webhooks = ReturnType<typeof openWebhooks>

/** A change made to every webhook of a profile or a person by another command: nothing where there are none. */
export const withKeptWebhooks = <A>(use: (hooks: Webhooks) => A): A | undefined => {
  if (!existsSync(webhooksPath())) return undefined
  const hooks = openWebhooks()
  try {
    return use(hooks)
  } finally {
    hooks.close()
  }
}

// ---------------------------------------------------------------- a request that arrives

/** Headers the command is not given: the secret or a signature, a sign-in, and what the way here added. */
const WITHHELD = /^(authorization|cookie|host|connection|content-length|accept-encoding|via|forwarded|x-forwarded-.*|x-amz.*|cloudfront-.*|cf-.*|.*(signature|token|secret|api-?key).*)$/

/** Read a request's body, up to the limit; null when it is larger. */
const readBody = async (request: Request): Promise<Buffer | null> => {
  if (Number(request.headers.get("content-length") ?? 0) > MAX_WEBHOOK_BYTES) return null
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of (request.body ?? []) as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength
    if (size > MAX_WEBHOOK_BYTES) return null
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

/** Whether a webhook wants an event: `pull_request` is every one of them, `pull_request.opened` that one. */
export const wants = (events: ReadonlyArray<string>, event: string): boolean => !events.length || events.some((one) => event === one || event.startsWith(`${one}.`))

/** What the command finds in $SBX_INPUT. */
export const inputFor = (hook: Pick<Webhook, "name">, delivery: string, event: string, receivedAt: number, headers: Record<string, string>, body: unknown) => ({ webhook: hook.name, delivery, event: event || null, receivedAt: iso(receivedAt), headers, body })

const line = (value: unknown, max: number) => (typeof value === "string" ? value.replace(/\p{Cc}/gu, " ").trim().slice(0, max) : "")
const answer = (status: number, body: Record<string, unknown>) => Response.json(body, { status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } })

/** One request to /v1/hooks/<id>. What it says of a webhook to someone without its secret: nothing. */
export const receiveWebhook = async (
  hooks: Webhooks | undefined,
  id: string,
  request: Request,
  /** The services a profile takes webhooks from; undefined: it takes none. */
  verifiers: (profile: string) => ReadonlyArray<WebhookVerifier> | undefined,
  say: (line: string) => void,
  accepted: () => void,
  /** `test`: from `sbx webhook test`, which alone can say so. */
  { test = false, now = Date.now }: { readonly test?: boolean; readonly now?: () => number } = {},
): Promise<Response> => {
  if (request.method !== "POST") return answer(405, { error: "a webhook takes POST only" })
  const hook = hooks?.byId(id)
  if (!hooks || !hook) return answer(404, { error: "there is no such webhook" })
  const taken = verifiers(hook.profile)
  if (!taken) return answer(403, { error: "webhooks are off here" })
  const verifier = taken.find((one) => one.id === hook.verify)
  if (!verifier) {
    hooks.refused(hook.id, `no plugin of the profile checks requests from "${hook.verify}" any more`)
    return answer(403, { error: "this webhook can't be checked here" })
  }
  const raw = await readBody(request)
  if (!raw) return answer(413, { error: `a webhook takes ${MAX_WEBHOOK_BYTES} bytes at most` })
  let body: unknown
  try {
    body = webhookBody(raw, request.headers.get("content-type") ?? "")
  } catch {
    return answer(400, { error: "the body is not UTF-8 text" })
  }
  let seen: WebhookVerdict
  try {
    seen = await verifier.verify({ secret: hooks.secretOf(hook.id), header: hook.header, headers: request.headers, raw, body, now: now() })
  } catch (cause) {
    // What it threw may say something of the secret: that is for the log.
    say(`webhook ${hook.name} in ${hook.profile}: ${hook.verify}'s check failed: ${cause instanceof Error ? cause.message : String(cause)}`)
    seen = { ok: false, why: "the request could not be checked" }
  }
  // Only true is a yes: a plugin's word is not taken for more than it says.
  if (seen.ok !== true) {
    const why = line(seen.why, 400) || "refused"
    hooks.refused(hook.id, why)
    return answer(401, { error: why })
  }
  if (!hook.enabled) return answer(403, { error: "this webhook is paused" })
  if (seen.reply) return answer(200, { ...seen.reply })
  const event = line(seen.event, 200)
  const key = line(seen.delivery, 200) || randomUUID()
  if (!wants(hook.events, event)) {
    // By the service's own name for it, where that is known: an action of it may be one it hardly ever sends.
    const known = Object.keys(verifier.events ?? {}).filter((one) => wants([one], event)).sort((a, b) => b.length - a.length)[0]
    const name = known ?? event
    const why = `${event ? `${event} arrived` : "it named no event"}, and this webhook takes only ${hook.events.join(", ")}${event ? `. If that is the one it is for: \`sbx webhook change ${hook.name} --event ${name}\`, with an --event for each other it is to keep${known ? ` (${known}: ${verifier.events![known]})` : ""}` : ""}`
    hooks.ignore(hook, key, event, why, test)
    return answer(200, { status: "ignored", event: event || null, why })
  }
  const headers: Record<string, string> = {}
  request.headers.forEach((value, name) => {
    if (!WITHHELD.test(name) && name !== hook.header.toLowerCase()) headers[name] = value
  })
  const kept = hooks.accept(hook, key, event, JSON.stringify(inputFor(hook, key, event, now(), headers, body)), test)
  if ("refused" in kept) {
    hooks.refused(hook.id, `${kept.refused}. What was sent then was not done${/in an hour/.test(kept.refused) ? `: \`sbx webhook change ${hook.name} --per-hour N\` raises that, and every one of them is billed` : ""}`)
    return Response.json({ error: `${kept.refused}: send it again later` }, { status: 429, headers: { "retry-after": String(kept.retryAfter), "cache-control": "no-store" } })
  }
  if (!kept.duplicate) accepted()
  return answer(kept.duplicate ? 200 : 202, { delivery: kept.id, status: kept.status, ...(kept.duplicate ? { duplicate: true } : {}) })
}

// ---------------------------------------------------------------- acting on them

const TWICE = "sbx: this delivery's command was started already"
/** The webhook's command in the sandbox: the request on stdin, in a file it finds as $SBX_INPUT. The sandbox counts as in use while it runs. */
const GUEST = `
set -eu
umask 077
# A connection that loses its answer has the same exec sent again (core/engine.ts): never run twice.
once=/run/sbx
[ -d "$once" ] && [ -w "$once" ] || once=\${TMPDIR:-/tmp}
mkdir "$once/webhook-once-$1" 2>/dev/null || { echo "${TWICE}" >&2; exit 75; }
work=$(mktemp -d)
busy=/run/sbx/activity.d/webhook-$1.sh
trap 'rm -rf -- "$work" "$busy"' EXIT
cat >"$work/input.json"
if [ -d /run/sbx/activity.d ]; then
  printf 'kill -0 %s 2>/dev/null && echo busy || true\\n' "$$" >"$busy"
  chmod 755 "$busy"
fi
export SBX_INPUT="$work/input.json" SBX_WEBHOOK="$2" SBX_WEBHOOK_EVENT="$3" SBX_WEBHOOK_DELIVERY="$1"
# In the main repo's directory, as the start command is; one without a repo has none.
cd "$5" 2>/dev/null || cd
bash -c "$4" </dev/null
`

export interface WebhookActor {
  /** One sbx command, as the webhook's person. */
  readonly execute: (argv: string[], stdin?: string) => Promise<CommandDone>
  /** The sandbox's main directory, when the profile has it and they may see it; undefined: `sbx up` would make one that is not there. */
  readonly workdir: (sandbox: string) => Promise<string | undefined>
  readonly submit: (key: string, input: unknown, tags: Record<string, string>) => { readonly id: string }
  readonly run: (id: string) => { readonly status: string; readonly error: string | null }
}

export const webhookIdentity = (hook: Webhook): Identity | null => (hook.person ? { subject: hook.subject || `sbx-webhook:${hook.person}`, person: hook.person, ...(hook.email ? { email: hook.email } : {}), admin: false } : null)

const lastLine = (done: CommandDone) =>
  done.stderr.trim().split("\n").map((line) => line.trim()).filter(Boolean).at(-1)?.replace(/^sbx(ctl)?: /, "").slice(0, 400) || `exit ${done.exit}`
const tail = (text: string) => {
  const bytes = Buffer.from(text.trimEnd())
  // Cut at a whole character.
  return bytes.byteLength <= OUTPUT_BYTES ? bytes.toString("utf8") : bytes.subarray(bytes.byteLength - OUTPUT_BYTES).toString("utf8").replace(/^\uFFFD+/, "")
}

/** Acts on what arrived, for as long as the control plane runs. */
export const webhookWorker = (options: {
  readonly hooks: () => Webhooks | undefined
  readonly actor: (hook: Webhook) => Promise<WebhookActor>
  readonly say: (line: string) => void
  readonly everyMs?: number
  readonly scheduleWaitMs?: number
  readonly busyEveryMs?: number
}) => {
  const { hooks, say } = options
  const active = new Map<string, Promise<void>>()
  const lanes = new Set<string>()
  let stopped = false
  let first = true

  const laneOf = (hook: Webhook) => (hook.action === "wake" ? `${hook.profile}/${hook.sandbox}` : hook.action === "schedule" ? `${hook.profile} schedule` : hook.id)

  const act = async (kept: Webhooks, hook: Webhook, row: DeliveryRow): Promise<void> => {
    const fail = (why: string, output = "") => {
      kept.end(row.id, "failed", why, output)
      say(`webhook ${hook.name} in ${hook.profile}: ${why}`)
    }
    const actor = await options.actor(hook)
    if (stopped) return
    if (hook.action === "run") {
      // By the delivery's own id: taken up again after a restart it is the same run, sent anew after a failure another.
      const { id } = actor.submit(row.id, JSON.parse(row.payload), { webhook: hook.name, ...(row.event ? { event: row.event.slice(0, 256).replace(/[\r\n\0]/g, " ") } : {}) })
      return void kept.submitted(row.id, id)
    }
    if (hook.action === "schedule") {
      // By when it came, not by tries: those behind another in line, or of a time this was not running, get no day more.
      const late = Date.now() - row.received > (options.scheduleWaitMs ?? SCHEDULE_WAIT_MS)
      if (late) return fail("the last run was still going a day after this came, so it was given up")
      const began = Date.now()
      const done = await actor.execute(["wake", "--run", "--json"])
      if (stopped) return
      const outcomes = (done.document as { outcomes?: ReadonlyArray<{ sandbox: string; outcome: string; error?: string }> } | null)?.outcomes ?? []
      // The run asked for is the last thing said: before it come old runs' sandboxes, removed or not.
      const made = outcomes.at(-1)
      if (made?.outcome === "busy") return void kept.again(row.id, Date.now() + (options.busyEveryMs ?? SCHEDULE_EVERY_MS))
      if (made?.outcome !== "made") return fail(made?.error ?? lastLine(done))
      const said = `made ${made.sandbox}: ${runEnds("sbx", hook.profile, made.sandbox)}`
      kept.end(row.id, "succeeded", null, said)
      return void kept.endWaiting(hook.id, began, said)
    }
    const workdir = await actor.workdir(hook.sandbox)
    if (workdir === undefined) return fail(`no sandbox named ${hook.sandbox}: point the webhook at another (\`sbx webhook change ${hook.name} --wake NAME\`), or remove it`)
    const up = await actor.execute(["up", hook.sandbox, "--no-open", "--json"])
    if (stopped) return
    if (up.exit !== 0) {
      if (/ is busy: /.test(up.stderr) && row.tries + 1 < BUSY_TRIES) return void kept.again(row.id, Date.now() + (options.busyEveryMs ?? BUSY_EVERY_MS))
      return fail(lastLine(up))
    }
    if (!hook.command) return kept.end(row.id, "succeeded", null)
    const ran = await actor.execute(["run", hook.sandbox, "--timeout", String(hook.timeoutMinutes * 60), "--stdin", "--", "bash", "-c", GUEST, "webhook", row.id, hook.name, row.event, hook.command, workdir], row.payload)
    if (stopped) return
    const output = tail([ran.stdout, ran.stderr].filter((one) => one.trim()).join("\n"))
    if (ran.exit === 75 && ran.stderr.includes(TWICE)) return fail("the connection to the sandbox was lost while the command ran: it was started once, and how it ended is not known")
    if (ran.exit !== 0) return fail(`the command ended with exit ${ran.exit}`, output)
    kept.end(row.id, "succeeded", null, output)
  }

  const follow = async (kept: Webhooks) => {
    for (const row of kept.following()) {
      const hook = kept.byId(row.hook)
      if (!hook) continue
      try {
        const run = (await options.actor(hook)).run(row.run!)
        if (stopped) return
        if (run.status === "succeeded") kept.end(row.id, "succeeded", null)
        else if (run.status === "failed" || run.status === "cancelled") kept.end(row.id, "failed", run.error ?? `the run was ${run.status}`)
      } catch (cause) {
        kept.end(row.id, "failed", cause instanceof Error ? cause.message : String(cause))
      }
    }
  }

  let following: Promise<void> | undefined
  const pump = () => {
    if (stopped) return
    const kept = hooks()
    if (!kept) return
    if (first) {
      first = false
      // Stopped in the middle of one. A wake is as good twice as once; a command is not run twice.
      for (const row of kept.interrupted()) {
        const hook = kept.byId(row.hook)
        if (hook?.action === "wake" && hook.command) kept.end(row.id, "failed", "the control plane restarted while this was under way: it is not run a second time by itself")
        else kept.again(row.id, 0)
      }
    }
    // Oldest first, and one at a time for each sandbox: one waiting to be tried again holds the lane.
    const held = new Set(lanes)
    for (const row of kept.waiting()) {
      if (active.size >= MAX_ACTIVE) break
      const hook = kept.byId(row.hook)
      if (!hook) continue
      const lane = laneOf(hook)
      if (held.has(lane)) continue
      held.add(lane)
      if (row.next > Date.now() || !kept.begin(row.id)) continue
      lanes.add(lane)
      const task = act(kept, hook, row)
        .catch((cause) => {
          if (stopped) return
          const why = cause instanceof Error ? cause.message : String(cause)
          kept.end(row.id, "failed", why)
          say(`webhook ${hook.name} in ${hook.profile}: ${why}`)
        })
        .finally(() => {
          active.delete(row.id)
          lanes.delete(lane)
          if (!stopped) queueMicrotask(pump)
        })
      active.set(row.id, task)
    }
    following ??= follow(kept)
      .catch((cause) => say(`webhooks: ${cause instanceof Error ? cause.message : String(cause)}`))
      .finally(() => (following = undefined))
  }
  const guarded = () => {
    try {
      pump()
    } catch (cause) {
      say(`webhooks: ${cause instanceof Error ? cause.message : String(cause)}`)
    }
  }
  const timer = setInterval(guarded, options.everyMs ?? 2_000)
  timer.unref?.()
  queueMicrotask(guarded)
  return {
    pump: () => queueMicrotask(guarded),
    stop: () => {
      stopped = true
      clearInterval(timer)
    },
  }
}
