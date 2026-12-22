/**
 * A Cloudflare D1 database as a profile's state provider (see core/state-provider.ts): one table,
 * `sbx_state (k, v)`, used through Cloudflare's HTTP API with an API token that the profile's
 * secret provider holds, so a teammate needs nothing of Cloudflare's on their machine.
 *
 * Why D1 and not Workers KV: KV has no write that happens only when a key is absent, and what one
 * person wrote can be read by another as it was up to a minute before. Shared sandboxes need both
 * (their locks are made of the first, and the second would show a removed sandbox for a while).
 * D1 is SQLite with one primary: every query through this API is answered by it, in order.
 *
 * The token needs the permission "D1: Edit" on the account; `sbx state setup` makes the database
 * and its table.
 */
import { describeSecret, forgetSecret, secretFields, type SecretRef } from "../core/secrets.ts"
import { MAYBE_WRITTEN, type StateProvider } from "../core/state-provider.ts"
import { within } from "../core/within.ts"

export interface CloudflareStateOptions {
  /** The Cloudflare account's id (in the dashboard's URL, or on the Workers overview). */
  readonly accountId: string
  /** The D1 database, by name. Default "sbx-state". */
  readonly database?: string
  /** The API token: a secret of the profile's secret provider, with the field `api_token`. */
  readonly token: SecretRef
}

/** Stand-ins for Cloudflare (tests). */
export interface CloudflareStateOverrides {
  readonly fetch?: (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{ status: number; text: () => Promise<string> }>
  /** How long one call may take. */
  readonly timeoutMs?: number
}

const API = "https://api.cloudflare.com/client/v4"
const TABLE = "sbx_state"
/** How long one call may take; making the database takes longer. */
const CALL_MS = 4_000
const MAKE_MS = 30_000

interface Answer<A> {
  readonly success?: boolean
  readonly errors?: ReadonlyArray<{ readonly code?: number; readonly message?: string }>
  readonly result?: A
}
interface QueryResult {
  readonly results?: ReadonlyArray<Record<string, unknown>>
  readonly meta?: { readonly changes?: number }
}

export const cloudflareState = (options: CloudflareStateOptions, overrides: CloudflareStateOverrides = {}): StateProvider => {
  if (!options.accountId) throw new Error("cloudflare: needs the account's id, account_id")
  if (!options.token?.name) throw new Error("cloudflare: needs the API token's secret, secret")
  const database = options.database || "sbx-state"
  const send = overrides.fetch ?? ((url, init) => fetch(url, init))
  const description = `Cloudflare D1 database ${database}`
  const account = `${API}/accounts/${encodeURIComponent(options.accountId)}`

  const token = async () => (await secretFields(options.token, "the Cloudflare API token", ["api_token"])).api_token
  const request = async <A>(method: string, url: string, body?: unknown, ms = overrides.timeoutMs ?? CALL_MS): Promise<A> => {
    const key = await token()
    let status: number
    let text: string
    try {
      ;({ status, text } = await within(ms, "it did not answer", async (signal) => {
        const response = await send(url, { method, headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, signal, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
        return { status: response.status, text: await response.text() }
      }))
    } catch (cause) {
      throw new Error(`could not reach Cloudflare (${cause instanceof Error ? cause.message : String(cause)})`)
    }
    let answer: Answer<A> = {}
    try {
      answer = JSON.parse(text) as Answer<A>
    } catch {
      answer = {}
    }
    if (status >= 200 && status < 300 && answer.success !== false) return answer.result as A
    const why = (answer.errors ?? []).map((e) => e.message).filter(Boolean).join("; ") || `HTTP ${status}`
    if (status === 401 || status === 403) {
      // A token that was rotated: read it again next time.
      forgetSecret(options.token)
      throw new Error(`Cloudflare refused the API token in ${describeSecret(options.token)} (${why}); it needs "D1: Edit" on account ${options.accountId}`)
    }
    throw new Error(why)
  }

  /** The database's id, found by its name once per command. */
  let id: Promise<string | null> | undefined
  const lookUp = async (): Promise<string | null> => {
    const found = await request<ReadonlyArray<{ uuid: string; name: string }>>("GET", `${account}/d1/database?name=${encodeURIComponent(database)}&per_page=100`)
    return found?.find((d) => d.name === database)?.uuid ?? null
  }
  const databaseId = async (): Promise<string> => {
    id ??= lookUp()
    id.catch(() => (id = undefined))
    const found = await id
    if (!found) {
      id = undefined
      throw new Error(`there is no D1 database ${database} in Cloudflare account ${options.accountId}. Make it once, as someone allowed to: sbx state setup`)
    }
    return found
  }
  const query = async (sql: string, params: ReadonlyArray<string | number> = []): Promise<QueryResult> => {
    const uuid = await databaseId()
    try {
      const out = await request<ReadonlyArray<QueryResult>>("POST", `${account}/d1/database/${uuid}/query`, { sql, params })
      return out?.[0] ?? {}
    } catch (given) {
      // Sent, and no answer to it: only a refusal of D1's own says that nothing was written.
      const unsure = given instanceof Error && !sql.startsWith("SELECT") && /^could not reach|^HTTP 5/.test(given.message)
      const cause = unsure ? new Error(`${given.message}: ${MAYBE_WRITTEN}`) : given
      if (cause instanceof Error && cause.message.includes(`no such table: ${TABLE}`)) {
        throw new Error(`the D1 database ${database} has no table ${TABLE} yet. Make it once: sbx state setup`)
      }
      throw cause
    }
  }
  const text = (value: unknown) => (typeof value === "string" ? value : null)

  return {
    kind: "state",
    name: "cloudflare",
    description,
    list: async (prefix) => {
      // SQLite measures the prefix itself: it counts characters, JavaScript's length counts UTF-16 units.
      const out = await query(`SELECT k, v FROM ${TABLE} WHERE substr(k, 1, length(?)) = ? ORDER BY k`, [prefix, prefix])
      return (out.results ?? []).flatMap((row) => (text(row.k) !== null && text(row.v) !== null ? [{ key: text(row.k)!, value: text(row.v)! }] : []))
    },
    get: async (key) => text((await query(`SELECT v FROM ${TABLE} WHERE k = ?`, [key])).results?.[0]?.v),
    put: async (key, value, opts) => {
      if (opts?.ifValueEquals !== undefined) return ((await query(`UPDATE ${TABLE} SET v = ? WHERE k = ? AND v = ?`, [value, key, opts.ifValueEquals])).meta?.changes ?? 0) > 0
      const out = await query(
        opts?.ifAbsent ? `INSERT INTO ${TABLE} (k, v) VALUES (?, ?) ON CONFLICT(k) DO NOTHING` : `INSERT INTO ${TABLE} (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
        [key, value],
      )
      return opts?.ifAbsent ? (out.meta?.changes ?? 0) > 0 : true
    },
    delete: async (key) => void (await query(`DELETE FROM ${TABLE} WHERE k = ?`, [key])),
    setup: async () => {
      let made = false
      if (!(await lookUp())) {
        await request("POST", `${account}/d1/database`, { name: database }, MAKE_MS)
        made = true
      }
      id = undefined
      await query(`CREATE TABLE IF NOT EXISTS ${TABLE} (k TEXT PRIMARY KEY, v TEXT NOT NULL)`)
      return { made, said: made ? `made ${description} in account ${options.accountId}` : `${description} is there already` }
    },
  }
}
