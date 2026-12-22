/**
 * A control plane as a person's machine sees it: where it is, the sign-in this machine keeps for
 * it, and the few requests there are (server.ts answers them).
 *
 *   GET  /v1                 what it is, the profiles it serves and how to sign in
 *   GET  /v1/me              who the token belongs to
 *   POST /v1/run             one sbx command, its output as it comes (lines of JSON)
 *   POST /v1/call            the same, answered once with what it printed
 *   POST /v1/connect         a way in to a port of a sandbox
 *   POST /v1/secret          keep, look for or take away a provider secret
 *   GET  /v1/carry/ID        (WebSocket) a connection the control plane carries itself
 *
 * A sign-in is the issuer's tokens, kept in a file only this person can read, and renewed by
 * itself while the issuer lets it. SBX_TOKEN in the environment is used in its place, as it is:
 * for a script, or a machine nobody signs in on.
 */
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { SignIn } from "../core/auth.ts"
import { envOf } from "../core/context.ts"
import { STATE_DIR, say, sleep } from "../core/host.ts"
import { SbxError } from "../core/provider.ts"
import { served, type PersonInfo } from "../core/served.ts"
import type { Sandbox } from "../core/state.ts"
import { discover } from "../auth/oidc.ts"
import { cacheProviderFacts, type ProviderFacts } from "./provider.ts"

const fail = (message: string) => new SbxError({ message })

/** A control plane's address as it is kept and compared: no slash at the end. Refused unless it
 * is https, or this machine itself: a sign-in is never sent in the clear. */
export const controlUrl = (given: string): string => {
  const url = String(given ?? "").trim().replace(/\/+$/, "")
  if (/^https:\/\/[^\s/]+(\/[^\s]*)?$/.test(url) || /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/[^\s]*)?$/.test(url)) return url
  throw fail(`a control plane's address is https://..., or http://127.0.0.1:PORT for one on this machine, not ${JSON.stringify(given)}`)
}

/** What a control plane says about itself, to anyone. */
export interface About {
  readonly name: string
  readonly version: string
  /** The profiles it serves. */
  readonly profiles: ReadonlyArray<string>
  readonly defaultProfile: string
  /** How to sign in; null when it takes whoever reaches it (one on your own machine). */
  readonly signIn: SignIn | null
  /** Optional static provider capabilities per profile -> provider, avoiding `_provider` RPCs. */
  readonly providerFacts?: Readonly<Record<string, Readonly<Record<string, ProviderFacts>>>>
}

interface Kept {
  readonly url: string
  readonly issuer?: string
  readonly clientId?: string
  /** Cached OIDC token_endpoint so refreshes avoid a /.well-known/openid-configuration round-trip. */
  readonly tokenEndpoint?: string
  /** What is sent: the ID token where the issuer gave one, else the access token. */
  readonly token: string
  /** The access token of the same sign-in, sent along with an ID token: an issuer that leaves
   * the email out of that one says it when asked with this one. */
  readonly accessToken?: string
  readonly refreshToken?: string
  /** Epoch seconds. */
  readonly expiresAt?: number
  readonly person?: string
  readonly email?: string
}

const keptPath = (url: string) => join(STATE_DIR, "control", `${createHash("sha256").update(url).digest("hex").slice(0, 16)}.json`)

const readKept = (url: string): Kept | null => {
  try {
    const kept = JSON.parse(readFileSync(keptPath(url), "utf8")) as Kept
    return kept.url === url && typeof kept.token === "string" ? kept : null
  } catch {
    return null
  }
}

const writeKept = (kept: Kept) => {
  const path = keptPath(kept.url)
  mkdirSync(join(STATE_DIR, "control"), { recursive: true, mode: 0o700 })
  writeFileSync(path, `${JSON.stringify(kept, null, 2)}\n`, { mode: 0o600 })
  chmodSync(path, 0o600)
}

/** When a token says it ends, if it is one that says (a JWT). */
const expiryOf = (token: string): number | undefined => {
  try {
    const exp = (JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8")) as { exp?: unknown }).exp
    return typeof exp === "number" ? exp : undefined
  } catch {
    return undefined
  }
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** Ask it, and say in the person's words when it can't be reached. */
const reach = async (url: string, path: string, init: RequestInit = {}): Promise<Response> => {
  try {
    return await fetch(`${url}${path}`, init)
  } catch (cause) {
    throw fail(`could not reach the control plane at ${url}: ${text(cause)}`)
  }
}

/** What it answered, when that was no: its own words. */
const refusal = async (url: string, response: Response): Promise<SbxError> => {
  let said = ""
  try {
    said = String(((await response.json()) as { error?: unknown }).error ?? "")
  } catch {
    // Not one of ours (a proxy in front of it): the status has to do.
  }
  // Nothing was sent to say who this is: this machine was never signed in, or signed out.
  if (response.status === 401 && !envOf("SBX_TOKEN") && !readKept(url)) return fail(`not signed in to the control plane at ${url}: \`sbx login ${url}\` signs you in`)
  if (response.status === 401) return fail(said || `the control plane at ${url} did not take your sign-in: \`sbx login ${url}\``)
  return fail(said || `the control plane at ${url} answered HTTP ${response.status}`)
}

export const about = async (given: string): Promise<About> => {
  const url = controlUrl(given)
  const response = await reach(url, "/v1", { signal: AbortSignal.timeout(20_000) })
  const found = (response.ok ? await response.json().catch(() => null) : null) as About | null
  if (found?.name !== "sbxctl" || !Array.isArray(found.profiles)) throw fail(`${url} is not an sbx control plane (it did not answer /v1 as one${response.ok ? "" : `: HTTP ${response.status}`})`)
  if (found.providerFacts) cacheProviderFacts(url, found.providerFacts)
  try {
    writeConfigAtomic(
      aboutPath(url),
      `${JSON.stringify({ url, at: Math.floor(Date.now() / 1000), defaultProfile: String(found.defaultProfile ?? ""), profiles: found.profiles }, null, 2)}\n`,
    )
  } catch {
    // Best-effort cache for shell completion; never fail /v1 discovery if state dir is read-only.
  }
  return found
}

type TokenAnswer = { readonly access_token?: string; readonly id_token?: string; readonly refresh_token?: string; readonly expires_in?: number; readonly error?: string; readonly error_description?: string }

const keep = (url: string, signIn: SignIn, answer: TokenAnswer, before?: Kept, tokenEndpoint?: string): Kept => {
  const token = answer.id_token ?? answer.access_token
  if (!token) throw fail(`${signIn.issuer} answered without a token`)
  const expiresAt = expiryOf(token) ?? (answer.expires_in ? Date.now() / 1000 + answer.expires_in : undefined)
  const endpoint = tokenEndpoint ?? before?.tokenEndpoint
  const kept: Kept = {
    url,
    issuer: signIn.issuer,
    clientId: signIn.clientId,
    ...(endpoint ? { tokenEndpoint: endpoint } : {}),
    token,
    ...(answer.id_token && answer.access_token ? { accessToken: answer.access_token } : {}),
    // An issuer that gives no new refresh token means the one there is stays good.
    ...(answer.refresh_token ?? before?.refreshToken ? { refreshToken: answer.refresh_token ?? before!.refreshToken! } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    ...(before?.person ? { person: before.person } : {}),
    ...(before?.email ? { email: before.email } : {}),
  }
  writeKept(kept)
  return kept
}

const form = (fields: Record<string, string | undefined>) =>
  new URLSearchParams(Object.entries(fields).filter((entry): entry is [string, string] => entry[1] !== undefined && entry[1] !== ""))

/**
 * A new token from the refresh token; null when the issuer no longer takes it. One renewal at a
 * time on this machine: an issuer that hands out a new refresh token each time takes the old one
 * only briefly, so two commands that renew at once must not each use it.
 */
const renew = async (given: Kept): Promise<Kept | null> => {
  const lock = `${keptPath(given.url)}.renewing`
  let held = false
  for (let attempt = 0; attempt < 100 && !held; attempt++) {
    try {
      mkdirSync(lock)
      held = true
    } catch {
      // Left by a command that was stopped in the middle: not kept for ever.
      try {
        if (Date.now() - statSync(lock).mtimeMs > 30_000) rmSync(lock, { recursive: true, force: true })
      } catch {
        // Gone in the meantime.
      }
      await sleep(100)
    }
  }
  try {
    // Another command renewed it while this one waited: that one is the sign-in now.
    const now = readKept(given.url)
    const changed = now !== null && (now.token !== given.token || now.refreshToken !== given.refreshToken)
    if (now && changed && (now.expiresAt === undefined || now.expiresAt - Date.now() / 1000 > 60)) return now
    return await renewed(now ?? given)
  } finally {
    if (held) rmSync(lock, { recursive: true, force: true })
  }
}

const renewed = async (kept: Kept): Promise<Kept | null> => {
  if (!kept.refreshToken || !kept.issuer || !kept.clientId) return null
  try {
    const tokenEndpoint = kept.tokenEndpoint ?? (await discover(kept.issuer)).token_endpoint
    if (!tokenEndpoint) return null
    const response = await fetch(tokenEndpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form({ grant_type: "refresh_token", refresh_token: kept.refreshToken, client_id: kept.clientId }),
      signal: AbortSignal.timeout(20_000),
    })
    const answer = (await response.json().catch(() => ({}))) as TokenAnswer
    if (!response.ok || answer.error) return null
    return keep(kept.url, { kind: "oidc", issuer: kept.issuer, clientId: kept.clientId, scopes: [] }, answer, kept, tokenEndpoint)
  } catch {
    return null
  }
}

/**
 * What to send as `Authorization: Bearer`: SBX_TOKEN, else this machine's sign-in, renewed when
 * it is about to end. Undefined without either: a control plane on this machine takes that.
 */
export const bearer = async (given: string, options: { readonly renew?: boolean } = {}): Promise<string | undefined> => {
  const envToken = envOf("SBX_TOKEN")
  if (envToken) return envToken.trim()
  const url = controlUrl(given)
  const kept = readKept(url)
  if (!kept) return undefined
  if (kept.expiresAt === undefined || kept.expiresAt - Date.now() / 1000 > 60) return kept.token
  if (options.renew === false) return kept.token
  return ((await renew(kept)) ?? kept).token
}

/** Whether this machine has a sign-in for it, and whose; nothing is asked of anyone. */
export const signedIn = (given: string): { readonly person?: string; readonly email?: string; readonly expiresAt?: number; readonly renews: boolean } | null => {
  if (envOf("SBX_TOKEN")) return { renews: false }
  const kept = readKept(controlUrl(given))
  return kept ? { ...(kept.person ? { person: kept.person } : {}), ...(kept.email ? { email: kept.email } : {}), ...(kept.expiresAt ? { expiresAt: kept.expiresAt } : {}), renews: Boolean(kept.refreshToken) } : null
}

export interface Me {
  readonly person: string
  readonly email: string | null
  readonly admin: boolean
  /** false: it takes whoever reaches it, and this is who runs it. */
  readonly signedIn: boolean
}

/** What says who this is: the token, and with a kept sign-in its access token beside it. */
const signIn = (url: string, token: string | undefined): Record<string, string> => {
  if (!token) return {}
  const access = envOf("SBX_TOKEN") ? envOf("SBX_ACCESS_TOKEN")?.trim() : readKept(url)?.accessToken
  return { authorization: `Bearer ${token}`, ...(access ? { "x-sbx-access-token": access } : {}) }
}

/**
 * The headers that say who this is, as every command sends them (renewed when about to end), for
 * a program on this machine that calls the control plane's routes itself. Empty when not signed in.
 */
export const signInHeaders = async (given: string): Promise<Record<string, string>> => signIn(controlUrl(given), await bearer(given))

const authorized = async (url: string, path: string, init: RequestInit = {}, options: { readonly renew?: boolean } = {}): Promise<Response> => {
  const token = await bearer(url, options)
  const headers = { ...(init.headers as Record<string, string> | undefined), ...signIn(url, token) }
  let response = await reach(url, path, { ...init, headers })
  // A sign-in that ended between two commands: renewed once, and asked again.
  if (response.status === 401 && token && !envOf("SBX_TOKEN") && options.renew !== false) {
    const kept = readKept(url)
    const fresh = kept ? await renew(kept) : null
    if (fresh && fresh.token !== token) response = await reach(url, path, { ...init, headers: { ...headers, ...signIn(url, fresh.token) } })
  }
  if (!response.ok) throw await refusal(url, response)
  return response
}

export const whoami = async (given: string): Promise<Me> => {
  const url = controlUrl(given)
  return (await (await authorized(url, "/v1/me", { signal: AbortSignal.timeout(30_000) })).json()) as Me
}

/** Every command a profile has there, its plugins' too (GET /v1/commands). */
export const commandsAt = async (given: string, profile: string): Promise<{ readonly pluginCommands?: ReadonlyArray<{ readonly name: string; readonly args: string; readonly summary: string; readonly plugin: string; readonly options: string[] }> }> => {
  const url = controlUrl(given)
  const response = await authorized(url, `/v1/commands?profile=${encodeURIComponent(profile)}`, { signal: AbortSignal.timeout(30_000) })
  if (!response.ok) throw fail(`${url} answered ${response.status} for the commands of profile ${profile}`)
  return (await response.json()) as never
}

/**
 * Who the control plane takes this machine's person to be, by the name they have in its
 * sandboxes: as it was noted at sign-in, or asked now (with SBX_TOKEN, once for each token).
 * Undefined when this machine is not signed in, or it can't be asked.
 */
export const personAt = async (given: string): Promise<string | undefined> => {
  const url = controlUrl(given)
  const token = envOf("SBX_TOKEN")?.trim()
  const kept = token ? null : readKept(url)
  if (kept?.person) return kept.person
  if (!token && !kept) return undefined
  // A token given in the environment: who it is, noted by the token's hash so that it is asked once.
  const path = token ? join(STATE_DIR, "control", `${createHash("sha256").update(`${url}\0${token}`).digest("hex").slice(0, 16)}.person`) : undefined
  if (path) {
    try {
      const noted = readFileSync(path, "utf8").trim()
      if (noted) return noted
    } catch {
      // Not asked yet.
    }
  }
  try {
    const me = await whoami(url)
    if (!me.signedIn) return undefined
    if (path) {
      mkdirSync(join(STATE_DIR, "control"), { recursive: true, mode: 0o700 })
      writeFileSync(path, `${me.person}\n`, { mode: 0o600 })
    } else if (kept) writeKept({ ...kept, person: me.person, ...(me.email ? { email: me.email } : {}) })
    return me.person
  } catch {
    return undefined
  }
}

/** Forget this machine's sign-in for it. True when there was one. */
export const logout = (given: string): boolean => {
  const url = controlUrl(given)
  const path = keptPath(url)
  rmSync(handedPath(url), { force: true })
  rmSync(aboutPath(url), { force: true })
  if (!existsSync(path)) return false
  rmSync(path)
  return true
}

/**
 * The setup code of a control plane that has no one yet, given with the sign-in just made: whoever
 * signed in is its first admin.
 */
const claim = async (url: string, setup: { readonly code: string; readonly name?: string }): Promise<void> => {
  if (!setup.code) throw fail("no setup code given: it is in the control plane's log, on stdin here")
  await authorized(url, "/v1/claim", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(setup), signal: AbortSignal.timeout(30_000) })
}

/**
 * Sign in. With `token`, that is the sign-in, kept as it is. Otherwise with a device code: the
 * address and the code are said (`say`), and this waits until the person has signed in there, or
 * the code ends. Nothing is asked on this terminal.
 */
export const login = async (given: string, options: { readonly token?: string; readonly setup?: { readonly code: string; readonly name?: string }; readonly say: (line: string) => void; readonly open?: (address: string) => void }): Promise<Me & { readonly url: string }> => {
  const url = controlUrl(given)
  const found = await about(url)
  if (options.token !== undefined) {
    const token = options.token.trim()
    if (!token) throw fail("no token given")
    const expiresAt = expiryOf(token)
    writeKept({ url, token, ...(found.signIn ? { issuer: found.signIn.issuer, clientId: found.signIn.clientId } : {}), ...(expiresAt ? { expiresAt } : {}) })
  } else if (found.signIn) {
    const signIn = found.signIn
    if (signIn.kind !== "oidc") throw fail(`the control plane at ${url} signs people in with ${signIn.kind}, which this sbx does not know: \`sbx update\`, or give it a token (\`sbx login ${url} --token-stdin\`)`)
    const config = await discover(signIn.issuer).catch((cause) => {
      throw fail(text(cause))
    })
    if (!config.device_authorization_endpoint || !config.token_endpoint) {
      throw fail(`${signIn.issuer} has no sign-in with a device code. Get a token for its client ${signIn.clientId} another way and give it: \`sbx login ${url} --token-stdin\``)
    }
    const asked = await fetch(config.device_authorization_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form({ client_id: signIn.clientId, scope: signIn.scopes.join(" "), resource: signIn.audience }),
      signal: AbortSignal.timeout(20_000),
    })
    const device = (await asked.json().catch(() => ({}))) as { device_code?: string; user_code?: string; verification_uri?: string; verification_uri_complete?: string; interval?: number; expires_in?: number; error?: string; error_description?: string }
    if (!asked.ok || !device.device_code || !device.verification_uri) {
      throw fail(`${signIn.issuer} would not start a sign-in for its client ${signIn.clientId}: ${device.error_description ?? device.error ?? `HTTP ${asked.status}`}`)
    }
    const address = device.verification_uri_complete ?? device.verification_uri
    options.say(`to sign in, open ${address}${device.verification_uri_complete ? "" : ` and enter the code ${device.user_code}`}`)
    if (device.verification_uri_complete && device.user_code) options.say(`the code it shows should be ${device.user_code}`)
    options.open?.(address)
    let interval = Math.max(1, device.interval ?? 5)
    const until = Date.now() + (device.expires_in ?? 600) * 1000
    let answer: TokenAnswer | undefined
    while (Date.now() < until) {
      await sleep(interval * 1000)
      const response = await fetch(config.token_endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: form({ grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: device.device_code, client_id: signIn.clientId }),
        signal: AbortSignal.timeout(20_000),
      }).catch(() => null)
      const got = (response ? await response.json().catch(() => ({})) : {}) as TokenAnswer
      if (got.id_token || got.access_token) {
        answer = got
        break
      }
      if (got.error === "slow_down") interval += 5
      else if (got.error && got.error !== "authorization_pending") throw fail(`the sign-in was not completed: ${got.error_description ?? got.error}`)
    }
    if (!answer) throw fail("nobody signed in before the code ended: run `sbx login` again")
    keep(url, signIn, answer, undefined, config.token_endpoint)
  }
  if (options.setup) await claim(url, options.setup)
  // Without a sign-in to do (one on this machine): only say who it takes this machine to be.
  const me = await whoami(url)
  const kept = readKept(url)
  if (kept) writeKept({ ...kept, person: me.person, ...(me.email ? { email: me.email } : {}) })
  return { ...me, url }
}

/** What to send of the person with a request that makes or wakes a sandbox. */
const personHeader = (person: PersonInfo | undefined): Record<string, string> =>
  person && Object.keys(person).length ? { "x-sbx-person": Buffer.from(JSON.stringify(person), "utf8").toString("base64") } : {}

export interface RunRequest {
  /** The profile it is about; the control plane's own when left out. */
  readonly profile?: string
  /** What follows `sbx` on the command line. */
  readonly argv: ReadonlyArray<string>
  readonly stdin?: string
  readonly person?: PersonInfo
}

/** Optional structured result frame emitted at the end of a streaming control-plane `up`. */
export interface UpStreamResult {
  readonly sandbox: Sandbox
  readonly firstBoot: boolean
  readonly urls?: ReadonlyArray<{ readonly name: string; readonly url: string }>
}

/**
 * Run one sbx command on the control plane, as this person, with what it prints handed over as it
 * comes. Resolves to its exit code.
 */
export const runRemote = async (
  given: string,
  request: RunRequest,
  on: {
    readonly stdout: (text: string) => void
    readonly stderr: (text: string) => void
    readonly onEvent?: (event: string) => void
    readonly onCreated?: (sandbox: Sandbox, firstBoot: boolean) => void
    readonly onResult?: (result: UpStreamResult) => void
    readonly signal?: AbortSignal
  },
): Promise<number> => {
  const url = controlUrl(given)
  const response = await authorized(url, "/v1/run", {
    method: "POST",
    headers: { "content-type": "application/json", ...personHeader(request.person) },
    body: JSON.stringify({ ...(request.profile ? { profile: request.profile } : {}), argv: request.argv, ...(request.stdin !== undefined ? { stdin: request.stdin } : {}) }),
    ...(on.signal ? { signal: on.signal } : {}),
  })
  if (!response.body) throw fail(`the control plane at ${url} answered with nothing`)
  const decoder = new TextDecoder()
  let pending = ""
  let exit: number | undefined
  const take = (line: string) => {
    if (!line.trim()) return
    let event: { out?: string; err?: string; exit?: number; error?: string; event?: string; created?: Sandbox; sandbox?: Sandbox; firstBoot?: boolean; urls?: ReadonlyArray<{ readonly name: string; readonly url: string }> }
    try {
      event = JSON.parse(line) as typeof event
    } catch {
      return
    }
    if (typeof event.out === "string") on.stdout(event.out)
    if (typeof event.err === "string") on.stderr(event.err)
    if (event.created && typeof event.created === "object") on.onCreated?.(event.created, Boolean(event.firstBoot))
    if (typeof event.event === "string") on.onEvent?.(event.event)
    if (event.sandbox && typeof event.sandbox === "object") {
      on.onResult?.({ sandbox: event.sandbox, firstBoot: Boolean(event.firstBoot), ...(Array.isArray(event.urls) ? { urls: event.urls } : {}) })
    }
    if (typeof event.error === "string") throw fail(event.error)
    if (typeof event.exit === "number") exit = event.exit
  }
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    pending += decoder.decode(chunk, { stream: true })
    let at: number
    while ((at = pending.indexOf("\n")) >= 0) {
      take(pending.slice(0, at))
      pending = pending.slice(at + 1)
    }
  }
  take(pending + decoder.decode())
  if (exit === undefined) throw fail(`the connection to the control plane at ${url} ended before the command did; what it did is not known: look at \`sbx ls\``)
  return exit
}

/**
 * Run a streaming command on the control plane, forwarding optional boot milestone events
 * (`onEvent`) and returning any final structured `{ sandbox, firstBoot, urls }` frame alongside
 * the exit code so callers can skip extra `_records` round-trips.
 */
export const ask = async (
  given: string,
  request: RunRequest,
  on: {
    readonly stdout?: (text: string) => void
    readonly stderr?: (text: string) => void
    readonly onEvent?: (event: string) => void
    readonly onCreated?: (sandbox: Sandbox, firstBoot: boolean) => void
    readonly signal?: AbortSignal
  } = {},
): Promise<{ readonly exit: number; readonly result?: UpStreamResult }> => {
  let result: UpStreamResult | undefined
  const exit = await runRemote(given, request, {
    stdout: on.stdout ?? ((text) => void process.stderr.write(text)),
    stderr: on.stderr ?? ((text) => void process.stderr.write(text)),
    ...(on.onEvent ? { onEvent: on.onEvent } : {}),
    ...(on.onCreated ? { onCreated: on.onCreated } : {}),
    onResult: (r) => {
      result = r
    },
    ...(on.signal ? { signal: on.signal } : {}),
  })
  return { exit, ...(result ? { result } : {}) }
}

/** The same, answered at the end with everything it printed. */
export const callRemote = async (given: string, request: RunRequest): Promise<{ readonly exit: number; readonly stdout: string; readonly stderr: string }> => {
  let stdout = ""
  let stderr = ""
  const exit = await runRemote(given, request, { stdout: (text) => (stdout += text), stderr: (text) => (stderr += text) })
  return { exit, stdout, stderr }
}

/** The JSON document a command printed; refused with what it said when it failed. */
export const documentRemote = async <A>(given: string, request: RunRequest): Promise<A> => {
  const done = await callRemote(given, request)
  if (done.exit !== 0) throw fail(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `the control plane's \`sbx ${request.argv.join(" ")}\` failed (exit ${done.exit})`)
  try {
    return JSON.parse(done.stdout) as A
  } catch {
    throw fail(`the control plane's \`sbx ${request.argv.join(" ")}\` printed something that is not JSON`)
  }
}

/** A way in to `port` of a sandbox: where to connect, and the token to send there. */
export const connectRemote = async (
  given: string,
  request: { readonly profile?: string; readonly provider?: string; readonly instance: string; readonly port: number; readonly metadata: string },
): Promise<{ readonly url: string; readonly token: string; readonly header?: string }> => {
  const url = controlUrl(given)
  const response = await authorized(url, "/v1/connect", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(request), signal: AbortSignal.timeout(120_000) })
  const made = (await response.json()) as { url?: string; carry?: string; token?: string; header?: string }
  if (typeof made.token !== "string" || (typeof made.url !== "string" && typeof made.carry !== "string")) throw fail(`the control plane at ${url} gave no way in to that sandbox`)
  // One it carries itself is named by its path there: this machine knows where the control plane is.
  return { url: made.carry ? `${url}${made.carry}` : made.url!, token: made.token, ...(made.header ? { header: made.header } : {}) }
}

/** A provider secret, through the control plane: keep it (`put`), ask whether it is there (`has`), or take it away (`rm`: `removed`, whether there was one). */
export const secretRemote = async (
  given: string,
  request: { readonly profile?: string; readonly provider?: string; readonly action: "put" | "has" | "rm"; readonly name: string; readonly values?: Readonly<Record<string, string>> },
): Promise<{ readonly has?: boolean; readonly removed?: boolean }> => {
  const url = controlUrl(given)
  const response = await authorized(url, "/v1/secret", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(request), signal: AbortSignal.timeout(120_000) })
  return (await response.json()) as { has?: boolean; removed?: boolean }
}

/** The control planes this machine signed in to (`sbx login`), by address. */
export const signedInUrls = (): string[] => {
  let files: string[]
  try {
    files = readdirSync(join(STATE_DIR, "control")).filter((file) => /^[0-9a-f]{16}\.json$/.test(file))
  } catch {
    return []
  }
  return files.flatMap((file) => {
    try {
      const kept = JSON.parse(readFileSync(join(STATE_DIR, "control", file), "utf8")) as Kept
      return typeof kept.url === "string" ? [kept.url] : []
    } catch {
      return []
    }
  })
}

/** What a control plane hands a person's machine: its profiles as that person uses them (GET /v1/config). */
export interface HandedConfig {
  readonly url: string
  /** When it was read, epoch seconds. */
  readonly at: number
  readonly defaultProfile: string
  /** Each profile's sections, as a config.toml has them. */
  readonly profiles: Readonly<Record<string, Record<string, unknown>>>
  /** For an admin: the profiles there that are open to others only, and to whom. */
  readonly notOpen?: ReadonlyArray<{ readonly name: string; readonly open: ReadonlyArray<string> }>
  /** Optional static provider capabilities per profile -> provider. */
  readonly providerFacts?: Readonly<Record<string, Readonly<Record<string, ProviderFacts>>>>
}

const handedPath = (url: string) => keptPath(url).replace(/\.json$/, ".config.json")
const aboutPath = (url: string) => keptPath(url).replace(/\.json$/, ".about")
/** How long what was handed over is used before it is asked for again. */
export const HANDED_SECONDS = 600
const revalidating = new Map<string, Promise<unknown>>()

const writeConfigAtomic = (filePath: string, content: string) => {
  mkdirSync(join(STATE_DIR, "control"), { recursive: true, mode: 0o700 })
  const tmp = `${filePath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`
  writeFileSync(tmp, content, { mode: 0o600 })
  renameSync(tmp, filePath)
}

/** Ask the control plane for its profiles as this person uses them, and keep them on this machine. */
export const fetchConfig = async (given: string, timeoutMs = 15_000, options: { readonly renew?: boolean } = {}): Promise<HandedConfig> => {
  const url = controlUrl(given)
  const found = (await (await authorized(url, "/v1/config", { signal: AbortSignal.timeout(timeoutMs) }, options)).json()) as {
    defaultProfile?: unknown
    profiles?: unknown
    notOpen?: HandedConfig["notOpen"]
    person?: unknown
    providerFacts?: Readonly<Record<string, Readonly<Record<string, ProviderFacts>>>>
  }
  if (typeof found.profiles !== "object" || found.profiles === null) throw fail(`the control plane at ${url} handed over no profiles`)
  // Who it takes this machine's person to be now: another name after an admin merged two people
  // into one (`sbx team merge`), which this machine then goes by from its next command.
  const kept = typeof found.person === "string" && found.person && !envOf("SBX_TOKEN") ? readKept(url) : null
  if (kept?.person && kept.person !== found.person) writeKept({ ...kept, person: found.person as string })
  const handed: HandedConfig = {
    url,
    at: Math.floor(Date.now() / 1000),
    defaultProfile: String(found.defaultProfile ?? ""),
    profiles: found.profiles as HandedConfig["profiles"],
    ...(Array.isArray(found.notOpen) && found.notOpen.length ? { notOpen: found.notOpen } : {}),
    ...(found.providerFacts ? { providerFacts: found.providerFacts } : {}),
  }
  writeConfigAtomic(handedPath(url), `${JSON.stringify(handed, null, 2)}\n`)
  if (found.providerFacts) cacheProviderFacts(url, found.providerFacts)
  return handed
}

const readHanded = (url: string): HandedConfig | null => {
  try {
    const handed = JSON.parse(readFileSync(handedPath(url), "utf8")) as HandedConfig
    return handed.url === url && typeof handed.profiles === "object" ? handed : null
  } catch {
    return null
  }
}

/** Read cached ProviderFacts embedded in a previously handed config for `(url, profile, provider)`. */
export const readHandedProviderFacts = (url: string, profile: string, provider: string): ProviderFacts | null =>
  readHanded(controlUrl(url))?.providerFacts?.[profile]?.[provider] ?? null

/**
 * The profiles of every control plane this machine is signed in to, as each last handed them
 * over: stale-while-revalidate when a cached copy already exists (refreshing in the background
 * without blocking launch), and fetched synchronously when missing or when `fresh: true`.
 * `SBX_CONTROL=off`, or a control plane's own sbx, uses none.
 */
export const handedConfigs = async (options: { readonly fresh?: boolean } = {}): Promise<ReadonlyArray<HandedConfig>> => {
  if (envOf("SBX_CONTROL") === "off" || served()) return []
  const urls = signedInUrls()
  const all = await Promise.all(
    urls.map(async (url) => {
      const before = readHanded(url)
      if (before && !options.fresh) {
        if (Date.now() / 1000 - before.at >= HANDED_SECONDS && !revalidating.has(url)) {
          const kept = envOf("SBX_TOKEN") ? null : readKept(url)
          const nearExpiry = kept !== null && kept.expiresAt !== undefined && kept.expiresAt - Date.now() / 1000 <= 60
          if (!nearExpiry) {
            const refresh = fetchConfig(url, 5_000, { renew: false })
              .catch(() => undefined)
              .finally(() => {
                if (revalidating.get(url) === refresh) revalidating.delete(url)
              })
            revalidating.set(url, refresh)
          }
        }
        return before
      }
      try {
        return await fetchConfig(url)
      } catch (cause) {
        // A control plane whose configuration is code hands none over: nothing to say about it.
        if (before) say(`warning: using the profiles ${url} handed over ${Math.round((Date.now() / 1000 - before.at) / 60)} minutes ago: ${text(cause)}`)
        return before
      }
    }),
  )
  return all.filter((one): one is HandedConfig => one !== null)
}

/**
 * Refresh cached control-plane profile lists quietly in the background (invoked by detached
 * `sbx _refresh-config` when shell completion sees a missing or stale cache). Never prompts and
 * never renews tokens that are already expired if the issuer is unreachable; failures are ignored.
 */
export const refreshControlCaches = async (timeoutMs = 5_000): Promise<void> => {
  if (envOf("SBX_CONTROL") === "off" || served()) return
  const urls = signedInUrls()
  const now = Date.now() / 1000
  await Promise.all(
    urls.map(async (url) => {
      const before = readHanded(url)
      if (before && now - before.at < HANDED_SECONDS) return
      try {
        await fetchConfig(url, timeoutMs, { renew: true })
        return
      } catch {
        // Code-configured control planes don't serve /v1/config; fall back to /v1 for profile names.
      }
      await about(url).catch(() => undefined)
    }),
  )
}
