/**
 * Link an extra local T3/S3 server inside this sandbox (such as a dev server on 127.0.0.1:13773)
 * to the sandbox maker's S3 Connect account via the control plane, without exposing any relay
 * link secret inside the sandbox.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"
import { ask } from "./api.ts"
import { GuestError, readConfig, type GuestConfig } from "./config.ts"

const SLOT_RE = /^[a-z0-9-]{1,24}$/
const TRANSIENT_RE = /is busy|is new, not awake|no S3 Connect account recorded yet|did not answer|502|503|504/i

export interface S3LinkOptions {
  readonly port: number
  readonly slot: string
  readonly devUrl?: string
  readonly baseDir?: string
  readonly wait?: boolean
  readonly timeoutSeconds?: number
}

export interface S3LinkResult {
  readonly status: "linked" | "already_linked"
  readonly slot: string
  readonly port: number
  readonly relayUrl: string
  readonly environmentId?: string
}

export interface TokenCommand {
  readonly command: string
  readonly args: ReadonlyArray<string>
  readonly env: Readonly<Record<string, string | undefined>>
}

export interface S3LinkDeps {
  readonly config?: () => GuestConfig
  readonly fetch?: (url: string, init?: RequestInit) => Promise<Response>
  readonly ask?: <A>(config: GuestConfig, command: string, args: ReadonlyArray<string>, options?: Record<string, unknown>, stdin?: string) => Promise<A>
  readonly runTokenCommand?: (spec: TokenCommand) => { readonly ok: boolean; readonly stdout: string; readonly stderr: string }
  readonly exists?: (path: string) => boolean
  readonly sleep?: (ms: number) => Promise<void>
  readonly now?: () => number
  readonly relayUrlEnv?: () => string | undefined
}

const defaultRunToken = (spec: TokenCommand) => {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(spec.env)) {
    if (v !== undefined) env[k] = v
  }
  const done = spawnSync(spec.command, [...spec.args], { env, encoding: "utf8", timeout: 30_000 })
  return {
    ok: done.status === 0 && Boolean(done.stdout.trim()),
    stdout: done.stdout ?? "",
    stderr: done.stderr ?? (done.error ? done.error.message : ""),
  }
}

/** Build the ordered token-issuer commands for `--dev-url` (never `--base-dir`!) or `--base-dir`. */
export const tokenCandidates = (
  options: Pick<S3LinkOptions, "slot" | "devUrl" | "baseDir">,
  workdir: string,
  exists: (path: string) => boolean = existsSync,
  baseEnv: Readonly<Record<string, string | undefined>> = process.env,
): ReadonlyArray<TokenCommand> => {
  const issueArgs = [
    "auth",
    "session",
    "issue",
    "--scope",
    "relay:read",
    "--scope",
    "relay:write",
    "--scope",
    "relay:configure",
    "--ttl",
    "5m",
    "--label",
    `sbx-s3-${options.slot}`,
    "--token-only",
  ]
  if (options.devUrl) {
    const env: Record<string, string | undefined> = { ...baseEnv }
    delete env.T3CODE_HOME
    env.HOME = baseEnv.SBX_S3_LINK_HOME || (exists("/root/.t3/dev") ? "/root" : baseEnv.HOME || "/root")
    env.VITE_DEV_SERVER_URL = options.devUrl
    const candidates: TokenCommand[] = [{ command: "t3", args: issueArgs, env }]
    const bundled = join(workdir, "apps/server/.dev-bundle/bin.mjs")
    if (exists(bundled)) candidates.push({ command: "node", args: [bundled, ...issueArgs], env })
    const source = join(workdir, "apps/server/src/bin.ts")
    if (exists(source)) candidates.push({ command: "node", args: [source, ...issueArgs], env })
    return candidates
  }
  if (options.baseDir) {
    const env: Record<string, string | undefined> = { ...baseEnv }
    delete env.VITE_DEV_SERVER_URL
    return [{ command: "t3", args: [...issueArgs, "--base-dir", options.baseDir], env }]
  }
  return [{ command: "t3", args: issueArgs, env: { ...baseEnv } }]
}

export const s3Link = async (options: S3LinkOptions, deps: S3LinkDeps = {}): Promise<S3LinkResult> => {
  if (!Number.isInteger(options.port) || options.port < 1 || options.port > 65535) {
    throw new GuestError(`--port must be an integer between 1 and 65535, not ${JSON.stringify(options.port)}`)
  }
  if (!SLOT_RE.test(options.slot)) {
    throw new GuestError(`--slot must match ${SLOT_RE.source}, not ${JSON.stringify(options.slot)}`)
  }
  if (options.devUrl && options.baseDir) {
    throw new GuestError("pass either --dev-url or --base-dir, not both")
  }
  const config = (deps.config ?? readConfig)()
  const get = deps.fetch ?? fetch
  const call = deps.ask ?? ask
  const runToken = deps.runTokenCommand ?? defaultRunToken
  const exists = deps.exists ?? existsSync
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)))
  const now = deps.now ?? Date.now
  const baseUrl = `http://127.0.0.1:${options.port}`

  if (options.wait) {
    const deadline = now() + Math.max(1, options.timeoutSeconds ?? 60) * 1000
    let ready = false
    while (now() <= deadline) {
      try {
        const res = await get(`${baseUrl}/api/auth/session`, { signal: AbortSignal.timeout(2_000) })
        if (res.status === 200) {
          ready = true
          break
        }
      } catch {
        // Not listening yet.
      }
      if (now() >= deadline) break
      await sleep(200)
    }
    if (!ready) throw new GuestError(`timed out waiting for ${baseUrl}/api/auth/session`)
  }

  const candidates = tokenCandidates(options, config.workdir, exists)
  const localCall = async (token: string, method: "GET" | "POST", path: string, body?: unknown) => {
    const res = await get(`${baseUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(30_000),
    })
    const text = await res.text()
    let parsed: unknown = null
    if (text.trim()) {
      try {
        parsed = JSON.parse(text)
      } catch {
        parsed = text
      }
    }
    return { status: res.status, ok: res.ok, body: parsed, raw: text }
  }

  // Pick the first candidate that issues a token accepted by GET /api/connect/link-state.
  let token = ""
  let state: Record<string, unknown> | null = null
  let lastAuthErr = ""
  for (const candidate of candidates) {
    const issued = runToken(candidate)
    if (!issued.ok) {
      lastAuthErr = `${candidate.command}: ${issued.stderr.trim() || "failed to issue local relay session token"}`
      continue
    }
    const candidateToken = issued.stdout.trim().split(/\r?\n/).pop()?.trim() ?? ""
    if (!candidateToken) continue
    const check = await localCall(candidateToken, "GET", "/api/connect/link-state")
    if (check.ok && typeof check.body === "object" && check.body !== null) {
      token = candidateToken
      state = check.body as Record<string, unknown>
      break
    }
    lastAuthErr = `GET /api/connect/link-state returned HTTP ${check.status}: ${check.raw.slice(0, 200)}`
    if (check.status !== 401 && check.status !== 403) break
  }
  if (!token || !state) {
    throw new GuestError(`could not authenticate to local server at ${baseUrl}: ${lastAuthErr || "no token issuer succeeded"}`)
  }

  const normalizeUrl = (value: unknown) => (typeof value === "string" ? value.trim().replace(/\/+$/, "") : "")
  const stateRelay = normalizeUrl(state.relayUrl)
  const expectedRelay = normalizeUrl(deps.relayUrlEnv ? deps.relayUrlEnv() : process.env.T3CODE_RELAY_URL)
  if (state.linked === true && state.linkRevoked !== true && expectedRelay && stateRelay === expectedRelay) {
    if (state.publishAgentActivity !== true) {
      await localCall(token, "POST", "/api/connect/preferences", { publishAgentActivity: true }).catch(() => {})
    }
    return { status: "already_linked", slot: options.slot, port: options.port, relayUrl: expectedRelay }
  }

  type CompletedLink = {
    environmentId: string
    relayUrl: string
    relayIssuer: unknown
    cloudUserId: unknown
    environmentCredential: unknown
    cloudMintPublicKey: unknown
    endpointRuntime: unknown
  }

  // Run the entire single-use challenge -> proof -> complete round-trip inside one retry loop so
  // a transient failure after challenge consumption always mints a fresh challenge and proof.
  let made: CompletedLink | undefined
  for (let attempt = 1; ; attempt++) {
    try {
      const challenged = await call<{ challenge: string; relayUrl: string }>(config, "s3 _challenge", [], {})
      const challengeRelay = normalizeUrl(challenged?.relayUrl)
      if (!challenged?.challenge || !challengeRelay) {
        throw new GuestError("control plane did not return a valid S3 Connect link challenge")
      }
      if (state.linked === true && state.linkRevoked !== true && stateRelay === challengeRelay) {
        if (state.publishAgentActivity !== true) {
          await localCall(token, "POST", "/api/connect/preferences", { publishAgentActivity: true }).catch(() => {})
        }
        return { status: "already_linked", slot: options.slot, port: options.port, relayUrl: challengeRelay }
      }

      const proofRes = await localCall(token, "POST", "/api/connect/link-proof", {
        challenge: challenged.challenge,
        relayIssuer: challengeRelay,
        endpoint: { httpBaseUrl: baseUrl, wsBaseUrl: baseUrl.replace(/^http/, "ws"), providerKind: "cloudflare_tunnel" },
        origin: { localHttpHost: "127.0.0.1", localHttpPort: options.port },
      })
      if (!proofRes.ok || typeof proofRes.body !== "string") {
        throw new GuestError(`local server at ${baseUrl} refused /api/connect/link-proof (HTTP ${proofRes.status}): ${proofRes.raw.slice(0, 200)}`)
      }

      made = await call<CompletedLink>(config, "s3 _complete", [], {}, JSON.stringify({ slot: options.slot, proof: proofRes.body }))
      break
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause)
      if (!TRANSIENT_RE.test(message) || attempt >= 10) throw cause
      await sleep(attempt <= 4 ? 500 : 1_000)
    }
  }

  const relayConfigBody = {
    relayUrl: normalizeUrl(made.relayUrl) || made.relayUrl,
    relayIssuer: made.relayIssuer,
    cloudUserId: made.cloudUserId,
    environmentCredential: made.environmentCredential,
    cloudMintPublicKey: made.cloudMintPublicKey,
    endpointRuntime: made.endpointRuntime,
  }
  for (let attempt = 1; ; attempt++) {
    try {
      const configRes = await localCall(token, "POST", "/api/connect/relay-config", relayConfigBody)
      if (configRes.ok) break
      const err = new GuestError(`local server at ${baseUrl} refused /api/connect/relay-config (HTTP ${configRes.status}): ${configRes.raw.slice(0, 200)}`)
      if (configRes.status < 500 || attempt >= 3) throw err
    } catch (cause) {
      if (cause instanceof GuestError && !/HTTP 5\d\d/.test(cause.message)) throw cause
      if (attempt >= 3) throw cause
    }
    await sleep(500)
  }

  await localCall(token, "POST", "/api/connect/preferences", { publishAgentActivity: true }).catch(() => {})

  return {
    status: "linked",
    slot: options.slot,
    port: options.port,
    relayUrl: relayConfigBody.relayUrl,
    ...(made.environmentId ? { environmentId: made.environmentId } : {}),
  }
}
