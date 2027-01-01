/**
 * Transport clients for the shared Nitro DaemonSets (`snapshot-proxy`, `node-proxy`) and the
 * in-pod `agent.py` daemon via `node-proxy`'s `:8082` Agent Gateway.
 *
 * Wire contracts:
 * - Admin & Gateway HMAC auth (survives K8s `pods/proxy`, which strips `Authorization`):
 *     X-Sbx-Timestamp: unix seconds string
 *     X-Sbx-Signature: lowercase hex HMAC-SHA256(key, "${METHOD}\n${PATH_WITH_QUERY}\n${TS}\n${sha256Hex(rawBody)}")
 * - Per-pod agent token derivation (only the one-way SHA-256 hash enters Pod env / etcd):
 *     podToken     = HMAC-SHA256(masterKey, "${namespace}/${podName}/${nonce}").hex()
 *     podTokenHash = SHA256(podToken).hex()
 */
import { createHash, createHmac } from "node:crypto"
import { connect as tcpConnect } from "node:net"
import { combineSignals, readStreamLines, toBytes } from "./util.ts"

const toBuffer = (input: Buffer | Uint8Array | string | undefined): Buffer => {
  if (input === undefined) return Buffer.alloc(0)
  if (Buffer.isBuffer(input)) return input
  return input instanceof Uint8Array ? Buffer.from(input.buffer, input.byteOffset, input.byteLength) : Buffer.from(input, "utf8")
}

/** Sign an HTTP or WS upgrade request for `snapshot-proxy` (:8081), `node-proxy` (:8445), or Agent Gateway (:8082). */
export const signSbxAdminRequest = (
  key: Buffer | Uint8Array | string,
  method: string,
  pathWithQuery: string,
  bodyBytes?: Uint8Array | Buffer | string,
  nowSec?: number,
): { readonly "X-Sbx-Timestamp": string; readonly "X-Sbx-Signature": string } => {
  const ts = String(Math.floor(nowSec !== undefined ? nowSec : Date.now() / 1000))
  const bodyHash = createHash("sha256").update(toBuffer(bodyBytes)).digest("hex")
  const canonical = `${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${bodyHash}`
  return {
    "X-Sbx-Timestamp": ts,
    "X-Sbx-Signature": createHmac("sha256", toBuffer(key)).update(canonical, "utf8").digest("hex"),
  }
}

/** Derive per-pod bearer token and one-way SHA-256 hash (only `podTokenHash` enters Pod env / etcd). */
export const derivePodAgentToken = (
  masterKey: Buffer | Uint8Array | string,
  namespace: string,
  podName: string,
  nonce: string,
): { readonly podToken: string; readonly podTokenHash: string } => {
  const podToken = createHmac("sha256", toBuffer(masterKey)).update(`${namespace}/${podName}/${nonce}`, "utf8").digest("hex")
  return { podToken, podTokenHash: createHash("sha256").update(podToken, "utf8").digest("hex") }
}

export class SharedProxyError extends Error {
  readonly status: number
  readonly body: string
  readonly transport: "direct" | "portForward" | "none"

  constructor(message: string, status: number, body = "", transport: "direct" | "portForward" | "none" = "none", cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined)
    this.name = "SharedProxyError"
    this.status = status
    this.body = body
    this.transport = transport
  }
}

export class AgentUnavailableError extends Error {
  readonly code = "AGENT_UNAVAILABLE" as const
  readonly topology = "unavailable" as const

  constructor(message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined)
    this.name = "AgentUnavailableError"
  }
}

export class AgentRequestError extends Error {
  readonly status: number
  readonly body: string

  constructor(message: string, status: number, body = "") {
    super(message)
    this.name = "AgentRequestError"
    this.status = status
    this.body = body
  }
}

/**
 * What the gateway says when the pod's agent certainly started nothing: it was not reached, or it closed
 * the connection without answering (it answers before it starts a command). After any other 502 (a reset,
 * a timeout) the command may be running, so it is not run again another way.
 */
const NEVER_REACHED_AGENT_RE = /agent gateway error: (agent gateway |invalid agent gateway |pod agent TLS certificate|failed writing to pod agent|empty response from pod agent|.*without sending TLS close_notify)/

class CrossNodeGatewayError extends Error {}
class SandboxPortUnavailableError extends AgentUnavailableError {}

export type AgentPortForwardFn = (
  podName: string,
  port: number,
  opts?: { readonly namespace?: string; readonly timeoutMs?: number },
) => Promise<{ readonly localPort?: number; readonly error?: string; readonly close?: () => void }>

export interface SharedProxyTarget {
  readonly podName: string
  readonly namespace?: string
  readonly podIp?: string
  readonly port: number
  readonly scheme?: "http" | "https"
}

export interface SharedProxyResponse<T = unknown> {
  readonly status: number
  readonly ok: boolean
  readonly transport: "direct" | "portForward"
  readonly data: T | null
  readonly body: string
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>

export interface SharedProxyClientOptions {
  readonly adminKey: Buffer | Uint8Array | string
  readonly portForwardFn?: AgentPortForwardFn
  readonly directConnectTimeoutMs?: number
  readonly requestTimeoutMs?: number
  readonly directRetryAfterMs?: number
  readonly preferDirect?: boolean
  readonly fetch?: FetchLike
  readonly nowSec?: () => number
}

const MAX_LINE_BUF_CHARS = 16 * 1024 * 1024
const MAX_DIRECT_IP_ENTRIES = 256
const DEFAULT_PF_POOL_MAX = 64

const tryParseJson = <T = unknown>(raw: string): T | null => {
  if (!raw.trim()) return null
  try {
    return JSON.parse(raw) as T
  } catch {
    return null
  }
}

const shortErr = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const PRE_CONNECT_RE = /\b(ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|EAI_AGAIN|ConnectionRefused|FailedToOpenSocket)\b|Unable to connect/i
const PRE_CONNECT_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH", "EAI_AGAIN", "ConnectionRefused", "FailedToOpenSocket"])

const isPreConnectError = (cause: unknown): boolean => {
  if (!cause || typeof cause !== "object") return false
  const err = cause as { name?: unknown; code?: unknown; message?: unknown; cause?: unknown }
  if (err.name === "TimeoutError" || err.name === "AbortError") return false
  if (typeof err.code === "string" && PRE_CONNECT_CODES.has(err.code)) return true
  if (typeof err.message === "string" && PRE_CONNECT_RE.test(err.message)) return true
  return err.cause !== undefined && err.cause !== cause ? isPreConnectError(err.cause) : false
}

const isTimeoutCause = (cause: unknown, combinedSignal?: AbortSignal, userSignal?: AbortSignal): boolean =>
  !userSignal?.aborted && ((cause instanceof Error && cause.name === "TimeoutError") || Boolean(combinedSignal?.aborted))

const toTimeoutError = (cause: unknown): Error => {
  if (cause instanceof Error && cause.name === "TimeoutError") return cause
  const err = new Error(shortErr(cause) || "request timed out", { cause })
  err.name = "TimeoutError"
  return err
}

// ---------------------------------------------------------------- PortForwardPool (shared across proxy, agent & restore)

export interface PooledTunnel {
  readonly key: string
  readonly podName: string
  readonly port: number
  readonly localPort: number
  readonly close?: () => void
  dead: boolean
}

export class PortForwardPool {
  private closed = false
  private readonly entries = new Map<string, PooledTunnel>()
  private readonly inFlight = new Map<string, Promise<PooledTunnel | null>>()
  private readonly generations = new Map<string, number>()

  constructor(private readonly portForwardFn?: AgentPortForwardFn, private readonly maxEntries = DEFAULT_PF_POOL_MAX) {}

  get available(): boolean {
    return Boolean(this.portForwardFn) && !this.closed
  }

  peek(key: string): PooledTunnel | undefined {
    if (this.closed) return undefined
    const hit = this.entries.get(key)
    if (!hit || hit.dead) return undefined
    this.entries.delete(key)
    this.entries.set(key, hit)
    return hit
  }

  async getOrOpen(
    key: string,
    resolvePod: () =>
      | string
      | { readonly podName: string; readonly namespace?: string }
      | undefined
      | Promise<string | { readonly podName: string; readonly namespace?: string } | undefined>,
    port: number,
    timeoutMs = 10_000,
  ): Promise<PooledTunnel | null> {
    if (this.closed || !this.portForwardFn) return null
    const existing = this.peek(key)
    if (existing && existing.port === port) return existing
    const inflight = this.inFlight.get(key)
    if (inflight) return inflight

    const expectedGen = this.generations.get(key) ?? 0
    const work = (async (): Promise<PooledTunnel | null> => {
      const resolved = await resolvePod()
      const podName = typeof resolved === "string" ? resolved : resolved?.podName
      const namespace = typeof resolved === "object" && resolved ? resolved.namespace : undefined
      if (!podName || this.closed || (this.generations.get(key) ?? 0) !== expectedGen) return null
      try {
        const res = await this.portForwardFn!(podName, port, { timeoutMs, ...(namespace ? { namespace } : {}) })
        if (!res.localPort || this.closed || (this.generations.get(key) ?? 0) !== expectedGen) {
          try { res.close?.() } catch {}
          return null
        }
        const tunnel: PooledTunnel = { key, podName, port, localPort: res.localPort, ...(res.close ? { close: res.close } : {}), dead: false }
        this.entries.delete(key)
        while (this.entries.size >= this.maxEntries) {
          const oldest = this.entries.entries().next().value as [string, PooledTunnel] | undefined
          if (!oldest) break
          this.entries.delete(oldest[0])
          oldest[1].dead = true
          try { oldest[1].close?.() } catch {}
        }
        this.entries.set(key, tunnel)
        return tunnel
      } catch {
        return null
      }
    })().finally(() => {
      if (this.inFlight.get(key) === work) this.inFlight.delete(key)
    })
    this.inFlight.set(key, work)
    return work
  }

  invalidate(key: string, expected?: PooledTunnel): void {
    const hit = this.entries.get(key)
    if (expected !== undefined && hit !== expected) {
      expected.dead = true
      return
    }
    this.generations.set(key, (this.generations.get(key) ?? 0) + 1)
    this.inFlight.delete(key)
    if (hit) {
      this.entries.delete(key)
      hit.dead = true
      try { hit.close?.() } catch {}
    }
  }

  invalidatePrefix(prefix: string): void {
    const keys = [...this.entries.keys(), ...this.inFlight.keys()].filter((k) => k.startsWith(prefix))
    for (const k of new Set(keys)) this.invalidate(k)
  }

  invalidateAll(): void {
    for (const k of new Set([...this.entries.keys(), ...this.inFlight.keys()])) this.invalidate(k)
  }

  close(): void {
    this.closed = true
    this.invalidateAll()
  }
}

// ---------------------------------------------------------------- SharedProxyClient

/**
 * What a node-proxy session's edge exchanges need of the node proxy beyond the first exchanges:
 * `resource` and `basicUser` (the github plugin's broker). A node proxy built before them drops
 * those fields and would act on the exchange without them (the broker's default token on every
 * GitHub request, a visitor's placeholder not seen as anyone's), so such a session goes only to
 * one whose `/admin/health` says it has them (`features`).
 */
export const exchangeFeaturesNeeded = (payload: Readonly<Record<string, unknown>>): string[] => {
  const edge = payload.edge as { exchange?: { exchanges?: ReadonlyArray<Record<string, unknown>> } } | undefined
  const need = new Set<string>()
  for (const one of edge?.exchange?.exchanges ?? []) {
    if (one.resource !== undefined) need.add("exchange.resource")
    if (one.basicUser !== undefined) need.add("exchange.basicUser")
  }
  return [...need].sort()
}

/** The exchanges of a session that need a feature, by id: for saying which. */
const exchangesNeeding = (payload: Readonly<Record<string, unknown>>): string[] => {
  const edge = payload.edge as { exchange?: { exchanges?: ReadonlyArray<Record<string, unknown>> } } | undefined
  return (edge?.exchange?.exchanges ?? []).filter((one) => one.resource !== undefined || one.basicUser !== undefined).map((one) => String(one.id))
}

/** How long what a node proxy said it can do is believed. */
const FEATURES_TTL_MS = 60_000

export class SharedProxyClient {
  private readonly adminKey: Buffer
  private readonly portForwardFn?: AgentPortForwardFn
  private readonly directConnectTimeoutMs: number
  private readonly requestTimeoutMs: number
  private readonly directRetryAfterMs: number
  private readonly preferDirect: boolean
  private readonly fetchImpl: FetchLike
  private readonly nowSec?: () => number
  private readonly pfPool: PortForwardPool

  private readonly directByIp = new Map<string, { readonly state: "reachable" | "unreachable"; readonly until: number }>()
  /** What each node proxy pod said it can do (`features` of /admin/health), for a while. */
  private readonly featuresByPod = new Map<string, { readonly features: ReadonlySet<string>; readonly until: number }>()
  private readonly failedDirectIps = new Map<string, number>()
  private clusterDirectUnreachableUntil = 0

  constructor(options: SharedProxyClientOptions) {
    this.adminKey = toBuffer(options.adminKey)
    this.portForwardFn = options.portForwardFn
    this.directConnectTimeoutMs = options.directConnectTimeoutMs ?? 250
    this.requestTimeoutMs = options.requestTimeoutMs ?? 15_000
    this.directRetryAfterMs = options.directRetryAfterMs ?? 60_000
    this.preferDirect = options.preferDirect ?? true
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.nowSec = options.nowSec
    this.pfPool = new PortForwardPool(options.portForwardFn)
  }

  invalidatePortForward(podName?: string, port?: number): void {
    if (podName !== undefined && port !== undefined) this.pfPool.invalidate(`${podName}:${port}`)
    else if (podName !== undefined) this.pfPool.invalidatePrefix(`${podName}:`)
    else this.pfPool.invalidateAll()
  }

  close(): void {
    this.pfPool.close()
  }

  private setIpReachability(podIp: string, entry: { readonly state: "reachable" | "unreachable"; readonly until: number }): void {
    this.directByIp.delete(podIp)
    if (this.directByIp.size >= MAX_DIRECT_IP_ENTRIES) {
      const oldest = this.directByIp.keys().next().value
      if (oldest !== undefined) this.directByIp.delete(oldest)
    }
    this.directByIp.set(podIp, entry)
  }

  private recordDirectFailure(podIp: string, now: number): void {
    this.setIpReachability(podIp, { state: "unreachable", until: now + this.directRetryAfterMs })
    for (const [ip, failedAt] of this.failedDirectIps) {
      if (now - failedAt >= this.directRetryAfterMs) this.failedDirectIps.delete(ip)
    }
    this.failedDirectIps.set(podIp, now)
    if (this.failedDirectIps.size >= 2) this.clusterDirectUnreachableUntil = now + this.directRetryAfterMs
  }

  private canTryDirect(target: SharedProxyTarget, now = Date.now()): boolean {
    if (!this.preferDirect || !target.podIp || now < this.clusterDirectUnreachableUntil) return false
    const hit = this.directByIp.get(target.podIp)
    return !(hit?.state === "unreachable" && now < hit.until)
  }

  async warmTransport(target: SharedProxyTarget): Promise<void> {
    if (!this.pfPool.available || this.canTryDirect(target)) return
    await this.pfPool.getOrOpen(
      `${target.podName}:${target.port}`,
      () => ({ podName: target.podName, ...(target.namespace ? { namespace: target.namespace } : {}) }),
      target.port,
    )
  }

  private async sendSigned<T>(
    url: string,
    upperMethod: string,
    normPath: string,
    rawBodyStr: string | undefined,
    rawBodyBytes: Buffer,
    transport: "direct" | "portForward",
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<SharedProxyResponse<T>> {
    const hmac = signSbxAdminRequest(this.adminKey, upperMethod, normPath, rawBodyBytes, this.nowSec?.())
    const sig = combineSignals(signal, timeoutMs)
    try {
      const res = await this.fetchImpl(url, {
        method: upperMethod,
        headers: { ...hmac, accept: "application/json", ...(rawBodyStr !== undefined ? { "content-type": "application/json" } : {}) },
        ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
        ...(sig.signal ? { signal: sig.signal } : {}),
      })
      const body = await res.text()
      return { status: res.status, ok: res.status >= 200 && res.status < 300, transport, data: tryParseJson<T>(body), body }
    } finally {
      sig.cleanup()
    }
  }

  private async requestViaPortForward<T>(
    target: SharedProxyTarget,
    upperMethod: string,
    normPath: string,
    rawBodyStr: string | undefined,
    rawBodyBytes: Buffer,
    opts: { readonly deadlineMs: number; readonly signal?: AbortSignal },
    allowRetry = true,
  ): Promise<SharedProxyResponse<T>> {
    const key = `${target.podName}:${target.port}`
    const tunnel = await this.pfPool.getOrOpen(
      key,
      () => ({ podName: target.podName, ...(target.namespace ? { namespace: target.namespace } : {}) }),
      target.port,
    )
    if (!tunnel) throw new SharedProxyError(`shared proxy ${target.podName}:${target.port} portForward unavailable`, 0, "", "none")
    const url = `${target.scheme ?? "http"}://127.0.0.1:${tunnel.localPort}${normPath}`
    try {
      return await this.sendSigned<T>(url, upperMethod, normPath, rawBodyStr, rawBodyBytes, "portForward", Math.max(1, opts.deadlineMs - Date.now()), opts.signal)
    } catch (cause) {
      if (opts.signal?.aborted) throw cause
      this.pfPool.invalidate(key, tunnel)
      if (allowRetry && Date.now() < opts.deadlineMs) {
        return this.requestViaPortForward<T>(target, upperMethod, normPath, rawBodyStr, rawBodyBytes, opts, false)
      }
      throw new SharedProxyError(`shared proxy ${target.podName}:${target.port} portForward error: ${shortErr(cause)}`, 0, "", "portForward", cause)
    }
  }

  async request<T = unknown>(
    target: SharedProxyTarget,
    method: string,
    pathWithQuery: string,
    opts: { readonly body?: unknown; readonly timeoutMs?: number; readonly signal?: AbortSignal } = {},
  ): Promise<SharedProxyResponse<T>> {
    const upperMethod = method.toUpperCase()
    const normPath = pathWithQuery.startsWith("/") ? pathWithQuery : `/${pathWithQuery}`
    const rawBodyStr = opts.body === undefined ? undefined : typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body)
    const rawBodyBytes = rawBodyStr !== undefined ? Buffer.from(rawBodyStr, "utf8") : Buffer.alloc(0)
    const totalBudgetMs = opts.timeoutMs ?? this.requestTimeoutMs
    const deadlineMs = Date.now() + totalBudgetMs

    let directError: unknown
    const now = Date.now()
    if (this.canTryDirect(target, now)) {
      const remaining = Math.max(1, deadlineMs - now)
      const timeoutMs = this.directByIp.get(target.podIp!)?.state === "reachable" ? remaining : Math.min(remaining, this.directConnectTimeoutMs)
      try {
        const out = await this.sendSigned<T>(
          `${target.scheme ?? "http"}://${target.podIp}:${target.port}${normPath}`,
          upperMethod,
          normPath,
          rawBodyStr,
          rawBodyBytes,
          "direct",
          timeoutMs,
          opts.signal,
        )
        this.setIpReachability(target.podIp!, { state: "reachable", until: Number.MAX_SAFE_INTEGER })
        this.failedDirectIps.delete(target.podIp!)
        this.clusterDirectUnreachableUntil = 0
        return out
      } catch (cause) {
        if (opts.signal?.aborted) throw cause
        if (cause instanceof Error && cause.name === "TimeoutError" && timeoutMs >= remaining) throw cause
        directError = cause
        this.recordDirectFailure(target.podIp!, Date.now())
      }
    }

    if (!this.portForwardFn) {
      throw new SharedProxyError(
        `shared proxy ${target.podName}:${target.port} unreachable${directError ? `: ${shortErr(directError)}` : " (no podIp or portForwardFn transport)"}`,
        0,
        "",
        "none",
        directError,
      )
    }
    const pfDeadlineMs = directError ? Math.max(deadlineMs, Date.now() + Math.min(totalBudgetMs, 10_000)) : deadlineMs
    return this.requestViaPortForward<T>(target, upperMethod, normPath, rawBodyStr, rawBodyBytes, {
      deadlineMs: pfDeadlineMs,
      ...(opts.signal ? { signal: opts.signal } : {}),
    })
  }

  private async checked<T = unknown>(
    target: SharedProxyTarget,
    method: string,
    path: string,
    label: string,
    opts?: { readonly body?: unknown; readonly timeoutMs?: number; readonly signal?: AbortSignal; readonly allow404?: boolean },
  ): Promise<SharedProxyResponse<T>> {
    const res = await this.request<T>(target, method, path, opts)
    if (res.ok || (opts?.allow404 && res.status === 404)) return res
    throw new SharedProxyError(`shared proxy ${label} failed (HTTP ${res.status}): ${res.body.trim().slice(0, 300)}`, res.status, res.body, res.transport)
  }

  /** What this node proxy can do, as its /admin/health says (none: one built before `features`). */
  private async featuresOf(target: SharedProxyTarget, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }): Promise<ReadonlySet<string>> {
    const key = `${target.namespace ?? ""}/${target.podName}`
    const known = this.featuresByPod.get(key)
    if (known && known.until > Date.now()) return known.features
    const res = await this.checked<{ readonly features?: unknown }>(target, "GET", "/admin/health", "GET health", opts)
    const said = res.data?.features
    const features = new Set(Array.isArray(said) ? said.filter((one): one is string => typeof one === "string") : [])
    this.featuresByPod.set(key, { features, until: Date.now() + FEATURES_TTL_MS })
    return features
  }

  /** Why this node proxy can't take a session that needs `need`, or null when it can. */
  private async lacking(target: SharedProxyTarget, payload: Readonly<Record<string, unknown>>, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }): Promise<string | null> {
    const need = exchangeFeaturesNeeded(payload)
    if (!need.length) return null
    const has = await this.featuresOf(target, opts)
    const missing = need.filter((one) => !has.has(one))
    if (!missing.length) return null
    return (
      `the node-proxy pod ${target.podName} runs an sbx-node-daemon image without ${missing.join(", ")}, which the edge exchange ${exchangesNeeding(payload).join(", ")} needs ` +
      `(GitHub from an identity broker, [github] broker): build the sbx-node-daemon image from this sbxctl (src/providers/nitro/guest/daemons) and roll the node-proxy DaemonSet to it ` +
      `(it updates OnDelete: delete pod ${target.podName} after setting the image). Until then a sandbox with that exchange is not made on this node`
    )
  }

  async putSession(target: SharedProxyTarget, sessionId: string, payload: Record<string, unknown>, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }) {
    // Never to a node proxy that would drop what the session's exchanges need and run them without it.
    const why = await this.lacking(target, payload, opts)
    if (why) throw new SharedProxyError(why, 412, "", "none")
    return this.checked(target, "PUT", `/admin/sessions/${encodeURIComponent(sessionId)}`, `PUT session ${sessionId}`, { body: payload, ...opts })
  }

  async bulkSessions(target: SharedProxyTarget, sessions: ReadonlyArray<Record<string, unknown>> | Record<string, unknown>, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }) {
    const list = Array.isArray(sessions) ? sessions : ((sessions as { sessions?: ReadonlyArray<Record<string, unknown>> }).sessions ?? [])
    // A session a node proxy can't take as it is is left out (it serves that sandbox nothing):
    // never given to it to run without what its exchanges need.
    const kept: Array<Record<string, unknown>> = []
    for (const one of list) {
      const why = await this.lacking(target, one, opts).catch((cause: unknown) => (cause instanceof Error ? cause.message : String(cause)))
      if (why) console.error(`sbx: left session ${String(one.sessionId ?? "")} out of node proxy ${target.podName}: ${why}`)
      else kept.push(one)
    }
    const body = Array.isArray(sessions) ? { sessions: kept } : { ...sessions, sessions: kept }
    return this.checked(target, "POST", "/admin/sessions/bulk", "POST bulk sessions", { body, ...opts })
  }

  deleteSession(target: SharedProxyTarget, sessionId: string, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }) {
    return this.checked(target, "DELETE", `/admin/sessions/${encodeURIComponent(sessionId)}`, `DELETE session ${sessionId}`, { ...opts, allow404: true })
  }

  health(target: SharedProxyTarget, opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }) {
    return this.request<{ readonly ok?: boolean; readonly bootId?: string; readonly sessions?: number; readonly egressCaSha256?: string }>(target, "GET", "/admin/health", opts)
  }
}

// ---------------------------------------------------------------- AgentClient

export const DEFAULT_AGENT_GATEWAY_PORT = 8082
const DEFAULT_PROBE_TIMEOUT_MS = 150
const DEFAULT_TOPOLOGY_TTL_MS = 5 * 60_000
const DIRECT_NODE_BACKOFF_MS = 15_000

export interface AgentTarget {
  readonly clusterKey?: string
  readonly podIp: string
  readonly podToken: string
  readonly gatewayPodIp?: string
  readonly nodeInternalIp?: string
  readonly gatewayPodName?: string
  readonly gatewayNamespace?: string
  readonly gatewayPort?: number
  readonly gatewayScheme?: "http" | "https"
  readonly certSha256?: string
}

export interface AgentHealthResult {
  readonly ok: boolean
  readonly status: number
  readonly state?: string
  readonly pod?: string
  readonly certSha256?: string
  readonly topology: "direct" | "tunnel"
}

export type AgentClaimStreamResult =
  | { readonly status: 200; readonly topology: "direct" | "tunnel"; readonly done: Promise<void>; readonly certSha256?: string }
  | { readonly status: 409; readonly topology: "direct" | "tunnel" }

export type AgentClaimSessionResult =
  | { readonly status: 200; readonly topology: "direct" | "tunnel"; readonly done: Promise<void>; readonly sessionRegistered: boolean; readonly agentStarted: boolean; readonly certSha256?: string }
  | { readonly status: 404; readonly topology: "direct" | "tunnel" }
  | { readonly status: 409; readonly topology: "direct" | "tunnel" }

export interface AgentExecRequest {
  readonly cmd: ReadonlyArray<string>
  readonly stdinB64?: string
  readonly stdin?: string | Uint8Array
  readonly env?: Readonly<Record<string, string>>
  readonly user?: string
  readonly cwd?: string
  readonly inSandbox?: boolean
  readonly timeoutMs?: number
}

export interface AgentExecResult {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
  readonly topology: "direct" | "tunnel"
  readonly certSha256?: string
}

const readCertSha256 = (res?: Response): string | undefined => {
  const raw = res?.headers?.get("x-sbx-agent-cert-sha256")?.trim().toLowerCase()
  return raw && /^[0-9a-f]{64}$/.test(raw) ? raw : undefined
}

export interface AgentTunnel {
  send(data: Uint8Array): void
  onData(cb: (chunk: Uint8Array) => void): void
  onClose(cb: () => void): void
  close(): void
}

export type GatewayPodRef = string | { readonly podName: string; readonly namespace?: string }

export interface AgentClientOptions {
  readonly gatewayHmacKey: Buffer | Uint8Array | string
  readonly portForwardFn?: AgentPortForwardFn
  readonly pickGatewayPod?: (clusterKey: string) => GatewayPodRef | undefined | Promise<GatewayPodRef | undefined>
  readonly gatewayPort?: number
  readonly gatewayScheme?: "http" | "https"
  readonly probeTimeoutMs?: number
  readonly topologyTtlMs?: number
  readonly ca?: string
  readonly tcpProbe?: (host: string, port: number, timeoutMs: number) => Promise<boolean>
  readonly fetch?: FetchLike
  readonly nowSec?: () => number
}

interface TopologyCacheEntry {
  readonly mode: "direct" | "tunnel" | "unavailable"
  readonly directPrefer?: "pod" | "node"
  readonly expiresAtMs: number
}

const defaultTcpProbe = (host: string, port: number, timeoutMs: number): Promise<boolean> =>
  new Promise((resolve) => {
    let settled = false
    let sock: ReturnType<typeof tcpConnect> | undefined
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock?.destroy() } catch {}
      resolve(ok)
    }
    const timer = setTimeout(() => finish(false), timeoutMs)
    timer.unref?.()
    try {
      sock = tcpConnect({ host, port })
      sock.once("connect", () => finish(true))
      sock.once("error", () => finish(false))
    } catch {
      finish(false)
    }
  })

/** Client for in-pod `agent.py` via `node-proxy`:8082 supporting direct VPC, pooled port-forward, or K8s fallback. */
export class AgentClient {
  private readonly gatewayHmacKey: Buffer
  private readonly portForwardFn?: AgentPortForwardFn
  private readonly pickGatewayPod?: (clusterKey: string) => GatewayPodRef | undefined | Promise<GatewayPodRef | undefined>
  private readonly defaultGatewayPort: number
  private readonly defaultGatewayScheme: "http" | "https"
  private readonly probeTimeoutMs: number
  private readonly topologyTtlMs: number
  private readonly ca?: string
  private readonly tcpProbe: (host: string, port: number, timeoutMs: number) => Promise<boolean>
  private readonly fetchImpl: FetchLike
  private readonly nowSec?: () => number
  private readonly pfPool: PortForwardPool

  private readonly topologyByCluster = new Map<string, TopologyCacheEntry>()
  private readonly probeInFlight = new Map<string, Promise<boolean>>()
  private readonly directNodeBackoff = new Map<string, number>()
  private readonly failedDirectNodes = new Map<string, number>()
  private readonly claimSessionUnsupported = new Map<string, number>()

  constructor(options: AgentClientOptions) {
    this.gatewayHmacKey = toBuffer(options.gatewayHmacKey)
    this.portForwardFn = options.portForwardFn
    this.pickGatewayPod = options.pickGatewayPod
    this.defaultGatewayPort = options.gatewayPort ?? DEFAULT_AGENT_GATEWAY_PORT
    this.defaultGatewayScheme = options.gatewayScheme ?? "http"
    this.probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS
    this.topologyTtlMs = options.topologyTtlMs ?? DEFAULT_TOPOLOGY_TTL_MS
    this.ca = options.ca
    this.tcpProbe = options.tcpProbe ?? defaultTcpProbe
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.nowSec = options.nowSec
    this.pfPool = new PortForwardPool(options.portForwardFn)
  }

  resetTopology(clusterKey?: string): void {
    this.directNodeBackoff.clear()
    this.failedDirectNodes.clear()
    if (clusterKey) {
      this.topologyByCluster.delete(clusterKey)
      this.claimSessionUnsupported.delete(clusterKey)
    } else {
      this.topologyByCluster.clear()
      this.claimSessionUnsupported.clear()
    }
  }

  invalidateTunnel(clusterKey?: string): void {
    if (clusterKey) this.pfPool.invalidatePrefix(`${clusterKey}:`)
    else this.pfPool.invalidateAll()
  }

  close(): void {
    this.pfPool.close()
    this.topologyByCluster.clear()
    this.directNodeBackoff.clear()
    this.failedDirectNodes.clear()
    this.claimSessionUnsupported.clear()
  }

  cachedTopology(clusterKey = "default"): "direct" | "tunnel" | "unavailable" | "unknown" {
    const hit = this.topologyByCluster.get(clusterKey)
    return !hit || Date.now() >= hit.expiresAtMs ? "unknown" : hit.mode
  }

  private async probeDirect(clusterKey: string, host: string, port: number): Promise<boolean> {
    const key = `${clusterKey}:${host}:${port}`
    let inflight = this.probeInFlight.get(key)
    if (!inflight) {
      inflight = this.tcpProbe(host, port, this.probeTimeoutMs).finally(() => {
        if (this.probeInFlight.get(key) === inflight) this.probeInFlight.delete(key)
      })
      this.probeInFlight.set(key, inflight)
    }
    return inflight
  }

  private ensureTunnel(clusterKey: string, target: AgentTarget, preferFreshGateway = false): Promise<PooledTunnel | null> {
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const targetRef: GatewayPodRef | undefined = target.gatewayPodName
      ? { podName: target.gatewayPodName, ...(target.gatewayNamespace ? { namespace: target.gatewayNamespace } : {}) }
      : undefined
    return this.pfPool.getOrOpen(
      `${clusterKey}:${port}`,
      async () => (preferFreshGateway ? (await this.pickGatewayPod?.(clusterKey)) ?? targetRef : targetRef ?? (await this.pickGatewayPod?.(clusterKey))),
      port,
    )
  }

  private clearDirectNodeFailure(clusterKey: string, nodeIp: string): void {
    const k = `${clusterKey}:${nodeIp}`
    this.directNodeBackoff.delete(k)
    this.failedDirectNodes.delete(k)
  }

  private recordDirectNodeFailure(clusterKey: string, nodeIp: string, now: number): void {
    const k = `${clusterKey}:${nodeIp}`
    this.directNodeBackoff.set(k, now + DIRECT_NODE_BACKOFF_MS)
    for (const [fk, ts] of this.failedDirectNodes) if (now - ts >= this.topologyTtlMs) this.failedDirectNodes.delete(fk)
    this.failedDirectNodes.set(k, now)
    let countForCluster = 0
    for (const fk of this.failedDirectNodes.keys()) if (fk.startsWith(`${clusterKey}:`)) countForCluster++
    if (countForCluster >= 2) {
      this.topologyByCluster.set(clusterKey, { mode: this.portForwardFn ? "tunnel" : "unavailable", expiresAtMs: now + this.topologyTtlMs })
    }
  }

  private async resolveGateway(
    target: AgentTarget,
    forceTunnel = false,
    preferFreshGateway = false,
  ): Promise<{ readonly baseUrl: string; readonly topology: "direct" | "tunnel"; readonly clusterKey: string; readonly directHost?: string; readonly tunnel?: PooledTunnel }> {
    const clusterKey = target.clusterKey ?? "default"
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const scheme = target.gatewayScheme ?? this.defaultGatewayScheme
    const now = Date.now()
    const cached = this.topologyByCluster.get(clusterKey)
    const validCache = cached && now < cached.expiresAtMs ? cached : undefined
    const validMode = validCache?.mode

    if (validMode === "unavailable") throw new AgentUnavailableError(`agent gateway unavailable for pod ${target.podIp} (cluster ${clusterKey})`)

    const directCandidates: Array<{ readonly host: string; readonly kind: "pod" | "node" }> = []
    if (validCache?.directPrefer !== "node" && target.gatewayPodIp) directCandidates.push({ host: target.gatewayPodIp, kind: "pod" })
    if (validCache?.directPrefer !== "pod" && target.nodeInternalIp && target.nodeInternalIp !== target.gatewayPodIp) {
      directCandidates.push({ host: target.nodeInternalIp, kind: "node" })
    }
    const hasDirect = directCandidates.length > 0

    if (!forceTunnel && hasDirect && (validMode === undefined || validMode === "direct")) {
      const eligible = directCandidates.filter((c) => now >= (this.directNodeBackoff.get(`${clusterKey}:${c.host}`) ?? 0))
      if (eligible.length > 0) {
        if (validMode === "direct") {
          return { baseUrl: `${scheme}://${eligible[0]!.host}:${port}`, topology: "direct", clusterKey, directHost: eligible[0]!.host }
        }
        const results = await Promise.all(eligible.map((c) => this.probeDirect(clusterKey, c.host, port)))
        const winnerIdx = results.findIndex(Boolean)
        if (winnerIdx >= 0) {
          for (let i = 0; i < results.length; i++) {
            if (!results[i]) this.directNodeBackoff.set(`${clusterKey}:${eligible[i]!.host}`, now + DIRECT_NODE_BACKOFF_MS)
          }
          const winner = eligible[winnerIdx]!
          this.topologyByCluster.set(clusterKey, {
            mode: "direct",
            ...(eligible.length > 1 ? { directPrefer: winner.kind } : {}),
            expiresAtMs: now + this.topologyTtlMs,
          })
          return { baseUrl: `${scheme}://${winner.host}:${port}`, topology: "direct", clusterKey, directHost: winner.host }
        }
      }
    }

    if (this.pfPool.available) {
      const tunnel = await this.ensureTunnel(clusterKey, target, preferFreshGateway)
      if (tunnel) {
        if (hasDirect && validMode !== "direct") this.topologyByCluster.set(clusterKey, { mode: "tunnel", expiresAtMs: now + this.topologyTtlMs })
        return { baseUrl: `${scheme}://127.0.0.1:${tunnel.localPort}`, topology: "tunnel", clusterKey, tunnel }
      }
    }

    if (hasDirect || validMode !== "direct") {
      this.topologyByCluster.set(clusterKey, { mode: "unavailable", expiresAtMs: now + Math.min(this.topologyTtlMs, 30_000) })
    }
    throw new AgentUnavailableError(`agent gateway unavailable for pod ${target.podIp} (cluster ${clusterKey})`)
  }

  private gatewayHeaders(
    target: AgentTarget,
    method: string,
    pathWithQuery: string,
    body?: string | Uint8Array,
    extra?: Record<string, string>,
    adminKey?: Buffer | Uint8Array | string,
  ): Record<string, string> {
    const nowSec = this.nowSec?.() ?? Date.now() / 1000
    const hmac = signSbxAdminRequest(this.gatewayHmacKey, method, pathWithQuery, body, nowSec)
    const adminSig = adminKey ? signSbxAdminRequest(adminKey, method, pathWithQuery, body, nowSec)["X-Sbx-Signature"] : undefined
    const bearer = `Bearer ${target.podToken}`
    return {
      ...hmac,
      ...(adminSig ? { "X-Sbx-Admin-Signature": adminSig } : {}),
      "X-Sbx-Agent-Auth": bearer,
      Authorization: bearer,
      ...(target.certSha256 ? { "X-Sbx-Agent-Cert-Sha256": target.certSha256 } : {}),
      ...(extra ?? {}),
    }
  }

  private async failoverTransport<R>(
    resolved: { readonly topology: "direct" | "tunnel"; readonly clusterKey: string; readonly directHost?: string; readonly tunnel?: PooledTunnel },
    allowReconnect: boolean,
    canRetry: boolean,
    retryFn: (forceTunnel: boolean, preferFreshGateway: boolean) => Promise<R>,
  ): Promise<R | undefined> {
    if (resolved.topology === "tunnel") {
      if (resolved.tunnel) this.pfPool.invalidate(resolved.tunnel.key, resolved.tunnel)
      if (allowReconnect && canRetry) return retryFn(false, true)
    } else {
      if (resolved.directHost) this.recordDirectNodeFailure(resolved.clusterKey, resolved.directHost, Date.now())
      if (allowReconnect && canRetry && this.pfPool.available) return retryFn(true, false)
    }
    return undefined
  }

  private async fetchGateway(
    target: AgentTarget,
    method: string,
    pathWithQuery: string,
    opts: {
      readonly body?: string | Uint8Array
      readonly extraHeaders?: Record<string, string>
      readonly adminKey?: Buffer | Uint8Array | string
      readonly expectedGatewayPodName?: string
      readonly timeoutMs?: number
      readonly signal?: AbortSignal
      readonly idempotent: boolean
    },
  ): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> {
    const attempt = async (allowReconnect: boolean, forceTunnel: boolean, preferFresh = false): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> => {
      const resolved = await this.resolveGateway(target, forceTunnel, preferFresh)
      if (opts.expectedGatewayPodName && resolved.topology === "tunnel" && resolved.tunnel?.podName !== opts.expectedGatewayPodName) {
        throw new CrossNodeGatewayError(`tunnel gateway ${resolved.tunnel?.podName ?? "none"} does not match ${opts.expectedGatewayPodName}`)
      }
      const sig = combineSignals(opts.signal, opts.timeoutMs)
      const init: Record<string, unknown> = {
        method,
        headers: this.gatewayHeaders(target, method, pathWithQuery, opts.body, opts.extraHeaders, opts.adminKey),
        ...(opts.body !== undefined ? { body: opts.body } : {}),
        ...(sig.signal ? { signal: sig.signal } : {}),
        ...(this.ca && resolved.baseUrl.startsWith("https://") ? { tls: { ca: this.ca } } : {}),
      }
      try {
        const res = await this.fetchImpl(`${resolved.baseUrl}${pathWithQuery}`, init as RequestInit)
        if (resolved.topology === "direct" && resolved.directHost) this.clearDirectNodeFailure(resolved.clusterKey, resolved.directHost)
        return { res, topology: resolved.topology }
      } catch (cause) {
        if (opts.signal?.aborted) throw cause
        if (isTimeoutCause(cause, sig.signal, opts.signal)) throw toTimeoutError(cause)
        const canRetry = opts.idempotent || isPreConnectError(cause)
        const retried = await this.failoverTransport(resolved, allowReconnect, canRetry, (ft, pf) => attempt(false, ft, pf))
        if (retried) return retried
        if (!opts.idempotent && !isPreConnectError(cause)) {
          throw new AgentRequestError(`agent gateway transport dropped mid-request (${resolved.topology}): ${shortErr(cause)}`, 502)
        }
        throw new AgentUnavailableError(`agent gateway transport error (${resolved.topology}): ${shortErr(cause)}`, cause)
      } finally {
        sig.cleanup()
      }
    }
    return attempt(true, false, false)
  }

  private async assertGatewayStatus(res: Response, action: string, extraUnavailableStatus?: number): Promise<void> {
    if (res.status >= 200 && res.status < 300) return
    const errBody = await res.text().catch(() => "")
    if (res.status === 502 || res.status === 503 || res.status === 504 || res.status === extraUnavailableStatus) {
      throw new AgentUnavailableError(`agent ${action} unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    throw new AgentRequestError(`agent ${action} failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
  }

  async health(target: AgentTarget, opts: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {}): Promise<AgentHealthResult> {
    const { res, topology } = await this.fetchGateway(target, "GET", `/pods/${target.podIp}/v1/health`, {
      timeoutMs: opts.timeoutMs ?? 5_000,
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: true,
    })
    const parsed = tryParseJson<{ ok?: boolean; state?: string; pod?: string; certSha256?: string }>(await res.text().catch(() => ""))
    const certSha256 = parsed?.certSha256 ?? readCertSha256(res)
    return {
      ok: res.status >= 200 && res.status < 300 && parsed?.ok !== false,
      status: res.status,
      ...(parsed?.state !== undefined ? { state: parsed.state } : {}),
      ...(parsed?.pod !== undefined ? { pod: parsed.pod } : {}),
      ...(certSha256 !== undefined ? { certSha256 } : {}),
      topology,
    }
  }

  private async postStreamRequest(
    target: AgentTarget,
    endpoint: "claim" | "rollback" | "claim-session",
    label: string,
    payload: Record<string, unknown>,
    opts: {
      readonly onLine?: (line: string) => void
      readonly signal?: AbortSignal
      readonly timeoutMs?: number
      readonly adminKey?: Buffer | Uint8Array | string
      readonly expectedGatewayPodName?: string
      readonly accept404?: boolean
    } = {},
  ): Promise<{ readonly status: 200 | 404 | 409; readonly topology: "direct" | "tunnel"; readonly res?: Response; readonly done?: Promise<void> }> {
    const { res, topology } = await this.fetchGateway(target, "POST", `/pods/${target.podIp}/v1/${endpoint}?stream=1`, {
      body: JSON.stringify(payload),
      extraHeaders: { "content-type": "application/json" },
      ...(opts.adminKey ? { adminKey: opts.adminKey } : {}),
      ...(opts.expectedGatewayPodName ? { expectedGatewayPodName: opts.expectedGatewayPodName } : {}),
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: false,
    })
    if ((opts.accept404 && res.status === 404) || res.status === 409) {
      await res.body?.cancel().catch(() => undefined)
      return { status: res.status as 404 | 409, topology }
    }
    await this.assertGatewayStatus(res, label)
    const done = res.body
      ? readStreamLines(res.body, (line) => { opts.onLine?.(line) }, {
          ...(opts.signal ? { signal: opts.signal } : {}),
          maxLineChars: MAX_LINE_BUF_CHARS,
          swallowAbort: true,
          onTooLong: (m) => new Error(`agent ${label}Stream line exceeded ${m} chars`),
        })
      : Promise.resolve()
    return { status: 200, topology, res, done }
  }

  async claimWithSession(
    target: AgentTarget,
    opts: {
      readonly claim: Record<string, unknown>
      readonly sessionId?: string
      readonly session?: Record<string, unknown>
      readonly adminKey?: Buffer | Uint8Array | string
      readonly expectedGatewayPodName?: string
      readonly autoStart?: boolean
      readonly onLine?: (line: string) => void
      readonly signal?: AbortSignal
      readonly timeoutMs?: number
    },
  ): Promise<AgentClaimSessionResult> {
    const clusterKey = target.clusterKey ?? "default"
    const unsupportedUntil = this.claimSessionUnsupported.get(clusterKey)
    if (unsupportedUntil !== undefined) {
      if (Date.now() < unsupportedUntil) return { status: 404, topology: "direct" }
      this.claimSessionUnsupported.delete(clusterKey)
    }

    const hasSession = Boolean(opts.sessionId && opts.session)
    let out: Awaited<ReturnType<AgentClient["postStreamRequest"]>>
    try {
      out = await this.postStreamRequest(
        target,
        "claim-session",
        "claim-session",
        { claim: opts.claim, ...(hasSession ? { sessionId: opts.sessionId, session: opts.session } : {}), autoStart: Boolean(opts.autoStart) },
        {
          ...(opts.onLine ? { onLine: opts.onLine } : {}),
          ...(opts.signal ? { signal: opts.signal } : {}),
          ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
          ...(hasSession && opts.adminKey ? { adminKey: opts.adminKey } : {}),
          ...(hasSession && opts.expectedGatewayPodName ? { expectedGatewayPodName: opts.expectedGatewayPodName } : {}),
          accept404: true,
        },
      )
    } catch (cause) {
      if (cause instanceof CrossNodeGatewayError) return { status: 404, topology: "tunnel" }
      throw cause
    }

    if (out.status === 404) {
      this.claimSessionUnsupported.set(clusterKey, Date.now() + DEFAULT_TOPOLOGY_TTL_MS)
      return { status: 404, topology: out.topology }
    }
    if (out.status === 409) return { status: 409, topology: out.topology }
    const certSha256 = readCertSha256(out.res)
    return {
      status: 200,
      topology: out.topology,
      done: out.done!,
      sessionRegistered: out.res?.headers.get("x-sbx-session-registered") === "1",
      agentStarted: out.res?.headers.get("x-sbx-agent-started") === "1",
      ...(certSha256 ? { certSha256 } : {}),
    }
  }

  async reserveStandby(target: AgentTarget, reserveToken: string, opts: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {}): Promise<{ readonly status: 200 | 409; readonly topology: "direct" | "tunnel"; readonly certSha256?: string }> {
    const { res, topology } = await this.fetchGateway(target, "POST", `/pods/${target.podIp}/v1/claim`, {
      body: JSON.stringify({ reserveOnly: true, reserveToken }),
      extraHeaders: { "content-type": "application/json" },
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: false,
    })
    if (res.status === 409) {
      await res.body?.cancel().catch(() => undefined)
      return { status: 409, topology }
    }
    await this.assertGatewayStatus(res, "reserveStandby", 400)
    const certSha256 = readCertSha256(res)
    await res.body?.cancel().catch(() => undefined)
    return { status: 200, topology, ...(certSha256 ? { certSha256 } : {}) }
  }

  async startStandby(target: AgentTarget, opts: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {}): Promise<void> {
    const { res } = await this.fetchGateway(target, "POST", `/pods/${target.podIp}/v1/start`, {
      body: "{}",
      extraHeaders: { "content-type": "application/json" },
      timeoutMs: opts.timeoutMs ?? 10_000,
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: true,
    })
    if (res.status === 404 || (res.status >= 200 && res.status < 300)) {
      await res.body?.cancel().catch(() => undefined)
      return
    }
    await this.assertGatewayStatus(res, "start")
  }

  async abortClaim(target: AgentTarget, opts: { readonly timeoutMs?: number } = {}): Promise<void> {
    try {
      const { res } = await this.fetchGateway(target, "POST", `/pods/${target.podIp}/v1/abort-claim`, {
        body: "{}",
        extraHeaders: { "content-type": "application/json" },
        timeoutMs: opts.timeoutMs ?? 5_000,
        idempotent: true,
      })
      await res.body?.cancel().catch(() => undefined)
    } catch {}
  }

  async claimStream(target: AgentTarget, claimPayload: Record<string, unknown>, onLine: (line: string) => void, signal?: AbortSignal, opts: { readonly timeoutMs?: number } = {}): Promise<AgentClaimStreamResult> {
    const out = await this.postStreamRequest(target, "claim", "claim", claimPayload, { onLine, ...(signal ? { signal } : {}), ...opts })
    if (out.status === 409) return { status: 409, topology: out.topology }
    const certSha256 = readCertSha256(out.res)
    return { status: 200, topology: out.topology, done: out.done!, ...(certSha256 ? { certSha256 } : {}) }
  }

  async rollbackStream(target: AgentTarget, payload: Record<string, unknown>, onLine?: (line: string) => void, signal?: AbortSignal, opts: { readonly timeoutMs?: number } = {}): Promise<AgentClaimStreamResult> {
    const out = await this.postStreamRequest(target, "rollback", "rollback", payload, { ...(onLine ? { onLine } : {}), ...(signal ? { signal } : {}), ...opts })
    if (out.status === 409) return { status: 409, topology: out.topology }
    const certSha256 = readCertSha256(out.res)
    return { status: 200, topology: out.topology, done: out.done!, ...(certSha256 ? { certSha256 } : {}) }
  }

  async exec(
    target: AgentTarget,
    req: AgentExecRequest,
    opts: { readonly onStdout?: (chunk: string) => void; readonly onlyStream?: boolean; readonly onStderr?: (chunk: string) => void; readonly signal?: AbortSignal; readonly timeoutMs?: number } = {},
  ): Promise<AgentExecResult> {
    const payload: Record<string, unknown> = {
      cmd: req.cmd,
      ...(req.stdinB64 !== undefined
        ? { stdinB64: req.stdinB64 }
        : req.stdin !== undefined
          ? { stdinB64: (typeof req.stdin === "string" ? Buffer.from(req.stdin, "utf8") : Buffer.from(req.stdin.buffer, req.stdin.byteOffset, req.stdin.byteLength)).toString("base64") }
          : {}),
      ...(req.env ? { env: req.env } : {}),
      ...(req.user ? { user: req.user } : {}),
      ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
      ...(req.inSandbox !== undefined ? { inSandbox: req.inSandbox } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    }
    const { res, topology } = await this.fetchGateway(target, "POST", `/pods/${target.podIp}/v1/exec`, {
      body: JSON.stringify(payload),
      extraHeaders: { "content-type": "application/json" },
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: false,
    })
    if (res.status === 502) {
      const said = await res.text().catch(() => "")
      const message = `agent exec unavailable (HTTP 502): ${said.slice(0, 200)}`
      throw NEVER_REACHED_AGENT_RE.test(said) ? new AgentUnavailableError(message) : new AgentRequestError(message, 502, said)
    }
    await this.assertGatewayStatus(res, "exec")

    const outDecoder = new TextDecoder("utf-8")
    const errDecoder = new TextDecoder("utf-8")
    const keepStdout = !(opts.onlyStream && opts.onStdout)
    let stdout = ""
    let stderr = ""
    let exitCode: number | null = null

    const handleFrame = (rawLine: string) => {
      const frame = tryParseJson<{ t?: string; d?: string; code?: number }>(rawLine)
      if (!frame) return
      if ((frame.t === "o" || frame.t === "e") && typeof frame.d === "string") {
        const isOut = frame.t === "o"
        const chunk = (isOut ? outDecoder : errDecoder).decode(Buffer.from(frame.d, "base64"), { stream: true })
        if (!chunk) return
        if (isOut) { if (keepStdout) stdout += chunk; opts.onStdout?.(chunk) }
        else { stderr += chunk; opts.onStderr?.(chunk) }
      } else if (frame.t === "x" && typeof frame.code === "number") {
        exitCode = frame.code
      }
    }

    if (res.body) {
      await readStreamLines(res.body, handleFrame, {
        ...(opts.signal ? { signal: opts.signal } : {}),
        maxLineChars: MAX_LINE_BUF_CHARS,
        onTooLong: (m) => new AgentRequestError(`agent exec NDJSON frame exceeded ${m} chars`, 502),
      })
    }

    const outTail = outDecoder.decode()
    if (outTail) { if (keepStdout) stdout += outTail; opts.onStdout?.(outTail) }
    const errTail = errDecoder.decode()
    if (errTail) { stderr += errTail; opts.onStderr?.(errTail) }
    const certSha256 = readCertSha256(res)
    if (exitCode === null) throw new AgentRequestError("agent exec stream closed without exit code frame", 502)
    return { exitCode, stdout, stderr, topology, ...(certSha256 ? { certSha256 } : {}) }
  }

  async putFileChunk(
    target: AgentTarget,
    opts: {
      readonly path: string
      readonly uploadId: string
      readonly op: "append" | "commit" | "abort"
      readonly mode?: string
      readonly mkdir?: boolean
      readonly user?: string
      readonly chunk?: Uint8Array
      readonly timeoutMs?: number
    },
  ): Promise<{ readonly path: string; readonly size: number }> {
    const qs = new URLSearchParams({ path: opts.path, uploadId: opts.uploadId, op: opts.op })
    if (opts.mode) qs.set("mode", opts.mode)
    if (opts.mkdir !== undefined) qs.set("mkdir", opts.mkdir ? "1" : "0")
    if (opts.user) qs.set("user", opts.user)
    const pathWithQuery = `/pods/${target.podIp}/v1/files?${qs}`
    const { res } = await this.fetchGateway(target, "PUT", pathWithQuery, {
      body: opts.chunk ?? new Uint8Array(),
      extraHeaders: { "Content-Type": "application/octet-stream" },
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      idempotent: opts.op === "abort",
    })
    await this.assertGatewayStatus(res, "file put")
    return (await res.json()) as { path: string; size: number }
  }

  async getFileStream(
    target: AgentTarget,
    opts: { readonly path: string; readonly user?: string; readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<ReadableStream<Uint8Array>> {
    const qs = new URLSearchParams({ path: opts.path })
    if (opts.user) qs.set("user", opts.user)
    const pathWithQuery = `/pods/${target.podIp}/v1/files?${qs}`
    const { res } = await this.fetchGateway(target, "GET", pathWithQuery, {
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: true,
    })
    await this.assertGatewayStatus(res, "file get")
    if (!res.body) return new ReadableStream({ start(c) { c.close() } })
    return res.body as ReadableStream<Uint8Array>
  }

  async openTunnel(target: AgentTarget, port: number, signal?: AbortSignal, opts: { readonly timeoutMs?: number } = {}): Promise<AgentTunnel> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new AgentRequestError(`invalid tunnel port: ${port}`, 400)
    if (signal?.aborted) throw new AgentUnavailableError("tunnel open aborted")

    const path = `/pods/${target.podIp}/v1/tunnel?port=${port}`
    const timeoutMs = opts.timeoutMs ?? 10_000
    const MAX_PENDING_TUNNEL_BYTES = 2 * 1024 * 1024

    const dial = async (allowReconnect: boolean, forceTunnel: boolean, preferFreshGateway = false): Promise<AgentTunnel> => {
      const resolved = await this.resolveGateway(target, forceTunnel, preferFreshGateway)
      if (signal?.aborted) throw new AgentUnavailableError("tunnel open aborted")
      const wsUrl = `${resolved.baseUrl.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")}${path}`
      const headers = this.gatewayHeaders(target, "GET", path)

      try {
        return await new Promise<AgentTunnel>((resolve, reject) => {
          let ws: WebSocket
          try {
            ws = new WebSocket(wsUrl, { headers, ...(this.ca && wsUrl.startsWith("wss://") ? { tls: { ca: this.ca } } : {}) } as any)
          } catch (cause) {
            reject(new AgentUnavailableError(`failed to open agent tunnel websocket: ${shortErr(cause)}`, cause))
            return
          }
          ws.binaryType = "arraybuffer"

          let opened = false
          let closed = false
          let localClosed = false
          let remoteClosed = false
          let dataCb: ((chunk: Uint8Array) => void) | undefined
          const closeCbs: Array<() => void> = []
          const pendingData: Uint8Array[] = []
          let pendingBytes = 0
          let errMsg = ""

          const fireClose = () => {
            if (closed) return
            closed = true
            pendingData.length = 0
            pendingBytes = 0
            dataCb = undefined
            signal?.removeEventListener("abort", onAbort)
            for (const cb of closeCbs.splice(0)) {
              try { cb() } catch {}
            }
          }
          const closeSocket = () => {
            localClosed = true
            if (!closed) try { ws.close() } catch {}
            fireClose()
          }
          const onAbort = () => {
            if (!opened) {
              clearTimeout(timer)
              closeSocket()
              reject(new AgentUnavailableError("tunnel open aborted"))
            } else closeSocket()
          }
          const timer = setTimeout(() => {
            if (opened) return
            closeSocket()
            const err = new Error(`agent tunnel timed out after ${timeoutMs}ms`)
            err.name = "TimeoutError"
            reject(err)
          }, timeoutMs)
          timer.unref?.()
          signal?.addEventListener("abort", onAbort, { once: true })

          ws.onopen = () => {
            if (closed || localClosed) { try { ws.close() } catch {}; return }
            opened = true
            clearTimeout(timer)
            if (resolved.topology === "direct" && resolved.directHost) this.clearDirectNodeFailure(resolved.clusterKey, resolved.directHost)
            resolve({
              send(data) {
                if (!closed && !remoteClosed && !localClosed && ws.readyState === WebSocket.OPEN) {
                  try { ws.send(data) } catch { closeSocket() }
                }
              },
              onData(cb) {
                if (closed) return
                dataCb = cb
                while (pendingData.length > 0 && !closed && !localClosed) {
                  const next = pendingData.shift()!
                  pendingBytes = Math.max(0, pendingBytes - next.byteLength)
                  cb(next)
                }
                if (remoteClosed && !closed) fireClose()
              },
              onClose(cb) {
                if (closed) cb()
                else closeCbs.push(cb)
              },
              close: closeSocket,
            })
          }

          ws.onmessage = (ev) => {
            if (closed || localClosed || remoteClosed) return
            const chunk = toBytes(ev.data)
            if (chunk.length === 0) return
            if (dataCb) { dataCb(chunk); return }
            if (pendingBytes + chunk.byteLength > MAX_PENDING_TUNNEL_BYTES) { closeSocket(); return }
            pendingBytes += chunk.byteLength
            pendingData.push(chunk)
          }
          ws.onerror = (ev: any) => {
            const msg = String(ev?.message ?? ev?.error?.message ?? ev?.error ?? "")
            if (msg) errMsg ||= msg
          }
          ws.onclose = (ev) => {
            clearTimeout(timer)
            if (!opened) {
              closed = true
              pendingData.length = 0
              pendingBytes = 0
              signal?.removeEventListener("abort", onAbort)
              const combined = `${errMsg} ${ev.reason ?? ""}`.trim()
              const statusMatch = /\b(400|401|403|404|409|429|500|502|503|504)\b/.exec(combined)
              if (statusMatch) {
                const status = Number(statusMatch[1])
                reject(status < 500
                  ? new AgentRequestError(combined || `agent tunnel rejected (HTTP ${status})`, status)
                  : new SandboxPortUnavailableError(combined || `agent tunnel sandbox port unavailable (HTTP ${status})`))
                return
              }
              reject(new AgentUnavailableError(combined || `agent tunnel closed before open (${ev.code})`))
              return
            }
            if (!dataCb && pendingData.length > 0 && !localClosed) {
              remoteClosed = true
              signal?.removeEventListener("abort", onAbort)
              return
            }
            fireClose()
          }
        })
      } catch (cause) {
        if (signal?.aborted || cause instanceof AgentRequestError || cause instanceof SandboxPortUnavailableError || (cause instanceof Error && cause.name === "TimeoutError")) {
          throw cause
        }
        const retried = await this.failoverTransport(resolved, allowReconnect, true, (ft, pf) => dial(false, ft, pf))
        if (retried) return retried
        throw cause
      }
    }
    return dial(true, false, false)
  }
}
