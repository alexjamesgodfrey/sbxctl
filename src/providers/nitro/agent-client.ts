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

// ---------------------------------------------------------------- crypto wire contracts

const toBuffer = (input: Buffer | Uint8Array | string | undefined): Buffer => {
  if (input === undefined) return Buffer.alloc(0)
  if (Buffer.isBuffer(input)) return input
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  return Buffer.from(input, "utf8")
}

/**
 * Sign an HTTP or WebSocket upgrade request for `snapshot-proxy` (:8081), `node-proxy` (:8445),
 * or the `node-proxy` Agent Gateway (:8082).
 */
export const signSbxAdminRequest = (
  key: Buffer | Uint8Array | string,
  method: string,
  pathWithQuery: string,
  bodyBytes?: Uint8Array | Buffer | string,
  nowSec?: number,
): { readonly "X-Sbx-Timestamp": string; readonly "X-Sbx-Signature": string } => {
  const keyBuf = toBuffer(key)
  const rawBody = toBuffer(bodyBytes)
  const ts = String(Math.floor(nowSec !== undefined ? nowSec : Date.now() / 1000))
  const bodyHash = createHash("sha256").update(rawBody).digest("hex")
  const canonical = `${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${bodyHash}`
  const sig = createHmac("sha256", keyBuf).update(canonical, "utf8").digest("hex")
  return {
    "X-Sbx-Timestamp": ts,
    "X-Sbx-Signature": sig,
  }
}

/**
 * Deterministically derive a per-pod bearer token and its one-way SHA-256 hash.
 * Only `podTokenHash` is placed in Pod env (`SBX_AGENT_TOKEN_HASH`); `podToken` never enters K8s/etcd.
 */
export const derivePodAgentToken = (
  masterKey: Buffer | Uint8Array | string,
  namespace: string,
  podName: string,
  nonce: string,
): { readonly podToken: string; readonly podTokenHash: string } => {
  const keyBuf = toBuffer(masterKey)
  const podToken = createHmac("sha256", keyBuf).update(`${namespace}/${podName}/${nonce}`, "utf8").digest("hex")
  const podTokenHash = createHash("sha256").update(podToken, "utf8").digest("hex")
  return { podToken, podTokenHash }
}

// ---------------------------------------------------------------- shared error & helper types

export class SharedProxyError extends Error {
  readonly status: number
  readonly body: string
  readonly transport: "direct" | "proxyPod" | "portForward" | "none"

  constructor(message: string, status: number, body = "", transport: "direct" | "proxyPod" | "portForward" | "none" = "none", cause?: unknown) {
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

class CrossNodeGatewayError extends Error {}

export type ProxyPodFn = (
  podName: string,
  port: number,
  method: string,
  path: string,
  opts?: {
    readonly namespace?: string
    readonly headers?: Record<string, string>
    readonly body?: string | Uint8Array
    readonly timeoutMs?: number
    readonly signal?: AbortSignal
  },
) => Promise<{ readonly status: number; readonly headers: Headers; readonly body: string }>

export type AgentPortForwardFn = (
  podName: string,
  port: number,
  opts?: { readonly namespace?: string; readonly timeoutMs?: number },
) => Promise<{
  readonly localPort?: number
  readonly error?: string
  readonly close?: () => void
}>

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
  readonly transport: "direct" | "proxyPod" | "portForward"
  readonly data: T | null
  readonly body: string
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>

export interface SharedProxyClientOptions {
  readonly adminKey: Buffer | Uint8Array | string
  readonly proxyPod?: ProxyPodFn
  /**
   * Optional K8s `pods/portforward` fallback (e.g. `k8s.portForward`). On EKS Auto Mode with VPC CNI
   * NetworkPolicies enforced, `pods/proxy` originates from kube-apiserver ENIs (or when RBAC omits
   * `pods/proxy`); `pods/portforward` enters via kubelet loopback inside the pod netns while keeping
   * admin ports 100% closed to sandbox pods.
   */
  readonly portForwardFn?: AgentPortForwardFn
  /** Short connect/request timeout for direct in-VPC HTTP attempts before falling back. Default 250ms. */
  readonly directConnectTimeoutMs?: number
  /** Short probe timeout for k8s.proxyPod when portForwardFn fallback is available (prevents NetworkPolicy SYN drops from starving portForward). Default 1_500ms. */
  readonly proxyPodTimeoutMs?: number
  /** Timeout for proxied admin requests (and post-probe direct requests). Default 15_000ms. */
  readonly requestTimeoutMs?: number
  /** Cooldown before re-probing direct VPC HTTP after a direct failure. Default 60_000ms. */
  readonly directRetryAfterMs?: number
  /** Cooldown before re-probing `k8s.proxyPod` after RBAC 403 / 502-504 fallback succeeds via `portForwardFn`. Default 300_000ms. */
  readonly proxyPodRetryAfterMs?: number
  /** Whether to try direct `http://<podIp>:<port>` before fallback transports. Default true. */
  readonly preferDirect?: boolean
  readonly fetch?: FetchLike
  readonly nowSec?: () => number
}

const MAX_LINE_BUF_CHARS = 16 * 1024 * 1024
const MAX_DIRECT_IP_ENTRIES = 256
const DEFAULT_PF_POOL_MAX = 64

const combineSignals = (signal?: AbortSignal, timeoutMs?: number): AbortSignal | undefined => {
  if (timeoutMs !== undefined && timeoutMs > 0) {
    const timed = AbortSignal.timeout(timeoutMs)
    return signal ? AbortSignal.any([signal, timed]) : timed
  }
  return signal
}

const tryParseJson = <T = unknown>(raw: string): T | null => {
  if (!raw.trim()) return null
  try {
    return JSON.parse(raw) as T
  } catch {
    return null
  }
}

const shortErr = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause))

const isKubeRbacForbidden = (body: string): boolean => {
  const parsed = tryParseJson<{ kind?: unknown; reason?: unknown }>(body)
  return Boolean(parsed && typeof parsed === "object" && !Array.isArray(parsed) && parsed.kind === "Status" && parsed.reason === "Forbidden")
}

const PRE_CONNECT_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EAI_AGAIN",
  "ConnectionRefused",
  "FailedToOpenSocket",
])

const isPreConnectError = (cause: unknown): boolean => {
  if (!cause || typeof cause !== "object") return false
  const err = cause as { name?: unknown; code?: unknown; message?: unknown; cause?: unknown }
  if (err.name === "TimeoutError" || err.name === "AbortError") return false
  if (typeof err.code === "string" && PRE_CONNECT_CODES.has(err.code)) return true
  const msg = typeof err.message === "string" ? err.message : ""
  if (/\b(ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|EAI_AGAIN|ConnectionRefused|FailedToOpenSocket)\b|Unable to connect/i.test(msg)) {
    return true
  }
  return err.cause !== undefined && err.cause !== cause ? isPreConnectError(err.cause) : false
}

const isTimeoutCause = (cause: unknown, combinedSignal?: AbortSignal, userSignal?: AbortSignal): boolean => {
  if (userSignal?.aborted) return false
  if (cause instanceof Error && cause.name === "TimeoutError") return true
  return Boolean(combinedSignal?.aborted)
}

const toTimeoutError = (cause: unknown): Error => {
  if (cause instanceof Error && cause.name === "TimeoutError") return cause
  const err = new Error(shortErr(cause) || "request timed out", { cause })
  err.name = "TimeoutError"
  return err
}

// ---------------------------------------------------------------- PortForwardPool (shared A3)

interface PooledTunnel {
  readonly key: string
  readonly podName: string
  readonly port: number
  readonly localPort: number
  readonly close?: () => void
  dead: boolean
}

class PortForwardPool {
  private closed = false
  private readonly entries = new Map<string, PooledTunnel>()
  private readonly inFlight = new Map<string, Promise<PooledTunnel | null>>()
  private readonly generations = new Map<string, number>()

  constructor(
    private readonly portForwardFn?: AgentPortForwardFn,
    private readonly maxEntries = DEFAULT_PF_POOL_MAX,
  ) {}

  get available(): boolean {
    return Boolean(this.portForwardFn) && !this.closed
  }

  peek(key: string): PooledTunnel | undefined {
    if (this.closed) return undefined
    const hit = this.entries.get(key)
    if (!hit || hit.dead) return undefined
    // Refresh LRU order.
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
      const podNamespace = typeof resolved === "object" && resolved ? resolved.namespace : undefined
      if (!podName || this.closed || (this.generations.get(key) ?? 0) !== expectedGen) return null
      try {
        const res = await this.portForwardFn!(podName, port, {
          timeoutMs,
          ...(podNamespace ? { namespace: podNamespace } : {}),
        })
        if (!res.localPort || this.closed || (this.generations.get(key) ?? 0) !== expectedGen) {
          try {
            res.close?.()
          } catch {
            // ignore
          }
          return null
        }
        const tunnel: PooledTunnel = {
          key,
          podName,
          port,
          localPort: res.localPort,
          ...(res.close ? { close: res.close } : {}),
          dead: false,
        }
        this.entries.delete(key)
        while (this.entries.size >= this.maxEntries) {
          const oldest = this.entries.entries().next().value as [string, PooledTunnel] | undefined
          if (!oldest) break
          this.entries.delete(oldest[0])
          oldest[1].dead = true
          try {
            oldest[1].close?.()
          } catch {
            // ignore
          }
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
      try {
        hit.close?.()
      } catch {
        // ignore
      }
    }
  }

  invalidatePrefix(prefix: string): void {
    const keys = new Set<string>()
    for (const k of this.entries.keys()) if (k.startsWith(prefix)) keys.add(k)
    for (const k of this.inFlight.keys()) if (k.startsWith(prefix)) keys.add(k)
    for (const k of keys) this.invalidate(k)
  }

  invalidateAll(): void {
    const keys = new Set<string>([...this.entries.keys(), ...this.inFlight.keys()])
    for (const k of keys) this.invalidate(k)
  }

  close(): void {
    this.closed = true
    this.invalidateAll()
  }
}

// ---------------------------------------------------------------- SharedProxyClient

/**
 * Admin client for `snapshot-proxy` (:8081) and `node-proxy` (:8445) DaemonSet pods.
 * Uses direct in-VPC HTTP (`http://<podIp>:<port>`) when reachable and falls back seamlessly
 * to Kubernetes `pods/proxy` or `pods/portforward` for outside-VPC control planes and hardened RBAC clusters.
 */
export class SharedProxyClient {
  private readonly adminKey: Buffer
  private readonly proxyPod?: ProxyPodFn
  private readonly portForwardFn?: AgentPortForwardFn
  private readonly directConnectTimeoutMs: number
  private readonly proxyPodTimeoutMs: number
  private readonly requestTimeoutMs: number
  private readonly directRetryAfterMs: number
  private readonly proxyPodRetryAfterMs: number
  private readonly preferDirect: boolean
  private readonly fetchImpl: FetchLike
  private readonly nowSec?: () => number
  private readonly pfPool: PortForwardPool

  private readonly directByIp = new Map<string, { readonly state: "reachable" | "unreachable"; readonly until: number }>()
  private readonly failedDirectIps = new Map<string, number>()
  private clusterDirectUnreachableUntil = 0
  private proxyPodUnreachableUntil = 0

  constructor(options: SharedProxyClientOptions) {
    this.adminKey = toBuffer(options.adminKey)
    this.proxyPod = options.proxyPod
    this.portForwardFn = options.portForwardFn
    this.directConnectTimeoutMs = options.directConnectTimeoutMs ?? 250
    this.proxyPodTimeoutMs = options.proxyPodTimeoutMs ?? 1_500
    this.requestTimeoutMs = options.requestTimeoutMs ?? 15_000
    this.directRetryAfterMs = options.directRetryAfterMs ?? 60_000
    this.proxyPodRetryAfterMs = options.proxyPodRetryAfterMs ?? 300_000
    this.preferDirect = options.preferDirect ?? true
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.nowSec = options.nowSec
    this.pfPool = new PortForwardPool(options.portForwardFn)
  }

  resetReachability(): void {
    this.directByIp.clear()
    this.failedDirectIps.clear()
    this.clusterDirectUnreachableUntil = 0
    this.proxyPodUnreachableUntil = 0
  }

  invalidatePortForward(podName?: string, port?: number): void {
    if (podName !== undefined && port !== undefined) {
      this.pfPool.invalidate(`${podName}:${port}`)
    } else if (podName !== undefined) {
      this.pfPool.invalidatePrefix(`${podName}:`)
    } else {
      this.pfPool.invalidateAll()
    }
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
    if (this.failedDirectIps.size >= 2) {
      this.clusterDirectUnreachableUntil = now + this.directRetryAfterMs
    }
  }

  private canTryDirect(target: SharedProxyTarget, now = Date.now()): boolean {
    if (!this.preferDirect || !target.podIp) return false
    if (now < this.clusterDirectUnreachableUntil) return false
    const hit = this.directByIp.get(target.podIp)
    if (hit?.state === "unreachable" && now < hit.until) return false
    return true
  }

  /** Pre-open a cached port-forward tunnel only when fallback transport is already known to be used. */
  async warmTransport(target: SharedProxyTarget): Promise<void> {
    const now = Date.now()
    if (!this.pfPool.available || this.canTryDirect(target, now)) return
    if (this.proxyPod && now >= this.proxyPodUnreachableUntil) return
    await this.pfPool.getOrOpen(
      `${target.podName}:${target.port}`,
      () => ({ podName: target.podName, ...(target.namespace ? { namespace: target.namespace } : {}) }),
      target.port,
    )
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
    if (!tunnel) {
      throw new SharedProxyError(
        `shared proxy ${target.podName}:${target.port} portForward unavailable`,
        0,
        "",
        "none",
      )
    }
    const pfHmac = signSbxAdminRequest(this.adminKey, upperMethod, normPath, rawBodyBytes, this.nowSec?.())
    const headers: Record<string, string> = {
      ...pfHmac,
      accept: "application/json",
      ...(rawBodyStr !== undefined ? { "content-type": "application/json" } : {}),
    }
    const scheme = target.scheme ?? "http"
    const url = `${scheme}://127.0.0.1:${tunnel.localPort}${normPath}`
    const remainingMs = Math.max(1, opts.deadlineMs - Date.now())
    try {
      const res = await this.fetchImpl(url, {
        method: upperMethod,
        headers,
        ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
        signal: combineSignals(opts.signal, remainingMs),
      })
      const body = await res.text()
      return {
        status: res.status,
        ok: res.status >= 200 && res.status < 300,
        transport: "portForward",
        data: tryParseJson<T>(body),
        body,
      }
    } catch (cause) {
      if (opts.signal?.aborted) throw cause
      this.pfPool.invalidate(key, tunnel)
      if (allowRetry && Date.now() < opts.deadlineMs) {
        return this.requestViaPortForward<T>(target, upperMethod, normPath, rawBodyStr, rawBodyBytes, opts, false)
      }
      throw new SharedProxyError(
        `shared proxy ${target.podName}:${target.port} portForward error: ${shortErr(cause)}`,
        0,
        "",
        "portForward",
        cause,
      )
    }
  }

  async request<T = unknown>(
    target: SharedProxyTarget,
    method: string,
    pathWithQuery: string,
    opts: {
      readonly body?: unknown
      readonly timeoutMs?: number
      readonly signal?: AbortSignal
    } = {},
  ): Promise<SharedProxyResponse<T>> {
    const upperMethod = method.toUpperCase()
    const normPath = pathWithQuery.startsWith("/") ? pathWithQuery : `/${pathWithQuery}`
    const rawBodyStr =
      opts.body === undefined
        ? undefined
        : typeof opts.body === "string"
          ? opts.body
          : JSON.stringify(opts.body)
    const rawBodyBytes = rawBodyStr !== undefined ? Buffer.from(rawBodyStr, "utf8") : Buffer.alloc(0)
    const hmac = signSbxAdminRequest(this.adminKey, upperMethod, normPath, rawBodyBytes, this.nowSec?.())
    const headers: Record<string, string> = {
      ...hmac,
      accept: "application/json",
      ...(rawBodyStr !== undefined ? { "content-type": "application/json" } : {}),
    }

    const totalBudgetMs = opts.timeoutMs ?? this.requestTimeoutMs
    const deadlineMs = Date.now() + totalBudgetMs
    const remainingMs = () => Math.max(1, deadlineMs - Date.now())

    let directError: unknown
    const now = Date.now()
    if (this.canTryDirect(target, now)) {
      const ipHit = this.directByIp.get(target.podIp!)
      const scheme = target.scheme ?? "http"
      const url = `${scheme}://${target.podIp}:${target.port}${normPath}`
      const effectiveTimeout =
        ipHit?.state === "reachable"
          ? remainingMs()
          : Math.min(remainingMs(), this.directConnectTimeoutMs)
      try {
        const res = await this.fetchImpl(url, {
          method: upperMethod,
          headers,
          ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
          signal: combineSignals(opts.signal, effectiveTimeout),
        })
        const body = await res.text()
        this.setIpReachability(target.podIp!, { state: "reachable", until: Number.MAX_SAFE_INTEGER })
        this.failedDirectIps.delete(target.podIp!)
        this.clusterDirectUnreachableUntil = 0
        return {
          status: res.status,
          ok: res.status >= 200 && res.status < 300,
          transport: "direct",
          data: tryParseJson<T>(body),
          body,
        }
      } catch (cause) {
        if (opts.signal?.aborted) throw cause
        directError = cause
        this.recordDirectFailure(target.podIp!, Date.now())
      }
    }

    if (!this.proxyPod && !this.portForwardFn) {
      throw new SharedProxyError(
        `shared proxy ${target.podName}:${target.port} unreachable${directError ? `: ${shortErr(directError)}` : " (no podIp, proxyPod, or portForwardFn transport)"}`,
        0,
        "",
        "none",
        directError,
      )
    }

    let markProxyUnreachable = false
    if (this.proxyPod && Date.now() >= this.proxyPodUnreachableUntil) {
      // Re-sign if direct attempt waited before falling back so timestamp is fresh.
      const proxyHmac = directError
        ? signSbxAdminRequest(this.adminKey, upperMethod, normPath, rawBodyBytes, this.nowSec?.())
        : hmac
      const proxyHeaders: Record<string, string> = {
        ...proxyHmac,
        accept: "application/json",
        ...(rawBodyStr !== undefined ? { "content-type": "application/json" } : {}),
      }
      const proxyTimeoutMs = this.portForwardFn ? Math.min(remainingMs(), this.proxyPodTimeoutMs) : remainingMs()
      try {
        const res = await this.proxyPod(target.podName, target.port, upperMethod, normPath, {
          ...(target.namespace ? { namespace: target.namespace } : {}),
          headers: proxyHeaders,
          ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
          timeoutMs: proxyTimeoutMs,
          ...(opts.signal ? { signal: opts.signal } : {}),
        })
        const shouldFallback =
          Boolean(this.portForwardFn) &&
          (res.status === 502 ||
            res.status === 503 ||
            res.status === 504 ||
            (res.status === 403 && isKubeRbacForbidden(res.body)))
        if (!shouldFallback) {
          return {
            status: res.status,
            ok: res.status >= 200 && res.status < 300,
            transport: "proxyPod",
            data: tryParseJson<T>(res.body),
            body: res.body,
          }
        }
        markProxyUnreachable = true
        this.proxyPodUnreachableUntil = Date.now() + this.proxyPodRetryAfterMs
      } catch (cause) {
        if (opts.signal?.aborted) throw cause
        if (!this.portForwardFn) {
          throw new SharedProxyError(
            `shared proxy ${target.podName}:${target.port} proxyPod error: ${shortErr(cause)}`,
            0,
            "",
            "proxyPod",
            cause,
          )
        }
        markProxyUnreachable = true
        this.proxyPodUnreachableUntil = Date.now() + this.proxyPodRetryAfterMs
      }
    }

    const pfDeadlineMs =
      markProxyUnreachable || directError
        ? Math.max(deadlineMs, Date.now() + Math.min(totalBudgetMs, 10_000))
        : deadlineMs
    return this.requestViaPortForward<T>(target, upperMethod, normPath, rawBodyStr, rawBodyBytes, {
      deadlineMs: pfDeadlineMs,
      ...(opts.signal ? { signal: opts.signal } : {}),
    })
  }

  private assertOk<T>(res: SharedProxyResponse<T>, label: string, allow404 = false): SharedProxyResponse<T> {
    if (res.ok || (allow404 && res.status === 404)) return res
    throw new SharedProxyError(
      `shared proxy ${label} failed (HTTP ${res.status}): ${res.body.trim().slice(0, 300)}`,
      res.status,
      res.body,
      res.transport,
    )
  }

  async putSession(
    target: SharedProxyTarget,
    sessionId: string,
    payload: Record<string, unknown>,
    opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<SharedProxyResponse> {
    const res = await this.request(target, "PUT", `/admin/sessions/${encodeURIComponent(sessionId)}`, {
      body: payload,
      ...opts,
    })
    return this.assertOk(res, `PUT session ${sessionId}`)
  }

  async patchEdgePerson(
    target: SharedProxyTarget,
    sessionId: string,
    person: string,
    creds: { readonly token: string; readonly login: string },
    opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<SharedProxyResponse> {
    const res = await this.request(
      target,
      "PATCH",
      `/admin/sessions/${encodeURIComponent(sessionId)}/people/${encodeURIComponent(person)}`,
      {
        body: { token: creds.token, login: creds.login },
        ...opts,
      },
    )
    return this.assertOk(res, `PATCH person ${person} on ${sessionId}`)
  }

  async bulkSessions(
    target: SharedProxyTarget,
    sessions: ReadonlyArray<Record<string, unknown>> | Record<string, unknown>,
    opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<SharedProxyResponse> {
    const body = Array.isArray(sessions) ? { sessions } : sessions
    const res = await this.request(target, "POST", "/admin/sessions/bulk", { body, ...opts })
    return this.assertOk(res, "POST bulk sessions")
  }

  async deleteSession(
    target: SharedProxyTarget,
    sessionId: string,
    opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<SharedProxyResponse> {
    const res = await this.request(target, "DELETE", `/admin/sessions/${encodeURIComponent(sessionId)}`, opts)
    return this.assertOk(res, `DELETE session ${sessionId}`, true)
  }

  async health(
    target: SharedProxyTarget,
    opts?: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<
    SharedProxyResponse<{
      readonly ok?: boolean
      readonly bootId?: string
      readonly sessions?: number
      readonly egressCaSha256?: string
    }>
  > {
    return this.request(target, "GET", "/admin/health", opts)
  }
}

// ---------------------------------------------------------------- AgentClient

export const DEFAULT_AGENT_GATEWAY_PORT = 8082
const DEFAULT_PROBE_TIMEOUT_MS = 150
const DEFAULT_TOPOLOGY_TTL_MS = 5 * 60_000
const DIRECT_NODE_BACKOFF_MS = 15_000

export interface AgentTarget {
  readonly clusterKey?: string
  /** Target sandbox Pod IP (e.g. "10.77.1.20"). */
  readonly podIp: string
  /** Per-pod bearer token derived via `derivePodAgentToken`. */
  readonly podToken: string
  /** `node-proxy` pod IP for Topology A direct VPC gateway access (`<gatewayPodIp>:8082`). */
  readonly gatewayPodIp?: string
  /** Hosting node's internal IP for hostNetwork/hostPort Topology A fallback (`<nodeInternalIp>:8082`). */
  readonly nodeInternalIp?: string
  /** Any ready `node-proxy` pod name for Topology B persistent port-forward tunnel. */
  readonly gatewayPodName?: string
  /** Namespace hosting `gatewayPodName` when shared daemons run in `<ns>-system`. */
  readonly gatewayNamespace?: string
  /** Override gateway port (default 8082). */
  readonly gatewayPort?: number
  /** Override gateway scheme (default "http"). */
  readonly gatewayScheme?: "http" | "https"
  /** Expected per-pod agent TLS leaf SHA-256 hex digest (sent as `X-Sbx-Agent-Cert-Sha256` pinning header). */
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
  | {
      readonly status: 200
      readonly topology: "direct" | "tunnel"
      readonly done: Promise<void>
    }
  | {
      readonly status: 409
      readonly topology: "direct" | "tunnel"
    }

export type AgentClaimSessionResult =
  | {
      readonly status: 200
      readonly topology: "direct" | "tunnel"
      readonly done: Promise<void>
      readonly sessionRegistered: boolean
      readonly agentStarted: boolean
    }
  | {
      readonly status: 404
      readonly topology: "direct" | "tunnel"
    }
  | {
      readonly status: 409
      readonly topology: "direct" | "tunnel"
    }

export interface AgentExecRequest {
  readonly cmd: ReadonlyArray<string>
  readonly stdinB64?: string
  readonly stdin?: string
  readonly env?: Readonly<Record<string, string>>
  readonly cwd?: string
  readonly inSandbox?: boolean
  readonly timeoutMs?: number
}

export interface AgentExecResult {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
  readonly topology: "direct" | "tunnel"
}

export interface AgentTunnel {
  send(data: Uint8Array): void
  onData(cb: (chunk: Uint8Array) => void): void
  onClose(cb: () => void): void
  close(): void
}

export type GatewayPodRef = string | { readonly podName: string; readonly namespace?: string }

export interface AgentClientOptions {
  /** Shared HMAC key for authenticating with `node-proxy`'s `:8082` Agent Gateway (`Secret/<prefix>-agent-master`). */
  readonly gatewayHmacKey: Buffer | Uint8Array | string
  /** Topology B persistent local tunnel opener (e.g. `k8s.portForward`). Omit for Topology A / C only. */
  readonly portForwardFn?: AgentPortForwardFn
  /** Optional resolver returning a ready `node-proxy` pod name/ref for `clusterKey` when `target.gatewayPodName` is absent or on reconnect failover. */
  readonly pickGatewayPod?: (clusterKey: string) => GatewayPodRef | undefined | Promise<GatewayPodRef | undefined>
  /** Default gateway port (default 8082). */
  readonly gatewayPort?: number
  /** Default gateway scheme (default "http"). */
  readonly gatewayScheme?: "http" | "https"
  /** TCP probe timeout for Topology A auto-detection (default 150ms). */
  readonly probeTimeoutMs?: number
  /** How long a Topology A/B/C probe result stays cached per cluster (default 5m). */
  readonly topologyTtlMs?: number
  /** Optional custom CA PEM for HTTPS gateway connections. */
  readonly ca?: string
  /** Optional injectable TCP probe for tests. */
  readonly tcpProbe?: (host: string, port: number, timeoutMs: number) => Promise<boolean>
  /** Optional injectable fetch for tests. */
  readonly fetch?: FetchLike
  /** Optional clock override for deterministic HMAC signing in tests. */
  readonly nowSec?: () => number
}

interface TopologyCacheEntry {
  readonly mode: "direct" | "tunnel" | "unavailable"
  readonly directPrefer?: "pod" | "node"
  readonly expiresAtMs: number
}

class SandboxPortUnavailableError extends AgentUnavailableError {}

const defaultTcpProbe = (host: string, port: number, timeoutMs: number): Promise<boolean> =>
  new Promise((resolve) => {
    let settled = false
    let sock: ReturnType<typeof tcpConnect> | undefined
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try {
        sock?.destroy()
      } catch {
        // ignore
      }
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

const wsDataToBytes = (data: unknown): Uint8Array => {
  if (data instanceof Uint8Array) return data
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  if (typeof data === "string") return Buffer.from(data, "utf8")
  return new Uint8Array(0)
}

/**
 * Client for in-pod `agent.py` via `node-proxy`'s `:8082` Agent Gateway.
 *
 * Supports all 3 deployment topologies automatically:
 * - Topology A (In-VPC `sbx serve`): direct HTTP/1.1 keep-alive + WS to `<gatewayPodIp>:8082` (with `<nodeInternalIp>:8082` fallback)
 * - Topology B (Outside-VPC `sbx serve`): single persistent auto-reconnecting local tunnel via `PortForwardPool`
 * - Topology C (Laptop / unavailable): throws `AgentUnavailableError` so callers fall back to K8s WS
 */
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

  /** Reset cached topology probe state for one or all clusters. */
  resetTopology(clusterKey?: string): void {
    if (clusterKey) {
      this.topologyByCluster.delete(clusterKey)
      this.directNodeBackoff.clear()
      this.failedDirectNodes.clear()
      this.claimSessionUnsupported.delete(clusterKey)
    } else {
      this.topologyByCluster.clear()
      this.directNodeBackoff.clear()
      this.failedDirectNodes.clear()
      this.claimSessionUnsupported.clear()
    }
  }

  /** Close and discard the cached persistent Topology B tunnel for one or all clusters. */
  invalidateTunnel(clusterKey?: string): void {
    if (clusterKey) {
      this.pfPool.invalidatePrefix(`${clusterKey}:`)
    } else {
      this.pfPool.invalidateAll()
    }
  }

  /** Dispose all open tunnels and cached state. */
  close(): void {
    this.pfPool.close()
    this.topologyByCluster.clear()
    this.directNodeBackoff.clear()
    this.failedDirectNodes.clear()
    this.claimSessionUnsupported.clear()
  }

  /** Current cached topology mode for inspection/testing. */
  cachedTopology(clusterKey = "default"): "direct" | "tunnel" | "unavailable" | "unknown" {
    const hit = this.topologyByCluster.get(clusterKey)
    if (!hit || Date.now() >= hit.expiresAtMs) return "unknown"
    return hit.mode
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

  private async ensureTunnel(clusterKey: string, target: AgentTarget, preferFreshGateway = false): Promise<PooledTunnel | null> {
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const targetRef: GatewayPodRef | undefined = target.gatewayPodName
      ? { podName: target.gatewayPodName, ...(target.gatewayNamespace ? { namespace: target.gatewayNamespace } : {}) }
      : undefined
    return this.pfPool.getOrOpen(
      `${clusterKey}:${port}`,
      async () => {
        if (preferFreshGateway) {
          return (await this.pickGatewayPod?.(clusterKey)) ?? targetRef
        }
        return targetRef ?? (await this.pickGatewayPod?.(clusterKey))
      },
      port,
    )
  }

  private recordDirectNodeFailure(clusterKey: string, nodeIp: string, now: number): void {
    const k = `${clusterKey}:${nodeIp}`
    this.directNodeBackoff.set(k, now + DIRECT_NODE_BACKOFF_MS)
    for (const [fk, ts] of this.failedDirectNodes) {
      if (now - ts >= this.topologyTtlMs) this.failedDirectNodes.delete(fk)
    }
    this.failedDirectNodes.set(k, now)
    let countForCluster = 0
    for (const fk of this.failedDirectNodes.keys()) {
      if (fk.startsWith(`${clusterKey}:`)) countForCluster++
    }
    if (countForCluster >= 2) {
      this.topologyByCluster.set(clusterKey, {
        mode: this.portForwardFn ? "tunnel" : "unavailable",
        expiresAtMs: now + this.topologyTtlMs,
      })
    }
  }

  private directCandidatesOf(
    target: AgentTarget,
    directPrefer?: "pod" | "node",
  ): ReadonlyArray<{ readonly host: string; readonly kind: "pod" | "node" }> {
    if (directPrefer === "pod" && target.gatewayPodIp) {
      return [{ host: target.gatewayPodIp, kind: "pod" }]
    }
    if (directPrefer === "node" && target.nodeInternalIp) {
      return [{ host: target.nodeInternalIp, kind: "node" }]
    }
    const out: Array<{ readonly host: string; readonly kind: "pod" | "node" }> = []
    if (target.gatewayPodIp) out.push({ host: target.gatewayPodIp, kind: "pod" })
    if (target.nodeInternalIp && target.nodeInternalIp !== target.gatewayPodIp) {
      out.push({ host: target.nodeInternalIp, kind: "node" })
    }
    return out
  }

  private async resolveGateway(
    target: AgentTarget,
    forceTunnel = false,
    preferFreshGateway = false,
  ): Promise<{
    readonly baseUrl: string
    readonly topology: "direct" | "tunnel"
    readonly clusterKey: string
    readonly directHost?: string
    readonly tunnel?: PooledTunnel
  }> {
    const clusterKey = target.clusterKey ?? "default"
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const scheme = target.gatewayScheme ?? this.defaultGatewayScheme
    const now = Date.now()
    const cached = this.topologyByCluster.get(clusterKey)
    const validCache = cached && now < cached.expiresAtMs ? cached : undefined
    const validMode = validCache?.mode

    if (validMode === "unavailable") {
      throw new AgentUnavailableError(`agent gateway unavailable for pod ${target.podIp} (cluster ${clusterKey})`)
    }

    const allDirectCandidates = this.directCandidatesOf(target, validCache?.directPrefer)
    const hasDirectCandidate = allDirectCandidates.length > 0

    // Topology A: Direct in-VPC node gateway (`gatewayPodIp` preferred, `nodeInternalIp` fallback).
    if (!forceTunnel && hasDirectCandidate && (validMode === undefined || validMode === "direct")) {
      const eligible = allDirectCandidates.filter(
        (c) => now >= (this.directNodeBackoff.get(`${clusterKey}:${c.host}`) ?? 0),
      )
      if (eligible.length > 0) {
        if (validMode === "direct") {
          const chosen = eligible[0]!
          return { baseUrl: `${scheme}://${chosen.host}:${port}`, topology: "direct", clusterKey, directHost: chosen.host }
        }
        const results = await Promise.all(eligible.map((c) => this.probeDirect(clusterKey, c.host, port)))
        const winnerIdx = results.findIndex(Boolean)
        if (winnerIdx >= 0) {
          for (let i = 0; i < results.length; i++) {
            if (!results[i]) {
              this.directNodeBackoff.set(`${clusterKey}:${eligible[i]!.host}`, now + DIRECT_NODE_BACKOFF_MS)
            }
          }
          const winner = eligible[winnerIdx]!
          const directPrefer = eligible.length > 1 ? winner.kind : undefined
          this.topologyByCluster.set(clusterKey, {
            mode: "direct",
            ...(directPrefer ? { directPrefer } : {}),
            expiresAtMs: now + this.topologyTtlMs,
          })
          return { baseUrl: `${scheme}://${winner.host}:${port}`, topology: "direct", clusterKey, directHost: winner.host }
        }
      }
    }

    // Topology B: Single persistent auto-reconnecting local tunnel via PortForwardPool.
    if (this.pfPool.available) {
      const tunnel = await this.ensureTunnel(clusterKey, target, preferFreshGateway)
      if (tunnel) {
        // Only cache "tunnel" as cluster topology when direct hosts were actually tested/known;
        // callers omitting direct hosts (A5) must not downgrade cluster Topology A -> B!
        if (hasDirectCandidate && validMode !== "direct") {
          this.topologyByCluster.set(clusterKey, { mode: "tunnel", expiresAtMs: now + this.topologyTtlMs })
        }
        return { baseUrl: `${scheme}://127.0.0.1:${tunnel.localPort}`, topology: "tunnel", clusterKey, tunnel }
      }
    }

    // Topology C: Unavailable (caller falls back to K8s WS exec/portforward).
    // Do not poison an active "direct" cluster cache just because an optional caller omitted direct hosts.
    if (hasDirectCandidate || validMode !== "direct") {
      this.topologyByCluster.set(clusterKey, { mode: "unavailable", expiresAtMs: now + Math.min(this.topologyTtlMs, 30_000) })
    }
    throw new AgentUnavailableError(`agent gateway unavailable for pod ${target.podIp} (cluster ${clusterKey})`)
  }

  private gatewayHeaders(
    target: AgentTarget,
    method: string,
    pathWithQuery: string,
    bodyBytes?: Buffer | string,
    extra?: Record<string, string>,
    adminKey?: Buffer | Uint8Array | string,
  ): Record<string, string> {
    const nowSec = this.nowSec?.() ?? Date.now() / 1000
    const hmac = signSbxAdminRequest(this.gatewayHmacKey, method, pathWithQuery, bodyBytes, nowSec)
    const adminSig = adminKey
      ? signSbxAdminRequest(adminKey, method, pathWithQuery, bodyBytes, nowSec)["X-Sbx-Signature"]
      : undefined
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

  private async fetchGateway(
    target: AgentTarget,
    method: string,
    pathWithQuery: string,
    opts: {
      readonly body?: string
      readonly extraHeaders?: Record<string, string>
      readonly adminKey?: Buffer | Uint8Array | string
      readonly expectedGatewayPodName?: string
      readonly timeoutMs?: number
      readonly signal?: AbortSignal
      readonly idempotent: boolean
    },
  ): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> {
    const attempt = async (
      allowReconnect: boolean,
      forceTunnel: boolean,
      preferFreshGateway = false,
    ): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> => {
      const { baseUrl, topology, clusterKey, directHost, tunnel } = await this.resolveGateway(target, forceTunnel, preferFreshGateway)
      if (opts.expectedGatewayPodName && topology === "tunnel" && tunnel?.podName !== opts.expectedGatewayPodName) {
        throw new CrossNodeGatewayError(`tunnel gateway ${tunnel?.podName ?? "none"} does not match ${opts.expectedGatewayPodName}`)
      }
      const headers = this.gatewayHeaders(target, method, pathWithQuery, opts.body, opts.extraHeaders, opts.adminKey)
      const init: Record<string, unknown> = {
        method,
        headers,
        ...(opts.body !== undefined ? { body: opts.body } : {}),
      }
      const sig = combineSignals(opts.signal, opts.timeoutMs)
      if (sig) init.signal = sig
      if (this.ca && baseUrl.startsWith("https://")) init.tls = { ca: this.ca }

      try {
        const res = await this.fetchImpl(`${baseUrl}${pathWithQuery}`, init as RequestInit)
        return { res, topology }
      } catch (cause) {
        if (opts.signal?.aborted) throw cause
        if (isTimeoutCause(cause, sig, opts.signal)) {
          // A1: Never wrap TimeoutError in AgentUnavailableError or retry non-idempotent POSTs!
          throw toTimeoutError(cause)
        }
        const canRetry = allowReconnect && (opts.idempotent || isPreConnectError(cause))
        if (topology === "tunnel") {
          if (tunnel) this.pfPool.invalidate(tunnel.key, tunnel)
          if (canRetry) return attempt(false, false, true)
        } else if (topology === "direct") {
          if (directHost) {
            this.recordDirectNodeFailure(clusterKey, directHost, Date.now())
          }
          if (canRetry && this.pfPool.available) {
            return attempt(false, true, false)
          }
        }
        if (!opts.idempotent && !isPreConnectError(cause)) {
          throw new AgentRequestError(`agent gateway transport dropped mid-request (${topology}): ${shortErr(cause)}`, 502)
        }
        throw new AgentUnavailableError(`agent gateway transport error (${topology}): ${shortErr(cause)}`, cause)
      }
    }
    return attempt(true, false, false)
  }

  /** Fast health probe against the in-pod agent (`GET /pods/<podIp>/v1/health`). */
  async health(
    target: AgentTarget,
    opts: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {},
  ): Promise<AgentHealthResult> {
    const path = `/pods/${target.podIp}/v1/health`
    const { res, topology } = await this.fetchGateway(target, "GET", path, {
      timeoutMs: opts.timeoutMs ?? 5_000,
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: true,
    })
    const text = await res.text().catch(() => "")
    const parsed = tryParseJson<{ ok?: boolean; state?: string; pod?: string; certSha256?: string }>(text)
    return {
      ok: res.status >= 200 && res.status < 300 && parsed?.ok !== false,
      status: res.status,
      ...(parsed?.state !== undefined ? { state: parsed.state } : {}),
      ...(parsed?.pod !== undefined ? { pod: parsed.pod } : {}),
      ...(parsed?.certSha256 !== undefined ? { certSha256: parsed.certSha256 } : {}),
      topology,
    }
  }

  private consumeLineStream(
    res: Response,
    action: string,
    onLine?: (line: string) => void,
    signal?: AbortSignal,
  ): Promise<void> {
    const bodyStream = res.body
    if (!bodyStream) {
      return Promise.resolve()
    }

    const reader = bodyStream.getReader()
    const decoder = new TextDecoder("utf-8")
    const onAbort = () => {
      void reader.cancel().catch(() => undefined)
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })

    return (async () => {
      let buf = ""
      let reachedEof = false
      try {
        while (true) {
          const { value, done: eof } = await reader.read()
          if (value && value.length > 0) {
            buf += decoder.decode(value, { stream: true })
            if (buf.length > MAX_LINE_BUF_CHARS) {
              throw new Error(`agent ${action}Stream line exceeded ${MAX_LINE_BUF_CHARS} chars`)
            }
            let nl = buf.indexOf("\n")
            while (nl >= 0) {
              const line = buf.slice(0, nl).replace(/\r$/, "")
              buf = buf.slice(nl + 1)
              nl = buf.indexOf("\n")
              if (line) onLine?.(line)
            }
          }
          if (eof) {
            reachedEof = true
            break
          }
        }
        const tail = `${buf}${decoder.decode()}`.replace(/\r$/, "")
        if (tail) onLine?.(tail)
      } catch (cause) {
        if (!signal?.aborted) throw cause
      } finally {
        signal?.removeEventListener("abort", onAbort)
        if (!reachedEof) await reader.cancel().catch(() => undefined)
        try {
          reader.releaseLock()
        } catch {
          // ignore
        }
      }
    })()
  }

  private async postLineStream(
    target: AgentTarget,
    action: "claim" | "rollback",
    payload: Record<string, unknown>,
    onLine?: (line: string) => void,
    signal?: AbortSignal,
    opts: { readonly timeoutMs?: number } = {},
  ): Promise<AgentClaimStreamResult> {
    const path = `/pods/${target.podIp}/v1/${action}?stream=1`
    const body = JSON.stringify(payload)
    const { res, topology } = await this.fetchGateway(target, "POST", path, {
      body,
      extraHeaders: { "content-type": "application/json" },
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(signal ? { signal } : {}),
      idempotent: false,
    })

    if (res.status === 409) {
      await res.body?.cancel().catch(() => undefined)
      return { status: 409, topology }
    }
    if (res.status === 502 || res.status === 503 || res.status === 504) {
      const errBody = await res.text().catch(() => "")
      throw new AgentUnavailableError(`agent ${action} unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    if (res.status < 200 || res.status >= 300) {
      const errBody = await res.text().catch(() => "")
      throw new AgentRequestError(`agent ${action} failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
    }

    const done = this.consumeLineStream(res, action, onLine, signal)
    return { status: 200, topology, done }
  }

  /**
   * Consolidate standby pod claim + shared node-proxy session registration (+ optional deferred start)
   * into a single Agent Gateway round-trip (`POST /pods/<podIp>/v1/claim-session?stream=1`).
   * Returns `{ status: 404 }` when talking to an older `node-proxy` that lacks this endpoint.
   */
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
      if (Date.now() < unsupportedUntil) {
        return { status: 404, topology: "direct" }
      }
      this.claimSessionUnsupported.delete(clusterKey)
    }

    const path = `/pods/${target.podIp}/v1/claim-session?stream=1`
    const hasSession = Boolean(opts.sessionId && opts.session)
    const body = JSON.stringify({
      claim: opts.claim,
      ...(hasSession ? { sessionId: opts.sessionId, session: opts.session } : {}),
      autoStart: Boolean(opts.autoStart),
    })
    let res: Response
    let topology: "direct" | "tunnel"
    try {
      const fetched = await this.fetchGateway(target, "POST", path, {
        body,
        extraHeaders: { "content-type": "application/json" },
        ...(hasSession && opts.adminKey ? { adminKey: opts.adminKey } : {}),
        ...(hasSession && opts.expectedGatewayPodName ? { expectedGatewayPodName: opts.expectedGatewayPodName } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
        ...(opts.signal ? { signal: opts.signal } : {}),
        idempotent: false,
      })
      res = fetched.res
      topology = fetched.topology
    } catch (cause) {
      if (cause instanceof CrossNodeGatewayError) {
        return { status: 404, topology: "tunnel" }
      }
      throw cause
    }

    if (res.status === 404) {
      this.claimSessionUnsupported.set(clusterKey, Date.now() + DEFAULT_TOPOLOGY_TTL_MS)
      await res.body?.cancel().catch(() => undefined)
      return { status: 404, topology }
    }
    if (res.status === 409) {
      await res.body?.cancel().catch(() => undefined)
      return { status: 409, topology }
    }
    if (res.status === 502 || res.status === 503 || res.status === 504) {
      const errBody = await res.text().catch(() => "")
      throw new AgentUnavailableError(`agent claim-session unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    if (res.status < 200 || res.status >= 300) {
      const errBody = await res.text().catch(() => "")
      throw new AgentRequestError(`agent claim-session failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
    }

    const sessionRegistered = res.headers.get("x-sbx-session-registered") === "1"
    const agentStarted = res.headers.get("x-sbx-agent-started") === "1"
    const done = this.consumeLineStream(res, "claimSession", opts.onLine, opts.signal)
    return { status: 200, topology, done, sessionRegistered, agentStarted }
  }

  /**
   * Reserve atomic standby ownership (`POST /pods/<podIp>/v1/claim` with `reserveOnly: true`)
   * without unpacking or waking guest processes, keeping lock order consistent before K8s PATCH.
   */
  async reserveStandby(
    target: AgentTarget,
    reserveToken: string,
    opts: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {},
  ): Promise<{ readonly status: 200 | 409; readonly topology: "direct" | "tunnel" }> {
    const path = `/pods/${target.podIp}/v1/claim`
    const { res, topology } = await this.fetchGateway(target, "POST", path, {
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
    if (res.status === 502 || res.status === 503 || res.status === 504 || res.status === 400) {
      const errBody = await res.text().catch(() => "")
      throw new AgentUnavailableError(`agent reserveStandby unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    if (res.status < 200 || res.status >= 300) {
      const errBody = await res.text().catch(() => "")
      throw new AgentRequestError(`agent reserveStandby failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
    }
    await res.body?.cancel().catch(() => undefined)
    return { status: 200, topology }
  }

  /** Release deferred guest boot after proxy sessions have been registered (`POST /pods/<podIp>/v1/start`). */
  async startStandby(
    target: AgentTarget,
    opts: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {},
  ): Promise<void> {
    const path = `/pods/${target.podIp}/v1/start`
    const { res } = await this.fetchGateway(target, "POST", path, {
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
    const errBody = await res.text().catch(() => "")
    if (res.status === 502 || res.status === 503 || res.status === 504) {
      throw new AgentUnavailableError(`agent start unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    throw new AgentRequestError(`agent start failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
  }

  /** Best-effort cancel of a deferred/reserved claim before guest boot begins (`POST /pods/<podIp>/v1/abort-claim`). */
  async abortClaim(
    target: AgentTarget,
    opts: { readonly timeoutMs?: number } = {},
  ): Promise<void> {
    try {
      const path = `/pods/${target.podIp}/v1/abort-claim`
      const { res } = await this.fetchGateway(target, "POST", path, {
        body: "{}",
        extraHeaders: { "content-type": "application/json" },
        timeoutMs: opts.timeoutMs ?? 5_000,
        idempotent: true,
      })
      await res.body?.cancel().catch(() => undefined)
    } catch {
      // Best-effort rollback only.
    }
  }

  /**
   * Atomically claim a warm-standby or cold-agent pod (`POST /pods/<podIp>/v1/claim?stream=1`).
   *
   * Resolves as soon as HTTP `200` headers arrive (returning `{ status: 200, done }`) and streams
   * `S:`/`E:`/`P:` boot lines chunk-by-chunk into `onLine`. Returns `{ status: 409 }` on atomic
   * claim race loss.
   */
  async claimStream(
    target: AgentTarget,
    claimPayload: Record<string, unknown>,
    onLine: (line: string) => void,
    signal?: AbortSignal,
    opts: { readonly timeoutMs?: number } = {},
  ): Promise<AgentClaimStreamResult> {
    return this.postLineStream(target, "claim", claimPayload, onLine, signal, opts)
  }

  /**
   * Roll a claimed running sandbox back in-place to a target snapshot (`POST /pods/<podIp>/v1/rollback?stream=1`).
   *
   * Resolves as soon as HTTP `200` headers arrive (returning `{ status: 200, done }`) and streams
   * `S:`/`E:`/`P:` boot lines chunk-by-chunk into `onLine`. Returns `{ status: 409 }` if a rollback
   * is already in progress.
   */
  async rollbackStream(
    target: AgentTarget,
    payload: Record<string, unknown>,
    onLine?: (line: string) => void,
    signal?: AbortSignal,
    opts: { readonly timeoutMs?: number } = {},
  ): Promise<AgentClaimStreamResult> {
    return this.postLineStream(target, "rollback", payload, onLine, signal, opts)
  }

  /**
   * Execute a command via the in-pod agent (`POST /pods/<podIp>/v1/exec`), parsing the streaming
   * NDJSON response (`{"t":"o"|"e","d":"<b64>"}` and `{"t":"x","code":N}`).
   */
  async exec(
    target: AgentTarget,
    req: AgentExecRequest,
    opts: {
      readonly onStdout?: (chunk: string) => void
      readonly onStderr?: (chunk: string) => void
      readonly signal?: AbortSignal
      readonly timeoutMs?: number
    } = {},
  ): Promise<AgentExecResult> {
    const path = `/pods/${target.podIp}/v1/exec`
    const payload: Record<string, unknown> = {
      cmd: req.cmd,
      ...(req.stdinB64 !== undefined
        ? { stdinB64: req.stdinB64 }
        : req.stdin !== undefined
          ? { stdinB64: Buffer.from(req.stdin, "utf8").toString("base64") }
          : {}),
      ...(req.env ? { env: req.env } : {}),
      ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
      ...(req.inSandbox !== undefined ? { inSandbox: req.inSandbox } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    }
    const { res, topology } = await this.fetchGateway(target, "POST", path, {
      body: JSON.stringify(payload),
      extraHeaders: { "content-type": "application/json" },
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      idempotent: false,
    })

    if (res.status === 502 || res.status === 503 || res.status === 504) {
      const errBody = await res.text().catch(() => "")
      throw new AgentUnavailableError(`agent exec unavailable (HTTP ${res.status}): ${errBody.slice(0, 200)}`)
    }
    if (res.status < 200 || res.status >= 300) {
      const errBody = await res.text().catch(() => "")
      throw new AgentRequestError(`agent exec failed (HTTP ${res.status}): ${errBody.slice(0, 300)}`, res.status, errBody)
    }

    const outDecoder = new TextDecoder("utf-8")
    const errDecoder = new TextDecoder("utf-8")
    let stdout = ""
    let stderr = ""
    let exitCode: number | null = null

    const handleFrame = (rawLine: string) => {
      const trimmed = rawLine.trim()
      if (!trimmed) return
      let frame: { t?: string; d?: string; code?: number }
      try {
        frame = JSON.parse(trimmed) as { t?: string; d?: string; code?: number }
      } catch {
        return
      }
      if (frame.t === "o" && typeof frame.d === "string") {
        const chunk = outDecoder.decode(Buffer.from(frame.d, "base64"), { stream: true })
        if (chunk) {
          stdout += chunk
          opts.onStdout?.(chunk)
        }
      } else if (frame.t === "e" && typeof frame.d === "string") {
        const chunk = errDecoder.decode(Buffer.from(frame.d, "base64"), { stream: true })
        if (chunk) {
          stderr += chunk
          opts.onStderr?.(chunk)
        }
      } else if (frame.t === "x" && typeof frame.code === "number") {
        exitCode = frame.code
      } else if (frame.t === "k") {
        return
      }
    }

    if (res.body) {
      const reader = res.body.getReader()
      const lineDecoder = new TextDecoder("utf-8")
      const onAbort = () => {
        void reader.cancel().catch(() => undefined)
      }
      if (opts.signal?.aborted) onAbort()
      else opts.signal?.addEventListener("abort", onAbort, { once: true })

      let buf = ""
      let reachedEof = false
      try {
        while (true) {
          const { value, done } = await reader.read()
          if (value && value.length > 0) {
            buf += lineDecoder.decode(value, { stream: true })
            if (buf.length > MAX_LINE_BUF_CHARS) {
              throw new AgentRequestError(`agent exec NDJSON frame exceeded ${MAX_LINE_BUF_CHARS} chars`, 502)
            }
            let nl = buf.indexOf("\n")
            while (nl >= 0) {
              handleFrame(buf.slice(0, nl))
              buf = buf.slice(nl + 1)
              nl = buf.indexOf("\n")
            }
          }
          if (done) {
            reachedEof = true
            break
          }
        }
        const tail = `${buf}${lineDecoder.decode()}`
        if (tail) handleFrame(tail)
      } finally {
        opts.signal?.removeEventListener("abort", onAbort)
        if (!reachedEof) await reader.cancel().catch(() => undefined)
        try {
          reader.releaseLock()
        } catch {
          // ignore
        }
      }
    }

    const outTail = outDecoder.decode()
    if (outTail) {
      stdout += outTail
      opts.onStdout?.(outTail)
    }
    const errTail = errDecoder.decode()
    if (errTail) {
      stderr += errTail
      opts.onStderr?.(errTail)
    }

    if (exitCode === null) {
      throw new AgentRequestError("agent exec stream closed without exit code frame", 502)
    }

    return {
      exitCode,
      stdout,
      stderr,
      topology,
    }
  }

  /**
   * Open a bidirectional binary WebSocket tunnel to `127.0.0.1:<port>` inside the target pod
   * via `GET /pods/<podIp>/v1/tunnel?port=<port>`.
   */
  async openTunnel(
    target: AgentTarget,
    port: number,
    signal?: AbortSignal,
    opts: { readonly timeoutMs?: number } = {},
  ): Promise<AgentTunnel> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new AgentRequestError(`invalid tunnel port: ${port}`, 400)
    }
    if (signal?.aborted) {
      throw new AgentUnavailableError("tunnel open aborted")
    }

    const path = `/pods/${target.podIp}/v1/tunnel?port=${port}`
    const timeoutMs = opts.timeoutMs ?? 10_000

    const MAX_PENDING_TUNNEL_BYTES = 2 * 1024 * 1024

    const dial = async (allowReconnect: boolean, forceTunnel: boolean, preferFreshGateway = false): Promise<AgentTunnel> => {
      const { baseUrl, topology, clusterKey, directHost, tunnel } = await this.resolveGateway(target, forceTunnel, preferFreshGateway)
      if (signal?.aborted) {
        throw new AgentUnavailableError("tunnel open aborted")
      }
      const wsUrl = `${baseUrl.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")}${path}`
      const headers = this.gatewayHeaders(target, "GET", path)

      try {
        return await new Promise<AgentTunnel>((resolve, reject) => {
          let ws: WebSocket
          try {
            ws = new WebSocket(wsUrl, {
              headers,
              ...(this.ca && wsUrl.startsWith("wss://") ? { tls: { ca: this.ca } } : {}),
            } as any)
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
              try {
                cb()
              } catch {
                // ignore
              }
            }
          }

          const closeSocket = () => {
            localClosed = true
            if (!closed) {
              try {
                ws.close()
              } catch {
                // ignore
              }
            }
            fireClose()
          }

          const onAbort = () => {
            if (!opened) {
              clearTimeout(timer)
              closeSocket()
              reject(new AgentUnavailableError("tunnel open aborted"))
            } else {
              closeSocket()
            }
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
            if (closed || localClosed) {
              try {
                ws.close()
              } catch {
                // ignore
              }
              return
            }
            opened = true
            clearTimeout(timer)
            const tunnelHandle: AgentTunnel = {
              send(data: Uint8Array) {
                if (closed || remoteClosed || localClosed || ws.readyState !== WebSocket.OPEN) return
                try {
                  ws.send(data)
                } catch {
                  closeSocket()
                }
              },
              onData(cb: (chunk: Uint8Array) => void) {
                if (closed) return
                dataCb = cb
                while (pendingData.length > 0 && !closed && !localClosed) {
                  const next = pendingData.shift()!
                  pendingBytes = Math.max(0, pendingBytes - next.byteLength)
                  cb(next)
                }
                if (remoteClosed && !closed) {
                  fireClose()
                }
              },
              onClose(cb: () => void) {
                if (closed) cb()
                else closeCbs.push(cb)
              },
              close: closeSocket,
            }
            resolve(tunnelHandle)
          }

          ws.onmessage = (ev) => {
            if (closed || localClosed || remoteClosed) return
            const chunk = wsDataToBytes(ev.data)
            if (chunk.length === 0) return
            if (dataCb) {
              dataCb(chunk)
              return
            }
            if (pendingBytes + chunk.byteLength > MAX_PENDING_TUNNEL_BYTES) {
              closeSocket()
              return
            }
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
                if (status < 500) {
                  reject(new AgentRequestError(combined || `agent tunnel rejected (HTTP ${status})`, status))
                  return
                }
                reject(new SandboxPortUnavailableError(combined || `agent tunnel sandbox port unavailable (HTTP ${status})`))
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
        if (signal?.aborted) throw cause
        if (cause instanceof AgentRequestError || cause instanceof SandboxPortUnavailableError) throw cause
        if (cause instanceof Error && cause.name === "TimeoutError") throw cause
        if (topology === "tunnel") {
          if (tunnel) this.pfPool.invalidate(tunnel.key, tunnel)
          if (allowReconnect) return dial(false, false, true)
        } else if (topology === "direct") {
          if (directHost) {
            this.recordDirectNodeFailure(clusterKey, directHost, Date.now())
          }
          if (allowReconnect && this.pfPool.available) {
            return dial(false, true, false)
          }
        }
        throw cause
      }
    }

    return dial(true, false, false)
  }
}
