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

// ---------------------------------------------------------------- shared error types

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

// ---------------------------------------------------------------- SharedProxyClient

export type ProxyPodFn = (
  podName: string,
  port: number,
  method: string,
  path: string,
  opts?: {
    readonly headers?: Record<string, string>
    readonly body?: string | Uint8Array
    readonly timeoutMs?: number
    readonly signal?: AbortSignal
  },
) => Promise<{ readonly status: number; readonly headers: Headers; readonly body: string }>

export interface SharedProxyTarget {
  readonly podName: string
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
   * NetworkPolicies enforced, `pods/proxy` originates from kube-apiserver ENIs (outside pod/control
   * allowlists) and can be dropped with 502/503/504 or timeout; `pods/portforward` enters via kubelet
   * loopback inside the pod netns while keeping admin ports 100% closed to sandbox pods.
   */
  readonly portForwardFn?: AgentPortForwardFn
  /** Short connect/request timeout for direct in-VPC HTTP attempts before falling back to `proxyPod`. Default 250ms. */
  readonly directConnectTimeoutMs?: number
  /** Timeout for proxied admin requests (and post-probe direct requests). Default 15_000ms. */
  readonly requestTimeoutMs?: number
  /** Cooldown before re-probing direct VPC HTTP after a direct failure. Default 60_000ms. */
  readonly directRetryAfterMs?: number
  /** Whether to try direct `http://<podIp>:<port>` before `k8s.proxyPod`. Default true. */
  readonly preferDirect?: boolean
  readonly fetch?: FetchLike
  readonly nowSec?: () => number
}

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

/**
 * Admin client for `snapshot-proxy` (:8081) and `node-proxy` (:8445) DaemonSet pods.
 * Uses direct in-VPC HTTP (`http://<podIp>:<port>`) when reachable and falls back seamlessly
 * to Kubernetes `pods/proxy` (`k8s.proxyPod`) for outside-VPC control planes and laptops.
 */
export class SharedProxyClient {
  private readonly adminKey: Buffer
  private readonly proxyPod?: ProxyPodFn
  private readonly portForwardFn?: AgentPortForwardFn
  private readonly directConnectTimeoutMs: number
  private readonly requestTimeoutMs: number
  private readonly directRetryAfterMs: number
  private readonly preferDirect: boolean
  private readonly fetchImpl: FetchLike
  private readonly nowSec?: () => number
  private directState: "unknown" | "reachable" | "unreachable" = "unknown"
  private directUnreachableUntil = 0
  private readonly pfTunnels = new Map<string, { readonly localPort: number; readonly close?: () => void }>()
  private readonly pfInFlight = new Map<string, Promise<{ readonly localPort: number; readonly close?: () => void } | null>>()

  constructor(options: SharedProxyClientOptions) {
    this.adminKey = toBuffer(options.adminKey)
    this.proxyPod = options.proxyPod
    this.portForwardFn = options.portForwardFn
    this.directConnectTimeoutMs = options.directConnectTimeoutMs ?? 250
    this.requestTimeoutMs = options.requestTimeoutMs ?? 15_000
    this.directRetryAfterMs = options.directRetryAfterMs ?? 60_000
    this.preferDirect = options.preferDirect ?? true
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.nowSec = options.nowSec
  }

  resetReachability(): void {
    this.directState = "unknown"
    this.directUnreachableUntil = 0
  }

  invalidatePortForward(podName?: string, port?: number): void {
    if (podName !== undefined && port !== undefined) {
      const key = `${podName}:${port}`
      const hit = this.pfTunnels.get(key)
      if (hit) {
        this.pfTunnels.delete(key)
        try {
          hit.close?.()
        } catch {
          // ignore
        }
      }
      return
    }
    for (const [key, hit] of [...this.pfTunnels.entries()]) {
      if (podName !== undefined && !key.startsWith(`${podName}:`)) continue
      this.pfTunnels.delete(key)
      try {
        hit.close?.()
      } catch {
        // ignore
      }
    }
  }

  close(): void {
    this.invalidatePortForward()
  }

  private async ensurePortForward(podName: string, port: number): Promise<{ readonly localPort: number; readonly close?: () => void } | null> {
    if (!this.portForwardFn) return null
    const key = `${podName}:${port}`
    const existing = this.pfTunnels.get(key)
    if (existing) return existing
    let inflight = this.pfInFlight.get(key)
    if (inflight) return inflight
    inflight = (async () => {
      try {
        const res = await this.portForwardFn!(podName, port, { timeoutMs: 10_000 })
        if (!res.localPort) {
          res.close?.()
          return null
        }
        const entry = { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
        this.pfTunnels.set(key, entry)
        return entry
      } catch {
        return null
      }
    })().finally(() => {
      if (this.pfInFlight.get(key) === inflight) this.pfInFlight.delete(key)
    })
    this.pfInFlight.set(key, inflight)
    return inflight
  }

  private async requestViaPortForward<T>(
    target: SharedProxyTarget,
    upperMethod: string,
    normPath: string,
    rawBodyStr: string | undefined,
    rawBodyBytes: Buffer,
    opts: { readonly timeoutMs?: number; readonly signal?: AbortSignal },
    allowRetry = true,
  ): Promise<SharedProxyResponse<T>> {
    const tunnel = await this.ensurePortForward(target.podName, target.port)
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
    try {
      const res = await this.fetchImpl(url, {
        method: upperMethod,
        headers,
        ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
        signal: combineSignals(opts.signal, opts.timeoutMs ?? this.requestTimeoutMs),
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
      this.invalidatePortForward(target.podName, target.port)
      if (allowRetry) {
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

  private canTryDirect(target: SharedProxyTarget): boolean {
    if (!this.preferDirect || !target.podIp) return false
    if (this.directState === "unreachable" && Date.now() < this.directUnreachableUntil) return false
    return true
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

    let directError: unknown
    if (this.canTryDirect(target)) {
      const scheme = target.scheme ?? "http"
      const url = `${scheme}://${target.podIp}:${target.port}${normPath}`
      const effectiveTimeout =
        this.directState === "reachable"
          ? (opts.timeoutMs ?? this.requestTimeoutMs)
          : Math.min(opts.timeoutMs ?? this.requestTimeoutMs, this.directConnectTimeoutMs)
      try {
        const res = await this.fetchImpl(url, {
          method: upperMethod,
          headers,
          ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
          signal: combineSignals(opts.signal, effectiveTimeout),
        })
        const body = await res.text()
        this.directState = "reachable"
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
        this.directState = "unreachable"
        this.directUnreachableUntil = Date.now() + this.directRetryAfterMs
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

    if (this.proxyPod) {
      // Re-sign if direct attempt waited before falling back so timestamp is fresh.
      const proxyHmac = directError
        ? signSbxAdminRequest(this.adminKey, upperMethod, normPath, rawBodyBytes, this.nowSec?.())
        : hmac
      const proxyHeaders: Record<string, string> = {
        ...proxyHmac,
        accept: "application/json",
        ...(rawBodyStr !== undefined ? { "content-type": "application/json" } : {}),
      }
      try {
        const res = await this.proxyPod(target.podName, target.port, upperMethod, normPath, {
          headers: proxyHeaders,
          ...(rawBodyStr !== undefined ? { body: rawBodyStr } : {}),
          timeoutMs: opts.timeoutMs ?? this.requestTimeoutMs,
          ...(opts.signal ? { signal: opts.signal } : {}),
        })
        if (!(this.portForwardFn && (res.status === 502 || res.status === 503 || res.status === 504))) {
          return {
            status: res.status,
            ok: res.status >= 200 && res.status < 300,
            transport: "proxyPod",
            data: tryParseJson<T>(res.body),
            body: res.body,
          }
        }
      } catch (cause) {
        if (opts.signal?.aborted || !this.portForwardFn) throw cause
      }
    }

    return this.requestViaPortForward<T>(target, upperMethod, normPath, rawBodyStr, rawBodyBytes, opts)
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

export type AgentPortForwardFn = (
  podName: string,
  port: number,
  opts?: { readonly timeoutMs?: number },
) => Promise<{
  readonly localPort?: number
  readonly error?: string
  readonly close?: () => void
}>

export interface AgentTarget {
  readonly clusterKey?: string
  /** Target sandbox Pod IP (e.g. "10.77.1.20"). */
  readonly podIp: string
  /** Per-pod bearer token derived via `derivePodAgentToken`. */
  readonly podToken: string
  /** Hosting node's internal IP for Topology A direct VPC gateway access. */
  readonly nodeInternalIp?: string
  /** Any ready `node-proxy` pod name for Topology B persistent port-forward tunnel. */
  readonly gatewayPodName?: string
  /** Override gateway port (default 8082). */
  readonly gatewayPort?: number
  /** Override gateway scheme (default "http"). */
  readonly gatewayScheme?: "http" | "https"
}

export interface AgentHealthResult {
  readonly ok: boolean
  readonly status: number
  readonly state?: string
  readonly pod?: string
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

export interface AgentClientOptions {
  /** Shared HMAC key for authenticating with `node-proxy`'s `:8082` Agent Gateway (`Secret/<prefix>-agent-master`). */
  readonly gatewayHmacKey: Buffer | Uint8Array | string
  /** Topology B persistent local tunnel opener (e.g. `k8s.portForward`). Omit for Topology A / C only. */
  readonly portForwardFn?: AgentPortForwardFn
  /** Optional resolver returning a ready `node-proxy` pod name for `clusterKey` when `target.gatewayPodName` is absent. */
  readonly pickGatewayPod?: (clusterKey: string) => string | undefined | Promise<string | undefined>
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
  readonly expiresAtMs: number
}

interface PersistentTunnel {
  readonly podName: string
  readonly port: number
  readonly localPort: number
  readonly close?: () => void
  dead: boolean
}

const defaultTcpProbe = (host: string, port: number, timeoutMs: number): Promise<boolean> =>
  new Promise((resolve) => {
    let settled = false
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try {
        sock.destroy()
      } catch {
        // ignore
      }
      resolve(ok)
    }
    const sock = tcpConnect({ host, port })
    const timer = setTimeout(() => finish(false), timeoutMs)
    timer.unref?.()
    sock.once("connect", () => finish(true))
    sock.once("error", () => finish(false))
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
 * - Topology A (In-VPC `sbx serve`): direct HTTP/1.1 keep-alive + WS to `<nodeInternalIp>:8082`
 * - Topology B (Outside-VPC `sbx serve`): single persistent auto-reconnecting local tunnel via `portForwardFn`
 * - Topology C (Laptop / unavailable): throws `AgentUnavailableError` so callers fall back to K8s WS
 */
export class AgentClient {
  private readonly gatewayHmacKey: Buffer
  private readonly portForwardFn?: AgentPortForwardFn
  private readonly pickGatewayPod?: (clusterKey: string) => string | undefined | Promise<string | undefined>
  private readonly defaultGatewayPort: number
  private readonly defaultGatewayScheme: "http" | "https"
  private readonly probeTimeoutMs: number
  private readonly topologyTtlMs: number
  private readonly ca?: string
  private readonly tcpProbe: (host: string, port: number, timeoutMs: number) => Promise<boolean>
  private readonly fetchImpl: FetchLike
  private readonly nowSec?: () => number

  private readonly topologyByCluster = new Map<string, TopologyCacheEntry>()
  private readonly probeInFlight = new Map<string, Promise<boolean>>()
  private readonly tunnels = new Map<string, PersistentTunnel>()
  private readonly tunnelInFlight = new Map<string, Promise<PersistentTunnel | null>>()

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
  }

  /** Reset cached topology probe state for one or all clusters. */
  resetTopology(clusterKey?: string): void {
    if (clusterKey) this.topologyByCluster.delete(clusterKey)
    else this.topologyByCluster.clear()
  }

  /** Close and discard the cached persistent Topology B tunnel for one or all clusters. */
  invalidateTunnel(clusterKey?: string): void {
    if (clusterKey) {
      const existing = this.tunnels.get(clusterKey)
      if (existing) {
        existing.dead = true
        this.tunnels.delete(clusterKey)
        try {
          existing.close?.()
        } catch {
          // ignore
        }
      }
      return
    }
    for (const key of [...this.tunnels.keys()]) this.invalidateTunnel(key)
  }

  /** Dispose all open tunnels and cached state. */
  close(): void {
    this.invalidateTunnel()
    this.topologyByCluster.clear()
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

  private async ensureTunnel(clusterKey: string, target: AgentTarget): Promise<PersistentTunnel | null> {
    if (!this.portForwardFn) return null
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const existing = this.tunnels.get(clusterKey)
    if (existing && !existing.dead && existing.port === port) return existing

    let inflight = this.tunnelInFlight.get(clusterKey)
    if (inflight) return inflight

    inflight = (async () => {
      const podName = target.gatewayPodName ?? (await this.pickGatewayPod?.(clusterKey))
      if (!podName) return null
      try {
        const res = await this.portForwardFn!(podName, port, { timeoutMs: 10_000 })
        if (!res.localPort) {
          res.close?.()
          return null
        }
        const tunnel: PersistentTunnel = {
          podName,
          port,
          localPort: res.localPort,
          ...(res.close ? { close: res.close } : {}),
          dead: false,
        }
        this.tunnels.set(clusterKey, tunnel)
        return tunnel
      } catch {
        return null
      }
    })().finally(() => {
      if (this.tunnelInFlight.get(clusterKey) === inflight) this.tunnelInFlight.delete(clusterKey)
    })

    this.tunnelInFlight.set(clusterKey, inflight)
    return inflight
  }

  private async resolveGateway(
    target: AgentTarget,
  ): Promise<{ readonly baseUrl: string; readonly topology: "direct" | "tunnel"; readonly clusterKey: string }> {
    const clusterKey = target.clusterKey ?? "default"
    const port = target.gatewayPort ?? this.defaultGatewayPort
    const scheme = target.gatewayScheme ?? this.defaultGatewayScheme
    const now = Date.now()
    const cached = this.topologyByCluster.get(clusterKey)
    const validCache = cached && now < cached.expiresAtMs ? cached.mode : undefined

    // Topology A: Direct in-VPC node gateway.
    if (target.nodeInternalIp && (validCache === undefined || validCache === "direct")) {
      if (validCache === "direct") {
        return { baseUrl: `${scheme}://${target.nodeInternalIp}:${port}`, topology: "direct", clusterKey }
      }
      const reachable = await this.probeDirect(clusterKey, target.nodeInternalIp, port)
      if (reachable) {
        this.topologyByCluster.set(clusterKey, { mode: "direct", expiresAtMs: now + this.topologyTtlMs })
        return { baseUrl: `${scheme}://${target.nodeInternalIp}:${port}`, topology: "direct", clusterKey }
      }
    }

    // Topology B: Single persistent auto-reconnecting local tunnel via portForwardFn.
    if (this.portForwardFn && validCache !== "unavailable") {
      const tunnel = await this.ensureTunnel(clusterKey, target)
      if (tunnel) {
        this.topologyByCluster.set(clusterKey, { mode: "tunnel", expiresAtMs: now + this.topologyTtlMs })
        return { baseUrl: `${scheme}://127.0.0.1:${tunnel.localPort}`, topology: "tunnel", clusterKey }
      }
    }

    // Topology C: Unavailable (caller falls back to K8s WS exec/portforward).
    this.topologyByCluster.set(clusterKey, { mode: "unavailable", expiresAtMs: now + Math.min(this.topologyTtlMs, 30_000) })
    throw new AgentUnavailableError(`agent gateway unavailable for pod ${target.podIp} (cluster ${clusterKey})`)
  }

  private gatewayHeaders(method: string, pathWithQuery: string, podToken: string, bodyBytes?: Buffer | string, extra?: Record<string, string>): Record<string, string> {
    const hmac = signSbxAdminRequest(this.gatewayHmacKey, method, pathWithQuery, bodyBytes, this.nowSec?.())
    const bearer = `Bearer ${podToken}`
    return {
      ...hmac,
      "X-Sbx-Agent-Auth": bearer,
      Authorization: bearer,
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
      readonly timeoutMs?: number
      readonly signal?: AbortSignal
    } = {},
  ): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> {
    const attempt = async (allowReconnect: boolean): Promise<{ readonly res: Response; readonly topology: "direct" | "tunnel" }> => {
      const { baseUrl, topology, clusterKey } = await this.resolveGateway(target)
      const headers = this.gatewayHeaders(method, pathWithQuery, target.podToken, opts.body, opts.extraHeaders)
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
        if (topology === "tunnel") {
          this.invalidateTunnel(clusterKey)
          if (allowReconnect) return attempt(false)
        } else if (topology === "direct") {
          this.topologyByCluster.delete(clusterKey)
          if (allowReconnect && this.portForwardFn) {
            this.topologyByCluster.set(clusterKey, { mode: "tunnel", expiresAtMs: Date.now() + this.topologyTtlMs })
            return attempt(false)
          }
        }
        throw new AgentUnavailableError(`agent gateway transport error (${topology}): ${shortErr(cause)}`, cause)
      }
    }
    return attempt(true)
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
    })
    const text = await res.text().catch(() => "")
    const parsed = tryParseJson<{ ok?: boolean; state?: string; pod?: string }>(text)
    return {
      ok: res.status >= 200 && res.status < 300 && parsed?.ok !== false,
      status: res.status,
      ...(parsed?.state !== undefined ? { state: parsed.state } : {}),
      ...(parsed?.pod !== undefined ? { pod: parsed.pod } : {}),
      topology,
    }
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

    const bodyStream = res.body
    if (!bodyStream) {
      return { status: 200, topology, done: Promise.resolve() }
    }

    const reader = bodyStream.getReader()
    const decoder = new TextDecoder("utf-8")
    const onAbort = () => {
      void reader.cancel().catch(() => undefined)
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })

    const done = (async () => {
      let buf = ""
      try {
        while (true) {
          const { value, done: eof } = await reader.read()
          if (value && value.length > 0) {
            buf += decoder.decode(value, { stream: true })
            let nl = buf.indexOf("\n")
            while (nl >= 0) {
              const line = buf.slice(0, nl).replace(/\r$/, "")
              buf = buf.slice(nl + 1)
              nl = buf.indexOf("\n")
              if (line) onLine?.(line)
            }
          }
          if (eof) break
        }
        const tail = `${buf}${decoder.decode()}`.replace(/\r$/, "")
        if (tail) onLine?.(tail)
      } catch (cause) {
        if (!signal?.aborted) throw cause
      } finally {
        signal?.removeEventListener("abort", onAbort)
        try {
          reader.releaseLock()
        } catch {
          // ignore
        }
      }
    })()

    return { status: 200, topology, done }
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
      }
    }

    if (res.body) {
      const reader = res.body.getReader()
      const lineDecoder = new TextDecoder("utf-8")
      let buf = ""
      try {
        while (true) {
          const { value, done } = await reader.read()
          if (value && value.length > 0) {
            buf += lineDecoder.decode(value, { stream: true })
            let nl = buf.indexOf("\n")
            while (nl >= 0) {
              handleFrame(buf.slice(0, nl))
              buf = buf.slice(nl + 1)
              nl = buf.indexOf("\n")
            }
          }
          if (done) break
        }
        const tail = `${buf}${lineDecoder.decode()}`
        if (tail) handleFrame(tail)
      } finally {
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

    return {
      exitCode: exitCode ?? 1,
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

    const dial = async (allowReconnect: boolean): Promise<AgentTunnel> => {
      const { baseUrl, topology, clusterKey } = await this.resolveGateway(target)
      const wsUrl = `${baseUrl.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")}${path}`
      const headers = this.gatewayHeaders("GET", path, target.podToken)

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
          let dataCb: ((chunk: Uint8Array) => void) | undefined
          const closeCbs: Array<() => void> = []
          const pendingData: Uint8Array[] = []
          let errMsg = ""

          const fireClose = () => {
            if (closed) return
            closed = true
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
            reject(new AgentUnavailableError(`agent tunnel timed out after ${timeoutMs}ms`))
          }, timeoutMs)
          timer.unref?.()
          signal?.addEventListener("abort", onAbort, { once: true })

          ws.onopen = () => {
            if (closed) return
            opened = true
            clearTimeout(timer)
            const tunnel: AgentTunnel = {
              send(data: Uint8Array) {
                if (closed || ws.readyState !== WebSocket.OPEN) return
                ws.send(data)
              },
              onData(cb: (chunk: Uint8Array) => void) {
                dataCb = cb
                while (pendingData.length > 0) {
                  const next = pendingData.shift()!
                  cb(next)
                }
              },
              onClose(cb: () => void) {
                if (closed) cb()
                else closeCbs.push(cb)
              },
              close: closeSocket,
            }
            resolve(tunnel)
          }

          ws.onmessage = (ev) => {
            const chunk = wsDataToBytes(ev.data)
            if (chunk.length === 0) return
            if (dataCb) dataCb(chunk)
            else pendingData.push(chunk)
          }

          ws.onerror = (ev: any) => {
            const msg = String(ev?.message ?? ev?.error?.message ?? ev?.error ?? "")
            if (msg) errMsg ||= msg
          }

          ws.onclose = (ev) => {
            clearTimeout(timer)
            if (!opened) {
              closed = true
              signal?.removeEventListener("abort", onAbort)
              reject(new AgentUnavailableError(errMsg || ev.reason || `agent tunnel closed before open (${ev.code})`))
              return
            }
            fireClose()
          }
        })
      } catch (cause) {
        if (signal?.aborted) throw cause
        if (topology === "tunnel") {
          this.invalidateTunnel(clusterKey)
          if (allowReconnect) return dial(false)
        } else if (topology === "direct") {
          this.topologyByCluster.delete(clusterKey)
          if (allowReconnect && this.portForwardFn) {
            this.topologyByCluster.set(clusterKey, { mode: "tunnel", expiresAtMs: Date.now() + this.topologyTtlMs })
            return dial(false)
          }
        }
        throw cause
      }
    }

    return dial(true)
  }
}
