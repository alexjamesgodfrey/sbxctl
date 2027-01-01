/**
 * The `nitro` provider's options, the names it expects its setup to have used, and the ids it
 * gives instances and disks.
 */
import { spawn } from "node:child_process"
import { closeSync, mkdirSync, openSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"
import { run, sleep, STATE_DIR, type RunResult } from "../../core/host.ts"
import { fitName } from "../../core/names.ts"
import { bridgeDirectTunnelLoopback } from "../../core/loopback-bridge.ts"
import { SbxError, type DirectTunnel } from "../../core/provider.ts"
import type { AgentClient, SharedProxyClient } from "./agent-client.ts"
import { combineSignals, toBytes } from "./util.ts"

export type SnapshotFormat = "tar" | "rafs"
export type NitroSnapshotFormatOption = "auto" | "rafs" | "tar"

/**
 * Where the sandboxes run. Only `region` has no default: everything else is the name the
 * recommended setup (infra/nitro) gives it, so a profile on that setup says nothing more. A
 * cluster set up another way names what differs.
 */
export interface NitroOptions {
  readonly region?: string
  readonly awsProfile?: string
  readonly app?: string
  readonly cluster?: string
  readonly namespace?: string
  readonly runtimeClass?: string
  readonly disk?: "ephemeral" | "ebs"
  readonly storageClass?: string
  readonly sidecarServiceAccount?: string
  readonly snapshotServiceAccount?: string
  readonly snapshotBucket?: string
  readonly ecrRepo?: string
  readonly diskGiB?: number
  readonly platform?: string
  readonly kubeconfig?: string
  readonly kubeContext?: string
  readonly reserve?: number
  readonly snapshotFormat?: NitroSnapshotFormatOption
}

export interface NitroConfig {
  readonly region: string
  readonly awsProfile?: string
  readonly app: string
  readonly prefix: string
  readonly cluster: string
  readonly namespace: string
  readonly runtimeClass: string
  readonly disk: "ephemeral" | "ebs"
  readonly storageClass: string
  readonly sidecarServiceAccount: string
  readonly snapshotServiceAccount: string
  readonly snapshotBucket?: string
  readonly ecrRepo: string
  readonly diskGiB: number
  readonly platform: string
  readonly kubeconfig?: string
  readonly kubeContext?: string
  readonly reserve: number
  readonly reservePriorityClass: string
  readonly snapshotFormat: NitroSnapshotFormatOption
  readonly description: string
}

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,40}$/

export const nitroPrefix = (name: string): string => (name.startsWith("sbx") ? name : `sbx-${name}`)

export const resolveNitroOptions = (options: NitroOptions = {}): NitroConfig => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `nitro: ${message}` })
  }
  const region = options.region || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION
  if (!region) return refuse("needs region (the AWS region its cluster is in)")
  const app = options.app || "sbx"
  if (!/^[a-z0-9][a-z0-9-]{0,20}$/.test(app)) refuse(`app must be lowercase letters, digits and dashes (max 21), not ${JSON.stringify(app)}`)
  const prefix = nitroPrefix(app)
  const named = (key: string, value: string | undefined, fallback: string) => {
    const name = value || fallback
    if (!NAME_RE.test(name)) refuse(`${key} must be a Kubernetes name (lowercase letters, digits and dashes), not ${JSON.stringify(name)}`)
    return name
  }
  const disk = options.disk ?? "ephemeral"
  if (disk !== "ephemeral" && disk !== "ebs") refuse(`disk is "ephemeral" or "ebs", not ${JSON.stringify(options.disk)}`)
  const diskGiB = options.diskGiB ?? 30
  if (!Number.isInteger(diskGiB) || diskGiB < 1) refuse(`diskGiB must be a positive integer, not ${JSON.stringify(options.diskGiB)}`)
  const platform = options.platform || "linux/arm64"
  if (!/^linux\/(amd64|arm64)$/.test(platform)) refuse(`platform is "linux/amd64" or "linux/arm64", not ${JSON.stringify(platform)}`)
  const reserve = options.reserve ?? 0
  if (!Number.isInteger(reserve) || reserve < 0) refuse(`reserve is how many sandboxes' worth of room may be held ahead of time, 0 or more, not ${JSON.stringify(options.reserve)}`)
  const snapshotFormat = options.snapshotFormat ?? "auto"
  if (snapshotFormat !== "auto" && snapshotFormat !== "rafs" && snapshotFormat !== "tar") {
    refuse(`snapshotFormat is "auto", "rafs" or "tar", not ${JSON.stringify(options.snapshotFormat)}`)
  }
  const snapshotBucket = options.snapshotBucket || undefined
  if (snapshotBucket !== undefined && !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(snapshotBucket)) {
    refuse(`snapshotBucket must be a valid S3 bucket name, not ${JSON.stringify(options.snapshotBucket)}`)
  }
  return {
    region,
    ...(options.awsProfile ? { awsProfile: options.awsProfile } : {}),
    app,
    prefix,
    cluster: options.cluster || "sbx",
    namespace: named("namespace", options.namespace, app),
    runtimeClass: named("runtimeClass", options.runtimeClass, "isolated-sandbox"),
    disk,
    storageClass: named("storageClass", options.storageClass, prefix),
    sidecarServiceAccount: named("sidecarServiceAccount", options.sidecarServiceAccount, `${prefix}-sidecar`),
    snapshotServiceAccount: named("snapshotServiceAccount", options.snapshotServiceAccount, `${prefix}-snapshot`),
    ...(snapshotBucket ? { snapshotBucket } : {}),
    ecrRepo: options.ecrRepo || `${prefix}-images`,
    diskGiB,
    platform,
    ...(options.kubeconfig ? { kubeconfig: options.kubeconfig } : {}),
    ...(options.kubeContext ? { kubeContext: options.kubeContext } : {}),
    reserve,
    reservePriorityClass: `${prefix}-reserve`,
    snapshotFormat,
    description: `AWS Nitro ${options.cluster || "sbx"}/${named("namespace", options.namespace, app)} (${region})`,
  }
}

export interface NitroFetchInit {
  readonly method?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly ca?: string
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}

export interface NitroFetchResponse {
  readonly status: number
  readonly headers: { readonly get: (name: string) => string | null }
  readonly text: () => Promise<string>
  readonly body: ReadableStream<Uint8Array> | null
}

export type NitroFetch = (url: string, init?: NitroFetchInit) => Promise<NitroFetchResponse>

export interface NitroExecWsOptions {
  readonly headers?: Readonly<Record<string, string>>
  readonly ca?: string
  readonly stdin?: string | Uint8Array
  readonly timeoutMs?: number
  readonly onStdout?: (text: string) => void
  /** What `onStdout` was given is not kept for the result too. */
  readonly onlyStream?: boolean
}

export interface NitroExecWsResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  readonly upgradeStatus?: number
  readonly fallbackToKubectl?: boolean
}

export type NitroExecWs = (url: string, options?: NitroExecWsOptions) => Promise<NitroExecWsResult>

export interface NitroPortForwardWsConnection {
  readonly url: string
  readonly headers?: Readonly<Record<string, string>>
  readonly ca?: string
}

export interface NitroPortForwardWsResult {
  readonly localPort?: number
  readonly upgradeStatus?: number
  readonly fallbackToKubectl?: boolean
  readonly error?: string
  readonly close?: () => void
}

export type NitroPortForwardWs = (
  openConnection: (retry?: { readonly upgradeStatus?: number }) => Promise<NitroPortForwardWsConnection>,
  options?: { readonly timeoutMs?: number },
) => Promise<NitroPortForwardWsResult>

export interface NitroTransport {
  readonly exec: (
    command: string,
    args: ReadonlyArray<string>,
    options?: { readonly input?: string | Uint8Array; readonly timeoutMs?: number; readonly onStdout?: (text: string) => void; readonly onlyStream?: boolean },
  ) => Promise<RunResult>
  readonly sleep: (ms: number) => Promise<void>
  readonly forward: (command: string, args: ReadonlyArray<string>) => Promise<number>
  readonly fetch?: NitroFetch
  readonly execWs?: NitroExecWs
  readonly portForwardWs?: NitroPortForwardWs
  readonly sharedProxyClient?: SharedProxyClient
  readonly agentClient?: AgentClient
}

const nitroFetch: NitroFetch = (url, init = {}) => {
  const { signal, cleanup } = combineSignals(init.signal, init.timeoutMs)
  return fetch(url, {
    ...(init.method ? { method: init.method } : {}),
    ...(init.headers ? { headers: init.headers } : {}),
    ...(init.body !== undefined ? { body: init.body } : {}),
    ...(signal ? { signal } : {}),
    ...(init.ca ? { tls: { ca: init.ca } } : {}),
  } as RequestInit).finally(cleanup)
}

const WS_TEXT_ENCODER = new TextEncoder()
const WS_STDIN_CHUNK_BYTES = 32_768
const WS_PF_CHUNK_BYTES = 65_536
const PF_HALF_CLOSE_IDLE_MS = 2_000

const parseWsUpgradeStatus = (ev: any): { readonly status?: number; readonly message: string } => {
  const message = String(ev?.message ?? ev?.error?.message ?? ev?.error ?? "")
  const m = /Expected 101 status code:\s*(\d+)/i.exec(message)
  return { ...(m ? { status: Number(m[1]) } : {}), message }
}

const openK8sWs = (url: string, protocols: ReadonlyArray<string>, opts?: { readonly headers?: Readonly<Record<string, string>>; readonly ca?: string }) => {
  const ws = new WebSocket(url, {
    protocols: [...protocols],
    ...(opts?.headers ? { headers: opts.headers } : {}),
    ...(opts?.ca ? { tls: { ca: opts.ca } } : {}),
  } as any)
  ws.binaryType = "arraybuffer"
  return ws
}

const sendWsFrames = (ws: WebSocket, bytes: Uint8Array, chunkBytes: number) => {
  for (let off = 0; off < bytes.length; off += chunkBytes) {
    const chunk = bytes.subarray(off, Math.min(bytes.length, off + chunkBytes))
    const frame = new Uint8Array(1 + chunk.length)
    frame[0] = 0
    frame.set(chunk, 1)
    ws.send(frame)
  }
}

const nitroExecWs: NitroExecWs = (url, options = {}) =>
  new Promise((resolve) => {
    let ws: WebSocket
    try {
      ws = openK8sWs(url, ["v5.channel.k8s.io", "v4.channel.k8s.io"], options)
    } catch (cause) {
      resolve({ code: 1, stdout: "", stderr: shortMessage(cause) })
      return
    }
    const outDec = new TextDecoder("utf-8", { fatal: false })
    const errDec = new TextDecoder("utf-8", { fatal: false })
    const keepStdout = !(options.onlyStream && options.onStdout)
    let stdout = ""
    let stderr = ""
    let exitCode: number | null = null
    let upgradeStatus: number | undefined
    let errorMsg = ""
    let opened = false
    let timedOut = false
    let fallbackToKubectl = false
    let settled = false
    let timeoutTimer: ReturnType<typeof setTimeout> | undefined
    let closeGraceTimer: ReturnType<typeof setTimeout> | undefined

    const done = () => {
      if (settled) return
      settled = true
      if (timeoutTimer) clearTimeout(timeoutTimer)
      if (closeGraceTimer) clearTimeout(closeGraceTimer)
      const outTail = outDec.decode()
      if (outTail) { if (keepStdout) stdout += outTail; options.onStdout?.(outTail) }
      const errTail = errDec.decode()
      if (errTail) stderr += errTail
      if (fallbackToKubectl) {
        resolve({ code: -1, stdout: "", stderr: "", fallbackToKubectl: true })
        return
      }
      const code = timedOut ? 124 : exitCode !== null ? exitCode : !opened || upgradeStatus !== undefined ? 1 : 0
      resolve({
        code,
        stdout,
        stderr: !stderr && code !== 0 && errorMsg ? errorMsg : stderr,
        ...(upgradeStatus !== undefined ? { upgradeStatus } : {}),
      })
    }

    if (options.timeoutMs !== undefined) {
      timeoutTimer = setTimeout(() => {
        timedOut = true
        errorMsg ||= `timed out after ${Math.round(options.timeoutMs! / 1000)}s`
        try { ws.close() } catch {}
        closeGraceTimer = setTimeout(done, 150)
        closeGraceTimer.unref?.()
      }, options.timeoutMs)
      timeoutTimer.unref?.()
    }

    ws.onopen = () => {
      try {
        opened = true
        if (options.stdin === undefined) return
        if (ws.protocol !== "v5.channel.k8s.io") {
          fallbackToKubectl = true
          try { ws.close() } catch { done() }
          return
        }
        sendWsFrames(ws, typeof options.stdin === "string" ? WS_TEXT_ENCODER.encode(options.stdin) : options.stdin, WS_STDIN_CHUNK_BYTES)
        ws.send(new Uint8Array([255, 0]))
      } catch (cause) {
        exitCode ??= 1
        errorMsg ||= shortMessage(cause)
        try { ws.close() } catch {}
        done()
      }
    }

    ws.onmessage = (ev) => {
      const frame = toBytes(ev.data)
      if (frame.length < 1) return
      const [ch, body] = [frame[0], frame.subarray(1)]
      if (ch === 1 && body.length > 0) {
        const chunk = outDec.decode(body, { stream: true })
        if (chunk) { if (keepStdout) stdout += chunk; options.onStdout?.(chunk) }
      } else if (ch === 2 && body.length > 0) {
        const chunk = errDec.decode(body, { stream: true })
        if (chunk) stderr += chunk
      } else if (ch === 3) {
        const raw = new TextDecoder().decode(body)
        try {
          const parsed = JSON.parse(raw) as { status?: string; reason?: string; message?: string; details?: { causes?: ReadonlyArray<{ reason?: string; message?: string }> } }
          if (parsed.status === "Success") exitCode = 0
          else {
            const c = Number(parsed.details?.causes?.find((x) => x.reason === "ExitCode")?.message ?? NaN)
            exitCode = Number.isInteger(c) && c >= 0 ? c : 1
            if (parsed.reason !== "NonZeroExitCode" && parsed.message) errorMsg ||= parsed.message
          }
        } catch {
          exitCode = 1
          if (raw.trim()) errorMsg ||= raw.trim()
        }
      }
    }

    ws.onerror = (ev: any) => {
      const { status, message } = parseWsUpgradeStatus(ev)
      if (status !== undefined) upgradeStatus = status
      if (message) errorMsg ||= message
    }
    ws.onclose = (ev) => {
      if (!opened && upgradeStatus === undefined && exitCode === null && !ev.wasClean && !errorMsg) {
        errorMsg = ev.reason || `websocket closed (${ev.code})`
      }
      done()
    }
  })

let forwards = 0
const forward = async (command: string, args: ReadonlyArray<string>): Promise<number> => {
  const dir = join(STATE_DIR, "nitro")
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const log = join(dir, `forward-${process.pid}-${++forwards}.log`)
  const fd = openSync(log, "w", 0o600)
  const watched = '"$@" & child=$!; trap "kill $child 2>/dev/null" TERM INT HUP; alive() { kill -0 "$1" 2>/dev/null || return 1; if [ -r "/proc/$1/stat" ]; then read -r _st < "/proc/$1/stat" 2>/dev/null || return 1; _r="${_st##*) }"; case "${_r%% *}" in ""|Z|X) return 1 ;; esac; fi; return 0; }; while alive "$PPID" && alive "$child"; do sleep 0.2; done; kill "$child" 2>/dev/null'
  const child = spawn("sh", ["-c", watched, "sh", command, ...args], { stdio: ["ignore", fd, fd] })
  closeSync(fd)
  child.unref()
  const state = { ended: "" }
  child.once("error", (e) => (state.ended ||= String(e)))
  child.once("exit", (code) => (state.ended ||= `exit ${code}`))
  try {
    for (const deadline = Date.now() + 20_000; Date.now() < deadline; await sleep(50)) {
      const said = readFileSync(log, "utf8")
      const port = /Forwarding from 127\.0\.0\.1:(\d+)/.exec(said)?.[1]
      if (port) return Number(port)
      if (state.ended) throw new SbxError({ message: `${command} port-forward: ${said.trim().split("\n").pop() || state.ended}` })
    }
    child.kill()
    throw new SbxError({ message: `${command} port-forward did not start in 20 seconds` })
  } finally {
    rmSync(log, { force: true })
  }
}

const openPortForwardTunnel = (
  conn: NitroPortForwardWsConnection,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly tunnel: DirectTunnel }
  | { readonly ok: false; readonly upgradeStatus?: number; readonly fallbackToKubectl?: boolean; readonly error: string }
> =>
  new Promise((resolve) => {
    let ws: WebSocket
    try {
      ws = openK8sWs(conn.url, ["v4.channel.k8s.io"], conn)
    } catch (cause) {
      resolve({ ok: false, fallbackToKubectl: true, error: shortMessage(cause) })
      return
    }
    const errDec = new TextDecoder("utf-8")
    const pendingData: Uint8Array[] = []
    const MAX_PF_PENDING_BYTES = 2 * 1024 * 1024
    let pendingBytes = 0
    let [hdrRem, errHdrRem, closed, settled] = [2, 2, false, false]
    let errorMsg = ""
    let upgradeStatus: number | undefined
    let onDataCb: ((chunk: Uint8Array) => void) | undefined
    let onCloseCb: ((err?: Error) => void) | undefined

    const closeWs = () => {
      if (!closed) { try { ws.close() } catch {} }
    }
    const tunnel: DirectTunnel = {
      send: (data) => {
        if (closed || ws.readyState !== WebSocket.OPEN) return
        try { sendWsFrames(ws, data, WS_PF_CHUNK_BYTES) } catch { closeWs() }
      },
      onData: (cb) => {
        onDataCb = cb
        for (const c of pendingData) cb(c)
        pendingData.length = 0
        pendingBytes = 0
      },
      onClose: ((cb: (err?: Error) => void) => {
        onCloseCb = cb
        if (closed) cb(errorMsg ? new Error(errorMsg) : undefined)
      }) as DirectTunnel["onClose"],
      close: closeWs,
    }

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      closeWs()
      resolve({ ok: false, fallbackToKubectl: true, error: `portforward websocket timed out after ${Math.round(timeoutMs / 1000)}s` })
    }, timeoutMs)
    timer.unref?.()

    ws.onopen = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (ws.protocol !== "v4.channel.k8s.io") {
        closeWs()
        resolve({ ok: false, fallbackToKubectl: true, error: `unsupported portforward protocol: ${ws.protocol || "(none)"}` })
        return
      }
      resolve({ ok: true, tunnel })
    }

    ws.onmessage = (ev) => {
      const frame = toBytes(ev.data)
      if (frame.length < 1) return
      const ch = frame[0]
      let body = frame.subarray(1)
      if (ch === 0) {
        if (hdrRem > 0) { const s = Math.min(hdrRem, body.length); hdrRem -= s; body = body.subarray(s) }
        if (body.length > 0) {
          if (onDataCb) onDataCb(body)
          else if (pendingBytes + body.length > MAX_PF_PENDING_BYTES) {
            pendingData.length = 0
            pendingBytes = 0
            errorMsg ||= "portforward initial buffer exceeded 2 MiB limit"
            closeWs()
          } else {
            pendingBytes += body.length
            pendingData.push(new Uint8Array(body))
          }
        }
      } else if (ch === 1) {
        if (errHdrRem > 0) { const s = Math.min(errHdrRem, body.length); errHdrRem -= s; body = body.subarray(s) }
        if (body.length > 0) {
          errorMsg += errDec.decode(body, { stream: true })
          closeWs()
        }
      }
    }

    ws.onerror = (ev: any) => {
      const { status, message } = parseWsUpgradeStatus(ev)
      if (status !== undefined) upgradeStatus = status
      if (message) errorMsg ||= message
    }
    ws.onclose = (ev) => {
      errorMsg += errDec.decode()
      closed = true
      if (!settled) {
        settled = true
        clearTimeout(timer)
        resolve({
          ok: false,
          ...(upgradeStatus !== undefined ? { upgradeStatus } : {}),
          fallbackToKubectl: upgradeStatus !== 401,
          error: errorMsg || ev.reason || `websocket closed (${ev.code})`,
        })
        return
      }
      onCloseCb?.(errorMsg ? new Error(errorMsg) : undefined)
    }
  })

/** Direct in-process Kubernetes WebSocket port-forward (`v4.channel.k8s.io`), avoiding `kubectl port-forward` spawn. */
export const nitroPortForwardWs: NitroPortForwardWs = async (openConnection, options = {}) => {
  const timeoutMs = options.timeoutMs ?? 10_000
  const openWithAuthRetry = async () => {
    let opened = await openPortForwardTunnel(await openConnection(), timeoutMs)
    if (!opened.ok && opened.upgradeStatus === 401) {
      opened = await openPortForwardTunnel(await openConnection({ upgradeStatus: 401 }), timeoutMs)
    }
    return opened
  }

  const opened = await openWithAuthRetry()
  if (!opened.ok) {
    return {
      ...(opened.upgradeStatus !== undefined ? { upgradeStatus: opened.upgradeStatus } : {}),
      ...(opened.fallbackToKubectl ? { fallbackToKubectl: true } : {}),
      error: opened.error,
    }
  }
  try {
    const { url, close } = await bridgeDirectTunnelLoopback(
      opened.tunnel,
      async () => {
        const next = await openWithAuthRetry().catch(() => null)
        return next?.ok ? next.tunnel : null
      },
      { halfCloseIdleMs: PF_HALF_CLOSE_IDLE_MS },
    )
    return { localPort: Number(new URL(url).port), close }
  } catch (cause) {
    opened.tunnel.close()
    return { fallbackToKubectl: true, error: shortMessage(cause) }
  }
}

export const defaultNitroTransport: NitroTransport = {
  exec: (command, args, options) => run(command, args, options),
  sleep,
  forward,
  fetch: nitroFetch,
  execWs: nitroExecWs,
  portForwardWs: nitroPortForwardWs,
}

export const instanceId = (pod: string, boot: string) => `nitro:pod:${pod}:${boot}`
export const parseInstanceId = (id: string): { readonly pod: string; readonly boot: string } | null => {
  const [provider, kind, pod, boot, ...rest] = id.split(":")
  return provider === "nitro" && kind === "pod" && pod && boot && !rest.length ? { pod, boot } : null
}

export const SNAPSHOT_ID_RE = /^[a-z0-9][a-z0-9-]{0,80}$/
export const diskOf = (pod: string) => `${pod}-disk`
export const s3SnapshotId = (id: string) => `nitro:s3:${id}`
export const diskSnapshotId = (disk: string) => `nitro:disk:${disk}`
export const snapshotId = s3SnapshotId
export type ParsedSnapshotId = { readonly kind: "s3"; readonly id: string } | { readonly kind: "disk"; readonly disk: string }
export const parseSnapshotId = (id: string): ParsedSnapshotId | null => {
  const [provider, kind, value, ...rest] = id.split(":")
  if (provider !== "nitro" || !value || rest.length) return null
  if (kind === "s3") return SNAPSHOT_ID_RE.test(value) ? { kind: "s3", id: value } : null
  return kind === "disk" ? { kind: "disk", disk: value } : null
}

export const prebuiltImageId = (arch: string, uri: string) => `nitro:image:${arch}:${uri}`
export type ParsedPrebuiltId = { readonly kind: "image"; readonly arch: string; readonly uri: string } | { readonly kind: "s3"; readonly id: string }
export const parsePrebuiltId = (raw: string): ParsedPrebuiltId | null => {
  const match = /^nitro:image:(amd64|arm64):(.+)$/.exec(raw)
  if (match) return { kind: "image", arch: match[1]!, uri: match[2]! }
  const snap = parseSnapshotId(raw)
  return snap?.kind === "s3" ? snap : null
}

export interface SnapshotBaseRef {
  readonly id: string
  readonly dataKey: string
  readonly compression: "zstd" | "gzip"
  readonly sizeBytes: number
  readonly unpackedBytes?: number
  readonly format?: SnapshotFormat
  readonly tocSizeBytes?: number
}

export interface SnapshotManifest {
  readonly version: 1 | 2
  readonly id: string
  readonly image: string
  readonly arch: string
  readonly compression: "zstd" | "gzip"
  readonly dataKey: string
  readonly sizeBytes: number
  readonly unpackedBytes?: number
  readonly format?: SnapshotFormat
  readonly tocSizeBytes?: number
  readonly kind?: "base" | "delta"
  readonly base?: SnapshotBaseRef
  readonly dockerKey?: string
  readonly dockerCompression?: "zstd" | "gzip"
  readonly dockerSizeBytes?: number
  readonly dockerUnpackedBytes?: number
  readonly dockerOwner?: string
  readonly dockerDigest?: string
  readonly nfsAbi?: string
  readonly sandbox?: string
  readonly createdAt: string
}

export interface ExitRecord {
  readonly snapshot: string
  readonly createdAt: string
}

export const shortMessage = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)

export const OWNER = "sbxctl.dev/owner"
export const labelOf = (raw: string) => fitName(raw.replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, ""), 63) || "someone"

export const RESERVATION_KEY = "sbxctl.dev/reservation-key"
export const AGENT_NONCE_ANN = "sbxctl.dev/agent-nonce"
export const AGENT_CERT_SHA256_ANN = "sbxctl.dev/agent-cert-sha256"
export const SHARED_PROXY_ANN = "sbxctl.dev/shared-proxy"
