/**
 * The `nitro` provider's options, the names it expects its setup to have used, and the ids it
 * gives instances and disks.
 */
import { spawn } from "node:child_process"
import { closeSync, mkdirSync, openSync, readFileSync, rmSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { join } from "node:path"
import { run, sleep, STATE_DIR, type RunResult } from "../../core/host.ts"
import { SbxError } from "../../core/provider.ts"
import type { AgentClient, SharedProxyClient } from "./agent-client.ts"

/**
 * Where the sandboxes run. Only `region` has no default: everything else is the name the
 * recommended setup (infra/nitro) gives it, so a profile on that setup says nothing more. A
 * cluster set up another way names what differs.
 */
export type SnapshotFormat = "tar" | "sbximg"
export type NitroSnapshotFormatOption = "auto" | "sbximg" | "tar"

export interface NitroOptions {
  /** The AWS region of the cluster. Without it, AWS_REGION or AWS_DEFAULT_REGION. */
  readonly region?: string
  /** A profile of the local AWS CLI: the one credential. Without it, the CLI's default chain. */
  readonly awsProfile?: string
  /** Groups a profile's sandboxes and secrets. It is the namespace's name. Default "sbx". */
  readonly app?: string
  /** The EKS cluster (Auto Mode, Kubernetes 1.36 or later). Default "sbx". */
  readonly cluster?: string
  /** Default: `app`. */
  readonly namespace?: string
  /** Default "isolated-sandbox". */
  readonly runtimeClass?: string
  /** How a running sandbox's writable disk is backed. "ephemeral" (default): fast local emptyDir + loopback ext4. "ebs": Generic Ephemeral EBS volume. */
  readonly disk?: "ephemeral" | "ebs"
  /** The StorageClass of a sandbox's EBS disk (when `disk` is "ebs" or waking legacy PVCs). Default: `app`, with "sbx-" before it if it has none. */
  readonly storageClass?: string
  /** The ServiceAccount a sidecar takes its identity from. Default "<prefix>-sidecar". */
  readonly sidecarServiceAccount?: string
  /** The ServiceAccount the snapshot sidecar takes its identity from. Default "<prefix>-snapshot". */
  readonly snapshotServiceAccount?: string
  /** The S3 bucket where snapshots are kept. Default "<prefix>-snapshots-<account>-<region>". */
  readonly snapshotBucket?: string
  /** The ECR repository images are pushed to. Default "<prefix>-images". */
  readonly ecrRepo?: string
  /** The size of a new sandbox's disk. Default 30. */
  readonly diskGiB?: number
  /** What images are built for, and so which nodes run them. Default "linux/arm64": the nodes of
   * the recommended setup, and what an Apple Silicon machine builds without emulation. */
  readonly platform?: string
  /** A kubeconfig to use as it is. Without it, the provider keeps one of its own for the cluster,
   * signed in with the AWS credential. */
  readonly kubeconfig?: string
  readonly kubeContext?: string
  /**
   * `sbx reserve`: how many sandboxes' worth of room on the cluster the profile's people may
   * hold ahead of time, in all. 0, the default: none, and there is no `sbx reserve`.
   */
  readonly reserve?: number
  /** Format for new Nitro base snapshots: "auto" (default: .sbximg at >=64 MiB), "sbximg", or "tar". */
  readonly snapshotFormat?: NitroSnapshotFormatOption
}

export interface NitroConfig {
  readonly region: string
  readonly awsProfile?: string
  readonly app: string
  /** What AWS-side names start with: `app`, with "sbx-" before it if it has none. */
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
  /** The most room `sbx reserve` may hold for the profile, in sandboxes. 0: it is off. */
  readonly reserve: number
  /** The PriorityClass of what holds that room: lower than a sandbox's, so a sandbox takes its place. */
  readonly reservePriorityClass: string
  readonly snapshotFormat: NitroSnapshotFormatOption
  readonly description: string
}

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,40}$/

export const resolveNitroOptions = (options: NitroOptions = {}): NitroConfig => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `nitro: ${message}` })
  }
  const region = options.region || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION
  if (!region) return refuse("needs region (the AWS region its cluster is in)")
  const app = options.app || "sbx"
  if (!/^[a-z0-9][a-z0-9-]{0,20}$/.test(app)) refuse(`app must be lowercase letters, digits and dashes (max 21), not ${JSON.stringify(app)}`)
  const prefix = app.startsWith("sbx") ? app : `sbx-${app}`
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
  const cluster = options.cluster || "sbx"
  const namespace = named("namespace", options.namespace, app)
  const reserve = options.reserve ?? 0
  if (!Number.isInteger(reserve) || reserve < 0) refuse(`reserve is how many sandboxes' worth of room may be held ahead of time, 0 or more, not ${JSON.stringify(options.reserve)}`)
  const snapshotFormat = options.snapshotFormat ?? "auto"
  if (snapshotFormat !== "auto" && snapshotFormat !== "sbximg" && snapshotFormat !== "tar") {
    refuse(`snapshotFormat is "auto", "sbximg" or "tar", not ${JSON.stringify(options.snapshotFormat)}`)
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
    cluster,
    namespace,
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
    description: `AWS Nitro ${cluster}/${namespace} (${region})`,
  }
}

// ---------------------------------------------------------------- local commands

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
  readonly stdin?: string
  readonly timeoutMs?: number
  readonly onStdout?: (text: string) => void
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

/** Everything the provider does goes through local commands (`aws`, `kubectl`, `docker`) and HTTPS: tests replace this. */
export interface NitroTransport {
  readonly exec: (
    command: string,
    args: ReadonlyArray<string>,
    options?: { readonly input?: string; readonly timeoutMs?: number; readonly onStdout?: (text: string) => void },
  ) => Promise<RunResult>
  readonly sleep: (ms: number) => Promise<void>
  /**
   * Start a `kubectl port-forward` that picks its own local port, and give that port. It keeps
   * running for as long as this process does, and never keeps it from ending.
   */
  readonly forward: (command: string, args: ReadonlyArray<string>) => Promise<number>
  /** Optional HTTPS transport (used by defaultNitroTransport; omitted in legacy CLI-only test doubles). */
  readonly fetch?: NitroFetch
  /** Optional direct Kubernetes WebSocket exec transport (used by defaultNitroTransport). */
  readonly execWs?: NitroExecWs
  /** Optional direct Kubernetes WebSocket port-forward transport (used by defaultNitroTransport). */
  readonly portForwardWs?: NitroPortForwardWs
  /** Optional injected SharedProxyClient (for deterministic tests). */
  readonly sharedProxyClient?: SharedProxyClient
  /** Optional injected AgentClient (for deterministic tests). */
  readonly agentClient?: AgentClient
}

const nitroFetch: NitroFetch = (url, init = {}) => {
  let signal = init.signal
  if (init.timeoutMs !== undefined) {
    const timed = AbortSignal.timeout(init.timeoutMs)
    signal = signal ? AbortSignal.any([signal, timed]) : timed
  }
  const reqInit = {
    ...(init.method ? { method: init.method } : {}),
    ...(init.headers ? { headers: init.headers } : {}),
    ...(init.body !== undefined ? { body: init.body } : {}),
    ...(signal ? { signal } : {}),
    ...(init.ca ? { tls: { ca: init.ca } } : {}),
  } as RequestInit
  return fetch(url, reqInit)
}

const WS_STDIN_CHUNK_BYTES = 32_768
const WS_TEXT_ENCODER = new TextEncoder()

const toBytes = (data: unknown): Uint8Array => {
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  if (typeof data === "string") return WS_TEXT_ENCODER.encode(data)
  return new Uint8Array(0)
}

const nitroExecWs: NitroExecWs = (url, options = {}) =>
  new Promise<NitroExecWsResult>((resolve) => {
    let ws: WebSocket
    try {
      ws = new WebSocket(url, {
        protocols: ["v5.channel.k8s.io", "v4.channel.k8s.io"],
        ...(options.headers ? { headers: options.headers } : {}),
        ...(options.ca ? { tls: { ca: options.ca } } : {}),
      } as any)
    } catch (cause) {
      resolve({ code: 1, stdout: "", stderr: shortMessage(cause) })
      return
    }
    ws.binaryType = "arraybuffer"

    const outDecoder = new TextDecoder("utf-8", { fatal: false })
    const errDecoder = new TextDecoder("utf-8", { fatal: false })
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

    const done = (override?: NitroExecWsResult) => {
      if (settled) return
      settled = true
      if (timeoutTimer) clearTimeout(timeoutTimer)
      if (closeGraceTimer) clearTimeout(closeGraceTimer)
      if (override) {
        resolve(override)
        return
      }
      const outTail = outDecoder.decode()
      if (outTail) {
        stdout += outTail
        options.onStdout?.(outTail)
      }
      const errTail = errDecoder.decode()
      if (errTail) stderr += errTail
      if (fallbackToKubectl) {
        resolve({ code: -1, stdout: "", stderr: "", fallbackToKubectl: true })
        return
      }
      const code = timedOut ? 124 : exitCode !== null ? exitCode : !opened || upgradeStatus !== undefined ? 1 : 0
      const finalStderr = !stderr && code !== 0 && errorMsg ? errorMsg : stderr
      resolve({
        code,
        stdout,
        stderr: finalStderr,
        ...(upgradeStatus !== undefined ? { upgradeStatus } : {}),
      })
    }

    if (options.timeoutMs !== undefined) {
      timeoutTimer = setTimeout(() => {
        timedOut = true
        errorMsg ||= `timed out after ${Math.round(options.timeoutMs! / 1000)}s`
        try {
          ws.close()
        } catch {
          // ignore
        }
        closeGraceTimer = setTimeout(() => done(), 150)
        closeGraceTimer.unref?.()
      }, options.timeoutMs)
      timeoutTimer.unref?.()
    }

    ws.onopen = () => {
      opened = true
      if (options.stdin === undefined) return
      if (ws.protocol !== "v5.channel.k8s.io") {
        fallbackToKubectl = true
        try {
          ws.close()
        } catch {
          done()
        }
        return
      }
      const bytes = WS_TEXT_ENCODER.encode(options.stdin)
      for (let offset = 0; offset < bytes.length; offset += WS_STDIN_CHUNK_BYTES) {
        const end = Math.min(bytes.length, offset + WS_STDIN_CHUNK_BYTES)
        const frame = new Uint8Array(1 + end - offset)
        frame[0] = 0
        frame.set(bytes.subarray(offset, end), 1)
        ws.send(frame)
      }
      // v5.channel.k8s.io channel 255 byte 0 closes stdin cleanly (EOF).
      ws.send(new Uint8Array([255, 0]))
    }

    ws.onmessage = (ev) => {
      const frame = toBytes(ev.data)
      if (frame.length < 1) return
      const channel = frame[0]
      const body = frame.subarray(1)
      if (channel === 1) {
        if (body.length === 0) return
        const chunk = outDecoder.decode(body, { stream: true })
        if (chunk) {
          stdout += chunk
          options.onStdout?.(chunk)
        }
      } else if (channel === 2) {
        if (body.length === 0) return
        const chunk = errDecoder.decode(body, { stream: true })
        if (chunk) stderr += chunk
      } else if (channel === 3) {
        const raw = new TextDecoder().decode(body)
        try {
          const parsed = JSON.parse(raw) as {
            status?: string
            reason?: string
            message?: string
            details?: { causes?: ReadonlyArray<{ reason?: string; message?: string }> }
          }
          if (parsed.status === "Success") {
            exitCode = 0
          } else {
            const cause = parsed.details?.causes?.find((c) => c.reason === "ExitCode")
            const parsedCode = cause?.message !== undefined ? Number(cause.message) : NaN
            exitCode = Number.isInteger(parsedCode) && parsedCode >= 0 ? parsedCode : 1
            if (parsed.reason !== "NonZeroExitCode" && parsed.message) {
              errorMsg ||= parsed.message
            }
          }
        } catch {
          exitCode = 1
          if (raw.trim()) errorMsg ||= raw.trim()
        }
      }
    }

    ws.onerror = (ev: any) => {
      const msg = String(ev?.message ?? ev?.error?.message ?? ev?.error ?? "")
      const match = /Expected 101 status code:\s*(\d+)/i.exec(msg)
      if (match) upgradeStatus = Number(match[1])
      if (msg) errorMsg ||= msg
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
  // Its output goes to a file, not a pipe: a pipe would hold this process open, and closing one
  // would end kubectl at its next line.
  const log = join(dir, `forward-${process.pid}-${++forwards}.log`)
  const fd = openSync(log, "w", 0o600)
  // It ends when this process does, however that is: ssh ends its ProxyCommand with a signal,
  // which leaves no moment to stop a child. So a shell next to it watches for this process.
  const watched = '"$@" & child=$!; trap "kill $child 2>/dev/null" TERM INT HUP; while kill -0 $PPID 2>/dev/null && kill -0 $child 2>/dev/null; do sleep 1; done; kill $child 2>/dev/null'
  const child = spawn("sh", ["-c", watched, "sh", command, ...args], { stdio: ["ignore", fd, fd] })
  closeSync(fd)
  child.unref()
  const stop = () => void child.kill()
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
    stop()
    throw new SbxError({ message: `${command} port-forward did not start in 20 seconds` })
  } finally {
    rmSync(log, { force: true })
  }
}

const WS_PF_CHUNK_BYTES = 65_536

interface OpenedPfWs {
  readonly ws: WebSocket
  readonly pendingData: Uint8Array[]
  headerRemaining: number
  errHeaderRemaining: number
  closed: boolean
  errorMsg: string
  onData?: (chunk: Uint8Array) => void
  onClose?: (errorMsg?: string) => void
}

const openPortForwardSocket = (
  conn: NitroPortForwardWsConnection,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly stream: OpenedPfWs }
  | { readonly ok: false; readonly upgradeStatus?: number; readonly fallbackToKubectl?: boolean; readonly error: string }
> =>
  new Promise((resolve) => {
    let ws: WebSocket
    try {
      ws = new WebSocket(conn.url, {
        protocols: ["v4.channel.k8s.io"],
        ...(conn.headers ? { headers: conn.headers } : {}),
        ...(conn.ca ? { tls: { ca: conn.ca } } : {}),
      } as any)
    } catch (cause) {
      resolve({ ok: false, fallbackToKubectl: true, error: shortMessage(cause) })
      return
    }
    ws.binaryType = "arraybuffer"

    const errDecoder = new TextDecoder("utf-8")
    const stream: OpenedPfWs = { ws, pendingData: [], headerRemaining: 2, errHeaderRemaining: 2, closed: false, errorMsg: "" }
    let settled = false
    let upgradeStatus: number | undefined
    let errorMsg = ""
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try {
        ws.close()
      } catch {
        // ignore
      }
      resolve({ ok: false, fallbackToKubectl: true, error: `portforward websocket timed out after ${Math.round(timeoutMs / 1000)}s` })
    }, timeoutMs)
    timer.unref?.()

    ws.onopen = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (ws.protocol !== "v4.channel.k8s.io") {
        try {
          ws.close()
        } catch {
          // ignore
        }
        resolve({ ok: false, fallbackToKubectl: true, error: `unsupported portforward protocol: ${ws.protocol || "(none)"}` })
        return
      }
      resolve({ ok: true, stream })
    }

    ws.onmessage = (ev) => {
      const frame = toBytes(ev.data)
      if (frame.length < 1) return
      const channel = frame[0]
      let body = frame.subarray(1)
      if (channel === 0) {
        if (stream.headerRemaining > 0) {
          const skip = Math.min(stream.headerRemaining, body.length)
          stream.headerRemaining -= skip
          body = body.subarray(skip)
        }
        if (body.length === 0) return
        if (stream.onData) stream.onData(body)
        else stream.pendingData.push(new Uint8Array(body))
      } else if (channel === 1) {
        // Error channel also starts with a 2-byte LE port header; any bytes after that indicate a port-forward error.
        if (stream.errHeaderRemaining > 0) {
          const skip = Math.min(stream.errHeaderRemaining, body.length)
          stream.errHeaderRemaining -= skip
          body = body.subarray(skip)
        }
        if (body.length > 0) {
          const decoded = errDecoder.decode(body, { stream: true })
          stream.errorMsg += decoded
          errorMsg += decoded
          try {
            ws.close()
          } catch {
            // ignore
          }
        }
      }
    }

    ws.onerror = (ev: any) => {
      const msg = String(ev?.message ?? ev?.error?.message ?? ev?.error ?? "")
      const match = /Expected 101 status code:\s*(\d+)/i.exec(msg)
      if (match) upgradeStatus = Number(match[1])
      if (msg) {
        errorMsg ||= msg
        stream.errorMsg ||= msg
      }
    }

    ws.onclose = (ev) => {
      const tail = errDecoder.decode()
      if (tail) {
        stream.errorMsg += tail
        errorMsg += tail
      }
      stream.closed = true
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
      stream.onClose?.(stream.errorMsg || undefined)
    }
  })

const PF_HALF_CLOSE_IDLE_MS = 2_000

const bridgeSocketToPfWs = (socket: Socket, stream: OpenedPfWs) => {
  let halfCloseTimer: ReturnType<typeof setTimeout> | null = null
  const clearHalfCloseTimer = () => {
    if (halfCloseTimer) {
      clearTimeout(halfCloseTimer)
      halfCloseTimer = null
    }
  }
  const closeWs = () => {
    clearHalfCloseTimer()
    if (!stream.closed) {
      try {
        stream.ws.close()
      } catch {
        // ignore
      }
    }
  }
  const closeBoth = () => {
    clearHalfCloseTimer()
    if (!socket.destroyed) socket.destroy()
    closeWs()
  }
  const armHalfCloseTimer = () => {
    clearHalfCloseTimer()
    halfCloseTimer = setTimeout(closeBoth, PF_HALF_CLOSE_IDLE_MS)
    halfCloseTimer.unref?.()
  }
  if (socket.destroyed) {
    closeWs()
    return
  }
  // Attach error/close handlers before flushing buffered data so EPIPE/reset never throws unhandled.
  socket.removeAllListeners("error")
  socket.on("error", closeBoth)
  socket.on("close", closeWs)
  socket.on("end", () => {
    if (!socket.destroyed) armHalfCloseTimer()
  })
  stream.onData = (chunk) => {
    if (halfCloseTimer !== null) armHalfCloseTimer()
    if (!socket.destroyed) socket.write(chunk)
  }
  stream.onClose = (channelErr) => {
    clearHalfCloseTimer()
    if (channelErr) {
      if (!socket.destroyed) socket.destroy(new Error(channelErr))
      return
    }
    if (!socket.destroyed) socket.end()
  }
  for (const chunk of stream.pendingData) {
    if (!socket.destroyed) socket.write(chunk)
  }
  stream.pendingData.length = 0
  if (stream.closed) {
    clearHalfCloseTimer()
    if (stream.errorMsg && !socket.destroyed) socket.destroy(new Error(stream.errorMsg))
    else if (!socket.destroyed) socket.end()
    return
  }
  socket.on("data", (data: Buffer) => {
    if (stream.closed || stream.ws.readyState !== WebSocket.OPEN) return
    for (let offset = 0; offset < data.length; offset += WS_PF_CHUNK_BYTES) {
      const end = Math.min(data.length, offset + WS_PF_CHUNK_BYTES)
      const frame = new Uint8Array(1 + end - offset)
      frame[0] = 0
      frame.set(data.subarray(offset, end), 1)
      try {
        stream.ws.send(frame)
      } catch {
        closeBoth()
        return
      }
    }
  })
}

/** Direct in-process Kubernetes WebSocket port-forward (`v4.channel.k8s.io`), avoiding `kubectl port-forward` spawn. */
export const nitroPortForwardWs: NitroPortForwardWs = async (openConnection, options = {}) => {
  const timeoutMs = options.timeoutMs ?? 10_000
  const openWithAuthRetry = async () => {
    let conn = await openConnection()
    let opened = await openPortForwardSocket(conn, timeoutMs)
    if (!opened.ok && opened.upgradeStatus === 401) {
      conn = await openConnection({ upgradeStatus: 401 })
      opened = await openPortForwardSocket(conn, timeoutMs)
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

  let prewarmed: OpenedPfWs | null = opened.stream
  const activeSockets = new Set<Socket>()
  const server = createServer({ allowHalfOpen: true }, (socket) => {
    activeSockets.add(socket)
    socket.on("error", () => {
      if (!socket.destroyed) socket.destroy()
    })
    socket.once("close", () => void activeSockets.delete(socket))
    if (prewarmed && !prewarmed.closed && prewarmed.ws.readyState === WebSocket.OPEN) {
      const stream = prewarmed
      prewarmed = null
      bridgeSocketToPfWs(socket, stream)
      return
    }
    prewarmed = null
    socket.pause()
    void (async () => {
      try {
        const next = await openWithAuthRetry()
        if (socket.destroyed) {
          if (next.ok && !next.stream.closed) {
            try {
              next.stream.ws.close()
            } catch {
              // ignore
            }
          }
          return
        }
        if (!next.ok) {
          socket.destroy()
          return
        }
        bridgeSocketToPfWs(socket, next.stream)
        socket.resume()
      } catch {
        socket.destroy()
      }
    })()
  })

  try {
    const localPort = await new Promise<number>((resolve, reject) => {
      server.once("error", reject)
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address()
        if (!addr || typeof addr === "string") reject(new Error("failed to bind local port-forward listener"))
        else resolve(addr.port)
      })
    })
    server.unref()
    return {
      localPort,
      close: () => {
        if (prewarmed && !prewarmed.closed) {
          try {
            prewarmed.ws.close()
          } catch {
            // ignore
          }
        }
        prewarmed = null
        for (const sock of activeSockets) {
          try {
            sock.destroy()
          } catch {
            // ignore
          }
        }
        activeSockets.clear()
        server.close()
      },
    }
  } catch (cause) {
    try {
      opened.stream.ws.close()
    } catch {
      // ignore
    }
    server.close()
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

// ---------------------------------------------------------------- ids

/** An instance is a pod, for one boot of it: a sandbox woken again has the same pod name. */
export const instanceId = (pod: string, boot: string) => `nitro:pod:${pod}:${boot}`
export const parseInstanceId = (id: string): { readonly pod: string; readonly boot: string } | null => {
  const [provider, kind, pod, boot, ...rest] = id.split(":")
  return provider === "nitro" && kind === "pod" && pod && boot && !rest.length ? { pod, boot } : null
}

/** A sandbox's snapshot is an immutable S3 archive (`nitro:s3:<id>`), or from an earlier version its kept PVC (`nitro:disk:<pvc>`). */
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
  if (kind === "disk") return { kind: "disk", disk: value }
  return null
}

/** A prebuilt image for `sbx image build` (`nitro:image:<arch>:<ecrUri>`) or `sbx image bake` (`nitro:s3:<id>`). */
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
  readonly format?: SnapshotFormat
  readonly tocSizeBytes?: number
  readonly kind?: "base" | "delta"
  /** For kind = "delta": the single base snapshot this delta sits on top of (never another delta). */
  readonly base?: SnapshotBaseRef
  readonly dockerKey?: string
  readonly dockerCompression?: "zstd" | "gzip"
  readonly dockerSizeBytes?: number
  readonly dockerOwner?: string
  readonly dockerDigest?: string
  readonly sandbox?: string
  readonly createdAt: string
}

export interface ExitRecord {
  readonly snapshot: string
  readonly createdAt: string
}

export const shortMessage = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)

/** Label tying reserved nodes/standby pods and keyed sandboxes to a reservation pool (`--key` / `--reserve-key`). */
export const RESERVATION_KEY = "sbxctl.dev/reservation-key"
/** Annotation holding the per-pod random nonce used to derive `SBX_AGENT_TOKEN_HASH` / bearer token. */
export const AGENT_NONCE_ANN = "sbxctl.dev/agent-nonce"
/** Annotation marking pods that use shared cluster `snapshot-proxy` / `node-proxy` DaemonSets. */
export const SHARED_PROXY_ANN = "sbxctl.dev/shared-proxy"
