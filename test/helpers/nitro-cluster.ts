/**
 * Reusable fake Kubernetes API + WebSocket server and fixture builders for Nitro scheduler,
 * reservation, Watch/informer, and port-forward tests.
 */
import { spawnSync, type ChildProcess } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import type { Server as HttpServer } from "node:http"
import type { Server as HttpsServer } from "node:https"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Duplex } from "node:stream"
import launchSh from "../../src/providers/nitro/guest/launch.sh" with { type: "text" }
import layerPy from "../../src/providers/nitro/guest/layer.py" with { type: "text" }
import { defaultNitroTransport, RESERVATION_KEY, type NitroTransport } from "../../src/providers/nitro/types.ts"
import { generateSelfSignedCa } from "../../src/providers/nitro/x509.ts"
import type { FakeNitro } from "../fake-nitro.ts"

export type CleanupFn = () => Promise<void> | void
export interface TestScope {
  readonly add: (fn: CleanupFn) => void
  readonly mkTmpDir: (prefix: string) => string
  readonly trackChild: (child: ChildProcess, graceMs?: number) => ChildProcess
  readonly trackPid: (pid: number) => void
  readonly trackServer: <T extends HttpServer | HttpsServer>(srv: T) => T
  readonly dispose: () => Promise<void>
}

export function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
  } catch {
    return false
  }
  if (process.platform === "linux") {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
      const closeIdx = stat.lastIndexOf(")")
      if (closeIdx !== -1 && stat.slice(closeIdx + 2, closeIdx + 3) === "Z") return false
    } catch {}
  }
  return true
}

export function createTestScope(): TestScope {
  const cleanups: CleanupFn[] = []
  const add = (fn: CleanupFn) => { cleanups.push(fn) }
  const mkTmpDir = (prefix: string) => {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    add(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const trackChild = (child: ChildProcess, graceMs = 3000) => {
    add(async () => {
      if (child.exitCode !== null || child.killed) return
      child.kill("SIGTERM")
      await new Promise<void>((res) => {
        const t = setTimeout(() => { try { child.kill("SIGKILL") } catch {} res() }, graceMs)
        child.once("exit", () => { clearTimeout(t); res() })
      })
    })
    return child
  }
  const trackPid = (pid: number) => {
    if (!Number.isInteger(pid) || pid <= 1) return
    add(() => {
      if (!isPidAlive(pid)) return
      try { process.kill(pid, "SIGTERM") } catch { return }
      const deadline = Date.now() + 1500
      while (Date.now() < deadline && isPidAlive(pid)) Bun.sleepSync(20)
      if (isPidAlive(pid)) { try { process.kill(pid, "SIGKILL") } catch {} }
    })
  }
  const trackServer = <T extends HttpServer | HttpsServer>(srv: T): T => {
    const sockets = new Set<Duplex>()
    srv.on("connection", (s) => { sockets.add(s); s.once("close", () => sockets.delete(s)) })
    add(() => new Promise<void>((res) => {
      for (const s of sockets) { try { s.destroy() } catch {} }
      ;(srv as { closeAllConnections?: () => void }).closeAllConnections?.()
      const t = setTimeout(res, 500)
      srv.close(() => { clearTimeout(t); res() })
    }))
    return srv
  }
  const dispose = async () => { while (cleanups.length > 0) { try { await cleanups.pop()!() } catch {} } }
  return { add, mkTmpDir, trackChild, trackPid, trackServer, dispose }
}

export async function waitUntil(pred: () => boolean | Promise<boolean>, timeoutMs = 4000, stepMs = 20): Promise<void> {
  for (const deadline = Date.now() + timeoutMs; Date.now() < deadline; ) {
    if (await pred()) return
    await Bun.sleep(stepMs)
  }
  throw new Error(`timeout waiting for predicate (${timeoutMs}ms)`)
}

export async function stopProc(child: ChildProcess): Promise<number | null> {
  if (child.exitCode !== null) return child.exitCode
  const exitP = new Promise<number | null>((r) => child.once("exit", (c) => r(c)))
  child.kill("SIGTERM")
  return await exitP
}

export type KubeObject = Record<string, any>

export const STANDBY_CFG_HASH = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)

export const imageHash16 = (image: string): string => createHash("sha256").update(image).digest("hex").slice(0, 16)

export const mkNode = (
  name: string,
  opts: {
    readonly cpu?: string
    readonly memory?: string
    readonly pods?: string
    readonly arch?: string
    readonly zone?: string
    readonly ready?: boolean
    readonly unschedulable?: boolean
    readonly deletionTimestamp?: string
    readonly taints?: ReadonlyArray<{ readonly key: string; readonly effect: string; readonly value?: string }>
    readonly images?: ReadonlyArray<string>
    readonly internalIp?: string
    readonly labels?: Readonly<Record<string, string>>
    readonly resourceVersion?: string
  } = {},
): KubeObject => ({
  kind: "Node",
  metadata: {
    name,
    ...(opts.resourceVersion ? { resourceVersion: opts.resourceVersion } : {}),
    ...(opts.deletionTimestamp ? { deletionTimestamp: opts.deletionTimestamp } : {}),
    labels: {
      "kubernetes.io/arch": opts.arch ?? "arm64",
      ...(opts.zone ? { "topology.kubernetes.io/zone": opts.zone } : {}),
      ...(opts.labels ?? {}),
    },
  },
  spec: {
    ...(opts.unschedulable !== undefined ? { unschedulable: opts.unschedulable } : {}),
    ...(opts.taints ? { taints: [...opts.taints] } : {}),
  },
  status: {
    conditions: [{ type: "Ready", status: opts.ready === false ? "False" : "True" }],
    allocatable: {
      cpu: opts.cpu ?? "16",
      memory: opts.memory ?? "64Gi",
      pods: opts.pods ?? "110",
    },
    ...(opts.images ? { images: opts.images.map((img) => ({ names: [img] })) } : {}),
    ...(opts.internalIp ? { addresses: [{ type: "InternalIP", address: opts.internalIp }] } : {}),
  },
})

export const mkPod = (
  name: string,
  opts: {
    readonly namespace?: string
    readonly phase?: string
    readonly nodeName?: string
    readonly cpu?: string
    readonly memory?: string
    readonly initCpu?: string
    readonly initMemory?: string
    readonly image?: string
    readonly labels?: Readonly<Record<string, string>>
    readonly annotations?: Readonly<Record<string, string>>
    readonly priorityClassName?: string
    readonly uid?: string
    readonly resourceVersion?: string
    readonly deletionTimestamp?: string
    readonly creationTimestamp?: string
    readonly ready?: boolean
    readonly podIP?: string
    readonly activeDeadlineSeconds?: number
  } = {},
): KubeObject => ({
  kind: "Pod",
  metadata: {
    name,
    namespace: opts.namespace ?? "sbx",
    ...(opts.uid ? { uid: opts.uid } : {}),
    ...(opts.resourceVersion ? { resourceVersion: opts.resourceVersion } : {}),
    ...(opts.deletionTimestamp ? { deletionTimestamp: opts.deletionTimestamp } : {}),
    ...(opts.creationTimestamp ? { creationTimestamp: opts.creationTimestamp } : {}),
    ...(opts.labels ? { labels: { ...opts.labels } } : {}),
    ...(opts.annotations ? { annotations: { ...opts.annotations } } : {}),
  },
  spec: {
    ...(opts.nodeName ? { nodeName: opts.nodeName } : {}),
    ...(opts.priorityClassName ? { priorityClassName: opts.priorityClassName } : {}),
    ...(opts.activeDeadlineSeconds !== undefined ? { activeDeadlineSeconds: opts.activeDeadlineSeconds } : {}),
    ...(opts.initCpu || opts.initMemory
      ? {
          initContainers: [
            {
              name: "init",
              image: opts.image ?? "init-img",
              resources: {
                requests: {
                  ...(opts.initCpu ? { cpu: opts.initCpu } : {}),
                  ...(opts.initMemory ? { memory: opts.initMemory } : {}),
                },
              },
            },
          ],
        }
      : {}),
    containers: [
      {
        name: "sandbox",
        image: opts.image ?? "img:1",
        resources: {
          requests: {
            cpu: opts.cpu ?? "2",
            memory: opts.memory ?? "4096Mi",
          },
        },
      },
    ],
  },
  status: {
    phase: opts.phase ?? "Running",
    ...(opts.podIP !== undefined ? { podIP: opts.podIP } : {}),
    ...(opts.ready
      ? { containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] }
      : {}),
  },
})

export const mkStandbyPod = (
  name: string,
  opts: {
    readonly app?: string
    readonly role?: string
    readonly image?: string
    readonly imageHash?: string
    readonly arch?: string
    readonly cpu?: string | number
    readonly memoryMiB?: string | number
    readonly diskGiB?: string | number
    readonly standbyCfgHash?: string
    readonly expires?: string
    readonly key?: string
    readonly nodeName?: string
    readonly phase?: string
    readonly ready?: boolean
    readonly resourceVersion?: string
    readonly uid?: string
    readonly creationTimestamp?: string
    readonly startTime?: string
    readonly activeDeadlineSeconds?: number
    readonly annotations?: Readonly<Record<string, string>>
    readonly podIP?: string
  } = {},
): KubeObject => {
  const image = opts.image ?? "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-base"
  const ready = opts.ready ?? opts.phase !== "Pending"
  return {
    kind: "Pod",
    metadata: {
      name,
      namespace: "sbx",
      ...(opts.uid ? { uid: opts.uid } : {}),
      resourceVersion: opts.resourceVersion ?? "100",
      creationTimestamp: opts.creationTimestamp ?? "2026-01-01T00:00:00.000Z",
      labels: {
        "sbxctl.dev/app": opts.app ?? "sbx",
        "sbxctl.dev/role": opts.role ?? "standby",
        "sbxctl.dev/image-hash": opts.imageHash ?? imageHash16(image),
        "sbxctl.dev/arch": opts.arch ?? "arm64",
        "sbxctl.dev/cpu": String(opts.cpu ?? 2),
        "sbxctl.dev/mem": String(opts.memoryMiB ?? 4096),
        "sbxctl.dev/disk-gib": String(opts.diskGiB ?? 30),
        "sbxctl.dev/standby-cfg": opts.standbyCfgHash ?? STANDBY_CFG_HASH,
        ...(opts.key ? { [RESERVATION_KEY]: opts.key } : {}),
      },
      annotations: {
        ...(opts.expires ? { "sbxctl.dev/expires": opts.expires } : {}),
        ...(opts.annotations ?? {}),
      },
    },
    spec: {
      ...(opts.nodeName ? { nodeName: opts.nodeName } : {}),
      ...(opts.activeDeadlineSeconds !== undefined ? { activeDeadlineSeconds: opts.activeDeadlineSeconds } : {}),
      containers: [
        {
          name: "sandbox",
          image,
          resources: { requests: { cpu: String(opts.cpu ?? 2), memory: `${opts.memoryMiB ?? 4096}Mi` } },
        },
      ],
    },
    status: {
      phase: opts.phase ?? "Running",
      ...(opts.startTime ? { startTime: opts.startTime } : {}),
      ...(ready ? { podIP: opts.podIP ?? "10.77.1.10", containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] } : {}),
    },
  }
}

export const mkHoldPod = (
  name: string,
  opts: {
    readonly app?: string
    readonly arch?: string
    readonly cpu?: string | number
    readonly memoryMiB?: string | number
    readonly reqCpu?: string
    readonly reqMemory?: string
    readonly key?: string
    readonly priorityClassName?: string
    readonly expires?: string
    readonly nodeName?: string
    readonly phase?: string
    readonly resourceVersion?: string
    readonly creationTimestamp?: string
    readonly annotations?: Readonly<Record<string, string>>
  } = {},
): KubeObject => ({
  kind: "Pod",
  metadata: {
    name,
    namespace: "sbx",
    resourceVersion: opts.resourceVersion ?? "100",
    creationTimestamp: opts.creationTimestamp ?? "2026-01-01T00:00:00.000Z",
    labels: {
      "sbxctl.dev/app": opts.app ?? "sbx",
      "sbxctl.dev/role": "reservation",
      "sbxctl.dev/arch": opts.arch ?? "arm64",
      ...(opts.cpu !== undefined ? { "sbxctl.dev/cpu": String(opts.cpu) } : {}),
      ...(opts.memoryMiB !== undefined ? { "sbxctl.dev/mem": String(opts.memoryMiB) } : {}),
      ...(opts.key ? { [RESERVATION_KEY]: opts.key } : {}),
    },
    ...(opts.expires || opts.annotations
      ? {
          annotations: {
            ...(opts.expires ? { "sbxctl.dev/expires": opts.expires } : {}),
            ...(opts.annotations ?? {}),
          },
        }
      : {}),
  },
  spec: {
    nodeSelector: { "kubernetes.io/arch": opts.arch ?? "arm64" },
    ...(opts.nodeName ? { nodeName: opts.nodeName } : {}),
    ...(opts.priorityClassName ? { priorityClassName: opts.priorityClassName } : {}),
    containers: [
      {
        name: "hold",
        image: "img:1",
        resources: {
          requests: {
            cpu: opts.reqCpu ?? "2500m",
            memory: opts.reqMemory ?? "5120Mi",
          },
        },
      },
    ],
  },
  status: {
    phase: opts.phase ?? "Running",
    ...(opts.phase !== "Pending" ? { containerStatuses: [{ name: "hold", ready: true, state: { running: {} } }] } : {}),
  },
})

const getAtPath = (root: any, pointer: string): { parent: any; key: string; value: unknown } | null => {
  const parts = pointer.split("/").slice(1).map((p) => p.replaceAll("~1", "/").replaceAll("~0", "~"))
  if (!parts.length) return null
  let cur = root
  for (let i = 0; i < parts.length - 1; i++) {
    if (cur == null || typeof cur !== "object") return null
    cur = cur[parts[i]!]
  }
  if (cur == null || typeof cur !== "object") return null
  const key = parts[parts.length - 1]!
  return { parent: cur, key, value: cur[key] }
}

const applyJsonPatch = (
  obj: KubeObject,
  ops: ReadonlyArray<{ readonly op: string; readonly path: string; readonly value?: unknown }>,
): { readonly ok: true; readonly next: KubeObject } | { readonly ok: false; readonly status: number; readonly reason: string; readonly message: string } => {
  const next = structuredClone(obj)
  for (const op of ops) {
    const loc = getAtPath(next, op.path)
    if (!loc) return { ok: false, status: 422, reason: "Invalid", message: `invalid json patch path ${op.path}` }
    if (op.op === "test") {
      if (JSON.stringify(loc.value) !== JSON.stringify(op.value)) {
        const isRv = op.path === "/metadata/resourceVersion"
        return {
          ok: false,
          status: isRv ? 409 : 422,
          reason: isRv ? "Conflict" : "Invalid",
          message: `json patch test failed at ${op.path}`,
        }
      }
    } else if (op.op === "replace" || op.op === "add") {
      loc.parent[loc.key] = op.value
    } else if (op.op === "remove") {
      delete loc.parent[loc.key]
    }
  }
  return { ok: true, next }
}

const matchesSelector = (obj: KubeObject, labelSelector: string | null, fieldSelector: string | null): boolean => {
  if (labelSelector) {
    const labels = (obj.metadata?.labels ?? {}) as Record<string, string>
    for (const part of labelSelector.split(",").map((s) => s.trim()).filter(Boolean)) {
      const eq = part.indexOf("=")
      if (eq < 0) continue
      const k = part.slice(0, eq)
      const v = part.slice(eq + 1)
      if (labels[k] !== v) return false
    }
  }
  if (fieldSelector) {
    for (const part of fieldSelector.split(",").map((s) => s.trim()).filter(Boolean)) {
      const m = /^metadata\.name=(.+)$/.exec(part)
      if (m && obj.metadata?.name !== m[1]) return false
    }
  }
  return true
}

export interface FakeK8sServerOptions {
  readonly namespace?: string
  readonly initialNodes?: ReadonlyArray<KubeObject>
  readonly initialPods?: ReadonlyArray<KubeObject>
  readonly nodesForbidden?: boolean
  readonly newPodPhase?: "Running" | "Pending"
  readonly newPodNodeName?: string
  readonly validateToken?: (token: string, req: Request) => boolean
  readonly onWatch?: (kind: "node" | "pod", url: URL, attempt: number, req: Request) => Response | null | Promise<Response | null>
  readonly onPatchPod?: (name: string, ops: any[], current: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onPostPod?: (obj: KubeObject) => Response | null | Promise<Response | null>
  readonly onDeletePod?: (name: string, current: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onExec?: (pod: string, container: string, command: ReadonlyArray<string>, stdin: string) => { code: number; stdout?: string; stderr?: string }
  readonly onPortForwardData?: (ws: any, chunk: Uint8Array, port: number) => void
  readonly onPortForwardOpen?: (ws: any, pod: string, port: number) => void
}

let cachedLocalTls: { cert: string; key: string; ca: string } | null = null
export function getLocalhostTlsPair(): { cert: string; key: string; ca: string } {
  if (cachedLocalTls) return cachedLocalTls
  const dir = mkdtempSync(join(tmpdir(), "sbx-fake-k8s-"))
  try {
    const ca = generateSelfSignedCa("fake-k8s-ca")
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    const run = (args: string[], input?: string) => {
      const r = spawnSync("openssl", args, { input, encoding: "utf8" })
      if (r.status !== 0) throw new Error(`openssl failed: ${r.stderr}`)
      return r.stdout
    }
    const csr = run(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "srv.key"), "-subj", "/CN=127.0.0.1"])
    const cert = run(["x509", "-req", "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], csr)
    cachedLocalTls = { cert, key: readFileSync(join(dir, "srv.key"), "utf8"), ca: ca.caCert }
    return cachedLocalTls
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

export const createFakeK8sServer = (opts: FakeK8sServerOptions = {}) => {
  const ns = opts.namespace ?? "sbx"
  const dir = mkdtempSync(join(tmpdir(), "sbx-fake-k8s-"))
  const ca = generateSelfSignedCa("fake-k8s-ca")
  const reqRes = spawnSync("openssl", [
    "req",
    "-new",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    join(dir, "srv.key"),
    "-subj",
    "/CN=127.0.0.1",
  ], { encoding: "utf8" })
  if (reqRes.status !== 0) {
    rmSync(dir, { recursive: true, force: true })
    throw new Error(`openssl req failed: ${reqRes.stderr}`)
  }
  writeFileSync(join(dir, "ca.crt"), ca.caCert)
  writeFileSync(join(dir, "ca.key"), ca.caKey)
  writeFileSync(join(dir, "srv.csr"), reqRes.stdout)
  writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1,DNS:localhost\n")
  const signRes = spawnSync(
    "openssl",
    ["x509", "-req", "-in", join(dir, "srv.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")],
    { encoding: "utf8" },
  )
  if (signRes.status !== 0) {
    rmSync(dir, { recursive: true, force: true })
    throw new Error(`openssl x509 sign failed: ${signRes.stderr}`)
  }
  const tlsKey = readFileSync(join(dir, "srv.key"), "utf8")
  const tlsCert = signRes.stdout

  const nodes = new Map<string, KubeObject>()
  const pods = new Map<string, KubeObject>()
  const others = new Map<string, KubeObject>()
  let rv = 100
  let seq = 1
  for (const n of opts.initialNodes ?? []) if (n.metadata?.name) nodes.set(String(n.metadata.name), structuredClone(n))
  for (const p of opts.initialPods ?? []) if (p.metadata?.name) pods.set(String(p.metadata.name), structuredClone(p))

  const counts = {
    listNodes: 0,
    listPods: 0,
    watchNodes: 0,
    watchPods: 0,
    getPod: 0,
    postPod: 0,
    patchPod: 0,
    deletePod: 0,
    portForward: 0,
    exec: 0,
  }
  const requests: Array<{ method: string; path: string; query: string; auth?: string }> = []

  type Watcher = {
    readonly kind: "node" | "pod"
    readonly labelSelector: string | null
    readonly fieldSelector: string | null
    readonly controller: ReadableStreamDefaultController<Uint8Array>
  }
  const watchers = new Set<Watcher>()
  const podEventLog: Array<{ readonly rv: number; readonly type: "ADDED" | "MODIFIED" | "DELETED"; readonly object: KubeObject }> = []
  const enc = new TextEncoder()

  const emitWatchEvent = (kind: "node" | "pod", type: "ADDED" | "MODIFIED" | "DELETED" | "BOOKMARK", object: KubeObject) => {
    if (kind === "pod" && type !== "BOOKMARK") {
      podEventLog.push({ rv: Number(object.metadata?.resourceVersion ?? rv) || rv, type, object: structuredClone(object) })
      if (podEventLog.length > 500) podEventLog.shift()
    }
    const line = enc.encode(`${JSON.stringify({ type, object })}\n`)
    for (const w of [...watchers]) {
      if (w.kind !== kind) continue
      if (type !== "BOOKMARK" && !matchesSelector(object, w.labelSelector, w.fieldSelector)) continue
      try {
        w.controller.enqueue(line)
      } catch {
        watchers.delete(w)
      }
    }
  }

  let nodesForbidden = Boolean(opts.nodesForbidden)

  type WsData =
    | { readonly mode: "pf"; readonly pod: string; readonly port: number; readonly onOpen?: FakeK8sServerOptions["onPortForwardOpen"] }
    | { readonly mode: "exec"; readonly pod: string; readonly container: string; readonly commands: string[]; stdin: string }

  const server = Bun.serve<WsData>({
    hostname: "127.0.0.1",
    port: 0,
    idleTimeout: 120,
    tls: { cert: tlsCert, key: tlsKey },
    async fetch(req, srv) {
      const url = new URL(req.url)
      const auth = req.headers.get("authorization") ?? undefined
      requests.push({ method: req.method, path: url.pathname, query: url.search, ...(auth ? { auth } : {}) })

      if (opts.validateToken) {
        const token = auth?.startsWith("Bearer ") ? auth.slice(7) : ""
        if (!opts.validateToken(token, req)) {
          return Response.json({ status: "Failure", reason: "Unauthorized", code: 401, message: "Unauthorized" }, { status: 401 })
        }
      }

      const parts = url.pathname.split("/").filter(Boolean)
      // /api/v1/namespaces/:ns/pods/:name/(portforward|exec)
      if (parts[0] === "api" && parts[1] === "v1" && parts[2] === "namespaces" && parts[4] === "pods" && (parts[6] === "portforward" || parts[6] === "exec")) {
        const pod = decodeURIComponent(parts[5]!)
        if (parts[6] === "portforward") {
          counts.portForward++
          const port = Number(url.searchParams.get("ports") ?? "8080")
          const upgraded = srv.upgrade(req, {
            headers: { "sec-websocket-protocol": "v4.channel.k8s.io" },
            data: { mode: "pf", pod, port, ...(opts.onPortForwardOpen ? { onOpen: opts.onPortForwardOpen } : {}) },
          })
          return upgraded ? undefined : new Response("upgrade failed", { status: 500 })
        }
        counts.exec++
        const container = url.searchParams.get("container") ?? "sandbox"
        const commands = url.searchParams.getAll("command")
        const upgraded = srv.upgrade(req, {
          headers: { "sec-websocket-protocol": "v5.channel.k8s.io" },
          data: { mode: "exec", pod, container, commands, stdin: "" },
        })
        return upgraded ? undefined : new Response("upgrade failed", { status: 500 })
      }

      // /api/v1/nodes
      if (url.pathname === "/api/v1/nodes") {
        if (nodesForbidden) {
          return Response.json({ status: "Failure", reason: "Forbidden", code: 403, message: 'nodes is forbidden' }, { status: 403 })
        }
        if (url.searchParams.get("watch") === "true") {
          const attempt = ++counts.watchNodes
          if (opts.onWatch) {
            const custom = await opts.onWatch("node", url, attempt, req)
            if (custom) return custom
          }
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              const watcher: Watcher = { kind: "node", labelSelector: url.searchParams.get("labelSelector"), fieldSelector: url.searchParams.get("fieldSelector"), controller }
              watchers.add(watcher)
              if (!url.searchParams.get("resourceVersion")) {
                for (const n of nodes.values()) {
                  if (matchesSelector(n, watcher.labelSelector, watcher.fieldSelector)) {
                    controller.enqueue(enc.encode(`${JSON.stringify({ type: "ADDED", object: n })}\n`))
                  }
                }
              }
              req.signal.addEventListener("abort", () => watchers.delete(watcher), { once: true })
            },
          })
          return new Response(stream, { status: 200 })
        }
        counts.listNodes++
        return Response.json({ kind: "NodeList", metadata: { resourceVersion: String(rv) }, items: [...nodes.values()] })
      }

      // Namespaced or /apis/networking.k8s.io/v1/namespaces/:ns/:plural
      const isCoreNs = parts[0] === "api" && parts[1] === "v1" && parts[2] === "namespaces"
      const isNetNs = parts[0] === "apis" && parts[2] === "v1" && parts[3] === "namespaces"
      if (!isCoreNs && !isNetNs) return Response.json({ status: "Failure", reason: "NotFound" }, { status: 404 })
      const reqNs = parts[isCoreNs ? 3 : 4] ?? ns
      const plural = parts[isCoreNs ? 4 : 5] ?? ""
      const name = parts[isCoreNs ? 5 : 6]

      if (plural === "pods" && req.method === "GET" && url.searchParams.get("watch") === "true") {
        const attempt = ++counts.watchPods
        if (opts.onWatch) {
          const custom = await opts.onWatch("pod", url, attempt, req)
          if (custom) return custom
        }
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const watcher: Watcher = {
              kind: "pod",
              labelSelector: url.searchParams.get("labelSelector"),
              fieldSelector: url.searchParams.get("fieldSelector"),
              controller,
            }
            watchers.add(watcher)
            const sinceRvRaw = url.searchParams.get("resourceVersion")
            if (!sinceRvRaw) {
              for (const p of pods.values()) {
                if (matchesSelector(p, watcher.labelSelector, watcher.fieldSelector)) {
                  controller.enqueue(enc.encode(`${JSON.stringify({ type: "ADDED", object: p })}\n`))
                }
              }
            } else {
              const sinceRv = Number(sinceRvRaw)
              if (Number.isFinite(sinceRv)) {
                for (const ev of podEventLog) {
                  if (ev.rv > sinceRv && matchesSelector(ev.object, watcher.labelSelector, watcher.fieldSelector)) {
                    controller.enqueue(enc.encode(`${JSON.stringify({ type: ev.type, object: ev.object })}\n`))
                  }
                }
              }
            }
            req.signal.addEventListener("abort", () => watchers.delete(watcher), { once: true })
          },
        })
        return new Response(stream, { status: 200 })
      }

      if (plural === "pods") {
        if (req.method === "GET" && !name) {
          counts.listPods++
          const ls = url.searchParams.get("labelSelector")
          const fs = url.searchParams.get("fieldSelector")
          const items = [...pods.values()].filter((p) => matchesSelector(p, ls, fs))
          return Response.json({ kind: "PodList", metadata: { resourceVersion: String(rv) }, items })
        }
        if (req.method === "GET" && name) {
          counts.getPod++
          const found = pods.get(name)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
        }
        if (req.method === "POST") {
          counts.postPod++
          const obj = JSON.parse(await req.text()) as KubeObject
          if (opts.onPostPod) {
            const custom = await opts.onPostPod(obj)
            if (custom) return custom
          }
          const podName = String(obj.metadata?.name ?? "")
          if (pods.has(podName)) return Response.json({ status: "Failure", reason: "AlreadyExists", code: 409 }, { status: 409 })
          obj.metadata ??= {}
          obj.metadata.namespace ??= reqNs
          obj.metadata.resourceVersion = String(++rv)
          obj.metadata.creationTimestamp ??= new Date().toISOString()
          const phase = opts.newPodPhase ?? obj.status?.phase ?? "Running"
          obj.spec ??= {}
          if (!obj.spec.nodeName && phase === "Running") {
            const affinityNodes: string[] | undefined =
              obj.spec?.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]?.preference?.matchExpressions?.[0]?.values ??
              obj.spec?.affinity?.nodeAffinity?.requiredDuringSchedulingIgnoredDuringExecution?.nodeSelectorTerms?.[0]?.matchExpressions?.[0]?.values
            obj.spec.nodeName = opts.newPodNodeName ?? affinityNodes?.[0] ?? [...nodes.keys()][0] ?? "node-1"
          }
          obj.status = {
            phase,
            ...(phase === "Running"
              ? { podIP: `10.77.2.${++seq}`, containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] }
              : {}),
          }
          pods.set(podName, obj)
          emitWatchEvent("pod", "ADDED", obj)
          return Response.json(obj, { status: 201 })
        }
        if (req.method === "PATCH" && name) {
          counts.patchPod++
          const cur = pods.get(name)
          const raw = await req.text()
          const ct = req.headers.get("content-type") ?? ""
          if (ct.includes("json-patch+json")) {
            const ops = JSON.parse(raw) as any[]
            if (opts.onPatchPod) {
              const custom = await opts.onPatchPod(name, ops, cur)
              if (custom) return custom
            }
            if (!cur) return Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
            const applied = applyJsonPatch(cur, ops)
            if (!applied.ok) {
              return Response.json({ status: "Failure", reason: applied.reason, message: applied.message, code: applied.status }, { status: applied.status })
            }
            applied.next.metadata.resourceVersion = String(++rv)
            pods.set(name, applied.next)
            emitWatchEvent("pod", "MODIFIED", applied.next)
            return Response.json(applied.next)
          }
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
          const patch = JSON.parse(raw) as KubeObject
          if (patch.metadata?.annotations) cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...patch.metadata.annotations }
          if (patch.metadata?.labels) cur.metadata.labels = { ...(cur.metadata.labels ?? {}), ...patch.metadata.labels }
          cur.metadata.resourceVersion = String(++rv)
          pods.set(name, cur)
          emitWatchEvent("pod", "MODIFIED", cur)
          return Response.json(cur)
        }
        if (req.method === "DELETE") {
          if (!name) {
            const beforeRv = rv
            const ls = url.searchParams.get("labelSelector")
            const deleted: KubeObject[] = []
            for (const [k, p] of [...pods.entries()]) {
              if (matchesSelector(p, ls, null)) {
                pods.delete(k)
                const delObj = { ...p, metadata: { ...p.metadata, resourceVersion: String(++rv) } }
                deleted.push(p)
                emitWatchEvent("pod", "DELETED", delObj)
              }
            }
            counts.deletePod += deleted.length
            return Response.json({ kind: "PodList", metadata: { resourceVersion: String(beforeRv) }, items: deleted })
          }
          counts.deletePod++
          const cur = pods.get(name)
          if (opts.onDeletePod) {
            const custom = await opts.onDeletePod(name, cur)
            if (custom) return custom
          }
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
          pods.delete(name)
          emitWatchEvent("pod", "DELETED", { ...cur, metadata: { ...cur.metadata, resourceVersion: String(++rv) } })
          return Response.json({ kind: "Status", status: "Success", metadata: { resourceVersion: String(rv) } })
        }
      }

      // Generic Services / Secrets / ConfigMaps / NetworkPolicies
      const k = `${plural}/${reqNs}/${name ?? ""}`
      if (req.method === "GET" && name) {
        const found = others.get(k)
        return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
      }
      if (req.method === "GET" && !name) {
        const ls = url.searchParams.get("labelSelector")
        const prefix = `${plural}/${reqNs}/`
        const items = [...others.entries()].filter(([ok, v]) => ok.startsWith(prefix) && matchesSelector(v, ls, null)).map(([, v]) => v)
        return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
      }
      if (req.method === "POST") {
        const obj = JSON.parse(await req.text()) as KubeObject
        const okKey = `${plural}/${reqNs}/${obj.metadata?.name}`
        if (others.has(okKey)) return Response.json({ status: "Failure", reason: "AlreadyExists", code: 409 }, { status: 409 })
        obj.metadata.resourceVersion = String(++rv)
        if (plural === "services") obj.spec.clusterIP = `172.20.3.${++seq}`
        others.set(okKey, obj)
        return Response.json(obj, { status: 201 })
      }
      if (req.method === "PATCH" && name) {
        let obj: KubeObject
        try {
          obj = JSON.parse(await req.text()) as KubeObject
        } catch {
          obj = others.get(k) ?? { metadata: { name, namespace: reqNs } }
        }
        obj.metadata ??= { name, namespace: reqNs }
        obj.metadata.resourceVersion = String(++rv)
        if (plural === "services") obj.spec = { ...(others.get(k)?.spec ?? {}), ...(obj.spec ?? {}), clusterIP: others.get(k)?.spec?.clusterIP ?? `172.20.3.${++seq}` }
        others.set(k, obj)
        return Response.json(obj)
      }
      if (req.method === "DELETE") {
        if (!name) {
          const ls = url.searchParams.get("labelSelector")
          const prefix = `${plural}/${reqNs}/`
          const deleted: KubeObject[] = []
          for (const [okKey, v] of [...others.entries()]) {
            if (okKey.startsWith(prefix) && matchesSelector(v, ls, null)) {
              others.delete(okKey)
              deleted.push(v)
            }
          }
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items: deleted })
        }
        others.delete(k)
        return Response.json({ kind: "Status", status: "Success" })
      }
      return Response.json({ kind: "List", items: [] })
    },
    websocket: {
      open(ws) {
        if (ws.data.mode === "pf") {
          const port = ws.data.port
          const lo = port & 0xff
          const hi = (port >> 8) & 0xff
          ws.send(new Uint8Array([0, lo, hi]))
          ws.send(new Uint8Array([1, lo, hi]))
          ws.data.onOpen?.(ws, ws.data.pod, port)
        }
      },
      message(ws, message) {
        const raw = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message)
        if (raw.length < 1) return
        const ch = raw[0]!
        const body = raw.subarray(1)
        if (ws.data.mode === "pf") {
          if (ch === 0) {
            if (opts.onPortForwardData) opts.onPortForwardData(ws, body, ws.data.port)
            else ws.send(Uint8Array.from([0, ...body]))
          }
          return
        }
        if (ch === 0) {
          ws.data.stdin += body.toString("utf8")
        } else if (ch === 255 && body[0] === 0) {
          const res = opts.onExec ? opts.onExec(ws.data.pod, ws.data.container, ws.data.commands, ws.data.stdin) : { code: 0 }
          if (res.stdout) ws.send(Buffer.concat([Buffer.from([1]), Buffer.from(res.stdout, "utf8")]))
          if (res.stderr) ws.send(Buffer.concat([Buffer.from([2]), Buffer.from(res.stderr, "utf8")]))
          const status =
            res.code === 0
              ? { status: "Success" }
              : { status: "Failure", reason: "NonZeroExitCode", details: { causes: [{ reason: "ExitCode", message: String(res.code) }] } }
          ws.send(Buffer.concat([Buffer.from([3]), Buffer.from(JSON.stringify(status), "utf8")]))
          ws.close()
        }
      },
    },
  })

  return {
    server,
    port: server.port,
    url: `https://127.0.0.1:${server.port}`,
    caCert: tlsCert,
    caRootCert: ca.caCert,
    nodes,
    pods,
    others,
    counts,
    requests,
    emitWatchEvent,
    setNodesForbidden: (v: boolean) => {
      nodesForbidden = v
    },
    stop: () => {
      for (const w of [...watchers]) {
        try {
          w.controller.close()
        } catch {
          // ignore
        }
      }
      watchers.clear()
      server.stop(true)
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

export const makeK8sTransport = (
  srv: ReturnType<typeof createFakeK8sServer>,
  fake: FakeNitro,
  opts: {
    readonly eksToken?: () => string
    readonly execWs?: NitroTransport["execWs"]
    readonly portForwardWs?: NitroTransport["portForwardWs"]
    readonly onAwsFetch?: (url: string, init: any) => Promise<any> | any
  } = {},
): NitroTransport => ({
  ...fake.transport,
  sleep: async () => {},
  exec: async (cmd, args, options) => {
    if (cmd === "aws" && args[0] === "configure") {
      if (opts.eksToken) return { code: 1, stdout: "", stderr: "Unknown options: export-credentials" }
      return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAFAKE", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
    }
    if (cmd === "aws" && args[0] === "eks" && args[1] === "describe-cluster") {
      return {
        code: 0,
        stdout: JSON.stringify({
          cluster: {
            status: "ACTIVE",
            version: "1.37",
            endpoint: srv.url,
            certificateAuthority: { data: Buffer.from(srv.caRootCert).toString("base64") },
          },
        }),
        stderr: "",
      }
    }
    if (cmd === "aws" && args[0] === "eks" && args[1] === "get-token" && opts.eksToken) {
      return { code: 0, stdout: JSON.stringify({ status: { token: opts.eksToken() } }), stderr: "" }
    }
    return fake.transport.exec(cmd, args, options)
  },
  fetch: async (url, init) => {
    if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
    if (opts.onAwsFetch) {
      const custom = await opts.onAwsFetch(url, init)
      if (custom) return custom
    }
    if (url.startsWith("https://sts.")) {
      if (url.includes("Action=GetCallerIdentity") || (init?.body && String(init.body).includes("GetCallerIdentity"))) {
        return { status: 200, headers: new Headers(), text: async () => "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/tester</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>", body: null }
      }
      return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ Account: "123456789012", Arn: "arn:aws:iam::123456789012:user/tester" }), body: null }
    }
    if (url.startsWith("https://eks.") && url.includes("/clusters/")) {
      return {
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            cluster: {
              status: "ACTIVE",
              version: "1.37",
              endpoint: srv.url,
              certificateAuthority: { data: Buffer.from(srv.caRootCert).toString("base64") },
            },
          }),
        body: null,
      }
    }
    if (url.startsWith("https://s3.") && url.includes("?location")) {
      return { status: 200, headers: new Headers(), text: async () => `<LocationConstraint>us-west-2</LocationConstraint>`, body: null }
    }
    return { status: 404, headers: new Headers(), text: async () => "{}", body: null }
  },
  ...(opts.execWs !== undefined ? { execWs: opts.execWs } : { execWs: defaultNitroTransport.execWs }),
  ...(opts.portForwardWs !== undefined ? { portForwardWs: opts.portForwardWs } : { portForwardWs: defaultNitroTransport.portForwardWs }),
})
