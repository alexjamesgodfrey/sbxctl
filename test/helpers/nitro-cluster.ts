/**
 * Reusable fake Kubernetes API + WebSocket server, shared REST router, and fixture builders
 * for Nitro scheduler, reservation, Watch/informer, port-forward, and E2E cluster tests.
 */
import { spawnSync, type ChildProcess } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import type { Server as HttpServer } from "node:http"
import type { Server as HttpsServer } from "node:https"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Duplex } from "node:stream"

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
import { SBX_NFS_ABI } from "../../src/providers/nitro/nfs-image.ts"
import { NFS_ABI, RUNTIME_CFG_HASH } from "../../src/providers/nitro/pods.ts"
import type { AgentClient, AgentTunnel, SharedProxyClient } from "../../src/providers/nitro/agent-client.ts"
import { defaultNitroTransport, RESERVATION_KEY, type NitroTransport } from "../../src/providers/nitro/types.ts"
import { generateEphemeralCa } from "../../src/providers/nitro/aws.ts"
import { generateSelfSignedCa } from "../../src/providers/nitro/x509.ts"
import type { FakeNitro } from "../fake-nitro.ts"

export type KubeObject = Record<string, any>
export const STANDBY_CFG_HASH = RUNTIME_CFG_HASH
export const imageHash16 = (image: string): string => createHash("sha256").update(image).digest("hex").slice(0, 16)

const defined = <T extends Record<string, unknown>>(obj: T): Partial<T> => {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) out[k] = v
  return out as Partial<T>
}

export const KINDS: Record<string, string> = {
  pod: "pod", pods: "pod", node: "node", nodes: "node",
  pvc: "pvc", persistentvolumeclaim: "pvc", persistentvolumeclaims: "pvc",
  service: "service", services: "service", secret: "secret", secrets: "secret",
  configmap: "configmap", configmaps: "configmap",
  networkpolicy: "networkpolicy", networkpolicies: "networkpolicy",
  namespace: "namespace", namespaces: "namespace",
  "nodepools.karpenter.sh": "nodepool", nodepool: "nodepool", nodepools: "nodepool",
  runtimeclass: "runtimeclass", runtimeclasses: "runtimeclass",
  storageclass: "storageclass", storageclasses: "storageclass",
  serviceaccount: "serviceaccount", serviceaccounts: "serviceaccount",
  priorityclass: "priorityclass", priorityclasses: "priorityclass",
}
export const CLUSTER_WIDE = new Set(["node", "namespace", "runtimeclass", "storageclass", "nodepool", "priorityclass"])

export interface MkNodeOpts {
  readonly cpu?: string; readonly memory?: string; readonly pods?: string; readonly arch?: string; readonly zone?: string
  readonly ready?: boolean; readonly unschedulable?: boolean; readonly deletionTimestamp?: string; readonly resourceVersion?: string
  readonly taints?: ReadonlyArray<{ readonly key: string; readonly effect: string; readonly value?: string }>
  readonly images?: ReadonlyArray<string>; readonly internalIp?: string; readonly labels?: Readonly<Record<string, string>>
}

export const mkNode = (name: string, opts: MkNodeOpts = {}): KubeObject => ({
  kind: "Node",
  metadata: {
    name,
    ...defined({ resourceVersion: opts.resourceVersion, deletionTimestamp: opts.deletionTimestamp }),
    labels: { "kubernetes.io/arch": opts.arch ?? "arm64", ...(opts.zone ? { "topology.kubernetes.io/zone": opts.zone } : {}), ...opts.labels },
  },
  spec: defined({ unschedulable: opts.unschedulable, taints: opts.taints ? [...opts.taints] : undefined }),
  status: {
    conditions: [{ type: "Ready", status: opts.ready === false ? "False" : "True" }],
    allocatable: { cpu: opts.cpu ?? "16", memory: opts.memory ?? "64Gi", pods: opts.pods ?? "110" },
    ...(opts.images ? { images: opts.images.map((img) => ({ names: [img] })) } : {}),
    ...(opts.internalIp ? { addresses: [{ type: "InternalIP", address: opts.internalIp }] } : {}),
  },
})

export interface MkPodOpts {
  readonly namespace?: string; readonly phase?: string; readonly nodeName?: string; readonly cpu?: string; readonly memory?: string
  readonly initCpu?: string; readonly initMemory?: string; readonly image?: string
  readonly labels?: Readonly<Record<string, string>>; readonly annotations?: Readonly<Record<string, string>>
  readonly priorityClassName?: string; readonly uid?: string; readonly resourceVersion?: string
  readonly deletionTimestamp?: string; readonly creationTimestamp?: string; readonly ready?: boolean
  readonly podIP?: string; readonly activeDeadlineSeconds?: number
}

export const mkPod = (name: string, opts: MkPodOpts = {}): KubeObject => ({
  kind: "Pod",
  metadata: {
    name,
    namespace: opts.namespace ?? "sbx",
    ...defined({ uid: opts.uid, resourceVersion: opts.resourceVersion, deletionTimestamp: opts.deletionTimestamp, creationTimestamp: opts.creationTimestamp }),
    ...(opts.labels ? { labels: { ...opts.labels } } : {}),
    ...(opts.annotations ? { annotations: { ...opts.annotations } } : {}),
  },
  spec: {
    ...defined({ nodeName: opts.nodeName, priorityClassName: opts.priorityClassName, activeDeadlineSeconds: opts.activeDeadlineSeconds }),
    ...(opts.initCpu || opts.initMemory
      ? { initContainers: [{ name: "init", image: opts.image ?? "init-img", resources: { requests: defined({ cpu: opts.initCpu, memory: opts.initMemory }) } }] }
      : {}),
    containers: [{ name: "sandbox", image: opts.image ?? "img:1", resources: { requests: { cpu: opts.cpu ?? "2", memory: opts.memory ?? "4096Mi" } } }],
  },
  status: {
    phase: opts.phase ?? "Running",
    ...defined({ podIP: opts.podIP }),
    ...(opts.ready ? { containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] } : {}),
  },
})

export interface MkStandbyPodOpts {
  readonly app?: string; readonly role?: string; readonly image?: string; readonly imageHash?: string; readonly arch?: string
  readonly cpu?: string | number; readonly memoryMiB?: string | number; readonly diskGiB?: string | number
  readonly standbyCfgHash?: string; readonly expires?: string; readonly key?: string; readonly nodeName?: string
  readonly phase?: string; readonly ready?: boolean; readonly resourceVersion?: string; readonly uid?: string
  readonly creationTimestamp?: string; readonly startTime?: string; readonly activeDeadlineSeconds?: number
  readonly annotations?: Readonly<Record<string, string>>; readonly podIP?: string
}

export const mkStandbyPod = (name: string, opts: MkStandbyPodOpts = {}): KubeObject => {
  const image = opts.image ?? "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-base"
  const ready = opts.ready ?? opts.phase !== "Pending"
  const pod = mkPod(name, {
    phase: opts.phase, nodeName: opts.nodeName, cpu: String(opts.cpu ?? 2), memory: `${opts.memoryMiB ?? 4096}Mi`, image,
    uid: opts.uid, resourceVersion: opts.resourceVersion ?? "100", creationTimestamp: opts.creationTimestamp ?? "2026-01-01T00:00:00.000Z",
    activeDeadlineSeconds: opts.activeDeadlineSeconds, ready, ...(ready ? { podIP: opts.podIP ?? "10.77.1.10" } : {}),
    labels: {
      "sbxctl.dev/app": opts.app ?? "sbx", "sbxctl.dev/role": opts.role ?? "standby",
      "sbxctl.dev/image-hash": opts.imageHash ?? imageHash16(image), "sbxctl.dev/arch": opts.arch ?? "arm64",
      "sbxctl.dev/cpu": String(opts.cpu ?? 2), "sbxctl.dev/mem": String(opts.memoryMiB ?? 4096),
      "sbxctl.dev/disk-gib": String(opts.diskGiB ?? 30), "sbxctl.dev/standby-cfg": opts.standbyCfgHash ?? STANDBY_CFG_HASH,
      ...(opts.key ? { [RESERVATION_KEY]: opts.key } : {}),
    },
    annotations: { ...(opts.expires ? { "sbxctl.dev/expires": opts.expires } : {}), [NFS_ABI]: SBX_NFS_ABI, ...opts.annotations },
  })
  if (opts.startTime) pod.status.startTime = opts.startTime
  return pod
}

export interface MkHoldPodOpts {
  readonly app?: string; readonly arch?: string; readonly cpu?: string | number; readonly memoryMiB?: string | number
  readonly reqCpu?: string; readonly reqMemory?: string; readonly key?: string; readonly priorityClassName?: string
  readonly expires?: string; readonly nodeName?: string; readonly phase?: string; readonly resourceVersion?: string
  readonly creationTimestamp?: string; readonly annotations?: Readonly<Record<string, string>>
}

export const mkHoldPod = (name: string, opts: MkHoldPodOpts = {}): KubeObject => {
  const ready = opts.phase !== "Pending"
  const pod = mkPod(name, {
    phase: opts.phase, nodeName: opts.nodeName, cpu: opts.reqCpu ?? "2500m", memory: opts.reqMemory ?? "5120Mi",
    priorityClassName: opts.priorityClassName, resourceVersion: opts.resourceVersion ?? "100",
    creationTimestamp: opts.creationTimestamp ?? "2026-01-01T00:00:00.000Z", ready,
    labels: {
      "sbxctl.dev/app": opts.app ?? "sbx", "sbxctl.dev/role": "reservation", "sbxctl.dev/arch": opts.arch ?? "arm64",
      ...(opts.cpu !== undefined ? { "sbxctl.dev/cpu": String(opts.cpu) } : {}),
      ...(opts.memoryMiB !== undefined ? { "sbxctl.dev/mem": String(opts.memoryMiB) } : {}),
      ...(opts.key ? { [RESERVATION_KEY]: opts.key } : {}),
    },
    ...(opts.expires || opts.annotations ? { annotations: { ...(opts.expires ? { "sbxctl.dev/expires": opts.expires } : {}), ...opts.annotations } } : {}),
  })
  pod.spec.nodeSelector = { "kubernetes.io/arch": opts.arch ?? "arm64" }
  pod.spec.containers[0].name = "hold"
  if (ready) pod.status.containerStatuses = [{ name: "hold", ready: true, state: { running: {} } }]
  return pod
}

const getAtPath = (root: any, pointer: string): { parent: any; key: string; value: unknown } | null => {
  const parts = pointer.split("/").slice(1).map((p) => p.replaceAll("~1", "/").replaceAll("~0", "~"))
  if (!parts.length) return null
  let cur = root
  for (let i = 0; i < parts.length - 1; i++) {
    if (cur == null || typeof cur !== "object") return null
    cur = cur[parts[i]!]
  }
  const key = parts[parts.length - 1]!
  return cur != null && typeof cur === "object" ? { parent: cur, key, value: cur[key] } : null
}

export const applyJsonPatch = (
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
        return { ok: false, status: isRv ? 409 : 422, reason: isRv ? "Conflict" : "Invalid", message: `json patch test failed at ${op.path}` }
      }
    } else if (op.op === "replace" || op.op === "add") {
      loc.parent[loc.key] = op.value
    } else if (op.op === "remove") {
      delete loc.parent[loc.key]
    }
  }
  return { ok: true, next }
}

export const matchesSelector = (obj: KubeObject, labelSelector: string | null, fieldSelector: string | null): boolean => {
  if (labelSelector) {
    const labels = (obj.metadata?.labels ?? {}) as Record<string, string>
    for (const part of labelSelector.split(",").map((s) => s.trim()).filter(Boolean)) {
      const eq = part.indexOf("=")
      if (eq >= 0 && labels[part.slice(0, eq)] !== part.slice(eq + 1)) return false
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

const failJson = (reason: string, status: number, message = reason) =>
  Response.json({ status: "Failure", reason, message, code: status }, { status })

let cachedLocalTls: { cert: string; key: string; ca: string } | undefined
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

export interface K8sRestStore {
  readonly defaultNamespace: string
  readonly nodesForbidden?: () => boolean
  readonly listNodes: () => KubeObject[]
  readonly getObj: (plural: string, ns: string, name: string) => KubeObject | undefined
  readonly listObjs: (plural: string, ns: string) => KubeObject[]
  readonly putObj: (plural: string, ns: string, name: string, obj: KubeObject) => void
  readonly delObj: (plural: string, ns: string, name: string) => KubeObject | undefined
  readonly delMatching: (plural: string, ns: string, pred: (obj: KubeObject) => boolean) => KubeObject[]
  readonly nextRv: () => string
  readonly currentRv: () => string
  readonly nextIpSeq: () => number
  readonly newPodPhase: () => "Running" | "Pending"
  readonly newPodNodeName?: (obj: KubeObject) => string
  readonly makePodStatus?: (phase: string, seqNum: number) => KubeObject
  readonly makeServiceIp?: (seqNum: number) => string
  readonly handleWatch: (kind: "node" | "pod" | "other", plural: string, ns: string, url: URL) => Promise<Response> | Response
  readonly beforePost?: (kind: string, obj: KubeObject) => Response | null | Promise<Response | null>
  readonly beforeDelete?: (kind: string, name: string, cur: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onPatchPod?: (name: string, ops: any[], cur: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onPodMutated?: (type: "ADDED" | "MODIFIED" | "DELETED", obj: KubeObject) => void
  readonly count?: (op: "listNodes" | "listPods" | "getPod" | "postPod" | "patchPod" | "deletePod", delta?: number) => void
}

export async function handleK8sRest(
  store: K8sRestStore,
  method: string,
  url: URL,
  readBody: () => Promise<string> | string,
  getHeader: (name: string) => string | null | undefined,
): Promise<Response> {
  const parts = url.pathname.split("/").filter(Boolean)
  if (url.pathname === "/api/v1/nodes") {
    if (store.nodesForbidden?.()) return failJson("Forbidden", 403, "nodes is forbidden")
    if (url.searchParams.get("watch") === "true") return store.handleWatch("node", "nodes", "", url)
    store.count?.("listNodes")
    return Response.json({ kind: "NodeList", metadata: { resourceVersion: store.currentRv() }, items: store.listNodes() })
  }

  const isCoreNs = parts[0] === "api" && parts[1] === "v1" && parts[2] === "namespaces" && parts.length >= 5
  const isCoreRoot = parts[0] === "api" && parts[1] === "v1" && !isCoreNs
  const isGroupNs = parts[0] === "apis" && parts[3] === "namespaces"
  const isGroupRoot = parts[0] === "apis" && !isGroupNs
  if (isCoreRoot && parts[2] === "namespaces" && parts.length === 4 && method === "GET") {
    const nsObj = store.getObj("namespaces", "", parts[3]!)
    return nsObj ? Response.json(nsObj) : failJson("NotFound", 404)
  }
  if (!isCoreNs && !isCoreRoot && !isGroupNs && !isGroupRoot) return failJson("NotFound", 404)

  const reqNs = isCoreNs ? parts[3]! : isGroupNs ? parts[4]! : ""
  const plural = (isCoreNs ? parts[4] : isGroupNs ? parts[5] : isCoreRoot ? parts[2] : parts[3]) ?? ""
  const name = isCoreNs ? parts[5] : isGroupNs ? parts[6] : isCoreRoot ? parts[3] : parts[4]
  const kind = KINDS[plural.toLowerCase()] ?? plural.toLowerCase()
  const effNs = CLUSTER_WIDE.has(kind) ? "" : (reqNs || store.defaultNamespace)
  const ls = url.searchParams.get("labelSelector")
  const fs = url.searchParams.get("fieldSelector")

  if (method === "GET" && url.searchParams.get("watch") === "true") {
    return store.handleWatch(kind === "pod" ? "pod" : "other", plural, effNs, url)
  }
  if (method === "GET" && !name) {
    if (kind === "pod") store.count?.("listPods")
    return Response.json({
      kind: kind === "pod" ? "PodList" : "List",
      metadata: { resourceVersion: store.currentRv() },
      items: store.listObjs(plural, effNs).filter((o) => matchesSelector(o, ls, fs)),
    })
  }
  if (method === "GET" && name) {
    if (kind === "pod") store.count?.("getPod")
    const found = store.getObj(plural, effNs, name)
    return found ? Response.json(found) : failJson("NotFound", 404)
  }
  if (method === "POST") {
    const obj = JSON.parse(await readBody()) as KubeObject
    if (kind === "pod") store.count?.("postPod")
    const custom = await store.beforePost?.(kind, obj)
    if (custom) return custom
    const objName = String(obj.metadata?.name ?? "")
    if (store.getObj(plural, effNs, objName)) return failJson("AlreadyExists", 409)
    obj.metadata = { ...(effNs ? { namespace: effNs } : {}), creationTimestamp: new Date().toISOString(), ...obj.metadata, resourceVersion: store.nextRv() }
    if (kind === "pod") {
      const phase = store.newPodPhase() ?? obj.status?.phase ?? "Running"
      obj.spec ??= {}
      if (!obj.spec.nodeName && phase === "Running" && store.newPodNodeName) obj.spec.nodeName = store.newPodNodeName(obj)
      const seqNum = store.nextIpSeq()
      obj.status = store.makePodStatus?.(phase, seqNum) ?? {
        phase,
        ...(phase === "Running" ? { podIP: `10.77.2.${seqNum}`, containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] } : {}),
      }
      store.putObj(plural, effNs, objName, obj)
      store.onPodMutated?.("ADDED", obj)
    } else {
      if (kind === "service") obj.spec = { ...(obj.spec ?? {}), clusterIP: store.makeServiceIp?.(store.nextIpSeq()) ?? `172.20.3.${store.nextIpSeq()}` }
      store.putObj(plural, effNs, objName, obj)
    }
    return Response.json(obj, { status: 201 })
  }
  if (method === "PUT" && name) {
    const obj = JSON.parse(await readBody()) as KubeObject
    obj.metadata = { name, ...(effNs ? { namespace: effNs } : {}), ...obj.metadata, resourceVersion: store.nextRv() }
    if (kind === "service") obj.spec = { ...(obj.spec ?? {}), clusterIP: store.getObj(plural, effNs, name)?.spec?.clusterIP ?? (store.makeServiceIp?.(store.nextIpSeq()) ?? `172.20.3.${store.nextIpSeq()}`) }
    store.putObj(plural, effNs, name, obj)
    return Response.json(obj)
  }
  if (method === "PATCH" && name) {
    if (kind === "pod") store.count?.("patchPod")
    const cur = store.getObj(plural, effNs, name)
    const raw = await readBody()
    if ((getHeader("content-type") ?? "").includes("json-patch+json")) {
      const ops = JSON.parse(raw) as any[]
      if (kind === "pod") {
        const custom = await store.onPatchPod?.(name, ops, cur)
        if (custom) return custom
      }
      if (!cur) return failJson("NotFound", 404)
      const applied = applyJsonPatch(cur, ops)
      if (!applied.ok) return failJson(applied.reason, applied.status, applied.message)
      applied.next.metadata.resourceVersion = store.nextRv()
      store.putObj(plural, effNs, name, applied.next)
      if (kind === "pod") store.onPodMutated?.("MODIFIED", applied.next)
      return Response.json(applied.next)
    }
    let patch: KubeObject
    try { patch = JSON.parse(raw) as KubeObject } catch { patch = cur ?? { metadata: { name, ...(effNs ? { namespace: effNs } : {}) } } }
    if (kind === "pod" && !cur) return failJson("NotFound", 404)
    const target = cur ? structuredClone(cur) : { metadata: { name, ...(effNs ? { namespace: effNs } : {}) } }
    if (patch.metadata?.annotations) target.metadata.annotations = { ...(target.metadata.annotations ?? {}), ...patch.metadata.annotations }
    if (patch.metadata?.labels) target.metadata.labels = { ...(target.metadata.labels ?? {}), ...patch.metadata.labels }
    if (patch.spec && kind === "service") target.spec = { ...(target.spec ?? {}), ...patch.spec, clusterIP: target.spec?.clusterIP ?? `172.20.3.${store.nextIpSeq()}` }
    target.metadata.resourceVersion = store.nextRv()
    store.putObj(plural, effNs, name, target)
    if (kind === "pod") store.onPodMutated?.("MODIFIED", target)
    return Response.json(target)
  }
  if (method === "DELETE") {
    if (!name) {
      const beforeRv = store.currentRv()
      const deleted = store.delMatching(plural, effNs, (o) => matchesSelector(o, ls, null))
      if (kind === "pod" && store.onPodMutated) {
        for (const p of deleted) store.onPodMutated("DELETED", { ...p, metadata: { ...p.metadata, resourceVersion: store.nextRv() } })
        store.count?.("deletePod", deleted.length)
        return Response.json({ kind: "PodList", metadata: { resourceVersion: beforeRv }, items: deleted })
      }
      if (kind === "pod") store.count?.("deletePod", deleted.length)
      return Response.json({ kind: "List", ...(store.onPodMutated ? { metadata: { resourceVersion: beforeRv } } : {}), items: deleted })
    }
    if (kind === "pod") store.count?.("deletePod")
    const cur = store.getObj(plural, effNs, name)
    const custom = await store.beforeDelete?.(kind, name, cur)
    if (custom) return custom
    const removed = store.delObj(plural, effNs, name)
    if (!removed) return failJson("NotFound", 404)
    if (kind === "pod") store.onPodMutated?.("DELETED", { ...removed, metadata: { ...removed.metadata, resourceVersion: store.nextRv() } })
    return Response.json({ kind: "Status", status: "Success", metadata: { resourceVersion: store.currentRv() } })
  }
  return Response.json({ kind: "List", items: [] })
}

export interface FakeK8sServerOptions {
  readonly namespace?: string; readonly initialNodes?: ReadonlyArray<KubeObject>; readonly initialPods?: ReadonlyArray<KubeObject>
  readonly nodesForbidden?: boolean; readonly newPodPhase?: "Running" | "Pending"; readonly newPodNodeName?: string
  readonly validateToken?: (token: string, req: Request) => boolean
  readonly onWatch?: (kind: "node" | "pod", url: URL, attempt: number, req: Request) => Response | null | Promise<Response | null>
  readonly onPatchPod?: (name: string, ops: any[], current: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onPostPod?: (obj: KubeObject) => Response | null | Promise<Response | null>
  readonly onDeletePod?: (name: string, current: KubeObject | undefined) => Response | null | Promise<Response | null>
  readonly onExec?: (pod: string, container: string, command: ReadonlyArray<string>, stdin: string) => { code: number; stdout?: string; stderr?: string }
  readonly onPortForwardData?: (ws: any, chunk: Uint8Array, port: number) => void
  readonly onPortForwardOpen?: (ws: any, pod: string, port: number) => void
}

export const createFakeK8sServer = (opts: FakeK8sServerOptions = {}) => {
  const ns = opts.namespace ?? "sbx"
  const tls = getLocalhostTlsPair()
  const nodes = new Map<string, KubeObject>()
  const pods = new Map<string, KubeObject>()
  const others = new Map<string, KubeObject>()
  let rv = 100, seq = 1, nodesForbidden = Boolean(opts.nodesForbidden)
  for (const n of opts.initialNodes ?? []) if (n.metadata?.name) nodes.set(String(n.metadata.name), structuredClone(n))
  for (const p of opts.initialPods ?? []) if (p.metadata?.name) pods.set(String(p.metadata.name), structuredClone(p))

  const counts = { listNodes: 0, listPods: 0, watchNodes: 0, watchPods: 0, getPod: 0, postPod: 0, patchPod: 0, deletePod: 0, portForward: 0, exec: 0 }
  const requests: Array<{ method: string; path: string; query: string; auth?: string }> = []
  type Watcher = { readonly kind: "node" | "pod"; readonly labelSelector: string | null; readonly fieldSelector: string | null; readonly controller: ReadableStreamDefaultController<Uint8Array> }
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
      if (w.kind !== kind || (type !== "BOOKMARK" && !matchesSelector(object, w.labelSelector, w.fieldSelector))) continue
      try { w.controller.enqueue(line) } catch { watchers.delete(w) }
    }
  }

  const openWatch = (kind: "node" | "pod", url: URL, req: Request, replay: (w: Watcher) => void) =>
    new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        const w: Watcher = { kind, labelSelector: url.searchParams.get("labelSelector"), fieldSelector: url.searchParams.get("fieldSelector"), controller }
        watchers.add(w)
        replay(w)
        req.signal.addEventListener("abort", () => watchers.delete(w), { once: true })
      },
    }), { status: 200 })

  const otherKey = (plural: string, reqNs: string, name = "") => `${plural}/${reqNs}/${name}`
  const store: K8sRestStore = {
    defaultNamespace: ns,
    nodesForbidden: () => nodesForbidden,
    listNodes: () => [...nodes.values()],
    getObj: (p, n, name) => (p === "pods" ? pods.get(name) : others.get(otherKey(p, n, name))),
    listObjs: (p, n) => p === "pods" ? [...pods.values()] : [...others.entries()].filter(([k]) => k.startsWith(otherKey(p, n))).map(([, v]) => v),
    putObj: (p, n, name, obj) => { if (p === "pods") pods.set(name, obj); else others.set(otherKey(p, n, name), obj) },
    delObj: (p, n, name) => { const cur = p === "pods" ? pods.get(name) : others.get(otherKey(p, n, name)); if (cur) { if (p === "pods") pods.delete(name); else others.delete(otherKey(p, n, name)) } return cur },
    delMatching: (p, n, pred) => {
      const out: KubeObject[] = []
      if (p === "pods") { for (const [k, v] of [...pods.entries()]) if (pred(v)) { pods.delete(k); out.push(v) } }
      else { for (const [k, v] of [...others.entries()]) if (k.startsWith(otherKey(p, n)) && pred(v)) { others.delete(k); out.push(v) } }
      return out
    },
    nextRv: () => String(++rv),
    currentRv: () => String(rv),
    nextIpSeq: () => ++seq,
    newPodPhase: () => opts.newPodPhase ?? "Running",
    newPodNodeName: (obj) => {
      const aff = obj.spec?.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]?.preference?.matchExpressions?.[0]?.values
        ?? obj.spec?.affinity?.nodeAffinity?.requiredDuringSchedulingIgnoredDuringExecution?.nodeSelectorTerms?.[0]?.matchExpressions?.[0]?.values
      return opts.newPodNodeName ?? aff?.[0] ?? [...nodes.keys()][0] ?? "node-1"
    },
    beforePost: async (kind, obj) => (kind === "pod" ? (await opts.onPostPod?.(obj)) ?? null : null),
    beforeDelete: async (kind, name, cur) => (kind === "pod" ? (await opts.onDeletePod?.(name, cur)) ?? null : null),
    onPatchPod: opts.onPatchPod,
    onPodMutated: (type, obj) => emitWatchEvent("pod", type, obj),
    count: (op, delta = 1) => { counts[op] += delta },
    handleWatch: async (kind, _p, _ns, url) => {
      const req = currentReq!
      if (kind === "node") {
        const custom = await opts.onWatch?.("node", url, ++counts.watchNodes, req)
        if (custom) return custom
        return openWatch("node", url, req, (w) => {
          if (!url.searchParams.get("resourceVersion")) for (const n of nodes.values()) if (matchesSelector(n, w.labelSelector, w.fieldSelector)) w.controller.enqueue(enc.encode(`${JSON.stringify({ type: "ADDED", object: n })}\n`))
        })
      }
      if (kind === "pod") {
        const custom = await opts.onWatch?.("pod", url, ++counts.watchPods, req)
        if (custom) return custom
        return openWatch("pod", url, req, (w) => {
          const sinceRvRaw = url.searchParams.get("resourceVersion")
          if (!sinceRvRaw) {
            for (const p of pods.values()) if (matchesSelector(p, w.labelSelector, w.fieldSelector)) w.controller.enqueue(enc.encode(`${JSON.stringify({ type: "ADDED", object: p })}\n`))
          } else if (Number.isFinite(Number(sinceRvRaw))) {
            const sinceRv = Number(sinceRvRaw)
            for (const ev of podEventLog) if (ev.rv > sinceRv && matchesSelector(ev.object, w.labelSelector, w.fieldSelector)) w.controller.enqueue(enc.encode(`${JSON.stringify({ type: ev.type, object: ev.object })}\n`))
          }
        })
      }
      return failJson("NotFound", 404)
    },
  }

  let currentReq: Request | null = null
  type WsData = { readonly mode: "pf"; readonly pod: string; readonly port: number; readonly onOpen?: FakeK8sServerOptions["onPortForwardOpen"] }
    | { readonly mode: "exec"; readonly pod: string; readonly container: string; readonly commands: string[]; stdin: string }

  const server = Bun.serve<WsData>({
    hostname: "127.0.0.1", port: 0, idleTimeout: 120, tls: { cert: tls.cert, key: tls.key },
    async fetch(req, srv) {
      const url = new URL(req.url)
      const auth = req.headers.get("authorization") ?? undefined
      requests.push({ method: req.method, path: url.pathname, query: url.search, ...(auth ? { auth } : {}) })
      if (opts.validateToken && !opts.validateToken(auth?.startsWith("Bearer ") ? auth.slice(7) : "", req)) return failJson("Unauthorized", 401)
      const parts = url.pathname.split("/").filter(Boolean)
      if (parts[0] === "api" && parts[1] === "v1" && parts[2] === "namespaces" && parts[4] === "pods" && (parts[6] === "portforward" || parts[6] === "exec")) {
        const pod = decodeURIComponent(parts[5]!)
        if (parts[6] === "portforward") {
          counts.portForward++
          const port = Number(url.searchParams.get("ports") ?? "8080")
          return srv.upgrade(req, { headers: { "sec-websocket-protocol": "v4.channel.k8s.io" }, data: { mode: "pf", pod, port, ...(opts.onPortForwardOpen ? { onOpen: opts.onPortForwardOpen } : {}) } }) ? undefined : new Response("upgrade failed", { status: 500 })
        }
        counts.exec++
        return srv.upgrade(req, { headers: { "sec-websocket-protocol": "v5.channel.k8s.io" }, data: { mode: "exec", pod, container: url.searchParams.get("container") ?? "sandbox", commands: url.searchParams.getAll("command"), stdin: "" } }) ? undefined : new Response("upgrade failed", { status: 500 })
      }
      currentReq = req
      return handleK8sRest(store, req.method, url, () => req.text(), (h) => req.headers.get(h))
    },
    websocket: {
      open(ws) {
        if (ws.data.mode !== "pf") return
        const { port } = ws.data
        ws.send(new Uint8Array([0, port & 0xff, (port >> 8) & 0xff]))
        ws.send(new Uint8Array([1, port & 0xff, (port >> 8) & 0xff]))
        ws.data.onOpen?.(ws, ws.data.pod, port)
      },
      message(ws, message) {
        const raw = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message)
        if (!raw.length) return
        const [ch, body] = [raw[0]!, raw.subarray(1)]
        if (ws.data.mode === "pf") {
          if (ch === 0) opts.onPortForwardData ? opts.onPortForwardData(ws, body, ws.data.port) : ws.send(Uint8Array.from([0, ...body]))
        } else if (ch === 0) ws.data.stdin += body.toString("utf8")
        else if (ch === 255 && body[0] === 0) {
          const res = opts.onExec ? opts.onExec(ws.data.pod, ws.data.container, ws.data.commands, ws.data.stdin) : { code: 0 }
          if (res.stdout) ws.send(Buffer.concat([Buffer.from([1]), Buffer.from(res.stdout, "utf8")]))
          if (res.stderr) ws.send(Buffer.concat([Buffer.from([2]), Buffer.from(res.stderr, "utf8")]))
          const st = res.code === 0 ? { status: "Success" } : { status: "Failure", reason: "NonZeroExitCode", details: { causes: [{ reason: "ExitCode", message: String(res.code) }] } }
          ws.send(Buffer.concat([Buffer.from([3]), Buffer.from(JSON.stringify(st), "utf8")]))
          ws.close()
        }
      },
    },
  })

  return {
    server, port: server.port, url: `https://127.0.0.1:${server.port}`, caCert: tls.cert, caRootCert: tls.ca,
    nodes, pods, others, counts, requests, emitWatchEvent, setNodesForbidden: (v: boolean) => { nodesForbidden = v },
    stop: () => { for (const w of [...watchers]) try { w.controller.close() } catch {}; watchers.clear(); server.stop(true) },
  }
}

export interface SeedSharedProxiesOpts {
  readonly prefix?: string; readonly namespace?: string; readonly app?: string
  readonly nodeNames?: ReadonlyArray<string>; readonly nodeInternalIp?: string
  readonly adminKey?: string; readonly snapshotAdminKey?: string; readonly agentMasterKey?: string; readonly blobCacheKey?: string
  readonly snapshotSvcIp?: string; readonly edgeSvcIp?: string; readonly egressSvcIp?: string; readonly blobCacheSvcIp?: string
  readonly nodeProxyIpBase?: string; readonly snapshotProxyIpBase?: string; readonly blobCacheIpBase?: string; readonly blobCachePodIp?: string
  readonly withBlobCache?: boolean
}

export function seedSharedProxiesOnFakeK8s(
  target: ReturnType<typeof createFakeK8sServer> | Map<string, KubeObject>,
  opts: SeedSharedProxiesOpts = {},
) {
  const prefix = opts.prefix ?? "sbx", namespace = opts.namespace ?? "sbx", app = opts.app ?? prefix
  const adminKey = opts.adminKey ?? "test-node-proxy-admin-key-32bytes"
  const snapshotAdminKey = opts.snapshotAdminKey ?? adminKey
  const agentMasterKey = opts.agentMasterKey ?? "test-agent-master-key-32bytes-ok"
  const blobCacheKey = opts.blobCacheKey ?? "test-blob-cache-hmac-key-32bytes"
  const ca = generateEphemeralCa(`${prefix}-egress-ca`)
  const [snapshotSvcIp, edgeSvcIp, egressSvcIp, blobCacheSvcIp] = [
    opts.snapshotSvcIp ?? "172.20.2.10", opts.edgeSvcIp ?? "172.20.2.11", opts.egressSvcIp ?? "172.20.2.12", opts.blobCacheSvcIp ?? "10.96.1.99",
  ]
  const isMap = target instanceof Map
  const getNode = (n: string) => isMap ? target.get(`nodes//${n}`) : target.nodes.get(n)
  const setNode = (n: string, obj: KubeObject) => isMap ? target.set(`nodes//${n}`, obj) : target.nodes.set(n, obj)
  const setPod = (n: string, obj: KubeObject) => isMap ? target.set(`pods/${namespace}/${n}`, obj) : target.pods.set(n, obj)
  const setOther = (plural: string, name: string, obj: KubeObject) => isMap ? target.set(`${plural}/${namespace}/${name}`, obj) : target.others.set(`${plural}/${namespace}/${name}`, obj)

  if (isMap && namespace !== "sbx") target.set(`namespace//${namespace}`, { apiVersion: "v1", kind: "Namespace", metadata: { name: namespace } })
  const setSec = (name: string, val: string) =>
    setOther("secrets", `${prefix}-${name}`, { apiVersion: "v1", kind: "Secret", metadata: { name: `${prefix}-${name}`, namespace }, data: { token: Buffer.from(val).toString("base64") } })
  setSec("node-proxy-auth", adminKey)
  setSec("snapshot-proxy-auth", snapshotAdminKey)
  setSec("agent-master", agentMasterKey)
  if (opts.withBlobCache !== false) setSec("blob-cache-auth", blobCacheKey)
  setOther("configmaps", `${prefix}-egress-ca-pub`, { apiVersion: "v1", kind: "ConfigMap", metadata: { name: `${prefix}-egress-ca-pub`, namespace }, data: { "ca.crt": ca.caCert, "ca.hash": ca.caHash } })

  const setSvc = (name: string, ip: string, portName: string, port: number, targetPort = port) =>
    setOther("services", `${prefix}-${name}`, { apiVersion: "v1", kind: "Service", metadata: { name: `${prefix}-${name}`, namespace }, spec: { internalTrafficPolicy: "Local", clusterIP: ip, ports: [{ name: portName, port, targetPort }] } })
  setSvc("snapshot", snapshotSvcIp, "http", 8080)
  setSvc("edge", edgeSvcIp, "https", 443, 8443)
  setSvc("egress", egressSvcIp, "https", 443)
  setSvc("agent-gateway", "172.20.2.13", "http", 8082)
  if (opts.withBlobCache !== false) setSvc("blob-cache", blobCacheSvcIp, "http", 8081)

  const nodeNames = opts.nodeNames?.length
    ? opts.nodeNames
    : (() => {
        const found = isMap
          ? [...target.entries()].filter(([k]) => k.startsWith("nodes//")).map(([, v]) => String(v.metadata.name))
          : [...target.nodes.keys()]
        return found.length ? found : ["node-1"]
      })()
  let nodeProxyPod: KubeObject | undefined, snapshotProxyPod: KubeObject | undefined, blobCachePod: KubeObject | undefined
  nodeNames.forEach((nodeName, idx) => {
    const existing = getNode(nodeName)
    const nip = opts.nodeInternalIp && idx === 0 ? opts.nodeInternalIp : `10.0.1.${10 + idx}`
    if (!existing) setNode(nodeName, mkNode(nodeName, { internalIp: nip }))
    else if (!existing.status?.addresses?.length) existing.status = { ...(existing.status ?? {}), addresses: [{ type: "InternalIP", address: nip }] }
    const seedDaemon = (role: string, podIp: string) => {
      const podName = `${prefix}-${role}-${nodeName}`
      const pod: KubeObject = {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: podName, namespace, uid: `${role}-${nodeName}-uid`, creationTimestamp: "2026-01-01T00:00:00.000Z", labels: { "sbxctl.dev/app": app, "sbxctl.dev/role": role } },
        spec: { nodeName },
        status: { phase: "Running", podIP: podIp, conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: role, ready: true, state: { running: {} }, restartCount: 0 }] },
      }
      setPod(podName, pod)
      return pod
    }
    const np = seedDaemon("node-proxy", `${opts.nodeProxyIpBase ?? "10.77.8."}${10 + idx}`)
    const sp = seedDaemon("snapshot-proxy", `${opts.snapshotProxyIpBase ?? "10.77.8."}${110 + idx}`)
    const bc = opts.withBlobCache !== false ? seedDaemon("blob-cache", (opts.blobCachePodIp && idx === 0) ? opts.blobCachePodIp : `${opts.blobCacheIpBase ?? "10.77.9."}${10 + idx}`) : undefined
    nodeProxyPod ??= np
    snapshotProxyPod ??= sp
    if (bc) blobCachePod ??= bc
  })

  return {
    prefix, namespace, adminKey, snapshotAdminKey, agentMasterKey, blobCacheKey,
    snapshotSvcIp, edgeSvcIp, egressSvcIp, egressCaCert: ca.caCert, egressCaHash: ca.caHash,
    nodeProxyPod, snapshotProxyPod, blobCachePod,
  }
}

export interface StubProxyAndAgentOpts {
  readonly onHealth?: (target: any) => Promise<any> | any
  readonly onExec?: (target: any, req: { cmd: ReadonlyArray<string>; stdin?: string; stdinB64?: string; inSandbox?: boolean }, execOpts?: any) => { code?: number; exitCode?: number; stdout?: string; stderr?: string } | Promise<{ code?: number; exitCode?: number; stdout?: string; stderr?: string }>
  readonly onClaim?: (target: any, claim: Record<string, any>, onLine?: (l: string) => void) => { status?: number; done?: Promise<void> } | void
  readonly onClaimWithSession?: (target: any, req: any) => any
  readonly onClaimStream?: (target: any, claim: Record<string, any>, onLine: (l: string) => void, signal?: AbortSignal) => any
  readonly onRollbackStream?: (target: any, payload: Record<string, any>, onLine?: (l: string) => void) => any
  readonly onPutSession?: (target: any, sessionId: string, payload: Record<string, unknown>) => Promise<void> | void
  readonly onDeleteSession?: (target: any, sessionId: string) => Promise<void> | void
  readonly onOpenTunnel?: (target: any, port: number) => AgentTunnel
  readonly disableTunnel?: boolean
}

const safeClone = <T>(v: T): T => {
  try {
    return structuredClone(v)
  } catch {
    return typeof v === "object" && v !== null ? ({ ...v, onLine: undefined } as T) : v
  }
}

export const makeStubProxyAndAgentClients = (
  _srv?: unknown,
  optsOrOnExec: StubProxyAndAgentOpts | StubProxyAndAgentOpts["onExec"] = {},
) => {
  const opts: StubProxyAndAgentOpts = typeof optsOrOnExec === "function" ? { onExec: optsOrOnExec } : optsOrOnExec
  const sessions = new Map<string, { readonly target: any; readonly payload: Record<string, any> }>()
  const claims: Array<{ readonly podIp: string; readonly claim: Record<string, any> }> = []
  const proxyCalls: Array<{ op: "put" | "patchPerson" | "bulk" | "delete"; target: any; sessionId?: string; person?: string; body?: any }> = []
  const agentCalls: Array<{ op: string; target: any; payload?: any; port?: number }> = []
  const orderEvents: string[] = []
  const reserved = new Set<string>(), claimed = new Set<string>(), started: string[] = [], aborted: string[] = []
  const ok = () => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}', json: { ok: true } })

  const sharedProxyClient = {
    warmTransport: async () => {},
    putSession: async (target: any, sessionId: string, payload: Record<string, unknown>) => {
      await opts.onPutSession?.(target, sessionId, payload)
      orderEvents.push(`proxy:put:${target.port}`)
      proxyCalls.push({ op: "put", target, sessionId, body: safeClone(payload) })
      sessions.set(sessionId, { target, payload })
      return ok()
    },
    bulkSessions: async (target: any, items: ReadonlyArray<Record<string, unknown>>) => {
      proxyCalls.push({ op: "bulk", target, body: safeClone(items) })
      return ok()
    },
    deleteSession: async (target: any, sessionId: string) => {
      await opts.onDeleteSession?.(target, sessionId)
      orderEvents.push(`proxy:delete:${target.port}`)
      proxyCalls.push({ op: "delete", target, sessionId })
      sessions.delete(sessionId)
      return ok()
    },
    health: async () => ({ status: 200, ok: true, json: { ok: true, sessions: sessions.size } }),
    close: () => {},
  } as unknown as SharedProxyClient

  const agentClient = {
    reserveStandby: async (target: any, reserveToken?: string) => {
      agentCalls.push({ op: "reserveStandby", target, ...(reserveToken ? { payload: { reserveToken } } : {}) })
      return reserved.has(target.podIp) || claimed.has(target.podIp)
        ? { status: 409 as const, topology: "direct" as const }
        : (reserved.add(target.podIp), { status: 200 as const, topology: "direct" as const })
    },
    startStandby: async (target: any) => {
      orderEvents.push("agent:startStandby")
      agentCalls.push({ op: "startStandby", target })
      started.push(target.podIp)
      return { topology: "direct" as const }
    },
    abortClaim: async (target: any) => {
      agentCalls.push({ op: "abortClaim", target })
      reserved.delete(target.podIp); claimed.delete(target.podIp); aborted.push(target.podIp)
      return { aborted: true, topology: "direct" as const }
    },
    claimWithSession: async (target: any, req: any) => {
      agentCalls.push({ op: "claimWithSession", target, payload: safeClone(req) })
      if (opts.onClaimWithSession) return opts.onClaimWithSession(target, req)
      if (claimed.has(target.podIp) || reserved.has(target.podIp) || opts.onClaim?.(target, req.claim, req.onLine)?.status === 409) {
        return { status: 409 as const, topology: "direct" as const, done: Promise.resolve() }
      }
      claimed.add(target.podIp); claims.push({ podIp: target.podIp, claim: req.claim })
      if (req.sessionId && req.session) sessions.set(req.sessionId, { target, payload: req.session })
      req.onLine?.("S:ready")
      return { status: 200 as const, topology: "direct" as const, done: Promise.resolve(), sessionRegistered: Boolean(req.sessionId && req.session), agentStarted: Boolean(req.autoStart) }
    },
    claimStream: async (target: any, claimPayload: Record<string, unknown>, onLine: (line: string) => void, signal?: AbortSignal) => {
      agentCalls.push({ op: "claimStream", target, payload: safeClone(claimPayload) })
      if (opts.onClaimStream) return opts.onClaimStream(target, claimPayload, onLine, signal)
      if (claimPayload.reserveToken) reserved.delete(target.podIp)
      else if (claimed.has(target.podIp)) return { status: 409 as const, topology: "direct" as const, done: Promise.resolve() }
      const custom = opts.onClaim?.(target, claimPayload, onLine)
      if (custom?.status === 409) return { status: 409 as const, topology: "direct" as const, done: Promise.resolve() }
      claimed.add(target.podIp); claims.push({ podIp: target.podIp, claim: claimPayload })
      if (!custom?.done) onLine("S:ready")
      return { status: 200 as const, topology: "direct" as const, done: custom?.done ?? Promise.resolve() }
    },
    rollbackStream: async (target: any, payload: Record<string, unknown>, onLine?: (l: string) => void) => {
      agentCalls.push({ op: "rollbackStream", target, payload: safeClone(payload) })
      if (opts.onRollbackStream) return opts.onRollbackStream(target, payload, onLine)
      onLine?.("S:ready")
      return { status: 200 as const, topology: "direct" as const, done: Promise.resolve() }
    },
    health: async (target: any) => {
      agentCalls.push({ op: "health", target })
      return opts.onHealth ? opts.onHealth(target) : { ok: true, status: 200, topology: "direct" as const }
    },
    exec: async (target: any, req: any, execOpts?: any) => {
      agentCalls.push({ op: "exec", target, payload: safeClone(req) })
      const res = opts.onExec ? await opts.onExec(target, req, execOpts) : { code: 0, stdout: "", stderr: "" }
      if (res.stdout) execOpts?.onStdout?.(res.stdout)
      if (res.stderr) execOpts?.onStderr?.(res.stderr)
      return { exitCode: res.exitCode ?? res.code ?? 0, stdout: res.stdout ?? "", stderr: res.stderr ?? "", topology: "direct" as const }
    },
    ...(opts.disableTunnel
      ? {}
      : {
          openTunnel: async (target: any, port: number): Promise<AgentTunnel> => {
            agentCalls.push({ op: "openTunnel", target, port })
            if (opts.onOpenTunnel) return opts.onOpenTunnel(target, port)
            let onDataCb: ((c: Uint8Array) => void) | null = null
            const closeCbs: Array<() => void> = []
            return {
              send: (data: Uint8Array) => onDataCb?.(new Uint8Array([...Buffer.from("echo:"), ...data])),
              onData: (cb: (c: Uint8Array) => void) => { onDataCb = cb },
              onClose: (cb: () => void) => { closeCbs.push(cb) },
              close: () => { for (const cb of closeCbs.splice(0)) cb() },
            }
          },
        }),
    invalidateTunnel: () => {},
    resetTopology: () => {},
    close: () => {},
  } as unknown as AgentClient

  return { sharedProxyClient, agentClient, sessions, claims, started, aborted, proxyCalls, agentCalls, orderEvents }
}

export const makeK8sTransport = (
  srv: ReturnType<typeof createFakeK8sServer>,
  fake: FakeNitro,
  opts: {
    readonly eksToken?: () => string; readonly execWs?: NitroTransport["execWs"]; readonly portForwardWs?: NitroTransport["portForwardWs"]
    readonly sharedProxyClient?: SharedProxyClient; readonly agentClient?: AgentClient; readonly onAwsFetch?: (url: string, init: any) => Promise<any> | any
  } = {},
): NitroTransport => {
  const clusterJson = () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: srv.url, certificateAuthority: { data: Buffer.from(srv.caRootCert).toString("base64") } } })
  return {
    ...fake.transport,
    sleep: async () => {},
    ...(opts.sharedProxyClient ? { sharedProxyClient: opts.sharedProxyClient } : {}),
    ...(opts.agentClient ? { agentClient: opts.agentClient } : {}),
    exec: async (cmd, args, options) => {
      if (cmd === "aws" && args[0] === "configure") {
        return opts.eksToken ? { code: 1, stdout: "", stderr: "Unknown options: export-credentials" } : { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAFAKE", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
      }
      if (cmd === "aws" && args[0] === "eks" && args[1] === "describe-cluster") return { code: 0, stdout: clusterJson(), stderr: "" }
      if (cmd === "aws" && args[0] === "eks" && args[1] === "get-token" && opts.eksToken) return { code: 0, stdout: JSON.stringify({ status: { token: opts.eksToken() } }), stderr: "" }
      return fake.transport.exec(cmd, args, options)
    },
    fetch: async (url, init) => {
      if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
      if (opts.onAwsFetch) {
        const custom = await opts.onAwsFetch(url, init)
        if (custom) return custom
      }
      if (url.startsWith("https://sts.")) {
        const body = url.includes("Action=GetCallerIdentity") || (init?.body && String(init.body).includes("GetCallerIdentity"))
          ? "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/tester</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>"
          : JSON.stringify({ Account: "123456789012", Arn: "arn:aws:iam::123456789012:user/tester" })
        return { status: 200, headers: new Headers(), text: async () => body, body: null }
      }
      if (url.startsWith("https://eks.") && url.includes("/clusters/")) return { status: 200, headers: new Headers(), text: async () => clusterJson(), body: null }
      if (url.startsWith("https://s3.") && url.includes("?location")) return { status: 200, headers: new Headers(), text: async () => "<LocationConstraint>us-west-2</LocationConstraint>", body: null }
      return { status: 404, headers: new Headers(), text: async () => "{}", body: null }
    },
    execWs: opts.execWs !== undefined ? opts.execWs : defaultNitroTransport.execWs,
    portForwardWs: opts.portForwardWs !== undefined ? opts.portForwardWs : defaultNitroTransport.portForwardWs,
  }
}
