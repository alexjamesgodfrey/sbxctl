/**
 * Control-plane locality-aware scheduling for AWS Nitro Sandboxes.
 *
 * Ranks ready, schedulable cluster nodes that can fit the sandbox so pods land on warm nodes that
 * already have the required container image and cached S3 artifacts in `sbx-blob-cache`:
 *
 *   1. `image + overlay` (when an overlay is requested)
 *   2. `image`
 *   3. `no image`
 *
 * Emits weighted `preferredDuringSchedulingIgnoredDuringExecution` `kubernetes.io/hostname`
 * affinity terms so Kubernetes still falls back to another fitting node on races, and Karpenter
 * still scales out when no existing node has capacity.
 *
 * Inside `sbx serve`, `startNitroSchedulerServer` hosts a loopback-only in-memory registry that
 * shares short-TTL node/pod snapshots, persistent per-node image/blob history (surviving kubelet's
 * 50-image status cap), and short-lived in-flight capacity leases across spawned `sbx` workers.
 */
import { randomBytes, timingSafeEqual } from "node:crypto"
import type { WatchEvent } from "./k8s.ts"
import { RESERVATION_KEY } from "./types.ts"

export type KubeObject = Record<string, any>

export const BASE_SNAPSHOT_ANN = "sbxctl.dev/base-snapshot"
export const OVERLAY_ANN = "sbxctl.dev/overlay"

const MAX_AFFINITY_TERMS = 8
const DEFAULT_ALLOCATABLE_PODS = 110
const DEFAULT_SNAPSHOT_TTL_MS = 5_000
const DEFAULT_LEASE_TTL_MS = 45_000
const DEFAULT_STANDBY_LEASE_TTL_MS = 5_000

const MEM_BINARY: Readonly<Record<string, number>> = {
  Ki: 1 / 1024,
  Mi: 1,
  Gi: 1024,
  Ti: 1024 * 1024,
  Pi: 1024 * 1024 * 1024,
  Ei: 1024 * 1024 * 1024 * 1024,
}
const MEM_DECIMAL: Readonly<Record<string, number>> = {
  k: 1e3 / (1024 * 1024),
  M: 1e6 / (1024 * 1024),
  G: 1e9 / (1024 * 1024),
  T: 1e12 / (1024 * 1024),
  P: 1e15 / (1024 * 1024),
  E: 1e18 / (1024 * 1024),
}

/** Parse a Kubernetes CPU quantity into integer millicores. */
export const parseCpuMilli = (raw: unknown): number => {
  if (typeof raw === "number") return Number.isFinite(raw) && raw > 0 ? Math.floor(raw * 1000) : 0
  if (typeof raw !== "string") return 0
  const m = /^(\d+(?:\.\d+)?)(m|u|n)?$/.exec(raw.trim())
  if (!m) return 0
  const value = Number(m[1])
  if (!Number.isFinite(value) || value <= 0) return 0
  const unit = m[2] ?? ""
  const scale = unit === "m" ? 1 : unit === "u" ? 1e-3 : unit === "n" ? 1e-6 : 1000
  return Math.floor(value * scale)
}

/** Parse a Kubernetes memory quantity into integer MiB. */
export const parseMemoryMiB = (raw: unknown): number => {
  if (typeof raw === "number") return Number.isFinite(raw) && raw > 0 ? Math.floor(raw / (1024 * 1024)) : 0
  if (typeof raw !== "string") return 0
  const m = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$/.exec(raw.trim())
  if (!m) return 0
  const value = Number(m[1])
  if (!Number.isFinite(value) || value <= 0) return 0
  const unit = m[2] ?? ""
  const factor = MEM_BINARY[unit] ?? MEM_DECIMAL[unit] ?? 1 / (1024 * 1024)
  return Math.floor(value * factor)
}

const parsePodsCount = (raw: unknown): number => {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw.trim()) : NaN
  return Number.isInteger(n) && n > 0 ? n : DEFAULT_ALLOCATABLE_PODS
}

/** Whether a cluster node is Ready, schedulable for `arch`, and bears no blocking taints. */
export const isNodeSchedulable = (node: KubeObject, arch: string): boolean => {
  if (node.spec?.unschedulable === true) return false
  if (node.metadata?.deletionTimestamp) return false
  if (node.metadata?.labels?.["kubernetes.io/arch"] !== arch) return false
  const conditions = (node.status?.conditions ?? []) as ReadonlyArray<KubeObject>
  if (!conditions.some((c) => c?.type === "Ready" && c?.status === "True")) return false
  const taints = (node.spec?.taints ?? []) as ReadonlyArray<KubeObject>
  return !taints.some((t) => t?.effect === "NoSchedule" || t?.effect === "NoExecute")
}

const sumContainers = (list: unknown): { readonly cpuMilli: number; readonly memoryMiB: number } => {
  let cpuMilli = 0
  let memoryMiB = 0
  for (const c of (Array.isArray(list) ? list : []) as ReadonlyArray<KubeObject>) {
    const req = c?.resources?.requests ?? c?.resources?.limits ?? {}
    cpuMilli += parseCpuMilli(req.cpu)
    memoryMiB += parseMemoryMiB(req.memory)
  }
  return { cpuMilli, memoryMiB }
}

/** Effective Kubernetes resource request of a pod across containers and initContainers. */
export const podRequests = (pod: KubeObject): { readonly cpuMilli: number; readonly memoryMiB: number } => {
  const regular = sumContainers(pod.spec?.containers)
  let maxInitCpu = 0
  let maxInitMem = 0
  for (const init of (Array.isArray(pod.spec?.initContainers) ? pod.spec.initContainers : []) as ReadonlyArray<KubeObject>) {
    const req = init?.resources?.requests ?? init?.resources?.limits ?? {}
    maxInitCpu = Math.max(maxInitCpu, parseCpuMilli(req.cpu))
    maxInitMem = Math.max(maxInitMem, parseMemoryMiB(req.memory))
  }
  return { cpuMilli: Math.max(regular.cpuMilli, maxInitCpu), memoryMiB: Math.max(regular.memoryMiB, maxInitMem) }
}

/** Reservation hold pods without a reservation key run below sandbox priority and are preemptible. */
export const isPreemptibleReservation = (pod: KubeObject, reservePriorityClass?: string): boolean => {
  if (pod.metadata?.labels?.[RESERVATION_KEY]) return false
  return (
    pod.metadata?.labels?.["sbxctl.dev/role"] === "reservation" ||
    Boolean(reservePriorityClass && pod.spec?.priorityClassName === reservePriorityClass)
  )
}

const isTerminalPod = (pod: KubeObject): boolean => {
  const phase = pod.status?.phase
  return phase === "Succeeded" || phase === "Failed"
}

/** Collect image references cached on a node from kubelet status, pods, and control-plane history. */
export const nodeCachedImages = (
  node: KubeObject,
  podsOnNode: ReadonlyArray<KubeObject>,
  rememberedImages?: ReadonlySet<string>,
): Set<string> => {
  const out = new Set<string>(rememberedImages)
  for (const entry of (Array.isArray(node.status?.images) ? node.status.images : []) as ReadonlyArray<KubeObject>) {
    for (const name of (Array.isArray(entry?.names) ? entry.names : []) as ReadonlyArray<unknown>) {
      if (typeof name === "string" && name) out.add(name)
    }
  }
  for (const pod of podsOnNode) {
    for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
      for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
        if (typeof c?.image === "string" && c.image) out.add(c.image)
      }
    }
  }
  return out
}

/** Match an exact image ref, its `@sha256:` digest suffix, or implicit `:latest` tag. */
export const hasCachedImage = (cached: ReadonlySet<string>, wanted: string): boolean => {
  if (!wanted) return false
  if (cached.has(wanted)) return true
  const digestAt = wanted.indexOf("@sha256:")
  if (digestAt >= 0) {
    const suffix = wanted.slice(digestAt)
    for (const ref of cached) if (ref.endsWith(suffix)) return true
  }
  const slash = wanted.lastIndexOf("/")
  const hasTagOrDigest = wanted.includes(":", slash + 1) || digestAt >= 0
  if (!hasTagOrDigest && cached.has(`${wanted}:latest`)) return true
  if (wanted.endsWith(":latest") && cached.has(wanted.slice(0, -":latest".length))) return true
  return false
}

/** Collect S3 blob keys known to be warmed in a node's `blob-cache` from pods and history. */
export const nodeCachedBlobs = (
  podsOnNode: ReadonlyArray<KubeObject>,
  rememberedBlobs?: ReadonlySet<string>,
): Set<string> => {
  const out = new Set<string>(rememberedBlobs)
  for (const pod of podsOnNode) {
    const anns = pod.metadata?.annotations ?? {}
    for (const key of [anns[BASE_SNAPSHOT_ANN], anns[OVERLAY_ANN]]) {
      if (typeof key === "string" && key) out.add(key)
    }
  }
  return out
}

export interface InFlightLease {
  readonly podName: string
  readonly nodeName: string
  readonly cpuMilli: number
  readonly memoryMiB: number
  readonly expiresAtMs: number
}

export interface NodeHistoryState {
  readonly images?: ReadonlyMap<string, ReadonlySet<string>>
  readonly blobs?: ReadonlyMap<string, ReadonlySet<string>>
  readonly leases?: ReadonlyArray<InFlightLease>
}

export interface StandbyCandidate {
  readonly name: string
  readonly nodeName?: string
  readonly createdAtMs: number
}

export interface ScheduleRequest {
  readonly podName: string
  readonly arch: string
  readonly cpuMilli: number
  readonly memoryMiB: number
  readonly image: string
  readonly baseSnapshotKey?: string
  readonly overlayKey?: string
  readonly reservePriorityClass?: string
  readonly standbyCandidates?: ReadonlyArray<StandbyCandidate>
  readonly holdCandidates?: ReadonlyArray<StandbyCandidate>
}

export interface RankedNode {
  readonly nodeName: string
  readonly tier: 1 | 2 | 3
  readonly weight: number
  readonly hasImage: boolean
  readonly hasOverlay: boolean
  readonly hasBaseBlob: boolean
  readonly freeCpuMilli: number
  readonly freeMemoryMiB: number
  readonly freePods: number
}

const weightFor = (tier: 1 | 2 | 3, index: number): number =>
  tier === 3 ? Math.max(75, 100 - index * 3) : tier === 2 ? Math.max(35, 60 - index * 3) : Math.max(5, 20 - index * 2)

const groupPodsByNode = (pods: ReadonlyArray<KubeObject>): { byNode: Map<string, KubeObject[]>; scheduledNames: Set<string> } => {
  const byNode = new Map<string, KubeObject[]>()
  const scheduledNames = new Set<string>()
  for (const pod of pods) {
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    if (!nodeName) continue
    const list = byNode.get(nodeName)
    if (list) list.push(pod)
    else byNode.set(nodeName, [pod])
    const name = typeof pod.metadata?.name === "string" ? pod.metadata.name : ""
    if (name && !isTerminalPod(pod)) scheduledNames.add(name)
  }
  return { byNode, scheduledNames }
}

const nodeLocalityScore = (
  node: KubeObject | undefined,
  podsOnNode: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "image" | "baseSnapshotKey" | "overlayKey">,
  state?: Pick<NodeHistoryState, "images" | "blobs">,
  nodeName?: string,
) => {
  const images = nodeCachedImages(node ?? {}, podsOnNode, nodeName ? state?.images?.get(nodeName) : undefined)
  const blobs = nodeCachedBlobs(podsOnNode, nodeName ? state?.blobs?.get(nodeName) : undefined)
  const hasImage = hasCachedImage(images, request.image)
  const hasOverlay = Boolean(request.overlayKey) && blobs.has(request.overlayKey!)
  const hasBaseBlob = Boolean(request.baseSnapshotKey) && blobs.has(request.baseSnapshotKey!)
  const tier: 1 | 2 | 3 = request.overlayKey && hasImage && hasOverlay ? 3 : hasImage ? 2 : 1
  return { tier, hasImage, hasOverlay, hasBaseBlob }
}

/** Rank eligible nodes in locality priority order: (3) `image+overlay` -> (2) `image` -> (1) `no image`. */
export const rankNodes = (
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: ScheduleRequest,
  state?: NodeHistoryState,
): RankedNode[] => {
  const { byNode, scheduledNames } = groupPodsByNode(pods)
  const leasesByNode = new Map<string, InFlightLease[]>()
  for (const lease of state?.leases ?? []) {
    // Once K8s has scheduled the pod onto a node, its requests are already in `pods`.
    if (lease.podName === request.podName || scheduledNames.has(lease.podName)) continue
    const list = leasesByNode.get(lease.nodeName)
    if (list) list.push(lease)
    else leasesByNode.set(lease.nodeName, [lease])
  }

  const candidates: Array<Omit<RankedNode, "weight">> = []
  for (const node of nodes) {
    const nodeName = typeof node.metadata?.name === "string" ? node.metadata.name : ""
    if (!nodeName || !isNodeSchedulable(node, request.arch)) continue

    const alloc = node.status?.allocatable ?? node.status?.capacity ?? {}
    let freeCpuMilli = parseCpuMilli(alloc.cpu)
    let freeMemoryMiB = parseMemoryMiB(alloc.memory)
    let freePods = parsePodsCount(alloc.pods)

    const podsOnNode = byNode.get(nodeName) ?? []
    for (const pod of podsOnNode) {
      if (isTerminalPod(pod) || isPreemptibleReservation(pod, request.reservePriorityClass)) continue
      const req = podRequests(pod)
      freeCpuMilli -= req.cpuMilli
      freeMemoryMiB -= req.memoryMiB
      freePods -= 1
    }
    for (const lease of leasesByNode.get(nodeName) ?? []) {
      freeCpuMilli -= lease.cpuMilli
      freeMemoryMiB -= lease.memoryMiB
      freePods -= 1
    }
    if (freeCpuMilli < request.cpuMilli || freeMemoryMiB < request.memoryMiB || freePods < 1) continue

    const { tier, hasImage, hasOverlay, hasBaseBlob } = nodeLocalityScore(node, podsOnNode, request, state, nodeName)
    candidates.push({ nodeName, tier, hasImage, hasOverlay, hasBaseBlob, freeCpuMilli, freeMemoryMiB, freePods })
  }

  candidates.sort((a, b) => {
    if (b.tier !== a.tier) return b.tier - a.tier
    if (b.hasBaseBlob !== a.hasBaseBlob) return Number(b.hasBaseBlob) - Number(a.hasBaseBlob)
    if (b.hasOverlay !== a.hasOverlay) return Number(b.hasOverlay) - Number(a.hasOverlay)
    // Bin-pack warmer fitting nodes so emptier nodes remain consolidatable by Karpenter.
    if (a.freeCpuMilli !== b.freeCpuMilli) return a.freeCpuMilli - b.freeCpuMilli
    if (a.freeMemoryMiB !== b.freeMemoryMiB) return a.freeMemoryMiB - b.freeMemoryMiB
    return a.nodeName.localeCompare(b.nodeName)
  })

  return candidates.slice(0, MAX_AFFINITY_TERMS).map((c, idx) => ({ ...c, weight: weightFor(c.tier, idx) }))
}

export interface RankStandbyOptions {
  readonly leasedNames?: ReadonlySet<string>
  readonly roundRobinOffset?: number
  readonly randomizeTies?: boolean
  readonly random?: () => number
}

/**
 * Rank matching warm standby pods: unleased before leased, then by cached overlay/base blobs on
 * their node, breaking equal-tier ties via round-robin rotation (`roundRobinOffset`) or random
 * jitter (`randomizeTies: true`), falling back to newest-first when neither is set.
 */
export const rankStandbyCandidates = (
  candidates: ReadonlyArray<StandbyCandidate>,
  pods: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "baseSnapshotKey" | "overlayKey">,
  state?: Pick<NodeHistoryState, "blobs">,
  options?: RankStandbyOptions,
): StandbyCandidate[] => {
  if (candidates.length <= 1) return [...candidates]
  const { byNode } = groupPodsByNode(pods)
  const blobsFor = (nodeName?: string) =>
    nodeName ? nodeCachedBlobs(byNode.get(nodeName) ?? [], state?.blobs?.get(nodeName)) : new Set<string>()
  const cache = new Map<string, { hasOverlay: boolean; hasBaseBlob: boolean }>()
  const score = (nodeName?: string) => {
    const key = nodeName ?? ""
    let found = cache.get(key)
    if (!found) {
      const blobs = blobsFor(nodeName)
      found = {
        hasOverlay: Boolean(request.overlayKey) && blobs.has(request.overlayKey!),
        hasBaseBlob: Boolean(request.baseSnapshotKey) && blobs.has(request.baseSnapshotKey!),
      }
      cache.set(key, found)
    }
    return found
  }
  const leasedNames = options?.leasedNames
  const randomizeTies = options?.randomizeTies === true
  const rng = options?.random ?? Math.random
  const jitter = randomizeTies ? new Map(candidates.map((c) => [c, rng()])) : null
  const tierKey = (c: StandbyCandidate) => {
    const l = leasedNames?.has(c.name) ? 1 : 0
    const s = score(c.nodeName)
    return `${l}:${s.hasOverlay ? 1 : 0}:${s.hasBaseBlob ? 1 : 0}`
  }

  const sorted = [...candidates].sort((a, b) => {
    const la = Boolean(leasedNames?.has(a.name))
    const lb = Boolean(leasedNames?.has(b.name))
    if (la !== lb) return Number(la) - Number(lb)
    const sa = score(a.nodeName)
    const sb = score(b.nodeName)
    if (sb.hasOverlay !== sa.hasOverlay) return Number(sb.hasOverlay) - Number(sa.hasOverlay)
    if (sb.hasBaseBlob !== sa.hasBaseBlob) return Number(sb.hasBaseBlob) - Number(sa.hasBaseBlob)
    if (jitter) {
      const ja = jitter.get(a) ?? 0
      const jb = jitter.get(b) ?? 0
      if (ja !== jb) return ja - jb
    }
    if (b.createdAtMs !== a.createdAtMs) return b.createdAtMs - a.createdAtMs
    return a.name.localeCompare(b.name)
  })

  const rrOffset = !randomizeTies && typeof options?.roundRobinOffset === "number" ? Math.max(0, Math.floor(options.roundRobinOffset)) : 0
  if (rrOffset > 0) {
    const out: StandbyCandidate[] = []
    let i = 0
    while (i < sorted.length) {
      const tk = tierKey(sorted[i]!)
      let j = i + 1
      while (j < sorted.length && tierKey(sorted[j]!) === tk) j++
      const len = j - i
      const shift = len > 1 ? rrOffset % len : 0
      if (shift > 0) {
        for (let k = shift; k < len; k++) out.push(sorted[i + k]!)
        for (let k = 0; k < shift; k++) out.push(sorted[i + k]!)
      } else {
        for (let k = i; k < j; k++) out.push(sorted[k]!)
      }
      i = j
    }
    return out
  }

  return sorted
}

/** Rank keyed hold pod candidates by hosting node locality (`image+overlay` -> `image` -> `no image`), base blob, overlay blob, then newest-first. */
export const rankHoldCandidates = (
  candidates: ReadonlyArray<StandbyCandidate>,
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "image" | "baseSnapshotKey" | "overlayKey">,
  state?: Pick<NodeHistoryState, "images" | "blobs">,
): StandbyCandidate[] => {
  if (candidates.length <= 1) return [...candidates]
  const { byNode } = groupPodsByNode(pods)
  const nodesByName = new Map<string, KubeObject>()
  for (const n of nodes) {
    const name = typeof n.metadata?.name === "string" ? n.metadata.name : ""
    if (name) nodesByName.set(name, n)
  }
  const cache = new Map<string, { tier: 1 | 2 | 3; hasBaseBlob: boolean; hasOverlay: boolean }>()
  const score = (nodeName?: string) => {
    const key = nodeName ?? ""
    let found = cache.get(key)
    if (!found) {
      found = nodeLocalityScore(nodesByName.get(key), byNode.get(key) ?? [], request, state, key || undefined)
      cache.set(key, found)
    }
    return found
  }
  return [...candidates].sort((a, b) => {
    const sa = score(a.nodeName)
    const sb = score(b.nodeName)
    if (sb.tier !== sa.tier) return sb.tier - sa.tier
    if (sb.hasBaseBlob !== sa.hasBaseBlob) return Number(sb.hasBaseBlob) - Number(sa.hasBaseBlob)
    if (sb.hasOverlay !== sa.hasOverlay) return Number(sb.hasOverlay) - Number(sa.hasOverlay)
    return b.createdAtMs - a.createdAtMs
  })
}

/** Build soft Kubernetes `nodeAffinity` terms from ranked nodes, or undefined when empty. */
export const buildLocalityNodeAffinity = (
  preferred: ReadonlyArray<{ readonly nodeName: string; readonly weight: number }>,
): KubeObject | undefined =>
  preferred.length
    ? {
        nodeAffinity: {
          preferredDuringSchedulingIgnoredDuringExecution: preferred.map((p) => ({
            weight: p.weight,
            preference: {
              matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: [p.nodeName] }],
            },
          })),
        },
      }
    : undefined

// ---------------------------------------------------------------- compact projections & watch informer

export interface ProjectedNode extends KubeObject {
  readonly kind: "Node"
  readonly metadata: KubeObject
  readonly spec: KubeObject
  readonly status: KubeObject
  readonly internalIP?: string
}

export interface ProjectedPod extends KubeObject {
  readonly kind: "Pod"
  readonly metadata: KubeObject
  readonly spec: KubeObject
  readonly status: KubeObject
  readonly podIP?: string
  readonly uid?: string
  readonly ready: boolean
  readonly restartCount: number
}

/** Strip bulky fields (managedFields, status addresses, image sizes) while keeping everything scheduling/matching inspects. */
export const projectNode = (node: KubeObject): ProjectedNode => {
  const labels = node.metadata?.labels ?? {}
  const readyCond = ((node.status?.conditions ?? []) as ReadonlyArray<KubeObject>).find((c) => c?.type === "Ready")
  const images = Array.isArray(node.status?.images)
    ? (node.status.images as ReadonlyArray<KubeObject>)
        .map((e) => (Array.isArray(e?.names) ? { names: (e.names as unknown[]).filter((n): n is string => typeof n === "string" && n.length > 0) } : null))
        .filter((e): e is { names: string[] } => Boolean(e && e.names.length > 0))
    : undefined
  const internalIP =
    typeof node.internalIP === "string" && node.internalIP
      ? node.internalIP
      : typeof node.status?.internalIP === "string" && node.status.internalIP
        ? node.status.internalIP
        : ((Array.isArray(node.status?.addresses) ? node.status.addresses : []) as ReadonlyArray<KubeObject>).find(
            (a) => a?.type === "InternalIP" && typeof a?.address === "string" && a.address.length > 0,
          )?.address
  const internalIpStr = typeof internalIP === "string" && internalIP.length > 0 ? internalIP : undefined
  return {
    kind: "Node",
    metadata: {
      name: String(node.metadata?.name ?? ""),
      ...(labels["kubernetes.io/arch"] ? { labels: { "kubernetes.io/arch": labels["kubernetes.io/arch"] } } : {}),
      ...(node.metadata?.deletionTimestamp ? { deletionTimestamp: node.metadata.deletionTimestamp } : {}),
    },
    spec: {
      ...(node.spec?.unschedulable === true ? { unschedulable: true } : {}),
      ...(Array.isArray(node.spec?.taints) && node.spec.taints.length
        ? { taints: (node.spec.taints as ReadonlyArray<KubeObject>).map((t) => ({ effect: t?.effect })) }
        : {}),
    },
    status: {
      ...(readyCond ? { conditions: [{ type: "Ready", status: readyCond.status }] } : {}),
      ...(node.status?.allocatable ? { allocatable: { cpu: node.status.allocatable.cpu, memory: node.status.allocatable.memory, pods: node.status.allocatable.pods } } : {}),
      ...(node.status?.capacity && !node.status?.allocatable
        ? { capacity: { cpu: node.status.capacity.cpu, memory: node.status.capacity.memory, pods: node.status.capacity.pods } }
        : {}),
      ...(images?.length ? { images } : {}),
      ...(internalIpStr ? { internalIP: internalIpStr } : {}),
    },
    ...(internalIpStr ? { internalIP: internalIpStr } : {}),
  }
}

const projectContainers = (list: unknown) =>
  Array.isArray(list)
    ? (list as ReadonlyArray<KubeObject>).map((c) => ({
        ...(typeof c?.image === "string" && c.image ? { image: c.image } : {}),
        ...(c?.resources ? { resources: { ...(c.resources.requests ? { requests: c.resources.requests } : {}), ...(c.resources.limits ? { limits: c.resources.limits } : {}) } } : {}),
      }))
    : undefined

/** Strip bulky pod fields (env, volumes, managedFields) while keeping scheduling, standby, hold, and NameInUse fields. */
export const projectPod = (pod: KubeObject): ProjectedPod => {
  const rawAnns = (pod.metadata?.annotations ?? {}) as Record<string, unknown>
  const annotations: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(rawAnns)) {
    if (k.startsWith("sbxctl.dev/") || k.startsWith("karpenter.sh/")) annotations[k] = v
  }
  const containers = projectContainers(pod.spec?.containers)
  const initContainers = projectContainers(pod.spec?.initContainers)
  const rawStatuses = Array.isArray(pod.status?.containerStatuses) ? (pod.status.containerStatuses as ReadonlyArray<KubeObject>) : undefined
  const statuses = rawStatuses
    ? rawStatuses.map((s) => ({
        ...(s?.state?.running ? { state: { running: {} as Record<string, never> } } : {}),
        ...(!s?.state?.running && s?.state?.waiting
          ? {
              state: {
                waiting: {
                  ...(typeof s.state.waiting.reason === "string" ? { reason: s.state.waiting.reason } : {}),
                  ...(typeof s.state.waiting.message === "string" ? { message: s.state.waiting.message.slice(0, 240) } : {}),
                },
              },
            }
          : {}),
        ...(typeof s?.ready === "boolean" ? { ready: s.ready } : {}),
        ...(typeof s?.restartCount === "number" && Number.isFinite(s.restartCount) ? { restartCount: s.restartCount } : {}),
      }))
    : undefined
  const readyCond = ((Array.isArray(pod.status?.conditions) ? pod.status.conditions : []) as ReadonlyArray<KubeObject>).find((c) => c?.type === "Ready")
  const uid =
    typeof pod.metadata?.uid === "string" && pod.metadata.uid
      ? pod.metadata.uid
      : typeof pod.uid === "string" && pod.uid
        ? pod.uid
        : undefined
  const podIP =
    typeof pod.status?.podIP === "string" && pod.status.podIP
      ? pod.status.podIP
      : typeof pod.podIP === "string" && pod.podIP
        ? pod.podIP
        : undefined
  const ready =
    readyCond !== undefined
      ? readyCond.status === "True"
      : statuses && statuses.length > 0
        ? statuses.every((s) => (typeof s.ready === "boolean" ? s.ready : Boolean(s.state?.running)))
        : typeof pod.ready === "boolean"
          ? pod.ready
          : false
  const restartCount =
    statuses && statuses.length > 0
      ? statuses.reduce((sum, s) => sum + (typeof s.restartCount === "number" ? s.restartCount : 0), 0)
      : typeof pod.restartCount === "number" && Number.isFinite(pod.restartCount)
        ? pod.restartCount
        : 0
  return {
    kind: "Pod",
    metadata: {
      name: String(pod.metadata?.name ?? ""),
      ...(pod.metadata?.namespace ? { namespace: pod.metadata.namespace } : {}),
      ...(uid ? { uid } : {}),
      ...(pod.metadata?.resourceVersion ? { resourceVersion: String(pod.metadata.resourceVersion) } : {}),
      ...(pod.metadata?.creationTimestamp ? { creationTimestamp: pod.metadata.creationTimestamp } : {}),
      ...(pod.metadata?.deletionTimestamp ? { deletionTimestamp: pod.metadata.deletionTimestamp } : {}),
      ...(pod.metadata?.labels ? { labels: { ...pod.metadata.labels } } : {}),
      ...(Object.keys(annotations).length ? { annotations } : {}),
    },
    spec: {
      ...(pod.spec?.nodeName ? { nodeName: String(pod.spec.nodeName) } : {}),
      ...(pod.spec?.priorityClassName ? { priorityClassName: pod.spec.priorityClassName } : {}),
      ...(pod.spec?.activeDeadlineSeconds !== undefined ? { activeDeadlineSeconds: pod.spec.activeDeadlineSeconds } : {}),
      ...(pod.spec?.nodeSelector ? { nodeSelector: pod.spec.nodeSelector } : {}),
      ...(containers?.length ? { containers } : {}),
      ...(initContainers?.length ? { initContainers } : {}),
    },
    status: {
      ...(pod.status?.phase ? { phase: pod.status.phase } : {}),
      ...(typeof pod.status?.reason === "string" ? { reason: pod.status.reason } : {}),
      ...(typeof pod.status?.message === "string" ? { message: pod.status.message.slice(0, 240) } : {}),
      ...(podIP ? { podIP } : {}),
      ...(pod.status?.startTime ? { startTime: pod.status.startTime } : {}),
      ...(readyCond ? { conditions: [{ type: "Ready", status: readyCond.status }] } : {}),
      ...(statuses?.length ? { containerStatuses: statuses } : {}),
    },
    ...(podIP ? { podIP } : {}),
    ...(uid ? { uid } : {}),
    ready,
    restartCount,
  }
}

export interface InformerK8sSource {
  readonly list: (kind: "node" | "pod") => Promise<{ readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }>
  readonly watch: <T>(
    kind: "node" | "pod",
    opts: {
      readonly signal?: AbortSignal
      readonly initial?: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }
    },
    onEvent: (event: WatchEvent) => T | undefined,
    timeoutMs: number,
  ) => Promise<T | undefined>
}

export interface PlanCreateRequest {
  readonly podName: string
  readonly app: string
  readonly arch: string
  readonly cpu: number
  readonly memoryMiB: number
  readonly image: string
  readonly baseSnapshotKey?: string
  readonly overlayKey?: string
  readonly reserveKey?: string
  readonly reservePriorityClass?: string
  readonly ephemeralDisk?: boolean
  readonly legacyDisk?: boolean
  readonly standbyFilter?: {
    readonly imageHash: string
    readonly diskGiB: number
    readonly standbyCfgHash: string
    readonly legacyStandbyCfgHash?: string
    readonly timeoutSeconds: number
  }
}

export interface ProxyPodInfo {
  readonly podName: string
  readonly podIp: string
  readonly podUid: string
  readonly nodeName?: string
  readonly nodeInternalIp?: string
  readonly ready: boolean
}

export interface ProxyRestartEvent {
  readonly clusterKey: string
  readonly role: "node-proxy" | "snapshot-proxy"
  readonly nodeName: string
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
}

export interface PlanCreateResult extends ScheduleDecision {
  readonly existingPods: ReadonlyArray<KubeObject>
  readonly standbyPods: ReadonlyArray<KubeObject>
  readonly holdPods: ReadonlyArray<KubeObject>
  readonly nodeProxyByNode: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
  readonly blobCacheByNode: Record<string, ProxyPodInfo>
}

// ---------------------------------------------------------------- persistent control-plane registry

interface PodWaiter {
  readonly predicate: (pod: ProjectedPod) => boolean
  readonly resolve: (pod: ProjectedPod | null) => void
  readonly cleanup: () => void
}

interface TrackedProxyPod {
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
  readonly restartCount: number
}

interface ClusterEntry {
  readonly clusterKey: string
  readonly nodesByName: Map<string, ProjectedNode>
  readonly podsByName: Map<string, ProjectedPod>
  fetchedAtMs: number
  readonly nodeImages: Map<string, Set<string>>
  readonly nodeBlobs: Map<string, Set<string>>
  readonly leases: Map<string, InFlightLease>
  readonly podWaiters: Map<string, Set<PodWaiter>>
  readonly proxyPodsByRoleNode: Map<string, TrackedProxyPod>
  informerAc?: AbortController
  informerSynced: boolean
  informerInit?: Promise<boolean>
  nodesForbidden: boolean
  standbyCursor: number
}

export interface ScheduleDecision {
  readonly stale: boolean
  readonly preferredNodes: ReadonlyArray<{ readonly nodeName: string; readonly weight: number; readonly tier: 1 | 2 | 3 }>
  readonly topNode?: string
  readonly standbyOrder: ReadonlyArray<string>
  readonly leasedStandby?: string
  readonly holdOrder?: ReadonlyArray<string>
}

const filterExistingPods = (pods: Iterable<KubeObject>, podName: string): KubeObject[] => {
  const out: KubeObject[] = []
  for (const p of pods) {
    const name = String(p.metadata?.name ?? "")
    const labels = (p.metadata?.labels ?? {}) as Record<string, string>
    if (name === podName || (labels["sbxctl.dev/sandbox"] === podName && labels["sbxctl.dev/role"] === "sandbox")) {
      out.push(p)
    }
  }
  return out
}

const filterStandbyPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] => {
  const out: KubeObject[] = []
  for (const p of pods) {
    const labels = (p.metadata?.labels ?? {}) as Record<string, string>
    if (labels["sbxctl.dev/app"] !== app || labels["sbxctl.dev/role"] !== "standby") continue
    if (reserveKey ? labels[RESERVATION_KEY] !== reserveKey : Boolean(labels[RESERVATION_KEY])) continue
    out.push(p)
  }
  return out
}

const filterHoldPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] => {
  if (!reserveKey) return []
  const out: KubeObject[] = []
  for (const p of pods) {
    const labels = (p.metadata?.labels ?? {}) as Record<string, string>
    if (labels["sbxctl.dev/app"] !== app || labels["sbxctl.dev/role"] !== "reservation") continue
    if (labels[RESERVATION_KEY] !== reserveKey) continue
    out.push(p)
  }
  return out
}

const isNotExpiringAt = (item: KubeObject, nowMs: number) => {
  const expMs = Date.parse(String(item.metadata?.annotations?.["sbxctl.dev/expires"] ?? ""))
  return Number.isNaN(expMs) || expMs - nowMs > 15_000
}

const isReadyStandbyMatch = (item: KubeObject, req: PlanCreateRequest, nowMs: number): boolean => {
  if (item.metadata?.deletionTimestamp) return false
  if (item.status?.phase !== "Running" || !item.status?.podIP) return false
  const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
  if (!statuses.some((s) => s.state?.running)) return false
  const labels = (item.metadata?.labels ?? {}) as Record<string, string>
  if (labels["sbxctl.dev/role"] !== "standby") return false
  if (req.reserveKey ? labels[RESERVATION_KEY] !== req.reserveKey : Boolean(labels[RESERVATION_KEY])) return false
  const sf = req.standbyFilter
  if (sf) {
    if (
      labels["sbxctl.dev/image-hash"] !== sf.imageHash ||
      labels["sbxctl.dev/arch"] !== req.arch ||
      labels["sbxctl.dev/cpu"] !== String(req.cpu) ||
      labels["sbxctl.dev/mem"] !== String(req.memoryMiB) ||
      labels["sbxctl.dev/disk-gib"] !== String(sf.diskGiB) ||
      (labels["sbxctl.dev/standby-cfg"] !== sf.standbyCfgHash &&
        (!sf.legacyStandbyCfgHash || labels["sbxctl.dev/standby-cfg"] !== sf.legacyStandbyCfgHash))
    ) {
      return false
    }
    if (sf.timeoutSeconds > 0 && item.spec?.activeDeadlineSeconds) {
      const startMs = Date.parse(String(item.status?.startTime ?? item.metadata?.creationTimestamp ?? ""))
      const deadlineMs = Number(item.spec.activeDeadlineSeconds) * 1000
      if (!Number.isNaN(startMs) && startMs + deadlineMs - nowMs < sf.timeoutSeconds * 1000) return false
    }
  }
  return isNotExpiringAt(item, nowMs)
}

const isReadyHoldMatch = (item: KubeObject, req: PlanCreateRequest, nowMs: number): boolean => {
  if (!req.reserveKey || item.metadata?.deletionTimestamp) return false
  if (item.status?.phase !== "Running") return false
  const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
  if (statuses.length && !statuses.some((s) => s.state?.running)) return false
  const labels = (item.metadata?.labels ?? {}) as Record<string, string>
  if (labels["sbxctl.dev/role"] !== "reservation" || labels[RESERVATION_KEY] !== req.reserveKey) return false
  if (!isNotExpiringAt(item, nowMs)) return false
  const slotArch = labels["sbxctl.dev/arch"] ?? String(item.spec?.nodeSelector?.["kubernetes.io/arch"] ?? "")
  if (slotArch && slotArch !== req.arch) return false
  if (labels["sbxctl.dev/cpu"] !== undefined && Number(labels["sbxctl.dev/cpu"]) < req.cpu) return false
  if (labels["sbxctl.dev/mem"] !== undefined && Number(labels["sbxctl.dev/mem"]) < req.memoryMiB) return false
  return true
}

const sleepAbortable = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    if (signal.aborted) {
      resolve()
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    signal.addEventListener("abort", onAbort, { once: true })
  })

export const collectProxyPodsByNode = (
  pods: Iterable<ProjectedPod>,
  nodesByName: ReadonlyMap<string, ProjectedNode>,
  app?: string,
): {
  readonly nodeProxyByNode: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
  readonly blobCacheByNode: Record<string, ProxyPodInfo>
} => {
  const nodeProxyByNode: Record<string, ProxyPodInfo> = {}
  const snapshotProxyByNode: Record<string, ProxyPodInfo> = {}
  const blobCacheByNode: Record<string, ProxyPodInfo> = {}
  for (const pod of pods) {
    if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) continue
    const labels = (pod.metadata?.labels ?? {}) as Record<string, string>
    const role = labels["sbxctl.dev/role"]
    if (role !== "node-proxy" && role !== "snapshot-proxy" && role !== "blob-cache") continue
    if (app && labels["sbxctl.dev/app"] && labels["sbxctl.dev/app"] !== app) continue
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    const podName = String(pod.metadata?.name ?? "")
    if (!nodeName || !podName) continue
    const podIp = String(pod.podIP ?? pod.status?.podIP ?? "")
    const podUid = String(pod.uid ?? pod.metadata?.uid ?? "")
    const nodeInternalIp = nodesByName.get(nodeName)?.internalIP
    const candidate: ProxyPodInfo = {
      podName,
      podIp,
      podUid,
      ...(nodeInternalIp ? { nodeInternalIp } : {}),
      ready: Boolean(pod.ready),
    }
    const target = role === "node-proxy" ? nodeProxyByNode : role === "snapshot-proxy" ? snapshotProxyByNode : blobCacheByNode
    const existing = target[nodeName]
    if (!existing || (!existing.ready && candidate.ready) || (!existing.podIp && candidate.podIp)) {
      target[nodeName] = candidate
    }
  }
  return { nodeProxyByNode, snapshotProxyByNode, blobCacheByNode }
}

const parseResourceVersion = (raw: unknown): bigint | null => {
  if (typeof raw === "bigint") return raw
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0) return BigInt(raw)
  if (typeof raw === "string") {
    const s = raw.trim()
    if (/^\d+$/.test(s)) {
      try {
        return BigInt(s)
      } catch {
        return null
      }
    }
  }
  return null
}

const ADVANCED_POD_PHASES = new Set(["Running", "Succeeded", "Failed"])

/**
 * Guard against stale pod updates (e.g. a delayed `POST /pods` response with `Pending` / older
 * `resourceVersion` arriving after a watch `MODIFIED Running` event).
 */
const isStalePodUpdate = (existing: ProjectedPod, incoming: ProjectedPod): boolean => {
  const curUid = existing.uid ?? (typeof existing.metadata?.uid === "string" ? existing.metadata.uid : undefined)
  const newUid = incoming.uid ?? (typeof incoming.metadata?.uid === "string" ? incoming.metadata.uid : undefined)
  if (curUid && newUid && curUid !== newUid) return false

  const curRv = parseResourceVersion(existing.metadata?.resourceVersion)
  const newRv = parseResourceVersion(incoming.metadata?.resourceVersion)
  if (curRv !== null && newRv !== null && newRv < curRv) return true

  const curPhase = typeof existing.status?.phase === "string" ? existing.status.phase : ""
  const newPhase = typeof incoming.status?.phase === "string" ? incoming.status.phase : ""
  if (ADVANCED_POD_PHASES.has(curPhase) && newPhase === "Pending") return true

  return false
}

const isStandbyRole = (pod: KubeObject): boolean =>
  !pod.metadata?.deletionTimestamp &&
  !isTerminalPod(pod) &&
  (pod.metadata?.labels as Record<string, string> | undefined)?.["sbxctl.dev/role"] === "standby"

export class NitroSchedulerRegistry {
  private readonly clusters = new Map<string, ClusterEntry>()
  private readonly standbyLeases = new Map<string, number>()
  private readonly proxyRestartListeners = new Set<(ev: ProxyRestartEvent) => void>()
  private readonly snapshotTtlMs: number
  private readonly leaseTtlMs: number
  private readonly standbyLeaseTtlMs: number

  constructor(
    options: {
      readonly snapshotTtlMs?: number
      readonly leaseTtlMs?: number
      readonly standbyLeaseTtlMs?: number
    } = {},
  ) {
    this.snapshotTtlMs = options.snapshotTtlMs ?? DEFAULT_SNAPSHOT_TTL_MS
    this.leaseTtlMs = options.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS
    this.standbyLeaseTtlMs = options.standbyLeaseTtlMs ?? DEFAULT_STANDBY_LEASE_TTL_MS
  }

  private standbyLeaseKey(clusterKey: string, podName: string): string {
    return `${clusterKey}\0${podName}`
  }

  private pruneExpiredStandbyLeases(nowMs: number): void {
    for (const [key, expiresAtMs] of this.standbyLeases) {
      if (expiresAtMs <= nowMs) this.standbyLeases.delete(key)
    }
  }

  private activeLeasedStandbyNames(clusterKey: string, nowMs: number): Set<string> {
    this.pruneExpiredStandbyLeases(nowMs)
    const prefix = `${clusterKey}\0`
    const leased = new Set<string>()
    for (const key of this.standbyLeases.keys()) {
      if (key.startsWith(prefix)) leased.add(key.slice(prefix.length))
    }
    return leased
  }

  private pruneStaleStandbyLeasesForEntry(entry: ClusterEntry): void {
    const prefix = `${entry.clusterKey}\0`
    for (const key of [...this.standbyLeases.keys()]) {
      if (!key.startsWith(prefix)) continue
      const podName = key.slice(prefix.length)
      const pod = entry.podsByName.get(podName)
      if (!pod || !isStandbyRole(pod)) this.standbyLeases.delete(key)
    }
  }

  /** Explicitly release/expire an in-flight warm-standby claim lease (e.g. after 409 or failed claim). */
  releaseStandbyLease(clusterKey: string, podName: string): void {
    if (!clusterKey || !podName) return
    this.standbyLeases.delete(this.standbyLeaseKey(clusterKey, podName))
  }

  private entry(clusterKey: string): ClusterEntry {
    let found = this.clusters.get(clusterKey)
    if (!found) {
      found = {
        clusterKey,
        nodesByName: new Map(),
        podsByName: new Map(),
        fetchedAtMs: 0,
        nodeImages: new Map(),
        nodeBlobs: new Map(),
        leases: new Map(),
        podWaiters: new Map(),
        proxyPodsByRoleNode: new Map(),
        informerSynced: false,
        nodesForbidden: false,
        standbyCursor: 0,
      }
      this.clusters.set(clusterKey, found)
    }
    return found
  }

  private notifyPodWaiters(entry: ClusterEntry, podName: string, pod: ProjectedPod) {
    const waiters = entry.podWaiters.get(podName)
    if (!waiters || waiters.size === 0) return
    for (const waiter of [...waiters]) {
      let matched = false
      try {
        matched = waiter.predicate(pod)
      } catch {
        matched = false
      }
      if (matched) {
        waiter.cleanup()
        waiter.resolve(pod)
      }
    }
  }

  private clearPodWaiters(entry: ClusterEntry) {
    for (const waiters of [...entry.podWaiters.values()]) {
      for (const waiter of [...waiters]) {
        waiter.cleanup()
        waiter.resolve(null)
      }
    }
    entry.podWaiters.clear()
  }

  private trackProxyPod(entry: ClusterEntry, pod: ProjectedPod) {
    if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) return
    const labels = (pod.metadata?.labels ?? {}) as Record<string, string>
    const role = labels["sbxctl.dev/role"]
    if (role !== "node-proxy" && role !== "snapshot-proxy") return
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    const podName = String(pod.metadata?.name ?? "")
    const podUid = String(pod.uid ?? pod.metadata?.uid ?? "")
    const podIp = String(pod.podIP ?? pod.status?.podIP ?? "")
    if (!nodeName || !podName || !podUid) return
    const key = `${role}:${nodeName}`
    const prev = entry.proxyPodsByRoleNode.get(key)
    if (!prev) {
      entry.proxyPodsByRoleNode.set(key, { podName, podUid, podIp, restartCount: pod.restartCount })
      return
    }
    const uidChanged = prev.podUid !== podUid
    const containerRestarted = prev.podUid === podUid && pod.restartCount > prev.restartCount
    if (!uidChanged && !containerRestarted) {
      if (podIp && podIp !== prev.podIp) {
        entry.proxyPodsByRoleNode.set(key, { podName, podUid, podIp, restartCount: pod.restartCount })
      }
      return
    }
    // Wait until the restarted/replacement pod has a PodIP and is ready before emitting re-sync.
    if (!podIp || !pod.ready) return
    entry.proxyPodsByRoleNode.set(key, { podName, podUid, podIp, restartCount: pod.restartCount })
    const ev: ProxyRestartEvent = {
      clusterKey: entry.clusterKey,
      role,
      nodeName,
      podName,
      podUid,
      podIp,
    }
    for (const cb of [...this.proxyRestartListeners]) {
      try {
        cb(ev)
      } catch {
        // Listener errors must never disrupt the informer watch loop.
      }
    }
  }

  /** Register a listener called whenever a `node-proxy` or `snapshot-proxy` DaemonSet pod restarts or is replaced on a node. */
  onProxyRestart(cb: (ev: ProxyRestartEvent) => void): () => void {
    this.proxyRestartListeners.add(cb)
    return () => {
      this.proxyRestartListeners.delete(cb)
    }
  }

  /**
   * Wait in-memory on pod watch/upsert updates until `predicate(pod)` returns true, or return `null` on timeout/abort.
   * Resolves immediately if the cached pod already satisfies `predicate`.
   */
  waitForPod(
    clusterKey: string,
    podName: string,
    predicate: (pod: ProjectedPod) => boolean,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<ProjectedPod | null> {
    const entry = this.entry(clusterKey)
    const existing = entry.podsByName.get(podName)
    if (existing) {
      let matched = false
      try {
        matched = predicate(existing)
      } catch {
        matched = false
      }
      if (matched) return Promise.resolve(existing)
    }
    if (signal?.aborted || timeoutMs <= 0) return Promise.resolve(null)
    return new Promise<ProjectedPod | null>((resolve) => {
      let settled = false
      const settle = (value: ProjectedPod | null) => {
        if (settled) return
        settled = true
        resolve(value)
      }
      const onAbort = () => {
        waiter.cleanup()
        settle(null)
      }
      const timer = setTimeout(() => {
        waiter.cleanup()
        settle(null)
      }, timeoutMs)
      timer.unref?.()
      const waiter: PodWaiter = {
        predicate,
        resolve: settle,
        cleanup: () => {
          clearTimeout(timer)
          signal?.removeEventListener("abort", onAbort)
          const set = entry.podWaiters.get(podName)
          if (set) {
            set.delete(waiter)
            if (set.size === 0) entry.podWaiters.delete(podName)
          }
        },
      }
      let set = entry.podWaiters.get(podName)
      if (!set) entry.podWaiters.set(podName, (set = new Set()))
      set.add(waiter)
      signal?.addEventListener("abort", onAbort, { once: true })
    })
  }

  /** Lookup cached node internal IP (if projected from `node.status.addresses`). */
  getNodeInternalIp(clusterKey: string, nodeName: string): string | undefined {
    return this.clusters.get(clusterKey)?.nodesByName.get(nodeName)?.internalIP
  }

  /** Current node-proxy, snapshot-proxy, and blob-cache pods keyed by nodeName from cached informer state. */
  getProxyPods(
    clusterKey: string,
    app?: string,
  ): {
    readonly nodeProxyByNode: Record<string, ProxyPodInfo>
    readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
    readonly blobCacheByNode: Record<string, ProxyPodInfo>
  } {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
    return collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app)
  }

  /**
   * Find a ready peer node's `blob-cache` pod (excluding `excludeNodeName`) known to hold `blobKey`.
   * Enables intra-AZ peer-to-peer pull-through (Local NVMe -> Peer Node -> S3).
   */
  findPeerBlobHost(clusterKey: string, blobKey: string, excludeNodeName?: string, app?: string): ProxyPodInfo | null {
    const normalizedKey = blobKey.trim().replace(/^\/+/, "")
    if (!normalizedKey) return null
    const entry = this.clusters.get(clusterKey)
    if (!entry) return null
    const { blobCacheByNode } = collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app)
    const candidates: string[] = []
    for (const [nodeName, blobs] of entry.nodeBlobs) {
      if (excludeNodeName && nodeName === excludeNodeName) continue
      if (!blobs.has(blobKey) && !blobs.has(normalizedKey)) continue
      const cachePod = blobCacheByNode[nodeName]
      if (cachePod && cachePod.ready && cachePod.podIp) candidates.push(nodeName)
    }
    if (!candidates.length) {
      for (const [nodeName, cachePod] of Object.entries(blobCacheByNode)) {
        if (excludeNodeName && nodeName === excludeNodeName) continue
        if (!cachePod.ready || !cachePod.podIp) continue
        for (const pod of entry.podsByName.values()) {
          if (pod.spec?.nodeName !== nodeName) continue
          const anns = pod.metadata?.annotations ?? {}
          if (
            anns[BASE_SNAPSHOT_ANN] === blobKey ||
            anns[BASE_SNAPSHOT_ANN] === normalizedKey ||
            anns[OVERLAY_ANN] === blobKey ||
            anns[OVERLAY_ANN] === normalizedKey
          ) {
            candidates.push(nodeName)
            break
          }
        }
      }
    }
    if (!candidates.length) return null
    candidates.sort()
    const pickedNode = candidates[0]!
    const picked = blobCacheByNode[pickedNode]
    return picked ? { ...picked, nodeName: pickedNode } : null
  }

  /** List all ready `blob-cache` DaemonSet pods across cluster nodes (with `nodeName` populated) for pre-warming. */
  listBlobCacheNodes(clusterKey: string, app?: string): ProxyPodInfo[] {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return []
    const { blobCacheByNode } = collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app)
    return Object.entries(blobCacheByNode)
      .filter(([, info]) => info.ready && Boolean(info.podName))
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([nodeName, info]) => ({ ...info, nodeName }))
  }

  private pruneExpiredLeases(entry: ClusterEntry, nowMs: number) {
    for (const [podName, lease] of entry.leases) {
      if (lease.expiresAtMs <= nowMs) entry.leases.delete(podName)
    }
  }

  private rememberNodeFromPod(entry: ClusterEntry, pod: KubeObject) {
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    if (!nodeName) return
    const imgs = entry.nodeImages.get(nodeName) ?? new Set<string>()
    for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
      for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
        if (typeof c?.image === "string" && c.image) imgs.add(c.image)
      }
    }
    if (imgs.size) entry.nodeImages.set(nodeName, imgs)
    const anns = pod.metadata?.annotations ?? {}
    const blobs = entry.nodeBlobs.get(nodeName) ?? new Set<string>()
    for (const key of [anns[BASE_SNAPSHOT_ANN], anns[OVERLAY_ANN]]) {
      if (typeof key === "string" && key) blobs.add(key)
    }
    if (blobs.size) entry.nodeBlobs.set(nodeName, blobs)
  }

  private applyNodeEvent(entry: ClusterEntry, ev: WatchEvent) {
    entry.fetchedAtMs = Date.now()
    if (ev.type === "INITIAL") {
      entry.nodesByName.clear()
      const present = new Set<string>()
      for (const raw of ev.items) {
        const node = projectNode(raw)
        const name = String(node.metadata?.name ?? "")
        if (!name) continue
        present.add(name)
        entry.nodesByName.set(name, node)
        entry.nodeImages.set(name, nodeCachedImages(node, [], entry.nodeImages.get(name)))
      }
      for (const nodeName of entry.nodeImages.keys()) if (!present.has(nodeName)) entry.nodeImages.delete(nodeName)
      for (const nodeName of entry.nodeBlobs.keys()) if (!present.has(nodeName)) entry.nodeBlobs.delete(nodeName)
      for (const [podName, lease] of entry.leases) if (!present.has(lease.nodeName)) entry.leases.delete(podName)
      return
    }
    const node = projectNode(ev.object)
    const name = String(node.metadata?.name ?? "")
    if (!name) return
    if (ev.type === "DELETED") {
      entry.nodesByName.delete(name)
      entry.nodeImages.delete(name)
      entry.nodeBlobs.delete(name)
      for (const [podName, lease] of entry.leases) if (lease.nodeName === name) entry.leases.delete(podName)
    } else {
      entry.nodesByName.set(name, node)
      entry.nodeImages.set(name, nodeCachedImages(node, [], entry.nodeImages.get(name)))
    }
  }

  private applyPodEvent(entry: ClusterEntry, ev: WatchEvent) {
    entry.fetchedAtMs = Date.now()
    if (ev.type === "INITIAL") {
      entry.podsByName.clear()
      for (const raw of ev.items) {
        const pod = projectPod(raw)
        const name = String(pod.metadata?.name ?? "")
        if (!name) continue
        entry.podsByName.set(name, pod)
        this.rememberNodeFromPod(entry, pod)
        this.trackProxyPod(entry, pod)
        this.notifyPodWaiters(entry, name, pod)
      }
      this.pruneStaleStandbyLeasesForEntry(entry)
      return
    }
    const pod = projectPod(ev.object)
    const name = String(pod.metadata?.name ?? "")
    if (!name) return
    if (ev.type === "DELETED") {
      entry.podsByName.delete(name)
      entry.leases.delete(name)
      this.standbyLeases.delete(this.standbyLeaseKey(entry.clusterKey, name))
    } else {
      const existing = entry.podsByName.get(name)
      if (existing && isStalePodUpdate(existing, pod)) return
      entry.podsByName.set(name, pod)
      this.rememberNodeFromPod(entry, pod)
      if (pod.spec?.nodeName) entry.leases.delete(name)
      if (!isStandbyRole(pod)) this.standbyLeases.delete(this.standbyLeaseKey(entry.clusterKey, name))
      this.trackProxyPod(entry, pod)
      this.notifyPodWaiters(entry, name, pod)
    }
  }

  /**
   * Start (single-flight) background Kubernetes `watch("node")` + `watch("pod")` informers for `clusterKey`.
   * Once synced, `isSnapshotFresh`, `schedule`, and `planCreate` serve directly from live projected maps (<1ms).
   */
  ensureInformer(clusterKey: string, source: InformerK8sSource): Promise<boolean> {
    const entry = this.entry(clusterKey)
    if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) {
      return Promise.resolve(true)
    }
    if (entry.informerInit) return entry.informerInit
    const init = (async () => {
      const [nodesRes, podsRes] = await Promise.all([
        source.list("node").catch(() => null),
        source.list("pod").catch(() => null),
      ])
      if (!podsRes) return false
      entry.nodesForbidden = nodesRes === null
      this.updateSnapshot(clusterKey, nodesRes?.items ?? [], podsRes.items)
      entry.informerSynced = true

      const ac = new AbortController()
      entry.informerAc = ac
      const runLoop = (kind: "node" | "pod", initialRes: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }) => {
        void (async () => {
          let seeded: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string } | undefined = initialRes
          let backoffMs = 200
          let consecutiveErrors = 0
          while (!ac.signal.aborted) {
            let sawEvent = false
            try {
              await source.watch(
                kind,
                { signal: ac.signal, ...(seeded ? { initial: seeded } : {}) },
                (ev) => {
                  sawEvent = true
                  consecutiveErrors = 0
                  if (kind === "pod" && !entry.informerSynced) entry.informerSynced = true
                  if (kind === "node") this.applyNodeEvent(entry, ev)
                  else this.applyPodEvent(entry, ev)
                  return undefined
                },
                300_000,
              )
              seeded = undefined
              if (sawEvent) consecutiveErrors = 0
            } catch {
              seeded = undefined
              consecutiveErrors++
              if (consecutiveErrors >= 2) {
                entry.informerSynced = false
              }
            }
            if (ac.signal.aborted) break
            backoffMs = sawEvent ? 200 : Math.min(5_000, backoffMs * 2)
            const jitter = Math.floor(Math.random() * Math.max(50, backoffMs * 0.25))
            await sleepAbortable(backoffMs + jitter, ac.signal)
          }
        })()
      }
      runLoop("pod", podsRes)
      if (nodesRes) runLoop("node", nodesRes)
      return true
    })().finally(() => {
      if (entry.informerInit === init) entry.informerInit = undefined
    })
    entry.informerInit = init
    return init
  }

  stopInformer(clusterKey?: string): void {
    if (clusterKey) {
      const entry = this.clusters.get(clusterKey)
      if (!entry) return
      entry.informerAc?.abort()
      entry.informerAc = undefined
      entry.informerSynced = false
      this.clearPodWaiters(entry)
      return
    }
    for (const entry of this.clusters.values()) {
      entry.informerAc?.abort()
      entry.informerAc = undefined
      entry.informerSynced = false
      this.clearPodWaiters(entry)
    }
  }

  stop(): void {
    this.stopInformer()
  }

  isSnapshotFresh(clusterKey: string, nowMs = Date.now()): boolean {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return false
    if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) return true
    return entry.fetchedAtMs > 0 && nowMs - entry.fetchedAtMs <= this.snapshotTtlMs
  }

  updateSnapshot(clusterKey: string, nodes: ReadonlyArray<KubeObject>, pods: ReadonlyArray<KubeObject>, nowMs = Date.now()): void {
    const entry = this.entry(clusterKey)
    const projNodes = nodes.map(projectNode)
    const projPods = pods.map(projectPod)
    entry.nodesByName.clear()
    for (const node of projNodes) {
      const name = String(node.metadata?.name ?? "")
      if (name) entry.nodesByName.set(name, node)
    }
    entry.podsByName.clear()
    for (const pod of projPods) {
      const name = String(pod.metadata?.name ?? "")
      if (name) {
        entry.podsByName.set(name, pod)
        this.trackProxyPod(entry, pod)
        this.notifyPodWaiters(entry, name, pod)
      }
    }
    entry.fetchedAtMs = nowMs

    const present = new Set<string>()
    const { byNode } = groupPodsByNode(projPods)
    for (const node of projNodes) {
      const nodeName = typeof node.metadata?.name === "string" ? node.metadata.name : ""
      if (!nodeName) continue
      present.add(nodeName)
      const podsOnNode = byNode.get(nodeName) ?? []
      entry.nodeImages.set(nodeName, nodeCachedImages(node, podsOnNode, entry.nodeImages.get(nodeName)))
      entry.nodeBlobs.set(nodeName, nodeCachedBlobs(podsOnNode, entry.nodeBlobs.get(nodeName)))
    }
    if (projNodes.length > 0 || !entry.nodesForbidden) {
      for (const nodeName of entry.nodeImages.keys()) if (!present.has(nodeName)) entry.nodeImages.delete(nodeName)
      for (const nodeName of entry.nodeBlobs.keys()) if (!present.has(nodeName)) entry.nodeBlobs.delete(nodeName)
      for (const [podName, lease] of entry.leases) if (!present.has(lease.nodeName)) entry.leases.delete(podName)
    }
    this.pruneStaleStandbyLeasesForEntry(entry)
  }

  /** Incrementally upsert a single pod into cached state (avoids full snapshot invalidation). */
  upsertPod(clusterKey: string, pod: KubeObject): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    const proj = projectPod(pod)
    const name = String(proj.metadata?.name ?? "")
    if (!name) return
    const existing = entry.podsByName.get(name)
    if (existing && isStalePodUpdate(existing, proj)) return
    entry.podsByName.set(name, proj)
    this.rememberNodeFromPod(entry, proj)
    if (proj.spec?.nodeName) entry.leases.delete(name)
    if (!isStandbyRole(proj)) this.standbyLeases.delete(this.standbyLeaseKey(clusterKey, name))
    this.trackProxyPod(entry, proj)
    this.notifyPodWaiters(entry, name, proj)
  }

  /** Incrementally remove a pod (or all pods labelled with `sbxctl.dev/sandbox=podName`) from cached state. */
  removePod(clusterKey: string, podName: string, bySandbox = false): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    entry.leases.delete(podName)
    entry.podsByName.delete(podName)
    this.standbyLeases.delete(this.standbyLeaseKey(clusterKey, podName))
    if (bySandbox) {
      for (const [name, p] of entry.podsByName) {
        if (p.metadata?.labels?.["sbxctl.dev/sandbox"] === podName) {
          entry.podsByName.delete(name)
          this.standbyLeases.delete(this.standbyLeaseKey(clusterKey, name))
        }
      }
    }
  }

  schedule(
    clusterKey: string,
    request: ScheduleRequest,
    options: {
      readonly snapshot?: { readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> }
      readonly reserveLease?: boolean
      readonly reserveStandbyLease?: boolean
      readonly nowMs?: number
    } = {},
  ): ScheduleDecision {
    const nowMs = options.nowMs ?? Date.now()
    if (options.snapshot) {
      this.updateSnapshot(clusterKey, options.snapshot.nodes, options.snapshot.pods, nowMs)
    } else if (!this.isSnapshotFresh(clusterKey, nowMs)) {
      return { stale: true, preferredNodes: [], standbyOrder: [] }
    }

    const entry = this.entry(clusterKey)
    this.pruneExpiredLeases(entry, nowMs)
    const leasedStandby = this.activeLeasedStandbyNames(clusterKey, nowMs)
    const nodes = [...entry.nodesByName.values()]
    const pods = [...entry.podsByName.values()]
    const state: NodeHistoryState = { images: entry.nodeImages, blobs: entry.nodeBlobs, leases: [...entry.leases.values()] }
    const ranked = rankNodes(nodes, pods, request, state)
    const shouldReserveStandby = options.reserveStandbyLease ?? options.reserveLease !== false
    const rrOffset = shouldReserveStandby && request.standbyCandidates?.length ? entry.standbyCursor++ : 0
    const standby = request.standbyCandidates?.length
      ? rankStandbyCandidates(request.standbyCandidates, pods, request, state, {
          leasedNames: leasedStandby,
          roundRobinOffset: rrOffset,
        })
      : []
    const holds = request.holdCandidates?.length
      ? rankHoldCandidates(request.holdCandidates, nodes, pods, request, state)
      : []

    let leasedStandbyName: string | undefined
    if (shouldReserveStandby && standby.length > 0) {
      const topStandby = standby[0]!
      if (!leasedStandby.has(topStandby.name)) {
        this.standbyLeases.set(this.standbyLeaseKey(clusterKey, topStandby.name), nowMs + this.standbyLeaseTtlMs)
        leasedStandbyName = topStandby.name
      }
    }

    const topNode = ranked[0]?.nodeName
    if (topNode && options.reserveLease !== false) {
      entry.leases.set(request.podName, {
        podName: request.podName,
        nodeName: topNode,
        cpuMilli: request.cpuMilli,
        memoryMiB: request.memoryMiB,
        expiresAtMs: nowMs + this.leaseTtlMs,
      })
    }

    return {
      stale: false,
      preferredNodes: ranked.map(({ nodeName, weight, tier }) => ({ nodeName, weight, tier })),
      ...(topNode ? { topNode } : {}),
      standbyOrder: standby.map((s) => s.name),
      ...(leasedStandbyName ? { leasedStandby: leasedStandbyName } : {}),
      ...(holds.length ? { holdOrder: holds.map((h) => h.name) } : {}),
    }
  }

  /**
   * One-shot Wave-1 planner: returns existing pods (`NameInUse`), matching standby/hold pools, and
   * locality-ranked nodes from the cached/informer state in <1ms without extra K8s LIST/GET calls.
   */
  planCreate(
    clusterKey: string,
    request: PlanCreateRequest,
    options: {
      readonly snapshot?: { readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> }
      readonly reserveLease?: boolean
      readonly nowMs?: number
    } = {},
  ): PlanCreateResult {
    const nowMs = options.nowMs ?? Date.now()
    if (options.snapshot) {
      this.updateSnapshot(clusterKey, options.snapshot.nodes, options.snapshot.pods, nowMs)
    } else if (!this.isSnapshotFresh(clusterKey, nowMs)) {
      return {
        stale: true,
        existingPods: [],
        standbyPods: [],
        holdPods: [],
        nodeProxyByNode: {},
        snapshotProxyByNode: {},
        blobCacheByNode: {},
        preferredNodes: [],
        standbyOrder: [],
      }
    }

    const entry = this.entry(clusterKey)
    const allPods = [...entry.podsByName.values()]
    const existingPods = filterExistingPods(allPods, request.podName)
    const standbyPods =
      request.ephemeralDisk !== false && !request.legacyDisk
        ? filterStandbyPods(allPods, request.app, request.reserveKey)
        : []
    const holdPods = filterHoldPods(allPods, request.app, request.reserveKey)
    const { nodeProxyByNode, snapshotProxyByNode, blobCacheByNode } = collectProxyPodsByNode(allPods, entry.nodesByName, request.app)

    const toCandidate = (item: KubeObject): StandbyCandidate => ({
      name: String(item.metadata?.name ?? ""),
      ...(item.spec?.nodeName ? { nodeName: String(item.spec.nodeName) } : {}),
      createdAtMs: Date.parse(String(item.metadata?.creationTimestamp ?? "")) || 0,
    })
    const readyStandby = standbyPods.filter((p) => isReadyStandbyMatch(p, request, nowMs)).map(toCandidate)
    const readyHolds = holdPods.filter((p) => isReadyHoldMatch(p, request, nowMs)).map(toCandidate)

    const decision = this.schedule(
      clusterKey,
      {
        podName: request.podName,
        arch: request.arch,
        cpuMilli: Math.round(request.cpu * 1000),
        memoryMiB: request.memoryMiB,
        image: request.image,
        ...(request.baseSnapshotKey ? { baseSnapshotKey: request.baseSnapshotKey } : {}),
        ...(request.overlayKey ? { overlayKey: request.overlayKey } : {}),
        ...(request.reservePriorityClass ? { reservePriorityClass: request.reservePriorityClass } : {}),
        ...(readyStandby.length ? { standbyCandidates: readyStandby } : {}),
        ...(readyHolds.length ? { holdCandidates: readyHolds } : {}),
      },
      {
        reserveLease: options.reserveLease ?? (!request.reserveKey && readyStandby.length === 0),
        reserveStandbyLease: options.reserveLease !== false && existingPods.length === 0,
        nowMs,
      },
    )

    const orderIdx = new Map(decision.standbyOrder.map((name, idx) => [name, idx]))
    const orderedStandbyPods =
      standbyPods.length > 1 && orderIdx.size > 0
        ? [...standbyPods].sort((a, b) => {
            const ai = orderIdx.get(String(a.metadata?.name ?? ""))
            const bi = orderIdx.get(String(b.metadata?.name ?? ""))
            if (ai !== undefined && bi !== undefined) return ai - bi
            if (ai !== undefined) return -1
            if (bi !== undefined) return 1
            return 0
          })
        : standbyPods

    return {
      ...decision,
      existingPods,
      standbyPods: orderedStandbyPods,
      holdPods,
      nodeProxyByNode,
      snapshotProxyByNode,
      blobCacheByNode,
    }
  }

  report(
    clusterKey: string,
    data: {
      readonly podName?: string
      readonly nodeName?: string
      readonly image?: string
      readonly blobs?: ReadonlyArray<string>
      readonly releaseLease?: boolean
      readonly pod?: KubeObject
    },
  ): void {
    const entry = this.entry(clusterKey)
    if (data.podName && data.releaseLease !== false) entry.leases.delete(data.podName)
    if (data.pod) this.upsertPod(clusterKey, data.pod)
    if (!data.nodeName) return
    if (data.image) {
      let set = entry.nodeImages.get(data.nodeName)
      if (!set) entry.nodeImages.set(data.nodeName, (set = new Set()))
      set.add(data.image)
    }
    if (data.blobs?.length) {
      let set = entry.nodeBlobs.get(data.nodeName)
      if (!set) entry.nodeBlobs.set(data.nodeName, (set = new Set()))
      for (const blob of data.blobs) if (blob) set.add(blob)
    }
  }

  /**
   * Release a pod's lease and remove its cached pods incrementally (avoiding thundering-herd snapshot
   * invalidations on `stop()`). Only wipes `fetchedAtMs` when no `podName` is specified and no informer is synced.
   */
  invalidate(clusterKey: string, podName?: string): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    if (podName) {
      this.removePod(clusterKey, podName, true)
      return
    }
    if (!entry.informerSynced) entry.fetchedAtMs = 0
  }

  /** Test inspection helper. */
  snapshotState(clusterKey: string) {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return null
    return {
      fetchedAtMs: entry.fetchedAtMs,
      informerSynced: entry.informerSynced,
      nodeCount: entry.nodesByName.size,
      podCount: entry.podsByName.size,
      leases: [...entry.leases.values()],
      standbyLeases: [...this.activeLeasedStandbyNames(clusterKey, Date.now())],
      images: Object.fromEntries([...entry.nodeImages.entries()].map(([k, v]) => [k, [...v]])),
      blobs: Object.fromEntries([...entry.nodeBlobs.entries()].map(([k, v]) => [k, [...v]])),
    }
  }
}

// ---------------------------------------------------------------- in-process seam & loopback HTTP RPC

let inProcessScheduler: NitroSchedulerRegistry | null = null

/** Register an in-process `NitroSchedulerRegistry` (used by `sbx serve` in-process mode to skip loopback HTTP). */
export const setInProcessNitroScheduler = (registry: NitroSchedulerRegistry | null): void => {
  inProcessScheduler = registry
}

/** Current in-process `NitroSchedulerRegistry`, or null when running out-of-process. */
export const getInProcessNitroScheduler = (): NitroSchedulerRegistry | null => inProcessScheduler

const authOk = (header: string | null, expected: string): boolean => {
  const m = /^Bearer\s+(\S+)$/i.exec(header ?? "")
  if (!m) return false
  const a = Buffer.from(m[1]!, "utf8")
  const b = Buffer.from(expected, "utf8")
  return a.length === b.length && timingSafeEqual(a, b)
}

/** Loopback-only HTTP server hosted inside `sbx serve` for child `sbx` invocations. */
export const startNitroSchedulerServer = (
  options: {
    readonly snapshotTtlMs?: number
    readonly leaseTtlMs?: number
    readonly standbyLeaseTtlMs?: number
  } = {},
) => {
  const token = randomBytes(32).toString("hex")
  const registry = new NitroSchedulerRegistry(options)
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } })

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      if (!authOk(request.headers.get("authorization"), token)) return json({ error: "unauthorized" }, 401)
      const url = new URL(request.url)
      if (request.method === "GET" && url.pathname === "/v1/snapshot-fresh") {
        const clusterKey = url.searchParams.get("clusterKey") ?? ""
        return json({ fresh: Boolean(clusterKey) && registry.isSnapshotFresh(clusterKey) })
      }
      if (request.method !== "POST") return json({ error: "not found" }, 404)
      let body: Record<string, any>
      try {
        body = (await request.json()) as Record<string, any>
      } catch {
        return json({ error: "invalid JSON" }, 400)
      }
      const clusterKey = typeof body.clusterKey === "string" ? body.clusterKey : ""
      if (!clusterKey) return json({ error: "clusterKey required" }, 400)
      if (url.pathname === "/v1/schedule") {
        return json(
          registry.schedule(clusterKey, body.request as ScheduleRequest, {
            ...(body.snapshot ? { snapshot: body.snapshot } : {}),
            ...(typeof body.reserveLease === "boolean" ? { reserveLease: body.reserveLease } : {}),
          }),
        )
      }
      if (url.pathname === "/v1/plan-create") {
        return json(
          registry.planCreate(clusterKey, body.request as PlanCreateRequest, {
            ...(body.snapshot ? { snapshot: body.snapshot } : {}),
            ...(typeof body.reserveLease === "boolean" ? { reserveLease: body.reserveLease } : {}),
          }),
        )
      }
      if (url.pathname === "/v1/report") {
        registry.report(clusterKey, body)
        return json({ ok: true })
      }
      if (url.pathname === "/v1/pod-event") {
        if (body.op === "upsert" && body.pod) registry.upsertPod(clusterKey, body.pod)
        else if (body.op === "remove" && typeof body.podName === "string") {
          registry.removePod(clusterKey, body.podName, body.bySandbox === true)
        }
        return json({ ok: true })
      }
      if (url.pathname === "/v1/invalidate") {
        registry.invalidate(clusterKey, typeof body.podName === "string" ? body.podName : undefined)
        return json({ ok: true })
      }
      if (url.pathname === "/v1/standby-lease-release") {
        const podName = typeof body.podName === "string" ? body.podName : ""
        if (!podName) return json({ error: "podName required" }, 400)
        registry.releaseStandbyLease(clusterKey, podName)
        return json({ ok: true })
      }
      if (url.pathname === "/v1/peer-blob") {
        const blobKey = typeof body.blobKey === "string" ? body.blobKey : ""
        if (!blobKey) return json({ error: "blobKey required" }, 400)
        const excludeNodeName = typeof body.excludeNodeName === "string" ? body.excludeNodeName : undefined
        const app = typeof body.app === "string" ? body.app : undefined
        return json({ peer: registry.findPeerBlobHost(clusterKey, blobKey, excludeNodeName, app) })
      }
      if (url.pathname === "/v1/blob-cache-nodes") {
        const app = typeof body.app === "string" ? body.app : undefined
        return json({ nodes: registry.listBlobCacheNodes(clusterKey, app) })
      }
      return json({ error: "not found" }, 404)
    },
  })

  return {
    url: `http://127.0.0.1:${server.port}`,
    token,
    registry,
    stop: () => {
      registry.stop()
      server.stop(true)
    },
  }
}

export interface NitroSchedulerClient {
  readonly isSnapshotFresh: (clusterKey: string) => Promise<boolean>
  readonly ensureInformer?: (clusterKey: string, source: InformerK8sSource) => Promise<boolean>
  readonly schedule: (
    clusterKey: string,
    request: ScheduleRequest,
    options?: {
      readonly snapshot?: { readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> }
      readonly reserveLease?: boolean
    },
  ) => Promise<ScheduleDecision | null>
  readonly planCreate: (
    clusterKey: string,
    request: PlanCreateRequest,
    options?: {
      readonly snapshot?: { readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> }
      readonly reserveLease?: boolean
    },
  ) => Promise<PlanCreateResult | null>
  readonly report: (
    clusterKey: string,
    data: {
      readonly podName?: string
      readonly nodeName?: string
      readonly image?: string
      readonly blobs?: ReadonlyArray<string>
      readonly releaseLease?: boolean
      readonly pod?: KubeObject
    },
  ) => Promise<void>
  readonly upsertPod: (clusterKey: string, pod: KubeObject) => Promise<void>
  readonly removePod: (clusterKey: string, podName: string, bySandbox?: boolean) => Promise<void>
  readonly invalidate: (clusterKey: string, podName?: string) => Promise<void>
  readonly releaseStandbyLease: (clusterKey: string, podName: string) => Promise<void>
  readonly waitForPod?: (
    clusterKey: string,
    podName: string,
    predicate: (pod: ProjectedPod) => boolean,
    timeoutMs: number,
    signal?: AbortSignal,
  ) => Promise<ProjectedPod | null>
  readonly onProxyRestart?: (cb: (ev: ProxyRestartEvent) => void) => () => void
  readonly getProxyPods?: (
    clusterKey: string,
    app?: string,
  ) => {
    readonly nodeProxyByNode: Record<string, ProxyPodInfo>
    readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
    readonly blobCacheByNode: Record<string, ProxyPodInfo>
  }
  readonly findPeerBlobHost?: (
    clusterKey: string,
    blobKey: string,
    excludeNodeName?: string,
    app?: string,
  ) => Promise<ProxyPodInfo | null>
  readonly listBlobCacheNodes?: (clusterKey: string, app?: string) => Promise<ProxyPodInfo[]>
  readonly getNodeInternalIp?: (clusterKey: string, nodeName: string) => string | undefined
}

/** Direct zero-HTTP client backed by an in-process `NitroSchedulerRegistry`. */
export const createInProcessSchedulerClient = (registry: NitroSchedulerRegistry): NitroSchedulerClient => ({
  isSnapshotFresh: async (clusterKey) => registry.isSnapshotFresh(clusterKey),
  ensureInformer: (clusterKey, source) => registry.ensureInformer(clusterKey, source),
  schedule: async (clusterKey, request, options = {}) => registry.schedule(clusterKey, request, options),
  planCreate: async (clusterKey, request, options = {}) => registry.planCreate(clusterKey, request, options),
  report: async (clusterKey, data) => void registry.report(clusterKey, data),
  upsertPod: async (clusterKey, pod) => void registry.upsertPod(clusterKey, pod),
  removePod: async (clusterKey, podName, bySandbox) => void registry.removePod(clusterKey, podName, bySandbox),
  invalidate: async (clusterKey, podName) => void registry.invalidate(clusterKey, podName),
  releaseStandbyLease: async (clusterKey, podName) => void registry.releaseStandbyLease(clusterKey, podName),
  waitForPod: (clusterKey, podName, predicate, timeoutMs, signal) => registry.waitForPod(clusterKey, podName, predicate, timeoutMs, signal),
  onProxyRestart: (cb) => registry.onProxyRestart(cb),
  getProxyPods: (clusterKey, app) => registry.getProxyPods(clusterKey, app),
  findPeerBlobHost: async (clusterKey, blobKey, excludeNodeName, app) =>
    registry.findPeerBlobHost(clusterKey, blobKey, excludeNodeName, app),
  listBlobCacheNodes: async (clusterKey, app) => registry.listBlobCacheNodes(clusterKey, app),
  getNodeInternalIp: (clusterKey, nodeName) => registry.getNodeInternalIp(clusterKey, nodeName),
})

const RPC_TIMEOUT_MS = 1_500

export const createNitroSchedulerClient = (baseUrl: string, token: string): NitroSchedulerClient => {
  const cleanUrl = baseUrl.replace(/\/+$/, "")
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" }
  const post = async <T>(path: string, body: unknown): Promise<T | null> => {
    try {
      const resp = await fetch(`${cleanUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
      })
      if (!resp.ok) return null
      return (await resp.json()) as T
    } catch {
      return null
    }
  }
  const projectSnapshot = (snapshot?: { readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> }) =>
    snapshot ? { nodes: snapshot.nodes.map(projectNode), pods: snapshot.pods.map(projectPod) } : undefined

  return {
    isSnapshotFresh: async (clusterKey) => {
      try {
        const resp = await fetch(`${cleanUrl}/v1/snapshot-fresh?clusterKey=${encodeURIComponent(clusterKey)}`, {
          headers: { authorization: headers.authorization },
          signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
        })
        if (!resp.ok) return false
        const body = (await resp.json()) as { fresh?: boolean }
        return Boolean(body.fresh)
      } catch {
        return false
      }
    },
    schedule: (clusterKey, request, options = {}) =>
      post<ScheduleDecision>("/v1/schedule", {
        clusterKey,
        request,
        ...(options.snapshot ? { snapshot: projectSnapshot(options.snapshot) } : {}),
        ...(typeof options.reserveLease === "boolean" ? { reserveLease: options.reserveLease } : {}),
      }),
    planCreate: (clusterKey, request, options = {}) =>
      post<PlanCreateResult>("/v1/plan-create", {
        clusterKey,
        request,
        ...(options.snapshot ? { snapshot: projectSnapshot(options.snapshot) } : {}),
        ...(typeof options.reserveLease === "boolean" ? { reserveLease: options.reserveLease } : {}),
      }),
    report: async (clusterKey, data) => {
      await post("/v1/report", {
        clusterKey,
        ...data,
        ...(data.pod ? { pod: projectPod(data.pod) } : {}),
      })
    },
    upsertPod: async (clusterKey, pod) => {
      await post("/v1/pod-event", { clusterKey, op: "upsert", pod: projectPod(pod) })
    },
    removePod: async (clusterKey, podName, bySandbox = false) => {
      await post("/v1/pod-event", { clusterKey, op: "remove", podName, bySandbox })
    },
    invalidate: async (clusterKey, podName) => {
      await post("/v1/invalidate", { clusterKey, ...(podName ? { podName } : {}) })
    },
    releaseStandbyLease: async (clusterKey, podName) => {
      await post("/v1/standby-lease-release", { clusterKey, podName })
    },
    findPeerBlobHost: async (clusterKey, blobKey, excludeNodeName, app) => {
      const res = await post<{ peer?: ProxyPodInfo | null }>("/v1/peer-blob", {
        clusterKey,
        blobKey,
        ...(excludeNodeName ? { excludeNodeName } : {}),
        ...(app ? { app } : {}),
      })
      return res?.peer ?? null
    },
    listBlobCacheNodes: async (clusterKey, app) => {
      const res = await post<{ nodes?: ProxyPodInfo[] }>("/v1/blob-cache-nodes", {
        clusterKey,
        ...(app ? { app } : {}),
      })
      return Array.isArray(res?.nodes) ? res.nodes : []
    },
  }
}

/** Resolve scheduler client: in-process registry first (zero HTTP), else `SBX_NITRO_SCHEDULER_URL` loopback RPC, else null. */
export const schedulerClientFromEnv = (): NitroSchedulerClient | null => {
  if (inProcessScheduler) return createInProcessSchedulerClient(inProcessScheduler)
  const url = process.env.SBX_NITRO_SCHEDULER_URL
  const token = process.env.SBX_NITRO_SCHEDULER_TOKEN
  return url && token ? createNitroSchedulerClient(url, token) : null
}
