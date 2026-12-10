/**
 * Control-plane locality-aware scheduling for AWS Nitro Sandboxes.
 *
 * Ranks ready, schedulable cluster nodes that can fit the sandbox so pods land on warm nodes that
 * already have the required container image and cached S3 artifacts:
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
 * maintains Kubernetes node/pod informer watches, persistent per-node image/blob history (surviving
 * kubelet's 50-image status cap), short-lived in-flight node & standby leases, and delete
 * tombstones across spawned `sbx` workers.
 */
import { randomBytes, timingSafeEqual } from "node:crypto"
import { KubeStatusError, type WatchEvent } from "./k8s.ts"
import { RESERVATION_KEY } from "./types.ts"

export type KubeObject = Record<string, any>

export const BASE_SNAPSHOT_ANN = "sbxctl.dev/base-snapshot"
export const OVERLAY_ANN = "sbxctl.dev/overlay"

const MAX_AFFINITY_TERMS = 8
const DEFAULT_ALLOCATABLE_PODS = 110
const DEFAULT_SNAPSHOT_TTL_MS = 5_000
const DEFAULT_LEASE_TTL_MS = 45_000
const DEFAULT_STANDBY_LEASE_TTL_MS = 5_000
const DELETE_TOMBSTONE_TTL_MS = 60_000
const MAX_RPC_BODY_BYTES = 4 * 1024 * 1024
const RPC_TIMEOUT_MS = 1_500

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

const CPU_QTY_RE = /^((?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)(m|u|n)?$/
const MEM_QTY_RE = /^((?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$/

/** Parse a Kubernetes CPU quantity into integer millicores. */
export const parseCpuMilli = (raw: unknown): number => {
  if (typeof raw === "number") return Number.isFinite(raw) && raw > 0 ? Math.floor(raw * 1000) : 0
  if (typeof raw !== "string") return 0
  const m = CPU_QTY_RE.exec(raw.trim())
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
  const m = MEM_QTY_RE.exec(raw.trim())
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

const containerResources = (c: KubeObject): { readonly cpuMilli: number; readonly memoryMiB: number } => ({
  cpuMilli: parseCpuMilli(c?.resources?.requests?.cpu ?? c?.resources?.limits?.cpu),
  memoryMiB: parseMemoryMiB(c?.resources?.requests?.memory ?? c?.resources?.limits?.memory),
})

const sumContainers = (list: unknown): { readonly cpuMilli: number; readonly memoryMiB: number } => {
  let cpuMilli = 0
  let memoryMiB = 0
  for (const c of (Array.isArray(list) ? list : []) as ReadonlyArray<KubeObject>) {
    const res = containerResources(c)
    cpuMilli += res.cpuMilli
    memoryMiB += res.memoryMiB
  }
  return { cpuMilli, memoryMiB }
}

/** Effective Kubernetes resource request of a pod across containers and initContainers. */
export const podRequests = (pod: KubeObject): { readonly cpuMilli: number; readonly memoryMiB: number } => {
  const regular = sumContainers(pod.spec?.containers)
  let maxInitCpu = 0
  let maxInitMem = 0
  for (const init of (Array.isArray(pod.spec?.initContainers) ? pod.spec.initContainers : []) as ReadonlyArray<KubeObject>) {
    const res = containerResources(init)
    maxInitCpu = Math.max(maxInitCpu, res.cpuMilli)
    maxInitMem = Math.max(maxInitMem, res.memoryMiB)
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

/**
 * Unclaimed, unkeyed `role=standby` pods (`sbx reserve --warm`) that may be reclaimed by the
 * control plane to free node capacity for a cold sandbox while keeping live sandboxes non-preemptible.
 */
export const isReclaimableStandby = (pod: KubeObject, app?: string): boolean => {
  if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) return false
  const labels = (pod.metadata?.labels ?? {}) as Record<string, unknown>
  if (labels["sbxctl.dev/role"] !== "standby") return false
  if (labels[RESERVATION_KEY]) return false
  if (app && labels["sbxctl.dev/app"] !== app) return false
  return true
}

const isTerminalPod = (pod: KubeObject): boolean => {
  const phase = pod.status?.phase
  return phase === "Succeeded" || phase === "Failed"
}

const isArtifactPod = (pod: KubeObject): boolean => {
  const phase = pod.status?.phase
  return phase !== "Pending" && phase !== "Failed"
}

const MAX_NODE_IMAGES = 256
const MAX_NODE_BLOBS = 512

const addBounded = (set: Set<string>, value: string, max: number): void => {
  if (!value) return
  if (set.has(value)) set.delete(value)
  set.add(value)
  while (set.size > max) {
    const oldest = set.values().next().value
    if (oldest === undefined) break
    set.delete(oldest)
  }
}

const imageMatches = (cachedRef: string, wanted: string): boolean => {
  if (cachedRef === wanted) return true
  const digestAt = wanted.indexOf("@sha256:")
  if (digestAt >= 0 && cachedRef.endsWith(wanted.slice(digestAt))) return true
  const slash = wanted.lastIndexOf("/")
  const hasTagOrDigest = wanted.includes(":", slash + 1) || digestAt >= 0
  if (!hasTagOrDigest && cachedRef === `${wanted}:latest`) return true
  if (wanted.endsWith(":latest") && cachedRef === wanted.slice(0, -":latest".length)) return true
  return false
}

/** Match an exact image ref, its `@sha256:` digest suffix, or implicit `:latest` tag. */
export const hasCachedImage = (cached: ReadonlySet<string>, wanted: string): boolean => {
  if (!wanted) return false
  if (cached.has(wanted)) return true
  for (const ref of cached) if (imageMatches(ref, wanted)) return true
  return false
}

/** Collect image references cached on a node from kubelet status, non-Pending/Failed pods, and control-plane history. */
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
    if (!isArtifactPod(pod)) continue
    for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
      for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
        if (typeof c?.image === "string" && c.image) out.add(c.image)
      }
    }
  }
  return out
}

/** Collect S3 blob keys known to be warmed on a node from non-Pending/Failed pods and history. */
export const nodeCachedBlobs = (
  podsOnNode: ReadonlyArray<KubeObject>,
  rememberedBlobs?: ReadonlySet<string>,
): Set<string> => {
  const out = new Set<string>(rememberedBlobs)
  for (const pod of podsOnNode) {
    if (!isArtifactPod(pod)) continue
    const anns = pod.metadata?.annotations ?? {}
    for (const key of [anns[BASE_SNAPSHOT_ANN], anns[OVERLAY_ANN]]) {
      if (typeof key === "string" && key) out.add(key)
    }
  }
  return out
}

const hasImageOnNode = (
  node: KubeObject | undefined,
  podsOnNode: ReadonlyArray<KubeObject>,
  wanted: string,
  rememberedImages?: ReadonlySet<string>,
): boolean => {
  if (!wanted) return false
  if (rememberedImages && hasCachedImage(rememberedImages, wanted)) return true
  for (const entry of (Array.isArray(node?.status?.images) ? node.status.images : []) as ReadonlyArray<KubeObject>) {
    for (const name of (Array.isArray(entry?.names) ? entry.names : []) as ReadonlyArray<unknown>) {
      if (typeof name === "string" && name && imageMatches(name, wanted)) return true
    }
  }
  for (const pod of podsOnNode) {
    if (!isArtifactPod(pod)) continue
    for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
      for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
        if (typeof c?.image === "string" && c.image && imageMatches(c.image, wanted)) return true
      }
    }
  }
  return false
}

const hasBlobOnNode = (
  podsOnNode: ReadonlyArray<KubeObject>,
  key: string | undefined,
  rememberedBlobs?: ReadonlySet<string>,
): boolean => {
  if (!key) return false
  if (rememberedBlobs?.has(key)) return true
  for (const pod of podsOnNode) {
    if (!isArtifactPod(pod)) continue
    const anns = pod.metadata?.annotations ?? {}
    if (anns[BASE_SNAPSHOT_ANN] === key || anns[OVERLAY_ANN] === key) return true
  }
  return false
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
  readonly leasedStandbyNames?: ReadonlySet<string>
  readonly evictingStandbyNames?: ReadonlySet<string>
}

export interface StandbyCandidate {
  readonly name: string
  readonly nodeName?: string
  readonly createdAtMs: number
}

export interface ScheduleRequest {
  readonly podName: string
  readonly app?: string
  readonly arch: string
  readonly cpuMilli: number
  readonly memoryMiB: number
  readonly image: string
  readonly baseSnapshotKey?: string
  readonly overlayKey?: string
  readonly reserveKey?: string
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
  readonly evictStandbyPods?: ReadonlyArray<string>
}

export interface NodeHeadroom {
  readonly nodeName: string
  readonly freeCpuMilli: number
  readonly freeMemoryMiB: number
  readonly freePods: number
  readonly slots: number
}

export interface ExistingNodeHeadroom {
  readonly totalSlots: number
  readonly nodes: ReadonlyArray<NodeHeadroom>
}

const weightFor = (tier: 1 | 2 | 3, index: number): number =>
  tier === 3 ? Math.max(75, 100 - index * 3) : tier === 2 ? Math.max(35, 60 - index * 3) : Math.max(5, 20 - index * 2)

type GroupedPods = { readonly byNode: Map<string, KubeObject[]>; readonly scheduledNames: Set<string> }

const groupPodsByNode = (pods: Iterable<KubeObject>): GroupedPods => {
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
  const hasImage = hasImageOnNode(node, podsOnNode, request.image, nodeName ? state?.images?.get(nodeName) : undefined)
  const rememberedBlobs = nodeName ? state?.blobs?.get(nodeName) : undefined
  const hasOverlay = hasBlobOnNode(podsOnNode, request.overlayKey, rememberedBlobs)
  const hasBaseBlob = hasBlobOnNode(podsOnNode, request.baseSnapshotKey, rememberedBlobs)
  const tier: 1 | 2 | 3 = request.overlayKey && hasImage && hasOverlay ? 3 : hasImage ? 2 : 1
  return { tier, hasImage, hasOverlay, hasBaseBlob }
}

/** Rank eligible nodes in locality priority order: (3) `image+overlay` -> (2) `image` -> (1) `no image`. */
export const rankNodes = (
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: ScheduleRequest,
  state?: NodeHistoryState,
  grouped?: GroupedPods,
): RankedNode[] => {
  const { byNode, scheduledNames } = grouped ?? groupPodsByNode(pods)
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
      const podName = typeof pod.metadata?.name === "string" ? pod.metadata.name : ""
      if (
        isTerminalPod(pod) ||
        isPreemptibleReservation(pod, request.reservePriorityClass) ||
        (podName && state?.evictingStandbyNames?.has(podName))
      ) {
        continue
      }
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
    let evictStandbyPods: string[] | undefined
    if (freeCpuMilli < request.cpuMilli || freeMemoryMiB < request.memoryMiB || freePods < 1) {
      if (request.reserveKey) continue
      const parseTs = (raw: unknown): number => {
        if (typeof raw !== "string" || !raw.trim()) return Number.POSITIVE_INFINITY
        const ms = Date.parse(raw)
        return Number.isNaN(ms) ? Number.POSITIVE_INFINITY : ms
      }
      const reclaimable = podsOnNode
        .filter((p) => {
          if (!isReclaimableStandby(p, request.app)) return false
          const pName = typeof p.metadata?.name === "string" ? p.metadata.name : ""
          return Boolean(pName) && !state?.leasedStandbyNames?.has(pName)
        })
        .sort((a, b) => {
          const ea = parseTs(a.metadata?.annotations?.["sbxctl.dev/expires"])
          const eb = parseTs(b.metadata?.annotations?.["sbxctl.dev/expires"])
          if (ea !== eb) return ea - eb
          const ca = parseTs(a.metadata?.creationTimestamp)
          const cb = parseTs(b.metadata?.creationTimestamp)
          if (ca !== cb) return ca - cb
          return String(a.metadata?.name ?? "").localeCompare(String(b.metadata?.name ?? ""))
        })
      const victims: string[] = []
      for (const victim of reclaimable) {
        const req = podRequests(victim)
        freeCpuMilli += req.cpuMilli
        freeMemoryMiB += req.memoryMiB
        freePods += 1
        victims.push(String(victim.metadata?.name ?? ""))
        if (freeCpuMilli >= request.cpuMilli && freeMemoryMiB >= request.memoryMiB && freePods >= 1) break
      }
      if (freeCpuMilli < request.cpuMilli || freeMemoryMiB < request.memoryMiB || freePods < 1) continue
      evictStandbyPods = victims
    }

    const { tier, hasImage, hasOverlay, hasBaseBlob } = nodeLocalityScore(node, podsOnNode, request, state, nodeName)
    candidates.push({
      nodeName,
      tier,
      hasImage,
      hasOverlay,
      hasBaseBlob,
      freeCpuMilli,
      freeMemoryMiB,
      freePods,
      ...(evictStandbyPods?.length ? { evictStandbyPods } : {}),
    })
  }

  candidates.sort((a, b) => {
    if (b.tier !== a.tier) return b.tier - a.tier
    if (b.hasBaseBlob !== a.hasBaseBlob) return Number(b.hasBaseBlob) - Number(a.hasBaseBlob)
    if (b.hasOverlay !== a.hasOverlay) return Number(b.hasOverlay) - Number(a.hasOverlay)
    // Prefer direct-fit nodes over nodes requiring control-plane standby eviction.
    const ea = a.evictStandbyPods?.length ?? 0
    const eb = b.evictStandbyPods?.length ?? 0
    if (ea !== eb) return ea - eb
    // Bin-pack warmer fitting nodes so emptier nodes remain consolidatable by Karpenter.
    if (a.freeCpuMilli !== b.freeCpuMilli) return a.freeCpuMilli - b.freeCpuMilli
    if (a.freeMemoryMiB !== b.freeMemoryMiB) return a.freeMemoryMiB - b.freeMemoryMiB
    return a.nodeName.localeCompare(b.nodeName)
  })

  return candidates.slice(0, MAX_AFFINITY_TERMS).map((c, idx) => ({ ...c, weight: weightFor(c.tier, idx) }))
}

/** Measure how many additional slots of size `(cpuMilli, memoryMiB)` fit on existing Ready nodes without scaling out. */
export const existingNodesHeadroom = (
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: { readonly arch: string; readonly cpuMilli: number; readonly memoryMiB: number },
  state?: Pick<NodeHistoryState, "leases">,
): ExistingNodeHeadroom => {
  const { byNode, scheduledNames } = groupPodsByNode(pods)
  const leasesByNode = new Map<string, InFlightLease[]>()
  for (const lease of state?.leases ?? []) {
    if (scheduledNames.has(lease.podName)) continue
    const list = leasesByNode.get(lease.nodeName)
    if (list) list.push(lease)
    else leasesByNode.set(lease.nodeName, [lease])
  }

  const perNode: NodeHeadroom[] = []
  let totalSlots = 0
  for (const node of nodes) {
    const nodeName = typeof node.metadata?.name === "string" ? node.metadata.name : ""
    if (!nodeName || !isNodeSchedulable(node, request.arch)) continue
    const alloc = node.status?.allocatable ?? node.status?.capacity ?? {}
    let freeCpuMilli = parseCpuMilli(alloc.cpu)
    let freeMemoryMiB = parseMemoryMiB(alloc.memory)
    let freePods = parsePodsCount(alloc.pods)
    for (const pod of byNode.get(nodeName) ?? []) {
      if (isTerminalPod(pod)) continue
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
    const slots =
      request.cpuMilli > 0 && request.memoryMiB > 0
        ? Math.max(0, Math.min(Math.floor(freeCpuMilli / request.cpuMilli), Math.floor(freeMemoryMiB / request.memoryMiB), freePods))
        : 0
    totalSlots += slots
    perNode.push({ nodeName, freeCpuMilli, freeMemoryMiB, freePods, slots })
  }
  perNode.sort((a, b) => (b.slots !== a.slots ? b.slots - a.slots : a.nodeName.localeCompare(b.nodeName)))
  return { totalSlots, nodes: perNode }
}

export interface RankStandbyOptions {
  readonly leasedNames?: ReadonlySet<string>
  readonly roundRobinOffset?: number
  readonly randomizeTies?: boolean
  readonly random?: () => number
  readonly grouped?: GroupedPods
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
  const { byNode } = options?.grouped ?? groupPodsByNode(pods)
  const cache = new Map<string, { hasOverlay: boolean; hasBaseBlob: boolean }>()
  const score = (nodeName?: string) => {
    const key = nodeName ?? ""
    let found = cache.get(key)
    if (!found) {
      const podsOnNode = nodeName ? (byNode.get(nodeName) ?? []) : []
      const rememberedBlobs = nodeName ? state?.blobs?.get(nodeName) : undefined
      found = {
        hasOverlay: nodeName ? hasBlobOnNode(podsOnNode, request.overlayKey, rememberedBlobs) : false,
        hasBaseBlob: nodeName ? hasBlobOnNode(podsOnNode, request.baseSnapshotKey, rememberedBlobs) : false,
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
  grouped?: GroupedPods,
): StandbyCandidate[] => {
  if (candidates.length <= 1) return [...candidates]
  const { byNode } = grouped ?? groupPodsByNode(pods)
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
    if (b.createdAtMs !== a.createdAtMs) return b.createdAtMs - a.createdAtMs
    return a.name.localeCompare(b.name)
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

/** Build hard Kubernetes `nodeAffinity` pinning pods strictly to existing `nodeNames` (prevents Karpenter scale-out). */
export const buildRequiredNodeAffinity = (nodeNames: ReadonlyArray<string>): KubeObject | undefined =>
  nodeNames.length
    ? {
        nodeAffinity: {
          requiredDuringSchedulingIgnoredDuringExecution: {
            nodeSelectorTerms: [
              {
                matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: [...nodeNames] }],
              },
            ],
          },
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
  const rawLabels = (node.metadata?.labels ?? {}) as Record<string, unknown>
  const projectedLabels: Record<string, unknown> = {}
  if (typeof rawLabels["kubernetes.io/arch"] === "string" && rawLabels["kubernetes.io/arch"]) {
    projectedLabels["kubernetes.io/arch"] = rawLabels["kubernetes.io/arch"]
  }
  const zone = rawLabels["topology.kubernetes.io/zone"] ?? rawLabels["failure-domain.beta.kubernetes.io/zone"]
  if (typeof zone === "string" && zone) {
    projectedLabels["topology.kubernetes.io/zone"] = zone
  }
  if (typeof rawLabels["failure-domain.beta.kubernetes.io/zone"] === "string" && rawLabels["failure-domain.beta.kubernetes.io/zone"]) {
    projectedLabels["failure-domain.beta.kubernetes.io/zone"] = rawLabels["failure-domain.beta.kubernetes.io/zone"]
  }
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
      ...(Object.keys(projectedLabels).length ? { labels: projectedLabels } : {}),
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
    if (k.startsWith("sbxctl.dev/")) annotations[k] = v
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
      ...(pod.metadata?.labels ? { labels: pod.metadata.labels } : {}),
      ...(Object.keys(annotations).length ? { annotations } : {}),
    },
    spec: {
      ...(pod.spec?.nodeName ? { nodeName: pod.spec.nodeName } : {}),
      ...(pod.spec?.priorityClassName ? { priorityClassName: pod.spec.priorityClassName } : {}),
      ...(pod.spec?.activeDeadlineSeconds !== undefined ? { activeDeadlineSeconds: pod.spec.activeDeadlineSeconds } : {}),
      ...(containers ? { containers } : {}),
      ...(initContainers ? { initContainers } : {}),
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
  readonly systemNamespace?: string
  readonly list: (
    kind: "node" | "pod",
    opts?: { readonly labelSelector?: string; readonly fieldSelector?: string; readonly namespace?: string },
  ) => Promise<{ readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }>
  readonly watch: <T>(
    kind: "node" | "pod",
    opts: {
      readonly signal?: AbortSignal
      readonly namespace?: string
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
  readonly namespace?: string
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
  readonly namespace?: string
}

export interface PodRemovedEvent {
  readonly clusterKey: string
  readonly podName: string
  readonly podUid?: string
  readonly sandboxKey?: string
}

export interface ScheduleDecision {
  readonly stale: boolean
  readonly preferredNodes: ReadonlyArray<{ readonly nodeName: string; readonly weight: number; readonly tier: 1 | 2 | 3 }>
  readonly topNode?: string
  readonly standbyOrder: ReadonlyArray<string>
  readonly leasedStandby?: string
  readonly holdOrder?: ReadonlyArray<string>
  readonly evictStandbyPods?: ReadonlyArray<string>
}

export interface PlanCreateResult extends ScheduleDecision {
  readonly existingPods: ReadonlyArray<KubeObject>
  readonly standbyPods: ReadonlyArray<KubeObject>
  readonly holdPods: ReadonlyArray<KubeObject>
  readonly nodeProxyByNode: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
  readonly blobCacheByNode: Record<string, ProxyPodInfo>
}

// ---------------------------------------------------------------- exported pod/standby/hold filters

/** Select existing sandbox pods matching `podName` by pod name or `sbxctl.dev/sandbox` label. */
export const filterExistingPods = (pods: Iterable<KubeObject>, podName: string): KubeObject[] => {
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

/** Select standby pods matching `app` and optional `reserveKey` isolation. */
export const filterStandbyPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] => {
  const out: KubeObject[] = []
  for (const p of pods) {
    const labels = (p.metadata?.labels ?? {}) as Record<string, string>
    if (labels["sbxctl.dev/app"] !== app || labels["sbxctl.dev/role"] !== "standby") continue
    if (reserveKey ? labels[RESERVATION_KEY] !== reserveKey : Boolean(labels[RESERVATION_KEY])) continue
    out.push(p)
  }
  return out
}

/** Select reservation hold pods matching `app` and required `reserveKey`. */
export const filterHoldPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] => {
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
  const raw = item.metadata?.annotations?.["sbxctl.dev/expires"]
  if (raw === undefined || raw === null || String(raw).trim() === "") return true
  const expMs = Date.parse(String(raw))
  return Number.isNaN(expMs) || expMs - nowMs > 15_000
}

/** Check whether a standby pod's labels, expiry, and lifetime match the request shape (regardless of Running state). */
export const isStandbyLabelMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean => {
  if (item.metadata?.deletionTimestamp) return false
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
    if (sf.timeoutSeconds > 0 && item.spec?.activeDeadlineSeconds !== undefined) {
      const startMs = Date.parse(String(item.status?.startTime ?? item.metadata?.creationTimestamp ?? ""))
      const deadlineSec = Number(item.spec.activeDeadlineSeconds)
      if (!Number.isFinite(deadlineSec) || deadlineSec <= 0) return false
      if (!Number.isNaN(startMs) && startMs + deadlineSec * 1000 - nowMs < sf.timeoutSeconds * 1000) return false
    }
  }
  return isNotExpiringAt(item, nowMs)
}

/** Check whether a keyed reservation hold pod's labels, expiry, and capacity match the request shape (regardless of Running state). */
export const isHoldLabelMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean => {
  if (!req.reserveKey || item.metadata?.deletionTimestamp) return false
  const labels = (item.metadata?.labels ?? {}) as Record<string, string>
  if (labels["sbxctl.dev/role"] !== "reservation" || labels[RESERVATION_KEY] !== req.reserveKey) return false
  if (!isNotExpiringAt(item, nowMs)) return false
  const slotArch = labels["sbxctl.dev/arch"] ?? String(item.spec?.nodeSelector?.["kubernetes.io/arch"] ?? "")
  if (slotArch && slotArch !== req.arch) return false
  if (labels["sbxctl.dev/cpu"] !== undefined) {
    const cpu = Number(labels["sbxctl.dev/cpu"])
    if (!Number.isFinite(cpu) || cpu < req.cpu) return false
  }
  if (labels["sbxctl.dev/mem"] !== undefined) {
    const mem = Number(labels["sbxctl.dev/mem"])
    if (!Number.isFinite(mem) || mem < req.memoryMiB) return false
  }
  return true
}

/** Check whether a standby pod is Running with IP, not terminating/expiring, and matches the request shape. */
export const isReadyStandbyMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean => {
  if (item.status?.phase !== "Running" || !item.status?.podIP) return false
  const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
  if (!statuses.some((s) => s.state?.running)) return false
  return isStandbyLabelMatch(item, req, nowMs)
}

/** Check whether a keyed reservation hold pod is Running, not terminating/expiring, and fits the request shape. */
export const isReadyHoldMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean => {
  if (item.status?.phase !== "Running") return false
  const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
  if (statuses.length && !statuses.some((s) => s.state?.running)) return false
  return isHoldLabelMatch(item, req, nowMs)
}

// ---------------------------------------------------------------- persistent control-plane registry

interface PodWaiter {
  readonly predicate: (pod: ProjectedPod) => boolean
  readonly resolve: (pod: ProjectedPod | null) => void
  readonly cleanup: () => void
}

interface StandbyLeaseEntry {
  readonly expiresAtMs: number
  readonly owner?: string
  readonly purpose?: "claim" | "evict"
}

interface DeletedTombstone {
  readonly rv?: bigint
  readonly uid?: string
  readonly expiresAt: number
}

interface TrackedProxyPod {
  readonly app: string
  readonly role: "node-proxy" | "snapshot-proxy"
  readonly nodeName: string
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
  readonly namespace?: string
  readonly restartCount: number
  readonly createdAtMs: number
  readonly terminated?: boolean
}

interface ClusterEntry {
  readonly clusterKey: string
  readonly nodesByName: Map<string, ProjectedNode>
  readonly podsByName: Map<string, ProjectedPod>
  fetchedAtMs: number
  snapshotPodsRv?: bigint
  readonly nodeImages: Map<string, Set<string>>
  readonly nodeBlobs: Map<string, Set<string>>
  readonly leases: Map<string, InFlightLease>
  readonly standbyLeases: Map<string, StandbyLeaseEntry>
  readonly deletedPods: Map<string, DeletedTombstone>
  readonly podWaiters: Map<string, Set<PodWaiter>>
  readonly proxyPodsByRoleNode: Map<string, TrackedProxyPod>
  systemNamespace?: string
  informerAc?: AbortController
  informerSynced: boolean
  nodesSynced: boolean
  informerInit?: Promise<boolean>
  nodesForbidden: boolean
  standbyCursor: number
  peerBlobCursor: number
}

export interface ScheduleSnapshot {
  readonly nodes: ReadonlyArray<KubeObject>
  readonly pods: ReadonlyArray<KubeObject>
  readonly fetchedAtMs?: number
  readonly podsResourceVersion?: string
}

export interface UpdateSnapshotOptions {
  readonly force?: boolean
  readonly fetchedAtMs?: number
  readonly podsResourceVersion?: string
}

const parseResourceVersion = (raw: unknown): bigint | null => {
  if (typeof raw === "bigint") return raw >= 0n ? raw : null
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

const phaseRank = (phase: unknown): number => {
  if (phase === "Running") return 1
  if (phase === "Succeeded" || phase === "Failed") return 2
  return 0
}

/**
 * Guard against stale pod updates:
 *   1. Compare numeric `BigInt` `resourceVersion` first (even across UID changes, since K8s RVs are cluster-global monotonic).
 *   2. If either RV is missing/unparseable, different UIDs are allowed as replacements; matching/missing UIDs fall back to
 *      monotonic `deletionTimestamp` and phase ordering (`Pending < Running < Succeeded|Failed`).
 */
const isStalePodUpdate = (existing: ProjectedPod, incoming: ProjectedPod): boolean => {
  const curRv = parseResourceVersion(existing.metadata?.resourceVersion)
  const newRv = parseResourceVersion(incoming.metadata?.resourceVersion)
  if (curRv !== null && newRv !== null) {
    if (newRv < curRv) return true
    if (newRv > curRv) return false
  }

  const curUid = existing.uid ?? (typeof existing.metadata?.uid === "string" ? existing.metadata.uid : undefined)
  const newUid = incoming.uid ?? (typeof incoming.metadata?.uid === "string" ? incoming.metadata.uid : undefined)
  if (curUid && newUid && curUid !== newUid) return false

  if (existing.metadata?.deletionTimestamp && !incoming.metadata?.deletionTimestamp) return true
  return phaseRank(incoming.status?.phase) < phaseRank(existing.status?.phase)
}

const isStandbyRole = (pod: KubeObject): boolean =>
  !pod.metadata?.deletionTimestamp &&
  !isTerminalPod(pod) &&
  (pod.metadata?.labels as Record<string, string> | undefined)?.["sbxctl.dev/role"] === "standby"

const isForbiddenError = (err: unknown): boolean =>
  (err instanceof KubeStatusError && err.status === 403) ||
  (typeof (err as { status?: unknown })?.status === "number" && (err as { status: number }).status === 403)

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

const sortByNameOrder = <T extends KubeObject>(items: ReadonlyArray<T>, order?: ReadonlyArray<string>): T[] => {
  if (items.length <= 1 || !order?.length) return [...items]
  const idxMap = new Map(order.map((name, i) => [name, i]))
  return [...items].sort((a, b) => {
    const ai = idxMap.get(String(a.metadata?.name ?? ""))
    const bi = idxMap.get(String(b.metadata?.name ?? ""))
    if (ai !== undefined && bi !== undefined) return ai - bi
    if (ai !== undefined) return -1
    if (bi !== undefined) return 1
    return 0
  })
}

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
  const createdAtByKey = new Map<string, number>()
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
    const podNs = typeof pod.metadata?.namespace === "string" && pod.metadata.namespace ? pod.metadata.namespace : undefined
    const nodeInternalIp = nodesByName.get(nodeName)?.internalIP
    const createdAtMs = Date.parse(String(pod.metadata?.creationTimestamp ?? "")) || 0
    const candidate: ProxyPodInfo = {
      podName,
      podIp,
      podUid,
      ...(podNs ? { namespace: podNs } : {}),
      nodeName,
      ...(nodeInternalIp ? { nodeInternalIp } : {}),
      ready: Boolean(pod.ready),
    }
    const target = role === "node-proxy" ? nodeProxyByNode : role === "snapshot-proxy" ? snapshotProxyByNode : blobCacheByNode
    const mapKey = `${role}:${nodeName}`
    const existing = target[nodeName]
    const prevCreated = createdAtByKey.get(mapKey) ?? 0
    if (
      !existing ||
      (!existing.ready && candidate.ready) ||
      (existing.ready === candidate.ready && !existing.podIp && Boolean(candidate.podIp)) ||
      (existing.ready === candidate.ready && createdAtMs > prevCreated)
    ) {
      target[nodeName] = candidate
      createdAtByKey.set(mapKey, createdAtMs)
    }
  }
  return { nodeProxyByNode, snapshotProxyByNode, blobCacheByNode }
}

export class NitroSchedulerRegistry {
  private readonly clusters = new Map<string, ClusterEntry>()
  private readonly proxyRestartListeners = new Set<(ev: ProxyRestartEvent) => void>()
  private readonly podRemovedListeners = new Set<(ev: PodRemovedEvent) => void>()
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
        standbyLeases: new Map(),
        deletedPods: new Map(),
        podWaiters: new Map(),
        proxyPodsByRoleNode: new Map(),
        informerSynced: false,
        nodesSynced: false,
        nodesForbidden: false,
        standbyCursor: 0,
        peerBlobCursor: 0,
      }
      this.clusters.set(clusterKey, found)
    }
    return found
  }

  private pruneExpiredLeases(entry: ClusterEntry, nowMs: number) {
    for (const [podName, lease] of entry.leases) {
      if (lease.expiresAtMs <= nowMs) entry.leases.delete(podName)
    }
  }

  private pruneExpiredStandbyLeases(entry: ClusterEntry, nowMs: number) {
    for (const [podName, lease] of entry.standbyLeases) {
      if (lease.expiresAtMs <= nowMs) entry.standbyLeases.delete(podName)
    }
  }

  private activeLeasedStandbyNames(entry: ClusterEntry, nowMs: number): Set<string> {
    this.pruneExpiredStandbyLeases(entry, nowMs)
    return new Set(entry.standbyLeases.keys())
  }

  private activeEvictingStandbyNames(entry: ClusterEntry, nowMs: number): Set<string> {
    this.pruneExpiredStandbyLeases(entry, nowMs)
    const out = new Set<string>()
    for (const [podName, lease] of entry.standbyLeases) {
      if (lease.purpose === "evict") out.add(podName)
    }
    return out
  }

  private releaseOwnedEvictLeases(entry: ClusterEntry, owner: string): void {
    for (const [podName, lease] of entry.standbyLeases) {
      if (lease.purpose === "evict" && lease.owner === owner) entry.standbyLeases.delete(podName)
    }
  }

  private pruneStaleStandbyLeasesForEntry(entry: ClusterEntry, nowMs: number) {
    this.pruneExpiredStandbyLeases(entry, nowMs)
    for (const [podName, lease] of [...entry.standbyLeases.entries()]) {
      const pod = entry.podsByName.get(podName)
      const keepEvicting =
        lease.purpose === "evict" &&
        pod &&
        !pod.metadata?.deletionTimestamp &&
        !isTerminalPod(pod) &&
        pod.metadata?.labels?.["sbxctl.dev/role"] === "evicted"
      if (!pod || (!isStandbyRole(pod) && !keepEvicting)) entry.standbyLeases.delete(podName)
    }
  }

  private pruneExpiredTombstones(entry: ClusterEntry, nowMs: number) {
    for (const [name, tomb] of entry.deletedPods) {
      if (tomb.expiresAt <= nowMs) entry.deletedPods.delete(name)
    }
  }

  private isTombstoned(entry: ClusterEntry, name: string, incoming: ProjectedPod, nowMs: number): boolean {
    const tomb = entry.deletedPods.get(name)
    if (!tomb) return false
    if (tomb.expiresAt <= nowMs) {
      entry.deletedPods.delete(name)
      return false
    }
    const incRv = parseResourceVersion(incoming.metadata?.resourceVersion)
    if (tomb.rv !== undefined && incRv !== null) {
      if (incRv > tomb.rv) {
        entry.deletedPods.delete(name)
        return false
      }
      return true
    }
    const incUid = incoming.uid ?? (typeof incoming.metadata?.uid === "string" ? incoming.metadata.uid : undefined)
    if (tomb.uid && incUid && incUid !== tomb.uid) {
      entry.deletedPods.delete(name)
      return false
    }
    return true
  }

  private recordTombstone(entry: ClusterEntry, name: string, deletedObj?: KubeObject, nowMs = Date.now()) {
    this.pruneExpiredTombstones(entry, nowMs)
    const prev = entry.podsByName.get(name)
    const delRv = parseResourceVersion(deletedObj?.metadata?.resourceVersion) ?? parseResourceVersion(prev?.metadata?.resourceVersion)
    const rawUid =
      (typeof deletedObj?.metadata?.uid === "string" && deletedObj.metadata.uid) ||
      (typeof deletedObj?.uid === "string" && deletedObj.uid) ||
      prev?.uid
    entry.deletedPods.set(name, {
      ...(delRv !== null ? { rv: delRv } : {}),
      ...(rawUid ? { uid: rawUid } : {}),
      expiresAt: nowMs + DELETE_TOMBSTONE_TTL_MS,
    })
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

  private wakeRemovedPodWaiters(entry: ClusterEntry, podName: string) {
    const waiters = entry.podWaiters.get(podName)
    if (!waiters || waiters.size === 0) return
    for (const waiter of [...waiters]) {
      waiter.cleanup()
      waiter.resolve(null)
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

  /** Lookup a projected pod from cached state without creating an empty cluster entry. */
  getPod(clusterKey: string, podName: string): ProjectedPod | undefined {
    return this.clusters.get(clusterKey)?.podsByName.get(podName)
  }

  /** Reserve an in-flight warm-standby claim or eviction lease scoped to `(clusterKey, podName)`. */
  reserveStandbyLease(
    clusterKey: string,
    podName: string,
    owner?: string,
    ttlMs = this.standbyLeaseTtlMs,
    nowMs = Date.now(),
    purpose: "claim" | "evict" = "claim",
  ): boolean {
    if (!clusterKey || !podName) return false
    const entry = this.entry(clusterKey)
    this.pruneExpiredStandbyLeases(entry, nowMs)
    const existing = entry.standbyLeases.get(podName)
    if (existing && (owner === undefined || existing.owner === undefined || existing.owner !== owner)) {
      return false
    }
    entry.standbyLeases.set(podName, { expiresAtMs: nowMs + ttlMs, ...(owner !== undefined ? { owner } : {}), purpose })
    return true
  }

  /** Release an in-flight warm-standby claim lease, guarding by `owner` when provided. */
  releaseStandbyLease(clusterKey: string, podName: string, owner?: string): void {
    if (!clusterKey || !podName) return
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    const lease = entry.standbyLeases.get(podName)
    if (!lease) return
    if (owner !== undefined && lease.owner !== undefined && lease.owner !== owner) return
    entry.standbyLeases.delete(podName)
  }

  /**
   * Wait in-memory on informer pod watch/upsert updates until `predicate(pod)` returns true.
   * Immediately returns `null` when `timeoutMs > 0` and the cluster's informer is not synced (or on delete/abort/timeout).
   */
  waitForPod(
    clusterKey: string,
    podName: string,
    predicate: (pod: ProjectedPod) => boolean,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<ProjectedPod | null> {
    const existing = this.clusters.get(clusterKey)?.podsByName.get(podName)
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
    const entry = this.clusters.get(clusterKey)
    if (!entry || !entry.informerSynced) return Promise.resolve(null)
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

  private trackProxyPod(entry: ClusterEntry, pod: ProjectedPod) {
    if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) {
      const podName = String(pod.metadata?.name ?? "")
      if (podName) this.pruneProxyPod(entry, podName)
      return
    }
    const labels = (pod.metadata?.labels ?? {}) as Record<string, string>
    const role = labels["sbxctl.dev/role"]
    if (role !== "node-proxy" && role !== "snapshot-proxy") return
    const app = String(labels["sbxctl.dev/app"] ?? "")
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    const podName = String(pod.metadata?.name ?? "")
    const podUid = String(pod.uid ?? pod.metadata?.uid ?? "")
    const podIp = String(pod.podIP ?? pod.status?.podIP ?? "")
    const podNs = typeof pod.metadata?.namespace === "string" && pod.metadata.namespace ? pod.metadata.namespace : undefined
    if (!nodeName || !podName || !podUid) return
    const createdAtMs = Date.parse(String(pod.metadata?.creationTimestamp ?? "")) || 0
    const key = `${app}:${role}:${nodeName}`
    const prev = entry.proxyPodsByRoleNode.get(key)
    if (!prev) {
      entry.proxyPodsByRoleNode.set(key, {
        app,
        role,
        nodeName,
        podName,
        podUid,
        podIp,
        ...(podNs ? { namespace: podNs } : {}),
        restartCount: pod.restartCount,
        createdAtMs,
      })
      return
    }
    if (!prev.terminated && prev.podUid !== podUid && prev.createdAtMs > 0 && createdAtMs > 0 && createdAtMs < prev.createdAtMs) {
      // Ignore updates from an older live pod being superseded during a DaemonSet rolling update.
      return
    }
    const uidChanged = prev.podUid !== podUid
    const containerRestarted = prev.podUid === podUid && pod.restartCount > prev.restartCount
    if (!uidChanged && !containerRestarted) {
      if (prev.terminated || (podIp && podIp !== prev.podIp) || createdAtMs > prev.createdAtMs || (podNs && podNs !== prev.namespace)) {
        entry.proxyPodsByRoleNode.set(key, {
          app,
          role,
          nodeName,
          podName,
          podUid,
          podIp: podIp || prev.podIp,
          ...(podNs ?? prev.namespace ? { namespace: podNs ?? prev.namespace } : {}),
          restartCount: pod.restartCount,
          createdAtMs: createdAtMs || prev.createdAtMs,
        })
      }
      return
    }
    // Wait until the restarted/replacement pod has a PodIP and is ready before emitting re-sync.
    if (!podIp || !pod.ready) return
    entry.proxyPodsByRoleNode.set(key, {
      app,
      role,
      nodeName,
      podName,
      podUid,
      podIp,
      ...(podNs ? { namespace: podNs } : {}),
      restartCount: pod.restartCount,
      createdAtMs,
    })
    const ev: ProxyRestartEvent = {
      clusterKey: entry.clusterKey,
      role,
      nodeName,
      podName,
      podUid,
      podIp,
      ...(podNs ? { namespace: podNs } : {}),
    }
    for (const cb of [...this.proxyRestartListeners]) {
      try {
        cb(ev)
      } catch {
        // Listener errors must never disrupt the informer watch loop.
      }
    }
  }

  private pruneProxyPod(entry: ClusterEntry, podName: string) {
    // Keep the (app, role, nodeName) slot across pod deletion/termination so OnDelete DaemonSet replacements
    // see prev.podUid !== new.podUid and emit ProxyRestartEvent; entries are deleted on pruneProxyNode().
    for (const [k, tracked] of entry.proxyPodsByRoleNode) {
      if (tracked.podName === podName && !tracked.terminated) {
        entry.proxyPodsByRoleNode.set(k, { ...tracked, terminated: true })
      }
    }
  }

  private pruneProxyNode(entry: ClusterEntry, nodeName: string) {
    for (const [k, tracked] of entry.proxyPodsByRoleNode) {
      if (tracked.nodeName === nodeName) entry.proxyPodsByRoleNode.delete(k)
    }
  }

  private emitPodRemoved(entry: ClusterEntry, podName: string, pod?: KubeObject) {
    if (!podName || this.podRemovedListeners.size === 0) return
    const podUid = pod?.uid ?? pod?.metadata?.uid
    const sandboxKey = pod?.metadata?.labels?.["sbxctl.dev/sandbox"]
    const ev: PodRemovedEvent = {
      clusterKey: entry.clusterKey,
      podName,
      ...(typeof podUid === "string" && podUid ? { podUid } : {}),
      ...(typeof sandboxKey === "string" && sandboxKey ? { sandboxKey } : {}),
    }
    for (const cb of [...this.podRemovedListeners]) {
      try {
        cb(ev)
      } catch {
        // Listener errors must never disrupt informer processing.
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

  /** Register a listener called whenever a pod is deleted or transitions to a terminal phase (`Succeeded`/`Failed`). */
  onPodRemoved(cb: (ev: PodRemovedEvent) => void): () => void {
    this.podRemovedListeners.add(cb)
    return () => {
      this.podRemovedListeners.delete(cb)
    }
  }

  /** Lookup cached node internal IP (when projected from `node.status.addresses`). */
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
   * S5 fix: Find a ready, same-AZ peer node's `blob-cache` pod (excluding `excludeNodeName`) known to hold `blobKey`,
   * distributing selection round-robin across eligible peers so one peer node is never hot-spotted.
   */
  findPeerBlobHost(clusterKey: string, blobKey: string, excludeNodeName?: string, app?: string): ProxyPodInfo | null {
    const normalizedKey = blobKey.trim().replace(/^\/+/, "")
    if (!normalizedKey) return null
    const entry = this.clusters.get(clusterKey)
    if (!entry) return null
    const { blobCacheByNode } = collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app)

    const zoneOf = (node?: ProjectedNode): string | undefined => {
      const z = node?.metadata?.labels?.["topology.kubernetes.io/zone"] ?? node?.metadata?.labels?.["failure-domain.beta.kubernetes.io/zone"]
      return typeof z === "string" && z ? z : undefined
    }
    const excludeZone = excludeNodeName ? zoneOf(entry.nodesByName.get(excludeNodeName)) : undefined
    const isPeerNodeEligible = (nodeName: string): boolean => {
      if (excludeNodeName && nodeName === excludeNodeName) return false
      const node = entry.nodesByName.get(nodeName)
      if (node) {
        if (node.metadata?.deletionTimestamp || node.spec?.unschedulable === true) return false
        const conds = node.status?.conditions as ReadonlyArray<KubeObject> | undefined
        if (Array.isArray(conds) && conds.length > 0 && !conds.some((c) => c?.type === "Ready" && c?.status === "True")) {
          return false
        }
      }
      if (excludeZone !== undefined && zoneOf(node) !== excludeZone) return false
      return true
    }

    const candidates: string[] = []
    for (const [nodeName, blobs] of entry.nodeBlobs) {
      if (!isPeerNodeEligible(nodeName)) continue
      if (!blobs.has(blobKey) && !blobs.has(normalizedKey)) continue
      const cachePod = blobCacheByNode[nodeName]
      if (cachePod && cachePod.ready && cachePod.podIp) candidates.push(nodeName)
    }
    if (!candidates.length) {
      for (const [nodeName, cachePod] of Object.entries(blobCacheByNode)) {
        if (!isPeerNodeEligible(nodeName)) continue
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
    const pickedNode = candidates[(entry.peerBlobCursor++) % candidates.length]!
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

  private recordNodeArtifacts(entry: ClusterEntry, nodeName: string, node: KubeObject | undefined, podsOnNode: ReadonlyArray<KubeObject>) {
    if (!nodeName) return
    let imgs = entry.nodeImages.get(nodeName)
    for (const imgEntry of (Array.isArray(node?.status?.images) ? node.status.images : []) as ReadonlyArray<KubeObject>) {
      for (const name of (Array.isArray(imgEntry?.names) ? imgEntry.names : []) as ReadonlyArray<unknown>) {
        if (typeof name === "string" && name) {
          if (!imgs) entry.nodeImages.set(nodeName, (imgs = new Set()))
          addBounded(imgs, name, MAX_NODE_IMAGES)
        }
      }
    }
    let blobs = entry.nodeBlobs.get(nodeName)
    for (const pod of podsOnNode) {
      if (!isArtifactPod(pod)) continue
      for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
        for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
          if (typeof c?.image === "string" && c.image) {
            if (!imgs) entry.nodeImages.set(nodeName, (imgs = new Set()))
            addBounded(imgs, c.image, MAX_NODE_IMAGES)
          }
        }
      }
      const anns = pod.metadata?.annotations ?? {}
      for (const key of [anns[BASE_SNAPSHOT_ANN], anns[OVERLAY_ANN]]) {
        if (typeof key === "string" && key) {
          if (!blobs) entry.nodeBlobs.set(nodeName, (blobs = new Set()))
          addBounded(blobs, key, MAX_NODE_BLOBS)
        }
      }
    }
  }

  private rememberNodeFromPod(entry: ClusterEntry, pod: KubeObject) {
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    if (nodeName) this.recordNodeArtifacts(entry, nodeName, undefined, [pod])
  }

  private reconcilePodSnapshot(entry: ClusterEntry, projPods: ReadonlyArray<ProjectedPod>, nowMs: number, scopedNs?: string) {
    this.pruneExpiredTombstones(entry, nowMs)
    const inScope = (pod: ProjectedPod) => {
      if (!scopedNs || !entry.systemNamespace) return true
      const podNs = typeof pod.metadata?.namespace === "string" ? pod.metadata.namespace : undefined
      return scopedNs === entry.systemNamespace ? podNs === entry.systemNamespace : podNs !== entry.systemNamespace
    }
    const prevPods = new Map<string, ProjectedPod>()
    for (const [k, p] of entry.podsByName) {
      if (inScope(p)) prevPods.set(k, p)
    }
    const next = new Map<string, ProjectedPod>()
    for (const [k, p] of entry.podsByName) {
      if (!inScope(p)) next.set(k, p)
    }
    const freshInScope = new Map<string, ProjectedPod>()
    for (const pod of projPods) {
      const name = String(pod.metadata?.name ?? "")
      if (!name) continue
      if (this.isTombstoned(entry, name, pod, nowMs)) continue
      const cur = entry.podsByName.get(name)
      let chosen = pod
      if (cur) {
        const curRv = parseResourceVersion(cur.metadata?.resourceVersion)
        const incRv = parseResourceVersion(pod.metadata?.resourceVersion)
        if (curRv !== null && incRv !== null && curRv > incRv) {
          chosen = cur
        }
      }
      next.set(name, chosen)
      freshInScope.set(name, chosen)
      this.rememberNodeFromPod(entry, chosen)
    }
    entry.podsByName.clear()
    for (const [name, chosen] of next) entry.podsByName.set(name, chosen)
    for (const [oldName, prevPod] of prevPods) {
      const cur = freshInScope.get(oldName)
      if (!cur) {
        this.pruneProxyPod(entry, oldName)
        this.wakeRemovedPodWaiters(entry, oldName)
        this.emitPodRemoved(entry, oldName, prevPod)
      } else if (isTerminalPod(cur) && !isTerminalPod(prevPod)) {
        this.pruneProxyPod(entry, oldName)
        this.emitPodRemoved(entry, oldName, cur)
      }
    }
    this.pruneStaleStandbyLeasesForEntry(entry, nowMs)
    for (const [name, chosen] of freshInScope) {
      this.trackProxyPod(entry, chosen)
      this.notifyPodWaiters(entry, name, chosen)
    }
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
        this.recordNodeArtifacts(entry, name, node, [])
      }
      for (const nodeName of entry.nodeImages.keys()) if (!present.has(nodeName)) entry.nodeImages.delete(nodeName)
      for (const nodeName of entry.nodeBlobs.keys()) if (!present.has(nodeName)) entry.nodeBlobs.delete(nodeName)
      for (const [podName, lease] of entry.leases) if (!present.has(lease.nodeName)) entry.leases.delete(podName)
      for (const [k, tracked] of entry.proxyPodsByRoleNode) if (!present.has(tracked.nodeName)) entry.proxyPodsByRoleNode.delete(k)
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
      this.pruneProxyNode(entry, name)
    } else {
      entry.nodesByName.set(name, node)
      this.recordNodeArtifacts(entry, name, node, [])
    }
  }

  private applyPodEvent(entry: ClusterEntry, ev: WatchEvent, scopedNs?: string) {
    const nowMs = Date.now()
    entry.fetchedAtMs = nowMs
    if (ev.type === "INITIAL") {
      this.reconcilePodSnapshot(entry, ev.items.map(projectPod), nowMs, scopedNs)
      return
    }
    const pod = projectPod(ev.object)
    const name = String(pod.metadata?.name ?? "")
    if (!name) return
    const podRv = parseResourceVersion(pod.metadata?.resourceVersion)
    if (podRv !== null && (entry.snapshotPodsRv === undefined || podRv > entry.snapshotPodsRv)) {
      entry.snapshotPodsRv = podRv
    }
    if (ev.type === "DELETED") {
      const prev = entry.podsByName.get(name)
      this.recordTombstone(entry, name, ev.object, nowMs)
      entry.podsByName.delete(name)
      entry.leases.delete(name)
      entry.standbyLeases.delete(name)
      this.pruneProxyPod(entry, name)
      this.wakeRemovedPodWaiters(entry, name)
      this.emitPodRemoved(entry, name, prev ?? pod)
      return
    }
    if (this.isTombstoned(entry, name, pod, nowMs)) return
    const existing = entry.podsByName.get(name)
    if (existing && isStalePodUpdate(existing, pod)) return
    entry.podsByName.set(name, pod)
    this.rememberNodeFromPod(entry, pod)
    if (pod.spec?.nodeName) entry.leases.delete(name)
    if (!isStandbyRole(pod)) entry.standbyLeases.delete(name)
    this.trackProxyPod(entry, pod)
    if (isTerminalPod(pod) && (!existing || !isTerminalPod(existing))) {
      this.emitPodRemoved(entry, name, pod)
    }
    this.notifyPodWaiters(entry, name, pod)
  }

  /**
   * Start (single-flight) background Kubernetes `watch("node")` + `watch("pod")` informers for `clusterKey`.
   * Node and pod sync state are decoupled so a node watch error or 403 never flips pod `informerSynced` to false.
   */
  ensureInformer(clusterKey: string, source: InformerK8sSource): Promise<boolean> {
    const entry = this.entry(clusterKey)
    if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) {
      return Promise.resolve(true)
    }
    if (entry.informerInit) return entry.informerInit
    const init = (async () => {
      entry.informerAc?.abort()
      const ac = new AbortController()
      entry.informerAc = ac

      const sysNs = source.systemNamespace && source.systemNamespace.trim() ? source.systemNamespace.trim() : undefined
      entry.systemNamespace = sysNs

      let nodesForbidden = false
      const [nodesRes, podsRes, sysPodsRes] = await Promise.all([
        source.list("node").catch((err) => {
          if (isForbiddenError(err)) nodesForbidden = true
          return null
        }),
        source.list("pod").catch(() => null),
        sysNs ? source.list("pod", { namespace: sysNs }).catch(() => null) : Promise.resolve(null),
      ])
      if (ac.signal.aborted || entry.informerAc !== ac) return false
      if (!podsRes) {
        if (entry.informerAc === ac) entry.informerAc = undefined
        entry.informerSynced = false
        entry.nodesSynced = false
        return false
      }
      entry.nodesForbidden = nodesForbidden
      entry.nodesSynced = nodesRes !== null
      const combinedPods = sysPodsRes ? [...podsRes.items, ...sysPodsRes.items] : podsRes.items
      this.updateSnapshot(clusterKey, nodesRes?.items ?? [], combinedPods, Date.now(), {
        force: true,
        podsResourceVersion: podsRes.resourceVersion,
      })
      entry.informerSynced = true

      const runLoop = (
        kind: "node" | "pod",
        initialRes?: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string },
        watchNs?: string,
        scopedPodNs?: string,
      ) => {
        void (async () => {
          let seeded = initialRes
          let backoffMs = 200
          let consecutiveErrors = 0
          while (!ac.signal.aborted && entry.informerAc === ac) {
            let sawRealEvent = false
            let sawForbidden = false
            const watchStartedAt = Date.now()
            try {
              await source.watch(
                kind,
                {
                  signal: ac.signal,
                  ...(watchNs ? { namespace: watchNs } : {}),
                  ...(seeded ? { initial: seeded } : {}),
                },
                (ev) => {
                  if (ac.signal.aborted || entry.informerAc !== ac) return undefined
                  if (ev.type !== "INITIAL") {
                    sawRealEvent = true
                    consecutiveErrors = 0
                    backoffMs = 200
                  }
                  if (kind === "pod") {
                    if (!watchNs && !entry.informerSynced && (ev.type !== "INITIAL" || consecutiveErrors < 2)) {
                      entry.informerSynced = true
                    }
                    this.applyPodEvent(entry, ev, scopedPodNs)
                  } else {
                    if (!entry.nodesSynced && (ev.type !== "INITIAL" || consecutiveErrors < 2)) {
                      entry.nodesSynced = true
                    }
                    this.applyNodeEvent(entry, ev)
                  }
                  return undefined
                },
                300_000,
              )
              seeded = undefined
              if (ac.signal.aborted || entry.informerAc !== ac) break
              // Watch stream closed cleanly (e.g. normal renewal timeout).
              consecutiveErrors = 0
              if (sawRealEvent || Date.now() - watchStartedAt >= 2_000) {
                backoffMs = 200
                if (kind === "pod") {
                  if (!watchNs) entry.informerSynced = true
                } else entry.nodesSynced = true
              }
            } catch (err) {
              seeded = undefined
              if (ac.signal.aborted || entry.informerAc !== ac) break
              if (kind === "node" && isForbiddenError(err)) {
                entry.nodesForbidden = true
                entry.nodesSynced = false
                sawForbidden = true
                break
              }
              if (watchNs && isForbiddenError(err)) {
                sawForbidden = true
                break
              }
              consecutiveErrors++
              if (consecutiveErrors >= 2) {
                if (kind === "pod") {
                  if (!watchNs) {
                    entry.informerSynced = false
                    this.clearPodWaiters(entry)
                  }
                } else {
                  entry.nodesSynced = false
                }
              }
            }
            if (ac.signal.aborted || entry.informerAc !== ac || sawForbidden) break
            backoffMs = sawRealEvent ? 200 : Math.min(5_000, backoffMs * 2)
            const jitter = Math.floor(Math.random() * Math.max(50, backoffMs * 0.25))
            await sleepAbortable(backoffMs + jitter, ac.signal)
          }
        })()
      }
      runLoop("pod", podsRes, undefined, sysNs ? "__primary__" : undefined)
      if (sysNs && sysPodsRes) runLoop("pod", sysPodsRes, sysNs, sysNs)
      if (!nodesForbidden && nodesRes) runLoop("node", nodesRes)
      else if (!nodesForbidden) runLoop("node")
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
      entry.nodesSynced = false
      this.clearPodWaiters(entry)
      return
    }
    for (const entry of this.clusters.values()) {
      entry.informerAc?.abort()
      entry.informerAc = undefined
      entry.informerSynced = false
      entry.nodesSynced = false
      this.clearPodWaiters(entry)
    }
  }

  stop(): void {
    this.stopInformer()
    this.proxyRestartListeners.clear()
    this.podRemovedListeners.clear()
  }

  isSnapshotFresh(clusterKey: string, nowMs = Date.now()): boolean {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return false
    if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) return true
    return entry.fetchedAtMs > 0 && nowMs - entry.fetchedAtMs <= this.snapshotTtlMs
  }

  updateSnapshot(
    clusterKey: string,
    nodes: ReadonlyArray<KubeObject>,
    pods: ReadonlyArray<KubeObject>,
    nowMs = Date.now(),
    opts?: UpdateSnapshotOptions,
  ): void {
    const entry = this.entry(clusterKey)
    const incomingRv = parseResourceVersion(opts?.podsResourceVersion)
    if (!opts?.force) {
      if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) return
      if (opts?.fetchedAtMs !== undefined && nowMs - opts.fetchedAtMs > this.snapshotTtlMs) return
      if (incomingRv !== null && entry.snapshotPodsRv !== undefined && incomingRv < entry.snapshotPodsRv) return
    }
    const projNodes = nodes.map(projectNode)
    const projPods = pods.map(projectPod)
    entry.nodesByName.clear()
    for (const node of projNodes) {
      const name = String(node.metadata?.name ?? "")
      if (name) entry.nodesByName.set(name, node)
    }
    entry.fetchedAtMs = opts?.fetchedAtMs ?? nowMs
    if (incomingRv !== null && (entry.snapshotPodsRv === undefined || incomingRv > entry.snapshotPodsRv)) {
      entry.snapshotPodsRv = incomingRv
    }
    this.reconcilePodSnapshot(entry, projPods, nowMs)

    const present = new Set<string>()
    const { byNode } = groupPodsByNode(entry.podsByName.values())
    for (const node of projNodes) {
      const nodeName = typeof node.metadata?.name === "string" ? node.metadata.name : ""
      if (!nodeName) continue
      present.add(nodeName)
      this.recordNodeArtifacts(entry, nodeName, node, byNode.get(nodeName) ?? [])
    }
    // Always record node image/blob history from running pods even when nodes are forbidden or absent from the node list.
    for (const [nodeName, podsOnNode] of byNode) {
      if (present.has(nodeName)) continue
      this.recordNodeArtifacts(entry, nodeName, undefined, podsOnNode)
    }
    const validNodes = projNodes.length > 0 ? present : new Set<string>(byNode.keys())
    for (const nodeName of entry.nodeImages.keys()) if (!validNodes.has(nodeName)) entry.nodeImages.delete(nodeName)
    for (const nodeName of entry.nodeBlobs.keys()) if (!validNodes.has(nodeName)) entry.nodeBlobs.delete(nodeName)
    if (projNodes.length > 0 || !entry.nodesForbidden) {
      for (const [podName, lease] of entry.leases) {
        if (projNodes.length === 0 || !present.has(lease.nodeName)) entry.leases.delete(podName)
      }
      if (projNodes.length > 0) {
        for (const [k, tracked] of entry.proxyPodsByRoleNode) {
          if (!present.has(tracked.nodeName)) entry.proxyPodsByRoleNode.delete(k)
        }
      }
    }
  }

  /** Incrementally upsert a single pod into cached state (avoids full snapshot invalidation). */
  upsertPod(clusterKey: string, pod: KubeObject): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    const nowMs = Date.now()
    const proj = projectPod(pod)
    const name = String(proj.metadata?.name ?? "")
    if (!name) return
    this.pruneExpiredTombstones(entry, nowMs)
    if (this.isTombstoned(entry, name, proj, nowMs)) return
    const existing = entry.podsByName.get(name)
    if (existing && isStalePodUpdate(existing, proj)) return
    entry.podsByName.set(name, proj)
    this.rememberNodeFromPod(entry, proj)
    if (proj.spec?.nodeName) entry.leases.delete(name)
    const standbyLease = entry.standbyLeases.get(name)
    const keepEvicting =
      standbyLease?.purpose === "evict" &&
      !proj.metadata?.deletionTimestamp &&
      !isTerminalPod(proj) &&
      proj.metadata?.labels?.["sbxctl.dev/role"] === "evicted"
    if (!isStandbyRole(proj) && !keepEvicting) entry.standbyLeases.delete(name)
    this.trackProxyPod(entry, proj)
    if (isTerminalPod(proj) && (!existing || !isTerminalPod(existing))) {
      this.emitPodRemoved(entry, name, proj)
    }
    this.notifyPodWaiters(entry, name, proj)
  }

  /** Incrementally remove a pod (or all pods labelled with `sbxctl.dev/sandbox=podName`) from cached state. */
  removePod(clusterKey: string, podName: string, bySandbox = false): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    const nowMs = Date.now()
    const prevDirect = entry.podsByName.get(podName)
    if (prevDirect) {
      this.recordTombstone(entry, podName, prevDirect, nowMs)
    } else if (!bySandbox) {
      this.recordTombstone(entry, podName, undefined, nowMs)
    }
    entry.leases.delete(podName)
    entry.standbyLeases.delete(podName)
    entry.podsByName.delete(podName)
    this.pruneProxyPod(entry, podName)
    this.wakeRemovedPodWaiters(entry, podName)
    if (prevDirect || !bySandbox) this.emitPodRemoved(entry, podName, prevDirect)
    if (bySandbox) {
      for (const [name, p] of [...entry.podsByName.entries()]) {
        if (p.metadata?.labels?.["sbxctl.dev/sandbox"] === podName) {
          this.recordTombstone(entry, name, p, nowMs)
          entry.podsByName.delete(name)
          entry.leases.delete(name)
          entry.standbyLeases.delete(name)
          this.pruneProxyPod(entry, name)
          this.wakeRemovedPodWaiters(entry, name)
          this.emitPodRemoved(entry, name, p)
        }
      }
    }
  }

  schedule(
    clusterKey: string,
    request: ScheduleRequest,
    options: {
      readonly snapshot?: ScheduleSnapshot
      readonly reserveLease?: boolean
      readonly reserveStandbyLease?: boolean
      readonly nowMs?: number
    } = {},
  ): ScheduleDecision {
    const nowMs = options.nowMs ?? Date.now()
    if (options.snapshot) {
      this.updateSnapshot(clusterKey, options.snapshot.nodes, options.snapshot.pods, nowMs, {
        ...(options.snapshot.fetchedAtMs !== undefined ? { fetchedAtMs: options.snapshot.fetchedAtMs } : {}),
        ...(options.snapshot.podsResourceVersion ? { podsResourceVersion: options.snapshot.podsResourceVersion } : {}),
      })
    } else if (!this.isSnapshotFresh(clusterKey, nowMs)) {
      return { stale: true, preferredNodes: [], standbyOrder: [] }
    }

    const entry = this.entry(clusterKey)
    this.pruneExpiredLeases(entry, nowMs)
    const leasedStandby = this.activeLeasedStandbyNames(entry, nowMs)
    const evictingStandby = this.activeEvictingStandbyNames(entry, nowMs)
    const nodes = [...entry.nodesByName.values()]
    const pods = [...entry.podsByName.values()]
    const grouped = groupPodsByNode(pods)
    const state: NodeHistoryState = {
      images: entry.nodeImages,
      blobs: entry.nodeBlobs,
      leases: [...entry.leases.values()],
      leasedStandbyNames: leasedStandby,
      evictingStandbyNames: evictingStandby,
    }
    const ranked = rankNodes(nodes, pods, request, state, grouped)
    const shouldReserveStandby = options.reserveStandbyLease ?? options.reserveLease !== false
    const rrOffset = shouldReserveStandby && request.standbyCandidates?.length ? entry.standbyCursor++ : 0
    const standby = request.standbyCandidates?.length
      ? rankStandbyCandidates(request.standbyCandidates, pods, request, state, {
          leasedNames: leasedStandby,
          roundRobinOffset: rrOffset,
          grouped,
        })
      : []
    const holds = request.holdCandidates?.length
      ? rankHoldCandidates(request.holdCandidates, nodes, pods, request, state, grouped)
      : []

    let leasedStandbyName: string | undefined
    if (shouldReserveStandby && standby.length > 0) {
      const topStandby = standby[0]!
      if (!leasedStandby.has(topStandby.name) && this.reserveStandbyLease(clusterKey, topStandby.name, request.podName, this.standbyLeaseTtlMs, nowMs)) {
        leasedStandbyName = topStandby.name
      }
    }

    const topNode = ranked[0]?.nodeName
    const evictStandbyPods = ranked[0]?.evictStandbyPods
    if (topNode && options.reserveLease !== false) {
      entry.leases.set(request.podName, {
        podName: request.podName,
        nodeName: topNode,
        cpuMilli: request.cpuMilli,
        memoryMiB: request.memoryMiB,
        expiresAtMs: nowMs + this.leaseTtlMs,
      })
      for (const victimName of evictStandbyPods ?? []) {
        this.reserveStandbyLease(clusterKey, victimName, request.podName, this.standbyLeaseTtlMs, nowMs, "evict")
      }
    }

    return {
      stale: false,
      preferredNodes: ranked.map(({ nodeName, weight, tier }) => ({ nodeName, weight, tier })),
      ...(topNode ? { topNode } : {}),
      standbyOrder: standby.map((s) => s.name),
      ...(leasedStandbyName ? { leasedStandby: leasedStandbyName } : {}),
      ...(holds.length ? { holdOrder: holds.map((h) => h.name) } : {}),
      ...(evictStandbyPods?.length ? { evictStandbyPods } : {}),
    }
  }

  /**
   * One-shot Wave-1 planner: returns existing pods (`NameInUse`), sorted standby/hold pools, and
   * locality-ranked nodes from the cached/informer state in <1ms without extra K8s LIST/GET calls.
   */
  planCreate(
    clusterKey: string,
    request: PlanCreateRequest,
    options: {
      readonly snapshot?: ScheduleSnapshot
      readonly reserveLease?: boolean
      readonly nowMs?: number
    } = {},
  ): PlanCreateResult {
    const nowMs = options.nowMs ?? Date.now()
    if (options.snapshot) {
      this.updateSnapshot(clusterKey, options.snapshot.nodes, options.snapshot.pods, nowMs, {
        ...(options.snapshot.fetchedAtMs !== undefined ? { fetchedAtMs: options.snapshot.fetchedAtMs } : {}),
        ...(options.snapshot.podsResourceVersion ? { podsResourceVersion: options.snapshot.podsResourceVersion } : {}),
      })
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
    const activeExistingPods = existingPods.filter((p) => !p.metadata?.deletionTimestamp && !isTerminalPod(p))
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
        app: request.app,
        arch: request.arch,
        cpuMilli: Math.round(request.cpu * 1000),
        memoryMiB: request.memoryMiB,
        image: request.image,
        ...(request.baseSnapshotKey ? { baseSnapshotKey: request.baseSnapshotKey } : {}),
        ...(request.overlayKey ? { overlayKey: request.overlayKey } : {}),
        ...(request.reserveKey ? { reserveKey: request.reserveKey } : {}),
        ...(request.reservePriorityClass ? { reservePriorityClass: request.reservePriorityClass } : {}),
        ...(readyStandby.length ? { standbyCandidates: readyStandby } : {}),
        ...(readyHolds.length ? { holdCandidates: readyHolds } : {}),
      },
      {
        reserveLease: options.reserveLease ?? (!request.reserveKey && readyStandby.length === 0 && activeExistingPods.length === 0),
        reserveStandbyLease: options.reserveLease !== false && activeExistingPods.length === 0,
        nowMs,
      },
    )

    return {
      ...decision,
      existingPods,
      standbyPods: sortByNameOrder(standbyPods, decision.standbyOrder),
      holdPods: sortByNameOrder(holdPods, decision.holdOrder),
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
    if (data.podName && data.releaseLease !== false) {
      entry.leases.delete(data.podName)
      this.releaseOwnedEvictLeases(entry, data.podName)
    }
    if (data.pod) this.upsertPod(clusterKey, data.pod)
    if (data.nodeName) {
      if (data.image) {
        let set = entry.nodeImages.get(data.nodeName)
        if (!set) entry.nodeImages.set(data.nodeName, (set = new Set()))
        addBounded(set, data.image, MAX_NODE_IMAGES)
      }
      if (data.blobs?.length) {
        let set = entry.nodeBlobs.get(data.nodeName)
        if (!set) entry.nodeBlobs.set(data.nodeName, (set = new Set()))
        for (const blob of data.blobs) addBounded(set, blob, MAX_NODE_BLOBS)
      }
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
      this.releaseOwnedEvictLeases(entry, podName)
      this.removePod(clusterKey, podName, true)
      return
    }
    if (!entry.informerSynced) entry.fetchedAtMs = 0
  }

  /** Test inspection helper. */
  snapshotState(clusterKey: string) {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return null
    const nowMs = Date.now()
    return {
      fetchedAtMs: entry.fetchedAtMs,
      informerSynced: entry.informerSynced,
      nodesSynced: entry.nodesSynced,
      nodesForbidden: entry.nodesForbidden,
      nodeCount: entry.nodesByName.size,
      podCount: entry.podsByName.size,
      leases: [...entry.leases.values()],
      standbyLeases: [...this.activeLeasedStandbyNames(entry, nowMs)],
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

const isRecord = (v: unknown): v is Record<string, any> => typeof v === "object" && v !== null && !Array.isArray(v)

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

  const upsertProjectedPod = (clusterKey: string, pod: unknown) => {
    if (!isRecord(pod) || typeof pod.metadata?.name !== "string" || !pod.metadata.name) {
      return json({ error: "pod with metadata.name required" }, 400)
    }
    registry.upsertPod(clusterKey, pod)
    return json({ ok: true })
  }

  const deletePodByName = (clusterKey: string, podName: unknown, bySandbox: boolean) => {
    if (typeof podName !== "string" || !podName) {
      return json({ error: "podName required" }, 400)
    }
    registry.removePod(clusterKey, podName, bySandbox)
    return json({ ok: true })
  }

  const postRoutes: Readonly<Record<string, (clusterKey: string, body: Record<string, any>) => Response>> = {
    "/v1/schedule": (clusterKey, body) => {
      if (!isRecord(body.request) || typeof body.request.podName !== "string" || !body.request.podName) {
        return json({ error: "valid request with podName required" }, 400)
      }
      if (body.snapshot !== undefined && (!isRecord(body.snapshot) || !Array.isArray(body.snapshot.nodes) || !Array.isArray(body.snapshot.pods))) {
        return json({ error: "snapshot must include nodes and pods arrays" }, 400)
      }
      return json(
        registry.schedule(clusterKey, body.request as ScheduleRequest, {
          ...(body.snapshot ? { snapshot: body.snapshot } : {}),
          ...(typeof body.reserveLease === "boolean" ? { reserveLease: body.reserveLease } : {}),
          ...(typeof body.reserveStandbyLease === "boolean" ? { reserveStandbyLease: body.reserveStandbyLease } : {}),
        }),
      )
    },
    "/v1/plan-create": (clusterKey, body) => {
      if (!isRecord(body.request) || typeof body.request.podName !== "string" || !body.request.podName) {
        return json({ error: "valid request with podName required" }, 400)
      }
      if (body.snapshot !== undefined && (!isRecord(body.snapshot) || !Array.isArray(body.snapshot.nodes) || !Array.isArray(body.snapshot.pods))) {
        return json({ error: "snapshot must include nodes and pods arrays" }, 400)
      }
      return json(
        registry.planCreate(clusterKey, body.request as PlanCreateRequest, {
          ...(body.snapshot ? { snapshot: body.snapshot } : {}),
          ...(typeof body.reserveLease === "boolean" ? { reserveLease: body.reserveLease } : {}),
        }),
      )
    },
    "/v1/snapshot": (clusterKey, body) => {
      const snap = isRecord(body.snapshot) ? body.snapshot : body
      if (!Array.isArray(snap.nodes) || !Array.isArray(snap.pods)) {
        return json({ error: "nodes and pods arrays required" }, 400)
      }
      registry.updateSnapshot(clusterKey, snap.nodes, snap.pods, undefined, {
        ...(typeof snap.fetchedAtMs === "number" ? { fetchedAtMs: snap.fetchedAtMs } : {}),
        ...(typeof snap.podsResourceVersion === "string" && snap.podsResourceVersion
          ? { podsResourceVersion: snap.podsResourceVersion }
          : {}),
      })
      return json({ ok: true })
    },
    "/v1/report": (clusterKey, body) => {
      registry.report(clusterKey, body)
      return json({ ok: true })
    },
    "/v1/record": (clusterKey, body) => {
      registry.report(clusterKey, body)
      return json({ ok: true })
    },
    "/v1/pod-upsert": (clusterKey, body) => upsertProjectedPod(clusterKey, body.pod),
    "/v1/pod-remove": (clusterKey, body) => deletePodByName(clusterKey, body.podName, body.bySandbox === true),
    "/v1/pod-event": (clusterKey, body) => {
      if (body.op === "upsert") return upsertProjectedPod(clusterKey, body.pod)
      if (body.op === "remove") return deletePodByName(clusterKey, body.podName, body.bySandbox === true)
      return json({ error: "op must be upsert or remove" }, 400)
    },
    "/v1/invalidate": (clusterKey, body) => {
      registry.invalidate(clusterKey, typeof body.podName === "string" && body.podName ? body.podName : undefined)
      return json({ ok: true })
    },
    "/v1/standby-lease-release": (clusterKey, body) => {
      if (typeof body.podName !== "string" || !body.podName) return json({ error: "podName required" }, 400)
      const owner = typeof body.owner === "string" && body.owner ? body.owner : undefined
      registry.releaseStandbyLease(clusterKey, body.podName, owner)
      return json({ ok: true })
    },
    "/v1/peer-blob": (clusterKey, body) => {
      const blobKey = typeof body.blobKey === "string" ? body.blobKey : ""
      if (!blobKey) return json({ error: "blobKey required" }, 400)
      const excludeNodeName = typeof body.excludeNodeName === "string" ? body.excludeNodeName : undefined
      const app = typeof body.app === "string" ? body.app : undefined
      return json({ peer: registry.findPeerBlobHost(clusterKey, blobKey, excludeNodeName, app) })
    },
    "/v1/blob-cache-nodes": (clusterKey, body) => {
      const app = typeof body.app === "string" ? body.app : undefined
      return json({ nodes: registry.listBlobCacheNodes(clusterKey, app) })
    },
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    maxRequestBodySize: MAX_RPC_BODY_BYTES,
    fetch: async (request) => {
      if (!authOk(request.headers.get("authorization"), token)) return json({ error: "unauthorized" }, 401)
      const url = new URL(request.url)
      if (request.method === "GET") {
        if (url.pathname === "/v1/health") return json({ ok: true })
        if (url.pathname === "/v1/snapshot-fresh") {
          const clusterKey = url.searchParams.get("clusterKey") ?? ""
          return json({ fresh: Boolean(clusterKey) && registry.isSnapshotFresh(clusterKey) })
        }
        if (url.pathname === "/v1/node-ip") {
          const clusterKey = url.searchParams.get("clusterKey") ?? ""
          const nodeName = url.searchParams.get("nodeName") ?? ""
          if (!clusterKey || !nodeName) return json({ error: "clusterKey and nodeName required" }, 400)
          return json({ internalIP: registry.getNodeInternalIp(clusterKey, nodeName) ?? null })
        }
        if (url.pathname === "/v1/proxy-pods") {
          const clusterKey = url.searchParams.get("clusterKey") ?? ""
          if (!clusterKey) return json({ error: "clusterKey required" }, 400)
          const app = url.searchParams.get("app") ?? undefined
          return json(registry.getProxyPods(clusterKey, app))
        }
        return json({ error: "not found" }, 404)
      }
      if (request.method !== "POST") return json({ error: "not found" }, 404)
      const handler = postRoutes[url.pathname]
      if (!handler) return json({ error: "not found" }, 404)
      let body: unknown
      try {
        body = await request.json()
      } catch {
        return json({ error: "invalid JSON" }, 400)
      }
      if (!isRecord(body)) return json({ error: "JSON object required" }, 400)
      const clusterKey = typeof body.clusterKey === "string" ? body.clusterKey : ""
      if (!clusterKey) return json({ error: "clusterKey required" }, 400)
      return handler(clusterKey, body)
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
      readonly snapshot?: ScheduleSnapshot
      readonly reserveLease?: boolean
      readonly reserveStandbyLease?: boolean
    },
  ) => Promise<ScheduleDecision | null>
  readonly planCreate: (
    clusterKey: string,
    request: PlanCreateRequest,
    options?: {
      readonly snapshot?: ScheduleSnapshot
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
  readonly releaseStandbyLease: (clusterKey: string, podName: string, owner?: string) => Promise<void>
  readonly waitForPod?: (
    clusterKey: string,
    podName: string,
    predicate: (pod: ProjectedPod) => boolean,
    timeoutMs: number,
    signal?: AbortSignal,
  ) => Promise<ProjectedPod | null>
  readonly getPod?: (clusterKey: string, podName: string) => ProjectedPod | undefined
  readonly getNodeInternalIp?: (clusterKey: string, nodeName: string) => string | undefined
  readonly fetchNodeInternalIp?: (clusterKey: string, nodeName: string) => Promise<string | undefined>
  readonly onProxyRestart?: (cb: (ev: ProxyRestartEvent) => void) => () => void
  readonly onPodRemoved?: (cb: (ev: PodRemovedEvent) => void) => () => void
  readonly getProxyPods?: (
    clusterKey: string,
    app?: string,
  ) => {
    readonly nodeProxyByNode: Record<string, ProxyPodInfo>
    readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
    readonly blobCacheByNode: Record<string, ProxyPodInfo>
  }
  readonly fetchProxyPods?: (
    clusterKey: string,
    app?: string,
  ) => Promise<{
    readonly nodeProxyByNode: Record<string, ProxyPodInfo>
    readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
    readonly blobCacheByNode?: Record<string, ProxyPodInfo>
  } | null>
  readonly findPeerBlobHost?: (
    clusterKey: string,
    blobKey: string,
    excludeNodeName?: string,
    app?: string,
  ) => Promise<ProxyPodInfo | null>
  readonly listBlobCacheNodes?: (clusterKey: string, app?: string) => Promise<ProxyPodInfo[]>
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
  releaseStandbyLease: async (clusterKey, podName, owner) => void registry.releaseStandbyLease(clusterKey, podName, owner),
  waitForPod: (clusterKey, podName, predicate, timeoutMs, signal) => registry.waitForPod(clusterKey, podName, predicate, timeoutMs, signal),
  getPod: (clusterKey, podName) => registry.getPod(clusterKey, podName),
  getNodeInternalIp: (clusterKey, nodeName) => registry.getNodeInternalIp(clusterKey, nodeName),
  fetchNodeInternalIp: async (clusterKey, nodeName) => registry.getNodeInternalIp(clusterKey, nodeName),
  onProxyRestart: (cb) => registry.onProxyRestart(cb),
  onPodRemoved: (cb) => registry.onPodRemoved(cb),
  getProxyPods: (clusterKey, app) => registry.getProxyPods(clusterKey, app),
  fetchProxyPods: async (clusterKey, app) => registry.getProxyPods(clusterKey, app),
  findPeerBlobHost: async (clusterKey, blobKey, excludeNodeName, app) =>
    registry.findPeerBlobHost(clusterKey, blobKey, excludeNodeName, app),
  listBlobCacheNodes: async (clusterKey, app) => registry.listBlobCacheNodes(clusterKey, app),
})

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
      if (!resp.ok) {
        await resp.body?.cancel().catch(() => undefined)
        return null
      }
      return (await resp.json()) as T
    } catch {
      return null
    }
  }
  const projectSnapshot = (snapshot?: ScheduleSnapshot) =>
    snapshot
      ? {
          nodes: snapshot.nodes.map(projectNode),
          pods: snapshot.pods.map(projectPod),
          ...(typeof snapshot.fetchedAtMs === "number" ? { fetchedAtMs: snapshot.fetchedAtMs } : {}),
          ...(snapshot.podsResourceVersion ? { podsResourceVersion: snapshot.podsResourceVersion } : {}),
        }
      : undefined

  return {
    isSnapshotFresh: async (clusterKey) => {
      try {
        const resp = await fetch(`${cleanUrl}/v1/snapshot-fresh?clusterKey=${encodeURIComponent(clusterKey)}`, {
          headers: { authorization: headers.authorization },
          signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
        })
        if (!resp.ok) {
          await resp.body?.cancel().catch(() => undefined)
          return false
        }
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
        ...(typeof options.reserveStandbyLease === "boolean" ? { reserveStandbyLease: options.reserveStandbyLease } : {}),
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
      await post("/v1/pod-upsert", { clusterKey, pod: projectPod(pod) })
    },
    removePod: async (clusterKey, podName, bySandbox = false) => {
      await post("/v1/pod-remove", { clusterKey, podName, bySandbox })
    },
    invalidate: async (clusterKey, podName) => {
      await post("/v1/invalidate", { clusterKey, ...(podName ? { podName } : {}) })
    },
    releaseStandbyLease: async (clusterKey, podName, owner) => {
      await post("/v1/standby-lease-release", { clusterKey, podName, ...(owner ? { owner } : {}) })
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
    fetchNodeInternalIp: async (clusterKey, nodeName) => {
      try {
        const resp = await fetch(
          `${cleanUrl}/v1/node-ip?clusterKey=${encodeURIComponent(clusterKey)}&nodeName=${encodeURIComponent(nodeName)}`,
          {
            headers: { authorization: headers.authorization },
            signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
          },
        )
        if (!resp.ok) {
          await resp.body?.cancel().catch(() => undefined)
          return undefined
        }
        const body = (await resp.json()) as { internalIP?: string | null }
        return typeof body.internalIP === "string" && body.internalIP ? body.internalIP : undefined
      } catch {
        return undefined
      }
    },
    fetchProxyPods: async (clusterKey, app) => {
      try {
        const qs = new URLSearchParams({ clusterKey, ...(app ? { app } : {}) })
        const resp = await fetch(`${cleanUrl}/v1/proxy-pods?${qs.toString()}`, {
          headers: { authorization: headers.authorization },
          signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
        })
        if (!resp.ok) {
          await resp.body?.cancel().catch(() => undefined)
          return null
        }
        return (await resp.json()) as {
          readonly nodeProxyByNode: Record<string, ProxyPodInfo>
          readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
        }
      } catch {
        return null
      }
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
