/**
 * Pure locality-aware scheduling math, pod/node projections, and candidate filters for Nitro.
 *
 * Ranks ready, schedulable cluster nodes that can fit a sandbox so pods land on warm nodes that
 * already hold the required container image and cached S3 artifacts, emitting soft affinity
 * terms (or hard affinity for `--no-scale`) while allowing Karpenter scale-out when needed.
 */
import { OWNER, RESERVATION_KEY } from "./types.ts"
import type { KubeObject } from "./util.ts"

export type { KubeObject } from "./util.ts"

export const BASE_SNAPSHOT_ANN = "sbxctl.dev/base-snapshot"

const MAX_AFFINITY_TERMS = 8
const DEFAULT_ALLOCATABLE_PODS = 110

const MEM_UNITS: Readonly<Record<string, number>> = {
  Ki: 1 / 1024,
  Mi: 1,
  Gi: 1024,
  Ti: 1024 * 1024,
  Pi: 1024 * 1024 * 1024,
  Ei: 1024 * 1024 * 1024 * 1024,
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
  const value = m ? Number(m[1]) : NaN
  if (!Number.isFinite(value) || value <= 0) return 0
  const unit = m![2] ?? ""
  return Math.floor(value * (unit === "m" ? 1 : unit === "u" ? 1e-3 : unit === "n" ? 1e-6 : 1000))
}

/** Parse a Kubernetes memory quantity into integer MiB. */
export const parseMemoryMiB = (raw: unknown): number => {
  if (typeof raw === "number") return Number.isFinite(raw) && raw > 0 ? Math.floor(raw / (1024 * 1024)) : 0
  if (typeof raw !== "string") return 0
  const m = MEM_QTY_RE.exec(raw.trim())
  const value = m ? Number(m[1]) : NaN
  if (!Number.isFinite(value) || value <= 0) return 0
  return Math.floor(value * (MEM_UNITS[m![2] ?? ""] ?? 1 / (1024 * 1024)))
}

const parsePodsCount = (raw: unknown): number => {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw.trim()) : NaN
  return Number.isInteger(n) && n > 0 ? n : DEFAULT_ALLOCATABLE_PODS
}

const labelsOf = (obj: KubeObject | undefined) => (obj?.metadata?.labels ?? {}) as Record<string, string | undefined>
const nameOf = (obj: KubeObject | undefined) => (typeof obj?.metadata?.name === "string" ? obj.metadata.name : "")

/** Whether a cluster node is Ready, schedulable for `arch`, and bears no blocking taints. */
export const isNodeSchedulable = (node: KubeObject, arch: string): boolean => {
  if (node.spec?.unschedulable === true || node.metadata?.deletionTimestamp) return false
  if (labelsOf(node)["kubernetes.io/arch"] !== arch) return false
  const conditions = (node.status?.conditions ?? []) as ReadonlyArray<KubeObject>
  if (!conditions.some((c) => c?.type === "Ready" && c?.status === "True")) return false
  const taints = (node.spec?.taints ?? []) as ReadonlyArray<KubeObject>
  return !taints.some((t) => t?.effect === "NoSchedule" || t?.effect === "NoExecute")
}

const containerResources = (c: KubeObject) => ({
  cpuMilli: parseCpuMilli(c?.resources?.requests?.cpu ?? c?.resources?.limits?.cpu),
  memoryMiB: parseMemoryMiB(c?.resources?.requests?.memory ?? c?.resources?.limits?.memory),
})

/** What the cluster adds to a pod for its runtime class (`spec.overhead`): the microVM around a sandbox. */
const podOverhead = (pod: KubeObject) => ({
  cpuMilli: parseCpuMilli(pod.spec?.overhead?.cpu),
  memoryMiB: parseMemoryMiB(pod.spec?.overhead?.memory),
})

/**
 * What the next sandbox will have added to it: what the pods of its runtime class have. Only the
 * cluster knows the figure and writes it on each pod it admits, so with none here yet it is nothing.
 */
const overheadSeen = (pods: ReadonlyArray<KubeObject>, runtimeClass: string | undefined) => {
  let cpuMilli = 0
  let memoryMiB = 0
  for (const pod of runtimeClass ? pods : []) {
    if (pod.spec?.runtimeClassName !== runtimeClass) continue
    const over = podOverhead(pod)
    cpuMilli = Math.max(cpuMilli, over.cpuMilli)
    memoryMiB = Math.max(memoryMiB, over.memoryMiB)
  }
  return { cpuMilli, memoryMiB }
}

/** Effective Kubernetes resource request of a pod across containers and initContainers, with its overhead. */
export const podRequests = (pod: KubeObject): { readonly cpuMilli: number; readonly memoryMiB: number } => {
  let cpuMilli = 0
  let memoryMiB = 0
  for (const c of (Array.isArray(pod.spec?.containers) ? pod.spec.containers : []) as ReadonlyArray<KubeObject>) {
    const res = containerResources(c)
    cpuMilli += res.cpuMilli
    memoryMiB += res.memoryMiB
  }
  let maxInitCpu = 0
  let maxInitMem = 0
  for (const init of (Array.isArray(pod.spec?.initContainers) ? pod.spec.initContainers : []) as ReadonlyArray<KubeObject>) {
    const res = containerResources(init)
    maxInitCpu = Math.max(maxInitCpu, res.cpuMilli)
    maxInitMem = Math.max(maxInitMem, res.memoryMiB)
  }
  const over = podOverhead(pod)
  return { cpuMilli: Math.max(cpuMilli, maxInitCpu) + over.cpuMilli, memoryMiB: Math.max(memoryMiB, maxInitMem) + over.memoryMiB }
}

export const isTerminalPod = (pod: KubeObject): boolean => {
  const phase = pod.status?.phase
  return phase === "Succeeded" || phase === "Failed"
}

export const isArtifactPod = (pod: KubeObject): boolean => {
  const phase = pod.status?.phase
  return phase !== "Pending" && phase !== "Failed"
}

/** Reservation hold pods without a reservation key run below sandbox priority and are preemptible. */
export const isPreemptibleReservation = (pod: KubeObject, reservePriorityClass?: string): boolean => {
  const labels = labelsOf(pod)
  if (labels[RESERVATION_KEY]) return false
  return labels["sbxctl.dev/role"] === "reservation" || Boolean(reservePriorityClass && pod.spec?.priorityClassName === reservePriorityClass)
}

/**
 * Unclaimed, unkeyed `role=standby` pods (`sbx reserve --warm`) that may be reclaimed by the
 * control plane to free node capacity for a cold sandbox while keeping live sandboxes non-preemptible.
 */
export const isReclaimableStandby = (pod: KubeObject, app?: string): boolean => {
  if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) return false
  const labels = labelsOf(pod)
  return labels["sbxctl.dev/role"] === "standby" && !labels[RESERVATION_KEY] && (!app || labels["sbxctl.dev/app"] === app)
}

const imageMatches = (cachedRef: string, wanted: string): boolean => {
  if (cachedRef === wanted) return true
  const digestAt = wanted.indexOf("@sha256:")
  if (digestAt >= 0 && cachedRef.endsWith(wanted.slice(digestAt))) return true
  const slash = wanted.lastIndexOf("/")
  const hasTagOrDigest = wanted.includes(":", slash + 1) || digestAt >= 0
  return (!hasTagOrDigest && cachedRef === `${wanted}:latest`) || (wanted.endsWith(":latest") && cachedRef === wanted.slice(0, -7))
}

/** Match an exact image ref, its `@sha256:` digest suffix, or implicit `:latest` tag. */
export const hasCachedImage = (cached: ReadonlySet<string>, wanted: string): boolean => {
  if (!wanted) return false
  if (cached.has(wanted)) return true
  for (const ref of cached) if (imageMatches(ref, wanted)) return true
  return false
}

export const eachNodeImage = (node: KubeObject | undefined, fn: (name: string) => boolean | void): boolean => {
  for (const entry of (Array.isArray(node?.status?.images) ? node.status.images : []) as ReadonlyArray<KubeObject>) {
    for (const name of (Array.isArray(entry?.names) ? entry.names : []) as ReadonlyArray<unknown>) {
      if (typeof name === "string" && name && fn(name) === true) return true
    }
  }
  return false
}

export const eachPodImage = (pod: KubeObject, fn: (img: string) => boolean | void): boolean => {
  if (!isArtifactPod(pod)) return false
  for (const group of [pod.spec?.containers, pod.spec?.initContainers]) {
    for (const c of (Array.isArray(group) ? group : []) as ReadonlyArray<KubeObject>) {
      if (typeof c?.image === "string" && c.image && fn(c.image) === true) return true
    }
  }
  return false
}

const hasImageOnNode = (node: KubeObject | undefined, podsOnNode: ReadonlyArray<KubeObject>, wanted: string, remembered?: ReadonlySet<string>) =>
  Boolean(wanted) &&
  (Boolean(remembered && hasCachedImage(remembered, wanted)) ||
    eachNodeImage(node, (name) => imageMatches(name, wanted)) ||
    podsOnNode.some((pod) => eachPodImage(pod, (img) => imageMatches(img, wanted))))

const hasBlobOnNode = (podsOnNode: ReadonlyArray<KubeObject>, key: string | undefined, remembered?: ReadonlySet<string>) =>
  Boolean(key) &&
  (Boolean(remembered?.has(key!)) || podsOnNode.some((pod) => isArtifactPod(pod) && pod.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === key))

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
  readonly reserveKey?: string
  readonly reserveOwner?: string
  readonly reservePriorityClass?: string
  /** The runtime class the sandbox runs in: its pods say what is added to each. */
  readonly runtimeClass?: string
  readonly standbyCandidates?: ReadonlyArray<StandbyCandidate>
  readonly holdCandidates?: ReadonlyArray<StandbyCandidate>
}

export interface RankedNode {
  readonly nodeName: string
  readonly tier: 1 | 2
  readonly weight: number
  readonly hasImage: boolean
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

const weightFor = (tier: 1 | 2, index: number) =>
  tier === 2 ? Math.max(35, 60 - index * 3) : Math.max(5, 20 - index * 2)

export type GroupedPods = { readonly byNode: Map<string, KubeObject[]>; readonly scheduledNames: Set<string> }

export const groupPodsByNode = (pods: Iterable<KubeObject>): GroupedPods => {
  const byNode = new Map<string, KubeObject[]>()
  const scheduledNames = new Set<string>()
  for (const pod of pods) {
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    if (!nodeName) continue
    let list = byNode.get(nodeName)
    if (!list) byNode.set(nodeName, (list = []))
    list.push(pod)
    const name = nameOf(pod)
    if (name && !isTerminalPod(pod)) scheduledNames.add(name)
  }
  return { byNode, scheduledNames }
}

const groupLeasesByNode = (leases: ReadonlyArray<InFlightLease> | undefined, scheduledNames: ReadonlySet<string>, excludePodName?: string) => {
  const leasesByNode = new Map<string, InFlightLease[]>()
  for (const lease of leases ?? []) {
    if ((excludePodName && lease.podName === excludePodName) || scheduledNames.has(lease.podName)) continue
    let list = leasesByNode.get(lease.nodeName)
    if (!list) leasesByNode.set(lease.nodeName, (list = []))
    list.push(lease)
  }
  return leasesByNode
}

const computeNodeFreeCapacity = (
  node: KubeObject,
  podsOnNode: ReadonlyArray<KubeObject>,
  leasesOnNode: ReadonlyArray<InFlightLease>,
  over: { readonly cpuMilli: number; readonly memoryMiB: number },
  ignorePod?: (pod: KubeObject) => boolean,
) => {
  const alloc = node.status?.allocatable ?? node.status?.capacity ?? {}
  let freeCpuMilli = parseCpuMilli(alloc.cpu)
  let freeMemoryMiB = parseMemoryMiB(alloc.memory)
  let freePods = parsePodsCount(alloc.pods)
  for (const pod of podsOnNode) {
    if (isTerminalPod(pod) || ignorePod?.(pod)) continue
    const req = podRequests(pod)
    freeCpuMilli -= req.cpuMilli
    freeMemoryMiB -= req.memoryMiB
    freePods -= 1
  }
  for (const lease of leasesOnNode) {
    freeCpuMilli -= lease.cpuMilli + over.cpuMilli
    freeMemoryMiB -= lease.memoryMiB + over.memoryMiB
    freePods -= 1
  }
  return { freeCpuMilli, freeMemoryMiB, freePods }
}

const nodeLocalityScore = (
  node: KubeObject | undefined,
  podsOnNode: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "image" | "baseSnapshotKey">,
  state?: Pick<NodeHistoryState, "images" | "blobs">,
  nodeName?: string,
) => {
  const hasImage = hasImageOnNode(node, podsOnNode, request.image, nodeName ? state?.images?.get(nodeName) : undefined)
  const hasBaseBlob = hasBlobOnNode(podsOnNode, request.baseSnapshotKey, nodeName ? state?.blobs?.get(nodeName) : undefined)
  const tier: 1 | 2 = hasImage ? 2 : 1
  return { tier, hasImage, hasBaseBlob }
}

const parseTsOrInf = (raw: unknown): number => {
  if (typeof raw !== "string" || !raw.trim()) return Number.POSITIVE_INFINITY
  const ms = Date.parse(raw)
  return Number.isNaN(ms) ? Number.POSITIVE_INFINITY : ms
}

/** Rank eligible nodes in locality priority order: (2) `image` -> (1) `no image`, plus base blob tie-break & reclaimable standby eviction. */
export const rankNodes = (
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: ScheduleRequest,
  state?: NodeHistoryState,
  grouped?: GroupedPods,
): RankedNode[] => {
  const { byNode, scheduledNames } = grouped ?? groupPodsByNode(pods)
  const leasesByNode = groupLeasesByNode(state?.leases, scheduledNames, request.podName)

  const over = overheadSeen(pods, request.runtimeClass)
  const needCpuMilli = request.cpuMilli + over.cpuMilli
  const needMemoryMiB = request.memoryMiB + over.memoryMiB

  const candidates: Array<Omit<RankedNode, "weight">> = []
  for (const node of nodes) {
    const nodeName = nameOf(node)
    if (!nodeName || !isNodeSchedulable(node, request.arch)) continue
    const podsOnNode = byNode.get(nodeName) ?? []
    let { freeCpuMilli, freeMemoryMiB, freePods } = computeNodeFreeCapacity(
      node,
      podsOnNode,
      leasesByNode.get(nodeName) ?? [],
      over,
      (pod) => {
        const pName = nameOf(pod)
        return isPreemptibleReservation(pod, request.reservePriorityClass) || Boolean(pName && state?.evictingStandbyNames?.has(pName))
      },
    )

    let evictStandbyPods: string[] | undefined
    if (freeCpuMilli < needCpuMilli || freeMemoryMiB < needMemoryMiB || freePods < 1) {
      if (request.reserveKey) continue
      const reclaimable = podsOnNode
        .filter((p) => {
          const pName = nameOf(p)
          return Boolean(pName) && isReclaimableStandby(p, request.app) && !state?.leasedStandbyNames?.has(pName)
        })
        .sort((a, b) =>
          parseTsOrInf(a.metadata?.annotations?.["sbxctl.dev/expires"]) - parseTsOrInf(b.metadata?.annotations?.["sbxctl.dev/expires"]) ||
          parseTsOrInf(a.metadata?.creationTimestamp) - parseTsOrInf(b.metadata?.creationTimestamp) ||
          nameOf(a).localeCompare(nameOf(b)),
        )
      const victims: string[] = []
      for (const victim of reclaimable) {
        const req = podRequests(victim)
        freeCpuMilli += req.cpuMilli
        freeMemoryMiB += req.memoryMiB
        freePods += 1
        victims.push(nameOf(victim))
        if (freeCpuMilli >= needCpuMilli && freeMemoryMiB >= needMemoryMiB && freePods >= 1) break
      }
      if (freeCpuMilli < needCpuMilli || freeMemoryMiB < needMemoryMiB || freePods < 1) continue
      evictStandbyPods = victims
    }

    const { tier, hasImage, hasBaseBlob } = nodeLocalityScore(node, podsOnNode, request, state, nodeName)
    candidates.push({
      nodeName,
      tier,
      hasImage,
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
    const ea = a.evictStandbyPods?.length ?? 0
    const eb = b.evictStandbyPods?.length ?? 0
    if (ea !== eb) return ea - eb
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
  request: { readonly arch: string; readonly cpuMilli: number; readonly memoryMiB: number; readonly runtimeClass?: string },
  state?: Pick<NodeHistoryState, "leases">,
): ExistingNodeHeadroom => {
  const { byNode, scheduledNames } = groupPodsByNode(pods)
  const leasesByNode = groupLeasesByNode(state?.leases, scheduledNames)

  const over = overheadSeen(pods, request.runtimeClass)

  const perNode: NodeHeadroom[] = []
  let totalSlots = 0
  for (const node of nodes) {
    const nodeName = nameOf(node)
    if (!nodeName || !isNodeSchedulable(node, request.arch)) continue
    const { freeCpuMilli, freeMemoryMiB, freePods } = computeNodeFreeCapacity(
      node,
      byNode.get(nodeName) ?? [],
      leasesByNode.get(nodeName) ?? [],
      over,
    )
    const slots =
      request.cpuMilli > 0 && request.memoryMiB > 0
        ? Math.max(0, Math.min(Math.floor(freeCpuMilli / (request.cpuMilli + over.cpuMilli)), Math.floor(freeMemoryMiB / (request.memoryMiB + over.memoryMiB)), freePods))
        : 0
    totalSlots += slots
    perNode.push({ nodeName, freeCpuMilli, freeMemoryMiB, freePods, slots })
  }
  perNode.sort((a, b) => b.slots - a.slots || a.nodeName.localeCompare(b.nodeName))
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
 * Rank matching warm standby pods: unleased before leased, then by cached base blobs on
 * their node, breaking equal-tier ties via round-robin rotation (`roundRobinOffset`) or random
 * jitter (`randomizeTies: true`), falling back to newest-first when neither is set.
 */
export const rankStandbyCandidates = (
  candidates: ReadonlyArray<StandbyCandidate>,
  pods: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "baseSnapshotKey">,
  state?: Pick<NodeHistoryState, "blobs">,
  options?: RankStandbyOptions,
): StandbyCandidate[] => {
  if (candidates.length <= 1) return [...candidates]
  const { byNode } = options?.grouped ?? groupPodsByNode(pods)
  const cache = new Map<string, boolean>()
  const hasBase = (nodeName?: string) => {
    const key = nodeName ?? ""
    let found = cache.get(key)
    if (found === undefined) {
      found = Boolean(nodeName) && hasBlobOnNode(byNode.get(nodeName!) ?? [], request.baseSnapshotKey, state?.blobs?.get(nodeName!))
      cache.set(key, found)
    }
    return found
  }

  const leasedNames = options?.leasedNames
  const randomizeTies = options?.randomizeTies === true
  const rng = options?.random ?? Math.random
  const jitter = randomizeTies ? new Map(candidates.map((c) => [c, rng()])) : null
  const tierKey = (c: StandbyCandidate) => `${leasedNames?.has(c.name) ? 1 : 0}:${hasBase(c.nodeName) ? 1 : 0}`

  const sorted = [...candidates].sort((a, b) => {
    const la = Boolean(leasedNames?.has(a.name))
    const lb = Boolean(leasedNames?.has(b.name))
    if (la !== lb) return Number(la) - Number(lb)
    const ba = hasBase(a.nodeName)
    const bb = hasBase(b.nodeName)
    if (bb !== ba) return Number(bb) - Number(ba)
    if (jitter) {
      const d = (jitter.get(a) ?? 0) - (jitter.get(b) ?? 0)
      if (d !== 0) return d
    }
    return b.createdAtMs - a.createdAtMs || a.name.localeCompare(b.name)
  })

  const rrOffset = !randomizeTies && typeof options?.roundRobinOffset === "number" ? Math.max(0, Math.floor(options.roundRobinOffset)) : 0
  if (!rrOffset) return sorted
  const out: StandbyCandidate[] = []
  for (let i = 0; i < sorted.length; ) {
    const tk = tierKey(sorted[i]!)
    let j = i + 1
    while (j < sorted.length && tierKey(sorted[j]!) === tk) j++
    const len = j - i
    const shift = len > 1 ? rrOffset % len : 0
    for (let k = 0; k < len; k++) out.push(sorted[i + ((k + shift) % len)]!)
    i = j
  }
  return out
}

/** Rank keyed hold pod candidates by hosting node locality (`image` -> `no image`), base blob, then newest-first. */
export const rankHoldCandidates = (
  candidates: ReadonlyArray<StandbyCandidate>,
  nodes: ReadonlyArray<KubeObject>,
  pods: ReadonlyArray<KubeObject>,
  request: Pick<ScheduleRequest, "image" | "baseSnapshotKey">,
  state?: Pick<NodeHistoryState, "images" | "blobs">,
  grouped?: GroupedPods,
): StandbyCandidate[] => {
  if (candidates.length <= 1) return [...candidates]
  const { byNode } = grouped ?? groupPodsByNode(pods)
  const nodesByName = new Map<string, KubeObject>()
  for (const n of nodes) {
    const name = nameOf(n)
    if (name) nodesByName.set(name, n)
  }
  const cache = new Map<string, { tier: 1 | 2; hasBaseBlob: boolean }>()
  const score = (nodeName?: string) => {
    const key = nodeName ?? ""
    let found = cache.get(key)
    if (!found) cache.set(key, (found = nodeLocalityScore(nodesByName.get(key), byNode.get(key) ?? [], request, state, key || undefined)))
    return found
  }
  return [...candidates].sort((a, b) => {
    const sa = score(a.nodeName)
    const sb = score(b.nodeName)
    return sb.tier - sa.tier || Number(sb.hasBaseBlob) - Number(sa.hasBaseBlob) || b.createdAtMs - a.createdAtMs || a.name.localeCompare(b.name)
  })
}

const hostnameIn = (values: ReadonlyArray<string>) => ({
  matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values }],
})

/** Build soft Kubernetes `nodeAffinity` terms from ranked nodes, or undefined when empty. */
export const buildLocalityNodeAffinity = (
  preferred: ReadonlyArray<{ readonly nodeName: string; readonly weight: number }>,
): KubeObject | undefined =>
  preferred.length
    ? {
        nodeAffinity: {
          preferredDuringSchedulingIgnoredDuringExecution: preferred.map((p) => ({
            weight: p.weight,
            preference: hostnameIn([p.nodeName]),
          })),
        },
      }
    : undefined

/** Build hard Kubernetes `nodeAffinity` pinning pods strictly to existing `nodeNames` (prevents Karpenter scale-out). */
export const buildRequiredNodeAffinity = (nodeNames: ReadonlyArray<string>): KubeObject | undefined =>
  nodeNames.length
    ? { nodeAffinity: { requiredDuringSchedulingIgnoredDuringExecution: { nodeSelectorTerms: [hostnameIn([...nodeNames])] } } }
    : undefined

// ---------------------------------------------------------------- compact projections & filters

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

const firstNonEmpty = (...values: ReadonlyArray<unknown>): string | undefined =>
  values.find((v): v is string => typeof v === "string" && v.length > 0)

export const zoneOfNode = (node?: KubeObject): string | undefined =>
  firstNonEmpty(node?.metadata?.labels?.["topology.kubernetes.io/zone"], node?.metadata?.labels?.["failure-domain.beta.kubernetes.io/zone"])

/** Strip bulky fields (managedFields, status addresses, image sizes) while keeping everything scheduling/matching inspects. */
export const projectNode = (node: KubeObject): ProjectedNode => {
  const rawLabels = labelsOf(node)
  const projectedLabels: Record<string, unknown> = {}
  if (rawLabels["kubernetes.io/arch"]) projectedLabels["kubernetes.io/arch"] = rawLabels["kubernetes.io/arch"]
  const zone = zoneOfNode(node)
  if (zone) projectedLabels["topology.kubernetes.io/zone"] = zone
  if (rawLabels["failure-domain.beta.kubernetes.io/zone"]) {
    projectedLabels["failure-domain.beta.kubernetes.io/zone"] = rawLabels["failure-domain.beta.kubernetes.io/zone"]
  }
  const readyCond = ((node.status?.conditions ?? []) as ReadonlyArray<KubeObject>).find((c) => c?.type === "Ready")
  const images = Array.isArray(node.status?.images)
    ? (node.status.images as ReadonlyArray<KubeObject>)
        .map((e) => (Array.isArray(e?.names) ? { names: (e.names as unknown[]).filter((n): n is string => typeof n === "string" && n.length > 0) } : null))
        .filter((e): e is { names: string[] } => Boolean(e && e.names.length > 0))
    : undefined
  const addrIp = ((Array.isArray(node.status?.addresses) ? node.status.addresses : []) as ReadonlyArray<KubeObject>).find(
    (a) => a?.type === "InternalIP" && typeof a?.address === "string" && a.address.length > 0,
  )?.address
  const internalIP = firstNonEmpty(node.internalIP, node.status?.internalIP, addrIp)
  const pickQty = (obj: KubeObject | undefined) => (obj ? { cpu: obj.cpu, memory: obj.memory, pods: obj.pods } : undefined)
  const alloc = pickQty(node.status?.allocatable)
  const cap = !alloc ? pickQty(node.status?.capacity) : undefined
  return {
    kind: "Node",
    metadata: {
      name: nameOf(node),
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
      ...(alloc ? { allocatable: alloc } : {}),
      ...(cap ? { capacity: cap } : {}),
      ...(images?.length ? { images } : {}),
      ...(internalIP ? { internalIP } : {}),
    },
    ...(internalIP ? { internalIP } : {}),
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
  const annotations: Record<string, unknown> = {}
  for (const [k, v] of Object.entries((pod.metadata?.annotations ?? {}) as Record<string, unknown>)) {
    if (k.startsWith("sbxctl.dev/")) annotations[k] = v
  }
  const containers = projectContainers(pod.spec?.containers)
  const initContainers = projectContainers(pod.spec?.initContainers)
  const rawStatuses = Array.isArray(pod.status?.containerStatuses) ? (pod.status.containerStatuses as ReadonlyArray<KubeObject>) : undefined
  const statuses = rawStatuses?.map((s) => ({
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
  const readyCond = ((Array.isArray(pod.status?.conditions) ? pod.status.conditions : []) as ReadonlyArray<KubeObject>).find((c) => c?.type === "Ready")
  const uid = firstNonEmpty(pod.metadata?.uid, pod.uid)
  const podIP = firstNonEmpty(pod.status?.podIP, pod.podIP)
  const ready =
    readyCond !== undefined
      ? readyCond.status === "True"
      : statuses?.length
        ? statuses.every((s) => (typeof s.ready === "boolean" ? s.ready : Boolean(s.state?.running)))
        : typeof pod.ready === "boolean"
          ? pod.ready
          : false
  const restartCount = statuses?.length
    ? statuses.reduce((sum, s) => sum + (typeof s.restartCount === "number" ? s.restartCount : 0), 0)
    : typeof pod.restartCount === "number" && Number.isFinite(pod.restartCount)
      ? pod.restartCount
      : 0
  return {
    kind: "Pod",
    metadata: {
      name: nameOf(pod),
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
      ...(pod.spec?.runtimeClassName ? { runtimeClassName: pod.spec.runtimeClassName } : {}),
      ...(pod.spec?.overhead ? { overhead: { cpu: pod.spec.overhead.cpu, memory: pod.spec.overhead.memory } } : {}),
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

export interface PlanCreateRequest {
  readonly podName: string
  readonly app: string
  readonly proxyApp?: string
  readonly fallbackProxyApp?: string
  readonly systemNamespace?: string
  readonly arch: string
  readonly cpu: number
  readonly memoryMiB: number
  readonly image: string
  readonly baseSnapshotKey?: string
  readonly reserveKey?: string
  readonly reserveOwner?: string
  readonly reservePriorityClass?: string
  /** The runtime class the sandbox runs in: its pods say what is added to each. */
  readonly runtimeClass?: string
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

export interface ScheduleDecision {
  readonly stale: boolean
  readonly preferredNodes: ReadonlyArray<{ readonly nodeName: string; readonly weight: number; readonly tier: 1 | 2 }>
  readonly topNode?: string
  readonly standbyOrder: ReadonlyArray<string>
  readonly leasedStandby?: string
  readonly holdOrder?: ReadonlyArray<string>
  readonly evictStandbyPods?: ReadonlyArray<string>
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

export interface ProxyCollectOptions {
  readonly fallbackApp?: string
  readonly systemNamespace?: string
}

export interface PlanCreateResult extends ScheduleDecision {
  readonly existingPods: ReadonlyArray<KubeObject>
  readonly standbyPods: ReadonlyArray<KubeObject>
  readonly holdPods: ReadonlyArray<KubeObject>
  readonly nodeProxyByNode?: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode?: Record<string, ProxyPodInfo>
  readonly blobCacheByNode?: Record<string, ProxyPodInfo>
}

const collectProxyPodsForApp = (
  pods: ReadonlyArray<ProjectedPod>,
  nodesByName: ReadonlyMap<string, ProjectedNode>,
  app: string | undefined,
  sysNs: string | undefined,
): {
  readonly nodeProxyByNode: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
  readonly blobCacheByNode: Record<string, ProxyPodInfo>
} => {
  const buckets: Record<"node-proxy" | "snapshot-proxy" | "blob-cache", Record<string, ProxyPodInfo>> = {
    "node-proxy": {},
    "snapshot-proxy": {},
    "blob-cache": {},
  }
  const createdAtByKey = new Map<string, number>()
  for (const pod of pods) {
    if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) continue
    const labels = labelsOf(pod)
    const role = labels["sbxctl.dev/role"]
    if (role !== "node-proxy" && role !== "snapshot-proxy" && role !== "blob-cache") continue
    if (app && labels["sbxctl.dev/app"] && labels["sbxctl.dev/app"] !== app) continue
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    const podName = nameOf(pod)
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
    const target = buckets[role]
    const mapKey = `${role}:${nodeName}`
    const existing = target[nodeName]
    const prevCreated = createdAtByKey.get(mapKey) ?? 0
    const candIsSys = Boolean(sysNs && candidate.namespace === sysNs)
    const prevIsSys = Boolean(sysNs && existing?.namespace === sysNs)
    if (
      !existing ||
      (candIsSys && !prevIsSys) ||
      (candIsSys === prevIsSys &&
        ((!existing.ready && candidate.ready) ||
          (existing.ready === candidate.ready && !existing.podIp && Boolean(candidate.podIp)) ||
          (existing.ready === candidate.ready && createdAtMs > prevCreated)))
    ) {
      target[nodeName] = candidate
      createdAtByKey.set(mapKey, createdAtMs)
    }
  }
  return { nodeProxyByNode: buckets["node-proxy"], snapshotProxyByNode: buckets["snapshot-proxy"], blobCacheByNode: buckets["blob-cache"] }
}

/** Collect ready/active `node-proxy`, `snapshot-proxy`, and `blob-cache` DaemonSet pods keyed by nodeName. */
export const collectProxyPodsByNode = (
  pods: Iterable<ProjectedPod>,
  nodesByName: ReadonlyMap<string, ProjectedNode>,
  app?: string,
  opts?: ProxyCollectOptions,
): {
  readonly nodeProxyByNode: Record<string, ProxyPodInfo>
  readonly snapshotProxyByNode: Record<string, ProxyPodInfo>
  readonly blobCacheByNode: Record<string, ProxyPodInfo>
} => {
  const podList = Array.isArray(pods) ? pods : [...pods]
  const primary = collectProxyPodsForApp(podList, nodesByName, app, opts?.systemNamespace ?? (app ? `${app}-system` : undefined))
  const fallbackApp = opts?.fallbackApp
  if (
    !fallbackApp ||
    !app ||
    fallbackApp === app ||
    (Object.keys(primary.nodeProxyByNode).length > 0 &&
      Object.keys(primary.snapshotProxyByNode).length > 0 &&
      Object.keys(primary.blobCacheByNode).length > 0)
  ) {
    return primary
  }
  const fallback = collectProxyPodsForApp(podList, nodesByName, fallbackApp, opts?.systemNamespace ?? `${fallbackApp}-system`)
  return {
    nodeProxyByNode: Object.keys(primary.nodeProxyByNode).length > 0 ? primary.nodeProxyByNode : fallback.nodeProxyByNode,
    snapshotProxyByNode: Object.keys(primary.snapshotProxyByNode).length > 0 ? primary.snapshotProxyByNode : fallback.snapshotProxyByNode,
    blobCacheByNode: Object.keys(primary.blobCacheByNode).length > 0 ? primary.blobCacheByNode : fallback.blobCacheByNode,
  }
}

/** Find a ready same-AZ peer `blob-cache` pod holding `blobKey` (via `nodeBlobs` history or pod annotations). */
export const findPeerBlobNode = (opts: {
  readonly blobKey: string
  readonly excludeNodeName?: string
  readonly nodesByName: ReadonlyMap<string, KubeObject>
  readonly pods: Iterable<KubeObject>
  readonly blobCacheByNode: Readonly<Record<string, ProxyPodInfo>>
  readonly nodeBlobs?: ReadonlyMap<string, ReadonlySet<string>>
  readonly requireKnownNode?: boolean
  readonly pickIndex?: (count: number) => number
}): ProxyPodInfo | null => {
  const normalizedKey = opts.blobKey.trim().replace(/^\/+/, "")
  if (!normalizedKey) return null
  const excludeZone = opts.excludeNodeName ? zoneOfNode(opts.nodesByName.get(opts.excludeNodeName)) : undefined
  const isPeerEligible = (nodeName: string): boolean => {
    if (opts.excludeNodeName && nodeName === opts.excludeNodeName) return false
    const node = opts.nodesByName.get(nodeName)
    if (opts.requireKnownNode && opts.nodesByName.size > 0 && !node) return false
    if (node) {
      if (node.metadata?.deletionTimestamp || node.spec?.unschedulable === true) return false
      const conds = node.status?.conditions as ReadonlyArray<KubeObject> | undefined
      if (Array.isArray(conds) && conds.length > 0 && !conds.some((c) => c?.type === "Ready" && c?.status === "True")) return false
    }
    return excludeZone === undefined || zoneOfNode(node) === excludeZone
  }

  const candidates: string[] = []
  if (opts.nodeBlobs) {
    for (const [nodeName, blobs] of opts.nodeBlobs) {
      const cachePod = opts.blobCacheByNode[nodeName]
      if (cachePod?.ready && cachePod.podIp && isPeerEligible(nodeName) && (blobs.has(opts.blobKey) || blobs.has(normalizedKey))) {
        candidates.push(nodeName)
      }
    }
  }
  if (!candidates.length) {
    const matchingNodes = new Set<string>()
    for (const pod of opts.pods) {
      const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
      const ann = pod.metadata?.annotations?.[BASE_SNAPSHOT_ANN]
      if (nodeName && (ann === opts.blobKey || ann === normalizedKey)) matchingNodes.add(nodeName)
    }
    for (const [nodeName, cachePod] of Object.entries(opts.blobCacheByNode)) {
      if (cachePod.ready && cachePod.podIp && matchingNodes.has(nodeName) && isPeerEligible(nodeName)) candidates.push(nodeName)
    }
  }
  if (!candidates.length) return null
  candidates.sort()
  const pickedNode = candidates[opts.pickIndex ? opts.pickIndex(candidates.length) : 0]!
  const picked = opts.blobCacheByNode[pickedNode]
  return picked ? { ...picked, nodeName: pickedNode } : null
}

/** Select existing sandbox pods matching `podName` by pod name or `sbxctl.dev/sandbox` label. */
export const filterExistingPods = (pods: Iterable<KubeObject>, podName: string): KubeObject[] => {
  const out: KubeObject[] = []
  for (const p of pods) {
    const labels = labelsOf(p)
    if (nameOf(p) === podName || (labels["sbxctl.dev/sandbox"] === podName && labels["sbxctl.dev/role"] === "sandbox")) out.push(p)
  }
  return out
}

const filterByAppRoleKey = (pods: Iterable<KubeObject>, app: string, role: string, reserveKey: string | undefined, requireKey: boolean): KubeObject[] => {
  if (requireKey && !reserveKey) return []
  const out: KubeObject[] = []
  for (const p of pods) {
    const labels = labelsOf(p)
    if (labels["sbxctl.dev/app"] !== app || labels["sbxctl.dev/role"] !== role) continue
    if (reserveKey ? labels[RESERVATION_KEY] !== reserveKey : Boolean(labels[RESERVATION_KEY])) continue
    out.push(p)
  }
  return out
}

/** Select standby pods matching `app` and optional `reserveKey` isolation. */
export const filterStandbyPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] =>
  filterByAppRoleKey(pods, app, "standby", reserveKey, false)

/** Select reservation hold pods matching `app` and required `reserveKey`. */
export const filterHoldPods = (pods: Iterable<KubeObject>, app: string, reserveKey?: string): KubeObject[] =>
  filterByAppRoleKey(pods, app, "reservation", reserveKey, true)

const isNotExpiringAt = (item: KubeObject, nowMs: number) => {
  const raw = item.metadata?.annotations?.["sbxctl.dev/expires"]
  if (raw === undefined || raw === null || String(raw).trim() === "") return true
  const expMs = Date.parse(String(raw))
  return Number.isNaN(expMs) || expMs - nowMs > 15_000
}

/** Check whether a standby pod's labels, expiry, and lifetime match the request shape (regardless of Running state). */
export const isStandbyLabelMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean => {
  if (item.metadata?.deletionTimestamp) return false
  const labels = labelsOf(item)
  if (labels["sbxctl.dev/role"] !== "standby") return false
  if (req.reserveKey ? labels[RESERVATION_KEY] !== req.reserveKey : Boolean(labels[RESERVATION_KEY])) return false
  if (req.reserveOwner && labels[OWNER] !== req.reserveOwner) return false
  const sf = req.standbyFilter
  if (sf) {
    if (
      labels["sbxctl.dev/image-hash"] !== sf.imageHash ||
      labels["sbxctl.dev/arch"] !== req.arch ||
      labels["sbxctl.dev/cpu"] !== String(req.cpu) ||
      labels["sbxctl.dev/mem"] !== String(req.memoryMiB) ||
      labels["sbxctl.dev/disk-gib"] !== String(sf.diskGiB) ||
      (labels["sbxctl.dev/standby-cfg"] !== sf.standbyCfgHash && (!sf.legacyStandbyCfgHash || labels["sbxctl.dev/standby-cfg"] !== sf.legacyStandbyCfgHash))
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
  const labels = labelsOf(item)
  if (labels["sbxctl.dev/role"] !== "reservation" || labels[RESERVATION_KEY] !== req.reserveKey || !isNotExpiringAt(item, nowMs)) return false
  if (req.reserveOwner && labels[OWNER] !== req.reserveOwner) return false
  const slotArch = labels["sbxctl.dev/arch"] ?? String(item.spec?.nodeSelector?.["kubernetes.io/arch"] ?? "")
  if (slotArch && slotArch !== req.arch) return false
  for (const [k, minVal] of [["sbxctl.dev/cpu", req.cpu], ["sbxctl.dev/mem", req.memoryMiB]] as const) {
    if (labels[k] !== undefined) {
      const n = Number(labels[k])
      if (!Number.isFinite(n) || n < minVal) return false
    }
  }
  return true
}

const hasRunningContainer = (item: KubeObject, requireOne: boolean) => {
  const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
  return (statuses.length > 0 || !requireOne) && (!statuses.length || statuses.some((s) => s.state?.running))
}

/** Check whether a standby pod is Running with IP, not terminating/expiring, and matches the request shape. */
export const isReadyStandbyMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean =>
  item.status?.phase === "Running" && Boolean(item.status?.podIP) && hasRunningContainer(item, true) && isStandbyLabelMatch(item, req, nowMs)

/** Check whether a keyed reservation hold pod is Running, not terminating/expiring, and fits the request shape. */
export const isReadyHoldMatch = (item: KubeObject, req: PlanCreateRequest, nowMs = Date.now()): boolean =>
  item.status?.phase === "Running" && hasRunningContainer(item, false) && isHoldLabelMatch(item, req, nowMs)
