/**
 * In-process Kubernetes informer registry, in-flight node & standby leases, delete tombstones,
 * and WaitForPod coordinator for AWS Nitro Sandboxes (`sbx serve` zero-HTTP seam).
 */
import { KubeStatusError, type WatchEvent } from "./k8s.ts"
import {
  BASE_SNAPSHOT_ANN,
  collectProxyPodsByNode,
  eachNodeImage,
  eachPodImage,
  filterExistingPods,
  filterHoldPods,
  filterStandbyPods,
  findPeerBlobNode,
  groupPodsByNode,
  isArtifactPod,
  isReadyHoldMatch,
  isReadyStandbyMatch,
  isTerminalPod,
  projectNode,
  projectPod,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  type InFlightLease,
  type NodeHistoryState,
  type PlanCreateRequest,
  type PlanCreateResult,
  type ProjectedNode,
  type ProjectedPod,
  type ProxyCollectOptions,
  type ProxyPodInfo,
  type ScheduleDecision,
  type ScheduleRequest,
  type StandbyCandidate,
} from "./scheduling.ts"
import { sleepAbortable, type KubeObject } from "./util.ts"

export * from "./scheduling.ts"

const DEFAULT_SNAPSHOT_TTL_MS = 5_000
const DEFAULT_LEASE_TTL_MS = 45_000
const DEFAULT_STANDBY_LEASE_TTL_MS = 5_000
const DELETE_TOMBSTONE_TTL_MS = 60_000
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

const pruneMap = <K, V>(map: Map<K, V>, shouldDelete: (value: V, key: K) => boolean): void => {
  for (const [k, v] of map) if (shouldDelete(v, k)) map.delete(k)
}

const emitTo = <T>(listeners: ReadonlySet<(ev: T) => void>, ev: T): void => {
  for (const cb of [...listeners]) {
    try {
      cb(ev)
    } catch {
      // Listener errors must never disrupt the informer watch loop.
    }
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
  sysPodsForbidden: boolean
  standbyCursor: number
  peerBlobCursor: number
}

const parseResourceVersion = (raw: unknown): bigint | null => {
  if (typeof raw === "bigint") return raw >= 0n ? raw : null
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0) return BigInt(raw)
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    try {
      return BigInt(raw.trim())
    } catch {
      return null
    }
  }
  return null
}

const phaseRank = (phase: unknown) => (phase === "Running" ? 1 : phase === "Succeeded" || phase === "Failed" ? 2 : 0)

/** Reject out-of-order pod updates via monotonic resourceVersion, falling back to UID + phase progression. */
const isStalePodUpdate = (existing: ProjectedPod, incoming: ProjectedPod): boolean => {
  const curRv = parseResourceVersion(existing.metadata?.resourceVersion)
  const newRv = parseResourceVersion(incoming.metadata?.resourceVersion)
  if (curRv !== null && newRv !== null) return newRv !== curRv ? newRv < curRv : false

  const curUid = existing.uid ?? (typeof existing.metadata?.uid === "string" ? existing.metadata.uid : undefined)
  const newUid = incoming.uid ?? (typeof incoming.metadata?.uid === "string" ? incoming.metadata.uid : undefined)
  if (curUid && newUid && curUid !== newUid) return false

  if (existing.metadata?.deletionTimestamp && !incoming.metadata?.deletionTimestamp) return true
  return phaseRank(incoming.status?.phase) < phaseRank(existing.status?.phase)
}

const shouldKeepStandbyLease = (lease: StandbyLeaseEntry | undefined, pod: KubeObject): boolean => {
  if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) return false
  const role = (pod.metadata?.labels as Record<string, string> | undefined)?.["sbxctl.dev/role"]
  return role === "standby" || (lease?.purpose === "evict" && role === "evicted")
}

const isForbiddenError = (err: unknown): boolean =>
  (err instanceof KubeStatusError && err.status === 403) ||
  (typeof (err as { status?: unknown })?.status === "number" && (err as { status: number }).status === 403)

const sortByNameOrder = <T extends KubeObject>(items: ReadonlyArray<T>, order?: ReadonlyArray<string>): T[] => {
  if (items.length <= 1 || !order?.length) return [...items]
  const idxMap = new Map(order.map((name, i) => [name, i]))
  return [...items].sort((a, b) => {
    const ai = idxMap.get(String(a.metadata?.name ?? ""))
    const bi = idxMap.get(String(b.metadata?.name ?? ""))
    if (ai !== undefined && bi !== undefined) return ai - bi
    return ai !== undefined ? -1 : bi !== undefined ? 1 : 0
  })
}

export class NitroSchedulerRegistry {
  private readonly clusters = new Map<string, ClusterEntry>()
  private readonly snapshotTtlMs: number
  private readonly leaseTtlMs: number
  private readonly standbyLeaseTtlMs: number
  private readonly proxyRestartListeners = new Set<(ev: ProxyRestartEvent) => void>()
  private readonly podRemovedListeners = new Set<(ev: PodRemovedEvent) => void>()

  constructor(options: { readonly snapshotTtlMs?: number; readonly leaseTtlMs?: number; readonly standbyLeaseTtlMs?: number } = {}) {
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
        sysPodsForbidden: false,
        standbyCursor: 0,
        peerBlobCursor: 0,
      }
      this.clusters.set(clusterKey, found)
    }
    return found
  }

  private activeStandbyLeases(entry: ClusterEntry, nowMs: number, purpose?: "evict"): Set<string> {
    pruneMap(entry.standbyLeases, (l) => l.expiresAtMs <= nowMs)
    const out = new Set<string>()
    for (const [podName, l] of entry.standbyLeases) if (!purpose || l.purpose === purpose) out.add(podName)
    return out
  }

  private releaseOwnedEvictLeases(entry: ClusterEntry, owner: string): void {
    pruneMap(entry.standbyLeases, (l) => l.purpose === "evict" && l.owner === owner)
  }

  private pruneStaleStandbyLeasesForEntry(entry: ClusterEntry, nowMs: number) {
    pruneMap(entry.standbyLeases, (lease, podName) => {
      if (lease.expiresAtMs <= nowMs) return true
      const pod = entry.podsByName.get(podName)
      return !pod || !shouldKeepStandbyLease(lease, pod)
    })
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
    pruneMap(entry.deletedPods, (t) => t.expiresAt <= nowMs)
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

  private notifyPodWaiters(entry: ClusterEntry, podName: string, pod?: ProjectedPod) {
    const waiters = entry.podWaiters.get(podName)
    if (!waiters?.size) return
    for (const waiter of [...waiters]) {
      if (!pod) {
        waiter.cleanup()
        waiter.resolve(null)
        continue
      }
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
    if (pod.metadata?.deletionTimestamp || isTerminalPod(pod)) {
      const podName = String(pod.metadata?.name ?? "")
      if (podName) this.pruneProxyPod(entry, podName)
      return
    }
    const labels = (pod.metadata?.labels ?? {}) as Record<string, string>
    const rawRole = labels["sbxctl.dev/role"]
    if (rawRole !== "node-proxy" && rawRole !== "snapshot-proxy") return
    const role: "node-proxy" | "snapshot-proxy" = rawRole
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
    if (prev) {
      if (!prev.terminated && prev.podUid !== podUid && prev.createdAtMs > 0 && createdAtMs > 0 && createdAtMs < prev.createdAtMs) {
        return
      }
      const uidChanged = prev.podUid !== podUid
      const restarted = prev.podUid === podUid && pod.restartCount > prev.restartCount
      if (!uidChanged && !restarted) {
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
      // Wait until restarted/replacement pod has a PodIP and is ready before emitting re-sync.
      if (!podIp || !pod.ready) return
    }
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
    if (prev) {
      emitTo(this.proxyRestartListeners, {
        clusterKey: entry.clusterKey,
        role,
        nodeName,
        podName,
        podUid,
        podIp,
        ...(podNs ? { namespace: podNs } : {}),
      })
    }
  }

  private pruneProxyPod(entry: ClusterEntry, podName: string) {
    for (const [k, tracked] of entry.proxyPodsByRoleNode) {
      if (tracked.podName === podName && !tracked.terminated) entry.proxyPodsByRoleNode.set(k, { ...tracked, terminated: true })
    }
  }

  private emitPodRemoved(entry: ClusterEntry, podName: string, pod?: KubeObject) {
    if (!podName || this.podRemovedListeners.size === 0) return
    const podUid = pod?.uid ?? pod?.metadata?.uid
    const sandboxKey = pod?.metadata?.labels?.["sbxctl.dev/sandbox"]
    emitTo(this.podRemovedListeners, {
      clusterKey: entry.clusterKey,
      podName,
      ...(typeof podUid === "string" && podUid ? { podUid } : {}),
      ...(typeof sandboxKey === "string" && sandboxKey ? { sandboxKey } : {}),
    })
  }

  onProxyRestart(cb: (ev: ProxyRestartEvent) => void): () => void {
    this.proxyRestartListeners.add(cb)
    return () => {
      this.proxyRestartListeners.delete(cb)
    }
  }

  onPodRemoved(cb: (ev: PodRemovedEvent) => void): () => void {
    this.podRemovedListeners.add(cb)
    return () => {
      this.podRemovedListeners.delete(cb)
    }
  }

  getPod(clusterKey: string, podName: string): ProjectedPod | undefined {
    return this.clusters.get(clusterKey)?.podsByName.get(podName)
  }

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
    pruneMap(entry.standbyLeases, (l) => l.expiresAtMs <= nowMs)
    const existing = entry.standbyLeases.get(podName)
    if (existing && (owner === undefined || existing.owner === undefined || existing.owner !== owner)) return false
    entry.standbyLeases.set(podName, { expiresAtMs: nowMs + ttlMs, ...(owner !== undefined ? { owner } : {}), purpose })
    return true
  }

  releaseStandbyLease(clusterKey: string, podName: string, owner?: string): void {
    if (!clusterKey || !podName) return
    const entry = this.clusters.get(clusterKey)
    const lease = entry?.standbyLeases.get(podName)
    if (!entry || !lease || (owner !== undefined && lease.owner !== undefined && lease.owner !== owner)) return
    entry.standbyLeases.delete(podName)
  }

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
    const entry = this.clusters.get(clusterKey)
    if (signal?.aborted || timeoutMs <= 0 || !entry?.informerSynced) return Promise.resolve(null)
    return new Promise<ProjectedPod | null>((resolve) => {
      let settled = false
      const settle = (value: ProjectedPod | null) => {
        if (settled) return
        settled = true
        resolve(value)
      }
      const onDone = () => {
        waiter.cleanup()
        settle(null)
      }
      const timer = setTimeout(onDone, timeoutMs)
      timer.unref?.()
      const waiter: PodWaiter = {
        predicate,
        resolve: settle,
        cleanup: () => {
          clearTimeout(timer)
          signal?.removeEventListener("abort", onDone)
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
      signal?.addEventListener("abort", onDone, { once: true })
    })
  }

  getNodeInternalIp(clusterKey: string, nodeName: string): string | undefined {
    return this.clusters.get(clusterKey)?.nodesByName.get(nodeName)?.internalIP
  }

  private proxyCollectOpts(entry: ClusterEntry, opts?: ProxyCollectOptions): ProxyCollectOptions | undefined {
    return opts?.systemNamespace || !entry.systemNamespace ? opts : { ...opts, systemNamespace: entry.systemNamespace }
  }

  getProxyPods(clusterKey: string, app?: string, opts?: ProxyCollectOptions) {
    const entry = this.clusters.get(clusterKey)
    return entry
      ? collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app, this.proxyCollectOpts(entry, opts))
      : { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
  }

  findPeerBlobHost(clusterKey: string, blobKey: string, excludeNodeName?: string, app?: string, opts?: ProxyCollectOptions): ProxyPodInfo | null {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return null
    const { blobCacheByNode } = collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app, this.proxyCollectOpts(entry, opts))
    return findPeerBlobNode({
      blobKey,
      ...(excludeNodeName ? { excludeNodeName } : {}),
      nodesByName: entry.nodesByName,
      pods: entry.podsByName.values(),
      blobCacheByNode,
      nodeBlobs: entry.nodeBlobs,
      pickIndex: (len) => entry.peerBlobCursor++ % len,
    })
  }

  listBlobCacheNodes(clusterKey: string, app?: string, opts?: ProxyCollectOptions): ProxyPodInfo[] {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return []
    const { blobCacheByNode } = collectProxyPodsByNode(entry.podsByName.values(), entry.nodesByName, app, this.proxyCollectOpts(entry, opts))
    return Object.entries(blobCacheByNode)
      .filter(([, info]) => info.ready && Boolean(info.podName))
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([nodeName, info]) => ({ ...info, nodeName }))
  }

  private recordNodeArtifacts(entry: ClusterEntry, nodeName: string, node: KubeObject | undefined, podsOnNode: ReadonlyArray<KubeObject>) {
    if (!nodeName) return
    let imgs = entry.nodeImages.get(nodeName)
    const addImage = (name: string) => {
      if (!imgs) entry.nodeImages.set(nodeName, (imgs = new Set()))
      addBounded(imgs, name, MAX_NODE_IMAGES)
    }
    eachNodeImage(node, (name) => {
      addImage(name)
    })
    let blobs = entry.nodeBlobs.get(nodeName)
    for (const pod of podsOnNode) {
      if (!isArtifactPod(pod)) continue
      eachPodImage(pod, (img) => {
        addImage(img)
      })
      const key = pod.metadata?.annotations?.[BASE_SNAPSHOT_ANN]
      if (typeof key === "string" && key) {
        if (!blobs) entry.nodeBlobs.set(nodeName, (blobs = new Set()))
        addBounded(blobs, key, MAX_NODE_BLOBS)
      }
    }
  }

  private rememberNodeFromPod(entry: ClusterEntry, pod: KubeObject) {
    const nodeName = typeof pod.spec?.nodeName === "string" ? pod.spec.nodeName : ""
    if (nodeName) this.recordNodeArtifacts(entry, nodeName, undefined, [pod])
  }

  private pruneDeadNodes(entry: ClusterEntry, validNodes: ReadonlySet<string>, pruneLeases: boolean, pruneProxies: boolean) {
    pruneMap(entry.nodeImages, (_, n) => !validNodes.has(n))
    pruneMap(entry.nodeBlobs, (_, n) => !validNodes.has(n))
    if (pruneLeases) pruneMap(entry.leases, (l) => !validNodes.has(l.nodeName))
    if (pruneProxies) pruneMap(entry.proxyPodsByRoleNode, (t) => !validNodes.has(t.nodeName))
  }

  private evictPodEntry(entry: ClusterEntry, podName: string, tombstoneObj: KubeObject | undefined, nowMs: number, emit: boolean) {
    const prev = entry.podsByName.get(podName)
    if (emit) this.recordTombstone(entry, podName, tombstoneObj ?? prev, nowMs)
    entry.podsByName.delete(podName)
    entry.leases.delete(podName)
    entry.standbyLeases.delete(podName)
    this.pruneProxyPod(entry, podName)
    this.notifyPodWaiters(entry, podName)
    if (emit) this.emitPodRemoved(entry, podName, prev ?? tombstoneObj)
  }

  private commitPodUpdate(entry: ClusterEntry, rawPod: KubeObject, nowMs: number, updateRv: boolean) {
    const pod = projectPod(rawPod)
    const name = String(pod.metadata?.name ?? "")
    if (!name) return
    if (updateRv) {
      const podRv = parseResourceVersion(pod.metadata?.resourceVersion)
      if (podRv !== null && (entry.snapshotPodsRv === undefined || podRv > entry.snapshotPodsRv)) entry.snapshotPodsRv = podRv
    } else {
      pruneMap(entry.deletedPods, (t) => t.expiresAt <= nowMs)
    }
    if (this.isTombstoned(entry, name, pod, nowMs)) return
    const existing = entry.podsByName.get(name)
    if (existing && isStalePodUpdate(existing, pod)) return
    entry.podsByName.set(name, pod)
    this.rememberNodeFromPod(entry, pod)
    if (pod.spec?.nodeName) entry.leases.delete(name)
    if (!shouldKeepStandbyLease(entry.standbyLeases.get(name), pod)) entry.standbyLeases.delete(name)
    this.trackProxyPod(entry, pod)
    if (isTerminalPod(pod) && (!existing || !isTerminalPod(existing))) this.emitPodRemoved(entry, name, pod)
    this.notifyPodWaiters(entry, name, pod)
  }

  private reconcilePodSnapshot(entry: ClusterEntry, projPods: ReadonlyArray<ProjectedPod>, nowMs: number, scopedNs?: string) {
    pruneMap(entry.deletedPods, (t) => t.expiresAt <= nowMs)
    const inScope = (pod: ProjectedPod) => {
      if (!scopedNs || !entry.systemNamespace) return true
      const podNs = typeof pod.metadata?.namespace === "string" ? pod.metadata.namespace : undefined
      return scopedNs === entry.systemNamespace ? podNs === entry.systemNamespace : podNs !== entry.systemNamespace
    }
    const prevPods = new Map<string, ProjectedPod>()
    const next = new Map<string, ProjectedPod>()
    for (const [k, p] of entry.podsByName) (inScope(p) ? prevPods : next).set(k, p)

    const freshInScope = new Map<string, ProjectedPod>()
    for (const pod of projPods) {
      const name = String(pod.metadata?.name ?? "")
      if (!name || this.isTombstoned(entry, name, pod, nowMs)) continue
      const cur = entry.podsByName.get(name)
      const chosen = cur && isStalePodUpdate(cur, pod) ? cur : pod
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
        this.notifyPodWaiters(entry, oldName)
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
      this.pruneDeadNodes(entry, present, true, true)
      return
    }
    const node = projectNode(ev.object)
    const name = String(node.metadata?.name ?? "")
    if (!name) return
    if (ev.type === "DELETED") {
      entry.nodesByName.delete(name)
      entry.nodeImages.delete(name)
      entry.nodeBlobs.delete(name)
      pruneMap(entry.leases, (l) => l.nodeName === name)
      pruneMap(entry.proxyPodsByRoleNode, (t) => t.nodeName === name)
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
    if (ev.type === "DELETED") {
      const pod = projectPod(ev.object)
      const name = String(pod.metadata?.name ?? "")
      if (!name) return
      const podRv = parseResourceVersion(pod.metadata?.resourceVersion)
      if (podRv !== null && (entry.snapshotPodsRv === undefined || podRv > entry.snapshotPodsRv)) entry.snapshotPodsRv = podRv
      this.evictPodEntry(entry, name, ev.object, nowMs, true)
      return
    }
    this.commitPodUpdate(entry, ev.object, nowMs, true)
  }

  ensureInformer(clusterKey: string, source: InformerK8sSource): Promise<boolean> {
    const entry = this.entry(clusterKey)
    if (entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) return Promise.resolve(true)
    if (entry.informerInit) return entry.informerInit
    const init = (async () => {
      entry.informerAc?.abort()
      const ac = new AbortController()
      entry.informerAc = ac

      const sysNs = source.systemNamespace?.trim() || undefined
      entry.systemNamespace = sysNs

      let nodesForbidden = false
      let sysPodsForbidden = false
      const [nodesRes, podsRes, sysPodsRes] = await Promise.all([
        source.list("node").catch((err) => {
          if (isForbiddenError(err)) nodesForbidden = true
          return null
        }),
        source.list("pod").catch(() => null),
        sysNs
          ? source.list("pod", { namespace: sysNs }).catch((err) => {
              if (isForbiddenError(err)) sysPodsForbidden = true
              return null
            })
          : Promise.resolve(null),
      ])
      if (ac.signal.aborted || entry.informerAc !== ac) return false
      if (!podsRes) {
        if (entry.informerAc === ac) entry.informerAc = undefined
        entry.informerSynced = false
        entry.nodesSynced = false
        return false
      }
      entry.nodesForbidden = nodesForbidden
      entry.sysPodsForbidden = sysPodsForbidden
      entry.nodesSynced = nodesRes !== null
      this.updateSnapshot(clusterKey, nodesRes?.items ?? [], sysPodsRes ? [...podsRes.items, ...sysPodsRes.items] : podsRes.items, Date.now(), {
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
          const markSync = (synced: boolean) => {
            if (kind === "pod") {
              if (!watchNs) {
                entry.informerSynced = synced
                if (!synced) this.clearPodWaiters(entry)
              }
            } else {
              entry.nodesSynced = synced
            }
          }
          while (!ac.signal.aborted && entry.informerAc === ac) {
            let sawRealEvent = false
            let sawForbidden = false
            const watchStartedAt = Date.now()
            try {
              await source.watch(
                kind,
                { signal: ac.signal, ...(watchNs ? { namespace: watchNs } : {}), ...(seeded ? { initial: seeded } : {}) },
                (ev) => {
                  if (ac.signal.aborted || entry.informerAc !== ac) return undefined
                  if (ev.type !== "INITIAL") {
                    sawRealEvent = true
                    consecutiveErrors = 0
                    backoffMs = 200
                  }
                  if (ev.type !== "INITIAL" || consecutiveErrors < 2) markSync(true)
                  if (kind === "pod") this.applyPodEvent(entry, ev, scopedPodNs)
                  else this.applyNodeEvent(entry, ev)
                  return undefined
                },
                300_000,
              )
              seeded = undefined
              if (ac.signal.aborted || entry.informerAc !== ac) break
              consecutiveErrors = 0
              if (sawRealEvent || Date.now() - watchStartedAt >= 2_000) {
                backoffMs = 200
                markSync(true)
              }
            } catch (err) {
              seeded = undefined
              if (ac.signal.aborted || entry.informerAc !== ac) break
              if (isForbiddenError(err) && (kind === "node" || watchNs)) {
                if (kind === "node") {
                  entry.nodesForbidden = true
                  entry.nodesSynced = false
                } else if (watchNs === sysNs) {
                  entry.sysPodsForbidden = true
                }
                sawForbidden = true
                break
              }
              if (++consecutiveErrors >= 2) markSync(false)
            }
            if (ac.signal.aborted || entry.informerAc !== ac || sawForbidden) break
            backoffMs = sawRealEvent ? 200 : Math.min(5_000, backoffMs * 2)
            await sleepAbortable(backoffMs + Math.floor(Math.random() * Math.max(50, backoffMs * 0.25)), ac.signal)
          }
        })()
      }
      runLoop("pod", podsRes, undefined, sysNs ? "__primary__" : undefined)
      if (sysNs && !sysPodsForbidden) runLoop("pod", sysPodsRes ?? undefined, sysNs, sysNs)
      if (!nodesForbidden) runLoop("node", nodesRes ?? undefined)
      return true
    })().finally(() => {
      if (entry.informerInit === init) entry.informerInit = undefined
    })
    entry.informerInit = init
    return init
  }

  stopInformer(clusterKey?: string): void {
    const entries = clusterKey ? [this.clusters.get(clusterKey)].filter((e): e is ClusterEntry => Boolean(e)) : [...this.clusters.values()]
    for (const entry of entries) {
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
    return Boolean(entry.informerSynced && entry.informerAc && !entry.informerAc.signal.aborted) || (entry.fetchedAtMs > 0 && nowMs - entry.fetchedAtMs <= this.snapshotTtlMs)
  }

  updateSnapshot(clusterKey: string, nodes: ReadonlyArray<KubeObject>, pods: ReadonlyArray<KubeObject>, nowMs = Date.now(), opts?: UpdateSnapshotOptions): void {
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
    if (incomingRv !== null && (entry.snapshotPodsRv === undefined || incomingRv > entry.snapshotPodsRv)) entry.snapshotPodsRv = incomingRv
    this.reconcilePodSnapshot(entry, projPods, nowMs)

    const present = new Set<string>()
    const { byNode } = groupPodsByNode(entry.podsByName.values())
    for (const node of projNodes) {
      const nodeName = typeof node.metadata?.name === "string" ? node.metadata.name : ""
      if (!nodeName) continue
      present.add(nodeName)
      this.recordNodeArtifacts(entry, nodeName, node, byNode.get(nodeName) ?? [])
    }
    for (const [nodeName, podsOnNode] of byNode) {
      if (!present.has(nodeName)) this.recordNodeArtifacts(entry, nodeName, undefined, podsOnNode)
    }
    const validNodes = projNodes.length > 0 ? present : new Set<string>(byNode.keys())
    const shouldPruneLeases = projNodes.length > 0 || !entry.nodesForbidden
    this.pruneDeadNodes(entry, validNodes, false, false)
    if (shouldPruneLeases) {
      pruneMap(entry.leases, (l) => projNodes.length === 0 || !present.has(l.nodeName))
      if (projNodes.length > 0) pruneMap(entry.proxyPodsByRoleNode, (t) => !present.has(t.nodeName))
    }
  }

  upsertPod(clusterKey: string, pod: KubeObject): void {
    const entry = this.clusters.get(clusterKey)
    if (entry) this.commitPodUpdate(entry, pod, Date.now(), false)
  }

  removePod(clusterKey: string, podName: string, bySandbox = false, tombstoneObj?: KubeObject): void {
    const entry = this.clusters.get(clusterKey)
    if (!entry) return
    const nowMs = Date.now()
    const hasDirect = Boolean(entry.podsByName.get(podName))
    this.evictPodEntry(entry, podName, tombstoneObj, nowMs, hasDirect || !bySandbox)
    if (bySandbox) {
      for (const [name, p] of [...entry.podsByName.entries()]) {
        if (p.metadata?.labels?.["sbxctl.dev/sandbox"] === podName) this.evictPodEntry(entry, name, p, nowMs, true)
      }
    }
  }

  private prepareSnapshot(clusterKey: string, nowMs: number, snapshot?: ScheduleSnapshot): boolean {
    if (snapshot) {
      this.updateSnapshot(clusterKey, snapshot.nodes, snapshot.pods, nowMs, {
        ...(snapshot.fetchedAtMs !== undefined ? { fetchedAtMs: snapshot.fetchedAtMs } : {}),
        ...(snapshot.podsResourceVersion ? { podsResourceVersion: snapshot.podsResourceVersion } : {}),
      })
      return true
    }
    return this.isSnapshotFresh(clusterKey, nowMs)
  }

  schedule(
    clusterKey: string,
    request: ScheduleRequest,
    options: { readonly snapshot?: ScheduleSnapshot; readonly reserveLease?: boolean; readonly reserveStandbyLease?: boolean; readonly nowMs?: number } = {},
  ): ScheduleDecision {
    const nowMs = options.nowMs ?? Date.now()
    if (!this.prepareSnapshot(clusterKey, nowMs, options.snapshot)) return { stale: true, preferredNodes: [], standbyOrder: [] }

    const entry = this.entry(clusterKey)
    pruneMap(entry.leases, (l) => l.expiresAtMs <= nowMs)
    const leasedStandby = this.activeStandbyLeases(entry, nowMs)
    const evictingStandby = this.activeStandbyLeases(entry, nowMs, "evict")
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
    const standby = request.standbyCandidates?.length
      ? rankStandbyCandidates(request.standbyCandidates, pods, request, state, {
          leasedNames: leasedStandby,
          roundRobinOffset: shouldReserveStandby ? entry.standbyCursor++ : 0,
          grouped,
        })
      : []
    const holds = request.holdCandidates?.length ? rankHoldCandidates(request.holdCandidates, nodes, pods, request, state, grouped) : []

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
      entry.leases.set(request.podName, { podName: request.podName, nodeName: topNode, cpuMilli: request.cpuMilli, memoryMiB: request.memoryMiB, expiresAtMs: nowMs + this.leaseTtlMs })
      for (const victimName of evictStandbyPods ?? []) this.reserveStandbyLease(clusterKey, victimName, request.podName, this.standbyLeaseTtlMs, nowMs, "evict")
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

  planCreate(
    clusterKey: string,
    request: PlanCreateRequest,
    options: { readonly snapshot?: ScheduleSnapshot; readonly reserveLease?: boolean; readonly nowMs?: number } = {},
  ): PlanCreateResult {
    const nowMs = options.nowMs ?? Date.now()
    if (!this.prepareSnapshot(clusterKey, nowMs, options.snapshot)) {
      return { stale: true, existingPods: [], standbyPods: [], holdPods: [], nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {}, preferredNodes: [], standbyOrder: [] }
    }

    const entry = this.entry(clusterKey)
    const allPods = [...entry.podsByName.values()]
    const existingPods = filterExistingPods(allPods, request.podName)
    const activeExistingPods = existingPods.filter((p) => !p.metadata?.deletionTimestamp && !isTerminalPod(p))
    const standbyPods = request.ephemeralDisk !== false && !request.legacyDisk ? filterStandbyPods(allPods, request.app, request.reserveKey) : []
    const holdPods = filterHoldPods(allPods, request.app, request.reserveKey)
    const proxyApp = request.proxyApp ?? request.app
    const sysNs = request.systemNamespace ?? entry.systemNamespace
    const proxyCollectOpts: ProxyCollectOptions | undefined =
      request.fallbackProxyApp || sysNs
        ? {
            ...(request.fallbackProxyApp ? { fallbackApp: request.fallbackProxyApp } : {}),
            ...(sysNs ? { systemNamespace: sysNs } : {}),
          }
        : undefined
    const { nodeProxyByNode, snapshotProxyByNode, blobCacheByNode } = collectProxyPodsByNode(allPods, entry.nodesByName, proxyApp, proxyCollectOpts)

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
        ...(request.reserveKey ? { reserveKey: request.reserveKey } : {}),
        ...(request.reservePriorityClass ? { reservePriorityClass: request.reservePriorityClass } : {}),
        ...(request.runtimeClass ? { runtimeClass: request.runtimeClass } : {}),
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
    data: { readonly podName?: string; readonly nodeName?: string; readonly image?: string; readonly blobs?: ReadonlyArray<string>; readonly releaseLease?: boolean; readonly pod?: KubeObject },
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
      standbyLeases: [...this.activeStandbyLeases(entry, nowMs)],
      images: Object.fromEntries([...entry.nodeImages.entries()].map(([k, v]) => [k, [...v]])),
      blobs: Object.fromEntries([...entry.nodeBlobs.entries()].map(([k, v]) => [k, [...v]])),
    }
  }
}

let inProcessScheduler: NitroSchedulerRegistry | null = null
export const setInProcessNitroScheduler = (registry: NitroSchedulerRegistry | null): void => {
  inProcessScheduler = registry
}

export type NitroSchedulerClient = Pick<
  NitroSchedulerRegistry,
  | "getPod"
  | "getNodeInternalIp"
  | "getProxyPods"
  | "findPeerBlobHost"
  | "listBlobCacheNodes"
  | "onProxyRestart"
  | "onPodRemoved"
  | "waitForPod"
  | "isSnapshotFresh"
  | "ensureInformer"
  | "planCreate"
  | "schedule"
  | "reserveStandbyLease"
  | "releaseStandbyLease"
  | "report"
  | "upsertPod"
  | "removePod"
  | "invalidate"
>

export const getInProcessNitroScheduler = (): NitroSchedulerRegistry | null => inProcessScheduler
