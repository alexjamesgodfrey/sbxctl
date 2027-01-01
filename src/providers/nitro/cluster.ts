/**
 * Sandboxes on the cluster (shared DaemonSet architecture): each sandbox runs as a Nitro
 * microVM pod (`runtimeClassName: isolated-sandbox`) backed by node-level `snapshot-proxy`,
 * `node-proxy` (edge + egress + agent gateway), and `blob-cache` DaemonSets.
 */
import { createHash, randomBytes } from "node:crypto"
import { join } from "node:path"
import { awsStateDir } from "../../core/aws-sigv4.ts"
import { validateExecEnv, validateExecUser, wrapExecArgv } from "../../core/exec.ts"
import { STATE_DIR } from "../../core/host.ts"
import type { ExecResult, ImageSpec, S3MountSpec } from "../../core/plugin.ts"
import { NameInUse, validateReserveKey, type CreateRequest, type ExitSnapshot, type FileReadStreamOptions, type FileWriteOptions, type FileWriteStream, type PrepareRequest } from "../../core/provider.ts"
import { served, servedAdmin } from "../../core/served.ts"
import { me } from "../../core/shared.ts"
import { AgentUnavailableError, derivePodAgentToken, type AgentTarget } from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import { assembleClaimPayload, createBootStream, deliverWsClaim, type BootStream } from "./claim.ts"
import { createDoctor } from "./doctor.ts"
import { imageHasCurrentNfsAbi, type ImageBuilder } from "./images.ts"
import { createK8sClient, createKubeAuth, KubeStatusError, type WatchEvent } from "./k8s.ts"
import { SBX_NFS_ABI, SBX_NFS_IMAGE_STEP } from "./nfs-image.ts"
import { ARCH, BOOT, BOOTED, createPodBuilders, IMAGE, LEGACY_STANDBY_CFG_HASH, NFS_ABI, ROLE, RUNTIME_CFG_HASH, SANDBOX, STAGING_FOR, STANDBY_CFG } from "./pods.ts"
import { createRestoreHelpers, restoreBlobKeys, signBlobCacheUrl, type BlobCacheInfo, type DirectRestoreLayer } from "./restore.ts"
import { createRollbackHandlers, podArchOf, podImageOf } from "./rollback.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  collectProxyPodsByNode,
  filterExistingPods,
  filterHoldPods,
  filterStandbyPods,
  getInProcessNitroScheduler,
  isReadyHoldMatch,
  isReadyStandbyMatch,
  projectNode,
  projectPod,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  type PlanCreateRequest,
  type ProxyPodInfo,
  type ScheduleDecision,
  type ScheduleRequest,
} from "./scheduler.ts"
import { AGENT_CONTROL_PORT, AgentPortForbiddenError, buildRestoreParts, createSharedProxyManager, metaToRunning, randomPlaceholderAkid, type PodRuntimeMeta, type SharedProxyInfo } from "./shared-proxies.ts"
import { buildClaimPatchOps, claimStandbyOrHold, mergeProxyMaps, type PendingClaimPatch, type ProxyMapSet } from "./standby.ts"
import {
  AGENT_CERT_SHA256_ANN,
  AGENT_NONCE_ANN,
  defaultNitroTransport,
  diskOf,
  diskSnapshotId,
  instanceId,
  labelOf,
  nitroPrefix,
  OWNER,
  parseInstanceId,
  parsePrebuiltId,
  parseSnapshotId,
  prebuiltImageId,
  RESERVATION_KEY,
  s3SnapshotId,
  SHARED_PROXY_ANN,
  shortMessage,
  type NitroConfig,
  type NitroTransport,
  type SnapshotManifest,
} from "./types.ts"
import { escapeJsonPointer, fail, k8sName, lastLine, settled, type KubeObject } from "./util.ts"

/** NO_PROXY entries for the names an edge intercepts (its SBX_INTERCEPT, "!" for those it leaves alone). */
export const edgeNoProxy = (intercept: string | undefined): string[] =>
  (intercept ?? "").split(",").map((d) => d.trim().replace(/^\*?\./, "")).filter((d) => d && !d.startsWith("!"))

export { restoreBlobKeys, type BlobCacheInfo, type BootStream, type DirectRestoreLayer, type SharedProxyInfo }

type ExecOptions = { timeoutSeconds?: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void; onlyStream?: boolean }

/** A running sandbox pod, as the provider's instance uses it. */
export interface Running {
  readonly pod: string
  readonly boot: string
  readonly sandboxKey?: string
  readonly nodeName?: string
  readonly podIp?: string
  readonly podUid?: string
  readonly agentNonce?: string
  readonly certSha256?: string
  readonly image?: string
  readonly arch?: string
  readonly baseSnapshotKey?: string
  readonly sharedProxy?: boolean
  readonly hasCustomSidecars?: boolean
  readonly nfsAbi?: string
  readonly companions: ReadonlyArray<string>
  readonly legacyDisk?: string
  readonly bundleDelivered?: boolean
  readonly bootStream?: BootStream
}

/** A pod that has not been given a node for this long was left by an sbx that was stopped. */
const ABANDONED_PENDING_MS = 600_000
const UNMARKED_MS = 60_000
const IN_SANDBOX = ["bash", "/run/sbx-nitro/launch.sh", "--in"]
const TOKEN_KEPT_MS = 600_000
/** How long a pod's agent has to answer when it is first asked, and when one that did not is asked again. */
const AGENT_LOOK_MS = 5_000
const AGENT_LOOK_AGAIN_MS = 60_000
const IMAGE_TROUBLE = new Set(["ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError"])
const TRANSIENT_UPGRADE_STATUSES = new Set([400, 500, 503])
const TRANSIENT_EXEC_RE = /ContainerCreating|PodInitializing|container .* is not running|not found|unable to upgrade connection|error dialing backend/i
const NITRO_PREPARED_TAG = Symbol("nitro-prepared")

export interface NitroPreparedPod {
  readonly kind: typeof NITRO_PREPARED_TAG
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
  readonly nodeName: string
  readonly sandboxKey: string
  readonly agentNonce: string
  certSha256?: string
  readonly image: string
  readonly arch: string
  readonly cpu: number
  readonly memoryMiB: number
  readonly fromStandby: boolean
  readonly launchPath: string
  readonly reserveToken?: string
  consumed: boolean
  released: boolean
  readonly release: () => Promise<void>
}

const parseCommittedBlobsFromOutput = (stdout: string, stderr: string): string[] => {
  const found: string[] = []
  const addKey = (v: unknown) => { if (typeof v === "string" && v.trim()) found.push(v.trim().replace(/^\/+/, "")) }
  const addKeyList = (v: unknown) => { if (Array.isArray(v)) for (const item of v) addKey(item) }
  for (const text of [stdout, stderr]) {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line.startsWith("{") || !line.endsWith("}")) continue
      try {
        const obj = JSON.parse(line) as Record<string, any>
        addKeyList(obj.localFlushedKeys); addKeyList(obj.blobs)
        addKey(obj.dataKey); addKey(obj.base?.dataKey); addKey(obj.delta?.dataKey)
        addKey(obj.dockerKey); addKey(obj.docker?.dataKey); addKey(obj.docker?.key)
        if (obj.manifest && typeof obj.manifest === "object") {
          addKey(obj.manifest.dataKey); addKey(obj.manifest.base?.dataKey); addKey(obj.manifest.dockerKey)
        }
      } catch {}
    }
  }
  return [...new Set(found)]
}

const podToRuntimeMeta = (podName: string, boot: string, found: KubeObject): PodRuntimeMeta => {
  const nodeName = typeof found.spec?.nodeName === "string" && found.spec.nodeName ? found.spec.nodeName : undefined
  const podIp = typeof found.status?.podIP === "string" && found.status.podIP ? found.status.podIP : undefined
  const podUid = typeof found.metadata?.uid === "string" && found.metadata.uid ? found.metadata.uid : undefined
  const agentNonce = typeof found.metadata?.annotations?.[AGENT_NONCE_ANN] === "string" && found.metadata.annotations[AGENT_NONCE_ANN] ? String(found.metadata.annotations[AGENT_NONCE_ANN]) : undefined
  const rawCert = typeof found.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] === "string" ? found.metadata.annotations[AGENT_CERT_SHA256_ANN].trim().toLowerCase() : ""
  const certSha256 = /^[0-9a-f]{64}$/.test(rawCert) ? rawCert : undefined
  const image = podImageOf(found)
  const arch = podArchOf(found)
  const baseSnapshotKey = typeof found.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === "string" && found.metadata.annotations[BASE_SNAPSHOT_ANN] ? String(found.metadata.annotations[BASE_SNAPSHOT_ANN]) : undefined
  const sharedAnn = String(found.metadata?.annotations?.[SHARED_PROXY_ANN] ?? "")
  const sharedProxy = sharedAnn === "1" || sharedAnn === "companions"
  const hasCustomSidecars = sharedAnn === "companions"
  const nfsAbi = typeof found.metadata?.annotations?.[NFS_ABI] === "string" && found.metadata.annotations[NFS_ABI] ? String(found.metadata.annotations[NFS_ABI]) : undefined
  return {
    podName,
    boot,
    sandboxKey: String(found.metadata?.labels?.[SANDBOX] ?? podName),
    ...(nodeName ? { nodeName } : {}),
    ...(podIp ? { podIp } : {}),
    ...(podUid ? { podUid } : {}),
    ...(agentNonce ? { agentNonce } : {}),
    ...(certSha256 ? { certSha256 } : {}),
    ...(image ? { image } : {}),
    ...(arch ? { arch } : {}),
    ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
    ...(sharedProxy ? { sharedProxy: true } : {}),
    ...(hasCustomSidecars ? { hasCustomSidecars: true } : {}),
    ...(nfsAbi ? { nfsAbi } : {}),
  }
}

/** Resolve a Nitro `.rafs` object key for an `S3MountSpec`, returning null when none exists. */
export const resolveNitroRafsKey = async (
  mount: S3MountSpec,
  hasObject: (bucket: string, key: string) => Promise<boolean>,
): Promise<string | null> => {
  if (mount.format === "raw") return null
  if (mount.key) return mount.key
  const prefix = (mount.prefix ?? "").replace(/^\/+|\/+$/g, "")
  if (prefix.endsWith(".rafs")) return prefix
  const candidates = prefix ? [`${prefix}/dataset.rafs`, `${prefix}.rafs`] : ["dataset.rafs"]
  for (const key of candidates) {
    if (await hasObject(mount.bucket, key)) return key
  }
  return null
}

export const createCluster = (config: NitroConfig, aws: AwsServices, images: ImageBuilder, transport: NitroTransport) => {
  const ns = config.namespace
  const systemNs = `${ns}-system`
  const own = join(STATE_DIR, "nitro", `${config.region}-${config.cluster}`)
  const ownKubeconfig = `${own}.kubeconfig`
  const tokenFile = `${own}.token`
  const theirs = Boolean(config.kubeconfig || config.kubeContext)
  const k8s =
    !theirs && transport.fetch
      ? createK8sClient({
          cluster: config.cluster,
          namespace: ns,
          ownKubeconfig,
          tokenFile,
          tokenKeptMs: TOKEN_KEPT_MS,
          aws,
          fetch: transport.fetch,
          ...(transport.execWs ? { execWs: transport.execWs } : {}),
          ...(transport.portForwardWs ? { portForwardWs: transport.portForwardWs } : {}),
        })
      : null
  const kubectlAuth = k8s ? null : createKubeAuth({ cluster: config.cluster, ownKubeconfig, tokenFile, tokenKeptMs: TOKEN_KEPT_MS, aws })
  const isDefaultExec = transport.exec === defaultNitroTransport.exec
  const clusterKey = `${config.region}:${config.cluster}:${ns}`
  const schedulerClient = () => getInProcessNitroScheduler()

  const clusterDiskKey = config.app === ns ? `${config.region}\0${config.cluster}\0${ns}` : `${config.region}\0${config.cluster}\0${ns}\0${config.app}`
  const clusterDiskHash = createHash("sha256").update(clusterDiskKey).digest("hex").slice(0, 12)
  const blobCacheDiskPath = () => join(awsStateDir(), `blob-cache-${clusterDiskHash}.json`)
  const sharedProxyDiskPath = () => join(awsStateDir(), `shared-proxy-${clusterDiskHash}.json`)

  let invalidateBlobCache = () => {}
  const sharedProxies = createSharedProxyManager({
    config,
    ns,
    clusterKey,
    isDefaultExec,
    aws,
    k8s,
    transport,
    schedulerClient,
    getInProcessScheduler: getInProcessNitroScheduler,
    sharedProxyDiskPath,
    blobCacheDiskPath,
    onInvalidateBlobCache: () => invalidateBlobCache(),
  })

  let detectedSystemNs: string | null | undefined
  const getDetectedSystemNamespace = () => {
    const fromShared = sharedProxies.knownSystemNamespace()
    if (fromShared) { detectedSystemNs = fromShared; return fromShared }
    return detectedSystemNs ?? undefined
  }
  const detectSystemNamespace = async (primaryPods?: ReadonlyArray<KubeObject>): Promise<string | undefined> => {
    const known = getDetectedSystemNamespace()
    if (known !== undefined || detectedSystemNs === null) return known
    if (!k8s || primaryPods?.some((p) => p.metadata?.labels?.[ROLE] === "node-proxy" || p.metadata?.labels?.[ROLE] === "snapshot-proxy")) {
      detectedSystemNs = null
      return undefined
    }
    const foundSysNs = await k8s.get("namespace", systemNs).catch(() => null)
    detectedSystemNs = foundSysNs?.metadata?.name === systemNs ? systemNs : null
    return detectedSystemNs ?? undefined
  }

  const restoreHelpers = createRestoreHelpers({
    config,
    ns,
    systemNs,
    clusterKey,
    isDefaultExec,
    aws,
    k8s,
    transport,
    schedulerClient,
    blobCacheDiskPath,
    detectSystemNamespace,
    updateCachedBlobCache: (blobCacheByNode) => sharedProxies.updateCachedProxyMaps({}, {}, blobCacheByNode),
    getLastBlobCacheByNode: () => sharedProxies.getLastBlobCacheByNode(),
    invalidateSharedProxyInfo: () => sharedProxies.invalidateSharedProxyInfo(),
  })
  invalidateBlobCache = restoreHelpers.invalidateBlobCache
  const { loadBlobCacheInfo, resolvePeerBlobUrl, buildDirectRestoreJson, prewarmSnapshotBlobs } = restoreHelpers
  const pendingClaimPatches = new Map<string, PendingClaimPatch>()

  const writeKubeconfig = async () => {
    try {
      await (k8s ? k8s.writeKubeconfig() : kubectlAuth!.writeKubeconfig())
    } catch (cause) {
      throw cause instanceof Error && /has no address yet/.test(cause.message) ? fail(cause.message) : cause
    }
  }
  const kubeFlags = async (refusedAt?: number): Promise<string[]> => {
    if (theirs) return [...(config.kubeconfig ? ["--kubeconfig", config.kubeconfig] : []), ...(config.kubeContext ? ["--context", config.kubeContext] : [])]
    await (k8s ? k8s.signIn(refusedAt) : kubectlAuth!.signIn(refusedAt))
    return ["--kubeconfig", ownKubeconfig]
  }
  const REFUSED = /Unauthorized|must be logged in to the server/i
  const signedIn = async <A>(run: (flags: string[]) => Promise<A>, refused: (result: A) => boolean, refusal: (error: unknown) => boolean = () => false): Promise<A> => {
    const flags = await kubeFlags()
    const used = k8s ? 0 : kubectlAuth!.tokenAt()
    const again = async () => run(await kubeFlags(used))
    try {
      const result = await run(flags)
      return !theirs && refused(result) ? await again() : result
    } catch (error) {
      if (theirs || !refusal(error)) throw error
      return again()
    }
  }

  const activeForwards = new Map<string, Set<() => void>>()
  const forwardAliases = new Map<string, Set<string>>()
  const trackForwardClose = (pod: string, close: () => void, alias?: string) => {
    if (alias && alias !== pod) {
      let aliases = forwardAliases.get(alias)
      if (!aliases) forwardAliases.set(alias, (aliases = new Set()))
      aliases.add(pod)
    }
    let set = activeForwards.get(pod)
    if (!set) activeForwards.set(pod, (set = new Set()))
    const wrapped = () => {
      set?.delete(wrapped)
      if (set?.size === 0) activeForwards.delete(pod)
      close()
    }
    set.add(wrapped)
  }
  const closeForwards = (pod?: string) => {
    if (pod !== undefined) {
      const aliased = forwardAliases.get(pod)
      if (aliased) {
        forwardAliases.delete(pod)
        for (const target of aliased) closeForwards(target)
      }
      const set = activeForwards.get(pod)
      if (!set) return
      for (const close of [...set]) { try { close() } catch {} }
      activeForwards.delete(pod)
      return
    }
    forwardAliases.clear()
    for (const key of [...activeForwards.keys()]) closeForwards(key)
  }

  /**
   * A loopback way in to `port` of `pod`. A `held` one belongs to the process that asked for it
   * (`sbx _connect`) and lives until that process ends, past this cluster's own disposal.
   */
  const forward = async (pod: string, port: number, runningOrAlias?: Running | string, options: { readonly held?: boolean } = {}): Promise<number> => {
    if (port === AGENT_CONTROL_PORT) throw new AgentPortForbiddenError(`cannot forward to agent control port ${AGENT_CONTROL_PORT}`)
    const running = typeof runningOrAlias === "string" ? undefined : runningOrAlias
    const alias = typeof runningOrAlias === "string" ? runningOrAlias : running?.sandboxKey
    const track = (close: () => void) => {
      if (!options.held) trackForwardClose(pod, close, alias)
    }
    const resolved = await sharedProxies.resolveAgentTarget(pod, running)
    if (resolved) {
      const bridged = await sharedProxies.bridgeAgentTunnelLoopback(() => resolved.client.openTunnel(resolved.target, port))
      if (bridged !== null) {
        track(bridged.close)
        return bridged.localPort
      }
    }
    if (k8s?.portForward) {
      const wsForward = await k8s.portForward(pod, port)
      if (!wsForward.fallbackToKubectl && wsForward.localPort !== undefined) {
        if (wsForward.close) track(wsForward.close)
        return wsForward.localPort
      }
    }
    return signedIn(
      (flags) => transport.forward("kubectl", [...flags, "-n", ns, "port-forward", "--address", "127.0.0.1", `pod/${pod}`, `:${port}`]),
      () => false,
      (error) => REFUSED.test(error instanceof Error ? error.message : String(error)),
    )
  }

  const kubectl = async (args: ReadonlyArray<string>, options: { input?: string | Uint8Array; timeoutMs?: number; namespaced?: boolean; onStdout?: (text: string) => void; onlyStream?: boolean } = {}) => {
    const done = await signedIn(
      (flags) =>
        transport.exec("kubectl", [...flags, ...(options.namespaced === false ? [] : ["-n", ns]), ...args], {
          ...(options.input !== undefined ? { input: options.input } : {}),
          ...(options.onStdout ? { onStdout: options.onStdout, onlyStream: options.onlyStream === true } : {}),
          timeoutMs: options.timeoutMs ?? 60_000,
        }),
      (result) => result.code !== 0 && REFUSED.test(result.stderr),
    )
    if (done.code === -1 && done.stderr.includes("ENOENT")) throw fail("kubectl is not installed (or not on PATH)")
    return done
  }
  const kube = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs?: number } = {}) => {
    const done = await kubectl(args, options)
    if (done.code !== 0) throw fail(`${what}: ${lastLine(done.stderr) || `kubectl exit ${done.code}`}`)
    return done.stdout
  }
  const get = async (kind: string, name: string, namespace?: string): Promise<KubeObject | null> => {
    if (k8s) return k8s.get(kind, name, namespace)
    const args = namespace ? ["get", kind, "-n", namespace, name, "-o", "json"] : ["get", kind, name, "-o", "json"]
    const done = await kubectl(args, namespace !== undefined ? { namespaced: false } : {})
    if (done.code === 0) return JSON.parse(done.stdout) as KubeObject
    if (/NotFound|not found/i.test(done.stderr)) return null
    throw fail(`looking at ${kind} ${name}: ${lastLine(done.stderr) || `kubectl exit ${done.code}`}`)
  }
  const listPods = async (labelSelector: string): Promise<KubeObject[]> => {
    if (k8s) return (await k8s.list("pod", { labelSelector })).items
    const listed = await kubectl(["get", "pod", "-l", labelSelector, "-o", "json"])
    if (listed.code !== 0) throw fail(`looking at what is held on ${config.description}: ${lastLine(listed.stderr) || `kubectl exit ${listed.code}`}`)
    return (JSON.parse(listed.stdout) as { items?: KubeObject[] }).items ?? []
  }
  const apply = async (what: string, objects: ReadonlyArray<KubeObject>) => {
    const sched = schedulerClient()
    if (k8s) {
      try {
        const applied = await Promise.all(objects.map((o) => k8s.createOrApply(o)))
        if (sched) for (const p of applied) if (String(p.kind ?? "").toLowerCase() === "pod") sched.upsertPod(clusterKey, p)
        return ""
      } catch (cause) {
        if (cause instanceof KubeStatusError) throw fail(`${what}: ${cause.message}`)
        throw cause
      }
    }
    const out = await kube(what, ["apply", "-f", "-"], { input: JSON.stringify({ apiVersion: "v1", kind: "List", items: objects }) })
    if (sched && objects.some((o) => String(o.kind ?? "").toLowerCase() === "pod")) sched.invalidate(clusterKey)
    return out
  }

  const fetchClusterSnapshot = async () => {
    const fetchedAtMs = Date.now()
    if (k8s) {
      const knownSys = getDetectedSystemNamespace()
      const [nodes, podsRes, knownSysPodsRes] = await Promise.all([
        k8s.list("node").then((r) => r.items).catch(() => null),
        k8s.list("pod").catch(() => null),
        knownSys ? k8s.list("pod", { namespace: knownSys }).catch(() => null) : Promise.resolve(null),
      ])
      let pods = podsRes ? podsRes.items : null
      if (pods && !knownSys) {
        const probedSys = await detectSystemNamespace(pods)
        if (probedSys) {
          const extra = await k8s.list("pod", { namespace: probedSys }).catch(() => null)
          if (extra?.items?.length) pods = [...pods, ...extra.items]
        }
      } else if (pods && knownSysPodsRes?.items?.length) {
        pods = [...pods, ...knownSysPodsRes.items]
      }
      return { nodes, pods, fetchedAtMs, ...(podsRes?.resourceVersion ? { podsResourceVersion: podsRes.resourceVersion } : {}) }
    }
    const [nodes, podsRes] = await Promise.all([
      kubectl(["get", "nodes", "-o", "json"], { namespaced: false, timeoutMs: 10_000 })
        .then((r) => (r.code === 0 ? ((JSON.parse(r.stdout) as { items?: KubeObject[] }).items ?? []) : null)).catch(() => null),
      kubectl(["get", "pods", "-o", "json"], { timeoutMs: 10_000 })
        .then((r) => (r.code === 0 ? (JSON.parse(r.stdout) as { items?: KubeObject[]; metadata?: { resourceVersion?: string } }) : null)).catch(() => null),
    ])
    const rv = typeof podsRes?.metadata?.resourceVersion === "string" ? podsRes.metadata.resourceVersion : undefined
    return { nodes, pods: podsRes ? (podsRes.items ?? []) : null, fetchedAtMs, ...(rv ? { podsResourceVersion: rv } : {}) }
  }

  const listClusterNodesAndPods = async () => {
    const snap = await fetchClusterSnapshot()
    return snap.nodes && snap.pods ? { nodes: snap.nodes, pods: snap.pods, fetchedAtMs: snap.fetchedAtMs, ...(snap.podsResourceVersion ? { podsResourceVersion: snap.podsResourceVersion } : {}) } : null
  }

  const { withPreferNode, fence, sidecarObjects, egressAllowlistObjects, egressOnlyPolicy, ensureRuntimeConfigMap, standbyPodSpec, coldAgentPodSpec } = createPodBuilders({ config, ns, aws, apply })

  const runPodExec = async (
    podName: string,
    container: string,
    commandVec: ReadonlyArray<string>,
    options: { timeoutMs: number; stdin?: string | Uint8Array; onStdout?: (text: string) => void; onlyStream?: boolean; maxRetries?: number },
  ): Promise<ExecResult> => {
    const maxRetries = options.maxRetries ?? 5
    const execBackoffs = [25, 50, 100, 150, 200]
    for (let attempt = 0; ; attempt++) {
      let emittedStdout = false
      const onStdout = options.onStdout ? (t: string) => { if (t.length > 0) emittedStdout = true; options.onStdout!(t) } : undefined
      let res: (ExecResult & { readonly fallbackToKubectl?: boolean; readonly upgradeStatus?: number }) | null = null
      if (k8s?.exec) {
        res = await k8s.exec(podName, container, commandVec, {
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          ...(onStdout ? { onStdout, onlyStream: options.onlyStream === true } : {}),
          timeoutMs: options.timeoutMs,
        })
        if (res.fallbackToKubectl) res = null
      }
      const usedWs = res !== null
      if (!res) {
        res = await kubectl(["exec", "-i", podName, "-c", container, "--", ...commandVec], {
          ...(options.stdin !== undefined ? { input: options.stdin } : {}),
          ...(onStdout ? { onStdout, onlyStream: options.onlyStream === true } : {}),
          timeoutMs: options.timeoutMs,
        })
      }
      const transient =
        TRANSIENT_EXEC_RE.test(res.stderr) || (usedWs && res.upgradeStatus !== undefined && TRANSIENT_UPGRADE_STATUSES.has(res.upgradeStatus))
      if (res.code === 0 || emittedStdout || res.stdout.length > 0 || attempt >= maxRetries || !transient) {
        return { code: res.code, stdout: res.stdout, stderr: res.stderr }
      }
      await transport.sleep(execBackoffs[Math.min(attempt, execBackoffs.length - 1)]!)
    }
  }

  const execIn = async (podName: string, container: string, command: string, options: ExecOptions = {}, running?: Running): Promise<ExecResult> => {
    const timeoutMs = (options.timeoutSeconds ?? 120) * 1000
    const env = validateExecEnv(options.env)
    const user = validateExecUser(options.user)
    const execOpts = {
      timeoutMs,
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(env ? { env } : {}),
      ...(user ? { user } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout, onlyStream: options.onlyStream === true } : {}),
    }
    if (container === "sandbox") {
      const viaAgent = await sharedProxies.tryAgentExec(podName, ["bash", "-c", command], true, execOpts, running)
      if (viaAgent) return viaAgent
    }
    const wrapped = wrapExecArgv(["bash", "-c", command], { ...(user ? { user } : {}), ...(env ? { env } : {}) })
    return runPodExec(podName, container, [...(container === "sandbox" ? IN_SANDBOX : []), ...wrapped], execOpts)
  }

  /** Instances whose agent is being tried (Infinity) or could not be used (until when it is not tried again). */
  const agentLooks = new Map<string, number>()
  let startedInformer = false
  /**
   * Whether a command for this instance may go to its agent. A control plane that has just started knows
   * no pod made before it, and nothing would tell it of them until something is made. So the first command
   * for such a pod goes through the Kubernetes API as ever, and `lookForAgent` runs behind it: only a pod
   * whose agent has answered gets its commands sent there, so no command waits for a lookup or a try.
   */
  const agentMayTake = (id: string, pod: string, boot: string): boolean => {
    const sched = getInProcessNitroScheduler()
    if (!k8s || !sched || sharedProxies.podRuntimeMeta.get(pod)?.boot === boot) return true
    if (!startedInformer && sched.isSnapshotFresh(clusterKey)) return true
    if (Date.now() >= (agentLooks.get(id) ?? 0)) void lookForAgent(id, pod, boot)
    return false
  }
  const lookForAgent = async (id: string, pod: string, boot: string): Promise<void> => {
    agentLooks.set(id, Infinity)
    startedInformer = true
    const usable = await (async () => {
      const sched = getInProcessNitroScheduler()
      if (!k8s || !sched) return false
      sharedProxies.ensureProxyRestartHook(sched)
      const sysNs = getDetectedSystemNamespace() ?? (detectedSystemNs === undefined ? await detectSystemNamespace() : undefined)
      if (!(await sched.ensureInformer(clusterKey, sysNs ? { ...k8s, systemNamespace: sysNs } : k8s))) return false
      const resolved = await sharedProxies.resolveAgentTarget(pod, { pod, expectedBoot: boot })
      if (!resolved) return false
      const health = await resolved.client.health(resolved.target, { timeoutMs: AGENT_LOOK_MS })
      // Through the API server's port-forward it is no shorter a way than the exec it would replace.
      if (!health.ok || health.topology !== "direct" || (health.pod !== undefined && health.pod !== pod)) return false
      // Read again: it may have gone, or come back as another, while its agent was asked.
      const live = sched.getPod(clusterKey, pod)
      if (live?.status?.phase !== "Running" || live.metadata?.deletionTimestamp || live.metadata?.labels?.[BOOT] !== boot) return false
      sharedProxies.podRuntimeMeta.set(pod, podToRuntimeMeta(pod, boot, live))
      return true
    })().catch(() => false)
    const now = Date.now()
    for (const [seen, until] of agentLooks) if (until <= now) agentLooks.delete(seen)
    if (usable) agentLooks.delete(id)
    else agentLooks.set(id, now + AGENT_LOOK_AGAIN_MS)
  }

  const directExec = async (id: string, command: string, options: ExecOptions & { readonly onStarted?: () => void } = {}): Promise<ExecResult | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const timeoutMs = (options.timeoutSeconds ?? 120) * 1000
    const env = validateExecEnv(options.env)
    const user = validateExecUser(options.user)
    const execOpts = {
      timeoutMs,
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(env ? { env } : {}),
      ...(user ? { user } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout, onlyStream: options.onlyStream === true } : {}),
    }
    if (agentMayTake(id, parsed.pod, parsed.boot)) {
      const viaAgent = await sharedProxies.tryAgentExec(parsed.pod, ["bash", "-c", command], true, execOpts, { pod: parsed.pod, expectedBoot: parsed.boot }).catch((cause) => {
        // It answers null when the command certainly never ran. Anything else may have run it: not again.
        options.onStarted?.()
        throw cause
      })
      if (viaAgent) return viaAgent
    }
    if (!k8s?.exec) return null
    const wrapped = wrapExecArgv(["bash", "-c", command], { ...(user ? { user } : {}), ...(env ? { env } : {}) })
    let emittedStdout = false
    const res = await k8s.exec(parsed.pod, "sandbox", [...IN_SANDBOX, ...wrapped], {
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(options.onStdout ? { onStdout: (t) => { if (t.length > 0) emittedStdout = true; options.onStdout!(t) }, onlyStream: options.onlyStream === true } : {}),
      timeoutMs,
    })
    if (res.fallbackToKubectl || ((res.upgradeStatus === 404 || res.upgradeStatus === 400) && !emittedStdout && res.stdout.length === 0)) return null
    return { code: res.code, stdout: res.stdout, stderr: res.stderr }
  }

  const resolveImage = async (
    imgSpec: ImageSpec,
    announce: (message: string) => void,
    prefetched?: {
      readonly bucket?: Promise<string>
      readonly prebuiltManifest?: ReturnType<typeof settled<SnapshotManifest | null>> | null
      readonly mainFind?: ReturnType<typeof settled<string | null>> | null
    },
  ): Promise<{ readonly image: string; readonly arch: string; readonly restore?: SnapshotManifest }> => {
    const defaultArch = config.platform.split("/")[1]!
    const ensureDerived = async (base: string, arch: string, steps = imgSpec.steps) => {
      const derived = { base, prebuilt: base, steps }
      return (images.find ? await images.find(derived, `linux/${arch}`) : null) ?? (await images.ensure(derived, `linux/${arch}`, announce))
    }
    if (imgSpec.prebuilt) {
      const parsed = parsePrebuiltId(imgSpec.prebuilt)
      if (!parsed) throw fail(`${imgSpec.prebuilt} is not an image or snapshot of the nitro provider`)
      if (parsed.kind === "image") {
        return { image: imgSpec.steps.length ? await ensureDerived(parsed.uri, parsed.arch) : parsed.uri, arch: parsed.arch }
      }
      const manifest = prefetched?.prebuiltManifest
        ? await prefetched.prebuiltManifest.then((r) => { if (!r.ok) throw r.error; return r.value })
        : await aws.readSnapshotManifest(await (prefetched?.bucket ?? aws.snapshotBucket()), parsed.id)
      if (!manifest) throw fail(`prebuilt snapshot ${parsed.id} is gone from s3://${await (prefetched?.bucket ?? aws.snapshotBucket())}`)
      const arch = manifest.arch || defaultArch
      const hasCurrentNfsAbi = (imgUri: string, abi?: string | null) => abi === SBX_NFS_ABI || imageHasCurrentNfsAbi(imgUri)
      const needsNfs = !hasCurrentNfsAbi(manifest.image, manifest.nfsAbi) && !imgSpec.steps.some((s) => s.id === SBX_NFS_IMAGE_STEP.id)
      const steps = needsNfs ? [...imgSpec.steps, SBX_NFS_IMAGE_STEP] : imgSpec.steps
      return { image: steps.length ? await ensureDerived(manifest.image, arch, steps) : manifest.image, arch, restore: manifest }
    }
    if (prefetched?.mainFind) {
      const found = await prefetched.mainFind
      if (!found.ok) throw found.error
      if (found.value) return { image: found.value, arch: defaultArch }
    }
    return { image: await images.ensure(imgSpec, `linux/${defaultArch}`, announce), arch: defaultArch }
  }

  const checkPodReady = (found: KubeObject | null, name: string, label: string): KubeObject | undefined => {
    if (!found) throw fail(`${label} (${name}) disappeared while starting`)
    const phase = found.status?.phase as string | undefined
    const statuses = (found.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
    if (phase === "Running" && found.status?.podIP && statuses.some((s) => s.state?.running)) return found
    if (phase === "Failed" || phase === "Succeeded") throw fail(`${label} (${name}) stopped as it started: ${found.status?.message ?? found.status?.reason ?? phase}`)
    const stuck = statuses.map((s) => s.state?.waiting).find((w) => w && IMAGE_TROUBLE.has(w.reason))
    if (stuck) {
      for (const c of (found.spec?.containers ?? []) as ReadonlyArray<KubeObject>) if (typeof c.image === "string") images.invalidate?.(c.image)
      throw fail(`${label} (${name}) cannot start: ${stuck.reason}${stuck.message ? ` (${String(stuck.message).slice(0, 200)})` : ""}`)
    }
    return undefined
  }

  const waitRunning = async (name: string, label: string, timeoutMs = 300_000, initial?: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }): Promise<KubeObject | null> => {
    const notReadyErr = () => fail(`${label} (${name}) was not running after ${Math.round(timeoutMs / 1000)}s: ${config.description} may have no node for it yet (kubectl -n ${ns} describe pod ${name})`)
    if (k8s) {
      const sched = schedulerClient()
      const deadline = Date.now() + timeoutMs
      if (sched?.waitForPod && sched.isSnapshotFresh(clusterKey)) {
        const matched = await sched.waitForPod(
          clusterKey,
          name,
          (p) => {
            const ph = p.status?.phase as string | undefined
            const st = (p.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
            return ph === "Failed" || ph === "Succeeded" || (ph === "Running" && Boolean(p.status?.podIP) && st.some((s) => s?.state?.running)) || st.some((s) => s?.state?.waiting && IMAGE_TROUBLE.has(s.state.waiting.reason))
          },
          timeoutMs,
        )
        if (matched) { const ready = checkPodReady(matched, name, label); if (ready) return ready }
        if (Date.now() >= deadline) throw notReadyErr()
      }
      const ready = await k8s.watch<KubeObject>(
        "pod",
        { fieldSelector: `metadata.name=${name}`, ...(initial ? { initial } : {}) },
        (ev) => {
          if (ev.type === "INITIAL") { if (ev.items.length === 0) throw fail(`${label} (${name}) disappeared while starting`); return checkPodReady(ev.items[0]!, name, label) }
          if (ev.type === "DELETED") throw fail(`${label} (${name}) disappeared while starting`)
          return checkPodReady(ev.object, name, label)
        },
        Math.max(1000, deadline - Date.now()),
      )
      if (!ready) throw notReadyErr()
      return ready
    }
    const backoffs = [150, 200, 300, 500, 750, 1000]
    for (let attempt = 0, deadline = Date.now() + timeoutMs; Date.now() < deadline; attempt++) {
      const ready = checkPodReady(await get("pod", name), name, label)
      if (ready) return ready
      await transport.sleep(backoffs[Math.min(attempt, backoffs.length - 1)]!)
    }
    throw notReadyErr()
  }

  const stop = async (pod: string, opts: { readonly wait?: boolean; readonly running?: Running } = {}) => {
    const sched = schedulerClient()
    sched?.report(clusterKey, { podName: pod, releaseLease: true })

    let metaHit = opts.running ? sharedProxies.podRuntimeMeta.get(opts.running.pod) : sharedProxies.podRuntimeMeta.get(pod)
    if (!metaHit) for (const m of sharedProxies.podRuntimeMeta.values()) if (m.sandboxKey === pod || m.podName === pod) { metaHit = m; break }
    const singlePodName = opts.running?.pod ?? metaHit?.podName
    const hasCustomCompanions = Boolean(opts.running?.companions.length || opts.running?.hasCustomSidecars || metaHit?.hasCustomSidecars)
    const isSharedSinglePod = Boolean(k8s && singlePodName && !hasCustomCompanions && (opts.running?.sharedProxy || metaHit?.sharedProxy))

    for (const [pName, pending] of pendingClaimPatches) {
      if (pName === singlePodName || pending.sandboxKey === pod || pName === pod) {
        pending.cancelled = true
        pendingClaimPatches.delete(pName)
      }
    }

    // S4: deregister shared-proxy sessions before deleting pod so VPC CNI cannot recycle the pod IP first.
    const cleanupRef = opts.running ?? (metaHit ? metaToRunning(metaHit) : undefined)
    await Promise.race([sharedProxies.cleanupProxySessionsFor(pod, cleanupRef), transport.sleep(5_000)]).catch(() => undefined)
    if (singlePodName) sharedProxies.podRuntimeMeta.delete(singlePodName)
    sharedProxies.podRuntimeMeta.delete(pod)

    try {
      if (k8s) {
        try {
          if (isSharedSinglePod && singlePodName) {
            await k8s.deleteOne("pod", singlePodName, { ignoreNotFound: true, wait: opts.wait ?? false, timeoutMs: 180_000 })
          } else {
            await k8s.deleteBySelector("pod", `${SANDBOX}=${pod},${ROLE}=snapshot`, { wait: false })
            await Promise.all([
              k8s.deleteBySelector("pod", `${SANDBOX}=${pod}`, { wait: opts.wait ?? false, timeoutMs: 180_000 }),
              ...["service", "secret", "configmap", "networkpolicy"].map((kind) => k8s.deleteBySelector(kind, `${SANDBOX}=${pod}`, { wait: false })),
            ])
          }
        } catch (cause) {
          throw fail(`stopping ${pod}: ${shortMessage(cause)}`)
        }
        return
      }
      const mine = ["-l", `${SANDBOX}=${pod}`, "--ignore-not-found"]
      await kubectl(["delete", "pod", "-l", `${SANDBOX}=${pod},${ROLE}=snapshot`, "--ignore-not-found", "--wait=false"])
      await kube(`stopping ${pod}`, ["delete", "pod", ...mine, "--wait=true", "--timeout=180s"], { timeoutMs: 200_000 })
      await kube(`removing what ${pod} had`, ["delete", "service,secret,configmap,networkpolicy", ...mine])
    } finally {
      if (singlePodName) closeForwards(singlePodName)
      closeForwards(pod)
      sched?.invalidate(clusterKey, pod)
    }
  }

  const removeDisk = async (disk: string) => {
    if (k8s) {
      await k8s.deleteOne("pvc", disk, { ignoreNotFound: true, wait: true, timeoutMs: 120_000 }).catch((c) => { throw fail(`removing disk ${disk}: ${shortMessage(c)}`) })
      return
    }
    await kube(`removing disk ${disk}`, ["delete", "pvc", disk, "--ignore-not-found", "--wait=true", "--timeout=120s"], { timeoutMs: 140_000 })
  }

  const deletePodsByNames = async (names: ReadonlyArray<string>) => {
    if (!names.length) return
    if (k8s) await Promise.all(names.map((name) => k8s.deleteOne("pod", name, { ignoreNotFound: true, wait: false })))
    else await kubectl(["delete", "pod", ...names, "--ignore-not-found", "--wait=false"])
    const sched = schedulerClient()
    if (sched) for (const name of names) sched.removePod(clusterKey, name)
  }

  const deletePodsBySelector = async (what: string, labelSelector: string, timeoutSeconds = 120) => {
    if (k8s) {
      await k8s.deleteBySelector("pod", labelSelector, { wait: true, timeoutMs: timeoutSeconds * 1000 }).catch((c) => { throw fail(`${what}: ${shortMessage(c)}`) })
    } else {
      await kube(what, ["delete", "pod", "-l", labelSelector, "--ignore-not-found", "--wait=true", `--timeout=${timeoutSeconds}s`], { timeoutMs: (timeoutSeconds + 20) * 1000 })
    }
    schedulerClient()?.invalidate(clusterKey)
  }

  const prepare = async (request: PrepareRequest, announce: (message: string) => void): Promise<NitroPreparedPod | null> => {
    const { spec } = request
    if (spec.ports?.length || spec.inboundCidrs?.length) throw fail("the nitro provider has no public tunnels")
    if (!k8s) return null
    const pod = k8sName(request.name)
    if (pod.length > 50) throw fail(`${request.name} is too long a name for a pod and what goes with it (50 characters)`)
    const edgeSidecar = spec.sidecars.find((s) => s.name === "edge")
    const customSidecars = spec.sidecars.filter((s) => s.name !== "edge")
    const allowOnly = Boolean(spec.outbound?.only)
    if (customSidecars.length > 0 || allowOnly) return null

    const defaultArch = config.platform.split("/")[1]!
    const sched = schedulerClient()
    sharedProxies.ensureProxyRestartHook(sched)
    const parsedCur = request.currentInstanceId ? parseInstanceId(request.currentInstanceId) : null
    const parsedSnap = request.baseSnapshotId ? parseSnapshotId(request.baseSnapshotId) : null
    if (parsedSnap?.kind === "disk") return null
    const bucketP = parsedSnap?.kind === "s3" ? aws.snapshotBucket() : null
    const curMeta = parsedCur ? sharedProxies.podRuntimeMeta.get(parsedCur.pod) : undefined
    const curPodP = parsedCur
      ? (async () => (sched?.getPod?.(clusterKey, parsedCur.pod)) ?? (await get("pod", parsedCur.pod).catch(() => null)))()
      : Promise.resolve(null)
    const snapManifestP = bucketP && parsedSnap?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedSnap.id))) : null

    const [curPodObj, snapManifestRes, sharedProxyRes] = await Promise.all([
      curPodP,
      snapManifestP ?? Promise.resolve(null),
      settled(sharedProxies.loadSharedProxyInfo()),
    ])
    const legacyDiskName = diskOf(pod)
    const curVolumes = (curPodObj?.spec?.volumes as ReadonlyArray<Record<string, any>> | undefined) ?? []
    if (curVolumes.some((v) => v?.persistentVolumeClaim?.claimName === legacyDiskName)) return null
    const snapManifest = snapManifestRes?.ok ? snapManifestRes.value : null

    const curImage = curMeta?.image ?? podImageOf(curPodObj)
    const image = curImage ?? snapManifest?.image ?? ""
    if (!image) return null
    const curPodNfsAbi =
      typeof curPodObj?.metadata?.annotations?.[NFS_ABI] === "string" && curPodObj.metadata.annotations[NFS_ABI]
        ? String(curPodObj.metadata.annotations[NFS_ABI])
        : undefined
    const curNfsAbi = curImage
      ? (curMeta?.nfsAbi ?? curPodNfsAbi)
      : (curMeta?.nfsAbi ?? curPodNfsAbi ?? snapManifest?.nfsAbi)
    if (curNfsAbi !== SBX_NFS_ABI && !imageHasCurrentNfsAbi(image)) return null
    const arch = curMeta?.arch ?? podArchOf(curPodObj) ?? snapManifest?.arch ?? defaultArch
    const baseSnapshotKey =
      curMeta?.baseSnapshotKey ??
      (typeof curPodObj?.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === "string" && curPodObj.metadata.annotations[BASE_SNAPSHOT_ANN]
        ? String(curPodObj.metadata.annotations[BASE_SNAPSHOT_ANN])
        : undefined) ??
      (snapManifest ? (snapManifest.base?.dataKey ?? snapManifest.dataKey) : undefined)
    let basePrewarmKeys = snapManifest ? restoreBlobKeys(snapManifest) : []
    if (!basePrewarmKeys.length && baseSnapshotKey) basePrewarmKeys = [baseSnapshotKey]

    const sharedProxyInfo = sharedProxyRes.ok ? sharedProxyRes.value : null
    if (!sharedProxyInfo?.agentMasterKey || !(sharedProxyInfo.snapshotAdminKey ?? sharedProxyInfo.adminKey) || !sharedProxyInfo.snapshotSvcIp) return null
    const needNode = Boolean(edgeSidecar || spec.egress.length > 0)
    if (needNode && (!sharedProxyInfo.adminKey || (edgeSidecar && !sharedProxyInfo.edgeSvcIp) || (spec.egress.length > 0 && (!sharedProxyInfo.egressSvcIp || !sharedProxyInfo.egressCaCert || !sharedProxyInfo.egressCaHash)))) {
      return null
    }

    const extractProxyMaps = (nodes: ReadonlyArray<KubeObject> | null, pods: ReadonlyArray<KubeObject> | null): ProxyMapSet => {
      if (!pods) return { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
      const nodesByName = new Map<string, ReturnType<typeof projectNode>>()
      for (const n of nodes ?? []) {
        const proj = projectNode(n)
        const nm = String(proj.metadata?.name ?? "")
        if (nm) nodesByName.set(nm, proj)
      }
      const q = sharedProxies.proxyQuery()
      return collectProxyPodsByNode(pods.map(projectPod), nodesByName, q.app, q.opts)
    }

    const reserveKey = request.reserveKey !== undefined ? validateReserveKey(request.reserveKey, "--reserve-key") : undefined
    let nodesSnap: ReadonlyArray<KubeObject> | null = null
    let podsSnap: ReadonlyArray<KubeObject> | null = null
    let proxyMaps: ProxyMapSet = { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
    let standbyPods: KubeObject[] = []
    let standbyOrder: ReadonlyArray<string> = []
    let preferredNodes: ReadonlyArray<{ readonly nodeName: string; readonly weight: number; readonly tier: 1 | 2 }> = []

    const wantedImgHash = createHash("sha256").update(image).digest("hex").slice(0, 16)
    const initialProxyQuery = sharedProxies.proxyQuery()
    const planReq: PlanCreateRequest = {
      podName: pod,
      app: config.app,
      ...(initialProxyQuery.app !== config.app ? { proxyApp: initialProxyQuery.app } : {}),
      ...(initialProxyQuery.opts.fallbackApp ? { fallbackProxyApp: initialProxyQuery.opts.fallbackApp } : {}),
      ...(initialProxyQuery.opts.systemNamespace ? { systemNamespace: initialProxyQuery.opts.systemNamespace } : {}),
      arch,
      cpu: request.cpu,
      memoryMiB: request.memoryMiB,
      image,
      ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
      ...(reserveKey ? { reserveKey } : {}),
      ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
      runtimeClass: config.runtimeClass,
      ephemeralDisk: config.disk === "ephemeral",
      legacyDisk: false,
      standbyFilter: { imageHash: wantedImgHash, diskGiB: config.diskGiB, standbyCfgHash: RUNTIME_CFG_HASH, legacyStandbyCfgHash: LEGACY_STANDBY_CFG_HASH, timeoutSeconds: request.timeoutSeconds },
    }

    if (sched) {
      if (sched.ensureInformer) {
        const sysNsForInformer = getDetectedSystemNamespace() ?? (detectedSystemNs === undefined ? await detectSystemNamespace() : undefined)
        await sched.ensureInformer(clusterKey, sysNsForInformer ? { ...k8s, systemNamespace: sysNsForInformer } : k8s).catch(() => false)
      }
      if (sched.isSnapshotFresh(clusterKey)) {
        const plan = sched.planCreate(clusterKey, planReq, { reserveLease: false })
        if (!plan.stale) {
          standbyPods = config.disk === "ephemeral" ? [...plan.standbyPods] : []
          standbyOrder = plan.standbyOrder
          preferredNodes = plan.preferredNodes
          mergeProxyMaps(proxyMaps, plan)
        }
      }
    }
    if (!preferredNodes.length && !standbyPods.length && !Object.keys(proxyMaps.snapshotProxyByNode).length) {
      const fresh = await fetchClusterSnapshot()
      nodesSnap = fresh.nodes
      podsSnap = fresh.pods
      if (podsSnap) {
        mergeProxyMaps(proxyMaps, extractProxyMaps(nodesSnap, podsSnap))
        standbyPods = config.disk === "ephemeral" ? filterStandbyPods(podsSnap, config.app, reserveKey) : []
        const scheduleReq: ScheduleRequest = {
          podName: pod,
          app: config.app,
          arch,
          cpuMilli: Math.round(request.cpu * 1000),
          memoryMiB: request.memoryMiB,
          image,
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
          ...(reserveKey ? { reserveKey } : {}),
          ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
          runtimeClass: config.runtimeClass,
          standbyCandidates: standbyPods
            .filter((item) => isReadyStandbyMatch(item, planReq, Date.now()))
            .map((item) => ({ name: String(item.metadata?.name ?? ""), ...(item.spec?.nodeName ? { nodeName: String(item.spec.nodeName) } : {}), createdAtMs: Date.parse(String(item.metadata?.creationTimestamp ?? "")) || 0 })),
        }
        if (nodesSnap?.length) preferredNodes = rankNodes(nodesSnap, podsSnap, scheduleReq)
        if (scheduleReq.standbyCandidates?.length) standbyOrder = rankStandbyCandidates(scheduleReq.standbyCandidates, podsSnap, scheduleReq).map((s) => s.name)
      }
    }

    sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
    const masterKey = sharedProxyInfo.agentMasterKey
    const client = sharedProxies.getAgentClient(masterKey)
    const buildAgentTargetFor = (candName: string, candNode: string, candIp: string, candNonce: string, certSha256?: string): AgentTarget => {
      const { podToken } = derivePodAgentToken(masterKey, ns, candName, candNonce)
      const sameNodeProxy = proxyMaps.nodeProxyByNode[candNode]
      const proxyRec = (sameNodeProxy?.ready && sameNodeProxy.podIp ? sameNodeProxy : undefined) ?? sharedProxies.pickReadyNodeProxy(candNode) ?? sameNodeProxy
      const nodeInternalIp = sched?.getNodeInternalIp?.(clusterKey, candNode) ?? proxyRec?.nodeInternalIp ?? sharedProxies.lastNodeInternalIpByNode[candNode]
      const gatewayNs = proxyRec?.namespace ?? sharedProxyInfo.systemNamespace ?? undefined
      return {
        clusterKey,
        podIp: candIp,
        podToken,
        ...(proxyRec?.podIp ? { gatewayPodIp: proxyRec.podIp } : {}),
        ...(nodeInternalIp ? { nodeInternalIp } : {}),
        ...(proxyRec?.podName ? { gatewayPodName: proxyRec.podName } : {}),
        ...(gatewayNs ? { gatewayNamespace: gatewayNs } : {}),
        ...(certSha256 ? { certSha256 } : {}),
      }
    }

    let stagedPodName = ""
    let stagedPodUid = ""
    let stagedPodIp = ""
    let stagedNode = ""
    let stagedNonce = ""
    let stagedCertSha256: string | undefined
    let fromStandby = false
    let reserveToken: string | undefined
    let launchPath = "/run/sbx-runtime/launch.sh"

    // Path A: Try reserving & claiming a ready matching warm standby pod at the target size.
    if (config.disk === "ephemeral" && standbyPods.length > 0) {
      const standbyIdx = new Map(standbyOrder.map((name, i) => [name, i]))
      const readyCandidates = standbyPods
        .filter((item) => isReadyStandbyMatch(item, planReq, Date.now()))
        .sort((a, b) => (standbyIdx.get(String(a.metadata?.name ?? "")) ?? 1e9) - (standbyIdx.get(String(b.metadata?.name ?? "")) ?? 1e9))
      for (const cand of readyCandidates) {
        const candName = String(cand.metadata?.name ?? "")
        const rv = String(cand.metadata?.resourceVersion ?? "")
        const candNode = String(cand.spec?.nodeName ?? "")
        const candIp = String(cand.status?.podIP ?? "")
        const candUid = String(cand.metadata?.uid ?? "")
        const candNonce = String(cand.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "")
        if (!candName || !rv || !candNode || !candIp || !candNonce) continue
        if (!proxyMaps.snapshotProxyByNode[candNode]?.podIp && !sharedProxyInfo.systemNamespace) continue
        const existingCert = String(cand.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] ?? "").trim().toLowerCase()
        let certSha = /^[0-9a-f]{64}$/.test(existingCert) ? existingCert : undefined
        const target = buildAgentTargetFor(candName, candNode, candIp, candNonce, certSha)
        let tok: string | undefined
        if (typeof client.reserveStandby === "function" && (target.gatewayPodIp || target.nodeInternalIp || target.gatewayPodName || transport.agentClient)) {
          const candidateTok = randomBytes(16).toString("hex")
          const res = await client.reserveStandby(target, candidateTok).catch((err) => (err instanceof AgentUnavailableError ? null : Promise.reject(err)))
          if (res) {
            if (res.status === 409) continue
            if (res.certSha256) certSha = res.certSha256
            tok = candidateTok
          }
        }
        try {
          const patched = await k8s.patchJson("pod", candName, [
            { op: "test", path: "/metadata/resourceVersion", value: rv },
            { op: "test", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: "standby" },
            { op: "replace", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: "staging" },
            { op: "add", path: `/metadata/labels/${escapeJsonPointer(STAGING_FOR)}`, value: pod },
          ])
          if (patched.metadata?.deletionTimestamp) {
            if (tok && typeof client.abortClaim === "function") await client.abortClaim(target).catch(() => undefined)
            await k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
            continue
          }
          sched?.upsertPod(clusterKey, patched)
          sched?.releaseStandbyLease(clusterKey, candName)
          stagedPodName = candName
          stagedPodUid = String(patched.metadata?.uid ?? candUid)
          stagedPodIp = String(patched.status?.podIP ?? candIp)
          stagedNode = String(patched.spec?.nodeName ?? candNode)
          stagedNonce = candNonce
          stagedCertSha256 = certSha
          fromStandby = true
          reserveToken = tok
          launchPath = cand.metadata?.labels?.[STANDBY_CFG] === RUNTIME_CFG_HASH ? "/run/sbx-runtime/launch.sh" : "/run/sbx-standby-bin/launch.sh"
          announce(`staging ${request.name} (${request.cpu} CPU, ${request.memoryMiB} MiB): reserved warm standby ${candName}`)
          break
        } catch (cause) {
          if (tok && typeof client.abortClaim === "function") await client.abortClaim(target).catch(() => undefined)
          if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) continue
          throw cause
        }
      }
    }

    // Path B: Boot a dedicated staged cold-agent pod at the target size while the old sandbox runs.
    let createdColdStage = false
    if (!stagedPodName) {
      await ensureRuntimeConfigMap()
      const stageName = `stage-${pod.slice(0, 36).replace(/-+$/, "")}-${randomBytes(3).toString("hex")}`
      const diskMode: "ephemeral" | "ebs" = config.disk === "ebs" ? "ebs" : "ephemeral"
      const localityAffinity = buildLocalityNodeAffinity(preferredNodes)
      const stageNonce = randomBytes(16).toString("hex")
      const { podTokenHash } = derivePodAgentToken(masterKey, ns, stageName, stageNonce)
      const stageSpec = coldAgentPodSpec({
        podName: stageName,
        boot: "stage",
        image,
        arch,
        cpu: request.cpu,
        memoryMiB: request.memoryMiB,
        lifetimeSeconds: request.timeoutSeconds,
        diskMode,
        ...(reserveKey ? { reserveKey } : {}),
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        agentNonce: stageNonce,
        podTokenHash,
        snapshotSvcIp: sharedProxyInfo.snapshotSvcIp,
        hasCustomSidecars: false,
        ...(localityAffinity ? { localityAffinity } : {}),
        role: "staging",
        sandboxLabel: null,
        stagingFor: pod,
        expires: new Date(Date.now() + 30 * 60_000).toISOString(),
      })
      const created = await k8s.createOrApply(stageSpec)
      createdColdStage = true
      sched?.upsertPod(clusterKey, created)
      announce(`staging ${request.name} (${request.cpu} CPU, ${request.memoryMiB} MiB): waiting for new microVM`)
      const initial = created.metadata?.resourceVersion ? { items: [created], resourceVersion: String(created.metadata.resourceVersion) } : undefined
      try {
        const started = await waitRunning(stageName, `staged sandbox ${request.name}`, 300_000, initial)
        stagedPodName = stageName
        stagedPodIp = String(started?.status?.podIP ?? "")
        stagedNode = String(started?.spec?.nodeName ?? "")
        stagedPodUid = String(started?.metadata?.uid ?? created.metadata?.uid ?? "")
        stagedNonce = stageNonce
        if (!stagedPodIp || !stagedNode) throw fail(`staged sandbox ${request.name} started without nodeName/podIP`)
      } catch (cause) {
        await k8s.deleteOne("pod", stageName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
        sched?.removePod(clusterKey, stageName)
        throw cause
      }
    }

    let preparedState: NitroPreparedPod
    const release = async (): Promise<void> => {
      if (preparedState.consumed || preparedState.released) return
      preparedState.released = true
      if (fromStandby) {
        const target = buildAgentTargetFor(stagedPodName, stagedNode, stagedPodIp, stagedNonce, stagedCertSha256)
        if (reserveToken && typeof client.abortClaim === "function") await client.abortClaim(target).catch(() => undefined)
        try {
          const restored = await k8s.patchJson("pod", stagedPodName, [
            { op: "test", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: "staging" },
            { op: "replace", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: "standby" },
            { op: "remove", path: `/metadata/labels/${escapeJsonPointer(STAGING_FOR)}` },
          ])
          sched?.upsertPod(clusterKey, restored)
          return
        } catch {
          // If reverting fails (e.g. pod already terminating or modified), delete it below.
        }
      }
      await k8s.deleteOne("pod", stagedPodName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
      sched?.removePod(clusterKey, stagedPodName)
    }

    preparedState = {
      kind: NITRO_PREPARED_TAG,
      podName: stagedPodName,
      podUid: stagedPodUid,
      podIp: stagedPodIp,
      nodeName: stagedNode,
      sandboxKey: pod,
      agentNonce: stagedNonce,
      ...(stagedCertSha256 ? { certSha256: stagedCertSha256 } : {}),
      image,
      arch,
      cpu: request.cpu,
      memoryMiB: request.memoryMiB,
      fromStandby,
      launchPath,
      ...(reserveToken ? { reserveToken } : {}),
      consumed: false,
      released: false,
      release,
    }

    try {
      const target = buildAgentTargetFor(stagedPodName, stagedNode, stagedPodIp, stagedNonce, stagedCertSha256)
      const canHealthProbe =
        createdColdStage &&
        typeof client.health === "function" &&
        Boolean(target.gatewayPodIp || target.nodeInternalIp || target.gatewayPodName || transport.agentClient)
      const pollAgentReady = async () => {
        if (!canHealthProbe) return
        const backoffs = [50, 100, 150, 200, 300, 500, 500, 500]
        for (let attempt = 0; attempt < backoffs.length; attempt++) {
          try {
            const h = await client.health(target, { timeoutMs: 2_000 })
            if (h.certSha256) preparedState.certSha256 = h.certSha256
            if (h.ok) return
          } catch (cause) {
            if (!(cause instanceof AgentUnavailableError)) return
          }
          await transport.sleep(backoffs[attempt]!)
        }
      }
      await Promise.all([
        stagedNode
          ? sharedProxies
              .warmTransportForNode(stagedNode, {
                needSnapshot: true,
                needNode,
                snapshotProxyByNode: proxyMaps.snapshotProxyByNode,
                nodeProxyByNode: proxyMaps.nodeProxyByNode,
              })
              .catch(() => undefined)
          : Promise.resolve(),
        basePrewarmKeys.length && stagedNode && prewarmSnapshotBlobs
          ? prewarmSnapshotBlobs(basePrewarmKeys, { pin: true, nodes: [stagedNode] }).catch(() => undefined)
          : Promise.resolve(),
        pollAgentReady().catch(() => undefined),
      ])
    } catch (cause) {
      await release().catch(() => undefined)
      throw cause
    }

    return preparedState
  }

  const create = async (request: CreateRequest, announce: (message: string) => void): Promise<Running> => {
    const { spec } = request
    if (spec.ports?.length || spec.inboundCidrs?.length) throw fail("the nitro provider has no public tunnels")
    if (!k8s) throw fail("creating Nitro sandboxes requires direct EKS HTTPS access (omit [nitro] kubeconfig and kube_context)")
    const pod = k8sName(request.name)
    if (pod.length > 50) throw fail(`${request.name} is too long a name for a pod and what goes with it (50 characters)`)
    const reserveKey = request.reserveKey !== undefined ? validateReserveKey(request.reserveKey, "--reserve-key") : undefined

    const first = "spec" in request.image
    const defaultArch = config.platform.split("/")[1]!
    const sched = schedulerClient()
    sharedProxies.ensureProxyRestartHook(sched)
    const edgeSidecar = spec.sidecars.find((s) => s.name === "edge")
    const customSidecars = spec.sidecars.filter((s) => s.name !== "edge")
    const allowOnly = Boolean(spec.outbound?.only)

    const assertNotInUse = (existing: ReadonlyArray<KubeObject>) => {
      const liveExisting = existing.find((p) => {
        if (p.metadata?.deletionTimestamp) return false
        const phase = p.status?.phase as string | undefined
        const age = Date.now() - Date.parse(p.metadata?.creationTimestamp ?? "")
        const abandoned = (phase === "Pending" && !p.status?.startTime && age > ABANDONED_PENDING_MS) || (first && phase === "Running" && age > UNMARKED_MS && !p.metadata?.annotations?.[BOOTED])
        return !abandoned && (phase === "Running" || phase === "Pending")
      })
      if (liveExisting) throw new NameInUse({ name: request.name })
    }

    const releaseDecisionLeases = (d: ScheduleDecision | null | undefined) => {
      if (!sched || !d) return
      if (d.leasedStandby) sched.releaseStandbyLease(clusterKey, d.leasedStandby, pod)
      for (const victim of d.evictStandbyPods ?? []) sched.releaseStandbyLease(clusterKey, victim, pod)
      sched.report(clusterKey, { podName: pod, releaseLease: true })
    }

    // Wave 1
    const bucketP = aws.snapshotBucket()
    const uniqueSecrets = [...new Set([...spec.sidecars.flatMap((s) => s.secrets ?? []), ...spec.egress.map((r) => r.secret).filter((s): s is string => Boolean(s))])]
    const secretFetchesP = Promise.all(uniqueSecrets.map(async (s) => [s, await settled(aws.readSecret(s))] as const))
    const parsedSnap = !first ? parseSnapshotId(request.image.snapshot) : null
    const parsedPrebuilt = first && request.image.spec.prebuilt ? parsePrebuiltId(request.image.spec.prebuilt) : null
    const snapManifestP = !first && parsedSnap?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedSnap.id))) : null
    const prebuiltManifestP = first && parsedPrebuilt?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedPrebuilt.id))) : null
    const mainFindP = first && !request.image.spec.prebuilt && images.find ? settled(images.find(request.image.spec, `linux/${defaultArch}`)) : null
    const customSidecarFindP = images.find ? Promise.all(customSidecars.map((s) => settled(images.find!(s.image, `linux/${defaultArch}`)))) : null
    const customIdentitySidecars = customSidecars.filter((s) => s.identityToken)
    const customSidecarSaP = customIdentitySidecars.length ? k8s.get("serviceaccount", config.sidecarServiceAccount).catch(() => null) : null
    const blobCacheP = snapManifestP || prebuiltManifestP ? settled(loadBlobCacheInfo()) : null

    type ClusterFetch = { readonly fromCache: boolean; readonly nodes: ReadonlyArray<KubeObject> | null; readonly pods: ReadonlyArray<KubeObject> | null; readonly fetchedAtMs?: number; readonly podsResourceVersion?: string }
    const clusterStateP = settled<ClusterFetch>(
      (async () => {
        if (sched?.ensureInformer) {
          const sysNsForInformer = getDetectedSystemNamespace() ?? (detectedSystemNs === undefined ? await detectSystemNamespace() : undefined)
          if (await sched.ensureInformer(clusterKey, sysNsForInformer ? { ...k8s, systemNamespace: sysNsForInformer } : k8s)) return { fromCache: true, nodes: null, pods: null }
        } else if (sched?.isSnapshotFresh(clusterKey)) return { fromCache: true, nodes: null, pods: null }
        return { fromCache: false, ...(await fetchClusterSnapshot()) }
      })(),
    )

    const waitPodDeleted = async (targetName: string, initialObj?: KubeObject) => {
      const rv = initialObj?.metadata?.resourceVersion ? String(initialObj.metadata.resourceVersion) : undefined
      return Boolean(
        await k8s.watch(
          "pod",
          { fieldSelector: `metadata.name=${targetName}`, ...(rv ? { initial: { items: [initialObj!], resourceVersion: rv } } : {}) },
          (ev) => (ev.type === "INITIAL" ? (ev.items.length === 0 ? true : undefined) : ev.type === "DELETED" ? true : undefined),
          120_000,
        ),
      )
    }

    const [stateRes, bucket, customSidecarSa] = await Promise.all([clusterStateP, bucketP, customSidecarSaP])
    if (customIdentitySidecars.length && !customSidecarSa) {
      throw fail(
        `custom sidecar ${customIdentitySidecars.map((s) => `"${s.name}"`).join(", ")} requests identityToken, which requires ServiceAccount "${config.sidecarServiceAccount}" in namespace "${ns}" (the shared node-proxy ServiceAccount is isolated in "${systemNs}"; create a dedicated ServiceAccount in "${ns}" with its own IAM trust policy to opt in)`,
      )
    }
    let clusterFetch: ClusterFetch = stateRes.ok ? stateRes.value : { fromCache: false, nodes: null, pods: null }
    let earlyExisting: KubeObject[] | null = null
    if (!clusterFetch.fromCache) {
      const existing = clusterFetch.pods !== null ? filterExistingPods(clusterFetch.pods, pod) : await get("pod", pod).then((p) => (p ? [p] : []))
      earlyExisting = existing
      assertNotInUse(existing)
    } else if (sched && first && !request.image.spec.prebuilt) {
      const fastFound = mainFindP ? await mainFindP : null
      if (!fastFound?.ok || !fastFound.value) {
        const pre = sched.planCreate(clusterKey, { podName: pod, app: config.app, arch: defaultArch, cpu: request.cpu, memoryMiB: request.memoryMiB, image: "" }, { reserveLease: false })
        if (!pre.stale) assertNotInUse(pre.existingPods)
      }
    }

    const proxyMaps: ProxyMapSet = { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
    const extractProxyMapsFromSnapshot = (nodes: ReadonlyArray<KubeObject> | null, pods: ReadonlyArray<KubeObject> | null) => {
      if (!pods) return { nodeProxyByNode: {}, snapshotProxyByNode: {}, blobCacheByNode: {} }
      const nodesByName = new Map<string, ReturnType<typeof projectNode>>()
      for (const n of nodes ?? []) {
        const proj = projectNode(n)
        const nm = String(proj.metadata?.name ?? "")
        if (nm) nodesByName.set(nm, proj)
      }
      const q = sharedProxies.proxyQuery()
      return collectProxyPodsByNode(pods.map(projectPod), nodesByName, q.app, q.opts)
    }
    if (clusterFetch.fromCache && sched?.getProxyPods) {
      const q = sharedProxies.proxyQuery()
      mergeProxyMaps(proxyMaps, sched.getProxyPods(clusterKey, q.app, q.opts))
    } else if (clusterFetch.pods !== null) {
      mergeProxyMaps(proxyMaps, extractProxyMapsFromSnapshot(clusterFetch.nodes, clusterFetch.pods))
    }
    sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)

    const mayUseSharedProxy = Object.keys(proxyMaps.nodeProxyByNode).length > 0 || Object.keys(proxyMaps.snapshotProxyByNode).length > 0 || Boolean(getDetectedSystemNamespace())
    const sharedProxyInfoP = mayUseSharedProxy ? settled(sharedProxies.loadSharedProxyInfo()) : null

    let image: string
    let arch = defaultArch
    let restore: SnapshotManifest | undefined
    let legacyDisk: string | undefined
    if (!first) {
      const ensureNfsDerived = async (baseImage: string, targetArch: string) => {
        const derived = { base: baseImage, prebuilt: baseImage, steps: [SBX_NFS_IMAGE_STEP] }
        return (images.find ? await images.find(derived, `linux/${targetArch}`) : null) ?? (await images.ensure(derived, `linux/${targetArch}`, announce))
      }
      if (!parsedSnap) throw fail(`${request.image.snapshot} is not a snapshot of the nitro provider: wake this sandbox with the provider it was made with`)
      if (parsedSnap.kind === "s3") {
        const mRes = await snapManifestP!
        if (!mRes.ok) throw mRes.error
        if (!mRes.value) throw fail(`snapshot ${parsedSnap.id} of ${request.name} is gone from s3://${bucket}`)
        image = mRes.value.image; arch = mRes.value.arch || arch; restore = mRes.value
        if (mRes.value.nfsAbi !== SBX_NFS_ABI && !imageHasCurrentNfsAbi(image)) image = await ensureNfsDerived(image, arch)
      } else {
        legacyDisk = parsedSnap.disk
        const claim = await get("pvc", legacyDisk)
        if (!claim) throw fail(`the disk of ${request.name} (${legacyDisk}) is gone from ${config.description}`)
        image = claim.metadata?.annotations?.[IMAGE] ?? ""
        if (!image) throw fail(`disk ${legacyDisk} does not say which image its sandbox runs`)
        arch = claim.metadata?.annotations?.[ARCH] ?? arch
        if (claim.metadata?.annotations?.[NFS_ABI] !== SBX_NFS_ABI && !imageHasCurrentNfsAbi(image)) image = await ensureNfsDerived(image, arch)
      }
    } else {
      ({ image, arch, restore } = await resolveImage(request.image.spec, announce, { bucket: Promise.resolve(bucket), prebuiltManifest: prebuiltManifestP, mainFind: mainFindP }))
    }

    const [secretResults, sharedProxyRes] = await Promise.all([secretFetchesP, sharedProxyInfoP ?? Promise.resolve(null)])
    const prefetchedSecrets = new Map<string, Readonly<Record<string, string>>>()
    for (const [secName, res] of secretResults) {
      if (!res.ok) throw res.error
      prefetchedSecrets.set(secName, res.value)
    }
    let sharedProxyInfo = sharedProxyRes?.ok ? sharedProxyRes.value : null
    const reconcileDedicatedProxyMaps = () => {
      if (config.app === ns || sharedProxyInfo?.proxyApp !== config.app || config.prefix === nitroPrefix(ns)) return
      const q = sharedProxies.proxyQuery()
      const strict =
        clusterFetch.fromCache && sched?.getProxyPods
          ? sched.getProxyPods(clusterKey, q.app, q.opts)
          : clusterFetch.pods !== null
            ? extractProxyMapsFromSnapshot(clusterFetch.nodes, clusterFetch.pods)
            : sched?.getProxyPods
              ? sched.getProxyPods(clusterKey, q.app, q.opts)
              : null
      if (!strict) return
      proxyMaps.nodeProxyByNode = strict.nodeProxyByNode
      proxyMaps.snapshotProxyByNode = strict.snapshotProxyByNode
      proxyMaps.blobCacheByNode = strict.blobCacheByNode
      sharedProxies.resetCachedProxyMaps()
      sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
    }
    reconcileDedicatedProxyMaps()

    const computeProxyFlags = (info: SharedProxyInfo | null) => {
      const allowSys = Boolean(info?.systemNamespace)
      const hasSnap = Object.keys(proxyMaps.snapshotProxyByNode).length > 0 || allowSys
      const hasNode = Object.keys(proxyMaps.nodeProxyByNode).length > 0 || allowSys
      return {
        useSharedSnapshotProxy: Boolean(hasSnap && (info?.snapshotAdminKey ?? info?.adminKey) && info?.snapshotSvcIp),
        useSharedNodeProxy: Boolean(hasNode && info?.adminKey && (!edgeSidecar || info.edgeSvcIp) && (!spec.egress.length || (info.egressSvcIp && info.egressCaCert && info.egressCaHash))),
        hasAgentGateway: Boolean(hasNode && info?.agentMasterKey),
      }
    }
    let flags = computeProxyFlags(sharedProxyInfo)

    const customSidecarImages =
      customSidecarFindP && arch === defaultArch
        ? await customSidecarFindP.then((found) =>
            Promise.all(customSidecars.map(async (side, i) => { const r = found[i]!; if (!r.ok) throw r.error; return r.value ?? images.ensure(side.image, `linux/${arch}`, announce) })),
          )
        : await Promise.all(customSidecars.map((side) => images.ensure(side.image, `linux/${arch}`, announce)))

    const blobCacheRes = blobCacheP ? await blobCacheP : null
    const blobCacheInfo = blobCacheRes?.ok ? blobCacheRes.value : null
    const lifetime = request.timeoutSeconds > 0 ? request.timeoutSeconds + 600 : 0
    const [builtCustomSidecarResults, sharedEgressRoutes] = await Promise.all([
      Promise.all(customSidecars.map((side, i) => sidecarObjects(pod, side, customSidecarImages[i]!, arch, lifetime))),
      spec.egress.length ? aws.resolveEgressRoutes(spec.egress) : Promise.resolve(undefined),
    ])
    const builtCustomSidecars = builtCustomSidecarResults.map((r) => r.objects)
    const builtEgressAllowlist = allowOnly
      ? egressAllowlistObjects({
          pod,
          arch,
          lifetimeSeconds: lifetime,
          allow: spec.outbound?.allow ?? [],
          routes: sharedEgressRoutes ?? {},
          sidecars: spec.sidecars,
        })
      : null
    const extraCaCerts = [
      ...builtCustomSidecarResults.flatMap((r) => (r.caCert ? [r.caCert] : [])),
      ...(builtEgressAllowlist?.caCert ? [builtEgressAllowlist.caCert] : []),
    ]

    const wantedImgHash = createHash("sha256").update(image).digest("hex").slice(0, 16)
    const baseSnapshotKey = restore ? (restore.base?.dataKey ?? restore.dataKey) : undefined
    const reportedBlobs = baseSnapshotKey ? [baseSnapshotKey] : []
    const reserveOwner = reserveKey && served() && !servedAdmin() ? labelOf(me()) : undefined
    const initialProxyQuery = sharedProxies.proxyQuery()
    const planReq: PlanCreateRequest = {
      podName: pod,
      app: config.app,
      ...(initialProxyQuery.app !== config.app ? { proxyApp: initialProxyQuery.app } : {}),
      ...(initialProxyQuery.opts.fallbackApp ? { fallbackProxyApp: initialProxyQuery.opts.fallbackApp } : {}),
      ...(initialProxyQuery.opts.systemNamespace ? { systemNamespace: initialProxyQuery.opts.systemNamespace } : {}),
      arch,
      cpu: request.cpu,
      memoryMiB: request.memoryMiB,
      image,
      ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
      ...(reserveKey ? { reserveKey } : {}),
      ...(reserveOwner ? { reserveOwner } : {}),
      ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
      runtimeClass: config.runtimeClass,
      ephemeralDisk: config.disk === "ephemeral",
      legacyDisk: Boolean(legacyDisk),
      standbyFilter: { imageHash: wantedImgHash, diskGiB: config.diskGiB, standbyCfgHash: RUNTIME_CFG_HASH, legacyStandbyCfgHash: LEGACY_STANDBY_CFG_HASH, timeoutSeconds: request.timeoutSeconds },
    }

    let existingPods: KubeObject[] = earlyExisting ?? []
    let standbyPods: KubeObject[] = []
    let holdPods: KubeObject[] = []
    let decision: ScheduleDecision | null = null

    const syncDiscoveredProxies = async () => {
      if (!sharedProxyInfo && (Object.keys(proxyMaps.nodeProxyByNode).length > 0 || Object.keys(proxyMaps.snapshotProxyByNode).length > 0 || Boolean(getDetectedSystemNamespace()))) {
        sharedProxyInfo = await sharedProxies.loadSharedProxyInfo().catch(() => null)
      }
      reconcileDedicatedProxyMaps()
      flags = computeProxyFlags(sharedProxyInfo)
    }

    if (sched) {
      const snapshotArg =
        !clusterFetch.fromCache && clusterFetch.pods !== null && (clusterFetch.fetchedAtMs === undefined || Date.now() - clusterFetch.fetchedAtMs <= 5_000)
          ? { nodes: clusterFetch.nodes ?? [], pods: clusterFetch.pods, ...(clusterFetch.fetchedAtMs !== undefined ? { fetchedAtMs: clusterFetch.fetchedAtMs } : {}), ...(clusterFetch.podsResourceVersion ? { podsResourceVersion: clusterFetch.podsResourceVersion } : {}) }
          : undefined
      let plan = sched.planCreate(clusterKey, planReq, { ...(snapshotArg ? { snapshot: snapshotArg } : {}) })
      if (plan.stale) {
        const fresh = await fetchClusterSnapshot()
        clusterFetch = { fromCache: false, ...fresh }
        if (fresh.pods !== null) {
          plan = sched.planCreate(clusterKey, planReq, { snapshot: { nodes: fresh.nodes ?? [], pods: fresh.pods, fetchedAtMs: fresh.fetchedAtMs, ...(fresh.podsResourceVersion ? { podsResourceVersion: fresh.podsResourceVersion } : {}) } })
        }
      }
      if (!plan.stale) {
        existingPods = [...plan.existingPods]
        standbyPods = !legacyDisk ? [...plan.standbyPods] : []
        holdPods = [...plan.holdPods]
        mergeProxyMaps(proxyMaps, plan)
        sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
        await syncDiscoveredProxies()
        decision = plan
        try { assertNotInUse(existingPods) } catch (err) { releaseDecisionLeases(plan); throw err }
      }
    }

    if (!decision) {
      if (clusterFetch.fromCache || (clusterFetch.fetchedAtMs !== undefined && Date.now() - clusterFetch.fetchedAtMs > 5_000)) {
        const fresh = await fetchClusterSnapshot()
        clusterFetch = { fromCache: false, ...fresh }
        if (fresh.pods !== null) {
          mergeProxyMaps(proxyMaps, extractProxyMapsFromSnapshot(fresh.nodes, fresh.pods))
          sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
        }
      }
      await syncDiscoveredProxies()
      if (clusterFetch.pods !== null) {
        existingPods = earlyExisting ?? filterExistingPods(clusterFetch.pods, pod)
        assertNotInUse(existingPods)
        standbyPods = !legacyDisk && config.disk === "ephemeral" ? filterStandbyPods(clusterFetch.pods, config.app, reserveKey) : []
        holdPods = filterHoldPods(clusterFetch.pods, config.app, reserveKey)
      } else {
        existingPods = earlyExisting ?? (await get("pod", pod).then((p) => (p ? [p] : [])))
        assertNotInUse(existingPods)
        const [sRes, hRes] = await Promise.all([
          config.disk === "ephemeral" && !legacyDisk ? settled(listPods(`sbxctl.dev/app=${config.app},${ROLE}=standby${reserveKey ? `,${RESERVATION_KEY}=${reserveKey}` : ""}`)) : null,
          reserveKey ? settled(listPods(`sbxctl.dev/app=${config.app},${ROLE}=reservation,${RESERVATION_KEY}=${reserveKey}`)) : null,
        ])
        standbyPods = sRes?.ok ? sRes.value : []
        holdPods = hRes?.ok ? hRes.value : []
      }
    }

    if (!flags.useSharedSnapshotProxy || !flags.hasAgentGateway || !sharedProxyInfo?.agentMasterKey) {
      releaseDecisionLeases(decision)
      throw fail(`shared Nitro proxies (snapshot-proxy / node-proxy / agent-master) are not installed or ready on ${config.description}: deploy/update infra/nitro in sbxctl's repository and run \`sbx doctor\``)
    }
    if ((edgeSidecar || (!allowOnly && spec.egress.length > 0)) && !flags.useSharedNodeProxy) {
      releaseDecisionLeases(decision)
      throw fail(`shared node-proxy (edge/egress) is required for ${edgeSidecar ? "edge" : "egress"} on ${config.description}: deploy/update infra/nitro in sbxctl's repository and run \`sbx doctor\``)
    }

    const useSharedNode = flags.useSharedNodeProxy && Boolean(edgeSidecar || (!allowOnly && spec.egress.length > 0))
    const nowMs = Date.now()
    const newestFirst = (items: ReadonlyArray<KubeObject>) =>
      [...items].sort((a, b) => Date.parse(String(b.metadata?.creationTimestamp ?? "")) - Date.parse(String(a.metadata?.creationTimestamp ?? "")))
    const toCandidate = (item: KubeObject) => ({
      name: String(item.metadata?.name ?? ""),
      ...(item.spec?.nodeName ? { nodeName: String(item.spec.nodeName) } : {}),
      createdAtMs: Date.parse(String(item.metadata?.creationTimestamp ?? "")) || 0,
    })
    const readyStandby = allowOnly ? [] : newestFirst(standbyPods.filter((item) => isReadyStandbyMatch(item, planReq, nowMs)))
    const readyHolds = allowOnly ? [] : newestFirst(holdPods.filter((item) => isReadyHoldMatch(item, planReq, nowMs)))
    const scheduleReq: ScheduleRequest = {
      podName: pod,
      app: config.app,
      arch,
      cpuMilli: Math.round(request.cpu * 1000),
      memoryMiB: request.memoryMiB,
      image,
      ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
      ...(reserveKey ? { reserveKey } : {}),
      ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
      runtimeClass: config.runtimeClass,
      standbyCandidates: readyStandby.map(toCandidate),
      ...(readyHolds.length ? { holdCandidates: readyHolds.map(toCandidate) } : {}),
    }

    if (!decision && clusterFetch.pods !== null) {
      const nodes = clusterFetch.nodes ?? []
      const ranked = nodes.length ? rankNodes(nodes, clusterFetch.pods, scheduleReq) : []
      const orderedStandby = scheduleReq.standbyCandidates?.length ? rankStandbyCandidates(scheduleReq.standbyCandidates, clusterFetch.pods, scheduleReq) : []
      const orderedHolds = scheduleReq.holdCandidates?.length && nodes.length ? rankHoldCandidates(scheduleReq.holdCandidates, nodes, clusterFetch.pods, scheduleReq) : []
      decision = {
        stale: false,
        preferredNodes: ranked.map(({ nodeName, weight, tier }) => ({ nodeName, weight, tier })),
        ...(ranked[0]?.nodeName ? { topNode: ranked[0].nodeName } : {}),
        standbyOrder: orderedStandby.map((s) => s.name),
        ...(orderedHolds.length ? { holdOrder: orderedHolds.map((h) => h.name) } : {}),
        ...(ranked[0]?.evictStandbyPods?.length ? { evictStandbyPods: ranked[0].evictStandbyPods } : {}),
      }
    }
    const standbyOrderIndex = new Map((decision?.standbyOrder ?? []).map((name, i) => [name, i]))
    const holdOrderIndex = new Map((decision?.holdOrder ?? []).map((name, i) => [name, i]))

    const directRestoreByNode = new Map<string, Promise<string>>()
    const buildDirectRestoreForNode = (targetNodeName?: string, expiresSeconds = 300): Promise<string> => {
      if (!restore) return Promise.resolve("")
      const cacheKey = `${targetNodeName ?? ""}:${expiresSeconds}`
      let p = directRestoreByNode.get(cacheKey)
      if (!p) {
        p = buildDirectRestoreJson(bucket, restore, blobCacheInfo, [], {
          ...(targetNodeName ? { targetNode: targetNodeName } : {}),
          expiresSeconds,
          resolvePeerUrl: (key) =>
            resolvePeerBlobUrl({
              blobCacheInfo,
              key,
              ...(targetNodeName ? { targetNodeName } : {}),
              expiresSeconds,
              clusterFetchNodes: clusterFetch.nodes,
              clusterFetchPods: clusterFetch.pods,
              blobCacheByNode: proxyMaps.blobCacheByNode,
            }),
        })
        directRestoreByNode.set(cacheKey, p)
      }
      return p
    }

    const boot = randomBytes(4).toString("hex")
    const activeStandbyLeaseRef: { current?: string } = { current: decision?.leasedStandby }
    const releaseActiveStandbyLease = (candName?: string) => {
      const target = candName ?? activeStandbyLeaseRef.current
      if (!target || !sched) return
      if (target === activeStandbyLeaseRef.current) activeStandbyLeaseRef.current = undefined
      sched.releaseStandbyLease(clusterKey, target, pod)
    }
    const activeEvictLeases = new Set<string>(decision?.evictStandbyPods ?? [])
    const releaseEvictLease = (candName: string) => {
      if (activeEvictLeases.delete(candName) && sched) sched.releaseStandbyLease(clusterKey, candName, pod)
    }
    const releaseAllEvictLeases = () => {
      if (!activeEvictLeases.size) return
      const victims = [...activeEvictLeases]
      activeEvictLeases.clear()
      if (sched) for (const candName of victims) sched.releaseStandbyLease(clusterKey, candName, pod)
    }

    const resolveDatasetMountsJson = async (s3Mounts: ReadonlyArray<S3MountSpec> | undefined, lifetimeSeconds: number): Promise<string> => {
      if (!s3Mounts?.length) return ""
      if (!aws.hasS3Object || !aws.presignS3Get) {
        throw fail("nitro .rafs dataset mounts require S3 HeadObject and presign support on this cluster")
      }
      if (!blobCacheInfo && allowOnly) {
        throw fail(
          "nitro .rafs dataset mounts with --block-network require the cluster blob-cache service (none found); omit --block-network or configure blob-cache",
        )
      }
      const entries: Array<{ part: string; mount: string; target: string; cache_dir: string; url: string; fallback_url?: string }> = []
      const urlTtl = Math.max(3600, lifetimeSeconds)
      for (let i = 0; i < s3Mounts.length; i++) {
        const m = s3Mounts[i]!
        if (!m.readOnly) {
          throw fail(`nitro .rafs dataset mounts are read-only (got readOnly=false for s3://${m.bucket}/${m.key ?? m.prefix ?? ""})`)
        }
        const rafsKey = await resolveNitroRafsKey(m, aws.hasS3Object)
        if (!rafsKey) {
          const targetUri = `s3://${m.bucket}${m.prefix ? `/${m.prefix}` : ""}`
          throw fail(
            `nitro S3 mounts require a .rafs image (none found for ${targetUri}): push one with \`sbx dataset push LOCAL_DIR ${targetUri} --format rafs\` or use --provider modal`,
          )
        }
        const s3Url = await aws.presignS3Get(m.bucket, rafsKey, urlTtl)
        if (!s3Url) {
          throw fail(`could not presign s3://${m.bucket}/${rafsKey} for nitro .rafs mount; ensure direct AWS HTTP credentials are available`)
        }
        let mountUrl = s3Url
        let fallbackUrl: string | undefined
        if (blobCacheInfo) {
          const cacheKey = `datasets/${m.bucket}/${rafsKey.replace(/^\/+/, "")}`
          const getUrl = signBlobCacheUrl(blobCacheInfo, "GET", cacheKey, urlTtl)
          const warmUrl = signBlobCacheUrl(blobCacheInfo, "WARM", cacheKey, urlTtl, s3Url)
          const warmParsed = new URL(warmUrl)
          const originExp = warmParsed.searchParams.get("exp") ?? ""
          const originSig = warmParsed.searchParams.get("sig") ?? ""
          mountUrl = `${getUrl}&origin=${encodeURIComponent(s3Url)}&origin_exp=${originExp}&origin_sig=${originSig}`
          if (!allowOnly) fallbackUrl = s3Url
          void fetch(warmUrl, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ url: s3Url }),
          }).catch(() => {})
        }
        entries.push({
          part: `ds${i}`,
          mount: `/run/sbx-lazy/ds${i}`,
          target: m.mountPath,
          cache_dir: `/tmp/sbx-ds-cache/ds${i}`,
          url: mountUrl,
          ...(fallbackUrl ? { fallback_url: fallbackUrl } : {}),
        })
      }
      return JSON.stringify(entries)
    }
    const datasetMountsJson = await resolveDatasetMountsJson(spec.s3Mounts, lifetime)

    const placeholderAkid = flags.useSharedNodeProxy && edgeSidecar ? randomPlaceholderAkid() : undefined
    const effectiveEnv: Record<string, string> = placeholderAkid
      ? { ...spec.env, ...(spec.env.AWS_ACCESS_KEY_ID ? { AWS_ACCESS_KEY_ID: placeholderAkid } : {}) }
      : { ...spec.env }
    const restoreParts = buildRestoreParts(restore)

    const registerPodSessions = (opts: { readonly podName: string; readonly podUid: string; readonly podIp: string; readonly nodeName: string; readonly snapToken: string; readonly exitId: string; readonly registerSnapshot: boolean; readonly registerNode: boolean }) =>
      sharedProxies.registerSharedSessionsForPod({
        ...opts,
        boot,
        sandboxKey: pod,
        sandboxName: request.name,
        image,
        arch,
        bucket,
        lifetimeSeconds: lifetime,
        nfsAbi: SBX_NFS_ABI,
        ...(restore ? { restore } : {}),
        ...(edgeSidecar ? { edgeSidecar } : {}),
        ...(placeholderAkid ? { placeholderAkid } : {}),
        ...(!allowOnly && sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
        nodeProxyByNode: proxyMaps.nodeProxyByNode,
        snapshotProxyByNode: proxyMaps.snapshotProxyByNode,
        prefetchedSecrets,
      })

    let claimedHoldPod: string | null = null
    let claimedHoldDeleted = false
    let cleanupRunningRef: Running | undefined
    try {
      const createPod = async (podObj: KubeObject, throwNameInUse = false): Promise<KubeObject> => {
        const targetName = String(podObj.metadata?.name ?? "")
        try { return await k8s.createOrApply(podObj) } catch (cause) {
          if (cause instanceof KubeStatusError && cause.status === 409) {
            const existing = await k8s.get("pod", targetName)
            if (existing?.metadata?.deletionTimestamp && (await waitPodDeleted(targetName, existing))) {
              try { return await k8s.createOrApply(podObj) } catch (rc) {
                if (rc instanceof KubeStatusError && rc.status === 409 && throwNameInUse) throw new NameInUse({ name: request.name })
                throw rc
              }
            }
            if (throwNameInUse) throw new NameInUse({ name: request.name })
          }
          throw cause
        }
      }

      const applyCustomCompanions = (next: ReadonlyArray<KubeObject>) => {
        const companionServices = next.filter((o) => o.kind === "Service")
        const companionSecrets = next.filter((o) => o.kind === "Secret")
        const companionPods = next.filter((o) => o.kind === "Pod")
        const secretPromises = new Map<string, Promise<KubeObject>>()
        for (const sec of companionSecrets) secretPromises.set(String(sec.metadata?.name ?? ""), k8s.createOrApply(sec))
        const chainedPodPs = companionPods.map((p) => {
          const cp = (secretPromises.get(String(p.metadata?.name ?? "")) ?? Promise.resolve()).then(() => createPod(p))
          cp.catch(() => undefined)
          return cp
        })
        return { companionServices, companionPodNames: companionPods.map((o) => String(o.metadata.name)), secretPromises, chainedPodPs }
      }

      const masterKey = sharedProxyInfo.agentMasterKey!
      const hasCustomCompanions = customSidecars.length > 0 || allowOnly
      // Only wait on pre-existing Terminating/stopped pods before standby claim when this request
      // creates deterministic companion resources on the same sandbox key (which would 409). For
      // normal shared-proxy claims, warm standby picks a fresh `warm-*` pod with no name collision.
      if (existingPods.length > 0) {
        const terminating = existingPods.filter((p) => Boolean(p.metadata?.deletionTimestamp))
        const nonTerminating = existingPods.filter((p) => !p.metadata?.deletionTimestamp)
        if (hasCustomCompanions) {
          if (terminating.length > 0) {
            for (const p of terminating) {
              const name = String(p.metadata?.name ?? "")
              if (name && !(await waitPodDeleted(name, p))) throw new NameInUse({ name: request.name })
            }
          }
          if (nonTerminating.length > 0) {
            await stop(pod, { wait: true })
            for (const p of nonTerminating) {
              const name = String(p.metadata?.name ?? "")
              if (name && p.metadata?.labels?.[SANDBOX] !== pod) {
                await k8s.deleteOne("pod", name, { ignoreNotFound: true, wait: true, timeoutMs: 180_000 })
              }
            }
          }
        } else if (nonTerminating.length > 0) {
          await stop(pod, { wait: false })
          for (const p of nonTerminating) {
            const name = String(p.metadata?.name ?? "")
            if (name && p.metadata?.labels?.[SANDBOX] !== pod) {
              await k8s.deleteOne("pod", name, { ignoreNotFound: true, wait: false })
            }
          }
        }
      }

      const tryClaimStaged = async (prepared: NitroPreparedPod): Promise<Running | null> => {
        const liveObj = (sched?.getPod?.(clusterKey, prepared.podName)) ?? (await get("pod", prepared.podName).catch(() => null))
        if (!liveObj || liveObj.metadata?.deletionTimestamp || liveObj.status?.phase !== "Running" || !liveObj.status?.podIP) {
          await prepared.release().catch(() => undefined)
          return null
        }

        const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null
        const directRestoreP = buildDirectRestoreForNode(prepared.nodeName)
        const patchAnnotations: Record<string, string> = {
          ...(first ? { [BOOTED]: boot } : {}),
          ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
          ...(prepared.certSha256 ? { [AGENT_CERT_SHA256_ANN]: prepared.certSha256 } : {}),
          [SHARED_PROXY_ANN]: "1",
        }
        let patchedPod: KubeObject
        try {
          patchedPod = await k8s.patchJson("pod", prepared.podName, [
            ...buildClaimPatchOps({ fromRole: "staging", toRole: "sandbox", pod, boot, annotations: patchAnnotations }),
            ...(liveObj.metadata?.labels?.[STAGING_FOR] !== undefined
              ? [{ op: "remove" as const, path: `/metadata/labels/${escapeJsonPointer(STAGING_FOR)}` }]
              : []),
          ])
        } catch (cause) {
          await prepared.release().catch(() => undefined)
          if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) {
            sched?.removePod(clusterKey, prepared.podName)
            return null
          }
          throw cause
        }
        if (patchedPod.metadata?.deletionTimestamp) {
          await k8s.deleteOne("pod", prepared.podName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
          sched?.removePod(clusterKey, prepared.podName)
          return null
        }

        prepared.consumed = true
        sched?.upsertPod(clusterKey, patchedPod)

        const stagedIp = String(patchedPod.status?.podIP ?? prepared.podIp)
        const stagedUid = String(patchedPod.metadata?.uid ?? prepared.podUid)
        const baseMeta: PodRuntimeMeta = {
          podName: prepared.podName,
          boot,
          sandboxKey: pod,
          nodeName: prepared.nodeName,
          podIp: stagedIp,
          ...(stagedUid ? { podUid: stagedUid } : {}),
          agentNonce: prepared.agentNonce,
          ...(prepared.certSha256 ? { certSha256: prepared.certSha256 } : {}),
          image,
          arch,
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
          nfsAbi: SBX_NFS_ABI,
          sharedProxy: true,
          hasCustomSidecars: false,
        }
        cleanupRunningRef = metaToRunning(baseMeta)

        const snapToken = randomBytes(32).toString("hex")
        const exitId = request.noSnapshot ? "" : `${prepared.podName}-${boot}-exit`
        const [stagedDirectRestoreJson, registeredProxies, bundleRes] = await Promise.all([
          directRestoreP,
          registerPodSessions({
            podName: prepared.podName,
            podUid: stagedUid,
            podIp: stagedIp,
            nodeName: prepared.nodeName,
            snapToken,
            exitId,
            registerSnapshot: true,
            registerNode: useSharedNode,
          }),
          bundleB64P ?? Promise.resolve(null),
        ])
        if (bundleRes && !bundleRes.ok) throw bundleRes.error
        const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
        const claimPayloadObj = assembleClaimPayload({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo,
          ...(!allowOnly && sharedEgressRoutes ? { sharedEgressRoutes } : {}),
          ...(extraCaCerts.length ? { extraCaCerts } : {}),
          useSharedNode,
          useSharedSnap: flags.useSharedSnapshotProxy,
          diskMode: config.disk === "ebs" ? "ebs" : "ephemeral",
          diskGib: config.diskGiB,
          exitId,
          restoreCompression: restore?.compression ?? "",
          restoreJson: restoreParts.restoreJson,
          restoreMetaJson: restoreParts.restoreMetaJson,
          timeoutSeconds: request.timeoutSeconds,
          token: snapToken,
          directRestoreJson: stagedDirectRestoreJson,
          ...(datasetMountsJson ? { datasetMountsJson } : {}),
          ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
          ...(bundleB64 ? { bundleB64 } : {}),
          env: effectiveEnv,
          command: request.command,
        })
        const { podToken } = derivePodAgentToken(masterKey, ns, prepared.podName, prepared.agentNonce)
        const existingClusterGateway = sharedProxies.pickReadyNodeProxy(prepared.nodeName)
        const nodeProxyOnNode =
          registeredProxies?.nodeProxy ??
          (await sharedProxies.lookupProxyForNode("node-proxy", prepared.nodeName, proxyMaps.nodeProxyByNode, existingClusterGateway ? 2_000 : 60_000))
        const fallbackProxy = nodeProxyOnNode ?? existingClusterGateway ?? sharedProxies.pickReadyNodeProxy(prepared.nodeName)
        const nodeInternalIp = nodeProxyOnNode
          ? (nodeProxyOnNode.nodeInternalIp ?? (await sharedProxies.resolveNodeInternalIp(prepared.nodeName)))
          : fallbackProxy?.nodeInternalIp
        const gatewayNs = nodeProxyOnNode?.namespace ?? fallbackProxy?.namespace ?? sharedProxyInfo?.systemNamespace ?? undefined
        const stagedTarget: AgentTarget = {
          clusterKey,
          podIp: stagedIp,
          podToken,
          ...((nodeProxyOnNode?.podIp ?? fallbackProxy?.podIp) ? { gatewayPodIp: (nodeProxyOnNode?.podIp ?? fallbackProxy?.podIp)! } : {}),
          ...(nodeInternalIp ? { nodeInternalIp } : {}),
          ...((nodeProxyOnNode?.podName ?? fallbackProxy?.podName) ? { gatewayPodName: (nodeProxyOnNode?.podName ?? fallbackProxy?.podName)! } : {}),
          ...(gatewayNs ? { gatewayNamespace: gatewayNs } : {}),
          ...(prepared.certSha256 ? { certSha256: prepared.certSha256 } : {}),
        }

        const claimAc = new AbortController()
        let bootStreamCtrl: BootStream | undefined = createBootStream(() => claimAc.abort())
        const client = sharedProxies.getAgentClient(masterKey)
        let claimedViaAgent = false
        let claimedCertSha256 = prepared.certSha256
        const payloadToSend = prepared.reserveToken ? { ...claimPayloadObj, reserveToken: prepared.reserveToken } : claimPayloadObj
        const retryBackoffs = [50, 100, 150, 200, 300, 500]
        try {
          for (let attempt = 0; attempt < 12; attempt++) {
            try {
              const res = await client.claimStream(stagedTarget, payloadToSend, (line) => (bootStreamCtrl as ReturnType<typeof createBootStream>).pushLine(line), claimAc.signal)
              if (res.status !== 200) throw fail(`staged sandbox ${prepared.podName} returned unexpected 409 on claim`)
              claimedViaAgent = true
              if (res.certSha256) claimedCertSha256 = res.certSha256
              if (bundleB64) {
                void res.done.then(
                  () => (bootStreamCtrl as ReturnType<typeof createBootStream>).finish({ ok: true }),
                  (err) => (bootStreamCtrl as ReturnType<typeof createBootStream>).finish({ ok: false, error: shortMessage(err) }),
                )
              } else {
                await res.done
              }
              break
            } catch (cause) {
              if (cause instanceof AgentUnavailableError && /HTTP (502|503)\b/.test(cause.message) && attempt < 11) {
                await transport.sleep(retryBackoffs[Math.min(attempt, retryBackoffs.length - 1)]!)
                continue
              }
              if (cause instanceof AgentUnavailableError && (/\b504\b/.test(cause.message) || cause.cause === 504)) {
                throw fail(`staged sandbox ${prepared.podName} claim timed out (HTTP 504): ${shortMessage(cause)}`)
              }
              if (cause instanceof AgentUnavailableError) {
                if (prepared.reserveToken && typeof client.abortClaim === "function") await client.abortClaim(stagedTarget).catch(() => undefined)
                break
              }
              throw cause
            }
          }
          if (!claimedViaAgent) {
            bootStreamCtrl = await deliverWsClaim({
              podName: prepared.podName,
              launchPath: prepared.launchPath,
              claimPayloadObj,
              hasBundle: Boolean(bundleB64),
              maxRetries: 5,
              label: "claiming staged sandbox",
              companionPs: [],
              runPodExec,
            })
          }
        } catch (cause) {
          sched?.removePod(clusterKey, prepared.podName)
          throw cause
        }

        releaseDecisionLeases(decision)
        sched?.report(clusterKey, { podName: pod, nodeName: prepared.nodeName, image, ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}), pod: patchedPod })
        if (claimedCertSha256 && claimedCertSha256 !== prepared.certSha256) {
          void k8s.patchAnnotations("pod", prepared.podName, { [AGENT_CERT_SHA256_ANN]: claimedCertSha256 }).catch(() => undefined)
        }
        const storedMeta: PodRuntimeMeta = claimedCertSha256 ? { ...baseMeta, certSha256: claimedCertSha256 } : baseMeta
        sharedProxies.podRuntimeMeta.set(prepared.podName, storedMeta)
        return {
          ...metaToRunning(storedMeta, { bundleDelivered: Boolean(bundleB64) }),
          ...(bundleB64 && bootStreamCtrl ? { bootStream: bootStreamCtrl } : {}),
        }
      }

      const rawPrepared = request.prepared?.token as Partial<NitroPreparedPod> | undefined
      const matchingPrepared =
        rawPrepared &&
        rawPrepared.kind === NITRO_PREPARED_TAG &&
        !rawPrepared.consumed &&
        !rawPrepared.released &&
        rawPrepared.sandboxKey === pod &&
        rawPrepared.cpu === request.cpu &&
        rawPrepared.memoryMiB === request.memoryMiB &&
        rawPrepared.image === image &&
        rawPrepared.arch === arch &&
        !hasCustomCompanions
          ? (rawPrepared as NitroPreparedPod)
          : null
      if (!matchingPrepared && rawPrepared?.kind === NITRO_PREPARED_TAG && !rawPrepared.consumed && !rawPrepared.released) {
        await rawPrepared.release?.().catch(() => undefined)
      }
      if (matchingPrepared) {
        const stagedRunning = await tryClaimStaged(matchingPrepared)
        if (stagedRunning) return stagedRunning
      }

      let claimedHoldNode: string | undefined
      const claimOutcome = await claimStandbyOrHold({
        sandbox: {
          config, ns, clusterKey, request, pod, boot, first, image, arch,
          ...(legacyDisk ? { legacyDisk } : {}), ...(reserveKey ? { reserveKey } : {}),
          ...(restore ? { restore } : {}), ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
          reportedBlobs, lifetime, effectiveEnv, ...(placeholderAkid ? { placeholderAkid } : {}),
          ...(edgeSidecar ? { edgeSidecar } : {}), customSidecars, builtCustomSidecars,
          ...(extraCaCerts.length ? { extraCaCerts } : {}),
          ...(!allowOnly && sharedEgressRoutes ? { sharedEgressRoutes } : {}), prefetchedSecrets, restoreParts,
        },
        proxy: { sharedProxyInfo, useSharedSnapshotProxy: flags.useSharedSnapshotProxy, useSharedNodeProxy: useSharedNode, hasAgentGateway: flags.hasAgentGateway, proxyMaps },
        plan: { standbyPods: allowOnly ? [] : standbyPods, holdPods: allowOnly ? [] : holdPods, planReq, standbyOrderIndex, holdOrderIndex, ...(decision?.topNode ? { targetNode: decision.topNode } : {}), activeStandbyLeaseRef },
        deps: {
          k8s, sched, sharedProxies, pendingClaimPatches, listPods, buildDirectRestoreForNode, applyCustomCompanions,
          fence, withPreferNode, registerPodSessions, runPodExec, releaseActiveStandbyLease, releaseAllEvictLeases,
          setCleanupRunningRef: (r) => { cleanupRunningRef = r }, announce,
        },
      })
      if (claimOutcome.kind === "running") return claimOutcome.running
      if (claimOutcome.kind === "hold") { claimedHoldPod = claimOutcome.claimedHoldPod; claimedHoldNode = claimOutcome.claimedHoldNode }

      let finalDecision = decision
      if (claimedHoldPod) releaseAllEvictLeases()
      if (!claimedHoldPod && !reserveKey && (scheduleReq.standbyCandidates?.length ?? 0) > 0 && sched) {
        releaseAllEvictLeases()
        const { standbyCandidates: _omitStandby, ...coldScheduleReq } = scheduleReq
        const refreshed = sched.schedule(clusterKey, coldScheduleReq, { reserveLease: true })
        if (refreshed.stale) {
          const freshData = await listClusterNodesAndPods()
          if (freshData) finalDecision = sched.schedule(clusterKey, coldScheduleReq, { snapshot: freshData, reserveLease: true })
        } else finalDecision = refreshed
        for (const candName of finalDecision?.evictStandbyPods ?? []) activeEvictLeases.add(candName)
      }

      const targetNode = claimedHoldNode ?? finalDecision?.topNode

      if (!claimedHoldPod && !reserveKey && targetNode && finalDecision?.topNode === targetNode && finalDecision.evictStandbyPods?.length) {
        const patchRolePath = `/metadata/labels/${escapeJsonPointer(ROLE)}`
        await Promise.all(
          finalDecision.evictStandbyPods.map(async (candName) => {
            try {
              await k8s.patchJson("pod", candName, [{ op: "test", path: patchRolePath, value: "standby" }, { op: "replace", path: patchRolePath, value: "evicted" }])
            } catch (cause) {
              if (cause instanceof KubeStatusError && cause.status === 404) sched?.removePod(clusterKey, candName)
              releaseEvictLease(candName)
              return
            }
            try {
              await k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: true, timeoutMs: 15_000 })
              activeEvictLeases.delete(candName)
              sched?.removePod(clusterKey, candName)
            } catch {
              void k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
              releaseEvictLease(candName)
            }
          }),
        )
      }

      // Cold-pod path: wait for any colliding existing pod on the deterministic `pod` name.
      if (!hasCustomCompanions) {
        const sameNamePod = existingPods.find((p) => p.metadata?.name === pod)
        if (sameNamePod) {
          if (sameNamePod.metadata?.deletionTimestamp) {
            if (!(await waitPodDeleted(pod, sameNamePod))) throw new NameInUse({ name: request.name })
          } else {
            await stop(pod, { wait: true })
          }
        }
      }

      const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null
      await ensureRuntimeConfigMap()

      const diskMode: "ephemeral" | "ebs" = legacyDisk || config.disk === "ebs" ? "ebs" : "ephemeral"
      const localityAffinity = buildLocalityNodeAffinity(finalDecision?.preferredNodes ?? [])
      const agentNonce = randomBytes(16).toString("hex")
      const { podToken, podTokenHash } = derivePodAgentToken(masterKey, ns, pod, agentNonce)
      const customObjs = [...builtCustomSidecars.flat(), ...(builtEgressAllowlist?.objects ?? [])].map((o) => withPreferNode(o, targetNode))
      const { companionServices, companionPodNames, secretPromises, chainedPodPs } = applyCustomCompanions(customObjs)
      const hasCustomSidecars = companionPodNames.length > 0

      const coldPod = coldAgentPodSpec({
        podName: pod, boot, image, arch, cpu: request.cpu, memoryMiB: request.memoryMiB, lifetimeSeconds: request.timeoutSeconds, diskMode,
        ...(legacyDisk ? { legacyDisk } : {}), ...(reserveKey ? { reserveKey } : {}), ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(request.ephemeral ? { ephemeral: true, expires: new Date(Date.now() + request.timeoutSeconds * 1000).toISOString() } : {}),
        agentNonce, podTokenHash, snapshotSvcIp: sharedProxyInfo.snapshotSvcIp, hasCustomSidecars, ...(allowOnly ? { egressOnly: true } : {}), ...(claimedHoldNode ? { claimedHoldNode } : {}), ...(localityAffinity ? { localityAffinity } : {}),
      })

      const holdNodeHasHeadroom = Boolean(claimedHoldNode && finalDecision?.preferredNodes.some((n) => n.nodeName === claimedHoldNode))
      const releaseHoldP = claimedHoldPod && !claimedHoldDeleted
        ? k8s.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: !holdNodeHasHeadroom, timeoutMs: 30_000 }).then(() => { claimedHoldDeleted = true })
        : null

      const [podRes, createdServices] = await Promise.all([
        settled(holdNodeHasHeadroom || !releaseHoldP ? createPod(coldPod, true) : releaseHoldP.then(() => createPod(coldPod, true))),
        Promise.all(companionServices.map((svc) => k8s.createOrApply(svc))),
        customObjs.some((o) => o.kind === "Pod") ? k8s.createOrApply(fence(pod, allowOnly)) : Promise.resolve(null),
        allowOnly
          ? k8s.createOrApply(
              egressOnlyPolicy(
                pod,
                spec.outbound?.allow ?? [],
                blobCacheInfo ? { blobCacheNamespace: sharedProxyInfo.systemNamespace ?? systemNs } : undefined,
              ),
            )
          : Promise.resolve(null),
        Promise.all([...secretPromises.values()]),
        ...(holdNodeHasHeadroom && releaseHoldP ? [releaseHoldP] : []),
      ])
      if (!podRes.ok) throw podRes.error
      const createdPod = podRes.value
      sched?.upsertPod(clusterKey, createdPod)
      const initialPod = createdPod.metadata?.resourceVersion ? { items: [createdPod], resourceVersion: String(createdPod.metadata.resourceVersion) } : undefined

      const startedPod = await waitRunning(pod, `sandbox ${request.name}`, 300_000, initialPod)
      const scheduledNode = startedPod?.spec?.nodeName ? String(startedPod.spec.nodeName) : (targetNode ?? "")
      const podIp = String(startedPod?.status?.podIP ?? "")
      const podUid = String(startedPod?.metadata?.uid ?? createdPod.metadata?.uid ?? "")
      if (!scheduledNode || !podIp) throw fail(`sandbox ${request.name} started without nodeName/podIP`)

      const baseMeta: PodRuntimeMeta = {
        podName: pod, boot, sandboxKey: pod, nodeName: scheduledNode, podIp, ...(podUid ? { podUid } : {}), agentNonce, image, arch,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}), nfsAbi: SBX_NFS_ABI, sharedProxy: true, hasCustomSidecars,
      }
      cleanupRunningRef = metaToRunning(baseMeta, { companions: companionPodNames, ...(legacyDisk ? { legacyDisk } : {}) })

      const snapToken = randomBytes(32).toString("hex")
      const exitId = request.noSnapshot ? "" : `${pod}-${boot}-exit`
      const [coldDirectRestoreJson, registeredProxies, bundleRes] = await Promise.all([
        buildDirectRestoreForNode(scheduledNode),
        registerPodSessions({ podName: pod, podUid, podIp, nodeName: scheduledNode, snapToken, exitId, registerSnapshot: true, registerNode: useSharedNode }),
        bundleB64P ?? Promise.resolve(null),
      ])
      if (bundleRes && !bundleRes.ok) throw bundleRes.error
      const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
      const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
      const perPodEgressIp = allowOnly ? serviceIps.get(`${pod}-egress`) : undefined
      const perPodEgressDomains = allowOnly && sharedEgressRoutes ? Object.keys(sharedEgressRoutes) : undefined
      const claimEnv: Record<string, string> = { ...effectiveEnv }
      if (perPodEgressIp) {
        const proxyUrl = `http://${perPodEgressIp}:3128`
        const noProxyList = [
          ...(effectiveEnv.NO_PROXY ? effectiveEnv.NO_PROXY.split(",").map((s) => s.trim()).filter(Boolean) : []),
          "localhost",
          "127.0.0.1",
          "::1",
          ".cluster.local",
          ".svc",
          sharedProxyInfo.snapshotSvcIp ?? "",
          ...(edgeSidecar && sharedProxyInfo.edgeSvcIp ? [sharedProxyInfo.edgeSvcIp] : []),
          // The names the edge intercepts are reached at the edge, never through this proxy: it
          // would tunnel them to the real service, past the edge and what it adds (a token from an
          // exchange, AWS signatures). Clients match NO_PROXY by name, not by the address it resolves to.
          ...(edgeSidecar ? edgeNoProxy(edgeSidecar.env?.SBX_INTERCEPT) : []),
          perPodEgressIp,
          ...customSidecars.flatMap((side) => {
            const ip = serviceIps.get(`${pod}-${k8sName(side.name)}`)
            return [side.name, ...(ip ? [ip] : []), ...(side.domains ?? [])]
          }),
          ...(perPodEgressDomains ?? []),
        ]
        const noProxyStr = [...new Set(noProxyList.filter(Boolean))].join(",")
        Object.assign(claimEnv, {
          HTTP_PROXY: proxyUrl,
          HTTPS_PROXY: proxyUrl,
          ALL_PROXY: proxyUrl,
          NO_PROXY: noProxyStr,
          http_proxy: proxyUrl,
          https_proxy: proxyUrl,
          all_proxy: proxyUrl,
          no_proxy: noProxyStr,
        })
      }
      const claimPayloadObj = assembleClaimPayload({
        pod, sidecars: spec.sidecars, sharedProxyInfo,
        ...(!allowOnly && sharedEgressRoutes ? { sharedEgressRoutes } : {}),
        ...(perPodEgressIp ? { perPodEgressIp } : {}),
        ...(perPodEgressDomains?.length ? { perPodEgressDomains } : {}),
        ...(extraCaCerts.length ? { extraCaCerts } : {}),
        useSharedNode, useSharedSnap: flags.useSharedSnapshotProxy, serviceIps,
        diskMode, diskGib: config.diskGiB, exitId, restoreCompression: restore?.compression ?? "",
        restoreJson: restoreParts.restoreJson, restoreMetaJson: restoreParts.restoreMetaJson, timeoutSeconds: request.timeoutSeconds,
        token: snapToken, directRestoreJson: coldDirectRestoreJson,
        ...(datasetMountsJson ? { datasetMountsJson } : {}),
        ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}), ...(bundleB64 ? { bundleB64 } : {}),
        env: claimEnv, command: request.command,
      })

      const existingClusterGateway = sharedProxies.pickReadyNodeProxy(scheduledNode)
      const nodeProxyOnNode = registeredProxies?.nodeProxy ?? (await sharedProxies.lookupProxyForNode("node-proxy", scheduledNode, proxyMaps.nodeProxyByNode, existingClusterGateway ? 2_000 : 60_000))
      const fallbackProxy = nodeProxyOnNode ?? existingClusterGateway ?? sharedProxies.pickReadyNodeProxy(scheduledNode)
      const nodeInternalIp = nodeProxyOnNode ? (nodeProxyOnNode.nodeInternalIp ?? (await sharedProxies.resolveNodeInternalIp(scheduledNode))) : fallbackProxy?.nodeInternalIp
      const gatewayNs = nodeProxyOnNode?.namespace ?? fallbackProxy?.namespace ?? sharedProxyInfo?.systemNamespace ?? undefined
      const target: AgentTarget = {
        clusterKey, podIp, podToken,
        ...((nodeProxyOnNode?.podIp ?? fallbackProxy?.podIp) ? { gatewayPodIp: (nodeProxyOnNode?.podIp ?? fallbackProxy?.podIp)! } : {}),
        ...(nodeInternalIp ? { nodeInternalIp } : {}),
        ...((nodeProxyOnNode?.podName ?? fallbackProxy?.podName) ? { gatewayPodName: (nodeProxyOnNode?.podName ?? fallbackProxy?.podName)! } : {}),
        ...(gatewayNs ? { gatewayNamespace: gatewayNs } : {}),
      }

      const claimAc = new AbortController()
      let bootStreamCtrl: BootStream | undefined = createBootStream(() => claimAc.abort())
      const client = sharedProxies.getAgentClient(masterKey)
      let claimedViaAgent = false
      let coldCertSha256: string | undefined
      const retryBackoffs = [50, 100, 150, 200, 300, 500]
      for (let attempt = 0; attempt < 12; attempt++) {
        try {
          const res = await client.claimStream(target, claimPayloadObj, (line) => (bootStreamCtrl as ReturnType<typeof createBootStream>).pushLine(line), claimAc.signal)
          if (res.status !== 200) throw fail(`cold sandbox ${pod} returned unexpected 409 on claim`)
          claimedViaAgent = true
          if (res.certSha256) coldCertSha256 = res.certSha256
          void res.done.then(
            () => (bootStreamCtrl as ReturnType<typeof createBootStream>).finish({ ok: true }),
            (err) => (bootStreamCtrl as ReturnType<typeof createBootStream>).finish({ ok: false, error: shortMessage(err) }),
          )
          break
        } catch (cause) {
          if (cause instanceof AgentUnavailableError && /HTTP (502|503)\b/.test(cause.message) && attempt < 11) {
            await transport.sleep(retryBackoffs[Math.min(attempt, retryBackoffs.length - 1)]!)
            continue
          }
          if (cause instanceof AgentUnavailableError && (/\b504\b/.test(cause.message) || cause.cause === 504)) {
            throw fail(`cold sandbox ${pod} claim timed out (HTTP 504): ${shortMessage(cause)}`)
          }
          if (cause instanceof AgentUnavailableError) break
          throw cause
        }
      }

      if (!claimedViaAgent) {
        bootStreamCtrl = await deliverWsClaim({
          podName: pod,
          launchPath: "/run/sbx-runtime/launch.sh",
          claimPayloadObj,
          hasBundle: Boolean(bundleB64),
          maxRetries: 5,
          label: "claiming cold pod",
          companionPs: chainedPodPs,
          runPodExec,
        })
      } else if (chainedPodPs.length) await Promise.all(chainedPodPs)

      sched?.report(clusterKey, { podName: pod, nodeName: scheduledNode, image, ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}), pod: startedPod ?? createdPod })
      const coldPatchAnns: Record<string, string> = {
        ...(first ? { [BOOTED]: boot } : {}),
        ...(coldCertSha256 ? { [AGENT_CERT_SHA256_ANN]: coldCertSha256 } : {}),
      }
      if (Object.keys(coldPatchAnns).length > 0) void k8s.patchAnnotations("pod", pod, coldPatchAnns).catch(() => undefined)
      const storedMeta: PodRuntimeMeta = coldCertSha256 ? { ...baseMeta, certSha256: coldCertSha256 } : baseMeta
      sharedProxies.podRuntimeMeta.set(pod, storedMeta)
      return {
        ...metaToRunning(storedMeta, { companions: companionPodNames, ...(legacyDisk ? { legacyDisk } : {}), bundleDelivered: Boolean(bundleB64) }),
        ...(bundleB64 && bootStreamCtrl ? { bootStream: bootStreamCtrl } : {}),
      }
    } catch (cause) {
      releaseActiveStandbyLease()
      releaseAllEvictLeases()
      sched?.report(clusterKey, { podName: pod, releaseLease: true })
      if (claimedHoldPod && !claimedHoldDeleted) await k8s.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: false }).catch(() => undefined)
      if (cause instanceof NameInUse) throw cause
      await stop(pod, cleanupRunningRef ? { running: cleanupRunningRef } : {}).catch(() => undefined)
      if (cause instanceof KubeStatusError) throw fail(`starting ${request.name}: ${cause.message}`)
      throw cause
    }
  }

  const find = async (id: string): Promise<Running | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const sched = schedulerClient()
    sharedProxies.ensureProxyRestartHook(sched)
    const found = (sched?.waitForPod && sched.isSnapshotFresh(clusterKey) ? await sched.waitForPod(clusterKey, parsed.pod, () => true, 0).catch(() => null) : null)
    const pending = pendingClaimPatches.get(parsed.pod)
    if (pending && !pending.cancelled && pending.boot === parsed.boot) {
      if (found && (found.metadata?.deletionTimestamp || (found.status?.phase && found.status.phase !== "Running"))) return null
      const meta = sharedProxies.podRuntimeMeta.get(parsed.pod)
      if (meta && meta.boot === parsed.boot) return metaToRunning(meta)
    }
    const podObj = found ?? (await get("pod", parsed.pod))
    if (podObj?.status?.phase !== "Running" || podObj.metadata?.labels?.[BOOT] !== parsed.boot) return null
    const meta = podToRuntimeMeta(parsed.pod, parsed.boot, podObj)
    if (meta.podIp || meta.agentNonce || meta.sharedProxy || meta.image || meta.arch || meta.baseSnapshotKey) {
      sharedProxies.podRuntimeMeta.set(parsed.pod, meta)
    }
    return metaToRunning(meta)
  }

  const alive = async ({ pod, boot }: Running) => {
    const pending = pendingClaimPatches.get(pod)
    if (pending && !pending.cancelled && pending.boot === boot) {
      const cached = schedulerClient()?.getPod?.(clusterKey, pod)
      if (!cached || (!cached.metadata?.deletionTimestamp && cached.status?.phase === "Running")) return true
    }
    const found = await get("pod", pod)
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === boot
  }

  const runSnapshotCommand = async (running: Running, stopFirst: boolean) => {
    const { pod, boot, nodeName } = running
    const snapId = `${pod}-${boot}-${randomBytes(4).toString("hex")}`
    const cmdVec = ["bash", "/run/sbx-nitro/launch.sh", ...(stopFirst ? ["--stop-first"] : []), "--snapshot", snapId]
    const saved =
      (await sharedProxies.tryAgentExec(pod, cmdVec, false, { timeoutMs: 600_000 }, running)) ??
      (await runPodExec(pod, "sandbox", cmdVec, { timeoutMs: 600_000, maxRetries: 2 }))
    if (saved.code !== 0) throw fail(`snapshotting ${pod}: ${lastLine(saved.stderr || saved.stdout) || `exit ${saved.code}`}`)
    const effectiveNodeName = nodeName ?? sharedProxies.podRuntimeMeta.get(pod)?.nodeName
    const sched = schedulerClient()
    if (effectiveNodeName && sched) {
      let blobs = parseCommittedBlobsFromOutput(saved.stdout, saved.stderr)
      if (!blobs.length) {
        const manifest = await aws.snapshotBucket().then((b) => aws.readSnapshotManifest(b, snapId)).catch(() => null)
        if (manifest) blobs = restoreBlobKeys(manifest)
      }
      if (!blobs.length) blobs = [`snapshots/${snapId}.tar.${/\bcomp=gzip\b/.test(`${saved.stdout}\n${saved.stderr}`) ? "gz" : "zst"}`]
      sched.report(clusterKey, { nodeName: effectiveNodeName, blobs, releaseLease: false })
    }
    return s3SnapshotId(snapId)
  }

  const exitSnapshot = async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return { none: "it is not an instance of the nitro provider" }
    const bucket = await aws.snapshotBucket()
    const settleExited = async (observedPod?: KubeObject): Promise<ExitSnapshot> => {
      const stopTarget = (observedPod?.metadata?.labels?.[SANDBOX] as string | undefined) || parsed.pod
      const nodeName = typeof observedPod?.spec?.nodeName === "string" && observedPod.spec.nodeName ? observedPod.spec.nodeName : undefined
      const sharedAnn = String(observedPod?.metadata?.annotations?.[SHARED_PROXY_ANN] ?? "")
      const sharedProxy = sharedAnn === "1" || sharedAnn === "companions"
      const stopOpts: { readonly running?: Running } = sharedProxy && nodeName
        ? { running: { pod: parsed.pod, boot: parsed.boot, sandboxKey: stopTarget, nodeName, sharedProxy: true, ...(sharedAnn === "companions" ? { hasCustomSidecars: true } : {}), companions: [] } }
        : {}
      const exit = await aws.readExitRecord(bucket, parsed.pod, parsed.boot)
      if (exit?.snapshot) { await stop(stopTarget, stopOpts); return { snapshot: exit.snapshot } }
      const legacyDisk = diskOf(stopTarget)
      const podVolumes = (observedPod?.spec?.volumes as ReadonlyArray<Record<string, any>> | undefined) ?? null
      if (podVolumes ? podVolumes.some((v) => v?.persistentVolumeClaim?.claimName === legacyDisk) : !sharedProxy) {
        const claim = await get("pvc", legacyDisk)
        const claimBoot = claim?.metadata?.annotations?.[BOOTED]
        if (claimBoot && (podVolumes !== null || claimBoot === parsed.boot)) {
          await stop(stopTarget, stopOpts)
          return { snapshot: diskSnapshotId(legacyDisk) }
        }
      }
      await stop(stopTarget, stopOpts)
      return { none: "its pod stopped without leaving a snapshot in S3" }
    }
    if (k8s && waitSeconds > 0) {
      let lastPhase: string | undefined
      let observedPod: KubeObject | undefined
      const exited = await k8s.watch(
        "pod",
        { fieldSelector: `metadata.name=${parsed.pod}` },
        (ev) => {
          if (ev.type === "DELETED") { if (ev.object) observedPod = ev.object; return true }
          const found = ev.type === "INITIAL" ? (ev.items[0] ?? null) : ev.object
          if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
          if (found) observedPod = found
          const phase = found?.status?.phase as string | undefined
          if (phase) lastPhase = phase
          return !found || phase === "Succeeded" || phase === "Failed" ? true : undefined
        },
        waitSeconds * 1000,
      )
      if (!exited) throw fail(`${parsed.pod} is still ${lastPhase ?? "running"}`)
      return settleExited(observedPod)
    }
    for (const deadline = Date.now() + waitSeconds * 1000; ; await transport.sleep(Math.min(3000, Math.max(200, deadline - Date.now())))) {
      const found = await get("pod", parsed.pod)
      if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
      const phase = found?.status?.phase as string | undefined
      if (!found || phase === "Succeeded" || phase === "Failed") return settleExited(found ?? undefined)
      if (Date.now() >= deadline) throw fail(`${parsed.pod} is still ${phase ?? "running"}`)
    }
  }

  const discardExitSnapshot = async (id: string) => {
    const parsed = parseInstanceId(id)
    if (!parsed) return
    const bucket = await aws.snapshotBucket()
    const exit = await aws.readExitRecord(bucket, parsed.pod, parsed.boot)
    if (exit?.snapshot) {
      const snap = parseSnapshotId(exit.snapshot)
      if (snap?.kind === "s3") await aws.deleteS3Snapshot(bucket, snap.id)
      await aws.deleteExitRecord(bucket, parsed.pod, parsed.boot)
    }
  }

  const deleteSnapshot = async (id: string) => {
    const parsed = parseSnapshotId(id)
    if (!parsed) throw fail(`${id} is not a snapshot of the nitro provider`)
    if (parsed.kind === "s3") await aws.deleteS3Snapshot(await aws.snapshotBucket(), parsed.id)
    else await removeDisk(parsed.disk)
  }

  const buildImage = async (spec: ImageSpec, announce: (message: string) => void) => {
    const arch = config.platform.split("/")[1]!
    return prebuiltImageId(arch, await images.ensure(spec, `linux/${arch}`, announce))
  }

  const identity = async (sidecar: string) => {
    const resolveSidecarNs = async (): Promise<string> => {
      if (sidecar !== "edge") return ns
      if (k8s) return (await detectSystemNamespace()) ?? ns
      const known = sharedProxies.knownSystemNamespace()
      if (known) return known
      const r = await kubectl(["get", "namespace", systemNs, "-o", "json"], { namespaced: false, timeoutMs: 10_000 }).catch(() => null)
      return r?.code === 0 ? systemNs : ns
    }
    const resolveSidecarSa = async (): Promise<string> => {
      if (sidecar !== "edge" || config.sidecarServiceAccount !== `${config.prefix}-sidecar`) return config.sidecarServiceAccount
      const info = sharedProxies.getSharedProxyInfo() ?? (k8s ? await sharedProxies.loadSharedProxyInfo().catch(() => null) : null)
      return info?.proxyPrefix && info.proxyPrefix !== config.prefix ? `${info.proxyPrefix}-sidecar` : config.sidecarServiceAccount
    }
    const [described, saNs, saName] = await Promise.all([aws.describeCluster(config.cluster), resolveSidecarNs(), resolveSidecarSa()])
    const issuer = described.identity?.oidc?.issuer
    if (!issuer) throw fail(`EKS cluster ${config.cluster} has no OIDC issuer`)
    return {
      issuer,
      audience: "sts.amazonaws.com",
      subjects: [`system:serviceaccount:${saNs}:${saName}`],
      account: `${config.description}, service account ${saNs}/${saName} (sidecar ${sidecar})`,
    }
  }

  const resolveReservePriorityClass = async (): Promise<string> => {
    const nsPrefix = nitroPrefix(ns)
    if (nsPrefix === config.prefix) return config.reservePriorityClass
    if (await get("priorityclass", config.reservePriorityClass).catch(() => null)) return config.reservePriorityClass
    const fallbackClass = `${nsPrefix}-reserve`
    if (await get("priorityclass", fallbackClass).catch(() => null)) return fallbackClass
    return config.reservePriorityClass
  }

  const doctor = createDoctor({
    config, ns, systemNs, theirs, k8s, aws, transport, writeKubeconfig, get,
    ...(k8s ? { list: (kind: string, opts?: { readonly namespace?: string }) => k8s.list(kind, opts) } : {}),
    kubectl,
  })

  const listRunning = k8s
    ? async (): Promise<ReadonlySet<string>> => {
        const { items } = await k8s.list("pod", { labelSelector: `sbxctl.dev/app=${config.app},${ROLE}=sandbox` })
        const live = new Set<string>()
        for (const item of items) {
          const name = String(item.metadata?.name ?? "")
          const boot = String(item.metadata?.labels?.[BOOT] ?? "")
          if (item.status?.phase === "Running" && name && boot) live.add(instanceId(name, boot))
        }
        return live
      }
    : undefined

  const watchPods = k8s
    ? (labelSelector: string, onEvent: (ev: WatchEvent) => boolean | undefined, timeoutMs: number) =>
        k8s.watch(
          "pod",
          { labelSelector },
          (ev) => {
            const sched = schedulerClient()
            if (sched) {
              if (ev.type === "INITIAL") {
                for (const item of ev.items) sched.upsertPod(clusterKey, item)
              } else if (ev.type === "DELETED") {
                const name = String(ev.object.metadata?.name ?? "")
                if (name) sched.removePod(clusterKey, name, false, ev.object)
              } else if (ev.object) {
                sched.upsertPod(clusterKey, ev.object)
              }
            }
            return onEvent(ev)
          },
          timeoutMs,
        )
    : undefined
  const { validateRestoreSnapshot, rollbackInPlace } = createRollbackHandlers({
    config, aws, k8s, transport, clusterKey, schedulerClient, sharedProxies, get, loadBlobCacheInfo, signBlobCacheUrl, buildDirectRestoreJson, restoreBlobKeys,
  })

  const flushPendingPatches = async (timeoutMs = 5_000): Promise<void> => {
    const inFlight = [...pendingClaimPatches.values()].map((p) => p.promise)
    if (!inFlight.length) return
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      await Promise.race([
        Promise.allSettled(inFlight),
        new Promise<void>((resolve) => { timer = setTimeout(resolve, timeoutMs); timer.unref?.() }),
      ])
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

  const openFileWrite = async (running: Running, filePath: string, opts?: FileWriteOptions): Promise<FileWriteStream | null> =>
    sharedProxies.tryAgentOpenFileWrite(running.pod, filePath, opts, running)

  const readFileStream = async (running: Running, filePath: string, opts?: FileReadStreamOptions): Promise<ReadableStream<Uint8Array> | null> =>
    sharedProxies.tryAgentReadFileStream(running.pod, filePath, opts, running)

  return {
    prepare, create, find, alive, openFileWrite, readFileStream,
    snapshot: (r: Running) => runSnapshotCommand(r, false),
    stopAndSnapshot: (r: Running) => runSnapshotCommand(r, true),
    stop, removeDisk, exitSnapshot, discardExitSnapshot, deleteSnapshot, validateRestoreSnapshot, rollbackInPlace,
    buildImage, identity, doctor, execIn, directExec, waitRunning, forward, closeForwards, kubectl, apply, listPods,
    listClusterNodesAndPods, listRunning, deletePodsByNames, deletePodsBySelector, watchPods,
    sidecarPod: (pod: string, sidecar: string) => `${pod}-${k8sName(sidecar)}`,
    resolveImage, ensureRuntimeConfigMap, buildDirectRestoreJson, standbyPodSpec,
    loadSharedProxyInfo: sharedProxies.loadSharedProxyInfo,
    invalidateSharedProxyInfo: sharedProxies.invalidateSharedProxyInfo,
    openDirectTunnel: sharedProxies.openDirectTunnel,
    handleProxyRestart: sharedProxies.handleProxyRestart,
    resolveReservePriorityClass,
    prewarmSnapshotBlobs, flushPendingPatches,
    dispose: () => { sharedProxies.dispose(); closeForwards() },
  }
}

export type Cluster = ReturnType<typeof createCluster>
