/**
 * Sandboxes on the cluster. Everything in here belongs to one sandbox and is labelled with it:
 * its pod (a Nitro Sandbox: `runtimeClassName`), its disk, and next to the pod the ones that hold
 * what the sandbox must not: a pod per sidecar, one for the egress proxy, and one for S3
 * snapshots, each behind a Service, with a NetworkPolicy that lets only this sandbox reach them.
 *
 * Nothing in here is setup. The namespace, the classes, the service account and the image
 * repository are expected to be there (`doctor` says which are not), and are never made here.
 *
 * A sandbox's disk (`/sbx-disk`) defaults to local ephemeral node storage (`emptyDir` backed by a
 * sparse loopback `ext4` filesystem capped at `diskGiB`) for instant starts, or an opt-in
 * Generic Ephemeral EBS Volume (`[nitro] disk = "ebs"`). On sleep or self-exit, `/sbx-disk/upper`
 * (excluding throwaway caches/temps) and changed `/sbx-disk/docker` state are archived by
 * `guest/launch.sh` and streamed through a per-sandbox `<pod>-snapshot` sidecar (authenticated via
 * EKS Pod Identity) into S3 (`snapshots/<id>`), using incremental overlayfs deltas with periodic
 * and large-delta rebasing. Legacy `nitro:disk:<pvc>` snapshots remain wakeable and removable.
 */
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { join } from "node:path"
import { awsStateDir, readDiskCache, rfc3986, writeDiskCache } from "../../core/aws-sigv4.ts"
import { STATE_DIR } from "../../core/host.ts"
import type { ExecResult, Finding, ImageSpec, SandboxSpec, SidecarSpec } from "../../core/plugin.ts"
import { NameInUse, SbxError, validateReserveKey, type CreateRequest, type DirectTunnel, type ExitSnapshot } from "../../core/provider.ts"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  derivePodAgentToken,
  SharedProxyClient,
  SharedProxyError,
  type AgentTarget,
  type SharedProxyTarget,
} from "./agent-client.ts"
import { generateEphemeralCaAsync, type AwsServices, type CaPair } from "./aws.ts"
import agentPy from "./guest/agent.py" with { type: "text" }
import egressPy from "./guest/egress.py" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import layerPy from "./guest/layer.py" with { type: "text" }
import snapshotPy from "./guest/snapshot.py" with { type: "text" }
import type { ImageBuilder } from "./images.ts"
import { createK8sClient, KubeStatusError, type WatchEvent } from "./k8s.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  collectProxyPodsByNode,
  getInProcessNitroScheduler,
  OVERLAY_ANN,
  projectNode,
  projectPod,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  schedulerClientFromEnv,
  type NitroSchedulerClient,
  type PlanCreateRequest,
  type ProxyPodInfo,
  type ProxyRestartEvent,
  type ScheduleDecision,
  type ScheduleRequest,
} from "./scheduler.ts"
import {
  AGENT_NONCE_ANN,
  defaultNitroTransport,
  diskOf,
  diskSnapshotId,
  instanceId,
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

type KubeObject = Record<string, any>
type ExecOptions = { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void }

/** Live stream of `S:`/`E:`/`P:` boot lines produced by `AgentClient.claimStream` or `launch.sh --claim --stream`. */
export interface BootStream {
  readonly consume: (
    onLine: (line: string) => void,
    options?: { readonly timeoutSeconds?: number },
  ) => Promise<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }>
}

/** Cached cluster-wide shared proxy secrets, egress CA, and static Service ClusterIPs. */
export interface SharedProxyInfo {
  readonly adminKey: string | null
  readonly agentMasterKey: string | null
  readonly snapshotSvcIp: string | null
  readonly edgeSvcIp: string | null
  readonly egressSvcIp: string | null
  readonly egressCaCert: string | null
  readonly egressCaHash: string | null
}

/** A running sandbox pod, as the provider's instance uses it. */
export interface Running {
  readonly pod: string
  readonly boot: string
  /** Logical sandbox key (`k8sName(request.name)`) used on labels, companions, and NetworkPolicies. Defaults to `pod`. */
  readonly sandboxKey?: string
  /** Cluster node running this pod, when known. */
  readonly nodeName?: string
  /** Pod IP address, when known (used for direct `AgentClient` & shared proxy sessions). */
  readonly podIp?: string
  /** Pod UID, when known (recorded on shared proxy sessions). */
  readonly podUid?: string
  /** Per-pod agent nonce (`sbxctl.dev/agent-nonce`) used to derive the in-pod bearer token. */
  readonly agentNonce?: string
  /** Container image URI running in this pod, when known. */
  readonly image?: string
  /** Target CPU architecture (`amd64` / `arm64`) of this pod, when known. */
  readonly arch?: string
  /** True when this sandbox uses shared cluster `node-proxy` / `snapshot-proxy` DaemonSets. */
  readonly sharedProxy?: boolean
  /** The pods next to it, when this process started them: they may still be coming up. */
  readonly companions: ReadonlyArray<string>
  /** Set only when waking a legacy `nitro:disk:<pvc>` sandbox so `destroy` removes that PVC. */
  readonly legacyDisk?: string
  /** True when the guest boot bundle was already delivered inline via `--claim`. */
  readonly bundleDelivered?: boolean
  /** Live boot event stream (from `AgentClient.claimStream` or legacy `launch.sh --claim --stream`). */
  readonly bootStream?: BootStream
}

/** Generalized layer entry in `direct-restore.json` (extensible for upcoming sync/async overlay layers). */
export interface DirectRestoreLayer {
  readonly name: string
  readonly phase: "sync" | "async"
  readonly targetDir: string
  readonly compression: string
  readonly sizeBytes: number
  readonly cacheUrl?: string
  readonly peerUrl?: string
  readonly peerExp?: string
  readonly peerSig?: string
  readonly s3Url?: string
  readonly cacheWarmUrl?: string
}

const SANDBOX = "sbxctl.dev/sandbox"
const ROLE = "sbxctl.dev/role"
const BOOT = "sbxctl.dev/boot"
const STANDBY_IMAGE = "sbxctl.dev/image-hash"
const STANDBY_ARCH = "sbxctl.dev/arch"
const STANDBY_CPU = "sbxctl.dev/cpu"
const STANDBY_MEM = "sbxctl.dev/mem"
const STANDBY_DISK = "sbxctl.dev/disk-gib"
const STANDBY_CFG = "sbxctl.dev/standby-cfg"
const STANDBY_EXPIRES = "sbxctl.dev/expires"
/** On a disk or pod: the image its sandbox runs, its arch, and that a sandbox has booted on it. */
const IMAGE = "sbxctl.dev/image"
const ARCH = "sbxctl.dev/arch"
const BOOTED = "sbxctl.dev/booted"
const EGRESS_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-bookworm"
/** A pod that has not been given a node for this long was left by an sbx that was stopped. */
const ABANDONED_PENDING_MS = 600_000
/** A pod is marked as booted within a moment of running: one that still is not after this long never will be. */
const UNMARKED_MS = 60_000
const IN_SANDBOX = ["bash", "/run/sbx-nitro/launch.sh", "--in"]
/** How long a sign-in token for the cluster is used: ten of the fifteen minutes it is good for. */
const TOKEN_KEPT_MS = 600_000
/** The pods next to a sandbox keep nothing: stopping one doesn't wait for it to finish anything. */
const GONE_AT_ONCE = 1
const IMAGE_TROUBLE = new Set(["ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError"])
const TRANSIENT_UPGRADE_STATUSES = new Set([400, 500, 503])
const TRANSIENT_EXEC_RE = /ContainerCreating|PodInitializing|container .* is not running|not found|unable to upgrade connection|error dialing backend/i

const fail = (message: string) => new SbxError({ message })
const lastLine = (text: string) => text.trim().split("\n").pop() ?? ""
const k8sName = (raw: string) => raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "")
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
const randomPlaceholderAkid = () => `AKIASBX${Array.from(randomBytes(13), (b) => BASE32_ALPHABET[b & 31]!).join("")}`
const proxySessionId = (podName: string, boot: string) => `${podName}-${boot}`

interface BootStreamController extends BootStream {
  readonly pushLine: (line: string) => void
  readonly pushChunk: (chunk: string) => void
  readonly finish: (res?: { readonly ok?: boolean; readonly error?: string }) => void
  readonly setFinalize: (fn: () => Promise<void>) => void
}

const createBootStream = (): BootStreamController => {
  const buffered: string[] = []
  let partial = ""
  let listener: ((line: string) => void) | null = null
  let sawReady = false
  let sawFailed: string | null = null
  let finalized: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string } | null = null
  let finalizeHook: (() => Promise<void>) | null = null
  const waiters: Array<(res: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string }) => void> = []

  const emit = (rawLine: string) => {
    const line = rawLine.replace(/\r$/, "")
    if (!line) return
    if (line === "S:ready") sawReady = true
    else if (line === "S:failed" || line.startsWith("S:failed:")) sawFailed = line
    if (listener) listener(line)
    else buffered.push(line)
  }

  const pushChunk = (chunk: string) => {
    if (!chunk) return
    partial += chunk
    let nl = partial.indexOf("\n")
    while (nl >= 0) {
      const line = partial.slice(0, nl)
      partial = partial.slice(nl + 1)
      emit(line)
      nl = partial.indexOf("\n")
    }
  }

  const finish = (res?: { readonly ok?: boolean; readonly error?: string }) => {
    if (finalized) return
    if (partial) {
      const tail = partial
      partial = ""
      emit(tail)
    }
    if (res?.error) finalized = { ok: false, error: res.error }
    else if (sawReady) finalized = { ok: true }
    else if (sawFailed) finalized = { ok: false, error: sawFailed }
    else if (res?.ok === false) finalized = { ok: false, error: "boot stream failed" }
    else finalized = { ok: true, eof: true }
    for (const resolve of waiters.splice(0)) resolve(finalized)
  }

  const consume: BootStream["consume"] = async (onLine, options) => {
    listener = onLine
    while (buffered.length > 0) onLine(buffered.shift()!)
    const outcome =
      finalized ??
      (await new Promise<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }>((resolve) => {
        let settled = false
        const done = (value: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string }) => {
          if (settled) return
          settled = true
          if (timer) clearTimeout(timer)
          resolve(value)
        }
        const timeoutMs = options?.timeoutSeconds ? options.timeoutSeconds * 1000 : 0
        const timer =
          timeoutMs > 0
            ? setTimeout(() => {
                const idx = waiters.indexOf(done)
                if (idx >= 0) waiters.splice(idx, 1)
                done({ ok: false, error: `boot stream timed out after ${options!.timeoutSeconds}s` })
              }, timeoutMs)
            : undefined
        timer?.unref?.()
        waiters.push(done)
      }))
    if (finalizeHook) await finalizeHook()
    return outcome
  }

  return {
    pushLine: emit,
    pushChunk,
    finish,
    setFinalize: (fn) => {
      finalizeHook = fn
    },
    consume,
  }
}

const settled = <T>(promise: Promise<T>): Promise<{ readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown }> =>
  promise.then(
    (value) => ({ ok: true as const, value }),
    (error) => ({ ok: false as const, error }),
  )

export const createCluster = (config: NitroConfig, aws: AwsServices, images: ImageBuilder, transport: NitroTransport) => {
  const ns = config.namespace

  // ---------------------------------------------------------------- kubectl & direct K8s REST/Watch

  /**
   * The provider's own way in to the cluster, so that the AWS credential is the only one a person
   * brings: a kubeconfig, and next to it the token that credential signs in with. A token is good
   * for fifteen minutes; one is kept for ten, for every sbx on this machine, because asking AWS for
   * one on each kubectl call costs most of a second.
   *
   * A token is also only as good as the AWS session that signed it, and that can end sooner (one
   * from `aws login` lasts fifteen minutes itself, so a token signed late in it is refused within
   * a few). So a call the cluster refuses for its token signs in again and is made once more
   * (`signedIn`).
   */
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
  const isDefaultExec = transport.exec === defaultNitroTransport.exec
  const clusterKey = `${config.region}:${config.cluster}:${ns}`
  const schedulerClient = () => schedulerClientFromEnv()
  const fetchClusterSnapshot = async (): Promise<{ readonly nodes: ReadonlyArray<KubeObject> | null; readonly pods: ReadonlyArray<KubeObject> | null }> => {
    if (k8s) {
      const [nodes, pods] = await Promise.all([
        k8s
          .list("node")
          .then((r) => r.items)
          .catch(() => null),
        k8s
          .list("pod")
          .then((r) => r.items)
          .catch(() => null),
      ])
      return { nodes, pods }
    }
    const [nodes, pods] = await Promise.all([
      kubectl(["get", "nodes", "-o", "json"], { namespaced: false, timeoutMs: 10_000 })
        .then((res) => (res.code === 0 ? ((JSON.parse(res.stdout) as { items?: KubeObject[] }).items ?? []) : null))
        .catch(() => null),
      kubectl(["get", "pods", "-o", "json"], { timeoutMs: 10_000 })
        .then((res) => (res.code === 0 ? ((JSON.parse(res.stdout) as { items?: KubeObject[] }).items ?? []) : null))
        .catch(() => null),
    ])
    return { nodes, pods }
  }
  const listClusterNodesAndPods = async (): Promise<{ readonly nodes: ReadonlyArray<KubeObject>; readonly pods: ReadonlyArray<KubeObject> } | null> => {
    const snap = await fetchClusterSnapshot()
    if (!snap.nodes || !snap.pods) return null
    return { nodes: snap.nodes, pods: snap.pods }
  }
  const runtimeCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}\0${agentPy}`).digest("hex").slice(0, 12)
  const legacyStandbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
  const runtimeConfigMapName = `${config.prefix}-runtime-${runtimeCfgHash}`
  const BLOB_CACHE_TTL_MS = 300_000
  const SHARED_PROXY_TTL_MS = 300_000
  const blobCacheDiskPath = () =>
    join(awsStateDir(), `blob-cache-${createHash("sha256").update(`${config.region}\0${config.cluster}\0${ns}`).digest("hex").slice(0, 12)}.json`)
  const sharedProxyDiskPath = () =>
    join(awsStateDir(), `shared-proxy-${createHash("sha256").update(`${config.region}\0${config.cluster}\0${ns}`).digest("hex").slice(0, 12)}.json`)

  const signBlobCacheUrl = (
    info: { readonly url: string; readonly key: string },
    op: "GET" | "WARM",
    key: string,
    expiresSeconds = 300,
    originUrl = "",
  ): string => {
    const exp = Math.floor(Date.now() / 1000) + expiresSeconds
    const normalizedKey = key.replace(/^\/+/, "")
    const originHash = originUrl ? createHash("sha256").update(originUrl, "utf8").digest("hex") : ""
    const sig = createHmac("sha256", info.key).update(`${op}\n${normalizedKey}\n${originHash}\n${exp}`, "utf8").digest("hex")
    const route = op === "WARM" ? "warm" : "blobs"
    const encodedKey = normalizedKey
      .split("/")
      .map((seg) => rfc3986(seg))
      .join("/")
    return `${info.url}/${route}/${encodedKey}?exp=${exp}&sig=${sig}`
  }

  const signBlobCachePeerBinding = (
    secret: string,
    key: string,
    peerUrl: string,
    expiresSeconds = 300,
  ): { readonly peerExp: string; readonly peerSig: string } => {
    const exp = Math.floor(Date.now() / 1000) + expiresSeconds
    const normalizedKey = key.replace(/^\/+/, "")
    const peerHash = createHash("sha256").update(peerUrl, "utf8").digest("hex")
    const sig = createHmac("sha256", secret).update(`PEER\n${normalizedKey}\n${peerHash}\n${exp}`, "utf8").digest("hex")
    return { peerExp: String(exp), peerSig: sig }
  }

  const readSecretToken = (sec: KubeObject | null): string | null => {
    const rawB64 = sec?.data?.token ? String(sec.data.token) : ""
    const rawPlain = sec?.stringData?.token ? String(sec.stringData.token) : ""
    const val = (rawB64 ? Buffer.from(rawB64, "base64").toString("utf8") : rawPlain).trim()
    return val || null
  }
  const readSvcIp = (svc: KubeObject | null): string | null => {
    const ip = String(svc?.spec?.clusterIP ?? "").trim()
    return ip && ip !== "None" ? ip : null
  }

  let blobCacheMem: { readonly info: { readonly url: string; readonly key: string } | null; readonly cachedAt: number } | null = null
  const loadBlobCacheInfo = async (): Promise<{ readonly url: string; readonly key: string } | null> => {
    if (!k8s) return null
    if (blobCacheMem && Date.now() - blobCacheMem.cachedAt < BLOB_CACHE_TTL_MS) {
      return blobCacheMem.info
    }
    if (isDefaultExec) {
      const cached = readDiskCache<{ readonly url?: string; readonly key?: string; readonly cachedAt?: number }>(blobCacheDiskPath())
      if (cached?.url && cached?.key && typeof cached.cachedAt === "number" && Date.now() - cached.cachedAt < BLOB_CACHE_TTL_MS) {
        const info = { url: cached.url, key: cached.key }
        blobCacheMem = { info, cachedAt: cached.cachedAt }
        return info
      }
    }
    const [svc, sec] = await Promise.all([
      k8s.get("service", `${config.prefix}-blob-cache`).catch(() => null),
      k8s.get("secret", `${config.prefix}-blob-cache-auth`).catch(() => null),
    ])
    const ip = readSvcIp(svc)
    const key = readSecretToken(sec)
    if (!ip || !key) {
      blobCacheMem = { info: null, cachedAt: Date.now() }
      return null
    }
    const info = { url: `http://${ip}:8081`, key }
    const now = Date.now()
    blobCacheMem = { info, cachedAt: now }
    if (isDefaultExec) writeDiskCache(blobCacheDiskPath(), { ...info, cachedAt: now })
    return info
  }

  // ---------------------------------------------------------------- shared proxies & direct agent

  let sharedProxyMem: { readonly info: SharedProxyInfo; readonly cachedAt: number } | null = null
  let sharedProxyInFlight: Promise<SharedProxyInfo | null> | null = null
  let cachedSharedProxyClient: { readonly key: string; readonly client: SharedProxyClient } | null = null
  let cachedAgentClient: { readonly key: string; readonly client: AgentClient } | null = null
  let runtimeCmEnsured = false

  interface ActiveProxySession {
    readonly sessionId: string
    readonly podName: string
    readonly sandboxKey: string
    readonly nodeName: string
    readonly payload: Record<string, unknown>
  }
  interface PodRuntimeMeta {
    readonly podName: string
    readonly boot: string
    readonly sandboxKey: string
    readonly nodeName?: string
    readonly podIp?: string
    readonly podUid?: string
    readonly agentNonce?: string
    readonly image?: string
    readonly arch?: string
    readonly sharedProxy?: boolean
    readonly hasCustomSidecars?: boolean
  }
  const activeSnapshotSessions = new Map<string, ActiveProxySession>()
  const activeNodeSessions = new Map<string, ActiveProxySession>()
  const podRuntimeMeta = new Map<string, PodRuntimeMeta>()
  let lastNodeProxyByNode: Record<string, ProxyPodInfo> = {}
  let lastSnapshotProxyByNode: Record<string, ProxyPodInfo> = {}
  let lastBlobCacheByNode: Record<string, ProxyPodInfo> = {}
  let lastNodeInternalIpByNode: Record<string, string> = {}

  const invalidateSharedProxyInfo = () => {
    sharedProxyMem = null
    blobCacheMem = null
    cachedSharedProxyClient?.client.close()
    cachedSharedProxyClient = null
    cachedAgentClient?.client.close()
    cachedAgentClient = null
    if (isDefaultExec) {
      try {
        rmSync(sharedProxyDiskPath(), { force: true })
      } catch {
        // ignore
      }
    }
  }

  const loadSharedProxyInfo = async (forceRefresh = false): Promise<SharedProxyInfo | null> => {
    if (!k8s) return null
    if (!forceRefresh) {
      if (sharedProxyMem && Date.now() - sharedProxyMem.cachedAt < SHARED_PROXY_TTL_MS) {
        return sharedProxyMem.info
      }
      if (isDefaultExec) {
        const cached = readDiskCache<SharedProxyInfo & { readonly cachedAt?: number }>(sharedProxyDiskPath())
        if (cached && typeof cached.cachedAt === "number" && Date.now() - cached.cachedAt < SHARED_PROXY_TTL_MS) {
          const info: SharedProxyInfo = {
            adminKey: cached.adminKey ?? null,
            agentMasterKey: cached.agentMasterKey ?? null,
            snapshotSvcIp: cached.snapshotSvcIp ?? null,
            edgeSvcIp: cached.edgeSvcIp ?? null,
            egressSvcIp: cached.egressSvcIp ?? null,
            egressCaCert: cached.egressCaCert ?? null,
            egressCaHash: cached.egressCaHash ?? null,
          }
          sharedProxyMem = { info, cachedAt: cached.cachedAt }
          return info
        }
      }
      if (sharedProxyInFlight) return sharedProxyInFlight
    }
    const fetchInfo = (async (): Promise<SharedProxyInfo> => {
      const [authSec, agentSec, egressCaCm, snapSvc, edgeSvc, egressSvc] = await Promise.all([
        k8s.get("secret", `${config.prefix}-node-proxy-auth`).catch(() => null),
        k8s.get("secret", `${config.prefix}-agent-master`).catch(() => null),
        k8s.get("configmap", `${config.prefix}-egress-ca-pub`).catch(() => null),
        k8s.get("service", `${config.prefix}-snapshot`).catch(() => null),
        k8s.get("service", `${config.prefix}-edge`).catch(() => null),
        k8s.get("service", `${config.prefix}-egress`).catch(() => null),
      ])
      const caCertRaw = egressCaCm?.data?.["ca.crt"] ? String(egressCaCm.data["ca.crt"]) : ""
      const caHashRaw = egressCaCm?.data?.["ca.hash"] ? String(egressCaCm.data["ca.hash"]).trim() : ""
      const info: SharedProxyInfo = {
        adminKey: readSecretToken(authSec),
        agentMasterKey: readSecretToken(agentSec),
        snapshotSvcIp: readSvcIp(snapSvc),
        edgeSvcIp: readSvcIp(edgeSvc),
        egressSvcIp: readSvcIp(egressSvc),
        egressCaCert: caCertRaw.includes("BEGIN CERTIFICATE") ? caCertRaw : null,
        egressCaHash: /^[0-9a-f]{8}$/i.test(caHashRaw) ? caHashRaw.toLowerCase() : null,
      }
      const now = Date.now()
      sharedProxyMem = { info, cachedAt: now }
      if (isDefaultExec) writeDiskCache(sharedProxyDiskPath(), { ...info, cachedAt: now })
      return info
    })().finally(() => {
      if (sharedProxyInFlight === fetchInfo) sharedProxyInFlight = null
    })
    sharedProxyInFlight = fetchInfo
    return fetchInfo
  }

  const updateCachedProxyMaps = (
    nodeProxies: Record<string, ProxyPodInfo>,
    snapProxies: Record<string, ProxyPodInfo>,
    blobCaches?: Record<string, ProxyPodInfo>,
  ) => {
    if (Object.keys(nodeProxies).length) {
      lastNodeProxyByNode = { ...nodeProxies }
      for (const [nodeName, info] of Object.entries(nodeProxies)) {
        if (info.nodeInternalIp) lastNodeInternalIpByNode[nodeName] = info.nodeInternalIp
      }
    }
    if (Object.keys(snapProxies).length) {
      lastSnapshotProxyByNode = { ...snapProxies }
      for (const [nodeName, info] of Object.entries(snapProxies)) {
        if (info.nodeInternalIp) lastNodeInternalIpByNode[nodeName] = info.nodeInternalIp
      }
    }
    if (blobCaches && Object.keys(blobCaches).length) {
      lastBlobCacheByNode = { ...blobCaches }
      for (const [nodeName, info] of Object.entries(blobCaches)) {
        if (info.nodeInternalIp) lastNodeInternalIpByNode[nodeName] = info.nodeInternalIp
      }
    }
  }

  const pickReadyNodeProxy = (preferredNode?: string): ProxyPodInfo | undefined => {
    const live = schedulerClient()?.getProxyPods?.(clusterKey, config.app)?.nodeProxyByNode
    const map = live && Object.keys(live).length ? live : lastNodeProxyByNode
    if (preferredNode && map[preferredNode]?.podIp) return map[preferredNode]
    const entries = Object.values(map)
    return entries.find((p) => p.ready && p.podIp) ?? entries.find((p) => p.podIp) ?? entries[0]
  }

  const getSharedProxyClient = (adminKey: string): SharedProxyClient => {
    if (transport.sharedProxyClient) return transport.sharedProxyClient
    if (cachedSharedProxyClient && cachedSharedProxyClient.key === adminKey) {
      return cachedSharedProxyClient.client
    }
    cachedSharedProxyClient?.client.close()
    const client = new SharedProxyClient({
      adminKey,
      ...(k8s ? { proxyPod: (podName, port, method, path, opts) => k8s.proxyPod(podName, port, method, path, opts) } : {}),
      ...(k8s?.portForward
        ? {
            portForwardFn: async (podName, port, opts) => {
              const res = await k8s.portForward!(podName, port, opts)
              if (res.fallbackToKubectl || res.localPort === undefined) return { error: res.error ?? "portforward unavailable" }
              return { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
            },
          }
        : {}),
    })
    cachedSharedProxyClient = { key: adminKey, client }
    return client
  }

  const getAgentClient = (agentMasterKey: string): AgentClient => {
    if (transport.agentClient) return transport.agentClient
    if (cachedAgentClient && cachedAgentClient.key === agentMasterKey) {
      return cachedAgentClient.client
    }
    cachedAgentClient?.client.close()
    const client = new AgentClient({
      gatewayHmacKey: agentMasterKey,
      ...(k8s?.portForward
        ? {
            portForwardFn: async (podName, port, opts) => {
              const res = await k8s.portForward!(podName, port, opts)
              if (res.fallbackToKubectl || res.localPort === undefined) return { error: res.error ?? "portforward unavailable" }
              return { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
            },
          }
        : {}),
      pickGatewayPod: async () => {
        const picked = pickReadyNodeProxy()
        if (picked?.podName) return picked.podName
        if (!k8s) return undefined
        const listed = await k8s
          .list("pod", { labelSelector: `sbxctl.dev/app=${config.app},${ROLE}=node-proxy` })
          .then((r) => r.items)
          .catch(() => [])
        const { nodeProxyByNode } = collectProxyPodsByNode(listed.map(projectPod), new Map(), config.app)
        updateCachedProxyMaps(nodeProxyByNode, {})
        return pickReadyNodeProxy()?.podName
      },
    })
    cachedAgentClient = { key: agentMasterKey, client }
    return client
  }

  const withProxyAuthRetry = async <T>(
    runWithClient: (info: SharedProxyInfo, client: SharedProxyClient) => Promise<T>,
  ): Promise<T> => {
    let info = await loadSharedProxyInfo()
    if (!info?.adminKey) throw fail("shared proxy admin key is not available on this cluster")
    try {
      return await runWithClient(info, getSharedProxyClient(info.adminKey))
    } catch (cause) {
      if (cause instanceof SharedProxyError && (cause.status === 401 || cause.status === 403)) {
        invalidateSharedProxyInfo()
        info = await loadSharedProxyInfo(true)
        if (!info?.adminKey) throw cause
        return await runWithClient(info, getSharedProxyClient(info.adminKey))
      }
      throw cause
    }
  }

  let registeredRestartKey: unknown = null
  const handleProxyRestart = async (ev: ProxyRestartEvent) => {
    if (ev.clusterKey !== clusterKey) return
    if (ev.role === "node-proxy") {
      lastNodeProxyByNode[ev.nodeName] = {
        podName: ev.podName,
        podIp: ev.podIp,
        podUid: ev.podUid,
        ...(lastNodeInternalIpByNode[ev.nodeName] ? { nodeInternalIp: lastNodeInternalIpByNode[ev.nodeName] } : {}),
        ready: true,
      }
      cachedAgentClient?.client.invalidateTunnel(clusterKey)
      cachedSharedProxyClient?.client.invalidatePortForward()
      const matching = [...activeNodeSessions.values()].filter((s) => s.nodeName === ev.nodeName)
      if (!matching.length) return
      const target: SharedProxyTarget = { podName: ev.podName, podIp: ev.podIp, port: 8445 }
      await withProxyAuthRetry((_info, client) =>
        client.bulkSessions(
          target,
          matching.map((s) => s.payload),
        ),
      ).catch(() => undefined)
    } else if (ev.role === "snapshot-proxy") {
      lastSnapshotProxyByNode[ev.nodeName] = {
        podName: ev.podName,
        podIp: ev.podIp,
        podUid: ev.podUid,
        ...(lastNodeInternalIpByNode[ev.nodeName] ? { nodeInternalIp: lastNodeInternalIpByNode[ev.nodeName] } : {}),
        ready: true,
      }
      cachedSharedProxyClient?.client.invalidatePortForward()
      const matching = [...activeSnapshotSessions.values()].filter((s) => s.nodeName === ev.nodeName)
      if (!matching.length) return
      const target: SharedProxyTarget = { podName: ev.podName, podIp: ev.podIp, port: 8081 }
      await withProxyAuthRetry((_info, client) =>
        client.bulkSessions(
          target,
          matching.map((s) => s.payload),
        ),
      ).catch(() => undefined)
    }
  }
  const ensureProxyRestartHook = (sched: NitroSchedulerClient | null) => {
    const key = getInProcessNitroScheduler() ?? sched
    if (!sched?.onProxyRestart || !key || registeredRestartKey === key) return
    registeredRestartKey = key
    sched.onProxyRestart((ev) => {
      void handleProxyRestart(ev)
    })
  }
  ensureProxyRestartHook(schedulerClient())

  const resolveNodeInternalIp = async (nodeName: string): Promise<string | undefined> => {
    const cached = schedulerClient()?.getNodeInternalIp?.(clusterKey, nodeName) ?? lastNodeInternalIpByNode[nodeName]
    if (cached) return cached
    if (!k8s) return undefined
    const rawNode = await k8s.get("node", nodeName).catch(() => null)
    const ip = rawNode ? projectNode(rawNode).internalIP : undefined
    if (ip) lastNodeInternalIpByNode[nodeName] = ip
    return ip
  }

  const lookupProxyForNode = async (
    role: "node-proxy" | "snapshot-proxy",
    nodeName: string,
    knownByNode?: Record<string, ProxyPodInfo>,
    waitTimeoutMs = 60_000,
  ): Promise<ProxyPodInfo | null> => {
    const requireReady = waitTimeoutMs > 0
    const enrichNodeIp = async (info: ProxyPodInfo): Promise<ProxyPodInfo> => {
      if (info.nodeInternalIp) return info
      const ip = await resolveNodeInternalIp(nodeName)
      return ip ? { ...info, nodeInternalIp: ip } : info
    }
    const checkLocal = (): ProxyPodInfo | null => {
      const fromArg = knownByNode?.[nodeName]
      if (fromArg?.podIp && fromArg.ready) return fromArg
      const live = schedulerClient()?.getProxyPods?.(clusterKey, config.app)
      const fromSched = role === "node-proxy" ? live?.nodeProxyByNode[nodeName] : live?.snapshotProxyByNode[nodeName]
      if (fromSched?.podIp && fromSched.ready) return fromSched
      const fromCache = role === "node-proxy" ? lastNodeProxyByNode[nodeName] : lastSnapshotProxyByNode[nodeName]
      if (fromCache?.podIp && fromCache.ready) return fromCache
      if (requireReady) return null
      return fromArg?.podIp ? fromArg : fromSched?.podIp ? fromSched : fromCache?.podIp ? fromCache : null
    }
    const immediate = checkLocal()
    if (immediate?.podIp) return enrichNodeIp(immediate)
    if (!k8s) return null
    const deadline = Date.now() + waitTimeoutMs
    const knownNodeIp = await resolveNodeInternalIp(nodeName)
    const nodesMap = new Map<string, ReturnType<typeof projectNode>>()
    if (knownNodeIp) {
      nodesMap.set(nodeName, projectNode({ metadata: { name: nodeName }, status: { internalIP: knownNodeIp } }))
    }
    for (let attempt = 0; ; attempt++) {
      const listed = await k8s
        .list("pod", { labelSelector: `sbxctl.dev/app=${config.app},${ROLE}=${role}` })
        .then((r) => r.items)
        .catch(() => [])
      const maps = collectProxyPodsByNode(listed.map(projectPod), nodesMap, config.app)
      updateCachedProxyMaps(maps.nodeProxyByNode, maps.snapshotProxyByNode)
      const hit = role === "node-proxy" ? maps.nodeProxyByNode[nodeName] : maps.snapshotProxyByNode[nodeName]
      if (hit?.podIp && (!requireReady || hit.ready)) return enrichNodeIp(hit)
      if (waitTimeoutMs <= 0 || Date.now() >= deadline) break
      // When informer is live, check if it has observed readiness without extra sleep overhead.
      const fromInformer = checkLocal()
      if (fromInformer?.podIp) return enrichNodeIp(fromInformer)
      await transport.sleep(Math.min(1000, 200 + attempt * 50))
    }
    return null
  }

  const ensureRuntimeConfigMap = async (opts?: { readonly force?: boolean }): Promise<string> => {
    if (!opts?.force && runtimeCmEnsured) return runtimeConfigMapName
    const cm: KubeObject = {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: {
        name: runtimeConfigMapName,
        namespace: ns,
        labels: { "sbxctl.dev/app": config.app, [ROLE]: "runtime-cfg" },
      },
      data: { "launch.sh": launchSh, "layer.py": layerPy, "agent.py": agentPy },
    }
    await Promise.all([
      apply("creating runtime ConfigMap", [cm]),
      k8s ? loadSharedProxyInfo().catch(() => null) : Promise.resolve(null),
    ])
    runtimeCmEnsured = true
    return runtimeConfigMapName
  }

  const standbyPodSpec = (opts: {
    readonly reservationId: string
    readonly slotIndex: number
    readonly profileLabel: string
    readonly ownerLabel: string
    readonly ttlSeconds: number
    readonly expires: string
    readonly cpu: number
    readonly memoryMiB: number
    readonly image: string
    readonly arch: string
    readonly reservationKey?: string
    readonly initImages?: ReadonlyArray<string>
    readonly agentMasterKey?: string | null
  }): KubeObject => {
    const podName = `warm-${opts.reservationId}-${opts.slotIndex}`
    const imgHash = createHash("sha256").update(opts.image).digest("hex").slice(0, 16)
    const resources = { cpu: String(opts.cpu), memory: `${opts.memoryMiB}Mi` }
    const initContainers = (opts.initImages ?? []).map((img, idx) => ({
      name: `warm-${idx + 1}`,
      image: img,
      command: ["true"],
      resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
    }))
    const masterKey = opts.agentMasterKey !== undefined ? opts.agentMasterKey : (sharedProxyMem?.info.agentMasterKey ?? null)
    const agentNonce = masterKey ? randomBytes(16).toString("hex") : undefined
    const podTokenHash = masterKey && agentNonce ? derivePodAgentToken(masterKey, ns, podName, agentNonce).podTokenHash : undefined
    return {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: podName,
        namespace: ns,
        labels: {
          "sbxctl.dev/app": config.app,
          [ROLE]: "standby",
          "sbxctl.dev/reservation": opts.reservationId,
          ...(opts.reservationKey ? { [RESERVATION_KEY]: opts.reservationKey } : {}),
          "sbxctl.dev/profile": opts.profileLabel,
          "sbxctl.dev/owner": opts.ownerLabel,
          [STANDBY_IMAGE]: imgHash,
          [STANDBY_ARCH]: opts.arch,
          [STANDBY_CPU]: String(opts.cpu),
          [STANDBY_MEM]: String(opts.memoryMiB),
          [STANDBY_DISK]: String(config.diskGiB),
          [STANDBY_CFG]: runtimeCfgHash,
        },
        annotations: {
          ...POD_ANNOTATIONS,
          [STANDBY_EXPIRES]: opts.expires,
          ...(agentNonce ? { [AGENT_NONCE_ANN]: agentNonce } : {}),
        },
      },
      spec: podSpec(opts.arch, Math.max(opts.ttlSeconds, 24 * 3600 + opts.ttlSeconds + 600), {
        terminationGracePeriodSeconds: 300,
        ...(initContainers.length ? { initContainers } : {}),
        containers: [
          {
            name: "sandbox",
            image: opts.image,
            command: ["bash", "/run/sbx-runtime/launch.sh", "--standby", String(opts.ttlSeconds), String(config.diskGiB)],
            env: [
              { name: "SBX_RUNTIME_DIR", value: "/run/sbx-runtime" },
              ...(podTokenHash ? [{ name: "SBX_AGENT_TOKEN_HASH", value: podTokenHash }] : []),
            ],
            securityContext: { privileged: true },
            resources: { requests: resources, limits: resources },
            volumeMounts: [
              { name: "disk", mountPath: "/sbx-disk-backing" },
              { name: "runtime", mountPath: "/run/sbx-runtime", readOnly: true },
            ],
          },
        ],
        volumes: [
          { name: "disk", emptyDir: { sizeLimit: `${config.diskGiB}Gi` } },
          { name: "runtime", configMap: { name: runtimeConfigMapName, defaultMode: 0o755 } },
        ],
      }),
    }
  }
  const writeKubeconfig = async (): Promise<void> => {
    if (k8s) {
      await k8s.writeKubeconfig()
      return
    }
    const cluster = await aws.describeCluster(config.cluster)
    if (!cluster?.endpoint || !cluster.certificateAuthority?.data) throw fail(`EKS cluster ${config.cluster} has no address yet`)
    mkdirSync(join(STATE_DIR, "nitro"), { recursive: true, mode: 0o700 })
    const kubeconfig = {
      apiVersion: "v1",
      kind: "Config",
      "current-context": "sbx",
      clusters: [{ name: "sbx", cluster: { server: cluster.endpoint, "certificate-authority-data": cluster.certificateAuthority.data } }],
      users: [{ name: "sbx", user: { tokenFile } }],
      contexts: [{ name: "sbx", context: { cluster: "sbx", user: "sbx" } }],
    }
    const tmp = `${ownKubeconfig}.${process.pid}`
    writeFileSync(tmp, JSON.stringify(kubeconfig), { mode: 0o600 })
    renameSync(tmp, ownKubeconfig)
  }
  /** When the kept token was written; 0 when there is none. */
  const tokenAt = () => (existsSync(tokenFile) ? statSync(tokenFile).mtimeMs : 0)
  let signingIn: Promise<void> | undefined
  /** `refusedAt`: the token written then was refused, so only one from after it will do. */
  const signIn = async (refusedAt?: number): Promise<void> => {
    if (k8s) {
      await k8s.signIn(refusedAt)
      return
    }
    const good = () => (refusedAt === undefined ? Date.now() - tokenAt() < TOKEN_KEPT_MS : tokenAt() > refusedAt)
    // Another call of this process may be signing in right now: what it brings may do.
    if (signingIn) await signingIn.catch(() => undefined)
    if (existsSync(ownKubeconfig) && good()) return
    await (signingIn ??= (async () => {
      if (!existsSync(ownKubeconfig)) await writeKubeconfig()
      const token = await aws.eksToken(config.cluster, { forceRefresh: refusedAt !== undefined })
      mkdirSync(join(STATE_DIR, "nitro"), { recursive: true, mode: 0o700 })
      const tmp = `${tokenFile}.${process.pid}`
      writeFileSync(tmp, token, { mode: 0o600 })
      renameSync(tmp, tokenFile)
    })().finally(() => (signingIn = undefined)))
  }
  const kubeFlags = async (refusedAt?: number): Promise<string[]> => {
    if (theirs) return [...(config.kubeconfig ? ["--kubeconfig", config.kubeconfig] : []), ...(config.kubeContext ? ["--context", config.kubeContext] : [])]
    await signIn(refusedAt)
    return ["--kubeconfig", ownKubeconfig]
  }
  const REFUSED = /Unauthorized|must be logged in to the server/i
  /**
   * Run kubectl with the way in to the cluster. When the cluster refuses the kept token, sign in
   * again and run it once more; a kubeconfig of the person's own is theirs to keep signed in.
   */
  const signedIn = async <A>(run: (flags: string[]) => Promise<A>, refused: (result: A) => boolean, refusal: (error: unknown) => boolean = () => false): Promise<A> => {
    const flags = await kubeFlags()
    const used = tokenAt()
    const again = async () => run(await kubeFlags(used))
    try {
      const result = await run(flags)
      return !theirs && refused(result) ? await again() : result
    } catch (error) {
      if (theirs || !refusal(error)) throw error
      return again()
    }
  }
  const resolveAgentTarget = async (
    podName: string,
    running?: Pick<Running, "pod" | "nodeName" | "podIp" | "agentNonce">,
  ): Promise<{ readonly target: AgentTarget; readonly client: AgentClient } | null> => {
    const metaHit = podRuntimeMeta.get(podName)
    let podIp = running?.podIp ?? metaHit?.podIp
    let agentNonce = running?.agentNonce ?? metaHit?.agentNonce
    let nodeName = running?.nodeName ?? metaHit?.nodeName
    if (!podIp || !agentNonce) {
      const sched = schedulerClient()
      const cachedPod = sched?.waitForPod ? await sched.waitForPod(clusterKey, podName, () => true, 0).catch(() => null) : null
      if (cachedPod) {
        podIp ??= String(cachedPod.podIP ?? cachedPod.status?.podIP ?? "") || undefined
        agentNonce ??= String(cachedPod.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "") || undefined
        nodeName ??= typeof cachedPod.spec?.nodeName === "string" ? cachedPod.spec.nodeName : undefined
      }
    }
    if (!podIp || !agentNonce) return null
    const info = await loadSharedProxyInfo()
    const masterKey = info?.agentMasterKey
    if (!masterKey) return null
    const sched = schedulerClient()
    const nodeInternalIp =
      (nodeName ? sched?.getNodeInternalIp?.(clusterKey, nodeName) ?? lastNodeInternalIpByNode[nodeName] : undefined) ??
      (nodeName ? pickReadyNodeProxy(nodeName)?.nodeInternalIp : undefined)
    let gatewayPodName = pickReadyNodeProxy(nodeName)?.podName
    if (!gatewayPodName && !nodeInternalIp && k8s) {
      const listed = await k8s
        .list("pod", { labelSelector: `sbxctl.dev/app=${config.app},${ROLE}=node-proxy` })
        .then((r) => r.items)
        .catch(() => [])
      const { nodeProxyByNode } = collectProxyPodsByNode(listed.map(projectPod), new Map(), config.app)
      updateCachedProxyMaps(nodeProxyByNode, {})
      gatewayPodName = pickReadyNodeProxy(nodeName)?.podName
    }
    if (!nodeInternalIp && !gatewayPodName && !transport.agentClient) return null
    const { podToken } = derivePodAgentToken(masterKey, ns, podName, agentNonce)
    return {
      target: {
        clusterKey,
        podIp,
        podToken,
        ...(nodeInternalIp ? { nodeInternalIp } : {}),
        ...(gatewayPodName ? { gatewayPodName } : {}),
      },
      client: getAgentClient(masterKey),
    }
  }

  const openDirectTunnel = async (running: Running, port: number): Promise<DirectTunnel | null> => {
    const resolved = await resolveAgentTarget(running.pod, running)
    if (!resolved) return null
    try {
      return await resolved.client.openTunnel(resolved.target, port)
    } catch (cause) {
      if (cause instanceof AgentRequestError && (cause.status === 401 || cause.status === 403)) {
        invalidateSharedProxyInfo()
        const refreshed = await resolveAgentTarget(running.pod, running)
        if (refreshed) {
          try {
            return await refreshed.client.openTunnel(refreshed.target, port)
          } catch {
            return null
          }
        }
      }
      return null
    }
  }

  const bridgeAgentTunnelLoopback = async (
    open: () => Promise<DirectTunnel>,
  ): Promise<number | null> => {
    let preopened: DirectTunnel
    try {
      preopened = await open()
    } catch {
      return null
    }
    let first: DirectTunnel | null = preopened
    const bridge = (socket: Socket, tunnel: DirectTunnel) => {
      const closeBoth = () => {
        if (!socket.destroyed) socket.end()
        tunnel.close()
      }
      tunnel.onData((chunk) => {
        if (!socket.destroyed) socket.write(chunk)
      })
      tunnel.onClose(() => {
        if (!socket.destroyed) socket.end()
      })
      socket.on("data", (data: Buffer) => tunnel.send(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)))
      socket.on("end", closeBoth)
      socket.on("error", closeBoth)
      socket.on("close", closeBoth)
    }
    const server = createServer((socket) => {
      if (first) {
        const tunnel = first
        first = null
        bridge(socket, tunnel)
        return
      }
      socket.pause()
      void open()
        .then((tunnel) => {
          bridge(socket, tunnel)
          socket.resume()
        })
        .catch(() => socket.destroy())
    })
    try {
      const localPort = await new Promise<number>((resolve, reject) => {
        server.once("error", reject)
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address()
          if (!addr || typeof addr === "string") reject(new Error("failed to bind local agent tunnel listener"))
          else resolve(addr.port)
        })
      })
      server.unref()
      return localPort
    } catch {
      preopened.close()
      server.close()
      return null
    }
  }

  /** A port-forward to a pod on loopback: direct `AgentClient` WS tunnel first, then K8s WS portforward, falling back to `kubectl port-forward`. */
  const forward = async (pod: string, port: number, running?: Running): Promise<number> => {
    const resolved = await resolveAgentTarget(pod, running)
    if (resolved) {
      const local = await bridgeAgentTunnelLoopback(() => resolved.client.openTunnel(resolved.target, port))
      if (local !== null) return local
    }
    if (k8s?.portForward) {
      const wsForward = await k8s.portForward(pod, port)
      if (!wsForward.fallbackToKubectl && wsForward.localPort !== undefined) {
        return wsForward.localPort
      }
    }
    return signedIn(
      (flags) => transport.forward("kubectl", [...flags, "-n", ns, "port-forward", "--address", "127.0.0.1", `pod/${pod}`, `:${port}`]),
      () => false,
      (error) => REFUSED.test(error instanceof Error ? error.message : String(error)),
    )
  }

  const kubectl = async (args: ReadonlyArray<string>, options: { input?: string; timeoutMs?: number; namespaced?: boolean; onStdout?: (text: string) => void } = {}) => {
    const done = await signedIn(
      (flags) =>
        transport.exec("kubectl", [...flags, ...(options.namespaced === false ? [] : ["-n", ns]), ...args], {
          ...(options.input !== undefined ? { input: options.input } : {}),
          ...(options.onStdout ? { onStdout: options.onStdout } : {}),
          timeoutMs: options.timeoutMs ?? 60_000,
        }),
      (result) => result.code !== 0 && REFUSED.test(result.stderr),
    )
    if (done.code === -1 && done.stderr.includes("ENOENT")) throw fail("kubectl is not installed (or not on PATH)")
    return done
  }
  /** kubectl that must succeed: fails with what it said. */
  const kube = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs?: number } = {}) => {
    const done = await kubectl(args, options)
    if (done.code !== 0) throw fail(`${what}: ${lastLine(done.stderr) || `kubectl exit ${done.code}`}`)
    return done.stdout
  }
  const get = async (kind: string, name: string, namespace?: string): Promise<KubeObject | null> => {
    if (k8s) return k8s.get(kind, name, namespace)
    const args = namespace ? ["get", kind, "-n", namespace, name, "-o", "json"] : ["get", kind, name, "-o", "json"]
    const done = await kubectl(args, namespace === "" || namespace !== undefined ? { namespaced: false } : {})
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
    if (k8s) {
      try {
        await Promise.all(objects.map((o) => k8s.createOrApply(o)))
        return ""
      } catch (cause) {
        if (cause instanceof KubeStatusError) throw fail(`${what}: ${cause.message}`)
        throw cause
      }
    }
    return kube(what, ["apply", "-f", "-"], { input: JSON.stringify({ apiVersion: "v1", kind: "List", items: objects }) })
  }

  const runPodExec = async (
    podName: string,
    container: string,
    commandVec: ReadonlyArray<string>,
    options: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void; maxRetries?: number },
  ): Promise<ExecResult> => {
    const cmdArgs = ["exec", "-i", podName, "-c", container, "--", ...commandVec]
    const maxRetries = options.maxRetries ?? 5
    const execBackoffs = [25, 50, 100, 150, 200]
    for (let attempt = 0; ; attempt++) {
      let emittedStdout = false
      const onStdout = options.onStdout
        ? (text: string) => {
            if (text.length > 0) emittedStdout = true
            options.onStdout!(text)
          }
        : undefined
      if (k8s?.exec) {
        const wsRes = await k8s.exec(podName, container, commandVec, {
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          ...(onStdout ? { onStdout } : {}),
          timeoutMs: options.timeoutMs,
        })
        if (!wsRes.fallbackToKubectl) {
          const transient =
            TRANSIENT_EXEC_RE.test(wsRes.stderr) || (wsRes.upgradeStatus !== undefined && TRANSIENT_UPGRADE_STATUSES.has(wsRes.upgradeStatus))
          if (wsRes.code === 0 || emittedStdout || wsRes.stdout.length > 0 || attempt >= maxRetries || !transient) {
            return { code: wsRes.code, stdout: wsRes.stdout, stderr: wsRes.stderr }
          }
          await transport.sleep(execBackoffs[Math.min(attempt, execBackoffs.length - 1)]!)
          continue
        }
      }
      const res = await kubectl(cmdArgs, {
        ...(options.stdin !== undefined ? { input: options.stdin } : {}),
        ...(onStdout ? { onStdout } : {}),
        timeoutMs: options.timeoutMs,
      })
      if (res.code === 0 || emittedStdout || res.stdout.length > 0 || attempt >= maxRetries || !TRANSIENT_EXEC_RE.test(res.stderr)) {
        return res
      }
      await transport.sleep(execBackoffs[Math.min(attempt, execBackoffs.length - 1)]!)
    }
  }

  const tryAgentExec = async (
    podName: string,
    cmd: ReadonlyArray<string>,
    inSandbox: boolean,
    options: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void },
    running?: Pick<Running, "pod" | "nodeName" | "podIp" | "agentNonce">,
  ): Promise<ExecResult | null> => {
    let emittedOutput = false
    let capturedStdout = ""
    const onStdout = (chunk: string) => {
      if (chunk.length > 0) emittedOutput = true
      capturedStdout += chunk
      options.onStdout?.(chunk)
    }
    // Give HTTP transport +10s grace over `req.timeoutMs` so agent.py's clean `{"t":"x","code":124}` arrives first.
    const transportTimeoutMs = options.timeoutMs > 0 ? options.timeoutMs + 10_000 : undefined
    const runOnce = async (): Promise<ExecResult | null> => {
      const resolved = await resolveAgentTarget(podName, running)
      if (!resolved) return null
      const res = await resolved.client.exec(
        resolved.target,
        {
          cmd,
          inSandbox,
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          timeoutMs: options.timeoutMs,
        },
        {
          onStdout,
          ...(transportTimeoutMs !== undefined ? { timeoutMs: transportTimeoutMs } : {}),
        },
      )
      return { code: res.exitCode, stdout: res.stdout, stderr: res.stderr }
    }
    try {
      return await runOnce()
    } catch (cause) {
      if (!emittedOutput && cause instanceof AgentRequestError && (cause.status === 401 || cause.status === 403)) {
        invalidateSharedProxyInfo()
        try {
          return await runOnce()
        } catch (retryCause) {
          if (!emittedOutput && retryCause instanceof AgentUnavailableError) return null
          throw retryCause
        }
      }
      // Only fall back to K8s WS exec when the gateway/agent was unreachable BEFORE any output was emitted;
      // never double-execute a command that already started streaming or timed out!
      if (!emittedOutput && cause instanceof AgentUnavailableError) return null
      if (cause instanceof Error && cause.name === "TimeoutError") {
        return { code: 124, stdout: capturedStdout, stderr: `agent exec timed out after ${Math.round(options.timeoutMs / 1000)}s` }
      }
      throw cause
    }
  }

  /** A command in a pod. A sandbox's own runs in the sandbox's filesystem (guest/launch.sh), not the pod's. */
  const execIn = async (
    podName: string,
    container: string,
    command: string,
    options: ExecOptions = {},
    running?: Pick<Running, "pod" | "nodeName" | "podIp" | "agentNonce">,
  ): Promise<ExecResult> => {
    const timeoutMs = (options.timeoutSeconds ?? 120) * 1000
    if (container === "sandbox") {
      const viaAgent = await tryAgentExec(
        podName,
        ["bash", "-c", command],
        true,
        {
          timeoutMs,
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          ...(options.onStdout ? { onStdout: options.onStdout } : {}),
        },
        running,
      )
      if (viaAgent) return viaAgent
    }
    return runPodExec(podName, container, [...(container === "sandbox" ? IN_SANDBOX : []), "bash", "-c", command], {
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout } : {}),
      timeoutMs,
    })
  }

  /** Fast direct exec path skipping preflight GET and retries; tries `AgentClient` first (0 EKS calls), then K8s WS exec. */
  const directExec = async (id: string, command: string, options: ExecOptions = {}): Promise<ExecResult | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const timeoutMs = (options.timeoutSeconds ?? 120) * 1000
    const viaAgent = await tryAgentExec(parsed.pod, ["bash", "-c", command], true, {
      timeoutMs,
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout } : {}),
    })
    if (viaAgent) return viaAgent
    if (!k8s?.exec) return null
    let emittedStdout = false
    const onStdout = options.onStdout
      ? (text: string) => {
          if (text.length > 0) emittedStdout = true
          options.onStdout!(text)
        }
      : undefined
    const res = await k8s.exec(parsed.pod, "sandbox", [...IN_SANDBOX, "bash", "-c", command], {
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(onStdout ? { onStdout } : {}),
      timeoutMs,
    })
    if (res.fallbackToKubectl) return null
    if ((res.upgradeStatus === 404 || res.upgradeStatus === 400) && !emittedStdout && res.stdout.length === 0) {
      return null
    }
    return { code: res.code, stdout: res.stdout, stderr: res.stderr }
  }

  const admitEdgePerson = async (
    running: Running,
    person: string,
    creds: { readonly token: string; readonly login: string },
  ): Promise<void> => {
    const nodeName = running.nodeName ?? podRuntimeMeta.get(running.pod)?.nodeName
    if (!nodeName) throw fail(`cannot admit ${person} on ${running.pod}: hosting node is unknown`)
    const proxy = await lookupProxyForNode("node-proxy", nodeName, undefined, 5_000)
    if (!proxy) throw fail(`cannot admit ${person} on ${running.pod}: node-proxy not found on ${nodeName}`)
    const sid = proxySessionId(running.pod, running.boot)
    const target: SharedProxyTarget = { podName: proxy.podName, ...(proxy.podIp ? { podIp: proxy.podIp } : {}), port: 8445 }
    await withProxyAuthRetry((_info, client) => client.patchEdgePerson(target, sid, person, creds))
    // Keep in-memory session record updated so a DaemonSet restart re-sync preserves admitted people.
    const active = activeNodeSessions.get(sid)
    if (active) {
      const edge = active.payload.edge as Record<string, any> | undefined
      if (edge) {
        edge.github ??= { domains: [], people: {} }
        edge.github.people ??= {}
        edge.github.people[person] = { token: creds.token, login: creds.login }
      }
    }
  }

  // ---------------------------------------------------------------- what a sandbox is made of

  const meta = (name: string, pod: string, role: string, more: Record<string, string> = {}) => ({
    name,
    namespace: ns,
    labels: { "sbxctl.dev/app": config.app, [SANDBOX]: pod, [ROLE]: role, ...more },
  })

  /** What every sandbox/standby/hold pod has: its own microVM, an end, and no token for the cluster's API. */
  const podSpec = (arch: string, lifetimeSeconds: number, more: KubeObject): KubeObject => ({
    runtimeClassName: config.runtimeClass,
    restartPolicy: "Never",
    automountServiceAccountToken: false,
    enableServiceLinks: false,
    nodeSelector: { "kubernetes.io/arch": arch },
    ...(lifetimeSeconds > 0 ? { activeDeadlineSeconds: lifetimeSeconds } : {}),
    ...more,
  })
  /**
   * Trusted sbxctl-authored companion pods (sidecars, egress, snapshot): zero user code, behind
   * `fence(pod)` NetworkPolicy (same trust model as `sbx-blob-cache`). Omitting `runtimeClassName`
   * avoids booting a separate 2-5s Nitro microVM per companion while keeping the untrusted sandbox
   * pod strictly inside `isolated-sandbox`.
   */
  const companionPodSpec = (arch: string, lifetimeSeconds: number, more: KubeObject): KubeObject => ({
    restartPolicy: "Never",
    automountServiceAccountToken: false,
    enableServiceLinks: false,
    nodeSelector: { "kubernetes.io/arch": arch },
    ...(lifetimeSeconds > 0 ? { activeDeadlineSeconds: lifetimeSeconds } : {}),
    ...more,
  })
  /** Auto Mode moves pods to pack nodes tighter. A pod that is not restarted must stay where it is. */
  const STAY = { "karpenter.sh/do-not-disrupt": "true" }
  /** AWS Nitro Sandboxes default to 100M / 1500 PPS / 400M overlay disk; raise throttles to 2G. */
  const SANDBOX_THROTTLES = {
    "sandbox.amazonaws.com/ingress-bandwidth": "2G",
    "sandbox.amazonaws.com/egress-bandwidth": "2G",
    "sandbox.amazonaws.com/ingress-packets-per-second": "200000",
    "sandbox.amazonaws.com/egress-packets-per-second": "200000",
    "sandbox.amazonaws.com/overlay-disk-bandwidth": "2G",
    "sandbox.amazonaws.com/overlay-disk-iops": "6000",
  } as const
  const POD_ANNOTATIONS = { ...STAY, ...SANDBOX_THROTTLES }

  const sidecarObjects = async (pod: string, side: SidecarSpec, image: string, arch: string, lifetimeSeconds: number): Promise<KubeObject[]> => {
    const name = `${pod}-${k8sName(side.name)}`
    const values: Record<string, string> = { ...(side.env ?? {}) }
    const secretMaps = await Promise.all((side.secrets ?? []).map((secret) => aws.readSecret(secret)))
    for (const map of secretMaps) Object.assign(values, map)
    const ports = side.ports?.length ? side.ports : [443]
    const token = side.identityToken
      ? { volumes: [{ name: "identity", projected: { sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 3600, path: "token" } }] } }] }
      : {}
    return [
      { apiVersion: "v1", kind: "Secret", metadata: meta(name, pod, "sidecar"), type: "Opaque", stringData: values },
      { apiVersion: "v1", kind: "Service", metadata: meta(name, pod, "sidecar"), spec: { selector: { "sbxctl.dev/pod": name }, ports: ports.map((p) => ({ name: `p-${p}`, port: p, targetPort: p })) } },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, pod, "sidecar", { "sbxctl.dev/pod": name }), annotations: POD_ANNOTATIONS },
        spec: companionPodSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          ...(side.identityToken ? { serviceAccountName: config.sidecarServiceAccount } : {}),
          containers: [
            {
              name: "sidecar",
              image,
              command: [...side.command],
              envFrom: [{ secretRef: { name } }],
              ...(side.identityToken ? { env: [{ name: "SBX_IDENTITY_TOKEN_FILE", value: "/var/run/sbx-identity/token" }], volumeMounts: [{ name: "identity", mountPath: "/var/run/sbx-identity", readOnly: true }] } : {}),
              ports: ports.map((containerPort) => ({ containerPort })),
              resources: { requests: { cpu: "250m", memory: `${side.memoryMiB}Mi` }, limits: { memory: `${side.memoryMiB}Mi` } },
            },
          ],
          ...token,
        }),
      },
    ]
  }

  /** The egress proxy, and the certificate the sandbox is to trust. The rules' secrets and the
   * certificate authority's key go to the proxy's pod only. */
  const egressObjects = async (pod: string, request: CreateRequest, arch: string, lifetimeSeconds: number, preCa?: CaPair) => {
    const name = `${pod}-egress`
    const [routes, ca] = await Promise.all([
      aws.resolveEgressRoutes(request.spec.egress),
      preCa ? Promise.resolve(preCa) : generateEphemeralCaAsync(`${pod} egress`),
    ])
    const objects: KubeObject[] = [
      {
        apiVersion: "v1",
        kind: "Secret",
        metadata: meta(name, pod, "egress"),
        type: "Opaque",
        stringData: { "config.json": JSON.stringify({ listen: "0.0.0.0", port: 443, ca_cert: ca.caCert, ca_key: ca.caKey, routes }), "egress.py": egressPy },
      },
      { apiVersion: "v1", kind: "Service", metadata: meta(name, pod, "egress"), spec: { selector: { "sbxctl.dev/pod": name }, ports: [{ name: "https", port: 443, targetPort: 443 }] } },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, pod, "egress", { "sbxctl.dev/pod": name }), annotations: POD_ANNOTATIONS },
        spec: companionPodSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          containers: [
            {
              name: "egress",
              image: EGRESS_IMAGE,
              command: ["python3", "/etc/sbx-egress/egress.py", "/etc/sbx-egress/config.json"],
              volumeMounts: [{ name: "config", mountPath: "/etc/sbx-egress", readOnly: true }],
              resources: { requests: { cpu: "250m", memory: "256Mi" }, limits: { memory: "256Mi" } },
            },
          ],
          volumes: [{ name: "config", secret: { secretName: name } }],
        }),
      },
    ]
    return { name, domains: Object.keys(routes), certificate: ca.caCert, caHash: ca.caHash, objects }
  }

  const buildDirectRestoreJson = async (
    bucket: string,
    restore: SnapshotManifest | undefined,
    blobCacheInfo: { readonly url: string; readonly key: string } | null,
    extraLayers: ReadonlyArray<{
      readonly name: string
      readonly phase: "sync" | "async"
      readonly targetDir: string
      readonly dataKey: string
      readonly compression: string
      readonly sizeBytes: number
    }> = [],
    options?: {
      readonly targetNode?: string
      readonly resolvePeerUrl?: (key: string) => string | undefined | Promise<string | undefined>
    },
  ): Promise<string> => {
    if (!restore && !extraLayers.length) return ""
    const isDelta = restore?.kind === "delta" && Boolean(restore.base)
    const basePart = restore
      ? isDelta
        ? restore.base!
        : { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
      : undefined
    const deltaPart =
      restore && isDelta
        ? { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
        : undefined
    const dockerPart = restore?.dockerKey
      ? {
          dataKey: restore.dockerKey,
          compression: restore.dockerCompression ?? restore.compression,
          sizeBytes: restore.dockerSizeBytes ?? 0,
        }
      : undefined

    const signPart = async (part: { readonly dataKey: string; readonly compression: string; readonly sizeBytes: number }) => {
      const s3Url = aws.presignS3Get ? await aws.presignS3Get(bucket, part.dataKey, 300) : null
      const cacheUrl = blobCacheInfo ? signBlobCacheUrl(blobCacheInfo, "GET", part.dataKey, 300) : ""
      const cacheWarmUrl = blobCacheInfo && s3Url ? signBlobCacheUrl(blobCacheInfo, "WARM", part.dataKey, 300, s3Url) : ""
      let peerUrl = ""
      let peerExp = ""
      let peerSig = ""
      if (blobCacheInfo) {
        if (options?.resolvePeerUrl) {
          peerUrl = (await options.resolvePeerUrl(part.dataKey)) ?? ""
        } else {
          const peer = await schedulerClient()?.findPeerBlobHost?.(clusterKey, part.dataKey, options?.targetNode, config.app)
          if (peer?.podIp) {
            peerUrl = signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", part.dataKey, 300)
          }
        }
        if (peerUrl) {
          const binding = signBlobCachePeerBinding(blobCacheInfo.key, part.dataKey, peerUrl, 300)
          peerExp = binding.peerExp
          peerSig = binding.peerSig
        }
      }
      return {
        compression: part.compression,
        sizeBytes: part.sizeBytes,
        ...(cacheUrl ? { cacheUrl } : {}),
        ...(peerUrl ? { peerUrl, peerExp, peerSig } : {}),
        ...(s3Url ? { s3Url } : {}),
        ...(cacheWarmUrl ? { cacheWarmUrl } : {}),
      }
    }

    const [base, delta, docker, signedExtra] = await Promise.all([
      basePart ? signPart(basePart) : Promise.resolve(undefined),
      deltaPart ? signPart(deltaPart) : Promise.resolve(undefined),
      dockerPart ? signPart(dockerPart) : Promise.resolve(undefined),
      Promise.all(
        extraLayers.map(async (layer): Promise<DirectRestoreLayer | null> => {
          const signed = await signPart(layer)
          if (!signed.cacheUrl && !signed.s3Url) return null
          return {
            name: layer.name,
            phase: layer.phase,
            targetDir: layer.targetDir,
            ...signed,
          }
        }),
      ),
    ])
    const layers: DirectRestoreLayer[] = []
    if (base && (base.cacheUrl || base.s3Url)) {
      layers.push({ name: "base", phase: "sync", targetDir: "base", ...base })
    }
    if (delta && (delta.cacheUrl || delta.s3Url)) {
      // Delta archive already contains top-level `upper/`, so it extracts at disk root (`.`).
      layers.push({ name: "delta", phase: "sync", targetDir: ".", ...delta })
    }
    if (docker && (docker.cacheUrl || docker.s3Url)) {
      // Docker archive already contains top-level `docker/`, so it extracts at disk root (`.`).
      layers.push({ name: "docker", phase: "sync", targetDir: ".", ...docker })
    }
    for (const extra of signedExtra) if (extra) layers.push(extra)
    if (!layers.length) return ""
    return JSON.stringify({
      ...(base && (base.cacheUrl || base.s3Url) ? { base } : {}),
      ...(delta && (delta.cacheUrl || delta.s3Url) ? { delta } : {}),
      ...(docker && (docker.cacheUrl || docker.s3Url) ? { docker } : {}),
      ...(blobCacheInfo ? { pullThrough: true } : {}),
      layers,
    })
  }

  const preferNodeAffinity = (nodeName?: string): KubeObject =>
    nodeName
      ? {
          affinity: {
            nodeAffinity: {
              preferredDuringSchedulingIgnoredDuringExecution: [
                {
                  weight: 100,
                  preference: {
                    matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: [nodeName] }],
                  },
                },
              ],
            },
          },
        }
      : {}

  const withPreferNode = (obj: KubeObject, nodeName?: string): KubeObject =>
    obj.kind === "Pod" && nodeName ? { ...obj, spec: { ...obj.spec, ...preferNodeAffinity(nodeName) } } : obj

  /** Resolve a sandbox start `ImageSpec` (including `[image] base` and `prebuilt`) to its container image URI, arch, and optional S3 snapshot manifest. */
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
    let arch = defaultArch
    if (imgSpec.prebuilt) {
      const parsed = parsePrebuiltId(imgSpec.prebuilt)
      if (!parsed) throw fail(`${imgSpec.prebuilt} is not an image or snapshot of the nitro provider`)
      if (parsed.kind === "image") {
        arch = parsed.arch
        if (imgSpec.steps.length) {
          const derived = { base: parsed.uri, prebuilt: parsed.uri, steps: imgSpec.steps }
          const image = (images.find ? await images.find(derived, `linux/${arch}`) : null) ?? (await images.ensure(derived, `linux/${arch}`, announce))
          return { image, arch }
        }
        return { image: parsed.uri, arch }
      }
      const manifest = await (async () => {
        if (prefetched?.prebuiltManifest) {
          const mRes = await prefetched.prebuiltManifest
          if (!mRes.ok) throw mRes.error
          return mRes.value
        }
        const resolvedBucket = await (prefetched?.bucket ?? aws.snapshotBucket())
        return aws.readSnapshotManifest(resolvedBucket, parsed.id)
      })()
      if (!manifest) {
        const resolvedBucket = await (prefetched?.bucket ?? aws.snapshotBucket())
        throw fail(`prebuilt snapshot ${parsed.id} is gone from s3://${resolvedBucket}`)
      }
      arch = manifest.arch || arch
      if (imgSpec.steps.length) {
        const derived = { base: manifest.image, prebuilt: manifest.image, steps: imgSpec.steps }
        const image = (images.find ? await images.find(derived, `linux/${arch}`) : null) ?? (await images.ensure(derived, `linux/${arch}`, announce))
        return { image, arch, restore: manifest }
      }
      return { image: manifest.image, arch, restore: manifest }
    }
    if (prefetched?.mainFind) {
      const found = await prefetched.mainFind
      if (!found.ok) throw found.error
      if (found.value) return { image: found.value, arch }
    }
    return { image: await images.ensure(imgSpec, `linux/${arch}`, announce), arch }
  }

  const buildRestoreParts = (restore?: SnapshotManifest) => {
    const isDelta = restore?.kind === "delta" && Boolean(restore.base)
    const restoreBase = restore
      ? isDelta
        ? restore.base!
        : { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
      : undefined
    const restoreDelta =
      restore && isDelta
        ? { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
        : undefined
    const restoreDocker = restore?.dockerKey
      ? {
          key: restore.dockerKey,
          compression: restore.dockerCompression ?? restore.compression,
          size_bytes: restore.dockerSizeBytes ?? 0,
          owner: restore.dockerOwner ?? restore.id,
          digest: restore.dockerDigest ?? "",
        }
      : undefined
    const restoreJson = restoreBase
      ? JSON.stringify({
          base: { compression: restoreBase.compression },
          ...(restoreDelta ? { delta: { compression: restoreDelta.compression } } : {}),
          ...(restoreDocker ? { docker: { compression: restoreDocker.compression } } : {}),
        })
      : ""
    const restoreMetaJson = JSON.stringify({
      has_base: Boolean(restoreBase),
      ...(restoreBase ? { base_id: restoreBase.id } : {}),
      base_bytes: restoreBase?.sizeBytes ?? 0,
      has_docker: Boolean(restoreDocker),
      docker_digest: restoreDocker?.digest ?? "",
    })
    return { restoreBase, restoreDelta, restoreDocker, restoreJson, restoreMetaJson }
  }

  const buildSnapshotSessionPayload = (opts: {
    readonly sessionId: string
    readonly podName: string
    readonly podUid: string
    readonly podIp: string
    readonly boot: string
    readonly sandboxName: string
    readonly image: string
    readonly arch: string
    readonly bucket: string
    readonly token: string
    readonly exitId: string
    readonly lifetimeSeconds: number
    readonly restore?: SnapshotManifest
  }): Record<string, unknown> => {
    const { restoreBase, restoreDelta, restoreDocker } = buildRestoreParts(opts.restore)
    return {
      sessionId: opts.sessionId,
      podName: opts.podName,
      podUid: opts.podUid,
      podIp: opts.podIp,
      boot: opts.boot,
      sandbox: opts.sandboxName,
      image: opts.image,
      arch: opts.arch,
      bucket: opts.bucket,
      region: config.region,
      token: opts.token,
      exitId: opts.exitId,
      ttlSeconds: opts.lifetimeSeconds > 0 ? Math.min(opts.lifetimeSeconds, 86_400) : 86_400,
      ...(restoreBase
        ? {
            restoreBase: {
              id: restoreBase.id,
              dataKey: restoreBase.dataKey,
              compression: restoreBase.compression,
              sizeBytes: restoreBase.sizeBytes,
            },
          }
        : {}),
      ...(restoreDelta
        ? {
            restoreDelta: {
              id: restoreDelta.id,
              dataKey: restoreDelta.dataKey,
              compression: restoreDelta.compression,
              sizeBytes: restoreDelta.sizeBytes,
            },
          }
        : {}),
      ...(restoreDocker
        ? {
            restoreDocker: {
              key: restoreDocker.key,
              compression: restoreDocker.compression,
              sizeBytes: restoreDocker.size_bytes,
              owner: restoreDocker.owner,
              digest: restoreDocker.digest,
            },
          }
        : {}),
    }
  }

  const buildNodeProxySessionPayload = async (opts: {
    readonly sessionId: string
    readonly podName: string
    readonly podUid: string
    readonly podIp: string
    readonly sandboxName: string
    readonly lifetimeSeconds: number
    readonly edgeSidecar?: SidecarSpec
    readonly placeholderAkid?: string
    readonly egressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
  }): Promise<Record<string, unknown>> => {
    let edge: Record<string, unknown> | undefined
    if (opts.edgeSidecar) {
      const secretNames = opts.edgeSidecar.secrets ?? []
      const secretEntries = await Promise.all(
        secretNames.map(async (s) => [s, await aws.readSecret(s)] as const),
      )
      const merged: Record<string, string> = { ...(opts.edgeSidecar.env ?? {}) }
      for (const [, map] of secretEntries) Object.assign(merged, map)

      const intercept = (opts.edgeSidecar.env?.SBX_INTERCEPT ?? "amazonaws.com")
        .split(",")
        .map((d) => d.trim())
        .filter(Boolean)
      const ghDomains = (opts.edgeSidecar.env?.SBX_GITHUB_DOMAINS ?? "")
        .split(",")
        .map((d) => d.trim())
        .filter(Boolean)
      const people: Record<string, { readonly token: string; readonly login: string }> = {}
      for (const [secName, map] of secretEntries) {
        if (!secName.startsWith("sbx-github-")) continue
        const person = secName.slice("sbx-github-".length)
        const upper = person.toUpperCase().replace(/[^A-Z0-9]/g, "_")
        const token = map[`SBX_GH_TOKEN_${upper}`]
        if (token) {
          people[person] = { token, login: map[`SBX_GH_LOGIN_${upper}`] || "x-access-token" }
        }
      }
      for (const [k, v] of Object.entries(merged)) {
        if (!k.startsWith("SBX_GH_TOKEN_") || !v) continue
        const suffix = k.slice("SBX_GH_TOKEN_".length)
        const already = Object.keys(people).some((p) => p.toUpperCase().replace(/[^A-Z0-9]/g, "_") === suffix)
        if (!already) {
          people[suffix.toLowerCase()] = { token: v, login: merged[`SBX_GH_LOGIN_${suffix}`] || "x-access-token" }
        }
      }

      const roleArn = opts.edgeSidecar.env?.AWS_ROLE_ARN || merged.AWS_ROLE_ARN || undefined
      const awsRegion = opts.edgeSidecar.env?.AWS_REGION || merged.AWS_REGION || config.region
      const staticKeys =
        !roleArn && merged.AWS_ACCESS_KEY_ID && merged.AWS_SECRET_ACCESS_KEY
          ? {
              accessKeyId: merged.AWS_ACCESS_KEY_ID,
              secretAccessKey: merged.AWS_SECRET_ACCESS_KEY,
              ...(merged.AWS_SESSION_TOKEN ? { sessionToken: merged.AWS_SESSION_TOKEN } : {}),
            }
          : undefined

      edge = {
        caCertPem: merged.SBX_CA_CERT ?? "",
        caKeyPem: merged.SBX_CA_KEY ?? "",
        intercept,
        aws: {
          region: awsRegion,
          placeholderAkid: opts.placeholderAkid ?? "AKIASBXPLACEHOLDER00",
          ...(roleArn ? { roleArn } : {}),
          ...(staticKeys ? { staticKeys } : {}),
        },
        ...(ghDomains.length || Object.keys(people).length
          ? { github: { domains: ghDomains, people } }
          : {}),
      }
    }

    const egress =
      opts.egressRoutes && Object.keys(opts.egressRoutes).length > 0
        ? { routes: opts.egressRoutes }
        : undefined

    return {
      sessionId: opts.sessionId,
      podName: opts.podName,
      podUid: opts.podUid,
      podIp: opts.podIp,
      sandbox: opts.sandboxName,
      ttlSeconds: opts.lifetimeSeconds > 0 ? Math.min(opts.lifetimeSeconds, 86_400) : 86_400,
      ...(edge ? { edge } : {}),
      ...(egress ? { egress } : {}),
    }
  }

  /**
   * The snapshot sidecar: runs behind the fence with EKS Pod Identity (so zero AWS credentials ever
   * enter the sandbox microVM) and streams archives between the sandbox and S3.
   */
  const snapshotObjects = (
    pod: string,
    boot: string,
    sandboxName: string,
    image: string,
    arch: string,
    bucket: string,
    lifetimeSeconds: number,
    restore?: SnapshotManifest,
    opts?: { readonly cacheUrlOverride?: string; readonly exitPod?: string; readonly directRestoreJson?: string; readonly snapshotPodName?: string; readonly preferNode?: string },
  ) => {
    const name = `${pod}-snapshot`
    const podName = opts?.snapshotPodName ?? name
    const tokenSecret = `${pod}-snapshot-token`
    const token = randomBytes(32).toString("hex")
    const podForExit = opts?.exitPod ?? pod
    const exitId = `${podForExit}-${boot}-exit`
    const { restoreBase, restoreDelta, restoreDocker, restoreJson, restoreMetaJson } = buildRestoreParts(restore)
    const configJson = {
      listen: "0.0.0.0",
      port: 8080,
      bucket,
      region: config.region,
      pod: podForExit,
      boot,
      image,
      arch,
      sandbox: sandboxName,
      token,
      exit_id: exitId,
      cache_url: opts?.cacheUrlOverride ?? `http://${config.prefix}-blob-cache.${ns}.svc.cluster.local:8081`,
      cache_key_file: "/etc/sbx-cache/token",
      ...(restoreBase
        ? {
            restore_base: {
              id: restoreBase.id,
              data_key: restoreBase.dataKey,
              compression: restoreBase.compression,
              size_bytes: restoreBase.sizeBytes,
            },
            ...(restoreDelta
              ? {
                  restore_delta: {
                    id: restoreDelta.id,
                    data_key: restoreDelta.dataKey,
                    compression: restoreDelta.compression,
                    size_bytes: restoreDelta.sizeBytes,
                  },
                }
              : {}),
            restore_id: restore!.id,
            restore_key: restoreBase.dataKey,
            restore_compression: restoreBase.compression,
            ...(restoreDocker ? { restore_docker: restoreDocker } : {}),
          }
        : {}),
    }
    const objects: KubeObject[] = [
      {
        apiVersion: "v1",
        kind: "Secret",
        metadata: meta(name, pod, "snapshot"),
        type: "Opaque",
        stringData: { "config.json": JSON.stringify(configJson), "snapshot.py": snapshotPy },
      },
      {
        apiVersion: "v1",
        kind: "Secret",
        metadata: meta(tokenSecret, pod, "snapshot"),
        type: "Opaque",
        stringData: { token, ...(opts?.directRestoreJson ? { "direct-restore.json": opts.directRestoreJson } : {}) },
      },
      {
        apiVersion: "v1",
        kind: "Service",
        metadata: meta(name, pod, "snapshot"),
        spec: { selector: { "sbxctl.dev/pod": podName }, ports: [{ name: "http", port: 8080, targetPort: 8080 }] },
      },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(podName, pod, "snapshot", { "sbxctl.dev/pod": podName }), annotations: POD_ANNOTATIONS },
        spec: companionPodSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          serviceAccountName: config.snapshotServiceAccount,
          ...preferNodeAffinity(opts?.preferNode),
          containers: [
            {
              name: "snapshot",
              image: EGRESS_IMAGE,
              command: ["python3", "/etc/sbx-snapshot/snapshot.py", "/etc/sbx-snapshot/config.json"],
              ports: [{ containerPort: 8080 }],
              volumeMounts: [
                { name: "config", mountPath: "/etc/sbx-snapshot", readOnly: true },
                { name: "cache-auth", mountPath: "/etc/sbx-cache", readOnly: true },
              ],
              resources: { requests: { cpu: "250m", memory: "256Mi" }, limits: { memory: "512Mi" } },
            },
          ],
          volumes: [
            { name: "config", secret: { secretName: name } },
            { name: "cache-auth", secret: { secretName: `${config.prefix}-blob-cache-auth`, optional: true, defaultMode: 0o400 } },
          ],
        }),
      },
    ]
    return { name, podName, tokenSecret, exitId, objects, restoreJson, restoreMetaJson }
  }

  /** Only the sandbox's own pod reaches the pods that hold its credentials. */
  const fence = (pod: string): KubeObject => ({
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: meta(pod, pod, "fence"),
    spec: {
      podSelector: { matchLabels: { [SANDBOX]: pod }, matchExpressions: [{ key: ROLE, operator: "In", values: ["sidecar", "egress", "snapshot"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "sandbox" } } }] }],
    },
  })

  const checkPodReady = (found: KubeObject | null, name: string, label: string): KubeObject | undefined => {
    if (!found) throw fail(`${label} (${name}) disappeared while starting`)
    const phase = found.status?.phase as string | undefined
    const statuses = (found.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
    if (phase === "Running" && found.status?.podIP && statuses.some((s) => s.state?.running)) return found
    if (phase === "Failed" || phase === "Succeeded") {
      throw fail(`${label} (${name}) stopped as it started: ${found.status?.message ?? found.status?.reason ?? phase}`)
    }
    const stuck = statuses.map((s) => s.state?.waiting).find((w) => w && IMAGE_TROUBLE.has(w.reason))
    if (stuck) {
      for (const c of (found.spec?.containers ?? []) as ReadonlyArray<KubeObject>) {
        if (typeof c.image === "string") images.invalidate?.(c.image)
      }
      throw fail(`${label} (${name}) cannot start: ${stuck.reason}${stuck.message ? ` (${String(stuck.message).slice(0, 200)})` : ""}`)
    }
    return undefined
  }

  const waitRunning = async (
    name: string,
    label: string,
    timeoutMs = 300_000,
    initial?: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string },
  ): Promise<KubeObject | null> => {
    if (k8s) {
      // Zero per-pod WATCH streams when an in-process informer is synced.
      const sched = schedulerClient()
      const deadline = Date.now() + timeoutMs
      if (sched?.waitForPod && (await sched.isSnapshotFresh(clusterKey))) {
        const isTerminalOrReady = (p: KubeObject): boolean => {
          const phase = p.status?.phase as string | undefined
          if (phase === "Failed" || phase === "Succeeded") return true
          const statuses = (p.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
          if (phase === "Running" && p.status?.podIP && statuses.some((s) => s?.state?.running)) return true
          return statuses.some((s) => s?.state?.waiting && IMAGE_TROUBLE.has(s.state.waiting.reason))
        }
        const matched = await sched.waitForPod(clusterKey, name, isTerminalOrReady, timeoutMs)
        if (matched) {
          const ready = checkPodReady(matched, name, label)
          if (ready) return ready
        }
        if (Date.now() >= deadline) {
          throw fail(`${label} (${name}) was not running after ${Math.round(timeoutMs / 1000)}s: ${config.description} may have no node for it yet (kubectl -n ${ns} describe pod ${name})`)
        }
        // Informer disconnected before timeout; fall back cleanly to a single-pod watch for remaining budget.
      }
      const remainingMs = Math.max(1000, deadline - Date.now())
      const ready = await k8s.watch<KubeObject>(
        "pod",
        { fieldSelector: `metadata.name=${name}`, ...(initial ? { initial } : {}) },
        (ev) => {
          if (ev.type === "INITIAL") {
            if (ev.items.length === 0) throw fail(`${label} (${name}) disappeared while starting`)
            return checkPodReady(ev.items[0]!, name, label)
          }
          if (ev.type === "DELETED") throw fail(`${label} (${name}) disappeared while starting`)
          return checkPodReady(ev.object, name, label)
        },
        remainingMs,
      )
      if (!ready) {
        throw fail(`${label} (${name}) was not running after ${Math.round(timeoutMs / 1000)}s: ${config.description} may have no node for it yet (kubectl -n ${ns} describe pod ${name})`)
      }
      return ready
    }
    const backoffs = [150, 200, 300, 500, 750, 1000]
    for (let attempt = 0, deadline = Date.now() + timeoutMs; Date.now() < deadline; attempt++) {
      const found = await get("pod", name)
      const ready = checkPodReady(found, name, label)
      if (ready) return ready
      await transport.sleep(backoffs[Math.min(attempt, backoffs.length - 1)]!)
    }
    throw fail(`${label} (${name}) was not running after ${Math.round(timeoutMs / 1000)}s: ${config.description} may have no node for it yet (kubectl -n ${ns} describe pod ${name})`)
  }

  const cleanupProxySessionsFor = async (
    sandboxOrPod: string,
    running?: Running,
  ): Promise<void> => {
    const snapToDelete: Array<{ readonly sessionId: string; readonly nodeName: string }> = []
    const nodeToDelete: Array<{ readonly sessionId: string; readonly nodeName: string }> = []
    const seenSnap = new Set<string>()
    const seenNode = new Set<string>()

    for (const [sid, s] of [...activeSnapshotSessions.entries()]) {
      if (s.sandboxKey === sandboxOrPod || s.podName === sandboxOrPod || (running && s.podName === running.pod)) {
        activeSnapshotSessions.delete(sid)
        seenSnap.add(sid)
        snapToDelete.push({ sessionId: sid, nodeName: s.nodeName })
      }
    }
    for (const [sid, s] of [...activeNodeSessions.entries()]) {
      if (s.sandboxKey === sandboxOrPod || s.podName === sandboxOrPod || (running && s.podName === running.pod)) {
        activeNodeSessions.delete(sid)
        seenNode.add(sid)
        nodeToDelete.push({ sessionId: sid, nodeName: s.nodeName })
      }
    }
    if (running?.sharedProxy && running.nodeName) {
      const sid = proxySessionId(running.pod, running.boot)
      if (!seenSnap.has(sid)) snapToDelete.push({ sessionId: sid, nodeName: running.nodeName })
      if (!seenNode.has(sid)) nodeToDelete.push({ sessionId: sid, nodeName: running.nodeName })
    }
    if (!snapToDelete.length && !nodeToDelete.length) return
    const info = await loadSharedProxyInfo().catch(() => null)
    if (!info?.adminKey) return
    const client = getSharedProxyClient(info.adminKey)
    const tasks: Array<Promise<unknown>> = []
    for (const item of snapToDelete) {
      tasks.push(
        lookupProxyForNode("snapshot-proxy", item.nodeName, undefined, 0)
          .then((proxy) =>
            proxy ? client.deleteSession({ podName: proxy.podName, ...(proxy.podIp ? { podIp: proxy.podIp } : {}), port: 8081 }, item.sessionId) : undefined,
          )
          .catch(() => undefined),
      )
    }
    for (const item of nodeToDelete) {
      tasks.push(
        lookupProxyForNode("node-proxy", item.nodeName, undefined, 0)
          .then((proxy) =>
            proxy ? client.deleteSession({ podName: proxy.podName, ...(proxy.podIp ? { podIp: proxy.podIp } : {}), port: 8445 }, item.sessionId) : undefined,
          )
          .catch(() => undefined),
      )
    }
    await Promise.all(tasks)
  }

  /** Remove a sandbox's pods and what they had (Kubernetes removes its ephemeral disk with the pod). */
  const stop = async (pod: string, opts: { readonly wait?: boolean; readonly running?: Running } = {}) => {
    const sched = schedulerClient()
    if (sched) await sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)

    // Resolve cached runtime metadata to see if this sandbox is a single shared-proxy pod with 0 companions.
    let metaHit = opts.running ? podRuntimeMeta.get(opts.running.pod) : podRuntimeMeta.get(pod)
    if (!metaHit) {
      for (const m of podRuntimeMeta.values()) {
        if (m.sandboxKey === pod || m.podName === pod) {
          metaHit = m
          break
        }
      }
    }
    const singlePodName = opts.running?.pod ?? metaHit?.podName
    const isSharedSinglePod =
      Boolean(k8s && singlePodName) &&
      (Boolean(opts.running?.sharedProxy && opts.running.companions.length === 0) ||
        Boolean(metaHit?.sharedProxy && !metaHit.hasCustomSidecars))

    // Deregister shared-proxy sessions asynchronously alongside pod deletion so stop() never stalls.
    const deregisterP = cleanupProxySessionsFor(pod, opts.running).catch(() => undefined)
    if (singlePodName) podRuntimeMeta.delete(singlePodName)
    podRuntimeMeta.delete(pod)

    try {
      if (k8s) {
        if (isSharedSinglePod && singlePodName) {
          try {
            await Promise.all([
              k8s.deleteOne("pod", singlePodName, { ignoreNotFound: true, wait: opts.wait ?? false, timeoutMs: 180_000 }),
              deregisterP,
            ])
          } catch (cause) {
            throw fail(`stopping ${pod}: ${cause instanceof Error ? cause.message : String(cause)}`)
          }
          return
        }
        try {
          // Take the snapshot sidecar down first so `sbx rm` doesn't linger uploading an exit snapshot.
          await k8s.deleteBySelector("pod", `${SANDBOX}=${pod},${ROLE}=snapshot`, { wait: false })
          await Promise.all([
            k8s.deleteBySelector("pod", `${SANDBOX}=${pod}`, { wait: opts.wait ?? false, timeoutMs: 180_000 }),
            ...["service", "secret", "configmap", "networkpolicy"].map((kind) => k8s.deleteBySelector(kind, `${SANDBOX}=${pod}`, { wait: false })),
            deregisterP,
          ])
        } catch (cause) {
          throw fail(`stopping ${pod}: ${cause instanceof Error ? cause.message : String(cause)}`)
        }
        return
      }
      const mine = ["-l", `${SANDBOX}=${pod}`, "--ignore-not-found"]
      await kubectl(["delete", "pod", "-l", `${SANDBOX}=${pod},${ROLE}=snapshot`, "--ignore-not-found", "--wait=false"])
      await kube(`stopping ${pod}`, ["delete", "pod", ...mine, "--wait=true", "--timeout=180s"], { timeoutMs: 200_000 })
      await kube(`removing what ${pod} had`, ["delete", "service,secret,configmap,networkpolicy", ...mine])
      await deregisterP
    } finally {
      if (sched) await sched.invalidate(clusterKey, pod).catch(() => undefined)
    }
  }
  const removeDisk = async (disk: string) => {
    if (k8s) {
      try {
        await k8s.deleteOne("pvc", disk, { ignoreNotFound: true, wait: true, timeoutMs: 120_000 })
      } catch (cause) {
        throw fail(`removing disk ${disk}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
      return
    }
    await kube(`removing disk ${disk}`, ["delete", "pvc", disk, "--ignore-not-found", "--wait=true", "--timeout=120s"], { timeoutMs: 140_000 })
  }
  const deletePodsByNames = async (names: ReadonlyArray<string>): Promise<void> => {
    if (!names.length) return
    if (k8s) {
      await Promise.all(names.map((name) => k8s.deleteOne("pod", name, { ignoreNotFound: true, wait: false })))
      return
    }
    await kubectl(["delete", "pod", ...names, "--ignore-not-found", "--wait=false"])
  }
  const deletePodsBySelector = async (what: string, labelSelector: string, timeoutSeconds = 120): Promise<void> => {
    if (k8s) {
      try {
        await k8s.deleteBySelector("pod", labelSelector, { wait: true, timeoutMs: timeoutSeconds * 1000 })
      } catch (cause) {
        throw fail(`${what}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
      return
    }
    await kube(what, ["delete", "pod", "-l", labelSelector, "--ignore-not-found", "--wait=true", `--timeout=${timeoutSeconds}s`], {
      timeoutMs: (timeoutSeconds + 20) * 1000,
    })
  }

  // ---------------------------------------------------------------- lifecycle

  const create = async (request: CreateRequest, announce: (message: string) => void): Promise<Running> => {
    const { spec } = request
    if (spec.ports?.length || spec.inboundCidrs?.length) throw fail("the nitro provider has no public tunnels")
    const pod = k8sName(request.name)
    if (pod.length > 50) throw fail(`${request.name} is too long a name for a pod and what goes with it (50 characters)`)
    const reserveKey = request.reserveKey !== undefined ? validateReserveKey(request.reserveKey, "--reserve-key") : undefined

    const first = "spec" in request.image
    const defaultArch = config.platform.split("/")[1]!
    const sched = schedulerClient()
    ensureProxyRestartHook(sched)

    const edgeSidecar = spec.sidecars.find((s) => s.name === "edge")
    const customSidecars = spec.sidecars.filter((s) => s.name !== "edge")

    const deriveExistingPods = (pods: ReadonlyArray<KubeObject>): KubeObject[] => {
      const seen = new Set<string>()
      const merged: KubeObject[] = []
      for (const p of pods) {
        const name = String(p.metadata?.name ?? "")
        if (!name || seen.has(name)) continue
        const labels = (p.metadata?.labels ?? {}) as Record<string, string>
        if (name === pod || (k8s && labels[SANDBOX] === pod && labels[ROLE] === "sandbox")) {
          seen.add(name)
          merged.push(p)
        }
      }
      return merged
    }
    const deriveStandbyPods = (pods: ReadonlyArray<KubeObject>): KubeObject[] => {
      if (!k8s || config.disk !== "ephemeral") return []
      return pods.filter((p) => {
        const labels = (p.metadata?.labels ?? {}) as Record<string, string>
        if (labels["sbxctl.dev/app"] !== config.app || labels[ROLE] !== "standby") return false
        return reserveKey ? labels[RESERVATION_KEY] === reserveKey : !labels[RESERVATION_KEY]
      })
    }
    const deriveHoldPods = (pods: ReadonlyArray<KubeObject>): KubeObject[] => {
      if (!reserveKey) return []
      return pods.filter((p) => {
        const labels = (p.metadata?.labels ?? {}) as Record<string, string>
        return labels["sbxctl.dev/app"] === config.app && labels[ROLE] === "reservation" && labels[RESERVATION_KEY] === reserveKey
      })
    }
    const assertNotInUse = (existing: ReadonlyArray<KubeObject>) => {
      const liveExisting = existing.find((p) => {
        if (p.metadata?.deletionTimestamp) return false
        const phase = p.status?.phase as string | undefined
        const age = Date.now() - Date.parse(p.metadata?.creationTimestamp ?? "")
        const abandoned =
          (phase === "Pending" && !p.status?.startTime && age > ABANDONED_PENDING_MS) ||
          (first && phase === "Running" && age > UNMARKED_MS && !p.metadata?.annotations?.[BOOTED])
        return !abandoned && (phase === "Running" || phase === "Pending")
      })
      if (liveExisting) throw new NameInUse({ name: request.name })
    }

    const [there, bucket, sidecars, egress] = await (async () => {
      const bucketP = aws.snapshotBucket()
      const uniqueSecrets = [
        ...new Set([
          ...spec.sidecars.flatMap((s) => s.secrets ?? []),
          ...spec.egress.map((r) => r.secret).filter((s): s is string => Boolean(s)),
        ]),
      ]
      const secretFetchesP = Promise.all(uniqueSecrets.map((s) => settled(aws.readSecret(s))))
      const parsedSnap = !first ? parseSnapshotId(request.image.snapshot) : null
      const parsedPrebuilt = first && request.image.spec.prebuilt ? parsePrebuiltId(request.image.spec.prebuilt) : null
      const snapManifestP = !first && parsedSnap?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedSnap.id))) : null
      const prebuiltManifestP = first && parsedPrebuilt?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedPrebuilt.id))) : null
      const mainFindP =
        first && !request.image.spec.prebuilt && images.find ? settled(images.find(request.image.spec, `linux/${defaultArch}`)) : null
      // Always prefetch custom non-edge sidecars; defer `edge` image & ephemeral CA until we check whether shared node-proxy is present.
      const customSidecarFindP = images.find
        ? Promise.all(customSidecars.map((s) => settled(images.find!(s.image, `linux/${defaultArch}`))))
        : null
      const blobCacheP = k8s && (snapManifestP || prebuiltManifestP) ? settled(loadBlobCacheInfo()) : null

      // Wave 1 deduplication: use in-process informer / scheduler cache when warm (0 K8s calls),
      // otherwise perform a SINGLE cluster snapshot (1 LIST node + 1 LIST pod) serving existingPods,
      // standbyPods, holdPods, proxy pods, and locality ranking.
      type ClusterFetch = {
        readonly fromCache: boolean
        readonly nodes: ReadonlyArray<KubeObject> | null
        readonly pods: ReadonlyArray<KubeObject> | null
      }
      const clusterStateP = settled<ClusterFetch>(
        (async () => {
          if (sched?.ensureInformer && k8s) {
            const synced = await sched.ensureInformer(clusterKey, k8s)
            if (synced) return { fromCache: true, nodes: null, pods: null }
          } else if (sched && (await sched.isSnapshotFresh(clusterKey))) {
            return { fromCache: true, nodes: null, pods: null }
          }
          const snap = await fetchClusterSnapshot()
          return { fromCache: false, nodes: snap.nodes, pods: snap.pods }
        })(),
      )

      const waitPodDeleted = async (targetName: string, initialObj?: KubeObject): Promise<boolean> => {
        if (!k8s) return false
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

      const [stateRes, resolvedBucket] = await Promise.all([clusterStateP, bucketP])
      let clusterFetch: ClusterFetch = stateRes.ok ? stateRes.value : { fromCache: false, nodes: null, pods: null }
      let earlyExisting: KubeObject[] | null = null
      if (!clusterFetch.fromCache) {
        const existing =
          clusterFetch.pods !== null
            ? deriveExistingPods(clusterFetch.pods)
            : await get("pod", pod).then((p) => (p ? [p] : []))
        earlyExisting = existing
        assertNotInUse(existing)
      } else if (sched && first && !request.image.spec.prebuilt) {
        // Avoid triggering an expensive image build if the pod already exists in the warm cache.
        const fastFound = mainFindP ? await mainFindP : null
        if (!fastFound?.ok || !fastFound.value) {
          const pre = await sched.planCreate(
            clusterKey,
            { podName: pod, app: config.app, arch: defaultArch, cpu: request.cpu, memoryMiB: request.memoryMiB, image: "" },
            { reserveLease: false },
          )
          if (pre && !pre.stale) assertNotInUse(pre.existingPods)
        }
      }

      // Extract proxy DaemonSet pods from either warm informer or standalone Wave 1 snapshot (0 extra K8s calls).
      let nodeProxyByNode: Record<string, ProxyPodInfo> = {}
      let snapshotProxyByNode: Record<string, ProxyPodInfo> = {}
      let blobCacheByNode: Record<string, ProxyPodInfo> = {}
      const extractProxyMapsFromSnapshot = (nodes: ReadonlyArray<KubeObject> | null, pods: ReadonlyArray<KubeObject> | null) => {
        if (!pods) {
          return {
            nodeProxyByNode: {} as Record<string, ProxyPodInfo>,
            snapshotProxyByNode: {} as Record<string, ProxyPodInfo>,
            blobCacheByNode: {} as Record<string, ProxyPodInfo>,
          }
        }
        const nodesByName = new Map<string, ReturnType<typeof projectNode>>()
        for (const n of nodes ?? []) {
          const proj = projectNode(n)
          const nm = String(proj.metadata?.name ?? "")
          if (nm) nodesByName.set(nm, proj)
        }
        return collectProxyPodsByNode(pods.map(projectPod), nodesByName, config.app)
      }
      if (clusterFetch.fromCache && sched?.getProxyPods) {
        const live = sched.getProxyPods(clusterKey, config.app)
        nodeProxyByNode = live.nodeProxyByNode
        snapshotProxyByNode = live.snapshotProxyByNode
        blobCacheByNode = live.blobCacheByNode
      } else if (clusterFetch.pods !== null) {
        const extracted = extractProxyMapsFromSnapshot(clusterFetch.nodes, clusterFetch.pods)
        nodeProxyByNode = extracted.nodeProxyByNode
        snapshotProxyByNode = extracted.snapshotProxyByNode
        blobCacheByNode = extracted.blobCacheByNode
      }
      updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)

      const hasAnyClusterProxy =
        Boolean(k8s) &&
        (Object.keys(nodeProxyByNode).length > 0 || Object.keys(snapshotProxyByNode).length > 0)
      const sharedProxyInfoP = hasAnyClusterProxy ? settled(loadSharedProxyInfo()) : null

      let image: string
      let arch = defaultArch
      let restore: SnapshotManifest | undefined
      let legacyDisk: string | undefined

      if (!first) {
        const parsed = parsedSnap
        if (!parsed) throw fail(`${request.image.snapshot} is not a snapshot of the nitro provider: wake this sandbox with the provider it was made with`)
        if (parsed.kind === "s3") {
          const mRes = await snapManifestP!
          if (!mRes.ok) throw mRes.error
          const manifest = mRes.value
          if (!manifest) throw fail(`snapshot ${parsed.id} of ${request.name} is gone from s3://${resolvedBucket}`)
          image = manifest.image
          arch = manifest.arch || arch
          restore = manifest
        } else {
          legacyDisk = parsed.disk
          const claim = await get("pvc", legacyDisk)
          if (!claim) throw fail(`the disk of ${request.name} (${legacyDisk}) is gone from ${config.description}`)
          image = claim.metadata?.annotations?.[IMAGE] ?? ""
          if (!image) throw fail(`disk ${legacyDisk} does not say which image its sandbox runs`)
          arch = claim.metadata?.annotations?.[ARCH] ?? arch
        }
      } else {
        const resolved = await resolveImage(request.image.spec, announce, {
          bucket: Promise.resolve(resolvedBucket),
          prebuiltManifest: prebuiltManifestP,
          mainFind: mainFindP,
        })
        image = resolved.image
        arch = resolved.arch
        restore = resolved.restore
      }

      const [secretResults, sharedProxyRes] = await Promise.all([
        secretFetchesP,
        sharedProxyInfoP ?? Promise.resolve(null),
      ])
      for (const res of secretResults) if (!res.ok) throw res.error
      const sharedProxyInfo = sharedProxyRes?.ok ? sharedProxyRes.value : null

      const useSharedSnapshotProxy = Boolean(
        k8s &&
          !legacyDisk &&
          Object.keys(snapshotProxyByNode).length > 0 &&
          sharedProxyInfo?.adminKey &&
          sharedProxyInfo?.snapshotSvcIp,
      )
      const useSharedNodeProxy = Boolean(
        k8s &&
          !legacyDisk &&
          Object.keys(nodeProxyByNode).length > 0 &&
          sharedProxyInfo?.adminKey &&
          (!edgeSidecar || sharedProxyInfo.edgeSvcIp) &&
          (!spec.egress.length || (sharedProxyInfo.egressSvcIp && sharedProxyInfo.egressCaCert && sharedProxyInfo.egressCaHash)),
      )
      const hasAgentGateway = Boolean(
        k8s && !legacyDisk && Object.keys(nodeProxyByNode).length > 0 && sharedProxyInfo?.agentMasterKey,
      )

      // When shared node-proxy is active, skip `EDGE_IMAGE` ECR lookup/build and per-boot `generateEphemeralCaAsync`!
      const sidecarsToBuild = useSharedNodeProxy ? customSidecars : spec.sidecars
      let sidecarImages: string[]
      if (useSharedNodeProxy) {
        if (customSidecarFindP && arch === defaultArch) {
          const foundCustom = await customSidecarFindP
          sidecarImages = await Promise.all(
            customSidecars.map(async (side, i) => {
              const res = foundCustom[i]!
              if (!res.ok) throw res.error
              return res.value ?? images.ensure(side.image, `linux/${arch}`, announce)
            }),
          )
        } else {
          sidecarImages = await Promise.all(customSidecars.map((side) => images.ensure(side.image, `linux/${arch}`, announce)))
        }
      } else {
        const foundCustom = customSidecarFindP && arch === defaultArch ? await customSidecarFindP : null
        const customIdx = new Map(customSidecars.map((s, i) => [s, i]))
        sidecarImages = await Promise.all(
          spec.sidecars.map(async (side) => {
            const ci = customIdx.get(side)
            if (foundCustom && ci !== undefined) {
              const res = foundCustom[ci]!
              if (!res.ok) throw res.error
              if (res.value) return res.value
            } else if (images.find) {
              const found = await images.find(side.image, `linux/${arch}`)
              if (found) return found
            }
            return images.ensure(side.image, `linux/${arch}`, announce)
          }),
        )
      }

      const blobCacheRes = blobCacheP ? await blobCacheP : null
      const blobCacheInfo = blobCacheRes?.ok ? blobCacheRes.value : null

      const lifetime = request.timeoutSeconds > 0 ? request.timeoutSeconds + 600 : 0
      const [builtSidecars, builtEgress, sharedEgressRoutes] = await Promise.all([
        Promise.all(sidecarsToBuild.map((side, i) => sidecarObjects(pod, side, sidecarImages[i]!, arch, lifetime))),
        !useSharedNodeProxy && spec.egress.length ? egressObjects(pod, request, arch, lifetime) : Promise.resolve(null),
        useSharedNodeProxy && spec.egress.length ? aws.resolveEgressRoutes(spec.egress) : Promise.resolve(undefined),
      ])

      const wantedImgHash = createHash("sha256").update(image).digest("hex").slice(0, 16)
      const isNotExpiring = (item: KubeObject, nowMs: number) => {
        const expMs = Date.parse(String(item.metadata?.annotations?.[STANDBY_EXPIRES] ?? ""))
        return Number.isNaN(expMs) || expMs - nowMs > 15_000
      }
      const standbyStaticMatch = (item: KubeObject, nowMs: number) => {
        if (item.metadata?.deletionTimestamp) return false
        const labels = (item.metadata?.labels ?? {}) as Record<string, string>
        if (labels[ROLE] !== "standby") return false
        // Keyed standby slots belong strictly to sandboxes created with that key; unkeyed sandboxes must never steal them.
        if (reserveKey ? labels[RESERVATION_KEY] !== reserveKey : Boolean(labels[RESERVATION_KEY])) return false
        if (
          labels[STANDBY_IMAGE] !== wantedImgHash ||
          labels[STANDBY_ARCH] !== arch ||
          labels[STANDBY_CPU] !== String(request.cpu) ||
          labels[STANDBY_MEM] !== String(request.memoryMiB) ||
          labels[STANDBY_DISK] !== String(config.diskGiB) ||
          (labels[STANDBY_CFG] !== runtimeCfgHash && labels[STANDBY_CFG] !== legacyStandbyCfgHash)
        ) {
          return false
        }
        if (!isNotExpiring(item, nowMs)) return false
        if (request.timeoutSeconds > 0 && item.spec?.activeDeadlineSeconds) {
          const startMs = Date.parse(String(item.status?.startTime ?? item.metadata?.creationTimestamp ?? ""))
          const deadlineMs = Number(item.spec.activeDeadlineSeconds) * 1000
          if (!Number.isNaN(startMs) && startMs + deadlineMs - nowMs < request.timeoutSeconds * 1000) return false
        }
        return true
      }
      const isStandbyRunning = (item: KubeObject) => {
        if (item.status?.phase !== "Running" || !item.status?.podIP) return false
        const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
        return statuses.some((s) => s.state?.running)
      }
      const holdStaticMatch = (item: KubeObject, nowMs: number) => {
        if (!reserveKey || item.metadata?.deletionTimestamp) return false
        const labels = (item.metadata?.labels ?? {}) as Record<string, string>
        if (labels[ROLE] !== "reservation" || labels[RESERVATION_KEY] !== reserveKey) return false
        if (!isNotExpiring(item, nowMs)) return false
        const slotArch = labels[STANDBY_ARCH] ?? String(item.spec?.nodeSelector?.["kubernetes.io/arch"] ?? "")
        if (slotArch && slotArch !== arch) return false
        if (labels[STANDBY_CPU] !== undefined && Number(labels[STANDBY_CPU]) < request.cpu) return false
        if (labels[STANDBY_MEM] !== undefined && Number(labels[STANDBY_MEM]) < request.memoryMiB) return false
        return true
      }
      const isHoldRunning = (item: KubeObject) => {
        if (item.status?.phase !== "Running") return false
        const statuses = (item.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
        return !statuses.length || statuses.some((s) => s.state?.running)
      }
      const newestFirst = (items: ReadonlyArray<KubeObject>) =>
        [...items].sort((a, b) => Date.parse(String(b.metadata?.creationTimestamp ?? "")) - Date.parse(String(a.metadata?.creationTimestamp ?? "")))

      const baseSnapshotKey = restore ? (restore.base?.dataKey ?? restore.dataKey) : undefined
      const overlayKey: string | undefined = undefined
      const reportedBlobs = [
        ...new Set([baseSnapshotKey, restore?.dataKey, restore?.dockerKey, overlayKey].filter((k): k is string => Boolean(k))),
      ]

      const planReq: PlanCreateRequest = {
        podName: pod,
        app: config.app,
        arch,
        cpu: request.cpu,
        memoryMiB: request.memoryMiB,
        image,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(overlayKey ? { overlayKey } : {}),
        ...(reserveKey ? { reserveKey } : {}),
        ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
        ephemeralDisk: Boolean(k8s && config.disk === "ephemeral"),
        legacyDisk: Boolean(legacyDisk),
        standbyFilter: {
          imageHash: wantedImgHash,
          diskGiB: config.diskGiB,
          standbyCfgHash: runtimeCfgHash,
          legacyStandbyCfgHash,
          timeoutSeconds: request.timeoutSeconds,
        },
      }

      let existingPods: KubeObject[] = earlyExisting ?? []
      let standbyPods: KubeObject[] = []
      let holdPods: KubeObject[] = []
      let decision: ScheduleDecision | null = null

      if (sched) {
        const snapshotArg =
          !clusterFetch.fromCache && clusterFetch.pods !== null
            ? { nodes: clusterFetch.nodes ?? [], pods: clusterFetch.pods }
            : undefined
        let plan = await sched.planCreate(clusterKey, planReq, {
          ...(snapshotArg ? { snapshot: snapshotArg } : {}),
        })
        if (plan?.stale) {
          const fresh = await fetchClusterSnapshot()
          clusterFetch = { fromCache: false, nodes: fresh.nodes, pods: fresh.pods }
          if (fresh.pods !== null) {
            plan = await sched.planCreate(clusterKey, planReq, {
              snapshot: { nodes: fresh.nodes ?? [], pods: fresh.pods },
            })
          }
        }
        if (plan && !plan.stale) {
          existingPods = [...plan.existingPods]
          standbyPods = !legacyDisk ? [...plan.standbyPods] : []
          holdPods = [...plan.holdPods]
          if (Object.keys(plan.nodeProxyByNode).length) nodeProxyByNode = plan.nodeProxyByNode
          if (Object.keys(plan.snapshotProxyByNode).length) snapshotProxyByNode = plan.snapshotProxyByNode
          if (plan.blobCacheByNode && Object.keys(plan.blobCacheByNode).length) blobCacheByNode = plan.blobCacheByNode
          updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)
          decision = plan
          try {
            assertNotInUse(existingPods)
          } catch (err) {
            void sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)
            throw err
          }
        }
      }

      if (!decision) {
        // Standalone CLI or scheduler fallback: reuse Wave 1 single LIST pod without extra K8s calls.
        if (clusterFetch.fromCache) {
          const fresh = await fetchClusterSnapshot()
          clusterFetch = { fromCache: false, nodes: fresh.nodes, pods: fresh.pods }
          if (fresh.pods !== null) {
            const extracted = extractProxyMapsFromSnapshot(fresh.nodes, fresh.pods)
            if (Object.keys(extracted.nodeProxyByNode).length) nodeProxyByNode = extracted.nodeProxyByNode
            if (Object.keys(extracted.snapshotProxyByNode).length) snapshotProxyByNode = extracted.snapshotProxyByNode
            if (Object.keys(extracted.blobCacheByNode).length) blobCacheByNode = extracted.blobCacheByNode
            updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)
          }
        }
        if (clusterFetch.pods !== null) {
          existingPods = earlyExisting ?? deriveExistingPods(clusterFetch.pods)
          assertNotInUse(existingPods)
          standbyPods = !legacyDisk ? deriveStandbyPods(clusterFetch.pods) : []
          holdPods = deriveHoldPods(clusterFetch.pods)
        } else {
          existingPods = earlyExisting ?? (await get("pod", pod).then((p) => (p ? [p] : [])))
          assertNotInUse(existingPods)
          const [sRes, hRes] = await Promise.all([
            k8s && config.disk === "ephemeral" && !legacyDisk
              ? settled(
                  k8s
                    .list("pod", {
                      labelSelector: `sbxctl.dev/app=${config.app},${ROLE}=standby${reserveKey ? `,${RESERVATION_KEY}=${reserveKey}` : ""}`,
                    })
                    .then((r) => r.items),
                )
              : null,
            reserveKey ? settled(listPods(`sbxctl.dev/app=${config.app},${ROLE}=reservation,${RESERVATION_KEY}=${reserveKey}`)) : null,
          ])
          standbyPods = sRes?.ok ? sRes.value : []
          holdPods = hRes?.ok ? hRes.value : []
        }
      }

      const nowMs = Date.now()
      const readyStandby = newestFirst(standbyPods.filter((item) => standbyStaticMatch(item, nowMs) && isStandbyRunning(item)))
      const readyHolds = newestFirst(holdPods.filter((item) => holdStaticMatch(item, nowMs) && isHoldRunning(item)))
      const toCandidate = (item: KubeObject) => ({
        name: String(item.metadata?.name ?? ""),
        ...(item.spec?.nodeName ? { nodeName: String(item.spec.nodeName) } : {}),
        createdAtMs: Date.parse(String(item.metadata?.creationTimestamp ?? "")) || 0,
      })

      const scheduleReq: ScheduleRequest = {
        podName: pod,
        arch,
        cpuMilli: Math.round(request.cpu * 1000),
        memoryMiB: request.memoryMiB,
        image,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(overlayKey ? { overlayKey } : {}),
        ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
        standbyCandidates: readyStandby.map(toCandidate),
        ...(readyHolds.length ? { holdCandidates: readyHolds.map(toCandidate) } : {}),
      }

      if (!decision && clusterFetch.pods !== null) {
        const nodes = clusterFetch.nodes ?? []
        const ranked = nodes.length ? rankNodes(nodes, clusterFetch.pods, scheduleReq) : []
        const orderedStandby = scheduleReq.standbyCandidates?.length
          ? rankStandbyCandidates(scheduleReq.standbyCandidates, clusterFetch.pods, scheduleReq)
          : []
        const orderedHolds =
          scheduleReq.holdCandidates?.length && nodes.length
            ? rankHoldCandidates(scheduleReq.holdCandidates, nodes, clusterFetch.pods, scheduleReq)
            : []
        decision = {
          stale: false,
          preferredNodes: ranked.map(({ nodeName, weight, tier }) => ({ nodeName, weight, tier })),
          ...(ranked[0]?.nodeName ? { topNode: ranked[0].nodeName } : {}),
          standbyOrder: orderedStandby.map((s) => s.name),
          ...(orderedHolds.length ? { holdOrder: orderedHolds.map((h) => h.name) } : {}),
        }
      }
      const standbyOrderIndex = new Map((decision?.standbyOrder ?? []).map((name, i) => [name, i]))
      const holdOrderIndex = new Map((decision?.holdOrder ?? []).map((name, i) => [name, i]))

      return [
        {
          existingPods,
          waitPodDeleted,
          image,
          arch,
          restore,
          legacyDisk,
          blobCacheInfo,
          standbyPods,
          holdPods,
          standbyStaticMatch,
          isStandbyRunning,
          holdStaticMatch,
          isHoldRunning,
          newestFirst,
          standbyOrderIndex,
          holdOrderIndex,
          lifetime,
          baseSnapshotKey,
          overlayKey,
          reportedBlobs,
          scheduleReq,
          decision,
          nodeProxyByNode,
          snapshotProxyByNode,
          blobCacheByNode,
          clusterFetchPods: clusterFetch.pods,
          sharedProxyInfo,
          useSharedSnapshotProxy,
          useSharedNodeProxy,
          hasAgentGateway,
          sharedEgressRoutes,
        },
        resolvedBucket,
        builtSidecars,
        builtEgress,
      ] as const
    })()

    const {
      existingPods,
      waitPodDeleted,
      image,
      arch,
      restore,
      legacyDisk,
      blobCacheInfo,
      standbyPods,
      holdPods,
      standbyStaticMatch,
      isStandbyRunning,
      holdStaticMatch,
      isHoldRunning,
      newestFirst,
      standbyOrderIndex,
      holdOrderIndex,
      lifetime,
      baseSnapshotKey,
      overlayKey,
      reportedBlobs,
      scheduleReq,
      decision,
      nodeProxyByNode,
      snapshotProxyByNode,
      blobCacheByNode,
      clusterFetchPods,
      sharedProxyInfo,
      useSharedSnapshotProxy,
      useSharedNodeProxy,
      hasAgentGateway,
      sharedEgressRoutes,
    } = there
    const directRestoreByNode = new Map<string, Promise<string>>()
    const buildDirectRestoreForNode = (targetNodeName?: string): Promise<string> => {
      if (!restore) return Promise.resolve("")
      const cacheKey = targetNodeName ?? ""
      let p = directRestoreByNode.get(cacheKey)
      if (!p) {
        const resolvePeerUrl = async (key: string): Promise<string | undefined> => {
          if (!blobCacheInfo || !key) return undefined
          let peer: ProxyPodInfo | null = null
          if (sched?.findPeerBlobHost) {
            peer = await sched.findPeerBlobHost(clusterKey, key, targetNodeName, config.app)
          }
          if (!peer && clusterFetchPods !== null) {
            const normalizedKey = key.replace(/^\/+/, "")
            const activeBlobCaches = Object.keys(blobCacheByNode).length ? blobCacheByNode : lastBlobCacheByNode
            const candidateNodes: string[] = []
            for (const [nodeName, cachePod] of Object.entries(activeBlobCaches)) {
              if (targetNodeName && nodeName === targetNodeName) continue
              if (!cachePod.ready || !cachePod.podIp) continue
              const hasBlob = clusterFetchPods.some((pObj) => {
                if (pObj.spec?.nodeName !== nodeName) return false
                const anns = pObj.metadata?.annotations ?? {}
                return (
                  anns[BASE_SNAPSHOT_ANN] === key ||
                  anns[BASE_SNAPSHOT_ANN] === normalizedKey ||
                  anns[OVERLAY_ANN] === key ||
                  anns[OVERLAY_ANN] === normalizedKey
                )
              })
              if (hasBlob) candidateNodes.push(nodeName)
            }
            candidateNodes.sort()
            if (candidateNodes.length) peer = activeBlobCaches[candidateNodes[0]!] ?? null
          }
          if (!peer?.podIp) return undefined
          return signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", key, 300)
        }
        p = buildDirectRestoreJson(bucket, restore, blobCacheInfo, [], {
          ...(targetNodeName ? { targetNode: targetNodeName } : {}),
          resolvePeerUrl,
        })
        directRestoreByNode.set(cacheKey, p)
      }
      return p
    }
    const boot = randomBytes(4).toString("hex")
    const placeholderAkid = useSharedNodeProxy && edgeSidecar ? randomPlaceholderAkid() : undefined
    const effectiveEnv: Record<string, string> = placeholderAkid
      ? {
          ...spec.env,
          ...(spec.env.AWS_ACCESS_KEY_ID ? { AWS_ACCESS_KEY_ID: placeholderAkid } : {}),
        }
      : { ...spec.env }
    const restoreParts = buildRestoreParts(restore)

    const registerSharedSessionsForPod = async (opts: {
      readonly podName: string
      readonly podUid: string
      readonly podIp: string
      readonly nodeName: string
      readonly snapToken: string
      readonly exitId: string
      readonly registerSnapshot: boolean
      readonly registerNode: boolean
    }) => {
      const sid = proxySessionId(opts.podName, boot)
      const [snapProxy, nodeProxy] = await Promise.all([
        opts.registerSnapshot ? lookupProxyForNode("snapshot-proxy", opts.nodeName, snapshotProxyByNode) : Promise.resolve(null),
        opts.registerNode && (edgeSidecar || sharedEgressRoutes)
          ? lookupProxyForNode("node-proxy", opts.nodeName, nodeProxyByNode)
          : Promise.resolve(null),
      ])
      if (opts.registerSnapshot && !snapProxy) {
        throw fail(`shared snapshot-proxy pod not found on node ${opts.nodeName}`)
      }
      if (opts.registerNode && (edgeSidecar || sharedEgressRoutes) && !nodeProxy) {
        throw fail(`shared node-proxy pod not found on node ${opts.nodeName}`)
      }
      const snapPayload = opts.registerSnapshot
        ? buildSnapshotSessionPayload({
            sessionId: sid,
            podName: opts.podName,
            podUid: opts.podUid,
            podIp: opts.podIp,
            boot,
            sandboxName: request.name,
            image,
            arch,
            bucket,
            token: opts.snapToken,
            exitId: opts.exitId,
            lifetimeSeconds: lifetime,
            restore,
          })
        : null
      const nodePayload =
        opts.registerNode && (edgeSidecar || sharedEgressRoutes)
          ? await buildNodeProxySessionPayload({
              sessionId: sid,
              podName: opts.podName,
              podUid: opts.podUid,
              podIp: opts.podIp,
              sandboxName: request.name,
              lifetimeSeconds: lifetime,
              ...(edgeSidecar ? { edgeSidecar } : {}),
              ...(placeholderAkid ? { placeholderAkid } : {}),
              ...(sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
            })
          : null

      const regBackoffs = [100, 200, 300, 500, 1000]
      for (let attempt = 0; ; attempt++) {
        try {
          await withProxyAuthRetry(async (_info, client) => {
            const tasks: Array<Promise<unknown>> = []
            if (snapProxy && snapPayload) {
              const target: SharedProxyTarget = { podName: snapProxy.podName, ...(snapProxy.podIp ? { podIp: snapProxy.podIp } : {}), port: 8081 }
              tasks.push(client.putSession(target, sid, snapPayload))
            }
            if (nodeProxy && nodePayload) {
              const target: SharedProxyTarget = { podName: nodeProxy.podName, ...(nodeProxy.podIp ? { podIp: nodeProxy.podIp } : {}), port: 8445 }
              tasks.push(client.putSession(target, sid, nodePayload))
            }
            await Promise.all(tasks)
          })
          break
        } catch (cause) {
          const transient =
            cause instanceof SharedProxyError &&
            (cause.status === 0 || cause.status === 502 || cause.status === 503 || cause.status === 504)
          if (!transient || attempt >= regBackoffs.length) throw cause
          await transport.sleep(regBackoffs[attempt]!)
        }
      }

      if (snapPayload) {
        activeSnapshotSessions.set(sid, { sessionId: sid, podName: opts.podName, sandboxKey: pod, nodeName: opts.nodeName, payload: snapPayload })
      }
      if (nodePayload) {
        activeNodeSessions.set(sid, { sessionId: sid, podName: opts.podName, sandboxKey: pod, nodeName: opts.nodeName, payload: nodePayload })
      }
    }

    const buildSharedHostsAndUrls = (
      serviceIps?: ReadonlyMap<string, string>,
      mode: {
        readonly useSharedNode?: boolean
        readonly useSharedSnap?: boolean
        readonly legacyEgress?: Awaited<ReturnType<typeof egressObjects>> | null
      } = {},
    ) => {
      const sharedNode = mode.useSharedNode ?? useSharedNodeProxy
      const sharedSnap = mode.useSharedSnap ?? useSharedSnapshotProxy
      const egressObj = mode.legacyEgress !== undefined ? mode.legacyEgress : egress
      const address = (name: string) => {
        const ip = serviceIps?.get(name)
        if (!ip || ip === "None") throw fail(`service ${name} has no address`)
        return ip
      }
      const hosts: string[] = []
      for (const side of spec.sidecars) {
        if (sharedNode && side.name === "edge") {
          hosts.push(`${sharedProxyInfo!.edgeSvcIp!} edge # sbx-nitro`)
        } else {
          hosts.push(`${address(`${pod}-${k8sName(side.name)}`)} ${side.name} # sbx-nitro`)
        }
      }
      if (sharedNode && sharedEgressRoutes) {
        const domains = Object.keys(sharedEgressRoutes)
        if (domains.length) hosts.push(`${sharedProxyInfo!.egressSvcIp!} ${domains.join(" ")} # sbx-nitro`)
      } else if (egressObj?.domains.length) {
        hosts.push(`${address(egressObj.name)} ${egressObj.domains.join(" ")} # sbx-nitro`)
      }
      const snapshotUrl = sharedSnap
        ? `http://${sharedProxyInfo!.snapshotSvcIp!}:8080`
        : `http://${address(`${pod}-snapshot`)}:8080`
      const egressCaCrt = sharedNode ? (sharedProxyInfo?.egressCaCert ?? "") : (egressObj?.certificate ?? "")
      const egressCaHash = sharedNode ? (sharedProxyInfo?.egressCaHash ?? "") : (egressObj?.caHash ?? "")
      return { hosts, snapshotUrl, egressCaCrt, egressCaHash }
    }

    let activeStandbyLease: string | undefined = decision?.leasedStandby
    const releaseActiveStandbyLease = (candName?: string) => {
      const target = candName ?? activeStandbyLease
      if (!target || !sched?.releaseStandbyLease) return
      if (target === activeStandbyLease) activeStandbyLease = undefined
      void sched.releaseStandbyLease(clusterKey, target).catch(() => undefined)
    }

    try {
      let claimedPod: string | null = null
      let claimedNode: string | undefined
      let claimedStandbyObj: KubeObject | undefined
      let claimedHoldPod: string | null = null
      let claimedHoldNode: string | undefined
      let claimedHoldDeleted = false
      let agentClaimedRunning: Running | null = null

      const sortByOrder = (items: ReadonlyArray<KubeObject>, order: ReadonlyMap<string, number>) => {
        const baseSorted = newestFirst(items)
        if (!order.size) return baseSorted
        return baseSorted.sort(
          (a, b) => (order.get(String(a.metadata?.name ?? "")) ?? 1e9) - (order.get(String(b.metadata?.name ?? "")) ?? 1e9),
        )
      }

      const canAtomicAgentStandby =
        Boolean(k8s && config.disk === "ephemeral" && !legacyDisk && hasAgentGateway && useSharedSnapshotProxy) &&
        customSidecars.length === 0 &&
        (!edgeSidecar || useSharedNodeProxy) &&
        (!spec.egress.length || useSharedNodeProxy)

      const tryClaimStandbyViaAgent = async (pods: ReadonlyArray<KubeObject>): Promise<Running | null> => {
        if (!canAtomicAgentStandby || !sharedProxyInfo?.agentMasterKey || !k8s) return null
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => standbyStaticMatch(item, nowMs) && isStandbyRunning(item)), standbyOrderIndex)
        if (!candidates.length) return null

        const agentCandidates = candidates.filter((cand) => {
          const nonce = cand.metadata?.annotations?.[AGENT_NONCE_ANN]
          const candIp = cand.status?.podIP
          const candNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : ""
          return Boolean(nonce && candIp && candNode && snapshotProxyByNode[candNode]?.podIp)
        })
        if (!agentCandidates.length) return null

        const bundleB64 = request.getCompactBundle ? await request.getCompactBundle() : undefined
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls()
        const client = getAgentClient(sharedProxyInfo.agentMasterKey)

        for (const cand of agentCandidates) {
          const candName = String(cand.metadata?.name ?? "")
          const candNode = String(cand.spec?.nodeName ?? "")
          const candIp = String(cand.status?.podIP ?? "")
          const candUid = String(cand.metadata?.uid ?? "")
          const candNonce = String(cand.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "")
          if (!candName || !candNode || !candIp || !candNonce) continue
          if ((edgeSidecar || sharedEgressRoutes) && !nodeProxyByNode[candNode]?.podIp) continue

          const snapToken = randomBytes(32).toString("hex")
          const exitId = `${candName}-${boot}-exit`
          const candDirectRestoreJson = await buildDirectRestoreForNode(candNode)
          const claimPayloadObj: Record<string, unknown> = {
            diskMode: "ephemeral",
            diskGib: config.diskGiB,
            hosts: hosts.length ? `${hosts.join("\n")}\n` : "",
            egressCaCrt,
            egressCaHash,
            snapshotUrl,
            exitId,
            restoreCompression: restore?.compression ?? "",
            restoreJson: restoreParts.restoreJson,
            restoreMetaJson: restoreParts.restoreMetaJson,
            timeoutSeconds: request.timeoutSeconds,
            token: snapToken,
            directRestoreJson: candDirectRestoreJson,
            ...(bundleB64 ? { bundleB64 } : {}),
            env: effectiveEnv,
            command: request.command,
          }

          const { podToken } = derivePodAgentToken(sharedProxyInfo.agentMasterKey, ns, candName, candNonce)
          const nodeInternalIp =
            sched?.getNodeInternalIp?.(clusterKey, candNode) ??
            nodeProxyByNode[candNode]?.nodeInternalIp ??
            lastNodeInternalIpByNode[candNode]
          const gatewayPodName = nodeProxyByNode[candNode]?.podName ?? pickReadyNodeProxy(candNode)?.podName
          const target: AgentTarget = {
            clusterKey,
            podIp: candIp,
            podToken,
            ...(nodeInternalIp ? { nodeInternalIp } : {}),
            ...(gatewayPodName ? { gatewayPodName } : {}),
          }

          const bootStream = createBootStream()
          let claimRes: Awaited<ReturnType<AgentClient["claimStream"]>>
          try {
            claimRes = await client.claimStream(target, claimPayloadObj, (line) => bootStream.pushLine(line))
          } catch (cause) {
            if (cause instanceof AgentUnavailableError) {
              // Topology C (gateway unreachable): fall back to K8s PATCH + WS --claim --stream.
              return null
            }
            if (cause instanceof AgentRequestError && (cause.status === 401 || cause.status === 403)) {
              invalidateSharedProxyInfo()
              return null
            }
            if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
            else releaseActiveStandbyLease()
            throw cause
          }
          if (claimRes.status === 409) {
            if (candName === activeStandbyLease) activeStandbyLease = undefined
            continue
          }
          if (candName === activeStandbyLease) activeStandbyLease = undefined
          else if (activeStandbyLease) releaseActiveStandbyLease()

          // Atomic claim won (HTTP 200)! Guest boot is now streaming into `bootStream`.
          // Wrap post-claim setup in try/catch so a failure in registerSharedSessionsForPod or patchP
          // explicitly deletes `candName` (never leaking a running claimed pod with role=standby).
          const cleanupClaimedStandby = async (runningRef?: Running) => {
            await Promise.all([
              k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined),
              cleanupProxySessionsFor(pod, runningRef).catch(() => undefined),
            ])
            podRuntimeMeta.delete(candName)
            if (sched) {
              await Promise.all([
                sched.removePod(clusterKey, candName).catch(() => undefined),
                sched.releaseStandbyLease?.(clusterKey, candName).catch(() => undefined),
                sched.invalidate(clusterKey, pod).catch(() => undefined),
              ])
            }
          }

          void claimRes.done.then(
            () => bootStream.finish({ ok: true }),
            (err) => bootStream.finish({ ok: false, error: shortMessage(err) }),
          )

          // Immediately fire K8s PATCH pod asynchronously (overlapped with guest boot) AND register
          // shared proxy sessions in parallel (0 blocking EKS calls!).
          const claimAnnotations = {
            ...(first ? { [BOOTED]: boot } : {}),
            ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
            ...(overlayKey ? { [OVERLAY_ANN]: overlayKey } : {}),
            [SHARED_PROXY_ANN]: "1",
          }
          const annOps = Object.entries(claimAnnotations).map(([ak, av]) => ({
            op: "add",
            path: `/metadata/annotations/${ak.replaceAll("/", "~1")}`,
            value: av,
          }))
          const patchP = k8s.patchJson("pod", candName, [
            { op: "test", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "standby" },
            { op: "replace", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "sandbox" },
            { op: "add", path: `/metadata/labels/${SANDBOX.replaceAll("/", "~1")}`, value: pod },
            { op: "add", path: `/metadata/labels/${BOOT.replaceAll("/", "~1")}`, value: boot },
            ...annOps,
          ])

          const running: Running = {
            pod: candName,
            sandboxKey: pod,
            boot,
            nodeName: candNode,
            podIp: candIp,
            ...(candUid ? { podUid: candUid } : {}),
            agentNonce: candNonce,
            image,
            arch,
            sharedProxy: true,
            companions: [],
            ...(bundleB64 ? { bundleDelivered: true } : {}),
            bootStream,
          }

          // If PATCH pod fails early, abort bootStream immediately (no 600s stall) and clean up `candName`!
          void patchP.then(
            (patched) => {
              if (sched) {
                void sched
                  .report(clusterKey, {
                    podName: pod,
                    nodeName: candNode,
                    image,
                    ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
                    pod: patched,
                  })
                  .catch(() => undefined)
              }
            },
            (err) => {
              bootStream.finish({ ok: false, error: `updating claimed standby pod ${candName}: ${shortMessage(err)}` })
              void cleanupClaimedStandby(running)
            },
          )

          try {
            await registerSharedSessionsForPod({
              podName: candName,
              podUid: candUid,
              podIp: candIp,
              nodeName: candNode,
              snapToken,
              exitId,
              registerSnapshot: true,
              registerNode: useSharedNodeProxy,
            })
          } catch (cause) {
            await cleanupClaimedStandby(running)
            throw cause
          }

          podRuntimeMeta.set(candName, {
            podName: candName,
            boot,
            sandboxKey: pod,
            nodeName: candNode,
            podIp: candIp,
            ...(candUid ? { podUid: candUid } : {}),
            agentNonce: candNonce,
            image,
            arch,
            sharedProxy: true,
            hasCustomSidecars: false,
          })
          // Await overlapped K8s PATCH pod before `streamBoot` completes; clean up & fail if PATCH failed.
          bootStream.setFinalize(async () => {
            try {
              await patchP
            } catch (cause) {
              await cleanupClaimedStandby(running)
              throw fail(`updating claimed standby pod ${candName}: ${shortMessage(cause)}`)
            }
          })
          return running
        }
        return null
      }

      const tryClaimStandby = async (pods: ReadonlyArray<KubeObject>): Promise<boolean> => {
        if (!k8s || config.disk !== "ephemeral" || legacyDisk) return false
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => standbyStaticMatch(item, nowMs) && isStandbyRunning(item)), standbyOrderIndex)
        if (!candidates.length) return false
        const isFullySharedStandby =
          useSharedSnapshotProxy &&
          customSidecars.length === 0 &&
          (!edgeSidecar || useSharedNodeProxy) &&
          (!spec.egress.length || useSharedNodeProxy)
        const claimAnnotations = {
          ...(first ? { [BOOTED]: boot } : {}),
          ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
          ...(overlayKey ? { [OVERLAY_ANN]: overlayKey } : {}),
          ...(isFullySharedStandby ? { [SHARED_PROXY_ANN]: "1" } : {}),
        }
        const annOps = Object.entries(claimAnnotations).map(([ak, av]) => ({
          op: "add",
          path: `/metadata/annotations/${ak.replaceAll("/", "~1")}`,
          value: av,
        }))
        for (const cand of candidates) {
          const candName = String(cand.metadata?.name ?? "")
          const rv = String(cand.metadata?.resourceVersion ?? "")
          if (!candName || !rv) continue
          try {
            const patched = await k8s.patchJson("pod", candName, [
              { op: "test", path: "/metadata/resourceVersion", value: rv },
              { op: "test", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "standby" },
              { op: "replace", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "sandbox" },
              { op: "add", path: `/metadata/labels/${SANDBOX.replaceAll("/", "~1")}`, value: pod },
              { op: "add", path: `/metadata/labels/${BOOT.replaceAll("/", "~1")}`, value: boot },
              ...annOps,
            ])
            claimedPod = candName
            claimedNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
            claimedStandbyObj = patched
            if (candName === activeStandbyLease) activeStandbyLease = undefined
            else if (activeStandbyLease) releaseActiveStandbyLease()
            if (sched) void sched.upsertPod(clusterKey, patched).catch(() => undefined)
            return true
          } catch (cause) {
            if (cause instanceof KubeStatusError && (cause.status === 409 || cause.status === 422)) {
              if (candName === activeStandbyLease) activeStandbyLease = undefined
              continue
            }
            if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
            else releaseActiveStandbyLease()
            throw cause
          }
        }
        return false
      }
      const tryClaimHold = async (pods: ReadonlyArray<KubeObject>): Promise<boolean> => {
        if (!reserveKey) return false
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => holdStaticMatch(item, nowMs) && isHoldRunning(item)), holdOrderIndex)
        if (!candidates.length) return false
        for (const cand of candidates) {
          const candName = String(cand.metadata?.name ?? "")
          if (!candName) continue
          if (k8s) {
            const rv = String(cand.metadata?.resourceVersion ?? "")
            if (!rv) continue
            try {
              await k8s.patchJson("pod", candName, [
                { op: "test", path: "/metadata/resourceVersion", value: rv },
                { op: "test", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "reservation" },
                { op: "replace", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "claimed" },
                { op: "add", path: `/metadata/labels/${SANDBOX.replaceAll("/", "~1")}`, value: pod },
              ])
              claimedHoldPod = candName
              claimedHoldNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
              if (sched) void sched.removePod(clusterKey, candName).catch(() => undefined)
              return true
            } catch (cause) {
              if (cause instanceof KubeStatusError && (cause.status === 409 || cause.status === 422)) continue
              throw cause
            }
          } else {
            const del = await kubectl(["delete", "pod", candName, "--wait=true", "--timeout=30s"], { timeoutMs: 35_000 })
            if (del.code === 0) {
              claimedHoldPod = candName
              claimedHoldNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
              claimedHoldDeleted = true
              if (sched) void sched.removePod(clusterKey, candName).catch(() => undefined)
              return true
            }
            if (/NotFound|not found/i.test(del.stderr)) continue
            throw fail(`claiming reserved slot ${candName}: ${lastLine(del.stderr) || `kubectl exit ${del.code}`}`)
          }
        }
        return false
      }

      agentClaimedRunning = await tryClaimStandbyViaAgent(standbyPods)
      if (agentClaimedRunning) return agentClaimedRunning

      const claimedStandby = await tryClaimStandby(standbyPods)
      if (!claimedStandby) releaseActiveStandbyLease()
      if (!claimedStandby && reserveKey && !(await tryClaimHold(holdPods))) {
        const hasPendingMatching = (pods: ReadonlyArray<KubeObject>) => {
          const nowMs = Date.now()
          return pods.some((p) => {
            if (p.metadata?.deletionTimestamp || p.status?.phase !== "Pending") return false
            return standbyStaticMatch(p, nowMs) || holdStaticMatch(p, nowMs)
          })
        }
        const initialAll = [...standbyPods, ...holdPods]
        if (hasPendingMatching(initialAll)) {
          announce(`waiting for a reserved slot for key "${reserveKey}" to become ready`)
          const keySelector = `sbxctl.dev/app=${config.app},${RESERVATION_KEY}=${reserveKey}`
          for (const deadline = Date.now() + 300_000; Date.now() < deadline; ) {
            let current: KubeObject[] = []
            if (k8s) {
              const tracked = new Map<string, KubeObject>()
              const found = await k8s.watch(
                "pod",
                { labelSelector: keySelector },
                (ev) => {
                  if (ev.type === "INITIAL") {
                    tracked.clear()
                    for (const item of ev.items) if (item.metadata?.name) tracked.set(String(item.metadata.name), item)
                  } else if (ev.type === "DELETED") {
                    tracked.delete(String(ev.object.metadata?.name ?? ""))
                  } else if (ev.object.metadata?.name) {
                    tracked.set(String(ev.object.metadata.name), ev.object)
                  }
                  const nowMs = Date.now()
                  const all = [...tracked.values()]
                  if (all.some((p) => (standbyStaticMatch(p, nowMs) && isStandbyRunning(p)) || (holdStaticMatch(p, nowMs) && isHoldRunning(p)))) {
                    return "ready" as const
                  }
                  if (!hasPendingMatching(all)) return "empty" as const
                  return undefined
                },
                Math.max(1000, deadline - Date.now()),
              )
              if (found === "empty" || !found) break
              current = [...tracked.values()]
            } else {
              await transport.sleep(2000)
              current = await listPods(keySelector)
              const nowMs = Date.now()
              if (
                !current.some((p) => (standbyStaticMatch(p, nowMs) && isStandbyRunning(p)) || (holdStaticMatch(p, nowMs) && isHoldRunning(p))) &&
                !hasPendingMatching(current)
              ) {
                break
              }
            }
            agentClaimedRunning = await tryClaimStandbyViaAgent(current)
            if (agentClaimedRunning) return agentClaimedRunning
            if ((await tryClaimStandby(current)) || (await tryClaimHold(current))) break
            if (!hasPendingMatching(current)) break
          }
        }

        if (!claimedPod && !claimedHoldPod) {
          const latest = await listPods(`sbxctl.dev/app=${config.app},${RESERVATION_KEY}=${reserveKey}`)
          const liveSlots = latest.filter((p) => {
            if (p.metadata?.deletionTimestamp) return false
            const role = p.metadata?.labels?.[ROLE]
            const phase = p.status?.phase
            return (role === "standby" || role === "reservation") && phase !== "Succeeded" && phase !== "Failed"
          })
          if (liveSlots.length > 0) {
            throw fail(
              `reservation key "${reserveKey}" has ${liveSlots.length} slot${liveSlots.length === 1 ? "" : "s"} on ${config.description}, but none match this sandbox (${request.cpu} vCPU, ${request.memoryMiB} MiB, ${arch}): check \`sbx reserve ls --key ${reserveKey}\` or reserve with matching settings`,
            )
          }
          throw fail(
            `no reserved slots are available for key "${reserveKey}" on ${config.description}: hold room first with \`sbx reserve --count N --key ${reserveKey}\`, check \`sbx reserve ls\`, or omit --reserve-key`,
          )
        }
      }

      let finalDecision = decision
      if (!claimedPod && !claimedHoldPod && !reserveKey && (scheduleReq.standbyCandidates?.length ?? 0) > 0 && sched && finalDecision?.topNode) {
        const { standbyCandidates: _omitStandby, ...coldScheduleReq } = scheduleReq
        const refreshed = await sched.schedule(clusterKey, coldScheduleReq, { reserveLease: true })
        if (refreshed?.stale) {
          const freshData = await listClusterNodesAndPods()
          if (freshData) finalDecision = (await sched.schedule(clusterKey, coldScheduleReq, { snapshot: freshData, reserveLease: true })) ?? finalDecision
        } else if (refreshed) {
          finalDecision = refreshed
        }
      }

      const preferredNodes = finalDecision?.preferredNodes ?? []
      const topNode = finalDecision?.topNode
      const targetNode = claimedNode ?? claimedHoldNode ?? topNode

      const createPod = async (podObj: KubeObject, throwNameInUse = false): Promise<KubeObject> => {
        if (!k8s) throw fail("k8s client required")
        const targetName = String(podObj.metadata?.name ?? "")
        try {
          return await k8s.createOrApply(podObj)
        } catch (cause) {
          if (cause instanceof KubeStatusError && cause.status === 409) {
            const existing = await k8s.get("pod", targetName)
            if (existing?.metadata?.deletionTimestamp && (await waitPodDeleted(targetName, existing))) {
              try {
                return await k8s.createOrApply(podObj)
              } catch (retryCause) {
                if (retryCause instanceof KubeStatusError && retryCause.status === 409 && throwNameInUse) throw new NameInUse({ name: request.name })
                throw retryCause
              }
            }
            if (throwNameInUse) throw new NameInUse({ name: request.name })
          }
          throw cause
        }
      }

      // Warm-standby claimed via K8s PATCH pod (legacy clusters, Topology C, or custom sidecars).
      if (k8s && claimedPod) {
        const claimedPodIp = String(claimedStandbyObj?.status?.podIP ?? "")
        const claimedPodUid = String(claimedStandbyObj?.metadata?.uid ?? "")
        const claimedNonce = claimedStandbyObj?.metadata?.annotations?.[AGENT_NONCE_ANN]
          ? String(claimedStandbyObj.metadata.annotations[AGENT_NONCE_ANN])
          : undefined
        const [resolvedSnapProxy, resolvedNodeProxy] = await Promise.all([
          useSharedSnapshotProxy && claimedNode && claimedPodIp
            ? lookupProxyForNode("snapshot-proxy", claimedNode, snapshotProxyByNode, 60_000)
            : Promise.resolve(null),
          useSharedNodeProxy && claimedNode && claimedPodIp
            ? lookupProxyForNode("node-proxy", claimedNode, nodeProxyByNode, 60_000)
            : Promise.resolve(null),
        ])
        const standbyDirectRestoreJson = await buildDirectRestoreForNode(targetNode)
        const standbyHasSharedSnap = Boolean(resolvedSnapProxy?.podIp)
        const standbyHasSharedNode = Boolean(resolvedNodeProxy?.podIp)
        const standbySnap = standbyHasSharedSnap
          ? null
          : snapshotObjects(pod, boot, request.name, image, arch, bucket, lifetime, restore, {
              ...(blobCacheInfo ? { cacheUrlOverride: blobCacheInfo.url } : {}),
              exitPod: claimedPod,
              snapshotPodName: `${pod}-sn-${boot}`,
              ...(targetNode ? { preferNode: targetNode } : {}),
              ...(standbyDirectRestoreJson ? { directRestoreJson: standbyDirectRestoreJson } : {}),
            })
        // If cluster had node-proxy on other nodes but NOT on `claimedNode`, rebuild legacy edge/egress companions!
        const standbySidecars =
          !standbyHasSharedNode && useSharedNodeProxy && edgeSidecar
            ? await Promise.all(
                spec.sidecars.map(async (side) => {
                  const img = await images.ensure(side.image, `linux/${arch}`, announce)
                  return sidecarObjects(pod, side, img, arch, lifetime)
                }),
              )
            : sidecars
        const standbyEgress =
          !standbyHasSharedNode && !egress && spec.egress.length
            ? await egressObjects(pod, request, arch, lifetime)
            : egress
        const next = [
          ...standbySidecars.flat().map((o) => withPreferNode(o, targetNode)),
          ...(!standbyHasSharedNode ? (standbyEgress?.objects ?? []).map((o) => withPreferNode(o, targetNode)) : []),
          ...(standbySnap?.objects ?? []),
        ]
        const needsFence = next.some((o) => o.kind === "Pod")
        const snapPodObj = standbySnap ? next.find((o) => o.kind === "Pod" && o.metadata?.name === standbySnap.podName) : undefined
        const companionServices = next.filter((o) => o.kind === "Service")
        const allCompanionSecrets = next.filter((o) => o.kind === "Secret")
        const otherCompanionPods = next.filter((o) => o.kind === "Pod" && o !== snapPodObj)

        // Start compact boot bundle preparation concurrently with Wave B K8s calls.
        const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null

        // Wave B: Fence + companion Services + companion Secrets (only for non-shared companions), chaining
        // companion Pods off their own Secret creation.
        const secretPromises = new Map<string, Promise<KubeObject>>()
        for (const sec of allCompanionSecrets) {
          const secName = String(sec.metadata?.name ?? "")
          secretPromises.set(secName, k8s.createOrApply(sec))
        }
        const chainedPodPs: Array<Promise<KubeObject>> = []
        const chainCompanionPod = (podObj: KubeObject, secretName: string) => {
          const ownSecP = secretPromises.get(secretName)
          const p = (ownSecP ?? Promise.resolve()).then(() => createPod(podObj))
          p.catch(() => undefined)
          chainedPodPs.push(p)
        }
        if (snapPodObj && standbySnap) chainCompanionPod(snapPodObj, standbySnap.name)
        for (const p of otherCompanionPods) chainCompanionPod(p, String(p.metadata?.name ?? ""))

        const snapToken = standbySnap
          ? String(allCompanionSecrets.find((s) => s.metadata?.name === standbySnap.tokenSecret)?.stringData?.token ?? "")
          : randomBytes(32).toString("hex")
        const exitId = standbySnap?.exitId ?? `${claimedPod}-${boot}-exit`

        const sessionRegP =
          (standbyHasSharedSnap || standbyHasSharedNode) && claimedNode && claimedPodIp
            ? registerSharedSessionsForPod({
                podName: claimedPod,
                podUid: claimedPodUid,
                podIp: claimedPodIp,
                nodeName: claimedNode,
                snapToken,
                exitId,
                registerSnapshot: standbyHasSharedSnap,
                registerNode: standbyHasSharedNode,
              })
            : Promise.resolve()

        const [, createdServices, , bundleRes] = await Promise.all([
          needsFence ? k8s.createOrApply(fence(pod)) : Promise.resolve(null),
          Promise.all(companionServices.map((svc) => k8s.createOrApply(svc))),
          Promise.all([...secretPromises.values()]),
          bundleB64P ?? Promise.resolve(null),
          sessionRegP,
        ])
        if (bundleRes && !bundleRes.ok) throw bundleRes.error
        const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
        const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls(serviceIps, {
          useSharedNode: standbyHasSharedNode,
          useSharedSnap: standbyHasSharedSnap,
          legacyEgress: standbyEgress,
        })

        const claimPayload = JSON.stringify({
          diskMode: "ephemeral",
          diskGib: config.diskGiB,
          hosts: hosts.length ? `${hosts.join("\n")}\n` : "",
          egressCaCrt,
          egressCaHash,
          snapshotUrl,
          exitId,
          restoreCompression: restore?.compression ?? "",
          restoreJson: standbySnap?.restoreJson ?? restoreParts.restoreJson,
          restoreMetaJson: standbySnap?.restoreMetaJson ?? restoreParts.restoreMetaJson,
          timeoutSeconds: request.timeoutSeconds,
          token: snapToken,
          directRestoreJson: standbyDirectRestoreJson,
          ...(bundleB64 ? { bundleB64 } : {}),
          env: standbyHasSharedNode ? effectiveEnv : spec.env,
          command: request.command,
        })

        const launchPath =
          claimedStandbyObj?.metadata?.labels?.[STANDBY_CFG] === runtimeCfgHash
            ? "/run/sbx-runtime/launch.sh"
            : "/run/sbx-standby-bin/launch.sh"

        let bootStream: BootStream | undefined
        if (bundleB64) {
          // Stream S:/E:/P: lines directly over 1 single WS exec (`--claim --stream`) with 0 waitReady polling.
          const streamCtrl = createBootStream()
          bootStream = streamCtrl
          const execP = runPodExec(claimedPod, "sandbox", ["bash", launchPath, "--claim", "--stream"], {
            stdin: claimPayload,
            timeoutMs: 600_000,
            maxRetries: 1,
            onStdout: (chunk) => streamCtrl.pushChunk(chunk),
          })
          void execP.then(
            (res) => {
              if (res.code !== 0) {
                streamCtrl.finish({ ok: false, error: `claiming standby pod ${claimedPod}: ${lastLine(res.stderr || res.stdout) || `exit ${res.code}`}` })
              } else {
                streamCtrl.finish({ ok: true })
              }
            },
            (err) => streamCtrl.finish({ ok: false, error: shortMessage(err) }),
          )
          if (chainedPodPs.length) await Promise.all(chainedPodPs)
        } else {
          const [claimRes] = await Promise.all([
            runPodExec(claimedPod, "sandbox", ["bash", launchPath, "--claim"], {
              stdin: claimPayload,
              timeoutMs: 30_000,
              maxRetries: 1,
            }),
            ...chainedPodPs,
          ])
          if (claimRes.code !== 0) {
            throw fail(`claiming standby pod ${claimedPod}: ${lastLine(claimRes.stderr || claimRes.stdout) || `exit ${claimRes.code}`}`)
          }
        }

        if (sched && claimedNode) {
          void sched
            .report(clusterKey, {
              podName: pod,
              nodeName: claimedNode,
              image,
              ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
              ...(claimedStandbyObj ? { pod: claimedStandbyObj } : {}),
            })
            .catch(() => undefined)
        }
        const otherCompanions = otherCompanionPods.map((o) => String(o.metadata.name))
        const isShared = standbyHasSharedSnap && (!edgeSidecar || standbyHasSharedNode) && (!spec.egress.length || standbyHasSharedNode)
        podRuntimeMeta.set(claimedPod, {
          podName: claimedPod,
          boot,
          sandboxKey: pod,
          ...(claimedNode ? { nodeName: claimedNode } : {}),
          ...(claimedPodIp ? { podIp: claimedPodIp } : {}),
          ...(claimedPodUid ? { podUid: claimedPodUid } : {}),
          ...(claimedNonce ? { agentNonce: claimedNonce } : {}),
          image,
          arch,
          ...(isShared ? { sharedProxy: true } : {}),
          hasCustomSidecars: customSidecars.length > 0 || otherCompanions.length > 0 || Boolean(snapPodObj),
        })
        return {
          pod: claimedPod,
          sandboxKey: pod,
          boot,
          ...(claimedNode ? { nodeName: claimedNode } : {}),
          ...(claimedPodIp ? { podIp: claimedPodIp } : {}),
          ...(claimedPodUid ? { podUid: claimedPodUid } : {}),
          ...(claimedNonce ? { agentNonce: claimedNonce } : {}),
          image,
          arch,
          ...(isShared ? { sharedProxy: true } : {}),
          companions: otherCompanions,
          ...(bundleB64 ? { bundleDelivered: true } : {}),
          ...(bootStream ? { bootStream } : {}),
        }
      }

      // Cold-pod path: wait for any colliding existing pod on the deterministic `pod` name.
      const sameNamePod = existingPods.find((p) => p.metadata?.name === pod)
      if (sameNamePod) {
        if (sameNamePod.metadata?.deletionTimestamp && k8s) {
          if (!(await waitPodDeleted(pod, sameNamePod))) throw new NameInUse({ name: request.name })
        } else {
          await stop(pod, { wait: true })
        }
      }

      const resources = { cpu: String(request.cpu), memory: `${request.memoryMiB}Mi` }
      const diskMode = legacyDisk ? "ebs" : config.disk
      const diskVolName = legacyDisk ? "disk" : diskMode === "ebs" ? `disk-${boot}` : "disk"
      const diskVolume = legacyDisk
        ? { name: diskVolName, persistentVolumeClaim: { claimName: legacyDisk } }
        : diskMode === "ebs"
          ? {
              name: diskVolName,
              ephemeral: {
                volumeClaimTemplate: {
                  metadata: { labels: { "sbxctl.dev/app": config.app, [SANDBOX]: pod, "sbxctl.dev/disk-of": pod } },
                  spec: { accessModes: ["ReadWriteOncePod"], storageClassName: config.storageClass, resources: { requests: { storage: `${config.diskGiB}Gi` } } },
                },
              },
            }
          : { name: diskVolName, emptyDir: { sizeLimit: `${config.diskGiB}Gi` } }
      const diskMountPath = diskMode === "ebs" ? "/sbx-disk" : "/sbx-disk-backing"
      const localityAffinity = buildLocalityNodeAffinity(preferredNodes)

      // Cold-Agent single-POST path: 1 single POST /pods (0 per-sandbox ConfigMaps/Secrets/Services/NetPols/companions!).
      const canUseColdAgent =
        Boolean(k8s && !legacyDisk && useSharedSnapshotProxy && hasAgentGateway && sharedProxyInfo?.agentMasterKey) &&
        customSidecars.length === 0 &&
        (!edgeSidecar || useSharedNodeProxy) &&
        (!spec.egress.length || useSharedNodeProxy)

      if (canUseColdAgent && k8s && sharedProxyInfo?.agentMasterKey) {
        const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null
        await ensureRuntimeConfigMap()

        const agentNonce = randomBytes(16).toString("hex")
        const { podToken, podTokenHash } = derivePodAgentToken(sharedProxyInfo.agentMasterKey, ns, pod, agentNonce)
        const coldAnnotations = {
          ...POD_ANNOTATIONS,
          ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
          ...(overlayKey ? { [OVERLAY_ANN]: overlayKey } : {}),
          [AGENT_NONCE_ANN]: agentNonce,
          [SHARED_PROXY_ANN]: "1",
        }
        const coldPod: KubeObject = {
          apiVersion: "v1",
          kind: "Pod",
          metadata: {
            ...meta(pod, pod, "sandbox", { [BOOT]: boot, ...(reserveKey ? { [RESERVATION_KEY]: reserveKey } : {}) }),
            annotations: coldAnnotations,
          },
          spec: podSpec(arch, request.timeoutSeconds, {
            terminationGracePeriodSeconds: 300,
            ...(claimedHoldNode ? preferNodeAffinity(claimedHoldNode) : localityAffinity ? { affinity: localityAffinity } : {}),
            containers: [
              {
                name: "sandbox",
                image,
                command: ["bash", "/run/sbx-runtime/launch.sh", "--cold-agent", String(config.diskGiB)],
                // Zero secrets or user env vars in Pod spec/etcd: delivered in-memory via `/v1/claim`.
                env: [
                  { name: "SBX_RUNTIME_DIR", value: "/run/sbx-runtime" },
                  { name: "SBX_AGENT_TOKEN_HASH", value: podTokenHash },
                ],
                securityContext: { privileged: true },
                resources: { requests: resources, limits: resources },
                volumeMounts: [
                  { name: diskVolName, mountPath: diskMountPath },
                  { name: "runtime", mountPath: "/run/sbx-runtime", readOnly: true },
                ],
              },
            ],
            volumes: [
              diskVolume,
              { name: "runtime", configMap: { name: runtimeConfigMapName, defaultMode: 0o755 } },
            ],
          }),
        }

        const releaseHoldP =
          claimedHoldPod && !claimedHoldDeleted ? k8s.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: false }) : null
        const [podRes] = await Promise.all([
          settled(createPod(coldPod, true)),
          ...(releaseHoldP ? [releaseHoldP] : []),
        ])
        if (!podRes.ok) throw podRes.error
        const createdPod = podRes.value
        if (sched) void sched.upsertPod(clusterKey, createdPod).catch(() => undefined)
        const initialPod = createdPod.metadata?.resourceVersion
          ? { items: [createdPod], resourceVersion: String(createdPod.metadata.resourceVersion) }
          : undefined

        const startedPod = await waitRunning(pod, `sandbox ${request.name}`, 300_000, initialPod)
        const scheduledNode = startedPod?.spec?.nodeName ? String(startedPod.spec.nodeName) : (targetNode ?? "")
        const podIp = String(startedPod?.status?.podIP ?? "")
        const podUid = String(startedPod?.metadata?.uid ?? createdPod.metadata?.uid ?? "")
        if (!scheduledNode || !podIp) {
          throw fail(`sandbox ${request.name} started without nodeName/podIP`)
        }

        const snapToken = randomBytes(32).toString("hex")
        const exitId = `${pod}-${boot}-exit`

        const [coldDirectRestoreJson, , bundleRes] = await Promise.all([
          buildDirectRestoreForNode(scheduledNode),
          registerSharedSessionsForPod({
            podName: pod,
            podUid,
            podIp,
            nodeName: scheduledNode,
            snapToken,
            exitId,
            registerSnapshot: true,
            registerNode: useSharedNodeProxy,
          }),
          bundleB64P ?? Promise.resolve(null),
        ])
        if (bundleRes && !bundleRes.ok) throw bundleRes.error
        const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls()

        const claimPayloadObj: Record<string, unknown> = {
          diskMode,
          diskGib: config.diskGiB,
          hosts: hosts.length ? `${hosts.join("\n")}\n` : "",
          egressCaCrt,
          egressCaHash,
          snapshotUrl,
          exitId,
          restoreCompression: restore?.compression ?? "",
          restoreJson: restoreParts.restoreJson,
          restoreMetaJson: restoreParts.restoreMetaJson,
          timeoutSeconds: request.timeoutSeconds,
          token: snapToken,
          directRestoreJson: coldDirectRestoreJson,
          ...(bundleB64 ? { bundleB64 } : {}),
          env: effectiveEnv,
          command: request.command,
        }

        const nodeProxyOnNode = await lookupProxyForNode("node-proxy", scheduledNode, nodeProxyByNode, 60_000)
        const nodeInternalIp =
          nodeProxyOnNode?.nodeInternalIp ??
          (await resolveNodeInternalIp(scheduledNode))
        const gatewayPodName = nodeProxyOnNode?.podName ?? pickReadyNodeProxy(scheduledNode)?.podName
        const target: AgentTarget = {
          clusterKey,
          podIp,
          podToken,
          ...(nodeInternalIp ? { nodeInternalIp } : {}),
          ...(gatewayPodName ? { gatewayPodName } : {}),
        }

        const bootStream = createBootStream()
        const client = getAgentClient(sharedProxyInfo.agentMasterKey)
        let claimedViaAgent = false
        const retryBackoffs = [50, 100, 150, 200, 300, 500]
        for (let attempt = 0; attempt < 25; attempt++) {
          try {
            const res = await client.claimStream(target, claimPayloadObj, (line) => bootStream.pushLine(line))
            if (res.status === 200) {
              claimedViaAgent = true
              void res.done.then(
                () => bootStream.finish({ ok: true }),
                (err) => bootStream.finish({ ok: false, error: shortMessage(err) }),
              )
              break
            }
            throw fail(`cold sandbox ${pod} returned unexpected 409 on claim`)
          } catch (cause) {
            if (cause instanceof AgentUnavailableError && /HTTP (502|503|504)/.test(cause.message) && attempt < 24) {
              await transport.sleep(retryBackoffs[Math.min(attempt, retryBackoffs.length - 1)]!)
              continue
            }
            if (cause instanceof AgentUnavailableError) {
              // Topology C fallback: deliver claim over K8s WS `--claim --stream` (still 1 POST /pods!).
              break
            }
            throw cause
          }
        }

        if (!claimedViaAgent) {
          const claimPayloadStr = JSON.stringify(claimPayloadObj)
          if (bundleB64) {
            const execP = runPodExec(pod, "sandbox", ["bash", "/run/sbx-runtime/launch.sh", "--claim", "--stream"], {
              stdin: claimPayloadStr,
              timeoutMs: 600_000,
              maxRetries: 5,
              onStdout: (chunk) => bootStream.pushChunk(chunk),
            })
            void execP.then(
              (res) => {
                if (res.code !== 0) {
                  bootStream.finish({ ok: false, error: `claiming cold pod ${pod}: ${lastLine(res.stderr || res.stdout) || `exit ${res.code}`}` })
                } else {
                  bootStream.finish({ ok: true })
                }
              },
              (err) => bootStream.finish({ ok: false, error: shortMessage(err) }),
            )
          } else {
            const res = await runPodExec(pod, "sandbox", ["bash", "/run/sbx-runtime/launch.sh", "--claim"], {
              stdin: claimPayloadStr,
              timeoutMs: 30_000,
              maxRetries: 5,
            })
            if (res.code !== 0) throw fail(`claiming cold pod ${pod}: ${lastLine(res.stderr || res.stdout) || `exit ${res.code}`}`)
          }
        }

        if (sched) {
          void sched
            .report(clusterKey, {
              podName: pod,
              nodeName: scheduledNode,
              image,
              ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
              ...(startedPod ? { pod: startedPod } : { pod: createdPod }),
            })
            .catch(() => undefined)
        }
        if (first) {
          void k8s.patchAnnotations("pod", pod, { [BOOTED]: boot }).catch(() => undefined)
        }
        podRuntimeMeta.set(pod, {
          podName: pod,
          boot,
          sandboxKey: pod,
          nodeName: scheduledNode,
          podIp,
          ...(podUid ? { podUid } : {}),
          agentNonce,
          image,
          arch,
          sharedProxy: true,
          hasCustomSidecars: false,
        })
        return {
          pod,
          boot,
          nodeName: scheduledNode,
          podIp,
          ...(podUid ? { podUid } : {}),
          agentNonce,
          image,
          arch,
          sharedProxy: true,
          companions: [],
          ...(bundleB64 ? { bundleDelivered: true } : {}),
          ...(claimedViaAgent || bundleB64 ? { bootStream } : {}),
        }
      }

      // Legacy cold-pod path (clusters without DaemonSets/agent-master, legacy PVCs, or custom sidecars).
      const legacyDirectRestoreJson = await buildDirectRestoreForNode(targetNode)
      const snap = snapshotObjects(pod, boot, request.name, image, arch, bucket, lifetime, restore, {
        ...(blobCacheInfo ? { cacheUrlOverride: blobCacheInfo.url } : {}),
        ...(targetNode ? { preferNode: targetNode } : {}),
        ...(legacyDirectRestoreJson ? { directRestoreJson: legacyDirectRestoreJson } : {}),
      })
      const legacySidecars = useSharedNodeProxy && edgeSidecar
        ? await Promise.all(
            spec.sidecars.map(async (side) => {
              const img = await images.ensure(side.image, `linux/${arch}`, announce)
              return sidecarObjects(pod, side, img, arch, lifetime)
            }),
          )
        : sidecars
      const legacyEgress = !egress && spec.egress.length ? await egressObjects(pod, request, arch, lifetime) : egress
      const next = [
        ...legacySidecars.flat().map((o) => withPreferNode(o, targetNode)),
        ...(legacyEgress?.objects ?? []).map((o) => withPreferNode(o, targetNode)),
        ...snap.objects,
      ]
      // Exclude `<pod>-snapshot` from `companions` when `directRestoreJson` handles restore directly so `awaitSidecars` never blocks on it.
      const companions = next
        .filter((o) => o.kind === "Pod" && (!legacyDirectRestoreJson || o.metadata?.name !== snap.podName))
        .map((o) => String(o.metadata.name))

      const buildLegacyHostsAndSnapUrl = (serviceIps: ReadonlyMap<string, string>) => {
        const address = (name: string) => {
          const ip = serviceIps.get(name)
          if (!ip || ip === "None") throw fail(`service ${name} has no address`)
          return ip
        }
        const hosts: string[] = []
        for (const side of spec.sidecars) hosts.push(`${address(`${pod}-${k8sName(side.name)}`)} ${side.name} # sbx-nitro`)
        if (legacyEgress?.domains.length) hosts.push(`${address(legacyEgress.name)} ${legacyEgress.domains.join(" ")} # sbx-nitro`)
        return { hosts, snapshotUrl: `http://${address(snap.name)}:8080` }
      }

      const makeConfigMap = (hosts: ReadonlyArray<string>, snapshotUrl: string): KubeObject => ({
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: meta(`${pod}-cfg`, pod, "config"),
        // Nothing secret: this is mounted in the sandbox.
        data: {
          "launch.sh": launchSh,
          "layer.py": layerPy,
          "disk-mode": diskMode,
          "disk-gib": String(config.diskGiB),
          hosts: hosts.length ? `${hosts.join("\n")}\n` : "",
          "egress-ca.crt": legacyEgress?.certificate ?? "",
          "egress-ca.hash": legacyEgress?.caHash ?? "",
          "snapshot-url": snapshotUrl,
          "exit-id": snap.exitId,
          "restore-compression": restore?.compression ?? "",
          "restore.json": snap.restoreJson,
          "restore-meta.json": snap.restoreMetaJson,
        },
      })

      const sandboxAnnotations = {
        ...POD_ANNOTATIONS,
        ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
        ...(overlayKey ? { [OVERLAY_ANN]: overlayKey } : {}),
      }
      const sandboxPod: KubeObject = {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(pod, pod, "sandbox", { [BOOT]: boot, ...(reserveKey ? { [RESERVATION_KEY]: reserveKey } : {}) }), annotations: sandboxAnnotations },
        spec: podSpec(arch, request.timeoutSeconds, {
          terminationGracePeriodSeconds: 300,
          ...(claimedHoldNode ? preferNodeAffinity(claimedHoldNode) : localityAffinity ? { affinity: localityAffinity } : {}),
          containers: [
            {
              name: "sandbox",
              image,
              command: ["bash", "/run/sbx-nitro/launch.sh", ...request.command],
              env: Object.entries(spec.env).map(([name, value]) => ({ name, value })),
              // Root in its own microVM, not on the node: what layering its filesystem over the disk and Docker need.
              securityContext: { privileged: true },
              resources: { requests: resources, limits: resources },
              volumeMounts: [
                { name: diskVolName, mountPath: diskMountPath },
                { name: "config", mountPath: "/run/sbx-nitro", readOnly: true },
                { name: "snapshot-token", mountPath: "/run/sbx-snapshot", readOnly: true },
              ],
            },
          ],
          volumes: [
            diskVolume,
            { name: "config", configMap: { name: `${pod}-cfg`, defaultMode: 0o755 } },
            { name: "snapshot-token", secret: { secretName: snap.tokenSecret, defaultMode: 0o400 } },
          ],
        }),
      }

      let initialPod: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string } | undefined
      let createdPodForSched: KubeObject | undefined
      if (k8s) {
        const snapPodObj = next.find((o) => o.kind === "Pod" && o.metadata?.name === snap.podName)
        const companionServices = next.filter((o) => o.kind === "Service")
        const allCompanionSecrets = next.filter((o) => o.kind === "Secret")
        const otherCompanionPods = next.filter((o) => o.kind === "Pod" && o !== snapPodObj)

        // Wave 2: Fence + companion Services + companion Secrets (+ non-blocking hold DELETE) in parallel,
        // chaining EVERY companion Pod (snapshot, sidecars, egress) immediately off its own Secret creation.
        const releaseHoldP =
          claimedHoldPod && !claimedHoldDeleted ? k8s.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: false }) : null
        const secretPromises = new Map<string, Promise<KubeObject>>()
        for (const sec of allCompanionSecrets) {
          const secName = String(sec.metadata?.name ?? "")
          secretPromises.set(secName, k8s.createOrApply(sec))
        }
        const chainedPodPs: Array<Promise<KubeObject>> = []
        const chainCompanionPod = (podObj: KubeObject, secretName: string) => {
          const ownSecP = secretPromises.get(secretName)
          const p = (ownSecP ?? Promise.resolve()).then(() => createPod(podObj))
          p.catch(() => undefined)
          chainedPodPs.push(p)
        }
        if (snapPodObj) chainCompanionPod(snapPodObj, snap.name)
        for (const p of otherCompanionPods) chainCompanionPod(p, String(p.metadata?.name ?? ""))

        const [, createdServices] = await Promise.all([
          k8s.createOrApply(fence(pod)),
          Promise.all(companionServices.map((svc) => k8s.createOrApply(svc))),
          Promise.all([...secretPromises.values()]),
          ...(releaseHoldP ? [releaseHoldP] : []),
        ])
        const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl } = buildLegacyHostsAndSnapUrl(serviceIps)
        const configMapObj = makeConfigMap(hosts, snapshotUrl)

        // Wave 3: ConfigMap, sandbox pod, and awaiting companion pods already launched in Wave 2.
        // Inspect `sandboxPod` result first so a concurrent/duplicate `NameInUse` always wins over a companion 409
        // and never triggers cleanup of a live sandbox.
        const [cmRes, podRes, ...compRes] = await Promise.all([
          settled(k8s.createOrApply(configMapObj)),
          settled(createPod(sandboxPod, true)),
          ...chainedPodPs.map((p) => settled(p)),
        ])
        if (!podRes.ok) throw podRes.error
        if (!cmRes.ok) throw cmRes.error
        for (const r of compRes) if (!r.ok) throw r.error
        const createdPod = podRes.value
        createdPodForSched = createdPod
        if (sched) void sched.upsertPod(clusterKey, createdPod).catch(() => undefined)
        if (createdPod.metadata?.resourceVersion) {
          initialPod = { items: [createdPod], resourceVersion: String(createdPod.metadata.resourceVersion) }
        }
      } else {
        await apply(`starting what runs next to ${request.name}`, [fence(pod), ...next])
        const services = JSON.parse(await kube("looking at its services", ["get", "service", "-l", `${SANDBOX}=${pod}`, "-o", "json"])) as { items?: ReadonlyArray<KubeObject> }
        const serviceIps = new Map((services.items ?? []).map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl } = buildLegacyHostsAndSnapUrl(serviceIps)
        await apply(`starting ${request.name}`, [makeConfigMap(hosts, snapshotUrl), sandboxPod])
      }

      const startedPod = await waitRunning(pod, `sandbox ${request.name}`, 300_000, initialPod)
      const scheduledNode = startedPod?.spec?.nodeName ? String(startedPod.spec.nodeName) : targetNode
      if (sched) {
        void sched
          .report(clusterKey, {
            podName: pod,
            ...(scheduledNode ? { nodeName: scheduledNode } : {}),
            image,
            ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
            ...(startedPod ? { pod: startedPod } : createdPodForSched ? { pod: createdPodForSched } : {}),
          })
          .catch(() => undefined)
      }
      if (first) {
        if (k8s) {
          void k8s.patchAnnotations("pod", pod, { [BOOTED]: boot }).catch(() => undefined)
        } else {
          await kube(`marking ${pod} as booted`, ["annotate", "pod", pod, `${BOOTED}=${boot}`, "--overwrite"])
        }
      }
      return { pod, boot, image, arch, companions, ...(scheduledNode ? { nodeName: scheduledNode } : {}), ...(legacyDisk ? { legacyDisk } : {}) }
    } catch (cause) {
      releaseActiveStandbyLease()
      if (sched) await sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)
      if (cause instanceof NameInUse) throw cause
      await stop(pod).catch(() => undefined)
      if (cause instanceof KubeStatusError) throw fail(`starting ${request.name}: ${cause.message}`)
      throw cause
    }
  }

  const podImageOf = (p: KubeObject | null | undefined): string | undefined => {
    const containers = Array.isArray(p?.spec?.containers) ? (p.spec.containers as ReadonlyArray<KubeObject>) : undefined
    const fromContainer = containers?.find((c) => c?.name === "sandbox")?.image ?? containers?.[0]?.image
    if (typeof fromContainer === "string" && fromContainer) return fromContainer
    const fromAnn = p?.metadata?.annotations?.[IMAGE]
    return typeof fromAnn === "string" && fromAnn ? fromAnn : undefined
  }
  const podArchOf = (p: KubeObject | null | undefined): string | undefined => {
    const fromLabel = p?.metadata?.labels?.[ARCH]
    if (typeof fromLabel === "string" && fromLabel) return fromLabel
    const fromSel = p?.spec?.nodeSelector?.["kubernetes.io/arch"]
    if (typeof fromSel === "string" && fromSel) return fromSel
    const fromAnn = p?.metadata?.annotations?.[ARCH]
    return typeof fromAnn === "string" && fromAnn ? fromAnn : undefined
  }

  const find = async (id: string): Promise<Running | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const sched = schedulerClient()
    let found: KubeObject | null = null
    if (sched?.waitForPod && (await sched.isSnapshotFresh(clusterKey))) {
      found = await sched.waitForPod(clusterKey, parsed.pod, () => true, 0).catch(() => null)
    }
    if (!found) found = await get("pod", parsed.pod)
    if (found?.status?.phase !== "Running" || found.metadata?.labels?.[BOOT] !== parsed.boot) return null
    const nodeName = typeof found.spec?.nodeName === "string" && found.spec.nodeName ? found.spec.nodeName : undefined
    const podIp = typeof found.status?.podIP === "string" && found.status.podIP ? found.status.podIP : undefined
    const podUid = typeof found.metadata?.uid === "string" && found.metadata.uid ? found.metadata.uid : undefined
    const agentNonce =
      typeof found.metadata?.annotations?.[AGENT_NONCE_ANN] === "string" && found.metadata.annotations[AGENT_NONCE_ANN]
        ? String(found.metadata.annotations[AGENT_NONCE_ANN])
        : undefined
    const image = podImageOf(found)
    const arch = podArchOf(found)
    const sharedProxy = found.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
    const sandboxKey = String(found.metadata?.labels?.[SANDBOX] ?? parsed.pod)
    if (podIp || agentNonce || sharedProxy || image || arch) {
      podRuntimeMeta.set(parsed.pod, {
        podName: parsed.pod,
        boot: parsed.boot,
        sandboxKey,
        ...(nodeName ? { nodeName } : {}),
        ...(podIp ? { podIp } : {}),
        ...(podUid ? { podUid } : {}),
        ...(agentNonce ? { agentNonce } : {}),
        ...(image ? { image } : {}),
        ...(arch ? { arch } : {}),
        ...(sharedProxy ? { sharedProxy: true } : {}),
      })
    }
    return {
      pod: parsed.pod,
      sandboxKey,
      boot: parsed.boot,
      ...(nodeName ? { nodeName } : {}),
      ...(podIp ? { podIp } : {}),
      ...(podUid ? { podUid } : {}),
      ...(agentNonce ? { agentNonce } : {}),
      ...(image ? { image } : {}),
      ...(arch ? { arch } : {}),
      ...(sharedProxy ? { sharedProxy: true } : {}),
      companions: [],
    }
  }

  const alive = async ({ pod, boot }: Running) => {
    const found = await get("pod", pod)
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === boot
  }

  const parseCommittedBlobsFromOutput = (stdout: string, stderr: string): string[] => {
    const found: string[] = []
    const addKey = (v: unknown) => {
      if (typeof v === "string" && v.trim()) found.push(v.trim().replace(/^\/+/, ""))
    }
    const addKeyList = (v: unknown) => {
      if (Array.isArray(v)) for (const item of v) addKey(item)
    }
    for (const text of [stdout, stderr]) {
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim()
        if (!line.startsWith("{") || !line.endsWith("}")) continue
        try {
          const obj = JSON.parse(line) as Record<string, any>
          addKeyList(obj.localFlushedKeys)
          addKeyList(obj.blobs)
          addKey(obj.dataKey)
          addKey(obj.base?.dataKey)
          addKey(obj.delta?.dataKey)
          addKey(obj.dockerKey)
          addKey(obj.docker?.dataKey)
          addKey(obj.docker?.key)
          if (obj.manifest && typeof obj.manifest === "object") {
            addKey(obj.manifest.dataKey)
            addKey(obj.manifest.base?.dataKey)
            addKey(obj.manifest.dockerKey)
          }
        } catch {
          // ignore non-JSON lines
        }
      }
    }
    return [...new Set(found)]
  }

  /** Archive `/sbx-disk/upper` and `/sbx-disk/docker` into S3 via snapshot proxy, optionally stopping services in the same exec. */
  const runSnapshotCommand = async (running: Running, stopFirst: boolean) => {
    const { pod, boot, nodeName } = running
    const snapId = `${pod}-${boot}-${randomBytes(4).toString("hex")}`
    const cmdVec = ["bash", "/run/sbx-nitro/launch.sh", ...(stopFirst ? ["--stop-first"] : []), "--snapshot", snapId]
    const viaAgent = await tryAgentExec(pod, cmdVec, false, { timeoutMs: 600_000 }, running)
    const saved =
      viaAgent ??
      (await runPodExec(pod, "sandbox", cmdVec, { timeoutMs: 600_000, maxRetries: 2 }))
    if (saved.code !== 0) throw fail(`snapshotting ${pod}: ${lastLine(saved.stderr || saved.stdout) || `exit ${saved.code}`}`)
    const effectiveNodeName = nodeName ?? podRuntimeMeta.get(pod)?.nodeName
    const sched = schedulerClient()
    if (effectiveNodeName && sched) {
      let blobs = parseCommittedBlobsFromOutput(saved.stdout, saved.stderr)
      if (!blobs.length) {
        const manifest = await aws
          .snapshotBucket()
          .then((b) => aws.readSnapshotManifest(b, snapId))
          .catch(() => null)
        if (manifest) {
          blobs = [
            ...new Set(
              [manifest.base?.dataKey, manifest.dataKey, manifest.dockerKey].filter(
                (k): k is string => typeof k === "string" && k.length > 0,
              ),
            ),
          ]
        }
      }
      if (!blobs.length) {
        const ext = /\bcomp=gzip\b/.test(`${saved.stdout}\n${saved.stderr}`) ? "gz" : "zst"
        blobs = [`snapshots/${snapId}.tar.${ext}`]
      }
      await sched.report(clusterKey, { nodeName: effectiveNodeName, blobs, releaseLease: false })
    }
    return s3SnapshotId(snapId)
  }
  const snapshot = (running: Running) => runSnapshotCommand(running, false)
  const stopAndSnapshot = (running: Running) => runSnapshotCommand(running, true)

  /**
   * Proactively pre-warm (and optionally pin) S3 snapshot blobs on cluster `blob-cache` DaemonSet pods.
   * Uses signed `POST /warm/<key>` HMAC requests with `{ url, pin }` via direct HTTP (in-VPC),
   * `k8s.proxyPod(..., 8081, "POST", ...)` fallback, and `k8s.portForward(podName, 8081)` fallback
   * (for EKS Auto Mode CNI NetworkPolicy environments where kube-apiserver ENIs are blocked),
   * and reports warmed keys to the locality scheduler.
   */
  const prewarmSnapshotBlobs = async (
    keys: ReadonlyArray<string>,
    options?: { readonly pin?: boolean; readonly nodes?: ReadonlyArray<string> },
  ): Promise<{ readonly warmed: number; readonly failed: number }> => {
    const uniqueKeys = [...new Set(keys.map((k) => k.trim().replace(/^\/+/, "")).filter(Boolean))]
    if (!uniqueKeys.length) return { warmed: 0, failed: 0 }
    const blobCacheInfo = await loadBlobCacheInfo()
    if (!blobCacheInfo || !aws.presignS3Get) return { warmed: 0, failed: 0 }

    const sched = schedulerClient()
    let targets: Array<ProxyPodInfo & { readonly nodeName?: string }> = []
    if (sched?.listBlobCacheNodes) {
      targets = await sched.listBlobCacheNodes(clusterKey, config.app).catch(() => [])
    }
    if (!targets.length && k8s) {
      const listed = await k8s
        .list("pod", { labelSelector: `${ROLE}=blob-cache` })
        .then((r) => r.items)
        .catch(() => [])
      const { blobCacheByNode } = collectProxyPodsByNode(listed.map(projectPod), new Map(), config.app)
      updateCachedProxyMaps({}, {}, blobCacheByNode)
      targets = Object.entries(blobCacheByNode)
        .filter(([, info]) => info.ready && Boolean(info.podName))
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([nodeName, info]) => ({ ...info, nodeName }))
    }
    if (options?.nodes) {
      const allowed = new Set(options.nodes)
      targets = targets.filter((t) => Boolean(t.nodeName && allowed.has(t.nodeName)))
    }
    if (!targets.length) return { warmed: 0, failed: 0 }

    const bucket = await aws.snapshotBucket()
    const pin = options?.pin ?? true
    const signedBlobs = await Promise.all(
      uniqueKeys.map(async (key) => {
        const s3Url = await aws.presignS3Get!(bucket, key, 300).catch(() => null)
        if (!s3Url) return null
        const signed = signBlobCacheUrl({ url: "http://blob-cache:8081", key: blobCacheInfo.key }, "WARM", key, 300, s3Url)
        const parsed = new URL(signed)
        const pathAndQuery = `${parsed.pathname}${parsed.search}`
        const body = JSON.stringify({ url: s3Url, pin })
        return { key, pathAndQuery, body }
      }),
    )

    const pfTunnels = new Map<string, Promise<{ readonly localPort: number; readonly close?: () => void } | null>>()
    const openPortForward = (podName: string) => {
      if (!k8s?.portForward) return Promise.resolve(null)
      let p = pfTunnels.get(podName)
      if (!p) {
        p = k8s
          .portForward(podName, 8081, { timeoutMs: 10_000 })
          .then((res) => {
            if (res.fallbackToKubectl || res.localPort === undefined) {
              res.close?.()
              return null
            }
            return { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
          })
          .catch(() => null)
        pfTunnels.set(podName, p)
      }
      return p
    }

    let warmed = 0
    let failed = 0
    const sendWarm = async (target: ProxyPodInfo, pathAndQuery: string, body: string): Promise<boolean> => {
      if (target.podIp && transport.fetch) {
        try {
          const directRes = await transport.fetch(`http://${target.podIp}:8081${pathAndQuery}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
            timeoutMs: 500,
          })
          if (directRes.status >= 200 && directRes.status < 300) return true
          if (!k8s) return false
          if (directRes.status >= 400 && directRes.status < 500 && directRes.status !== 404) return false
        } catch {
          // Direct in-VPC HTTP unreachable (outside-VPC / laptop): fall back to k8s.proxyPod / k8s.portForward.
        }
      }
      if (k8s && target.podName) {
        try {
          const proxied = await k8s.proxyPod(target.podName, 8081, "POST", pathAndQuery, {
            headers: { "Content-Type": "application/json" },
            body,
            timeoutMs: k8s.portForward ? 5_000 : 15_000,
          })
          if (proxied.status >= 200 && proxied.status < 300) return true
          if (!(k8s.portForward && (proxied.status === 500 || proxied.status === 502 || proxied.status === 503 || proxied.status === 504))) {
            return false
          }
        } catch {
          if (!k8s.portForward) return false
        }
        const tunnel = await openPortForward(target.podName)
        if (!tunnel) return false
        try {
          const pfRes = await fetch(`http://127.0.0.1:${tunnel.localPort}${pathAndQuery}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
            signal: AbortSignal.timeout(15_000),
          })
          return pfRes.status >= 200 && pfRes.status < 300
        } catch {
          return false
        }
      }
      return false
    }

    try {
      await Promise.all(
        targets.map(async (target) => {
          const succeededKeys: string[] = []
          await Promise.all(
            signedBlobs.map(async (entry) => {
              if (!entry) {
                failed++
                return
              }
              const ok = await sendWarm(target, entry.pathAndQuery, entry.body)
              if (ok) {
                warmed++
                succeededKeys.push(entry.key)
              } else {
                failed++
              }
            }),
          )
          if (succeededKeys.length && target.nodeName && sched) {
            await sched.report(clusterKey, { nodeName: target.nodeName, blobs: succeededKeys, releaseLease: false }).catch(() => undefined)
          }
        }),
      )
    } finally {
      const opened = await Promise.all([...pfTunnels.values()])
      for (const tunnel of opened) {
        try {
          tunnel?.close?.()
        } catch {
          // ignore
        }
      }
    }

    return { warmed, failed }
  }

  const exitSnapshot = async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return { none: "it is not an instance of the nitro provider" }
    const bucket = await aws.snapshotBucket()
    const settleExited = async (sandboxKey?: string): Promise<ExitSnapshot> => {
      const stopTarget = sandboxKey || parsed.pod
      const exit = await aws.readExitRecord(bucket, parsed.pod, parsed.boot)
      if (exit?.snapshot) {
        await stop(stopTarget)
        return { snapshot: exit.snapshot }
      }
      // Legacy PVC-backed sandboxes from before S3 snapshotting keep their disk on exit.
      const legacyDisk = diskOf(stopTarget)
      const claim = await get("pvc", legacyDisk)
      if (claim?.metadata?.annotations?.[BOOTED]) {
        await stop(stopTarget)
        return { snapshot: diskSnapshotId(legacyDisk) }
      }
      await stop(stopTarget)
      return { none: "its pod stopped without leaving a snapshot in S3" }
    }
    if (k8s && waitSeconds > 0) {
      let lastPhase: string | undefined
      let observedSandboxKey: string | undefined
      const exited = await k8s.watch(
        "pod",
        { fieldSelector: `metadata.name=${parsed.pod}` },
        (ev) => {
          const check = (found: KubeObject | null) => {
            if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
            if (found?.metadata?.labels?.[SANDBOX]) observedSandboxKey = String(found.metadata.labels[SANDBOX])
            const phase = found?.status?.phase as string | undefined
            if (phase) lastPhase = phase
            if (!found || phase === "Succeeded" || phase === "Failed") return true
            return undefined
          }
          if (ev.type === "INITIAL") return check(ev.items[0] ?? null)
          if (ev.type === "DELETED") return true
          return check(ev.object)
        },
        waitSeconds * 1000,
      )
      if (!exited) throw fail(`${parsed.pod} is still ${lastPhase ?? "running"}`)
      return settleExited(observedSandboxKey)
    }
    for (const deadline = Date.now() + waitSeconds * 1000; ; await transport.sleep(Math.min(3000, Math.max(200, deadline - Date.now())))) {
      const found = await get("pod", parsed.pod)
      if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
      const phase = found?.status?.phase as string | undefined
      if (!found || phase === "Succeeded" || phase === "Failed") return settleExited(found?.metadata?.labels?.[SANDBOX] as string | undefined)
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
    if (parsed.kind === "s3") {
      await aws.deleteS3Snapshot(await aws.snapshotBucket(), parsed.id)
    } else {
      await removeDisk(parsed.disk)
    }
  }

  /**
   * Verify `snapshotId` is a valid, restorable S3-backed Nitro snapshot before stopping or modifying
   * any running sandbox. Refuses legacy `nitro:disk:<pvc>` EBS PVCs and missing S3 manifests.
   */
  const validateRestoreSnapshot = async (snapshotId: string): Promise<void> => {
    const parsed = parseSnapshotId(snapshotId)
    if (!parsed) throw fail(`${snapshotId} is not a snapshot of the nitro provider`)
    if (parsed.kind === "disk") {
      throw fail(`${snapshotId} is a legacy EBS PVC disk snapshot and cannot be rolled back; only S3-backed snapshots (nitro:s3:...) support restore`)
    }
    const bucket = await aws.snapshotBucket()
    const manifest = await aws.readSnapshotManifest(bucket, parsed.id)
    if (!manifest) throw fail(`snapshot ${snapshotId} not found in s3://${bucket}`)
  }

  /**
   * Fast in-pod rollback (`POST /v1/rollback?stream=1`) for a running shared-proxy Nitro pod.
   * Returns `{ restored: true }` on success (0 pod recreation, 0 EKS API calls), or `null` when
   * preconditions are not met (image/arch mismatch, legacy sidecar, missing agent/proxy, or
   * unreachable agent) so the engine falls back cleanly to terminate + wake.
   */
  const rollbackInPlace = async (
    running: Running,
    request: {
      readonly snapshotId: string
      readonly spec: SandboxSpec
      readonly getCompactBundle: () => Promise<string>
      readonly onEvent?: (ev: string) => void
    },
  ): Promise<{ readonly restored: boolean } | null> => {
    if (!k8s || running.legacyDisk || config.disk !== "ephemeral") return null
    const parsed = parseSnapshotId(request.snapshotId)
    if (!parsed || parsed.kind !== "s3") return null

    const edgeSidecar = request.spec.sidecars.find((s) => s.name === "edge")
    const customSidecars = request.spec.sidecars.filter((s) => s.name !== "edge")
    if (customSidecars.length > 0 || running.companions.length > 0) return null

    const sched = schedulerClient()
    const metaHit = podRuntimeMeta.get(running.pod)
    let podIp = running.podIp ?? metaHit?.podIp
    let agentNonce = running.agentNonce ?? metaHit?.agentNonce
    let nodeName = running.nodeName ?? metaHit?.nodeName
    let podUid = running.podUid ?? metaHit?.podUid
    let sharedProxy = running.sharedProxy ?? metaHit?.sharedProxy
    let runningImage = running.image ?? metaHit?.image
    let runningArch = running.arch ?? metaHit?.arch

    if (!podIp || !agentNonce || !nodeName || !runningImage || sharedProxy === undefined) {
      let podObj: KubeObject | null = null
      if (sched?.waitForPod) {
        podObj = await sched.waitForPod(clusterKey, running.pod, () => true, 0).catch(() => null)
      }
      if (!podObj) podObj = await get("pod", running.pod).catch(() => null)
      if (podObj) {
        podIp ??= String(podObj.podIP ?? podObj.status?.podIP ?? "") || undefined
        agentNonce ??= String(podObj.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "") || undefined
        nodeName ??= typeof podObj.spec?.nodeName === "string" && podObj.spec.nodeName ? podObj.spec.nodeName : undefined
        podUid ??= String(podObj.metadata?.uid ?? podObj.uid ?? "") || undefined
        runningImage ??= podImageOf(podObj)
        runningArch ??= podArchOf(podObj)
        if (sharedProxy === undefined) {
          sharedProxy = podObj.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
        }
      }
    }
    if (!sharedProxy || !podIp || !agentNonce || !nodeName || !runningImage) return null

    const sharedProxyInfo = await loadSharedProxyInfo().catch(() => null)
    if (!sharedProxyInfo?.adminKey || !sharedProxyInfo.agentMasterKey || !sharedProxyInfo.snapshotSvcIp) return null
    if (edgeSidecar && !sharedProxyInfo.edgeSvcIp) return null
    if (request.spec.egress.length > 0 && !sharedProxyInfo.egressSvcIp) return null

    const agentResolved = await resolveAgentTarget(running.pod, {
      pod: running.pod,
      nodeName,
      podIp,
      agentNonce,
    })
    if (!agentResolved) return null

    const bucket = await aws.snapshotBucket()
    const manifest = await aws.readSnapshotManifest(bucket, parsed.id)
    if (!manifest) throw fail(`snapshot ${request.snapshotId} not found in s3://${bucket}`)

    const defaultArch = config.platform.split("/")[1]!
    const targetArch = manifest.arch || defaultArch
    const currentArch = runningArch || defaultArch
    // Base image or arch changed -> fall back to pod recreate on the target image/arch.
    if (manifest.image !== runningImage || targetArch !== currentArch) return null

    const needsNodeProxy = Boolean(edgeSidecar || request.spec.egress.length > 0)
    const [snapProxy, nodeProxy] = await Promise.all([
      lookupProxyForNode("snapshot-proxy", nodeName, undefined, 5_000),
      needsNodeProxy ? lookupProxyForNode("node-proxy", nodeName, undefined, 5_000) : Promise.resolve(null),
    ])
    if (!snapProxy || (needsNodeProxy && !nodeProxy)) return null

    const blobCacheInfo = await loadBlobCacheInfo().catch(() => null)
    const resolvePeerUrl = async (key: string): Promise<string | undefined> => {
      if (!blobCacheInfo || !key) return undefined
      let peer: ProxyPodInfo | null = null
      if (sched?.findPeerBlobHost) {
        peer = await sched.findPeerBlobHost(clusterKey, key, nodeName, config.app).catch(() => null)
      }
      if (!peer?.podIp) return undefined
      return signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", key, 300)
    }

    const [directRestoreJson, bundleB64, sharedEgressRoutes] = await Promise.all([
      buildDirectRestoreJson(bucket, manifest, blobCacheInfo, [], {
        targetNode: nodeName,
        resolvePeerUrl,
      }),
      request.getCompactBundle(),
      request.spec.egress.length ? aws.resolveEgressRoutes(request.spec.egress) : Promise.resolve(undefined),
    ])

    const sid = proxySessionId(running.pod, running.boot)
    const snapshotToken = randomBytes(32).toString("hex")
    const exitId = `${running.pod}-${running.boot}-exit`
    const sandboxName = running.sandboxKey ?? running.pod
    const existingNodeSession = activeNodeSessions.get(sid)
    const existingAkid = (existingNodeSession?.payload?.edge as Record<string, any> | undefined)?.aws?.placeholderAkid as string | undefined
    const placeholderAkid = edgeSidecar ? (existingAkid || randomPlaceholderAkid()) : undefined
    const effectiveEnv: Record<string, string> = placeholderAkid
      ? {
          ...request.spec.env,
          ...(request.spec.env.AWS_ACCESS_KEY_ID ? { AWS_ACCESS_KEY_ID: placeholderAkid } : {}),
        }
      : { ...request.spec.env }

    const snapPayload = buildSnapshotSessionPayload({
      sessionId: sid,
      podName: running.pod,
      podUid: podUid ?? "",
      podIp,
      boot: running.boot,
      sandboxName,
      image: runningImage,
      arch: currentArch,
      bucket,
      token: snapshotToken,
      exitId,
      lifetimeSeconds: 86_400,
      restore: manifest,
    })
    const nodePayload = needsNodeProxy
      ? await buildNodeProxySessionPayload({
          sessionId: sid,
          podName: running.pod,
          podUid: podUid ?? "",
          podIp,
          sandboxName,
          lifetimeSeconds: 86_400,
          ...(edgeSidecar ? { edgeSidecar } : {}),
          ...(placeholderAkid ? { placeholderAkid } : {}),
          ...(sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
        })
      : null

    const regBackoffs = [100, 200, 300, 500]
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          await withProxyAuthRetry(async (_info, client) => {
            const tasks: Array<Promise<unknown>> = [
              client.putSession(
                { podName: snapProxy.podName, ...(snapProxy.podIp ? { podIp: snapProxy.podIp } : {}), port: 8081 },
                sid,
                snapPayload,
              ),
            ]
            if (nodeProxy && nodePayload) {
              tasks.push(
                client.putSession(
                  { podName: nodeProxy.podName, ...(nodeProxy.podIp ? { podIp: nodeProxy.podIp } : {}), port: 8445 },
                  sid,
                  nodePayload,
                ),
              )
            }
            await Promise.all(tasks)
          })
          break
        } catch (cause) {
          const transient =
            cause instanceof SharedProxyError &&
            (cause.status === 0 || cause.status === 502 || cause.status === 503 || cause.status === 504)
          if (!transient || attempt >= regBackoffs.length) throw cause
          await transport.sleep(regBackoffs[attempt]!)
        }
      }
    } catch {
      // Shared proxy unreachable before touching the running pod -> clean fallback to terminate + wake.
      return null
    }

    activeSnapshotSessions.set(sid, {
      sessionId: sid,
      podName: running.pod,
      sandboxKey: sandboxName,
      nodeName,
      payload: snapPayload,
    })
    if (nodePayload) {
      activeNodeSessions.set(sid, {
        sessionId: sid,
        podName: running.pod,
        sandboxKey: sandboxName,
        nodeName,
        payload: nodePayload,
      })
    }

    const restoreParts = buildRestoreParts(manifest)
    const rollbackHosts: string[] = []
    if (edgeSidecar && sharedProxyInfo.edgeSvcIp) {
      rollbackHosts.push(`${sharedProxyInfo.edgeSvcIp} edge # sbx-nitro`)
    }
    if (sharedEgressRoutes && sharedProxyInfo.egressSvcIp) {
      const domains = Object.keys(sharedEgressRoutes)
      if (domains.length) rollbackHosts.push(`${sharedProxyInfo.egressSvcIp} ${domains.join(" ")} # sbx-nitro`)
    }
    const payload: Record<string, unknown> = {
      snapshotId: request.snapshotId,
      snapKeyId: parsed.id,
      directRestoreJson,
      restoreJson: restoreParts.restoreJson,
      restoreMetaJson: restoreParts.restoreMetaJson,
      restoreCompression: manifest.compression ?? "",
      targetBaseId: restoreParts.restoreBase?.id ?? parsed.id,
      dockerDigest: restoreParts.restoreDocker?.digest ?? "",
      snapshotUrl: `http://${sharedProxyInfo.snapshotSvcIp}:8080`,
      hosts: rollbackHosts.length ? `${rollbackHosts.join("\n")}\n` : "",
      egressCaCrt: sharedProxyInfo.egressCaCert ?? "",
      egressCaHash: sharedProxyInfo.egressCaHash ?? "",
      bundleB64,
      env: effectiveEnv,
      command: ["bash", "/run/sbx/boot.sh"],
      boot: running.boot,
      snapshotToken,
      exitId,
    }

    const streamState: {
      sawReady: boolean
      sawFailed: string | null
      timedOut: boolean
      streamErr: unknown
    } = {
      sawReady: false,
      sawFailed: null,
      timedOut: false,
      streamErr: null,
    }
    let resolveTerminal: (() => void) | null = null
    const terminalPromise = new Promise<void>((resolve) => {
      resolveTerminal = resolve
    })
    const ac = new AbortController()
    const onLine = (rawLine: string) => {
      const line = rawLine.replace(/\r$/, "")
      if (!line) return
      if (line === "S:ready") {
        streamState.sawReady = true
        request.onEvent?.(line)
        resolveTerminal?.()
        return
      }
      if (line === "S:failed" || line.startsWith("S:failed:")) {
        streamState.sawFailed = line
        request.onEvent?.(line)
        resolveTerminal?.()
        return
      }
      if (line.startsWith("S:") || line.startsWith("E:") || line.startsWith("P:")) {
        request.onEvent?.(line)
      }
    }

    let streamRes: Awaited<ReturnType<AgentClient["rollbackStream"]>>
    try {
      streamRes = await agentResolved.client.rollbackStream(agentResolved.target, payload, onLine, ac.signal)
    } catch (cause) {
      if (cause instanceof AgentUnavailableError) return null
      if (cause instanceof AgentRequestError && (cause.status === 401 || cause.status === 403)) {
        invalidateSharedProxyInfo()
        return null
      }
      if (cause instanceof AgentRequestError && (cause.status === 404 || cause.status === 405 || cause.status === 501)) {
        return null
      }
      throw fail(`in-pod rollback failed: ${shortMessage(cause)}`)
    }
    if (streamRes.status === 409) {
      throw fail(`in-pod rollback conflict on ${running.pod} (HTTP 409)`)
    }

    const timeoutMs = 600_000
    const timer = setTimeout(() => {
      streamState.timedOut = true
      ac.abort()
      resolveTerminal?.()
    }, timeoutMs)
    timer.unref?.()

    const doneSettled = streamRes.done.catch((cause) => {
      streamState.streamErr = cause
    })

    try {
      await Promise.race([terminalPromise, doneSettled])
    } finally {
      clearTimeout(timer)
    }

    if (streamState.sawReady) {
      ac.abort()
      await doneSettled
      const reportedBlobs = [
        ...new Set(
          [manifest.base?.dataKey, manifest.dataKey, manifest.dockerKey].filter(
            (k): k is string => typeof k === "string" && k.length > 0,
          ),
        ),
      ]
      if (sched && reportedBlobs.length) {
        await sched.report(clusterKey, { nodeName, blobs: reportedBlobs, releaseLease: false }).catch(() => undefined)
      }
      return { restored: true }
    }

    ac.abort()
    await doneSettled
    if (streamState.sawFailed) throw fail(`in-pod rollback ${streamState.sawFailed.slice(2)}`)
    if (streamState.timedOut) throw fail(`in-pod rollback timed out after ${Math.round(timeoutMs / 1000)}s`)
    if (streamState.streamErr) throw fail(`in-pod rollback stream error: ${shortMessage(streamState.streamErr)}`)
    throw fail("in-pod rollback stream ended before ready")
  }

  const buildImage = async (spec: ImageSpec, announce: (message: string) => void): Promise<string> => {
    const arch = config.platform.split("/")[1]!
    const uri = await images.ensure(spec, `linux/${arch}`, announce)
    return prebuiltImageId(arch, uri)
  }

  const identity = async (sidecar: string) => {
    const described = await aws.describeCluster(config.cluster)
    const issuer = described.identity?.oidc?.issuer
    if (!issuer) throw fail(`EKS cluster ${config.cluster} has no OIDC issuer`)
    return {
      issuer,
      audience: "sts.amazonaws.com",
      // Every sidecar of the profile signs in as this one account: the cluster knows no finer name.
      subjects: [`system:serviceaccount:${ns}:${config.sidecarServiceAccount}`],
      account: `${config.description}, service account ${config.sidecarServiceAccount} (sidecar ${sidecar})`,
    }
  }

  // ---------------------------------------------------------------- is the setup there?

  const doctor = async (): Promise<Finding[]> => {
    const setup = (key: string) => `it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] ${key}`
    const described = await aws.describeCluster(config.cluster).then((c) => c, (cause: unknown) => shortMessage(cause))
    if (typeof described === "string") return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `${described}. ${setup("cluster")}` }]
    const [major = 0, minor = 0] = (described.version ?? "").split(".").map(Number)
    if (described.status !== "ACTIVE") return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it is ${described.status ?? "in an unknown state"}, not ACTIVE` }]
    if (major === 1 && minor < 36) return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it runs Kubernetes ${described.version}: Nitro Sandboxes need 1.36 or later` }]
    const findings: Finding[] = [{ level: "ok", label: `EKS cluster ${config.cluster} (Kubernetes ${described.version})` }]

    if (!theirs) await writeKubeconfig()
    const checkNamespace = async (): Promise<Finding> => {
      if (k8s) {
        try {
          const foundNs = await k8s.get("namespace", ns)
          return foundNs ? { level: "ok", label: `namespace ${ns}` } : { level: "fix", label: `namespace ${ns}`, fix: setup("namespace") }
        } catch (cause) {
          const msg = cause instanceof Error ? cause.message : String(cause)
          return { level: "fix", label: `namespace ${ns}`, fix: `${lastLine(msg)}. Does this AWS identity have an access entry on the cluster (SBX_USERS in infra/nitro)?` }
        }
      }
      const namespace = await kubectl(["get", "namespace", ns, "-o", "name"], { namespaced: false })
      if (namespace.code === 0) return { level: "ok", label: `namespace ${ns}` }
      const missing = /NotFound|not found/i.test(namespace.stderr)
      return {
        level: "fix",
        label: `namespace ${ns}`,
        fix: missing ? setup("namespace") : `${lastLine(namespace.stderr)}. Does this AWS identity have an access entry on the cluster (SBX_USERS in infra/nitro)?`,
      }
    }

    const piece = async (label: string, key: string, args: readonly [string, string], namespaced: boolean): Promise<Finding> => {
      if (k8s) {
        try {
          return (await k8s.get(args[0], args[1])) ? { level: "ok", label } : { level: "fix", label, fix: setup(key) }
        } catch {
          return { level: "fix", label, fix: setup(key) }
        }
      }
      return (await kubectl(["get", ...args, "-o", "name"], { namespaced })).code === 0 ? { level: "ok", label } : { level: "fix", label, fix: setup(key) }
    }
    const enforced = async (): Promise<Finding> => {
      if (k8s) {
        try {
          const cni = await k8s.get("configmap", "amazon-vpc-cni", "kube-system")
          return String(cni?.data?.["enable-network-policy-controller"] ?? "").trim() === "true"
            ? { level: "ok", label: "network policies are enforced" }
            : { level: "info", label: "network policies: could not confirm the cluster enforces them. Where it doesn't, any pod in the cluster can reach a sandbox's sidecars and egress proxy (infra/nitro turns them on)" }
        } catch {
          return { level: "info", label: "network policies: could not confirm the cluster enforces them. Where it doesn't, any pod in the cluster can reach a sandbox's sidecars and egress proxy (infra/nitro turns them on)" }
        }
      }
      const cni = await kubectl(["get", "configmap", "amazon-vpc-cni", "-n", "kube-system", "-o", "jsonpath={.data.enable-network-policy-controller}"], { namespaced: false })
      return cni.code === 0 && cni.stdout.trim() === "true"
        ? { level: "ok", label: "network policies are enforced" }
        : { level: "info", label: "network policies: could not confirm the cluster enforces them. Where it doesn't, any pod in the cluster can reach a sandbox's sidecars and egress proxy (infra/nitro turns them on)" }
    }
    // A sandbox whose image no node pool starts nodes for would wait for one until it gives up.
    const arch = config.platform.split("/")[1]!
    const nodes = async (): Promise<Finding> => {
      let items: ReadonlyArray<KubeObject>
      if (k8s) {
        try {
          items = (await k8s.list("nodepools.karpenter.sh")).items
        } catch {
          return { level: "info", label: `nodes for ${config.platform}: could not look at the cluster's node pools` }
        }
      } else {
        const listed = await kubectl(["get", "nodepools.karpenter.sh", "-o", "json"], { namespaced: false })
        if (listed.code !== 0) return { level: "info", label: `nodes for ${config.platform}: could not look at the cluster's node pools` }
        items = (JSON.parse(listed.stdout) as { items?: ReadonlyArray<KubeObject> }).items ?? []
      }
      const pools = items.filter((pool) => {
        const template = pool.spec?.template?.spec ?? {}
        // A pool with a taint is for pods that say they bear it: the cluster's own, not a sandbox's.
        if (template.taints?.length) return false
        const wanted = ((template.requirements ?? []) as ReadonlyArray<KubeObject>).find((r) => r.key === "kubernetes.io/arch")
        return !wanted || (wanted.operator === "In" && (wanted.values as string[]).includes(arch))
      })
      const always = pools.filter((pool) => pool.spec?.replicas > 0).map((pool) => pool.metadata.name)
      return pools.length
        ? { level: "ok", label: `nodes for ${config.platform}: ${pools.map((pool) => pool.metadata.name).join(", ")}${always.length ? ` (always on: ${always.join(", ")})` : " (none always on: the first sandbox waits for one)"}` }
        : { level: "fix", label: `nodes for ${config.platform}`, fix: `no node pool of this cluster starts ${arch} nodes, so a sandbox would wait for one until it gives up. infra/nitro makes one; or build for what the cluster has: [nitro] platform` }
    }
    const repository = async (): Promise<Finding> =>
      aws.describeEcrRepo(config.ecrRepo).then(
        (): Finding => ({ level: "ok", label: `ECR repository ${config.ecrRepo}` }),
        (): Finding => ({ level: "fix", label: `ECR repository ${config.ecrRepo}`, fix: setup("ecr_repo") }),
      )
    const builder = async (): Promise<Finding> =>
      (await transport.exec("docker", ["info", "--format", "{{.ServerVersion}}"], { timeoutMs: 20_000 })).code === 0
        ? { level: "ok", label: "Docker, to build sandbox images on this machine" }
        : { level: "fix", label: "Docker", fix: "start Docker: a sandbox image is built on this machine the first time it is used" }
    // Only for a profile that holds room ahead of time (`sbx reserve`): what lets a sandbox take that room.
    const reserving = async (): Promise<Finding[]> => {
      if (!config.reserve) return []
      const label = `priority class ${config.reservePriorityClass}, for sbx reserve`
      if (k8s) {
        try {
          if (await k8s.get("priorityclass", config.reservePriorityClass)) return [{ level: "ok", label }]
          return [{ level: "fix", label, fix: `this cluster's setup does not have it, so \`sbx reserve\` cannot hold room: infra/nitro in sbxctl's repository makes it. Or turn reserving off: [nitro] reserve = 0` }]
        } catch (cause) {
          const msg = cause instanceof Error ? cause.message : String(cause)
          return [{ level: "info", label: `${label}: could not look (${lastLine(msg).slice(0, 120)})` }]
        }
      }
      const found = await kubectl(["get", "priorityclass", config.reservePriorityClass, "-o", "name"], { namespaced: false })
      if (found.code === 0) return [{ level: "ok", label }]
      return /NotFound|not found/i.test(found.stderr)
        ? [{ level: "fix", label, fix: `this cluster's setup does not have it, so \`sbx reserve\` cannot hold room: infra/nitro in sbxctl's repository makes it. Or turn reserving off: [nitro] reserve = 0` }]
        : [{ level: "info", label: `${label}: could not look (${lastLine(found.stderr).slice(0, 120)})` }]
    }
    const bucketName = await aws.snapshotBucket()
    const snapshotBucketFinding = async (): Promise<Finding> =>
      (await aws.hasBucket(bucketName))
        ? { level: "ok", label: `S3 snapshot bucket ${bucketName}` }
        : { level: "fix", label: `S3 snapshot bucket ${bucketName}`, fix: setup("snapshot_bucket") }
    const blobCache = async (): Promise<Finding> =>
      (await get("service", `${config.prefix}-blob-cache`))
        ? { level: "ok", label: `node blob cache ${config.prefix}-blob-cache` }
        : { level: "info", label: `node blob cache ${config.prefix}-blob-cache: not installed (optional; snapshots still use S3 directly; infra/nitro adds it)` }
    const sharedProxies = async (): Promise<Finding> => {
      const [snapSvc, edgeSvc, egressSvc] = await Promise.all([
        get("service", `${config.prefix}-snapshot`).catch(() => null),
        get("service", `${config.prefix}-edge`).catch(() => null),
        get("service", `${config.prefix}-egress`).catch(() => null),
      ])
      if (snapSvc && edgeSvc && egressSvc) {
        return { level: "ok", label: `shared node proxies (${config.prefix}-snapshot, ${config.prefix}-edge, ${config.prefix}-egress)` }
      }
      return {
        level: "info",
        label: `shared node proxies: not installed (optional; sandboxes use per-sandbox companions; infra/nitro adds them)`,
      }
    }
    const nodeLocality = async (): Promise<Finding> => {
      const infoMissing: Finding = {
        level: "info",
        label: "locality-aware scheduling: cannot list cluster nodes (re-apply infra/nitro for nodes get/list; sandboxes still schedule normally)",
      }
      if (k8s) {
        try {
          const { items } = await k8s.list("node")
          return { level: "ok", label: `locality-aware scheduling: ${items.length} cluster node${items.length === 1 ? "" : "s"} visible` }
        } catch {
          return infoMissing
        }
      }
      const listed = await kubectl(["get", "nodes", "-o", "json"], { namespaced: false })
      if (listed.code !== 0) return infoMissing
      const items = (JSON.parse(listed.stdout) as { items?: ReadonlyArray<KubeObject> }).items ?? []
      return { level: "ok", label: `locality-aware scheduling: ${items.length} cluster node${items.length === 1 ? "" : "s"} visible` }
    }
    const snapshotIdentity = async (): Promise<Finding[]> => {
      const sa = await get("serviceaccount", config.snapshotServiceAccount)
      if (!sa) {
        return [{ level: "fix", label: `service account ${config.snapshotServiceAccount}`, fix: setup("snapshot_service_account") }]
      }
      const out: Finding[] = [{ level: "ok", label: `service account ${config.snapshotServiceAccount}` }]
      const irsa = sa.metadata?.annotations?.["eks.amazonaws.com/role-arn"] as string | undefined
      const podId = await aws.hasPodIdentity(config.cluster, ns, config.snapshotServiceAccount)
      if (podId === "ok") {
        out.push({ level: "ok", label: `pod identity for ${config.snapshotServiceAccount}` })
      } else if (irsa) {
        out.push({ level: "ok", label: `IAM role for ${config.snapshotServiceAccount} (${irsa})` })
      } else if (podId === "missing") {
        out.push({
          level: "fix",
          label: `pod identity for ${config.snapshotServiceAccount}`,
          fix: `no EKS Pod Identity association binds ${ns}/${config.snapshotServiceAccount} to an S3 IAM role (infra/nitro in sbxctl's repository makes it)`,
        })
      } else {
        out.push({
          level: "info",
          label: `pod identity for ${config.snapshotServiceAccount}: could not confirm (${podId.unknown})`,
        })
      }
      return out
    }
    const [nsFinding, reserveFindings, snapIdFindings, ...restFindings] = await Promise.all([
      checkNamespace(),
      reserving(),
      snapshotIdentity(),
      piece(`runtime class ${config.runtimeClass}`, "runtime_class", ["runtimeclass", config.runtimeClass], false),
      config.disk === "ebs"
        ? piece(`storage class ${config.storageClass}`, "storage_class", ["storageclass", config.storageClass], false)
        : Promise.resolve<Finding>({ level: "ok", label: `running disk: ephemeral (local node storage, ${config.diskGiB} GiB)` }),
      piece(`service account ${config.sidecarServiceAccount}`, "sidecar_service_account", ["serviceaccount", config.sidecarServiceAccount], true),
      nodes(),
      repository(),
      enforced(),
      builder(),
      snapshotBucketFinding(),
      blobCache(),
      sharedProxies(),
      nodeLocality(),
    ])
    if (nsFinding.level !== "ok") return [...findings, nsFinding]
    findings.push(nsFinding, ...reserveFindings, ...restFindings, ...snapIdFindings)
    return findings
  }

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
    ? (labelSelector: string, onEvent: (ev: WatchEvent) => boolean | undefined, timeoutMs: number) => k8s.watch("pod", { labelSelector }, onEvent, timeoutMs)
    : undefined

  return {
    create,
    find,
    alive,
    snapshot,
    stopAndSnapshot,
    stop,
    removeDisk,
    exitSnapshot,
    discardExitSnapshot,
    deleteSnapshot,
    validateRestoreSnapshot,
    rollbackInPlace,
    buildImage,
    identity,
    doctor,
    execIn,
    directExec,
    waitRunning,
    forward,
    kubectl,
    apply,
    listPods,
    listRunning,
    deletePodsByNames,
    deletePodsBySelector,
    watchPods,
    sidecarPod: (pod: string, sidecar: string) => `${pod}-${k8sName(sidecar)}`,
    resolveImage,
    ensureRuntimeConfigMap,
    ensureStandbyConfigMap: ensureRuntimeConfigMap,
    standbyPodSpec,
    loadSharedProxyInfo,
    invalidateSharedProxyInfo,
    admitEdgePerson,
    openDirectTunnel,
    prewarmSnapshotBlobs,
  }
}

export type Cluster = ReturnType<typeof createCluster>
