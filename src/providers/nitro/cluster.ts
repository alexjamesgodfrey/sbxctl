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
import { existsSync, mkdirSync, renameSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { awsStateDir, readDiskCache, rfc3986, writeDiskCache } from "../../core/aws-sigv4.ts"
import { STATE_DIR } from "../../core/host.ts"
import type { ExecResult, Finding, ImageSpec, SidecarSpec } from "../../core/plugin.ts"
import { NameInUse, SbxError, validateReserveKey, type CreateRequest, type ExitSnapshot } from "../../core/provider.ts"
import { AgentRequestError, AgentUnavailableError, derivePodAgentToken, type AgentTarget } from "./agent-client.ts"
import { generateEphemeralCaAsync, type AwsServices } from "./aws.ts"
import { attachWsClaimStream, buildClaimPayload, buildSharedHostsAndUrls, createBootStream, type BootStream } from "./claim.ts"
import agentPy from "./guest/agent.py" with { type: "text" }
import egressPy from "./guest/egress.py" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import layerPy from "./guest/layer.py" with { type: "text" }
import snapshotPy from "./guest/snapshot.py" with { type: "text" }
import type { ImageBuilder } from "./images.ts"
import { createK8sClient, KubeStatusError, type WatchEvent } from "./k8s.ts"
import { createRollbackHandlers, podArchOf, podImageOf } from "./rollback.ts"
import {
  BASE_SNAPSHOT_ANN,
  OVERLAY_ANN,
  buildLocalityNodeAffinity,
  collectProxyPodsByNode,
  filterExistingPods,
  filterHoldPods,
  filterStandbyPods,
  getInProcessNitroScheduler,
  isHoldLabelMatch,
  isReadyHoldMatch,
  isReadyStandbyMatch,
  isStandbyLabelMatch,
  projectNode,
  projectPod,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  schedulerClientFromEnv,
  type PlanCreateRequest,
  type ProxyPodInfo,
  type ScheduleDecision,
  type ScheduleRequest,
} from "./scheduler.ts"
import {
  AGENT_CONTROL_PORT,
  AgentPortForbiddenError,
  buildRestoreParts,
  createSharedProxyManager,
  inferSnapshotFormat,
  randomPlaceholderAkid,
  type SharedProxyInfo,
} from "./shared-proxies.ts"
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
  type SnapshotFormat,
  type SnapshotManifest,
} from "./types.ts"

export type { BootStream, SharedProxyInfo }

type KubeObject = Record<string, any>
type ExecOptions = { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void }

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
  /** S3 base snapshot object key recorded for this pod (`sbxctl.dev/base-snapshot`), when known. */
  readonly baseSnapshotKey?: string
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

/** Extract unique S3 object keys referenced by a `SnapshotManifest` (base, delta, and docker). */
export const restoreBlobKeys = (restore?: SnapshotManifest): string[] => {
  if (!restore) return []
  return [
    ...new Set(
      [restore.base?.dataKey, restore.dataKey, restore.dockerKey].filter(
        (k): k is string => typeof k === "string" && k.length > 0,
      ),
    ),
  ]
}

/** Generalized layer entry in `direct-restore.json` (extensible for sync/async & lazy `.rafs` layers). */
export interface DirectRestoreLayer {
  readonly name: string
  readonly phase: "sync" | "async"
  readonly targetDir: string
  readonly compression: string
  readonly sizeBytes: number
  readonly format?: SnapshotFormat
  readonly tocSizeBytes?: number
  readonly cacheUrl?: string
  readonly peerUrl?: string
  readonly peerExp?: string
  readonly peerSig?: string
  readonly s3Url?: string
  readonly cacheWarmUrl?: string
  readonly fallbackCacheUrl?: string
  readonly fallbackS3Url?: string
  readonly fallbackCompression?: string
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
  const systemNs = `${ns}-system`
  let detectedSystemNs: string | null | undefined
  const getDetectedSystemNamespace = (): string | undefined => {
    const fromShared = sharedProxies.knownSystemNamespace()
    if (fromShared) {
      detectedSystemNs = fromShared
      return fromShared
    }
    return detectedSystemNs ?? undefined
  }
  const hasAnyProxyPod = (pods: ReadonlyArray<KubeObject>) =>
    pods.some((p) => {
      const role = p.metadata?.labels?.[ROLE]
      return role === "node-proxy" || role === "snapshot-proxy"
    })
  const detectSystemNamespace = async (primaryPods?: ReadonlyArray<KubeObject>): Promise<string | undefined> => {
    const known = getDetectedSystemNamespace()
    if (known !== undefined || detectedSystemNs === null) return known
    if (!k8s) {
      detectedSystemNs = null
      return undefined
    }
    if (primaryPods && hasAnyProxyPod(primaryPods)) {
      detectedSystemNs = null
      return undefined
    }
    const foundSysNs = await k8s.get("namespace", systemNs).catch(() => null)
    const exists = Boolean(foundSysNs && foundSysNs.metadata?.name === systemNs)
    detectedSystemNs = exists ? systemNs : null
    return detectedSystemNs ?? undefined
  }
  const fetchClusterSnapshot = async (): Promise<{
    readonly nodes: ReadonlyArray<KubeObject> | null
    readonly pods: ReadonlyArray<KubeObject> | null
    readonly fetchedAtMs: number
    readonly podsResourceVersion?: string
  }> => {
    const fetchedAtMs = Date.now()
    if (k8s) {
      const knownSys = getDetectedSystemNamespace()
      const [nodes, podsRes, knownSysPodsRes] = await Promise.all([
        k8s
          .list("node")
          .then((r) => r.items)
          .catch(() => null),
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
      return {
        nodes,
        pods,
        fetchedAtMs,
        ...(podsRes?.resourceVersion ? { podsResourceVersion: podsRes.resourceVersion } : {}),
      }
    }
    const [nodes, podsRes] = await Promise.all([
      kubectl(["get", "nodes", "-o", "json"], { namespaced: false, timeoutMs: 10_000 })
        .then((res) => (res.code === 0 ? ((JSON.parse(res.stdout) as { items?: KubeObject[] }).items ?? []) : null))
        .catch(() => null),
      kubectl(["get", "pods", "-o", "json"], { timeoutMs: 10_000 })
        .then((res) => (res.code === 0 ? (JSON.parse(res.stdout) as { items?: KubeObject[]; metadata?: { resourceVersion?: string } }) : null))
        .catch(() => null),
    ])
    const rv = typeof podsRes?.metadata?.resourceVersion === "string" ? podsRes.metadata.resourceVersion : undefined
    return {
      nodes,
      pods: podsRes ? (podsRes.items ?? []) : null,
      fetchedAtMs,
      ...(rv ? { podsResourceVersion: rv } : {}),
    }
  }
  const listClusterNodesAndPods = async (): Promise<{
    readonly nodes: ReadonlyArray<KubeObject>
    readonly pods: ReadonlyArray<KubeObject>
    readonly fetchedAtMs: number
    readonly podsResourceVersion?: string
  } | null> => {
    const snap = await fetchClusterSnapshot()
    if (!snap.nodes || !snap.pods) return null
    return {
      nodes: snap.nodes,
      pods: snap.pods,
      fetchedAtMs: snap.fetchedAtMs,
      ...(snap.podsResourceVersion ? { podsResourceVersion: snap.podsResourceVersion } : {}),
    }
  }
  const runtimeCfgHash = createHash("sha256")
    .update(`${launchSh}\0${layerPy}\0${agentPy}`)
    .digest("hex")
    .slice(0, 12)
  const legacyStandbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
  const runtimeConfigMapName = `${config.prefix}-runtime-${runtimeCfgHash}`
  const BLOB_CACHE_TTL_MS = 300_000
  const blobCacheDiskPath = () =>
    join(awsStateDir(), `blob-cache-${createHash("sha256").update(`${config.region}\0${config.cluster}\0${ns}`).digest("hex").slice(0, 12)}.json`)
  const sharedProxyDiskPath = () =>
    join(awsStateDir(), `shared-proxy-${createHash("sha256").update(`${config.region}\0${config.cluster}\0${ns}`).digest("hex").slice(0, 12)}.json`)

  let blobCacheMem: { readonly info: { readonly url: string; readonly key: string } | null; readonly cachedAt: number } | null = null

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
    onInvalidateBlobCache: () => {
      blobCacheMem = null
    },
  })

  const signBlobCacheUrl = (
    info: { readonly url: string; readonly key: string },
    op: "GET" | "WARM" | "WARM:pin",
    key: string,
    expiresSeconds = 300,
    originUrl = "",
  ): string => {
    const exp = Math.floor(Date.now() / 1000) + expiresSeconds
    const normalizedKey = key.replace(/^\/+/, "")
    const originHash = originUrl ? createHash("sha256").update(originUrl, "utf8").digest("hex") : ""
    const sig = createHmac("sha256", info.key).update(`${op}\n${normalizedKey}\n${originHash}\n${exp}`, "utf8").digest("hex")
    const route = op === "GET" ? "blobs" : "warm"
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
    const [sysSvc, sysSec] = await Promise.all([
      k8s.get("service", `${config.prefix}-blob-cache`, systemNs).catch(() => null),
      k8s.get("secret", `${config.prefix}-blob-cache-auth`, systemNs).catch(() => null),
    ])
    const hasSysBlob = Boolean(
      sysSvc && sysSec && sysSvc.metadata?.namespace === systemNs && sysSec.metadata?.namespace === systemNs,
    )
    const [svc, sec] = hasSysBlob
      ? [sysSvc, sysSec]
      : await Promise.all([
          k8s.get("service", `${config.prefix}-blob-cache`).catch(() => null),
          k8s.get("secret", `${config.prefix}-blob-cache-auth`).catch(() => null),
        ])
    const ip = String(svc?.spec?.clusterIP ?? "")
    const rawTokenB64 = sec?.data?.token ? String(sec.data.token) : ""
    const rawTokenPlain = sec?.stringData?.token ? String(sec.stringData.token) : ""
    const key = (rawTokenB64 ? Buffer.from(rawTokenB64, "base64").toString("utf8") : rawTokenPlain).trim()
    if (!ip || ip === "None" || !key) {
      blobCacheMem = { info: null, cachedAt: Date.now() }
      return null
    }
    const info = { url: `http://${ip}:8081`, key }
    const now = Date.now()
    blobCacheMem = { info, cachedAt: now }
    if (isDefaultExec) writeDiskCache(blobCacheDiskPath(), { ...info, cachedAt: now })
    return info
  }

  let runtimeCmEnsured = false
  let runtimeCmInFlight: Promise<string> | null = null
  const pendingClaimPatches = new Map<
    string,
    { readonly boot: string; readonly sandboxKey: string; cancelled: boolean; promise: Promise<void> }
  >()
  const ensureRuntimeConfigMap = async (opts?: { readonly force?: boolean }): Promise<string> => {
    if (!opts?.force && runtimeCmEnsured) return runtimeConfigMapName
    if (runtimeCmInFlight) return runtimeCmInFlight
    const work = (async () => {
      const cm: KubeObject = {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: {
          name: runtimeConfigMapName,
          namespace: ns,
          labels: { "sbxctl.dev/app": config.app, [ROLE]: "runtime-cfg" },
        },
        data: {
          "launch.sh": launchSh,
          "layer.py": layerPy,
          "agent.py": agentPy,
        },
      }
      await apply("creating runtime ConfigMap", [cm])
      runtimeCmEnsured = true
      return runtimeConfigMapName
    })().finally(() => {
      if (runtimeCmInFlight === work) runtimeCmInFlight = null
    })
    runtimeCmInFlight = work
    return work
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
    const masterKey = opts.agentMasterKey ?? null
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
    const tmp = `${ownKubeconfig}.${process.pid}.${randomBytes(4).toString("hex")}`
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
      const tmp = `${tokenFile}.${process.pid}.${randomBytes(4).toString("hex")}`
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
  const activeForwards = new Map<string, Set<() => void>>()
  const trackForwardClose = (pod: string, close: () => void) => {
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
      const set = activeForwards.get(pod)
      if (!set) return
      for (const close of [...set]) {
        try {
          close()
        } catch {
          // ignore
        }
      }
      activeForwards.delete(pod)
      return
    }
    for (const key of [...activeForwards.keys()]) closeForwards(key)
  }

  /** A port-forward to a pod on loopback: direct `AgentClient` WS tunnel first, then K8s WS portforward, falling back to `kubectl port-forward`. */
  const forward = async (pod: string, port: number, running?: Running): Promise<number> => {
    if (port === AGENT_CONTROL_PORT) {
      throw new AgentPortForbiddenError(`cannot forward to agent control port ${AGENT_CONTROL_PORT}`)
    }
    const resolved = await sharedProxies.resolveAgentTarget(pod, running)
    if (resolved) {
      const bridged = await sharedProxies.bridgeAgentTunnelLoopback(() => resolved.client.openTunnel(resolved.target, port))
      if (bridged !== null) {
        trackForwardClose(pod, bridged.close)
        return bridged.localPort
      }
    }
    if (k8s?.portForward) {
      const wsForward = await k8s.portForward(pod, port)
      if (!wsForward.fallbackToKubectl && wsForward.localPort !== undefined) {
        if (wsForward.close) trackForwardClose(pod, wsForward.close)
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
    const sched = schedulerClient()
    if (k8s) {
      try {
        const applied = await Promise.all(objects.map((o) => k8s.createOrApply(o)))
        const appliedPods = applied.filter((o) => String(o.kind ?? "").toLowerCase() === "pod")
        if (sched && appliedPods.length) {
          await Promise.all(appliedPods.map((p) => sched.upsertPod(clusterKey, p).catch(() => undefined)))
        }
        return ""
      } catch (cause) {
        if (cause instanceof KubeStatusError) throw fail(`${what}: ${cause.message}`)
        throw cause
      }
    }
    const out = await kube(what, ["apply", "-f", "-"], { input: JSON.stringify({ apiVersion: "v1", kind: "List", items: objects }) })
    if (sched && objects.some((o) => String(o.kind ?? "").toLowerCase() === "pod")) {
      await sched.invalidate(clusterKey).catch(() => undefined)
    }
    return out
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

  /** A command in a pod. A sandbox's own runs in the sandbox's filesystem (guest/launch.sh), not the pod's. */
  const execIn = async (
    podName: string,
    container: string,
    command: string,
    options: ExecOptions = {},
    running?: Running,
  ): Promise<ExecResult> => {
    const timeoutMs = (options.timeoutSeconds ?? 120) * 1000
    if (container === "sandbox") {
      const viaAgent = await sharedProxies.tryAgentExec(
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
    const viaAgent = await sharedProxies.tryAgentExec(
      parsed.pod,
      ["bash", "-c", command],
      true,
      {
        timeoutMs,
        ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
        ...(options.onStdout ? { onStdout: options.onStdout } : {}),
      },
      { pod: parsed.pod, expectedBoot: parsed.boot },
    )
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
        // Only built-in `edge` omits `runtimeClassName`; custom plugin sidecars run under Nitro isolation (`config.runtimeClass`).
        spec: (side.name === "edge" ? companionPodSpec : podSpec)(arch, lifetimeSeconds, {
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
  const egressObjects = async (pod: string, request: CreateRequest, arch: string, lifetimeSeconds: number) => {
    const name = `${pod}-egress`
    const [routes, ca] = await Promise.all([
      aws.resolveEgressRoutes(request.spec.egress),
      generateEphemeralCaAsync(`${pod} egress`),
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
      readonly format?: SnapshotFormat
      readonly tocSizeBytes?: number
      readonly fallbackDataKey?: string
      readonly fallbackCompression?: string
      readonly fallbackSizeBytes?: number
    }> = [],
    options?: {
      readonly targetNode?: string
      readonly resolvePeerUrl?: (key: string) => string | undefined | Promise<string | undefined>
      readonly expiresSeconds?: number
    },
  ): Promise<string> => {
    if (!restore && !extraLayers.length) return ""
    const ttl = options?.expiresSeconds ?? 900
    const isDelta = restore?.kind === "delta" && Boolean(restore.base)
    const basePart = restore
      ? isDelta
        ? restore.base!
        : {
            id: restore.id,
            dataKey: restore.dataKey,
            compression: restore.compression,
            sizeBytes: restore.sizeBytes,
            ...(restore.format ? { format: restore.format } : {}),
            ...(restore.tocSizeBytes ? { tocSizeBytes: restore.tocSizeBytes } : {}),
          }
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

    const signPart = async (part: {
      readonly dataKey: string
      readonly compression: string
      readonly sizeBytes: number
      readonly format?: SnapshotFormat
      readonly tocSizeBytes?: number
    }) => {
      const s3Url = aws.presignS3Get ? await aws.presignS3Get(bucket, part.dataKey, ttl) : null
      const cacheUrl = blobCacheInfo ? signBlobCacheUrl(blobCacheInfo, "GET", part.dataKey, ttl) : ""
      const cacheWarmUrl = blobCacheInfo && s3Url ? signBlobCacheUrl(blobCacheInfo, "WARM", part.dataKey, ttl, s3Url) : ""
      let peerUrl = ""
      let peerExp = ""
      let peerSig = ""
      if (blobCacheInfo) {
        if (options?.resolvePeerUrl) {
          peerUrl = (await options.resolvePeerUrl(part.dataKey)) ?? ""
        } else {
          const peer = await schedulerClient()?.findPeerBlobHost?.(clusterKey, part.dataKey, options?.targetNode, config.app)
          if (peer?.podIp) {
            peerUrl = signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", part.dataKey, ttl)
          }
        }
        if (peerUrl) {
          const binding = signBlobCachePeerBinding(blobCacheInfo.key, part.dataKey, peerUrl, ttl)
          peerExp = binding.peerExp
          peerSig = binding.peerSig
        }
      }
      const fmt = inferSnapshotFormat(part)
      return {
        compression: part.compression,
        sizeBytes: part.sizeBytes,
        ...(fmt === "rafs" ? { format: fmt } : {}),
        ...(part.tocSizeBytes ? { tocSizeBytes: part.tocSizeBytes } : {}),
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
          const [signed, fbS3Url] = await Promise.all([
            signPart(layer),
            layer.fallbackDataKey && aws.presignS3Get ? aws.presignS3Get(bucket, layer.fallbackDataKey, ttl) : Promise.resolve(null),
          ])
          const fbCacheUrl =
            layer.fallbackDataKey && blobCacheInfo ? signBlobCacheUrl(blobCacheInfo, "GET", layer.fallbackDataKey, ttl) : ""
          if (!signed.cacheUrl && !signed.s3Url) return null
          return {
            name: layer.name,
            phase: layer.phase,
            targetDir: layer.targetDir,
            ...signed,
            ...(fbCacheUrl ? { fallbackCacheUrl: fbCacheUrl } : {}),
            ...(fbS3Url ? { fallbackS3Url: fbS3Url } : {}),
            ...(fbCacheUrl || fbS3Url
              ? {
                  fallbackCompression: layer.fallbackCompression ?? "zstd",
                  ...(layer.fallbackSizeBytes ? { fallbackSizeBytes: layer.fallbackSizeBytes } : {}),
                }
              : {}),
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
      cache_url: opts?.cacheUrlOverride ?? `http://${config.prefix}-blob-cache.${getDetectedSystemNamespace() ?? ns}.svc.cluster.local:8081`,
      cache_key_file: "/etc/sbx-cache/token",
      ...(restoreBase
        ? {
            restore_base: {
              id: restoreBase.id,
              data_key: restoreBase.dataKey,
              compression: restoreBase.compression,
              size_bytes: restoreBase.sizeBytes,
              ...(restoreBase.format === "rafs" ? { format: restoreBase.format } : {}),
              ...(restoreBase.tocSizeBytes ? { toc_size_bytes: restoreBase.tocSizeBytes } : {}),
            },
            ...(restoreDelta
              ? {
                  restore_delta: {
                    id: restoreDelta.id,
                    data_key: restoreDelta.dataKey,
                    compression: restoreDelta.compression,
                    size_bytes: restoreDelta.sizeBytes,
                    ...(restoreDelta.format === "rafs" ? { format: restoreDelta.format } : {}),
                    ...(restoreDelta.tocSizeBytes ? { toc_size_bytes: restoreDelta.tocSizeBytes } : {}),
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

  /** Remove a sandbox's pods and what they had (Kubernetes removes its ephemeral disk with the pod). */
  const stop = async (pod: string, opts: { readonly wait?: boolean; readonly running?: Running } = {}) => {
    const sched = schedulerClient()
    if (sched) await sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)

    let metaHit = opts.running ? sharedProxies.podRuntimeMeta.get(opts.running.pod) : sharedProxies.podRuntimeMeta.get(pod)
    if (!metaHit) {
      for (const m of sharedProxies.podRuntimeMeta.values()) {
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

    // Cancel any background claim PATCH still in flight for this pod so it cannot race with stop/cleanup.
    if (singlePodName) {
      const pending = pendingClaimPatches.get(singlePodName)
      if (pending) {
        pending.cancelled = true
        pendingClaimPatches.delete(singlePodName)
      }
    }
    for (const [pName, pending] of pendingClaimPatches) {
      if (pending.sandboxKey === pod || pName === pod) {
        pending.cancelled = true
        pendingClaimPatches.delete(pName)
      }
    }

    // S4 fix: deregister shared-proxy sessions BEFORE deleting the pod so VPC CNI cannot recycle the pod IP first.
    await Promise.race([
      sharedProxies.cleanupProxySessionsFor(pod, opts.running),
      transport.sleep(5_000),
    ]).catch(() => undefined)
    if (singlePodName) sharedProxies.podRuntimeMeta.delete(singlePodName)
    sharedProxies.podRuntimeMeta.delete(pod)

    try {
      if (k8s) {
        if (isSharedSinglePod && singlePodName) {
          try {
            await k8s.deleteOne("pod", singlePodName, { ignoreNotFound: true, wait: opts.wait ?? false, timeoutMs: 180_000 })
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
    } finally {
      if (singlePodName) closeForwards(singlePodName)
      closeForwards(pod)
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
    } else {
      await kubectl(["delete", "pod", ...names, "--ignore-not-found", "--wait=false"])
    }
    const sched = schedulerClient()
    if (sched) await Promise.all(names.map((name) => sched.removePod(clusterKey, name).catch(() => undefined)))
  }
  const deletePodsBySelector = async (what: string, labelSelector: string, timeoutSeconds = 120): Promise<void> => {
    if (k8s) {
      try {
        await k8s.deleteBySelector("pod", labelSelector, { wait: true, timeoutMs: timeoutSeconds * 1000 })
      } catch (cause) {
        throw fail(`${what}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
    } else {
      await kube(what, ["delete", "pod", "-l", labelSelector, "--ignore-not-found", "--wait=true", `--timeout=${timeoutSeconds}s`], {
        timeoutMs: (timeoutSeconds + 20) * 1000,
      })
    }
    const sched = schedulerClient()
    if (sched) await sched.invalidate(clusterKey).catch(() => undefined)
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
    sharedProxies.ensureProxyRestartHook(sched)

    const edgeSidecar = spec.sidecars.find((s) => s.name === "edge")
    const customSidecars = spec.sidecars.filter((s) => s.name !== "edge")

    const deriveStandbyPods = (pods: ReadonlyArray<KubeObject>): KubeObject[] =>
      !k8s || config.disk !== "ephemeral" ? [] : filterStandbyPods(pods, config.app, reserveKey)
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
      const secretFetchesP = Promise.all(uniqueSecrets.map(async (s) => [s, await settled(aws.readSecret(s))] as const))
      const parsedSnap = !first ? parseSnapshotId(request.image.snapshot) : null
      const parsedPrebuilt = first && request.image.spec.prebuilt ? parsePrebuiltId(request.image.spec.prebuilt) : null
      const snapManifestP = !first && parsedSnap?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedSnap.id))) : null
      const prebuiltManifestP = first && parsedPrebuilt?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedPrebuilt.id))) : null
      const mainFindP =
        first && !request.image.spec.prebuilt && images.find ? settled(images.find(request.image.spec, `linux/${defaultArch}`)) : null
      const customSidecarFindP = images.find
        ? Promise.all(customSidecars.map((s) => settled(images.find!(s.image, `linux/${defaultArch}`))))
        : null
      const blobCacheP = k8s && (snapManifestP || prebuiltManifestP) ? settled(loadBlobCacheInfo()) : null

      // Wave 1 deduplication: use in-process informer / scheduler cache when warm (0 K8s calls),
      // otherwise perform a SINGLE cluster snapshot (1 LIST node + 1 LIST pod) serving existingPods,
      // standbyPods, holdPods, proxy pods, and locality ranking.
      const WAVE1_SNAPSHOT_MAX_AGE_MS = 5_000
      type ClusterFetch = {
        readonly fromCache: boolean
        readonly nodes: ReadonlyArray<KubeObject> | null
        readonly pods: ReadonlyArray<KubeObject> | null
        readonly fetchedAtMs?: number
        readonly podsResourceVersion?: string
      }
      const clusterStateP = settled<ClusterFetch>(
        (async () => {
          if (sched?.ensureInformer && k8s) {
            const sysNsForInformer =
              getDetectedSystemNamespace() ??
              (detectedSystemNs === undefined ? await detectSystemNamespace() : undefined)
            const source = sysNsForInformer ? { ...k8s, systemNamespace: sysNsForInformer } : k8s
            const synced = await sched.ensureInformer(clusterKey, source)
            if (synced) return { fromCache: true, nodes: null, pods: null }
          } else if (sched && (await sched.isSnapshotFresh(clusterKey))) {
            return { fromCache: true, nodes: null, pods: null }
          }
          const snap = await fetchClusterSnapshot()
          return {
            fromCache: false,
            nodes: snap.nodes,
            pods: snap.pods,
            fetchedAtMs: snap.fetchedAtMs,
            ...(snap.podsResourceVersion ? { podsResourceVersion: snap.podsResourceVersion } : {}),
          }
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
            ? filterExistingPods(clusterFetch.pods, pod)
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
        blobCacheByNode = live.blobCacheByNode ?? {}
      } else if (clusterFetch.fromCache && sched?.fetchProxyPods) {
        const live = await sched.fetchProxyPods(clusterKey, config.app).catch(() => null)
        if (live) {
          nodeProxyByNode = live.nodeProxyByNode
          snapshotProxyByNode = live.snapshotProxyByNode
          blobCacheByNode = live.blobCacheByNode ?? {}
        }
      } else if (clusterFetch.pods !== null) {
        const extracted = extractProxyMapsFromSnapshot(clusterFetch.nodes, clusterFetch.pods)
        nodeProxyByNode = extracted.nodeProxyByNode
        snapshotProxyByNode = extracted.snapshotProxyByNode
        blobCacheByNode = extracted.blobCacheByNode
      }
      sharedProxies.updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)

      const hasAnyClusterProxy =
        Boolean(k8s) &&
        (Object.keys(nodeProxyByNode).length > 0 || Object.keys(snapshotProxyByNode).length > 0)
      const mayUseSharedProxy =
        Boolean(k8s) && (hasAnyClusterProxy || Boolean(getDetectedSystemNamespace()))
      const sharedProxyInfoP = mayUseSharedProxy ? settled(sharedProxies.loadSharedProxyInfo()) : null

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
      const prefetchedSecrets = new Map<string, Readonly<Record<string, string>>>()
      for (const [secName, res] of secretResults) {
        if (!res.ok) throw res.error
        prefetchedSecrets.set(secName, res.value)
      }
      let sharedProxyInfo = sharedProxyRes?.ok ? sharedProxyRes.value : null

      const computeProxyFlags = (
        info: SharedProxyInfo | null,
        npMap: Record<string, ProxyPodInfo>,
        spMap: Record<string, ProxyPodInfo>,
      ) => {
        const allowUnscheduledProxies = Boolean(info?.systemNamespace)
        return {
          useSharedSnapshotProxy: Boolean(
            k8s &&
              !legacyDisk &&
              (Object.keys(spMap).length > 0 || allowUnscheduledProxies) &&
              (info?.snapshotAdminKey ?? info?.adminKey) &&
              info?.snapshotSvcIp,
          ),
          useSharedNodeProxy: Boolean(
            k8s &&
              !legacyDisk &&
              (Object.keys(npMap).length > 0 || allowUnscheduledProxies) &&
              info?.adminKey &&
              (!edgeSidecar || info.edgeSvcIp) &&
              (!spec.egress.length || (info.egressSvcIp && info.egressCaCert && info.egressCaHash)),
          ),
          hasAgentGateway: Boolean(
            k8s && !legacyDisk && (Object.keys(npMap).length > 0 || allowUnscheduledProxies) && info?.agentMasterKey,
          ),
        }
      }

      let { useSharedSnapshotProxy, useSharedNodeProxy, hasAgentGateway } = computeProxyFlags(
        sharedProxyInfo,
        nodeProxyByNode,
        snapshotProxyByNode,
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
      let [builtSidecars, builtEgress, sharedEgressRoutes] = await Promise.all([
        Promise.all(sidecarsToBuild.map((side, i) => sidecarObjects(pod, side, sidecarImages[i]!, arch, lifetime))),
        !useSharedNodeProxy && spec.egress.length ? egressObjects(pod, request, arch, lifetime) : Promise.resolve(null),
        useSharedNodeProxy && spec.egress.length ? aws.resolveEgressRoutes(spec.egress) : Promise.resolve(undefined),
      ])

      const wantedImgHash = createHash("sha256").update(image).digest("hex").slice(0, 16)
      const newestFirst = (items: ReadonlyArray<KubeObject>) =>
        [...items].sort((a, b) => Date.parse(String(b.metadata?.creationTimestamp ?? "")) - Date.parse(String(a.metadata?.creationTimestamp ?? "")))

      const baseSnapshotKey = restore ? (restore.base?.dataKey ?? restore.dataKey) : undefined
      const reportedBlobs = baseSnapshotKey ? [baseSnapshotKey] : []

      const planReq: PlanCreateRequest = {
        podName: pod,
        app: config.app,
        arch,
        cpu: request.cpu,
        memoryMiB: request.memoryMiB,
        image,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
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

      const syncDiscoveredProxies = async () => {
        if (
          !sharedProxyInfo &&
          k8s &&
          (Object.keys(nodeProxyByNode).length > 0 ||
            Object.keys(snapshotProxyByNode).length > 0 ||
            Boolean(getDetectedSystemNamespace()))
        ) {
          sharedProxyInfo = await sharedProxies.loadSharedProxyInfo().catch(() => null)
        }
        const nextFlags = computeProxyFlags(sharedProxyInfo, nodeProxyByNode, snapshotProxyByNode)
        const flippedSharedNode = !useSharedNodeProxy && nextFlags.useSharedNodeProxy
        useSharedSnapshotProxy = nextFlags.useSharedSnapshotProxy
        useSharedNodeProxy = nextFlags.useSharedNodeProxy
        hasAgentGateway = nextFlags.hasAgentGateway
        if (flippedSharedNode) {
          const customIdx = new Map(customSidecars.map((s, i) => [s, i]))
          const allSidecarSpecs = sidecarsToBuild
          const customSidecarObjs: KubeObject[][] = []
          for (const c of customSidecars) {
            const idx = allSidecarSpecs.indexOf(c)
            if (idx >= 0 && builtSidecars[idx]) customSidecarObjs.push(builtSidecars[idx]!)
            else if (!customIdx.has(c)) {
              const img = await images.ensure(c.image, `linux/${arch}`, announce)
              customSidecarObjs.push(await sidecarObjects(pod, c, img, arch, lifetime))
            }
          }
          builtSidecars = customSidecarObjs
          builtEgress = null
          if (spec.egress.length && !sharedEgressRoutes) {
            sharedEgressRoutes = await aws.resolveEgressRoutes(spec.egress)
          }
        }
      }

      if (sched) {
        const snapshotFreshForPlan =
          !clusterFetch.fromCache &&
          clusterFetch.pods !== null &&
          (clusterFetch.fetchedAtMs === undefined || Date.now() - clusterFetch.fetchedAtMs <= 5_000)
        const snapshotArg = snapshotFreshForPlan
          ? {
              nodes: clusterFetch.nodes ?? [],
              pods: clusterFetch.pods!,
              ...(clusterFetch.fetchedAtMs !== undefined ? { fetchedAtMs: clusterFetch.fetchedAtMs } : {}),
              ...(clusterFetch.podsResourceVersion ? { podsResourceVersion: clusterFetch.podsResourceVersion } : {}),
            }
          : undefined
        let plan = await sched.planCreate(clusterKey, planReq, {
          ...(snapshotArg ? { snapshot: snapshotArg } : {}),
        })
        if (plan?.stale) {
          const fresh = await fetchClusterSnapshot()
          clusterFetch = { fromCache: false, ...fresh }
          if (fresh.pods !== null) {
            plan = await sched.planCreate(clusterKey, planReq, {
              snapshot: {
                nodes: fresh.nodes ?? [],
                pods: fresh.pods,
                fetchedAtMs: fresh.fetchedAtMs,
                ...(fresh.podsResourceVersion ? { podsResourceVersion: fresh.podsResourceVersion } : {}),
              },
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
          sharedProxies.updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)
          await syncDiscoveredProxies()
          decision = plan
          try {
            assertNotInUse(existingPods)
          } catch (err) {
            if (plan.leasedStandby) {
              void sched.releaseStandbyLease?.(clusterKey, plan.leasedStandby, pod).catch(() => undefined)
            }
            void sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)
            throw err
          }
        }
      }

      if (!decision) {
        // Standalone CLI or scheduler fallback: reuse Wave 1 single LIST pod without extra K8s calls.
        if (
          clusterFetch.fromCache ||
          (clusterFetch.fetchedAtMs !== undefined && Date.now() - clusterFetch.fetchedAtMs > 5_000)
        ) {
          const fresh = await fetchClusterSnapshot()
          clusterFetch = { fromCache: false, ...fresh }
          if (fresh.pods !== null) {
            const extracted = extractProxyMapsFromSnapshot(fresh.nodes, fresh.pods)
            if (Object.keys(extracted.nodeProxyByNode).length) nodeProxyByNode = extracted.nodeProxyByNode
            if (Object.keys(extracted.snapshotProxyByNode).length) snapshotProxyByNode = extracted.snapshotProxyByNode
            if (Object.keys(extracted.blobCacheByNode).length) blobCacheByNode = extracted.blobCacheByNode
            sharedProxies.updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)
            await syncDiscoveredProxies()
          }
        }
        if (clusterFetch.pods !== null) {
          existingPods = earlyExisting ?? filterExistingPods(clusterFetch.pods, pod)
          assertNotInUse(existingPods)
          standbyPods = !legacyDisk ? deriveStandbyPods(clusterFetch.pods) : []
          holdPods = filterHoldPods(clusterFetch.pods, config.app, reserveKey)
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
      const readyStandby = newestFirst(standbyPods.filter((item) => isReadyStandbyMatch(item, planReq, nowMs)))
      const readyHolds = newestFirst(holdPods.filter((item) => isReadyHoldMatch(item, planReq, nowMs)))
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
          planReq,
          newestFirst,
          standbyOrderIndex,
          holdOrderIndex,
          lifetime,
          baseSnapshotKey,
          reportedBlobs,
          scheduleReq,
          decision,
          nodeProxyByNode,
          snapshotProxyByNode,
          blobCacheByNode,
          clusterFetchNodes: clusterFetch.nodes,
          clusterFetchPods: clusterFetch.pods,
          sharedProxyInfo,
          useSharedSnapshotProxy,
          useSharedNodeProxy,
          hasAgentGateway,
          sharedEgressRoutes,
          prefetchedSecrets,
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
      planReq,
      newestFirst,
      standbyOrderIndex,
      holdOrderIndex,
      lifetime,
      baseSnapshotKey,
      reportedBlobs,
      scheduleReq,
      decision,
      clusterFetchNodes,
      clusterFetchPods,
      sharedProxyInfo,
      useSharedSnapshotProxy,
      useSharedNodeProxy,
      hasAgentGateway,
      sharedEgressRoutes,
      prefetchedSecrets,
    } = there
    let nodeProxyByNode = there.nodeProxyByNode
    let snapshotProxyByNode = there.snapshotProxyByNode
    let blobCacheByNode = there.blobCacheByNode

    const directRestoreByNode = new Map<string, Promise<string>>()
    const buildDirectRestoreForNode = (targetNodeName?: string, expiresSeconds = 300): Promise<string> => {
      if (!restore) return Promise.resolve("")
      const cacheKey = `${targetNodeName ?? ""}:${expiresSeconds}`
      let p = directRestoreByNode.get(cacheKey)
      if (!p) {
        const resolvePeerUrl = async (key: string): Promise<string | undefined> => {
          if (!blobCacheInfo || !key) return undefined
          let peer: ProxyPodInfo | null = null
          if (sched?.findPeerBlobHost) {
            peer = await sched.findPeerBlobHost(clusterKey, key, targetNodeName, config.app)
          } else if (clusterFetchPods !== null) {
            const normalizedKey = key.replace(/^\/+/, "")
            const activeBlobCaches = Object.keys(blobCacheByNode).length ? blobCacheByNode : sharedProxies.getLastBlobCacheByNode()
            const nodesByName = new Map<string, KubeObject>()
            for (const n of clusterFetchNodes ?? []) {
              const nm = String(n?.metadata?.name ?? "")
              if (nm) nodesByName.set(nm, n)
            }
            const zoneOf = (node?: KubeObject): string | undefined => {
              const z =
                node?.metadata?.labels?.["topology.kubernetes.io/zone"] ??
                node?.metadata?.labels?.["failure-domain.beta.kubernetes.io/zone"]
              return typeof z === "string" && z ? z : undefined
            }
            const targetZone = targetNodeName ? zoneOf(nodesByName.get(targetNodeName)) : undefined
            const isPeerNodeEligible = (nodeName: string): boolean => {
              if (targetNodeName && nodeName === targetNodeName) return false
              const node = nodesByName.get(nodeName)
              if (nodesByName.size > 0 && !node) return false
              if (node) {
                if (node.metadata?.deletionTimestamp || node.spec?.unschedulable === true) return false
                const conds = node.status?.conditions as ReadonlyArray<KubeObject> | undefined
                if (
                  Array.isArray(conds) &&
                  conds.length > 0 &&
                  !conds.some((c) => c?.type === "Ready" && c?.status === "True")
                ) {
                  return false
                }
              }
              if (targetZone !== undefined && zoneOf(node) !== targetZone) return false
              return true
            }
            const candidateNodes: string[] = []
            for (const [nodeName, cachePod] of Object.entries(activeBlobCaches)) {
              if (!isPeerNodeEligible(nodeName)) continue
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
          return signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", key, expiresSeconds)
        }
        p = buildDirectRestoreJson(bucket, restore, blobCacheInfo, [], {
          ...(targetNodeName ? { targetNode: targetNodeName } : {}),
          expiresSeconds,
          resolvePeerUrl,
        })
        directRestoreByNode.set(cacheKey, p)
      }
      return p
    }

    const boot = randomBytes(4).toString("hex")
    let activeStandbyLease: string | undefined = decision?.leasedStandby
    const releaseActiveStandbyLease = (candName?: string) => {
      const target = candName ?? activeStandbyLease
      if (!target || !sched?.releaseStandbyLease) return
      if (target === activeStandbyLease) activeStandbyLease = undefined
      void sched.releaseStandbyLease(clusterKey, target, pod).catch(() => undefined)
    }
    const placeholderAkid = useSharedNodeProxy && edgeSidecar ? randomPlaceholderAkid() : undefined
    const effectiveEnv: Record<string, string> = placeholderAkid
      ? {
          ...spec.env,
          ...(spec.env.AWS_ACCESS_KEY_ID ? { AWS_ACCESS_KEY_ID: placeholderAkid } : {}),
        }
      : { ...spec.env }
    const restoreParts = buildRestoreParts(restore)

    const registerPodSessions = (opts: {
      readonly podName: string
      readonly podUid: string
      readonly podIp: string
      readonly nodeName: string
      readonly snapToken: string
      readonly exitId: string
      readonly registerSnapshot: boolean
      readonly registerNode: boolean
    }) =>
      sharedProxies.registerSharedSessionsForPod({
        ...opts,
        boot,
        sandboxKey: pod,
        sandboxName: request.name,
        image,
        arch,
        bucket,
        lifetimeSeconds: lifetime,
        ...(restore ? { restore } : {}),
        ...(edgeSidecar ? { edgeSidecar } : {}),
        ...(placeholderAkid ? { placeholderAkid } : {}),
        ...(sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
        nodeProxyByNode,
        snapshotProxyByNode,
        prefetchedSecrets,
      })

    let claimedHoldPod: string | null = null
    let claimedHoldDeleted = false
    let cleanupRunningRef: Running | undefined
    try {
      let claimedPod: string | null = null
      let claimedNode: string | undefined
      let claimedStandbyObj: KubeObject | undefined
      let claimedHoldNode: string | undefined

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

      const isPatchConflict = (err: unknown): boolean =>
        err instanceof KubeStatusError && (err.status === 404 || err.status === 409 || err.status === 422)

      let agentGatewayUnavailable = false
      let claimedReserveToken: string | undefined
      let claimedAgentTarget: AgentTarget | undefined

      const buildStandbyAgentTarget = (
        candName: string,
        candNode: string,
        candIp: string,
        candNonce: string,
        masterKey: string,
      ): AgentTarget => {
        const { podToken } = derivePodAgentToken(masterKey, ns, candName, candNonce)
        const sameNodeProxy = nodeProxyByNode[candNode]
        const proxyRec =
          (sameNodeProxy?.ready && sameNodeProxy.podIp ? sameNodeProxy : undefined) ??
          sharedProxies.pickReadyNodeProxy(candNode) ??
          sameNodeProxy
        const nodeInternalIp =
          sched?.getNodeInternalIp?.(clusterKey, candNode) ??
          proxyRec?.nodeInternalIp ??
          sharedProxies.lastNodeInternalIpByNode[candNode]
        const gatewayPodIp = proxyRec?.podIp
        const gatewayPodName = proxyRec?.podName
        const gatewayNamespace = proxyRec?.namespace ?? sharedProxyInfo?.systemNamespace ?? undefined
        return {
          clusterKey,
          podIp: candIp,
          podToken,
          ...(gatewayPodIp ? { gatewayPodIp } : {}),
          ...(nodeInternalIp ? { nodeInternalIp } : {}),
          ...(gatewayPodName ? { gatewayPodName } : {}),
          ...(gatewayNamespace ? { gatewayNamespace } : {}),
        }
      }

      const tryClaimStandbyViaAgent = async (pods: ReadonlyArray<KubeObject>): Promise<Running | null> => {
        if (!canAtomicAgentStandby || !sharedProxyInfo?.agentMasterKey || !k8s) return null
        const masterKey = sharedProxyInfo.agentMasterKey
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => isReadyStandbyMatch(item, planReq, nowMs)), standbyOrderIndex)
        if (!candidates.length) return null

        const agentCandidates = candidates.filter((cand) => {
          const nonce = cand.metadata?.annotations?.[AGENT_NONCE_ANN]
          const candIp = cand.status?.podIP
          const candNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : ""
          return Boolean(nonce && candIp && candNode && snapshotProxyByNode[candNode]?.podIp)
        })
        if (!agentCandidates.length) return null

        const firstNode = String(agentCandidates[0]!.spec?.nodeName ?? "")
        const [bundleB64] = await Promise.all([
          request.getCompactBundle ? request.getCompactBundle() : Promise.resolve(undefined),
          firstNode
            ? sharedProxies
                .warmTransportForNode(firstNode, {
                  needSnapshot: true,
                  needNode: Boolean(edgeSidecar || sharedEgressRoutes),
                  snapshotProxyByNode,
                  nodeProxyByNode,
                })
                .catch(() => undefined)
            : Promise.resolve(),
        ])
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo,
          ...(sharedEgressRoutes ? { sharedEgressRoutes } : {}),
          useSharedNode: useSharedNodeProxy,
          useSharedSnap: useSharedSnapshotProxy,
        })
        const client = sharedProxies.getAgentClient(masterKey)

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
          const claimPayloadObj = buildClaimPayload({
            diskMode: "ephemeral",
            diskGib: config.diskGiB,
            hosts,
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
            ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
            ...(bundleB64 ? { bundleB64 } : {}),
            env: effectiveEnv,
            command: request.command,
          })

          const target = buildStandbyAgentTarget(candName, candNode, candIp, candNonce, masterKey)

          const claimAc = new AbortController()
          const bootStream = createBootStream(() => claimAc.abort())
          const hasRestore = Boolean(restore || candDirectRestoreJson)
          const sameNodeProxy = nodeProxyByNode[candNode]
          const hasSameNodeProxy = Boolean(sameNodeProxy?.ready && sameNodeProxy.podIp && sameNodeProxy.podName)
          const preparedNode =
            useSharedNodeProxy && sharedProxyInfo?.adminKey && typeof sharedProxies.prepareNodeProxySession === "function"
              ? await sharedProxies.prepareNodeProxySession({
                  podName: candName,
                  podUid: candUid,
                  podIp: candIp,
                  boot,
                  sandboxName: request.name,
                  lifetimeSeconds: lifetime,
                  ...(edgeSidecar ? { edgeSidecar } : {}),
                  ...(placeholderAkid ? { placeholderAkid } : {}),
                  ...(sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
                  prefetchedSecrets,
                })
              : null
          const embedNodeSession = Boolean(preparedNode && sharedProxyInfo?.adminKey && hasSameNodeProxy)
          const autoStart = !hasRestore && (!preparedNode || hasSameNodeProxy)

          let claimDone: Promise<void>
          let sessionRegistered = false
          let agentStarted = false
          try {
            if (typeof client.claimWithSession === "function") {
              const sessionRes = await client.claimWithSession(target, {
                claim: { ...claimPayloadObj, deferStart: true },
                ...(embedNodeSession && preparedNode && sharedProxyInfo?.adminKey && sameNodeProxy?.podName
                  ? {
                      sessionId: preparedNode.sessionId,
                      session: preparedNode.payload,
                      adminKey: sharedProxyInfo.adminKey,
                      expectedGatewayPodName: sameNodeProxy.podName,
                    }
                  : {}),
                autoStart,
                onLine: (line) => bootStream.pushLine(line),
                signal: claimAc.signal,
              })
              if (sessionRes.status === 409) {
                if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
                continue
              }
              if (sessionRes.status === 404) {
                const legacyRes = await client.claimStream(
                  target,
                  { ...claimPayloadObj, deferStart: true },
                  (line) => bootStream.pushLine(line),
                  claimAc.signal,
                )
                if (legacyRes.status === 409) {
                  if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
                  continue
                }
                claimDone = legacyRes.done
              } else {
                claimDone = sessionRes.done
                sessionRegistered = sessionRes.sessionRegistered
                agentStarted = sessionRes.agentStarted
              }
            } else {
              const legacyRes = await client.claimStream(
                target,
                { ...claimPayloadObj, deferStart: true },
                (line) => bootStream.pushLine(line),
                claimAc.signal,
              )
              if (legacyRes.status === 409) {
                if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
                continue
              }
              claimDone = legacyRes.done
            }
          } catch (cause) {
            if (cause instanceof AgentUnavailableError) {
              // Topology C (gateway unreachable): fall back to K8s PATCH + WS --claim --stream.
              agentGatewayUnavailable = true
              return null
            }
            if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
            else releaseActiveStandbyLease()
            if (cause instanceof AgentRequestError && cause.status === 401) {
              await sharedProxies.refreshSharedProxyInfoOn401().catch(() => null)
              return null
            }
            throw cause
          }

          if (candName === activeStandbyLease) activeStandbyLease = undefined
          else releaseActiveStandbyLease()

          void claimDone.then(
            () => bootStream.finish({ ok: true }),
            (err) => bootStream.finish({ ok: false, error: shortMessage(err) }),
          )

          const claimAnnotations = {
            ...(first ? { [BOOTED]: boot } : {}),
            ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
            [SHARED_PROXY_ANN]: "1",
          }
          const annOps = Object.entries(claimAnnotations).map(([ak, av]) => ({
            op: "add",
            path: `/metadata/annotations/${ak.replaceAll("/", "~1")}`,
            value: av,
          }))
          const patchP = k8s
            .patchJson("pod", candName, [
              { op: "test", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "standby" },
              { op: "replace", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "sandbox" },
              { op: "add", path: `/metadata/labels/${SANDBOX.replaceAll("/", "~1")}`, value: pod },
              { op: "add", path: `/metadata/labels/${BOOT.replaceAll("/", "~1")}`, value: boot },
              ...annOps,
            ])
            .then((patched) => {
              // C2 fix: if `sbx reserve rm` began deleting this pod while `/v1/claim` raced, abort claim cleanly.
              if (patched.metadata?.deletionTimestamp) {
                throw fail(`claimed standby pod ${candName} is terminating`)
              }
              return patched
            })

          const pendingPatch: {
            readonly boot: string
            readonly sandboxKey: string
            cancelled: boolean
            promise: Promise<void>
          } = {
            boot,
            sandboxKey: pod,
            cancelled: false,
            promise: Promise.resolve(),
          }
          pendingClaimPatches.set(candName, pendingPatch)

          if (sched) {
            const optimisticPod: KubeObject = {
              ...cand,
              metadata: {
                ...cand.metadata,
                labels: {
                  ...(cand.metadata?.labels ?? {}),
                  [ROLE]: "sandbox",
                  [SANDBOX]: pod,
                  [BOOT]: boot,
                },
                annotations: {
                  ...(cand.metadata?.annotations ?? {}),
                  ...claimAnnotations,
                },
              },
            }
            void sched.upsertPod(clusterKey, optimisticPod).catch(() => undefined)
          }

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
            ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
            sharedProxy: true,
            companions: [],
            ...(bundleB64 ? { bundleDelivered: true, bootStream } : {}),
          }
          cleanupRunningRef = running

          if (sessionRegistered && preparedNode) {
            sharedProxies.recordActiveNodeSession?.({
              sessionId: preparedNode.sessionId,
              podName: candName,
              podUid: candUid,
              sandboxKey: pod,
              nodeName: candNode,
              payload: preparedNode.payload,
            })
          }

          const regP = registerPodSessions({
            podName: candName,
            podUid: candUid,
            podIp: candIp,
            nodeName: candNode,
            snapToken,
            exitId,
            registerSnapshot: true,
            registerNode: useSharedNodeProxy && !sessionRegistered,
          })
          const regSettledP = regP.then(
            () => ({ ok: true as const }),
            (error: unknown) => ({ ok: false as const, error }),
          )

          type PatchOutcome = { readonly ok: true; readonly pod: KubeObject } | { readonly ok: false; readonly error: unknown } | null
          let patchOutcome: PatchOutcome = null
          const getPatchOutcome = (): PatchOutcome => patchOutcome
          let cleanupPromise: Promise<void> | null = null

          const runCleanupOnce = (opts: { readonly deletePod: boolean; readonly abortAgentClaim?: boolean }): Promise<void> => {
            if (cleanupPromise) return cleanupPromise
            pendingPatch.cancelled = true
            if (pendingClaimPatches.get(candName) === pendingPatch) {
              pendingClaimPatches.delete(candName)
            }
            cleanupPromise = (async () => {
              claimAc.abort()
              await regSettledP
              if (opts.abortAgentClaim && typeof client.abortClaim === "function") {
                await client.abortClaim(target).catch(() => undefined)
              }
              if (sched) void sched.releaseStandbyLease?.(clusterKey, candName, pod).catch(() => undefined)
              let mayDeletePod = opts.deletePod
              if (!mayDeletePod) {
                // Never delete another caller/tenant's pod if K8s PATCH lost a 409/422 race: verify ownership first.
                const curPod = await k8s.get("pod", candName).catch(() => null)
                mayDeletePod = curPod?.metadata?.labels?.[SANDBOX] === pod
              }
              await Promise.all([
                mayDeletePod ? k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined) : Promise.resolve(),
                sharedProxies.cleanupProxySessionsFor(pod, running).catch(() => undefined),
              ])
              sharedProxies.podRuntimeMeta.delete(candName)
              if (cleanupRunningRef === running) cleanupRunningRef = undefined
              if (sched) {
                if (mayDeletePod) void sched.removePod(clusterKey, candName).catch(() => undefined)
                await sched.invalidate(clusterKey, pod).catch(() => undefined)
              }
            })()
            return cleanupPromise
          }

          pendingPatch.promise = patchP.then(
            (patched) => {
              if (pendingClaimPatches.get(candName) === pendingPatch) {
                pendingClaimPatches.delete(candName)
              }
              if (pendingPatch.cancelled) return
              patchOutcome = { ok: true, pod: patched }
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
              if (pendingClaimPatches.get(candName) === pendingPatch) {
                pendingClaimPatches.delete(candName)
              }
              if (pendingPatch.cancelled) return
              patchOutcome = { ok: false, error: err }
              bootStream.finish({ ok: false, error: `updating claimed standby pod ${candName}: ${shortMessage(err)}` })
              void runCleanupOnce({ deletePod: !isPatchConflict(err), abortAgentClaim: !agentStarted })
            },
          )

          if (agentStarted) {
            void regSettledP.then((regRes) => {
              if (!regRes.ok && !cleanupPromise) {
                bootStream.finish({ ok: false, error: shortMessage(regRes.error) })
                const po = getPatchOutcome()
                const deletePod = !(po && !po.ok && isPatchConflict(po.error))
                void runCleanupOnce({ deletePod, abortAgentClaim: false })
              }
            })
          } else {
            const regRes = await regSettledP
            if (!regRes.ok) {
              const po = getPatchOutcome()
              const deletePod = !(po && !po.ok && isPatchConflict(po.error))
              await runCleanupOnce({ deletePod, abortAgentClaim: true })
              throw regRes.error
            }

            {
              const po = getPatchOutcome()
              if (cleanupPromise || (po && !po.ok)) {
                const err = po && !po.ok ? po.error : fail("standby claim aborted")
                await runCleanupOnce({ deletePod: !isPatchConflict(err), abortAgentClaim: true })
                throw fail(`updating claimed standby pod ${candName}: ${shortMessage(err)}`)
              }
            }

            // Only release guest boot AFTER proxy sessions (:8081 / :8445) are registered on the node.
            try {
              if (typeof client.startStandby === "function") {
                await client.startStandby(target, { signal: claimAc.signal })
              }
            } catch (cause) {
              await runCleanupOnce({ deletePod: true, abortAgentClaim: true })
              throw cause
            }

            {
              const po = getPatchOutcome()
              if (cleanupPromise || (po && !po.ok)) {
                const err = po && !po.ok ? po.error : fail("standby claim aborted")
                await runCleanupOnce({ deletePod: !isPatchConflict(err), abortAgentClaim: true })
                throw fail(`updating claimed standby pod ${candName}: ${shortMessage(err)}`)
              }
            }
          }

          sharedProxies.podRuntimeMeta.set(candName, {
            podName: candName,
            boot,
            sandboxKey: pod,
            nodeName: candNode,
            podIp: candIp,
            ...(candUid ? { podUid: candUid } : {}),
            agentNonce: candNonce,
            image,
            arch,
            ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
            sharedProxy: true,
            hasCustomSidecars: false,
          })

          if (!bundleB64) {
            const regRes = await regSettledP
            if (!regRes.ok) {
              const po = getPatchOutcome()
              const deletePod = !(po && !po.ok && isPatchConflict(po.error))
              await runCleanupOnce({ deletePod, abortAgentClaim: !agentStarted })
              throw regRes.error
            }
            try {
              await patchP
            } catch (cause) {
              await runCleanupOnce({ deletePod: !isPatchConflict(cause), abortAgentClaim: !agentStarted })
              throw fail(`updating claimed standby pod ${candName}: ${shortMessage(cause)}`)
            }
            if (cleanupPromise) {
              await cleanupPromise
              throw fail(`updating claimed standby pod ${candName}: standby claim aborted`)
            }
            return running
          }

          bootStream.setFinalize(async () => {
            const regRes = await regSettledP
            if (!regRes.ok) {
              const po = getPatchOutcome()
              const deletePod = !(po && !po.ok && isPatchConflict(po.error))
              await runCleanupOnce({ deletePod, abortAgentClaim: !agentStarted })
              throw regRes.error
            }
            const po = getPatchOutcome()
            if (po && !po.ok) {
              await runCleanupOnce({ deletePod: !isPatchConflict(po.error), abortAgentClaim: !agentStarted })
              throw fail(`updating claimed standby pod ${candName}: ${shortMessage(po.error)}`)
            }
            if (cleanupPromise) {
              await cleanupPromise
              throw fail(`updating claimed standby pod ${candName}: standby claim aborted`)
            }
          })
          return running
        }
        return null
      }

      const tryClaimStandby = async (pods: ReadonlyArray<KubeObject>): Promise<boolean> => {
        if (!k8s || config.disk !== "ephemeral" || legacyDisk) return false
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => isReadyStandbyMatch(item, planReq, nowMs)), standbyOrderIndex)
        if (!candidates.length) {
          releaseActiveStandbyLease()
          return false
        }
        const claimAnnotations = {
          ...(first ? { [BOOTED]: boot } : {}),
          ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
        }
        const annOps = Object.entries(claimAnnotations).map(([ak, av]) => ({
          op: "add",
          path: `/metadata/annotations/${ak.replaceAll("/", "~1")}`,
          value: av,
        }))
        const masterKey = sharedProxyInfo?.agentMasterKey ?? null
        const client = masterKey && hasAgentGateway ? sharedProxies.getAgentClient(masterKey) : null
        for (const cand of candidates) {
          const candName = String(cand.metadata?.name ?? "")
          const rv = String(cand.metadata?.resourceVersion ?? "")
          if (!candName || !rv) continue
          const candNonce = String(cand.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "")
          const candIp = String(cand.status?.podIP ?? "")
          const candNode = String(cand.spec?.nodeName ?? "")

          let reservedToken: string | undefined
          let agentTarget: AgentTarget | undefined
          if (
            client &&
            typeof client.reserveStandby === "function" &&
            !agentGatewayUnavailable &&
            masterKey &&
            candNonce &&
            candIp &&
            candNode
          ) {
            agentTarget = buildStandbyAgentTarget(candName, candNode, candIp, candNonce, masterKey)
            const tok = randomBytes(16).toString("hex")
            try {
              const res = await client.reserveStandby(agentTarget, tok)
              if (res.status === 409) {
                if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
                continue
              }
              reservedToken = tok
            } catch (cause) {
              if (cause instanceof AgentUnavailableError) {
                agentGatewayUnavailable = true
                agentTarget = undefined
              } else {
                if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
                else releaseActiveStandbyLease()
                throw cause
              }
            }
          }

          try {
            const patched = await k8s.patchJson("pod", candName, [
              { op: "test", path: "/metadata/resourceVersion", value: rv },
              { op: "test", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "standby" },
              { op: "replace", path: `/metadata/labels/${ROLE.replaceAll("/", "~1")}`, value: "sandbox" },
              { op: "add", path: `/metadata/labels/${SANDBOX.replaceAll("/", "~1")}`, value: pod },
              { op: "add", path: `/metadata/labels/${BOOT.replaceAll("/", "~1")}`, value: boot },
              ...annOps,
            ])
            if (candName === activeStandbyLease) activeStandbyLease = undefined
            else releaseActiveStandbyLease()
            claimedPod = candName
            claimedNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
            claimedStandbyObj = patched
            claimedReserveToken = reservedToken
            claimedAgentTarget = agentTarget
            if (sched) void sched.upsertPod(clusterKey, patched).catch(() => undefined)
            return true
          } catch (cause) {
            if (reservedToken && agentTarget && typeof client?.abortClaim === "function") {
              await client.abortClaim(agentTarget).catch(() => undefined)
            }
            if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
            if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) {
              if (cause.status === 404 && sched) void sched.removePod(clusterKey, candName).catch(() => undefined)
              continue
            }
            releaseActiveStandbyLease()
            throw cause
          }
        }
        releaseActiveStandbyLease()
        return false
      }
      const tryClaimHold = async (pods: ReadonlyArray<KubeObject>): Promise<boolean> => {
        if (!reserveKey) return false
        const nowMs = Date.now()
        const candidates = sortByOrder(pods.filter((item) => isReadyHoldMatch(item, planReq, nowMs)), holdOrderIndex)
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
              if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) {
                if (cause.status === 404 && sched) void sched.removePod(clusterKey, candName).catch(() => undefined)
                continue
              }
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

      const agentClaimedRunning = await tryClaimStandbyViaAgent(standbyPods)
      if (agentClaimedRunning) return agentClaimedRunning

      if (!(await tryClaimStandby(standbyPods)) && reserveKey && !(await tryClaimHold(holdPods))) {
        const hasPendingMatching = (pods: ReadonlyArray<KubeObject>) => {
          const nowMs = Date.now()
          return pods.some((p) => {
            if (p.metadata?.deletionTimestamp || p.status?.phase !== "Pending") return false
            return isStandbyLabelMatch(p, planReq, nowMs) || isHoldLabelMatch(p, planReq, nowMs)
          })
        }
        const keySelector = `sbxctl.dev/app=${config.app},${RESERVATION_KEY}=${reserveKey}`
        const waitForPendingKeyedSlot = async () => {
          announce(`waiting for a reserved slot for key "${reserveKey}" to become ready`)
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
                  if (all.some((p) => isReadyStandbyMatch(p, planReq, nowMs) || isReadyHoldMatch(p, planReq, nowMs))) {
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
                !current.some((p) => isReadyStandbyMatch(p, planReq, nowMs) || isReadyHoldMatch(p, planReq, nowMs)) &&
                !hasPendingMatching(current)
              ) {
                break
              }
            }
            // C12 fix: refresh proxy maps from live informer before attempting agent claim on newly scaled node.
            if (sched?.getProxyPods) {
              const refreshedProxies = sched.getProxyPods(clusterKey, config.app)
              if (Object.keys(refreshedProxies.nodeProxyByNode).length) nodeProxyByNode = refreshedProxies.nodeProxyByNode
              if (Object.keys(refreshedProxies.snapshotProxyByNode).length) snapshotProxyByNode = refreshedProxies.snapshotProxyByNode
              if (refreshedProxies.blobCacheByNode && Object.keys(refreshedProxies.blobCacheByNode).length) {
                blobCacheByNode = refreshedProxies.blobCacheByNode
              }
              sharedProxies.updateCachedProxyMaps(nodeProxyByNode, snapshotProxyByNode, blobCacheByNode)
            }
            const refreshedAgent = await tryClaimStandbyViaAgent(current)
            if (refreshedAgent) return refreshedAgent
            if ((await tryClaimStandby(current)) || (await tryClaimHold(current))) break
            if (!hasPendingMatching(current)) break
          }
        }

        if (hasPendingMatching([...standbyPods, ...holdPods])) {
          await waitForPendingKeyedSlot()
        }

        if (!claimedPod && !claimedHoldPod) {
          let latest = await listPods(keySelector)
          if (sched && latest.length) {
            void Promise.all(latest.map((p) => sched.upsertPod(clusterKey, p).catch(() => undefined)))
          }
          if (!((await tryClaimStandby(latest)) || (await tryClaimHold(latest))) && hasPendingMatching(latest)) {
            await waitForPendingKeyedSlot()
          }
          if (!claimedPod && !claimedHoldPod) {
            latest = await listPods(keySelector)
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
      }

      let finalDecision = decision
      if (!claimedPod && !claimedHoldPod && !reserveKey && (scheduleReq.standbyCandidates?.length ?? 0) > 0 && sched) {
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

      const chainCompanionObjects = (next: ReadonlyArray<KubeObject>, snapPodName?: string, snapSecretName?: string) => {
        if (!k8s) throw fail("k8s client required")
        const snapPodObj = snapPodName ? next.find((o) => o.kind === "Pod" && o.metadata?.name === snapPodName) : undefined
        const companionServices = next.filter((o) => o.kind === "Service")
        const allCompanionSecrets = next.filter((o) => o.kind === "Secret")
        const otherCompanionPods = next.filter((o) => o.kind === "Pod" && o !== snapPodObj)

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
        if (snapPodObj && snapSecretName) chainCompanionPod(snapPodObj, snapSecretName)
        for (const p of otherCompanionPods) chainCompanionPod(p, String(p.metadata?.name ?? ""))
        return { snapPodObj, companionServices, allCompanionSecrets, otherCompanionPods, secretPromises, chainedPodPs }
      }

      const rebuildFallbackSidecarsAndEgress = async (hasNodeProxy: boolean) => {
        const rebuiltSidecars =
          !hasNodeProxy && useSharedNodeProxy && edgeSidecar
            ? await Promise.all(
                spec.sidecars.map(async (side) => {
                  const img = await images.ensure(side.image, `linux/${arch}`, announce)
                  return sidecarObjects(pod, side, img, arch, lifetime)
                }),
              )
            : sidecars
        const rebuiltEgress = !hasNodeProxy && !egress && spec.egress.length ? await egressObjects(pod, request, arch, lifetime) : egress
        return { rebuiltSidecars, rebuiltEgress }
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
            ? sharedProxies.lookupProxyForNode("snapshot-proxy", claimedNode, snapshotProxyByNode, 60_000)
            : Promise.resolve(null),
          useSharedNodeProxy && claimedNode && claimedPodIp
            ? sharedProxies.lookupProxyForNode("node-proxy", claimedNode, nodeProxyByNode, 60_000)
            : Promise.resolve(null),
        ])
        const standbyDirectRestoreJson = await buildDirectRestoreForNode(targetNode)
        const standbyHasSharedSnap = Boolean(resolvedSnapProxy?.podIp)
        const standbyHasSharedNode = Boolean(resolvedNodeProxy?.podIp)
        const confirmedFullyShared =
          standbyHasSharedSnap &&
          customSidecars.length === 0 &&
          (!edgeSidecar || standbyHasSharedNode) &&
          (!spec.egress.length || standbyHasSharedNode)
        const standbySnap = standbyHasSharedSnap
          ? null
          : snapshotObjects(pod, boot, request.name, image, arch, bucket, lifetime, restore, {
              ...(blobCacheInfo ? { cacheUrlOverride: blobCacheInfo.url } : {}),
              exitPod: claimedPod,
              snapshotPodName: `${pod}-sn-${boot}`,
              ...(targetNode ? { preferNode: targetNode } : {}),
              ...(standbyDirectRestoreJson ? { directRestoreJson: standbyDirectRestoreJson } : {}),
            })
        const { rebuiltSidecars: standbySidecars, rebuiltEgress: standbyEgress } = await rebuildFallbackSidecarsAndEgress(standbyHasSharedNode)
        const next = [
          ...standbySidecars.flat().map((o) => withPreferNode(o, targetNode)),
          ...(!standbyHasSharedNode ? (standbyEgress?.objects ?? []).map((o) => withPreferNode(o, targetNode)) : []),
          ...(standbySnap?.objects ?? []),
        ]
        const needsFence = next.some((o) => o.kind === "Pod")
        const { snapPodObj, companionServices, allCompanionSecrets, otherCompanionPods, secretPromises, chainedPodPs } = chainCompanionObjects(
          next,
          standbySnap?.podName,
          standbySnap?.name,
        )

        const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null
        const snapToken = standbySnap
          ? String(allCompanionSecrets.find((s) => s.metadata?.name === standbySnap.tokenSecret)?.stringData?.token ?? "")
          : randomBytes(32).toString("hex")
        const exitId = standbySnap?.exitId ?? `${claimedPod}-${boot}-exit`

        const sessionRegP =
          (standbyHasSharedSnap || standbyHasSharedNode) && claimedNode && claimedPodIp
            ? registerPodSessions({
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
          confirmedFullyShared ? k8s.patchAnnotations("pod", claimedPod, { [SHARED_PROXY_ANN]: "1" }).catch(() => undefined) : Promise.resolve(),
        ])
        if (bundleRes && !bundleRes.ok) throw bundleRes.error
        const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
        const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo,
          ...(sharedEgressRoutes ? { sharedEgressRoutes } : {}),
          useSharedNode: standbyHasSharedNode,
          useSharedSnap: standbyHasSharedSnap,
          legacyEgress: standbyEgress,
          ...(standbySnap ? { legacySnapshotName: standbySnap.name } : {}),
          serviceIps,
        })

        const claimPayloadObj = buildClaimPayload({
          diskMode: "ephemeral",
          diskGib: config.diskGiB,
          hosts,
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
          ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
          ...(bundleB64 ? { bundleB64 } : {}),
          env: standbyHasSharedNode ? effectiveEnv : spec.env,
          command: request.command,
        })
        const claimPayload = JSON.stringify(claimPayloadObj)

        const launchPath =
          claimedStandbyObj?.metadata?.labels?.[STANDBY_CFG] === runtimeCfgHash
            ? "/run/sbx-runtime/launch.sh"
            : "/run/sbx-standby-bin/launch.sh"

        let bootStream: BootStream | undefined
        let claimedReservedViaAgent = false
        if (claimedReserveToken && claimedAgentTarget && sharedProxyInfo?.agentMasterKey) {
          const client = sharedProxies.getAgentClient(sharedProxyInfo.agentMasterKey)
          const reserveAc = new AbortController()
          const reservedStream = createBootStream(() => reserveAc.abort())
          try {
            const res = await client.claimStream(
              claimedAgentTarget,
              { ...claimPayloadObj, reserveToken: claimedReserveToken },
              (line) => reservedStream.pushLine(line),
              reserveAc.signal,
            )
            if (res.status === 200) {
              claimedReservedViaAgent = true
              claimedReserveToken = undefined
              if (bundleB64) {
                bootStream = reservedStream
                void res.done.then(
                  () => reservedStream.finish({ ok: true }),
                  (err) => reservedStream.finish({ ok: false, error: shortMessage(err) }),
                )
              } else {
                await res.done
              }
              if (chainedPodPs.length) await Promise.all(chainedPodPs)
            } else {
              await client.abortClaim(claimedAgentTarget)
              claimedReserveToken = undefined
              throw fail(`standby pod ${claimedPod} lost atomic reservation on claim`)
            }
          } catch (cause) {
            if (cause instanceof AgentUnavailableError) {
              await client.abortClaim(claimedAgentTarget)
              claimedReserveToken = undefined
            } else {
              throw cause
            }
          }
        }
        if (!claimedReservedViaAgent) {
          if (bundleB64) {
            bootStream = attachWsClaimStream({
              podName: claimedPod,
              launchPath,
              claimPayload,
              maxRetries: 1,
              label: "claiming standby pod",
              runPodExec,
            })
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
        const isShared = confirmedFullyShared
        sharedProxies.podRuntimeMeta.set(claimedPod, {
          podName: claimedPod,
          boot,
          sandboxKey: pod,
          ...(claimedNode ? { nodeName: claimedNode } : {}),
          ...(claimedPodIp ? { podIp: claimedPodIp } : {}),
          ...(claimedPodUid ? { podUid: claimedPodUid } : {}),
          ...(claimedNonce ? { agentNonce: claimedNonce } : {}),
          image,
          arch,
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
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
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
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

        const holdNodeHasHeadroom = Boolean(claimedHoldNode && finalDecision?.preferredNodes.some((n) => n.nodeName === claimedHoldNode))
        const releaseHoldP =
          claimedHoldPod && !claimedHoldDeleted
            ? k8s
                .deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: !holdNodeHasHeadroom, timeoutMs: 30_000 })
                .then(() => {
                  claimedHoldDeleted = true
                })
            : null
        const [podRes] = await Promise.all([
          settled(holdNodeHasHeadroom || !releaseHoldP ? createPod(coldPod, true) : releaseHoldP.then(() => createPod(coldPod, true))),
          ...(holdNodeHasHeadroom && releaseHoldP ? [releaseHoldP] : []),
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
        cleanupRunningRef = {
          pod,
          boot,
          sandboxKey: pod,
          nodeName: scheduledNode,
          podIp,
          ...(podUid ? { podUid } : {}),
          agentNonce,
          sharedProxy: true,
          companions: [],
        }

        const snapToken = randomBytes(32).toString("hex")
        const exitId = `${pod}-${boot}-exit`

        const [coldDirectRestoreJson, registeredProxies, bundleRes] = await Promise.all([
          buildDirectRestoreForNode(scheduledNode),
          registerPodSessions({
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
        const { hosts, snapshotUrl, egressCaCrt, egressCaHash } = buildSharedHostsAndUrls({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo,
          ...(sharedEgressRoutes ? { sharedEgressRoutes } : {}),
          useSharedNode: useSharedNodeProxy,
          useSharedSnap: useSharedSnapshotProxy,
        })

        const claimPayloadObj = buildClaimPayload({
          diskMode,
          diskGib: config.diskGiB,
          hosts,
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
          ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
          ...(bundleB64 ? { bundleB64 } : {}),
          env: effectiveEnv,
          command: request.command,
        })

        // C14 fix: reuse already-resolved nodeProxy, else quick 2s check or any ready cluster gateway (no 60s stall).
        const nodeProxyOnNode =
          registeredProxies?.nodeProxy ??
          (await sharedProxies.lookupProxyForNode("node-proxy", scheduledNode, nodeProxyByNode, 2_000))
        const fallbackProxy = nodeProxyOnNode ?? sharedProxies.pickReadyNodeProxy(scheduledNode)
        const nodeInternalIp = nodeProxyOnNode
          ? (nodeProxyOnNode.nodeInternalIp ?? (await sharedProxies.resolveNodeInternalIp(scheduledNode)))
          : fallbackProxy?.nodeInternalIp
        const gatewayPodIp = nodeProxyOnNode?.podIp ?? fallbackProxy?.podIp
        const gatewayPodName = nodeProxyOnNode?.podName ?? fallbackProxy?.podName
        const gatewayNamespace =
          nodeProxyOnNode?.namespace ?? fallbackProxy?.namespace ?? sharedProxyInfo?.systemNamespace ?? undefined
        const target: AgentTarget = {
          clusterKey,
          podIp,
          podToken,
          ...(gatewayPodIp ? { gatewayPodIp } : {}),
          ...(nodeInternalIp ? { nodeInternalIp } : {}),
          ...(gatewayPodName ? { gatewayPodName } : {}),
          ...(gatewayNamespace ? { gatewayNamespace } : {}),
        }

        const claimAc = new AbortController()
        let bootStreamCtrl = createBootStream(() => claimAc.abort())
        const client = sharedProxies.getAgentClient(sharedProxyInfo.agentMasterKey)
        let claimedViaAgent = false
        const retryBackoffs = [50, 100, 150, 200, 300, 500]
        for (let attempt = 0; attempt < 12; attempt++) {
          try {
            const res = await client.claimStream(target, claimPayloadObj, (line) => bootStreamCtrl.pushLine(line), claimAc.signal)
            if (res.status === 200) {
              claimedViaAgent = true
              void res.done.then(
                () => bootStreamCtrl.finish({ ok: true }),
                (err) => bootStreamCtrl.finish({ ok: false, error: shortMessage(err) }),
              )
              break
            }
            throw fail(`cold sandbox ${pod} returned unexpected 409 on claim`)
          } catch (cause) {
            // C14 fix: retry only HTTP 502/503 (never 504, which is non-idempotent if agent already wrote sbx-claimed).
            if (cause instanceof AgentUnavailableError && /HTTP (502|503)\b/.test(cause.message) && attempt < 11) {
              await transport.sleep(retryBackoffs[Math.min(attempt, retryBackoffs.length - 1)]!)
              continue
            }
            if (cause instanceof AgentUnavailableError && (/\b504\b/.test(cause.message) || cause.cause === 504)) {
              throw fail(`cold sandbox ${pod} claim timed out (HTTP 504): ${shortMessage(cause)}`)
            }
            if (cause instanceof AgentUnavailableError) {
              break
            }
            throw cause
          }
        }

        if (!claimedViaAgent) {
          const claimPayloadStr = JSON.stringify(claimPayloadObj)
          if (bundleB64) {
            bootStreamCtrl = attachWsClaimStream({
              podName: pod,
              launchPath: "/run/sbx-runtime/launch.sh",
              claimPayload: claimPayloadStr,
              maxRetries: 5,
              label: "claiming cold pod",
              runPodExec,
            })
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
        sharedProxies.podRuntimeMeta.set(pod, {
          podName: pod,
          boot,
          sandboxKey: pod,
          nodeName: scheduledNode,
          podIp,
          ...(podUid ? { podUid } : {}),
          agentNonce,
          image,
          arch,
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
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
          ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
          sharedProxy: true,
          companions: [],
          // C3 fix: attach `bootStream` only when `bundleB64` was delivered so `engine.ts` does not skip bundle upload.
          ...(bundleB64 ? { bundleDelivered: true, bootStream: bootStreamCtrl } : {}),
        }
      }

      // Legacy cold-pod path (clusters without DaemonSets/agent-master, legacy PVCs, or custom sidecars).
      // Audit C16 fix: sign legacy cold-pod URLs with 900s TTL so they outlive Karpenter node scale-up during `waitRunning`.
      const legacyDirectRestoreJson = await buildDirectRestoreForNode(targetNode, 900)
      const snap = snapshotObjects(pod, boot, request.name, image, arch, bucket, lifetime, restore, {
        ...(blobCacheInfo ? { cacheUrlOverride: blobCacheInfo.url } : {}),
        ...(targetNode ? { preferNode: targetNode } : {}),
        ...(legacyDirectRestoreJson ? { directRestoreJson: legacyDirectRestoreJson } : {}),
      })
      const { rebuiltSidecars: legacySidecars, rebuiltEgress: legacyEgress } = await rebuildFallbackSidecarsAndEgress(false)
      const next = [
        ...legacySidecars.flat().map((o) => withPreferNode(o, targetNode)),
        ...(legacyEgress?.objects ?? []).map((o) => withPreferNode(o, targetNode)),
        ...snap.objects,
      ]
      // Exclude `<pod>-snapshot` from `companions` when `directRestoreJson` handles restore directly so `awaitSidecars` never blocks on it.
      const companions = next
        .filter((o) => o.kind === "Pod" && (!legacyDirectRestoreJson || o.metadata?.name !== snap.podName))
        .map((o) => String(o.metadata.name))

      const makeConfigMap = (hosts: ReadonlyArray<string>, snapshotUrl: string): KubeObject => ({
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: meta(`${pod}-cfg`, pod, "config"),
        // Nothing secret: this is mounted in the sandbox.
        data: {
          "launch.sh": launchSh,
          "layer.py": layerPy,
          "disk-mode": diskMode,
          ...(config.snapshotFormat !== "auto" ? { "snapshot-format": config.snapshotFormat } : {}),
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
        const holdNodeHasHeadroom = Boolean(claimedHoldNode && finalDecision?.preferredNodes.some((n) => n.nodeName === claimedHoldNode))
        const releaseHoldP =
          claimedHoldPod && !claimedHoldDeleted
            ? k8s
                .deleteOne("pod", claimedHoldPod, {
                  ignoreNotFound: true,
                  wait: !holdNodeHasHeadroom,
                  timeoutMs: 30_000,
                })
                .then(() => {
                  claimedHoldDeleted = true
                })
            : null
        const { companionServices, secretPromises, chainedPodPs } = chainCompanionObjects(next, snap.podName, snap.name)

        const [, createdServices] = await Promise.all([
          k8s.createOrApply(fence(pod)),
          Promise.all(companionServices.map((svc) => k8s.createOrApply(svc))),
          Promise.all([...secretPromises.values()]),
          ...(releaseHoldP ? [releaseHoldP] : []),
        ])
        const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl } = buildSharedHostsAndUrls({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo: null,
          useSharedNode: false,
          useSharedSnap: false,
          legacyEgress,
          legacySnapshotName: snap.name,
          serviceIps,
        })
        const configMapObj = makeConfigMap(hosts, snapshotUrl)

        // Wave 3: ConfigMap, sandbox pod, and awaiting companion pods already launched in Wave 2.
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
        const { hosts, snapshotUrl } = buildSharedHostsAndUrls({
          pod,
          sidecars: spec.sidecars,
          sharedProxyInfo: null,
          useSharedNode: false,
          useSharedSnap: false,
          legacyEgress,
          legacySnapshotName: snap.name,
          serviceIps,
        })
        await apply(`starting ${request.name}`, [makeConfigMap(hosts, snapshotUrl), sandboxPod])
      }

      const startedPod = await waitRunning(pod, `sandbox ${request.name}`, 300_000, initialPod)
      const scheduledNode = startedPod?.spec?.nodeName ? String(startedPod.spec.nodeName) : targetNode
      let reportedPod = startedPod ?? createdPodForSched
      if (first) {
        if (k8s) {
          reportedPod = await k8s.patchAnnotations("pod", pod, { [BOOTED]: boot })
        } else {
          await kube(`marking ${pod} as booted`, ["annotate", "pod", pod, `${BOOTED}=${boot}`, "--overwrite"])
        }
      }
      if (sched) {
        void sched
          .report(clusterKey, {
            podName: pod,
            ...(scheduledNode ? { nodeName: scheduledNode } : {}),
            image,
            ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
            ...(reportedPod ? { pod: reportedPod } : {}),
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
      return {
        pod,
        boot,
        image,
        arch,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        companions,
        ...(scheduledNode ? { nodeName: scheduledNode } : {}),
        ...(legacyDisk ? { legacyDisk } : {}),
      }
    } catch (cause) {
      releaseActiveStandbyLease()
      if (sched) await sched.report(clusterKey, { podName: pod, releaseLease: true }).catch(() => undefined)
      if (claimedHoldPod && !claimedHoldDeleted) {
        await k8s?.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: false }).catch(() => undefined)
      }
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
    let found: KubeObject | null = null
    if (sched?.waitForPod && (await sched.isSnapshotFresh(clusterKey))) {
      found = await sched.waitForPod(clusterKey, parsed.pod, () => true, 0).catch(() => null)
    }
    const pending = pendingClaimPatches.get(parsed.pod)
    if (pending && !pending.cancelled && pending.boot === parsed.boot) {
      if (found && (found.metadata?.deletionTimestamp || (found.status?.phase && found.status.phase !== "Running"))) {
        return null
      }
      const meta = sharedProxies.podRuntimeMeta.get(parsed.pod)
      if (meta && meta.boot === parsed.boot) {
        return {
          pod: parsed.pod,
          sandboxKey: meta.sandboxKey,
          boot: parsed.boot,
          ...(meta.nodeName ? { nodeName: meta.nodeName } : {}),
          ...(meta.podIp ? { podIp: meta.podIp } : {}),
          ...(meta.podUid ? { podUid: meta.podUid } : {}),
          ...(meta.agentNonce ? { agentNonce: meta.agentNonce } : {}),
          ...(meta.image ? { image: meta.image } : {}),
          ...(meta.arch ? { arch: meta.arch } : {}),
          ...(meta.baseSnapshotKey ? { baseSnapshotKey: meta.baseSnapshotKey } : {}),
          ...(meta.sharedProxy ? { sharedProxy: true } : {}),
          companions: [],
        }
      }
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
    const baseSnapshotKey =
      typeof found.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === "string" && found.metadata.annotations[BASE_SNAPSHOT_ANN]
        ? String(found.metadata.annotations[BASE_SNAPSHOT_ANN])
        : undefined
    const sharedProxy = found.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
    const sandboxKey = String(found.metadata?.labels?.[SANDBOX] ?? parsed.pod)
    if (podIp || agentNonce || sharedProxy || image || arch || baseSnapshotKey) {
      sharedProxies.podRuntimeMeta.set(parsed.pod, {
        podName: parsed.pod,
        boot: parsed.boot,
        sandboxKey,
        ...(nodeName ? { nodeName } : {}),
        ...(podIp ? { podIp } : {}),
        ...(podUid ? { podUid } : {}),
        ...(agentNonce ? { agentNonce } : {}),
        ...(image ? { image } : {}),
        ...(arch ? { arch } : {}),
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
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
      ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
      ...(sharedProxy ? { sharedProxy: true } : {}),
      companions: [],
    }
  }

  const alive = async ({ pod, boot }: Running) => {
    const pending = pendingClaimPatches.get(pod)
    if (pending && !pending.cancelled && pending.boot === boot) {
      const sched = schedulerClient()
      const cached = sched?.getPod?.(clusterKey, pod)
      if (!cached || (!cached.metadata?.deletionTimestamp && cached.status?.phase === "Running")) return true
    }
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
    const viaAgent = await sharedProxies.tryAgentExec(pod, cmdVec, false, { timeoutMs: 600_000 }, running)
    const saved =
      viaAgent ??
      (await runPodExec(pod, "sandbox", cmdVec, { timeoutMs: 600_000, maxRetries: 2 }))
    if (saved.code !== 0) throw fail(`snapshotting ${pod}: ${lastLine(saved.stderr || saved.stdout) || `exit ${saved.code}`}`)
    const effectiveNodeName = nodeName ?? sharedProxies.podRuntimeMeta.get(pod)?.nodeName
    const sched = schedulerClient()
    if (effectiveNodeName && sched) {
      let blobs = parseCommittedBlobsFromOutput(saved.stdout, saved.stderr)
      if (!blobs.length) {
        const manifest = await aws
          .snapshotBucket()
          .then((b) => aws.readSnapshotManifest(b, snapId))
          .catch(() => null)
        if (manifest) blobs = restoreBlobKeys(manifest)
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
   * Uses op-bound signed `POST /warm/<key>` HMAC requests with `{ url, pin }` via direct HTTP (in-VPC),
   * `k8s.proxyPod(..., 8081, "POST", ...)` fallback, and `k8s.portForward(podName, 8081)` fallback,
   * reporting warmed keys to the locality scheduler.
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
    const sysNs = k8s ? await detectSystemNamespace().catch(() => undefined) : undefined
    let targets: Array<ProxyPodInfo & { readonly nodeName?: string }> = []
    if (sched?.listBlobCacheNodes) {
      targets = await sched.listBlobCacheNodes(clusterKey, config.app).catch(() => [])
    }
    if (!targets.length && k8s) {
      const selector = `sbxctl.dev/app=${config.app},${ROLE}=blob-cache`
      const sysListed = sysNs
        ? await k8s
            .list("pod", { labelSelector: selector, namespace: sysNs })
            .then((r) => r.items)
            .catch(() => [])
        : []
      const listed = sysListed.length
        ? sysListed
        : await k8s
            .list("pod", { labelSelector: selector })
            .then((r) => r.items)
            .catch(() => [])
      const { blobCacheByNode } = collectProxyPodsByNode(listed.map(projectPod), new Map(), config.app)
      sharedProxies.updateCachedProxyMaps({}, {}, blobCacheByNode)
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
    const warmOp: "WARM" | "WARM:pin" = pin ? "WARM:pin" : "WARM"
    const signedBlobs = await Promise.all(
      uniqueKeys.map(async (key) => {
        const s3Url = await aws.presignS3Get!(bucket, key, 300).catch(() => null)
        if (!s3Url) return null
        const signed = signBlobCacheUrl({ url: "http://blob-cache:8081", key: blobCacheInfo.key }, warmOp, key, 300, s3Url)
        const parsed = new URL(signed)
        const pathAndQuery = `${parsed.pathname}${parsed.search}`
        const body = JSON.stringify({ url: s3Url, pin })
        return { key, pathAndQuery, body }
      }),
    )

    const httpPostStatus = async (url: string, body: string, timeoutMs: number): Promise<number> => {
      if (transport.fetch) {
        const res = await transport.fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
          timeoutMs,
        })
        return res.status
      }
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        signal: AbortSignal.timeout(timeoutMs),
      })
      return res.status
    }

    const pfTunnels = new Map<string, Promise<{ readonly localPort: number; readonly close?: () => void } | null>>()
    const openPortForward = (podName: string, podNs?: string) => {
      if (!k8s?.portForward) return Promise.resolve(null)
      const pfKey = `${podNs ?? ""}/${podName}`
      let p = pfTunnels.get(pfKey)
      if (!p) {
        p = k8s
          .portForward(podName, 8081, { ...(podNs ? { namespace: podNs } : {}), timeoutMs: 10_000 })
          .then((res) => {
            if (res.fallbackToKubectl || res.localPort === undefined) {
              res.close?.()
              return null
            }
            return { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
          })
          .catch(() => null)
        pfTunnels.set(pfKey, p)
      }
      return p
    }

    let warmed = 0
    let failed = 0
    const sendTargetBlobs = async (target: ProxyPodInfo & { readonly nodeName?: string }) => {
      // Memoize per-node reachability across keys in this batch to avoid repeating timeouts on external clients.
      const targetNs = target.namespace ?? sysNs
      let directUnreachable = false
      let usePortForwardOnly = false
      const sendWarm = async (pathAndQuery: string, body: string): Promise<boolean> => {
        if (!directUnreachable && target.podIp && transport.fetch) {
          try {
            const status = await httpPostStatus(`http://${target.podIp}:8081${pathAndQuery}`, body, 500)
            if (status >= 200 && status < 300) return true
            if (status === 401 || status === 403) sharedProxies.invalidateSharedProxyInfo()
            if (!k8s) return false
            if (status >= 400 && status < 500 && status !== 404) return false
          } catch {
            directUnreachable = true
          }
        }
        if (k8s && target.podName) {
          if (!usePortForwardOnly) {
            try {
              const proxied = await k8s.proxyPod(target.podName, 8081, "POST", pathAndQuery, {
                ...(targetNs ? { namespace: targetNs } : {}),
                headers: { "Content-Type": "application/json" },
                body,
                timeoutMs: k8s.portForward ? 1_500 : 15_000,
              })
              if (proxied.status >= 200 && proxied.status < 300) return true
              if (proxied.status === 401 || proxied.status === 403) sharedProxies.invalidateSharedProxyInfo()
              if (!(k8s.portForward && (proxied.status === 500 || proxied.status === 502 || proxied.status === 503 || proxied.status === 504))) {
                return false
              }
              usePortForwardOnly = true
            } catch {
              if (!k8s.portForward) return false
              usePortForwardOnly = true
            }
          }
          const tunnel = await openPortForward(target.podName, targetNs)
          if (!tunnel) return false
          try {
            const status = await httpPostStatus(`http://127.0.0.1:${tunnel.localPort}${pathAndQuery}`, body, 15_000)
            if (status === 401 || status === 403) sharedProxies.invalidateSharedProxyInfo()
            return status >= 200 && status < 300
          } catch {
            return false
          }
        }
        return false
      }

      const succeededKeys: string[] = []
      await Promise.all(
        signedBlobs.map(async (entry) => {
          if (!entry) {
            failed++
            return
          }
          const ok = await sendWarm(entry.pathAndQuery, entry.body)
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
    }

    try {
      await Promise.all(targets.map(sendTargetBlobs))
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
    const settleExited = async (observedPod?: KubeObject): Promise<ExitSnapshot> => {
      const sandboxKey = observedPod?.metadata?.labels?.[SANDBOX] as string | undefined
      const stopTarget = sandboxKey || parsed.pod
      const nodeName =
        typeof observedPod?.spec?.nodeName === "string" && observedPod.spec.nodeName ? observedPod.spec.nodeName : undefined
      const sharedProxy = observedPod?.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
      const stopOpts: { readonly running?: Running } =
        sharedProxy && nodeName
          ? {
              running: {
                pod: parsed.pod,
                boot: parsed.boot,
                sandboxKey: stopTarget,
                nodeName,
                sharedProxy: true,
                companions: [],
              },
            }
          : {}
      const exit = await aws.readExitRecord(bucket, parsed.pod, parsed.boot)
      if (exit?.snapshot) {
        await stop(stopTarget, stopOpts)
        return { snapshot: exit.snapshot }
      }
      // Legacy PVC-backed sandboxes from before S3 snapshotting keep their disk on exit.
      const legacyDisk = diskOf(stopTarget)
      const claim = await get("pvc", legacyDisk)
      if (claim?.metadata?.annotations?.[BOOTED]) {
        await stop(stopTarget, stopOpts)
        return { snapshot: diskSnapshotId(legacyDisk) }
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
          const check = (found: KubeObject | null) => {
            if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
            if (found) observedPod = found
            const phase = found?.status?.phase as string | undefined
            if (phase) lastPhase = phase
            if (!found || phase === "Succeeded" || phase === "Failed") return true
            return undefined
          }
          if (ev.type === "INITIAL") return check(ev.items[0] ?? null)
          if (ev.type === "DELETED") {
            if (ev.object) observedPod = ev.object
            return true
          }
          return check(ev.object)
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
    if (parsed.kind === "s3") {
      await aws.deleteS3Snapshot(await aws.snapshotBucket(), parsed.id)
    } else {
      await removeDisk(parsed.disk)
    }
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

    const piece = async (
      label: string,
      key: string,
      args: readonly [string, string],
      namespaced: boolean,
      fallbackNs?: string,
    ): Promise<Finding> => {
      if (k8s) {
        try {
          const hit = await k8s.get(args[0], args[1])
          if (hit) return { level: "ok", label }
          if (fallbackNs && (await k8s.get(args[0], args[1], fallbackNs).catch(() => null))) {
            return { level: "ok", label }
          }
          return { level: "fix", label, fix: setup(key) }
        } catch {
          return { level: "fix", label, fix: setup(key) }
        }
      }
      if ((await kubectl(["get", ...args, "-o", "name"], { namespaced })).code === 0) return { level: "ok", label }
      if (fallbackNs && (await kubectl(["get", args[0], "-n", fallbackNs, args[1], "-o", "name"], { namespaced: false })).code === 0) {
        return { level: "ok", label }
      }
      return { level: "fix", label, fix: setup(key) }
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
    const sysNsObj = await get("namespace", systemNs).catch(() => null)
    const hasSysNs = Boolean(sysNsObj && sysNsObj.metadata?.name === systemNs)
    const sysNsOpt = hasSysNs ? systemNs : undefined

    const blobCache = async (): Promise<Finding> => {
      const hit =
        (await get("service", `${config.prefix}-blob-cache`)) ??
        (sysNsOpt ? await get("service", `${config.prefix}-blob-cache`, sysNsOpt).catch(() => null) : null)
      return hit
        ? { level: "ok", label: `node blob cache ${config.prefix}-blob-cache` }
        : { level: "info", label: `node blob cache ${config.prefix}-blob-cache: not installed (optional; snapshots still use S3 directly; infra/nitro adds it)` }
    }
    const sharedProxiesFinding = async (): Promise<Finding> => {
      const ctrlNs = sysNsOpt
      const [snapSvc, edgeSvc, egressSvc] = await Promise.all([
        get("service", `${config.prefix}-snapshot`, ctrlNs).catch(() => null),
        get("service", `${config.prefix}-edge`, ctrlNs).catch(() => null),
        get("service", `${config.prefix}-egress`, ctrlNs).catch(() => null),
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
      let saNs = ns
      let sa = await get("serviceaccount", config.snapshotServiceAccount)
      if (!sa && sysNsOpt) {
        sa = await get("serviceaccount", config.snapshotServiceAccount, sysNsOpt).catch(() => null)
        if (sa) saNs = sysNsOpt
      }
      if (!sa) {
        return [{ level: "fix", label: `service account ${config.snapshotServiceAccount}`, fix: setup("snapshot_service_account") }]
      }
      const out: Finding[] = [{ level: "ok", label: `service account ${config.snapshotServiceAccount}` }]
      const irsa = sa.metadata?.annotations?.["eks.amazonaws.com/role-arn"] as string | undefined
      const podId = await aws.hasPodIdentity(config.cluster, saNs, config.snapshotServiceAccount)
      if (podId === "ok") {
        out.push({ level: "ok", label: `pod identity for ${config.snapshotServiceAccount}` })
      } else if (irsa) {
        out.push({ level: "ok", label: `IAM role for ${config.snapshotServiceAccount} (${irsa})` })
      } else if (podId === "missing") {
        out.push({
          level: "fix",
          label: `pod identity for ${config.snapshotServiceAccount}`,
          fix: `no EKS Pod Identity association binds ${saNs}/${config.snapshotServiceAccount} to an S3 IAM role (infra/nitro in sbxctl's repository makes it)`,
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
      piece(`service account ${config.sidecarServiceAccount}`, "sidecar_service_account", ["serviceaccount", config.sidecarServiceAccount], true, sysNsOpt),
      nodes(),
      repository(),
      enforced(),
      builder(),
      snapshotBucketFinding(),
      blobCache(),
      sharedProxiesFinding(),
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

  const { validateRestoreSnapshot, rollbackInPlace } = createRollbackHandlers({
    config,
    aws,
    k8s,
    transport,
    clusterKey,
    schedulerClient,
    sharedProxies,
    get,
    loadBlobCacheInfo,
    signBlobCacheUrl,
    buildDirectRestoreJson,
    restoreBlobKeys,
  })

  const flushPendingPatches = async (timeoutMs = 5_000): Promise<void> => {
    const inFlight = [...pendingClaimPatches.values()].map((p) => p.promise)
    if (!inFlight.length) return
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      await Promise.race([
        Promise.allSettled(inFlight),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs)
          timer.unref?.()
        }),
      ])
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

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
    closeForwards,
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
    buildDirectRestoreJson,
    standbyPodSpec,
    loadSharedProxyInfo: sharedProxies.loadSharedProxyInfo,
    invalidateSharedProxyInfo: sharedProxies.invalidateSharedProxyInfo,
    admitEdgePerson: sharedProxies.admitEdgePerson,
    openDirectTunnel: sharedProxies.openDirectTunnel,
    handleProxyRestart: sharedProxies.handleProxyRestart,
    prewarmSnapshotBlobs,
    flushPendingPatches,
    dispose: () => {
      sharedProxies.dispose()
      closeForwards()
    },
  }
}

export type Cluster = ReturnType<typeof createCluster>
