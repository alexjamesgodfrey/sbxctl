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
import { served, servedAdmin } from "../../core/served.ts"
import { me } from "../../core/shared.ts"
import { generateEphemeralCa, type AwsServices, type CaPair } from "./aws.ts"
import egressPy from "./guest/egress.py" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import layerPy from "./guest/layer.py" with { type: "text" }
import snapshotPy from "./guest/snapshot.py" with { type: "text" }
import type { ImageBuilder } from "./images.ts"
import { createK8sClient, KubeStatusError, type WatchEvent } from "./k8s.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  buildRequiredNodeAffinity,
  filterExistingPods,
  filterHoldPods,
  filterStandbyPods,
  getInProcessNitroScheduler,
  isHoldLabelMatch,
  isReadyHoldMatch,
  isReadyStandbyMatch,
  isStandbyLabelMatch,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  type PlanCreateRequest,
  type ScheduleDecision,
  type ScheduleRequest,
} from "./scheduler.ts"
import {
  defaultNitroTransport,
  diskOf,
  diskSnapshotId,
  instanceId,
  labelOf,
  OWNER,
  parseInstanceId,
  parsePrebuiltId,
  parseSnapshotId,
  prebuiltImageId,
  RESERVATION_KEY,
  s3SnapshotId,
  shortMessage,
  type NitroConfig,
  type NitroTransport,
  type SnapshotManifest,
} from "./types.ts"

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
  /** The pods next to it, when this process started them: they may still be coming up. */
  readonly companions: ReadonlyArray<string>
  /** Set only when waking a legacy `nitro:disk:<pvc>` sandbox so `destroy` removes that PVC. */
  readonly legacyDisk?: string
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
const EGRESS_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-trixie"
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
  const fetchClusterSnapshot = async (): Promise<{
    readonly nodes: ReadonlyArray<KubeObject> | null
    readonly pods: ReadonlyArray<KubeObject> | null
    readonly fetchedAtMs: number
    readonly podsResourceVersion?: string
  }> => {
    const fetchedAtMs = Date.now()
    if (k8s) {
      const [nodes, podsRes] = await Promise.all([
        k8s
          .list("node")
          .then((r) => r.items)
          .catch(() => null),
        k8s.list("pod").catch(() => null),
      ])
      return {
        nodes,
        pods: podsRes ? podsRes.items : null,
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
  const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
  const standbyConfigMapName = `${config.prefix}-standby-cfg-${standbyCfgHash}`
  const BLOB_CACHE_TTL_MS = 300_000
  const blobCacheDiskPath = () =>
    join(awsStateDir(), `blob-cache-${createHash("sha256").update(`${config.region}\0${config.cluster}\0${ns}`).digest("hex").slice(0, 12)}.json`)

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

  const loadBlobCacheInfo = async (): Promise<{ readonly url: string; readonly key: string } | null> => {
    if (!k8s) return null
    if (isDefaultExec) {
      const cached = readDiskCache<{ readonly url?: string; readonly key?: string; readonly cachedAt?: number }>(blobCacheDiskPath())
      if (cached?.url && cached?.key && typeof cached.cachedAt === "number" && Date.now() - cached.cachedAt < BLOB_CACHE_TTL_MS) {
        return { url: cached.url, key: cached.key }
      }
    }
    const [svc, sec] = await Promise.all([
      k8s.get("service", `${config.prefix}-blob-cache`).catch(() => null),
      k8s.get("secret", `${config.prefix}-blob-cache-auth`).catch(() => null),
    ])
    const ip = String(svc?.spec?.clusterIP ?? "")
    const rawTokenB64 = sec?.data?.token ? String(sec.data.token) : ""
    const rawTokenPlain = sec?.stringData?.token ? String(sec.stringData.token) : ""
    const key = (rawTokenB64 ? Buffer.from(rawTokenB64, "base64").toString("utf8") : rawTokenPlain).trim()
    if (!ip || ip === "None" || !key) return null
    const info = { url: `http://${ip}:8081`, key }
    if (isDefaultExec) writeDiskCache(blobCacheDiskPath(), { ...info, cachedAt: Date.now() })
    return info
  }

  const ensureStandbyConfigMap = async (): Promise<string> => {
    const cm: KubeObject = {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: {
        name: standbyConfigMapName,
        namespace: ns,
        labels: { "sbxctl.dev/app": config.app, [ROLE]: "standby-cfg" },
      },
      data: { "launch.sh": launchSh, "layer.py": layerPy },
    }
    await apply("creating standby runtime ConfigMap", [cm])
    return standbyConfigMapName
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
    readonly requiredNodes?: ReadonlyArray<string>
  }): KubeObject => {
    const imgHash = createHash("sha256").update(opts.image).digest("hex").slice(0, 16)
    const resources = { cpu: String(opts.cpu), memory: `${opts.memoryMiB}Mi` }
    const initContainers = (opts.initImages ?? []).map((img, idx) => ({
      name: `warm-${idx + 1}`,
      image: img,
      command: ["true"],
      resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
    }))
    return {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: `warm-${opts.reservationId}-${opts.slotIndex}`,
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
          [STANDBY_CFG]: standbyCfgHash,
        },
        annotations: { ...POD_ANNOTATIONS, [STANDBY_EXPIRES]: opts.expires },
      },
      spec: podSpec(opts.arch, Math.max(opts.ttlSeconds, 24 * 3600 + opts.ttlSeconds + 600), {
        terminationGracePeriodSeconds: 300,
        ...(opts.requiredNodes?.length ? { affinity: buildRequiredNodeAffinity(opts.requiredNodes) } : {}),
        ...(initContainers.length ? { initContainers } : {}),
        containers: [
          {
            name: "sandbox",
            image: opts.image,
            command: ["bash", "/run/sbx-standby-bin/launch.sh", "--standby", String(opts.ttlSeconds), String(config.diskGiB)],
            securityContext: { privileged: true },
            resources: { requests: resources, limits: resources },
            volumeMounts: [
              { name: "disk", mountPath: "/sbx-disk-backing" },
              { name: "standby-bin", mountPath: "/run/sbx-standby-bin", readOnly: true },
            ],
          },
        ],
        volumes: [
          { name: "disk", emptyDir: { sizeLimit: `${config.diskGiB}Gi` } },
          { name: "standby-bin", configMap: { name: standbyConfigMapName, defaultMode: 0o755 } },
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
    forwardAliases.clear()
    for (const key of [...activeForwards.keys()]) closeForwards(key)
  }

  /** A port-forward to a pod on loopback: direct in-process K8s WS portforward first, falling back to `kubectl port-forward`. */
  const forward = async (pod: string, port: number, alias?: string): Promise<number> => {
    if (k8s?.portForward) {
      const wsForward = await k8s.portForward(pod, port)
      if (!wsForward.fallbackToKubectl && wsForward.localPort !== undefined) {
        if (wsForward.close) trackForwardClose(pod, wsForward.close, alias)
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
    const sched = getInProcessNitroScheduler()
    if (k8s) {
      try {
        const applied = await Promise.all(objects.map((o) => k8s.createOrApply(o)))
        const appliedPods = applied.filter((o) => String(o.kind ?? "").toLowerCase() === "pod")
        if (sched && appliedPods.length) {
          for (const p of appliedPods) sched.upsertPod(clusterKey, p)
        }
        return ""
      } catch (cause) {
        if (cause instanceof KubeStatusError) throw fail(`${what}: ${cause.message}`)
        throw cause
      }
    }
    const out = await kube(what, ["apply", "-f", "-"], { input: JSON.stringify({ apiVersion: "v1", kind: "List", items: objects }) })
    if (sched && objects.some((o) => String(o.kind ?? "").toLowerCase() === "pod")) {
      sched.invalidate(clusterKey)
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
  const execIn = (podName: string, container: string, command: string, options: ExecOptions = {}): Promise<ExecResult> =>
    runPodExec(podName, container, [...(container === "sandbox" ? IN_SANDBOX : []), "bash", "-c", command], {
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout } : {}),
      timeoutMs: (options.timeoutSeconds ?? 120) * 1000,
    })

  /** Fast direct exec path skipping preflight GET and retries; returns null when falling back to full check/kubectl. */
  const directExec = async (id: string, command: string, options: ExecOptions = {}): Promise<ExecResult | null> => {
    if (!k8s?.exec) return null
    const parsed = parseInstanceId(id)
    if (!parsed) return null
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
      timeoutMs: (options.timeoutSeconds ?? 120) * 1000,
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
   * Trusted sbxctl-authored companion pods (edge, egress, snapshot): zero user code, behind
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
  const egressObjects = async (pod: string, request: CreateRequest, arch: string, lifetimeSeconds: number, preCa?: CaPair) => {
    const name = `${pod}-egress`
    const [routes, ca] = await Promise.all([
      aws.resolveEgressRoutes(request.spec.egress),
      Promise.resolve(preCa ?? generateEphemeralCa(`${pod} egress`)),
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
  ): Promise<string> => {
    if (!restore) return ""
    const isDelta = restore.kind === "delta" && Boolean(restore.base)
    const basePart = isDelta
      ? restore.base!
      : { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
    const deltaPart = isDelta
      ? { id: restore.id, dataKey: restore.dataKey, compression: restore.compression, sizeBytes: restore.sizeBytes }
      : undefined
    const dockerPart = restore.dockerKey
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
      return {
        compression: part.compression,
        sizeBytes: part.sizeBytes,
        ...(cacheUrl ? { cacheUrl } : {}),
        ...(s3Url ? { s3Url } : {}),
        ...(cacheWarmUrl ? { cacheWarmUrl } : {}),
      }
    }

    const [base, delta, docker] = await Promise.all([
      signPart(basePart),
      deltaPart ? signPart(deltaPart) : Promise.resolve(undefined),
      dockerPart ? signPart(dockerPart) : Promise.resolve(undefined),
    ])
    if (!base.cacheUrl && !base.s3Url) return ""
    return JSON.stringify({ base, ...(delta ? { delta } : {}), ...(docker ? { docker } : {}) })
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
    const restoreJson = restoreBase
      ? JSON.stringify({
          base: { compression: restoreBase.compression },
          ...(restoreDelta ? { delta: { compression: restoreDelta.compression } } : {}),
          ...(restoreDocker ? { docker: { compression: restoreDocker.compression } } : {}),
        })
      : ""
    const restoreMetaJson = JSON.stringify({
      has_base: Boolean(restoreBase),
      base_bytes: restoreBase?.sizeBytes ?? 0,
      has_docker: Boolean(restoreDocker),
      docker_digest: restoreDocker?.digest ?? "",
    })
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
        timeoutMs,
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
  const stop = async (pod: string, opts: { readonly wait?: boolean } = {}) => {
    const sched = getInProcessNitroScheduler()
    if (sched) sched.report(clusterKey, { podName: pod, releaseLease: true })
    try {
      if (k8s) {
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
      closeForwards(pod)
      if (sched) sched.invalidate(clusterKey, pod)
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
    const sched = getInProcessNitroScheduler()
    if (sched) for (const name of names) sched.removePod(clusterKey, name)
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
    const sched = getInProcessNitroScheduler()
    if (sched) sched.invalidate(clusterKey)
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
    const sched = getInProcessNitroScheduler()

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

    const [there, bucket, directRestoreJson, sidecars, egress] = await (async () => {
      const bucketP = aws.snapshotBucket()
      const uniqueSecrets = [
        ...new Set([
          ...spec.sidecars.flatMap((s) => s.secrets ?? []),
          ...spec.egress.map((r) => r.secret).filter((s): s is string => Boolean(s)),
        ]),
      ]
      const secretFetchesP = Promise.all(uniqueSecrets.map((s) => settled(aws.readSecret(s))))
      const caPromise = spec.egress.length ? settled(Promise.resolve().then(() => generateEphemeralCa(`${pod} egress`))) : null
      const parsedSnap = !first ? parseSnapshotId(request.image.snapshot) : null
      const parsedPrebuilt = first && request.image.spec.prebuilt ? parsePrebuiltId(request.image.spec.prebuilt) : null
      const snapManifestP = !first && parsedSnap?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedSnap.id))) : null
      const prebuiltManifestP = first && parsedPrebuilt?.kind === "s3" ? settled(bucketP.then((b) => aws.readSnapshotManifest(b, parsedPrebuilt.id))) : null
      const mainFindP =
        first && !request.image.spec.prebuilt && images.find ? settled(images.find(request.image.spec, `linux/${defaultArch}`)) : null
      const sidecarFindP = images.find ? Promise.all(spec.sidecars.map((s) => settled(images.find!(s.image, `linux/${defaultArch}`)))) : null
      const blobCacheP = k8s && (snapManifestP || prebuiltManifestP) ? settled(loadBlobCacheInfo()) : null

      // Wave 1 deduplication: use in-process informer / scheduler cache when warm (0 K8s calls),
      // otherwise perform a SINGLE cluster snapshot (1 LIST node + 1 LIST pod) serving existingPods,
      // standbyPods, holdPods, and locality ranking.
      type ClusterFetch = {
        readonly fromCache: boolean
        readonly nodes: ReadonlyArray<KubeObject> | null
        readonly pods: ReadonlyArray<KubeObject> | null
        readonly fetchedAtMs?: number
        readonly podsResourceVersion?: string
      }
      const clusterStateP = settled<ClusterFetch>(
        (async () => {
          if (sched && k8s) {
            const synced = await sched.ensureInformer(clusterKey, k8s)
            if (synced) return { fromCache: true, nodes: null, pods: null }
          } else if (sched && sched.isSnapshotFresh(clusterKey)) {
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
          const pre = sched.planCreate(
            clusterKey,
            { podName: pod, app: config.app, arch: defaultArch, cpu: request.cpu, memoryMiB: request.memoryMiB, image: "" },
            { reserveLease: false },
          )
          if (!pre.stale) assertNotInUse(pre.existingPods)
        }
      }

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

      const secretResults = await secretFetchesP
      for (const res of secretResults) if (!res.ok) throw res.error
      let preCa: CaPair | undefined
      if (caPromise) {
        const caRes = await caPromise
        if (!caRes.ok) throw caRes.error
        preCa = caRes.value
      }

      let sidecarImages: string[]
      if (sidecarFindP && arch === defaultArch) {
        const foundSidecars = await sidecarFindP
        sidecarImages = await Promise.all(
          spec.sidecars.map(async (side, i) => {
            const res = foundSidecars[i]!
            if (!res.ok) throw res.error
            return res.value ?? images.ensure(side.image, `linux/${arch}`, announce)
          }),
        )
      } else {
        sidecarImages = await Promise.all(spec.sidecars.map((side) => images.ensure(side.image, `linux/${arch}`, announce)))
      }

      const blobCacheRes = blobCacheP ? await blobCacheP : null
      const blobCacheInfo = blobCacheRes?.ok ? blobCacheRes.value : null

      const lifetime = request.timeoutSeconds > 0 ? request.timeoutSeconds + 600 : 0
      const [builtDirectJson, builtSidecars, builtEgress] = await Promise.all([
        buildDirectRestoreJson(resolvedBucket, restore, blobCacheInfo),
        Promise.all(spec.sidecars.map((side, i) => sidecarObjects(pod, side, sidecarImages[i]!, arch, lifetime))),
        spec.egress.length ? egressObjects(pod, request, arch, lifetime, preCa) : Promise.resolve(null),
      ])

      const wantedImgHash = createHash("sha256").update(image).digest("hex").slice(0, 16)
      const newestFirst = (items: ReadonlyArray<KubeObject>) =>
        [...items].sort((a, b) => Date.parse(String(b.metadata?.creationTimestamp ?? "")) - Date.parse(String(a.metadata?.creationTimestamp ?? "")))

      const baseSnapshotKey = restore ? (restore.base?.dataKey ?? restore.dataKey) : undefined
      const reportedBlobs = baseSnapshotKey ? [baseSnapshotKey] : []

      const reserveOwner = reserveKey && served() && !servedAdmin() ? labelOf(me()) : undefined
      const planReq: PlanCreateRequest = {
        podName: pod,
        app: config.app,
        arch,
        cpu: request.cpu,
        memoryMiB: request.memoryMiB,
        image,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(reserveKey ? { reserveKey } : {}),
        ...(reserveOwner ? { reserveOwner } : {}),
        ...(config.reservePriorityClass ? { reservePriorityClass: config.reservePriorityClass } : {}),
        ephemeralDisk: Boolean(k8s && config.disk === "ephemeral"),
        legacyDisk: Boolean(legacyDisk),
        standbyFilter: {
          imageHash: wantedImgHash,
          diskGiB: config.diskGiB,
          standbyCfgHash,
          timeoutSeconds: request.timeoutSeconds,
        },
      }

      let existingPods: KubeObject[] = earlyExisting ?? []
      let standbyPods: KubeObject[] = []
      let holdPods: KubeObject[] = []
      let decision: ScheduleDecision | null = null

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
        let plan = sched.planCreate(clusterKey, planReq, {
          ...(snapshotArg ? { snapshot: snapshotArg } : {}),
        })
        if (plan.stale) {
          const fresh = await fetchClusterSnapshot()
          clusterFetch = { fromCache: false, ...fresh }
          if (fresh.pods !== null) {
            plan = sched.planCreate(clusterKey, planReq, {
              snapshot: {
                nodes: fresh.nodes ?? [],
                pods: fresh.pods,
                fetchedAtMs: fresh.fetchedAtMs,
                ...(fresh.podsResourceVersion ? { podsResourceVersion: fresh.podsResourceVersion } : {}),
              },
            })
          }
        }
        if (!plan.stale) {
          existingPods = [...plan.existingPods]
          standbyPods = !legacyDisk ? [...plan.standbyPods] : []
          holdPods = [...plan.holdPods]
          decision = plan
          try {
            assertNotInUse(existingPods)
          } catch (err) {
            if (plan.leasedStandby) {
              sched.releaseStandbyLease(clusterKey, plan.leasedStandby, pod)
            }
            sched.report(clusterKey, { podName: pod, releaseLease: true })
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
        app: config.app,
        arch,
        cpuMilli: Math.round(request.cpu * 1000),
        memoryMiB: request.memoryMiB,
        image,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(reserveKey ? { reserveKey } : {}),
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
          ...(ranked[0]?.evictStandbyPods?.length ? { evictStandbyPods: ranked[0].evictStandbyPods } : {}),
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
        },
        resolvedBucket,
        builtDirectJson,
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
    } = there
    const boot = randomBytes(4).toString("hex")
    let activeStandbyLease: string | undefined = decision?.leasedStandby
    const releaseActiveStandbyLease = (candName?: string) => {
      const target = candName ?? activeStandbyLease
      if (!target || !sched) return
      if (target === activeStandbyLease) activeStandbyLease = undefined
      sched.releaseStandbyLease(clusterKey, target, pod)
    }
    const activeEvictLeases = new Set<string>(decision?.evictStandbyPods ?? [])
    const releaseEvictLease = (candName: string) => {
      if (!activeEvictLeases.delete(candName) || !sched) return
      sched.releaseStandbyLease(clusterKey, candName, pod)
    }
    const releaseAllEvictLeases = () => {
      if (!activeEvictLeases.size) return
      const victims = [...activeEvictLeases]
      activeEvictLeases.clear()
      if (!sched) return
      for (const candName of victims) {
        sched.releaseStandbyLease(clusterKey, candName, pod)
      }
    }
    let claimedHoldPod: string | null = null
    let claimedHoldDeleted = false
    try {
      let claimedPod: string | null = null
      let claimedNode: string | undefined
      let claimedStandbyObj: KubeObject | undefined
      let claimedHoldNode: string | undefined

      // Remove stopped/abandoned pods (including prior standby-claimed `warm-*` pods) and wait out
      // any Terminating pods before standby claim or Wave B creates companions on the same sandbox key.
      if (existingPods.length > 0) {
        const terminating = existingPods.filter((p) => Boolean(p.metadata?.deletionTimestamp))
        const nonTerminating = existingPods.filter((p) => !p.metadata?.deletionTimestamp)
        if (terminating.length > 0 && k8s) {
          for (const p of terminating) {
            const name = String(p.metadata?.name ?? pod)
            if (!(await waitPodDeleted(name, p))) throw new NameInUse({ name: request.name })
          }
        }
        if (nonTerminating.length > 0 || (terminating.length > 0 && !k8s)) {
          await stop(pod, { wait: true })
          for (const p of nonTerminating) {
            const name = String(p.metadata?.name ?? "")
            if (k8s && name && p.metadata?.labels?.[SANDBOX] !== pod) {
              await k8s.deleteOne("pod", name, { ignoreNotFound: true, wait: true, timeoutMs: 180_000 })
            }
          }
        }
      }

      const sortByOrder = (items: ReadonlyArray<KubeObject>, order: ReadonlyMap<string, number>) => {
        const baseSorted = newestFirst(items)
        if (!order.size) return baseSorted
        return baseSorted.sort(
          (a, b) => (order.get(String(a.metadata?.name ?? "")) ?? 1e9) - (order.get(String(b.metadata?.name ?? "")) ?? 1e9),
        )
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
            if (candName === activeStandbyLease) activeStandbyLease = undefined
            else releaseActiveStandbyLease()
            releaseAllEvictLeases()
            claimedPod = candName
            claimedNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
            claimedStandbyObj = patched
            if (sched) sched.upsertPod(clusterKey, patched)
            return true
          } catch (cause) {
            if (candName === activeStandbyLease) releaseActiveStandbyLease(candName)
            if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) {
              if (cause.status === 404 && sched) sched.removePod(clusterKey, candName)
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
              if (sched) sched.removePod(clusterKey, candName)
              return true
            } catch (cause) {
              if (cause instanceof KubeStatusError && (cause.status === 404 || cause.status === 409 || cause.status === 422)) {
                if (cause.status === 404 && sched) sched.removePod(clusterKey, candName)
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
              if (sched) sched.removePod(clusterKey, candName)
              return true
            }
            if (/NotFound|not found/i.test(del.stderr)) continue
            throw fail(`claiming reserved slot ${candName}: ${lastLine(del.stderr) || `kubectl exit ${del.code}`}`)
          }
        }
        return false
      }

      if (!(await tryClaimStandby(standbyPods)) && reserveKey && !(await tryClaimHold(holdPods))) {
        const hasPendingMatching = (pods: ReadonlyArray<KubeObject>) => {
          const nowMs = Date.now()
          return pods.some((p) => {
            if (p.metadata?.deletionTimestamp || p.status?.phase !== "Pending") return false
            return isStandbyLabelMatch(p, planReq, nowMs) || isHoldLabelMatch(p, planReq, nowMs)
          })
        }
        const keySelector = `sbxctl.dev/app=${config.app},${RESERVATION_KEY}=${reserveKey}${planReq.reserveOwner ? `,${OWNER}=${planReq.reserveOwner}` : ""}`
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
                    tracked.set(String(ev.object.metadata?.name), ev.object)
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
            for (const p of latest) sched.upsertPod(clusterKey, p)
          }
          if (!((await tryClaimStandby(latest)) || (await tryClaimHold(latest))) && hasPendingMatching(latest)) {
            await waitForPendingKeyedSlot()
          }
          if (!claimedPod && !claimedHoldPod) {
            latest = await listPods(keySelector)
            const liveSlots = latest.filter((p) => {
              if (p.metadata?.deletionTimestamp) return false
              if (planReq.reserveOwner && p.metadata?.labels?.[OWNER] !== planReq.reserveOwner) return false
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
      if (claimedPod || claimedHoldPod) releaseAllEvictLeases()
      if (!claimedPod && !claimedHoldPod && !reserveKey && (scheduleReq.standbyCandidates?.length ?? 0) > 0 && sched) {
        releaseAllEvictLeases()
        const { standbyCandidates: _omitStandby, ...coldScheduleReq } = scheduleReq
        const refreshed = sched.schedule(clusterKey, coldScheduleReq, { reserveLease: true })
        if (refreshed.stale) {
          const freshData = await listClusterNodesAndPods()
          if (freshData) finalDecision = sched.schedule(clusterKey, coldScheduleReq, { snapshot: freshData, reserveLease: true })
        } else {
          finalDecision = refreshed
        }
        for (const candName of finalDecision?.evictStandbyPods ?? []) activeEvictLeases.add(candName)
      }

      const preferredNodes = finalDecision?.preferredNodes ?? []
      const topNode = finalDecision?.topNode
      const targetNode = claimedNode ?? claimedHoldNode ?? topNode
      const snap = snapshotObjects(pod, boot, request.name, image, arch, bucket, lifetime, restore, {
        ...(blobCacheInfo ? { cacheUrlOverride: blobCacheInfo.url } : {}),
        ...(claimedPod
          ? { exitPod: claimedPod, snapshotPodName: `${pod}-sn-${boot}` }
          : {}),
        ...(targetNode ? { preferNode: targetNode } : {}),
        ...(directRestoreJson ? { directRestoreJson } : {}),
      })
      const next = [...sidecars.flat().map((o) => withPreferNode(o, targetNode)), ...(egress?.objects ?? []).map((o) => withPreferNode(o, targetNode)), ...snap.objects]
      const companions = next.filter((o) => o.kind === "Pod").map((o) => String(o.metadata.name))

      const buildHostsAndSnapUrl = (serviceIps: ReadonlyMap<string, string>) => {
        const address = (name: string) => {
          const ip = serviceIps.get(name)
          if (!ip || ip === "None") throw fail(`service ${name} has no address`)
          return ip
        }
        const hosts: string[] = []
        for (const side of spec.sidecars) hosts.push(`${address(`${pod}-${k8sName(side.name)}`)} ${side.name} # sbx-nitro`)
        if (egress?.domains.length) hosts.push(`${address(egress.name)} ${egress.domains.join(" ")} # sbx-nitro`)
        return { hosts, snapshotUrl: `http://${address(snap.name)}:8080` }
      }

      if (k8s && claimedPod) {
        const createPod = async (podObj: KubeObject): Promise<KubeObject> => {
          const targetName = String(podObj.metadata?.name ?? "")
          try {
            return await k8s.createOrApply(podObj)
          } catch (cause) {
            if (cause instanceof KubeStatusError && cause.status === 409) {
              const existing = await k8s.get("pod", targetName)
              if (existing?.metadata?.deletionTimestamp && (await waitPodDeleted(targetName, existing))) {
                return await k8s.createOrApply(podObj)
              }
            }
            throw cause
          }
        }

        const snapPodObj = next.find((o) => o.kind === "Pod" && o.metadata?.name === snap.podName)
        const companionServices = next.filter((o) => o.kind === "Service")
        const allCompanionSecrets = next.filter((o) => o.kind === "Secret")
        const otherCompanionPods = next.filter((o) => o.kind === "Pod" && o !== snapPodObj)

        // Wave B: Fence + companion Services + companion Secrets, chaining EVERY companion Pod
        // (snapshot, sidecars, egress) immediately off its own Secret creation.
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
        ])
        const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl } = buildHostsAndSnapUrl(serviceIps)
        const tokenSecretObj = allCompanionSecrets.find((s) => s.metadata?.name === snap.tokenSecret)
        const snapToken = String(tokenSecretObj?.stringData?.token ?? "")

        const claimPayload = JSON.stringify({
          diskMode: "ephemeral",
          diskGib: config.diskGiB,
          hosts: hosts.length ? `${hosts.join("\n")}\n` : "",
          egressCaCrt: egress?.certificate ?? "",
          egressCaHash: egress?.caHash ?? "",
          snapshotUrl,
          exitId: snap.exitId,
          restoreCompression: restore?.compression ?? "",
          restoreJson: snap.restoreJson,
          restoreMetaJson: snap.restoreMetaJson,
          timeoutSeconds: request.timeoutSeconds,
          token: snapToken,
          directRestoreJson,
          env: spec.env,
          command: request.command,
        })

        const [claimRes] = await Promise.all([
          runPodExec(claimedPod, "sandbox", ["bash", "/run/sbx-standby-bin/launch.sh", "--claim"], {
            stdin: claimPayload,
            timeoutMs: 30_000,
            maxRetries: 1,
          }),
          ...chainedPodPs,
        ])
        if (claimRes.code !== 0) {
          throw fail(`claiming standby pod ${claimedPod}: ${lastLine(claimRes.stderr || claimRes.stdout) || `exit ${claimRes.code}`}`)
        }
        if (sched && claimedNode) {
          sched.report(clusterKey, {
            podName: pod,
            nodeName: claimedNode,
            image,
            ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
            ...(claimedStandbyObj ? { pod: claimedStandbyObj } : {}),
          })
        }
        const otherCompanions = otherCompanionPods.map((o) => String(o.metadata.name))
        return {
          pod: claimedPod,
          sandboxKey: pod,
          boot,
          ...(claimedNode ? { nodeName: claimedNode } : {}),
          companions: otherCompanions,
        }
      }

      // Cold-pod path: any colliding `existingPods` were cleaned up before standby/Wave B above.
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
          "egress-ca.crt": egress?.certificate ?? "",
          "egress-ca.hash": egress?.caHash ?? "",
          "snapshot-url": snapshotUrl,
          "exit-id": snap.exitId,
          "restore-compression": restore?.compression ?? "",
          "restore.json": snap.restoreJson,
          "restore-meta.json": snap.restoreMetaJson,
        },
      })

      const localityAffinity = buildLocalityNodeAffinity(preferredNodes)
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

      // Control-plane preemption of unclaimed, unkeyed warm standby pods when no node fits without evicting.
      const evictVictims =
        !claimedPod &&
        !claimedHoldPod &&
        !reserveKey &&
        k8s &&
        targetNode &&
        finalDecision?.topNode === targetNode &&
        (finalDecision.evictStandbyPods?.length ?? 0) > 0
          ? finalDecision.evictStandbyPods!
          : []
      if (evictVictims.length > 0 && k8s) {
        const patchRolePath = `/metadata/labels/${ROLE.replaceAll("/", "~1")}`
        await Promise.all(
          evictVictims.map(async (candName) => {
            try {
              await k8s.patchJson("pod", candName, [
                { op: "test", path: patchRolePath, value: "standby" },
                { op: "replace", path: patchRolePath, value: "evicted" },
              ])
            } catch (cause) {
              // 404/409/422 means the standby pod was concurrently claimed or deleted: never delete it.
              if (cause instanceof KubeStatusError && cause.status === 404 && sched) {
                sched.removePod(clusterKey, candName)
              }
              releaseEvictLease(candName)
              return
            }
            try {
              await k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: true, timeoutMs: 15_000 })
              activeEvictLeases.delete(candName)
              if (sched) sched.removePod(clusterKey, candName)
            } catch {
              void k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined)
              releaseEvictLease(candName)
            }
          }),
        )
      }

      let initialPod: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string } | undefined
      let createdPodForSched: KubeObject | undefined
      if (k8s) {
        const createPod = async (podObj: KubeObject, throwNameInUse = false): Promise<KubeObject> => {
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

        const snapPodObj = next.find((o) => o.kind === "Pod" && o.metadata?.name === snap.podName)
        const companionServices = next.filter((o) => o.kind === "Service")
        const allCompanionSecrets = next.filter((o) => o.kind === "Secret")
        const otherCompanionPods = next.filter((o) => o.kind === "Pod" && o !== snapPodObj)

        // Wave 2: Fence + companion Services + companion Secrets (+ hold DELETE) in parallel,
        // chaining EVERY companion Pod (snapshot, sidecars, egress) immediately off its own Secret creation.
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
        const { hosts, snapshotUrl } = buildHostsAndSnapUrl(serviceIps)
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
        if (sched) sched.upsertPod(clusterKey, createdPod)
        if (createdPod.metadata?.resourceVersion) {
          initialPod = { items: [createdPod], resourceVersion: String(createdPod.metadata.resourceVersion) }
        }
      } else {
        await apply(`starting what runs next to ${request.name}`, [fence(pod), ...next])
        const services = JSON.parse(await kube("looking at its services", ["get", "service", "-l", `${SANDBOX}=${pod}`, "-o", "json"])) as { items?: ReadonlyArray<KubeObject> }
        const serviceIps = new Map((services.items ?? []).map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
        const { hosts, snapshotUrl } = buildHostsAndSnapUrl(serviceIps)
        await apply(`starting ${request.name}`, [makeConfigMap(hosts, snapshotUrl), sandboxPod])
      }

      const startedPod = await waitRunning(pod, `sandbox ${request.name}`, 300_000, initialPod)
      const scheduledNode = startedPod?.spec?.nodeName ? String(startedPod.spec.nodeName) : targetNode
      let reportedPod = startedPod ?? createdPodForSched
      if (first) {
        if (k8s) {
          try {
            reportedPod = await k8s.patchAnnotations("pod", pod, { [BOOTED]: boot })
          } catch (cause) {
            throw fail(`marking ${pod} as booted: ${cause instanceof Error ? cause.message : String(cause)}`)
          }
        } else {
          await kube(`marking ${pod} as booted`, ["annotate", "pod", pod, `${BOOTED}=${boot}`, "--overwrite"])
        }
      }
      if (sched) {
        sched.report(clusterKey, {
          podName: pod,
          ...(scheduledNode ? { nodeName: scheduledNode } : {}),
          image,
          ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
          ...(reportedPod ? { pod: reportedPod } : {}),
        })
      }
      return { pod, boot, companions, ...(scheduledNode ? { nodeName: scheduledNode } : {}), ...(legacyDisk ? { legacyDisk } : {}) }
    } catch (cause) {
      releaseActiveStandbyLease()
      releaseAllEvictLeases()
      if (sched) sched.report(clusterKey, { podName: pod, releaseLease: true })
      if (claimedHoldPod && !claimedHoldDeleted) {
        await k8s?.deleteOne("pod", claimedHoldPod, { ignoreNotFound: true, wait: false }).catch(() => undefined)
      }
      if (cause instanceof NameInUse) throw cause
      await stop(pod).catch(() => undefined)
      if (cause instanceof KubeStatusError) throw fail(`starting ${request.name}: ${cause.message}`)
      throw cause
    }
  }

  const find = async (id: string): Promise<Running | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const found = await get("pod", parsed.pod)
    const nodeName = typeof found?.spec?.nodeName === "string" && found.spec.nodeName ? found.spec.nodeName : undefined
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === parsed.boot
      ? { pod: parsed.pod, sandboxKey: String(found.metadata?.labels?.[SANDBOX] ?? parsed.pod), boot: parsed.boot, ...(nodeName ? { nodeName } : {}), companions: [] }
      : null
  }

  const alive = async ({ pod, boot }: Running) => {
    const found = await get("pod", pod)
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === boot
  }

  /** Archive `/sbx-disk/upper` and `/sbx-disk/docker` into S3 via `<pod>-snapshot`, optionally stopping services in the same exec. */
  const runSnapshotCommand = async ({ pod, boot, nodeName }: Running, stopFirst: boolean) => {
    const snapId = `${pod}-${boot}-${randomBytes(4).toString("hex")}`
    const saved = await runPodExec(
      pod,
      "sandbox",
      ["bash", "/run/sbx-nitro/launch.sh", ...(stopFirst ? ["--stop-first"] : []), "--snapshot", snapId],
      { timeoutMs: 600_000, maxRetries: 2 },
    )
    if (saved.code !== 0) throw fail(`snapshotting ${pod}: ${lastLine(saved.stderr || saved.stdout) || `exit ${saved.code}`}`)
    if (nodeName) {
      getInProcessNitroScheduler()?.report(clusterKey, { nodeName, blobs: [`snapshots/${snapId}.tar.zst`], releaseLease: false })
    }
    return s3SnapshotId(snapId)
  }
  const snapshot = (running: Running) => runSnapshotCommand(running, false)
  const stopAndSnapshot = (running: Running) => runSnapshotCommand(running, true)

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
          if (ev.type === "DELETED") {
            if (ev.object?.metadata?.labels?.[SANDBOX]) observedSandboxKey = String(ev.object.metadata.labels[SANDBOX])
            return true
          }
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
    listClusterNodesAndPods,
    listRunning,
    deletePodsByNames,
    deletePodsBySelector,
    watchPods,
    sidecarPod: (pod: string, sidecar: string) => `${pod}-${k8sName(sidecar)}`,
    resolveImage,
    ensureStandbyConfigMap,
    standbyPodSpec,
  }
}

export type Cluster = ReturnType<typeof createCluster>
