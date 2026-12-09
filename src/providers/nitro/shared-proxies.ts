/**
 * Shared DaemonSet proxy (`snapshot-proxy`, `node-proxy`) and in-pod `agent.py` integration
 * for `cluster.ts`: discovery/caching, HMAC session registration/cleanup/restart re-sync,
 * dynamic edge person admission, agent exec/tunnel routing, and restore session payload helpers.
 */
import { randomBytes } from "node:crypto"
import { rmSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { readDiskCache, writeDiskCache } from "../../core/aws-sigv4.ts"
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import { SbxError, type DirectTunnel } from "../../core/provider.ts"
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
import type { AwsServices } from "./aws.ts"
import type { K8sClient } from "./k8s.ts"
import {
  collectProxyPodsByNode,
  projectNode,
  projectPod,
  type NitroSchedulerClient,
  type ProxyPodInfo,
  type ProxyRestartEvent,
} from "./scheduler.ts"
import { AGENT_NONCE_ANN, type NitroConfig, type NitroTransport, type SnapshotManifest } from "./types.ts"

type KubeObject = Record<string, any>

const SHARED_PROXY_TTL_MS = 300_000
const ROLE = "sbxctl.dev/role"
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

const fail = (message: string) => new SbxError({ message })

export const randomPlaceholderAkid = () =>
  `AKIASBX${Array.from(randomBytes(13), (b) => BASE32_ALPHABET[b & 31]!).join("")}`

export const proxySessionId = (podName: string, boot: string) => `${podName}-${boot}`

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

export interface ActiveProxySession {
  readonly sessionId: string
  readonly podName: string
  readonly podUid: string
  readonly sandboxKey: string
  readonly nodeName: string
  readonly expiresAtMs: number
  readonly payload: Record<string, unknown>
}

export interface PodRuntimeMeta {
  readonly podName: string
  readonly boot: string
  readonly sandboxKey: string
  readonly nodeName?: string
  readonly podIp?: string
  readonly podUid?: string
  readonly agentNonce?: string
  readonly sharedProxy?: boolean
  readonly hasCustomSidecars?: boolean
}

export const readSecretToken = (sec: KubeObject | null): string | null => {
  const rawB64 = sec?.data?.token ? String(sec.data.token) : ""
  const rawPlain = sec?.stringData?.token ? String(sec.stringData.token) : ""
  const val = (rawB64 ? Buffer.from(rawB64, "base64").toString("utf8") : rawPlain).trim()
  return val || null
}

export const readSvcIp = (svc: KubeObject | null): string | null => {
  const ip = String(svc?.spec?.clusterIP ?? "").trim()
  return ip && ip !== "None" ? ip : null
}

export const buildRestoreParts = (restore?: SnapshotManifest) => {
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
    base_bytes: restoreBase?.sizeBytes ?? 0,
    has_docker: Boolean(restoreDocker),
    docker_digest: restoreDocker?.digest ?? "",
  })
  return { restoreBase, restoreDelta, restoreDocker, restoreJson, restoreMetaJson }
}

export const buildSnapshotSessionPayload = (opts: {
  readonly sessionId: string
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
  readonly boot: string
  readonly sandboxName: string
  readonly image: string
  readonly arch: string
  readonly bucket: string
  readonly region: string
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
    region: opts.region,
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

export const buildNodeProxySessionPayload = async (opts: {
  readonly sessionId: string
  readonly podName: string
  readonly podUid: string
  readonly podIp: string
  readonly sandboxName: string
  readonly region: string
  readonly lifetimeSeconds: number
  readonly edgeSidecar?: SidecarSpec
  readonly placeholderAkid?: string
  readonly egressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
  readonly readSecret: (name: string) => Promise<Readonly<Record<string, string>>>
  readonly prefetchedSecrets?: ReadonlyMap<string, Readonly<Record<string, string>>>
}): Promise<Record<string, unknown>> => {
  let edge: Record<string, unknown> | undefined
  if (opts.edgeSidecar) {
    const secretNames = opts.edgeSidecar.secrets ?? []
    const secretEntries = await Promise.all(
      secretNames.map(async (s) => {
        const hit = opts.prefetchedSecrets?.get(s)
        return [s, hit ?? (await opts.readSecret(s))] as const
      }),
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
    const awsRegion = opts.edgeSidecar.env?.AWS_REGION || merged.AWS_REGION || opts.region
    const denyRaw = opts.edgeSidecar.env?.SBX_AWS_DENY ?? merged.SBX_AWS_DENY ?? ""
    const deny = denyRaw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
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
        ...(deny.length ? { deny } : {}),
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

export interface SharedProxyManagerDeps {
  readonly config: NitroConfig
  readonly ns: string
  readonly clusterKey: string
  readonly isDefaultExec: boolean
  readonly aws: AwsServices
  readonly k8s: K8sClient | null
  readonly transport: NitroTransport
  readonly schedulerClient: () => NitroSchedulerClient | null
  readonly getInProcessScheduler: () => unknown
  readonly sharedProxyDiskPath: () => string
  readonly blobCacheDiskPath: () => string
  readonly onInvalidateBlobCache?: () => void
}

export const createSharedProxyManager = (deps: SharedProxyManagerDeps) => {
  const { config, ns, clusterKey, isDefaultExec, aws, k8s, transport } = deps

  let sharedProxyMem: { readonly info: SharedProxyInfo; readonly cachedAt: number } | null = null
  let sharedProxyInFlight: Promise<SharedProxyInfo | null> | null = null
  let cachedSharedProxyClient: { readonly key: string; readonly client: SharedProxyClient } | null = null
  let cachedAgentClient: { readonly key: string; readonly client: AgentClient } | null = null

  const activeSnapshotSessions = new Map<string, ActiveProxySession>()
  const activeNodeSessions = new Map<string, ActiveProxySession>()
  const podRuntimeMeta = new Map<string, PodRuntimeMeta>()
  let lastNodeProxyByNode: Record<string, ProxyPodInfo> = {}
  let lastSnapshotProxyByNode: Record<string, ProxyPodInfo> = {}
  const lastNodeInternalIpByNode: Record<string, string> = {}

  let hookedSchedulerKey: unknown = null
  let unsubProxyRestart: (() => void) | null = null
  let unsubPodRemoved: (() => void) | null = null

  const invalidateSharedProxyInfo = () => {
    sharedProxyMem = null
    cachedSharedProxyClient?.client.close()
    cachedSharedProxyClient = null
    cachedAgentClient?.client.close()
    cachedAgentClient = null
    deps.onInvalidateBlobCache?.()
    if (isDefaultExec) {
      for (const path of [deps.sharedProxyDiskPath(), deps.blobCacheDiskPath()]) {
        try {
          rmSync(path, { force: true })
        } catch {
          // ignore
        }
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
        const cached = readDiskCache<SharedProxyInfo & { readonly cachedAt?: number }>(deps.sharedProxyDiskPath())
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
      if (isDefaultExec) writeDiskCache(deps.sharedProxyDiskPath(), { ...info, cachedAt: now })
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
  }

  const pickReadyNodeProxy = (preferredNode?: string): ProxyPodInfo | undefined => {
    const live = deps.schedulerClient()?.getProxyPods?.(clusterKey, config.app)?.nodeProxyByNode
    const map = live && Object.keys(live).length ? live : lastNodeProxyByNode
    if (preferredNode && map[preferredNode]?.podIp) return map[preferredNode]
    const entries = Object.values(map)
    return entries.find((p) => p.ready && p.podIp) ?? entries.find((p) => p.podIp) ?? entries[0]
  }

  const pickReadySnapshotProxy = (preferredNode?: string): ProxyPodInfo | undefined => {
    const live = deps.schedulerClient()?.getProxyPods?.(clusterKey, config.app)?.snapshotProxyByNode
    const map = live && Object.keys(live).length ? live : lastSnapshotProxyByNode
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

  const resolveNodeInternalIp = async (nodeName: string): Promise<string | undefined> => {
    const cached = deps.schedulerClient()?.getNodeInternalIp?.(clusterKey, nodeName) ?? lastNodeInternalIpByNode[nodeName]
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
      const live = deps.schedulerClient()?.getProxyPods?.(clusterKey, config.app)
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
      const fromInformer = checkLocal()
      if (fromInformer?.podIp) return enrichNodeIp(fromInformer)
      await transport.sleep(Math.min(1000, 200 + attempt * 50))
    }
    return null
  }

  /** S1 fix: only replay unexpired sessions belonging to verified live pods on that node, using remaining TTL. */
  const handleProxyRestart = async (ev: ProxyRestartEvent) => {
    if (ev.clusterKey !== clusterKey) return
    const sched = deps.schedulerClient()
    const now = Date.now()
    const snapshotFresh = sched ? await sched.isSnapshotFresh(clusterKey).catch(() => false) : false

    const collectLive = (map: Map<string, ActiveProxySession>): Record<string, unknown>[] => {
      const matching: Record<string, unknown>[] = []
      for (const [sid, s] of [...map.entries()]) {
        if (s.expiresAtMs <= now) {
          map.delete(sid)
          continue
        }
        if (sched?.getPod) {
          const live = sched.getPod(clusterKey, s.podName)
          const dead =
            (snapshotFresh && !live) ||
            (live !== undefined &&
              (Boolean(live.metadata?.deletionTimestamp) ||
                live.status?.phase === "Succeeded" ||
                live.status?.phase === "Failed" ||
                Boolean(s.podUid && live.uid && live.uid !== s.podUid) ||
                Boolean(live.podIP && s.payload.podIp && live.podIP !== s.payload.podIp)))
          if (dead) {
            map.delete(sid)
            podRuntimeMeta.delete(s.podName)
            continue
          }
        }
        if (s.nodeName !== ev.nodeName) continue
        const remainingTtl = Math.max(1, Math.floor((s.expiresAtMs - now) / 1000))
        matching.push({ ...s.payload, ttlSeconds: remainingTtl })
      }
      return matching
    }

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
      const matching = collectLive(activeNodeSessions)
      if (!matching.length) return
      const target: SharedProxyTarget = { podName: ev.podName, podIp: ev.podIp, port: 8445 }
      await withProxyAuthRetry((_info, client) => client.bulkSessions(target, matching)).catch(() => undefined)
    } else if (ev.role === "snapshot-proxy") {
      lastSnapshotProxyByNode[ev.nodeName] = {
        podName: ev.podName,
        podIp: ev.podIp,
        podUid: ev.podUid,
        ...(lastNodeInternalIpByNode[ev.nodeName] ? { nodeInternalIp: lastNodeInternalIpByNode[ev.nodeName] } : {}),
        ready: true,
      }
      cachedSharedProxyClient?.client.invalidatePortForward()
      const matching = collectLive(activeSnapshotSessions)
      if (!matching.length) return
      const target: SharedProxyTarget = { podName: ev.podName, podIp: ev.podIp, port: 8081 }
      await withProxyAuthRetry((_info, client) => client.bulkSessions(target, matching)).catch(() => undefined)
    }
  }

  const evictDeadPodSessions = (podName: string) => {
    podRuntimeMeta.delete(podName)
    for (const [sid, s] of [...activeSnapshotSessions.entries()]) {
      if (s.podName === podName) activeSnapshotSessions.delete(sid)
    }
    for (const [sid, s] of [...activeNodeSessions.entries()]) {
      if (s.podName === podName) activeNodeSessions.delete(sid)
    }
  }

  const ensureProxyRestartHook = (sched: NitroSchedulerClient | null) => {
    const key = deps.getInProcessScheduler() ?? sched
    if (!sched?.onProxyRestart || !key || hookedSchedulerKey === key) return
    unsubProxyRestart?.()
    unsubPodRemoved?.()
    hookedSchedulerKey = key
    unsubProxyRestart = sched.onProxyRestart((ev) => {
      void handleProxyRestart(ev)
    })
    unsubPodRemoved =
      sched.onPodRemoved?.((ev) => {
        if (ev.clusterKey === clusterKey) evictDeadPodSessions(ev.podName)
      }) ?? null
  }

  const registerSharedSessionsForPod = async (opts: {
    readonly podName: string
    readonly podUid: string
    readonly podIp: string
    readonly nodeName: string
    readonly boot: string
    readonly sandboxKey: string
    readonly sandboxName: string
    readonly image: string
    readonly arch: string
    readonly bucket: string
    readonly snapToken: string
    readonly exitId: string
    readonly lifetimeSeconds: number
    readonly restore?: SnapshotManifest
    readonly registerSnapshot: boolean
    readonly registerNode: boolean
    readonly edgeSidecar?: SidecarSpec
    readonly placeholderAkid?: string
    readonly egressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
    readonly nodeProxyByNode?: Record<string, ProxyPodInfo>
    readonly snapshotProxyByNode?: Record<string, ProxyPodInfo>
    readonly prefetchedSecrets?: ReadonlyMap<string, Readonly<Record<string, string>>>
  }) => {
    const sid = proxySessionId(opts.podName, opts.boot)
    const [snapProxy, nodeProxy] = await Promise.all([
      opts.registerSnapshot ? lookupProxyForNode("snapshot-proxy", opts.nodeName, opts.snapshotProxyByNode) : Promise.resolve(null),
      opts.registerNode && (opts.edgeSidecar || opts.egressRoutes)
        ? lookupProxyForNode("node-proxy", opts.nodeName, opts.nodeProxyByNode)
        : Promise.resolve(null),
    ])
    if (opts.registerSnapshot && !snapProxy) {
      throw fail(`shared snapshot-proxy pod not found on node ${opts.nodeName}`)
    }
    if (opts.registerNode && (opts.edgeSidecar || opts.egressRoutes) && !nodeProxy) {
      throw fail(`shared node-proxy pod not found on node ${opts.nodeName}`)
    }

    const snapPayload = opts.registerSnapshot
      ? buildSnapshotSessionPayload({
          sessionId: sid,
          podName: opts.podName,
          podUid: opts.podUid,
          podIp: opts.podIp,
          boot: opts.boot,
          sandboxName: opts.sandboxName,
          image: opts.image,
          arch: opts.arch,
          bucket: opts.bucket,
          region: config.region,
          token: opts.snapToken,
          exitId: opts.exitId,
          lifetimeSeconds: opts.lifetimeSeconds,
          ...(opts.restore ? { restore: opts.restore } : {}),
        })
      : null
    const nodePayload =
      opts.registerNode && (opts.edgeSidecar || opts.egressRoutes)
        ? await buildNodeProxySessionPayload({
            sessionId: sid,
            podName: opts.podName,
            podUid: opts.podUid,
            podIp: opts.podIp,
            sandboxName: opts.sandboxName,
            region: config.region,
            lifetimeSeconds: opts.lifetimeSeconds,
            ...(opts.edgeSidecar ? { edgeSidecar: opts.edgeSidecar } : {}),
            ...(opts.placeholderAkid ? { placeholderAkid: opts.placeholderAkid } : {}),
            ...(opts.egressRoutes ? { egressRoutes: opts.egressRoutes } : {}),
            readSecret: aws.readSecret,
            ...(opts.prefetchedSecrets ? { prefetchedSecrets: opts.prefetchedSecrets } : {}),
          })
        : null

    let snapRegistered = false
    let nodeRegistered = false
    const regBackoffs = [100, 200, 300, 500, 1000]
    for (let attempt = 0; ; attempt++) {
      try {
        await withProxyAuthRetry(async (_info, client) => {
          const tasks: Array<Promise<unknown>> = []
          if (snapProxy && snapPayload && !snapRegistered) {
            const target: SharedProxyTarget = { podName: snapProxy.podName, ...(snapProxy.podIp ? { podIp: snapProxy.podIp } : {}), port: 8081 }
            tasks.push(
              client.putSession(target, sid, snapPayload).then(() => {
                snapRegistered = true
                activeSnapshotSessions.set(sid, {
                  sessionId: sid,
                  podName: opts.podName,
                  podUid: opts.podUid,
                  sandboxKey: opts.sandboxKey,
                  nodeName: opts.nodeName,
                  expiresAtMs: Date.now() + Number(snapPayload.ttlSeconds) * 1000,
                  payload: snapPayload,
                })
              }),
            )
          }
          if (nodeProxy && nodePayload && !nodeRegistered) {
            const target: SharedProxyTarget = { podName: nodeProxy.podName, ...(nodeProxy.podIp ? { podIp: nodeProxy.podIp } : {}), port: 8445 }
            tasks.push(
              client.putSession(target, sid, nodePayload).then(() => {
                nodeRegistered = true
                activeNodeSessions.set(sid, {
                  sessionId: sid,
                  podName: opts.podName,
                  podUid: opts.podUid,
                  sandboxKey: opts.sandboxKey,
                  nodeName: opts.nodeName,
                  expiresAtMs: Date.now() + Number(nodePayload.ttlSeconds) * 1000,
                  payload: nodePayload,
                })
              }),
            )
          }
          await Promise.all(tasks)
        })
        break
      } catch (cause) {
        const transient =
          cause instanceof SharedProxyError &&
          (cause.status === 0 || cause.status === 502 || cause.status === 503 || cause.status === 504)
        if (!transient || attempt >= regBackoffs.length) {
          // Clean up any half-registered session (C9.2 partial failure safety).
          if (snapRegistered && !nodeRegistered && snapProxy) {
            activeSnapshotSessions.delete(sid)
            const target: SharedProxyTarget = { podName: snapProxy.podName, ...(snapProxy.podIp ? { podIp: snapProxy.podIp } : {}), port: 8081 }
            await withProxyAuthRetry((_info, c) => c.deleteSession(target, sid)).catch(() => undefined)
          } else if (nodeRegistered && !snapRegistered && nodeProxy) {
            activeNodeSessions.delete(sid)
            const target: SharedProxyTarget = { podName: nodeProxy.podName, ...(nodeProxy.podIp ? { podIp: nodeProxy.podIp } : {}), port: 8445 }
            await withProxyAuthRetry((_info, c) => c.deleteSession(target, sid)).catch(() => undefined)
          }
          throw cause
        }
        await transport.sleep(regBackoffs[attempt]!)
      }
    }
    return { snapProxy, nodeProxy }
  }

  const warmTransportForNode = async (
    nodeName: string,
    opts: { readonly needSnapshot: boolean; readonly needNode: boolean; readonly snapshotProxyByNode?: Record<string, ProxyPodInfo>; readonly nodeProxyByNode?: Record<string, ProxyPodInfo> },
  ): Promise<void> => {
    const info = await loadSharedProxyInfo().catch(() => null)
    if (!info?.adminKey) return
    const client = getSharedProxyClient(info.adminKey)
    const tasks: Array<Promise<void>> = []
    if (opts.needSnapshot) {
      const sp = opts.snapshotProxyByNode?.[nodeName] ?? pickReadySnapshotProxy(nodeName)
      if (sp) tasks.push(client.warmTransport({ podName: sp.podName, ...(sp.podIp ? { podIp: sp.podIp } : {}), port: 8081 }))
    }
    if (opts.needNode) {
      const np = opts.nodeProxyByNode?.[nodeName] ?? pickReadyNodeProxy(nodeName)
      if (np) tasks.push(client.warmTransport({ podName: np.podName, ...(np.podIp ? { podIp: np.podIp } : {}), port: 8445 }))
    }
    await Promise.all(tasks)
  }

  /** S4 fix: wrap deletes in `withProxyAuthRetry` + retry transient errors, covering fresh CLI calls via `running`. */
  const cleanupProxySessionsFor = async (
    sandboxOrPod: string,
    running?: { readonly pod: string; readonly boot: string; readonly nodeName?: string; readonly sharedProxy?: boolean },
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

    const deleteWithRetry = async (role: "snapshot-proxy" | "node-proxy", port: number, nodeName: string, sid: string) => {
      const proxy = await lookupProxyForNode(role, nodeName, undefined, 0)
      if (!proxy) return
      const target: SharedProxyTarget = { podName: proxy.podName, ...(proxy.podIp ? { podIp: proxy.podIp } : {}), port }
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          await withProxyAuthRetry((_info, client) => client.deleteSession(target, sid))
          return
        } catch (cause) {
          const transient = cause instanceof SharedProxyError && (cause.status === 0 || cause.status === 502 || cause.status === 503 || cause.status === 504)
          if (!transient || attempt === 1) return
          await transport.sleep(100)
        }
      }
    }

    await Promise.all([
      ...snapToDelete.map((item) => deleteWithRetry("snapshot-proxy", 8081, item.nodeName, item.sessionId)),
      ...nodeToDelete.map((item) => deleteWithRetry("node-proxy", 8445, item.nodeName, item.sessionId)),
    ])
  }

  const resolveAgentTarget = async (
    podName: string,
    running?: { readonly pod: string; readonly nodeName?: string; readonly podIp?: string; readonly agentNonce?: string },
  ): Promise<{ readonly target: AgentTarget; readonly client: AgentClient } | null> => {
    const metaHit = podRuntimeMeta.get(podName)
    let podIp = running?.podIp ?? metaHit?.podIp
    let agentNonce = running?.agentNonce ?? metaHit?.agentNonce
    let nodeName = running?.nodeName ?? metaHit?.nodeName
    if (!podIp || !agentNonce) {
      const sched = deps.schedulerClient()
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
    const sched = deps.schedulerClient()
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

  const openDirectTunnel = async (
    running: { readonly pod: string; readonly nodeName?: string; readonly podIp?: string; readonly agentNonce?: string },
    port: number,
  ): Promise<DirectTunnel | null> => {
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

  /** C8/A6 fix: allowHalfOpen preserves TCP response draining; tracks active sockets/tunnels and exposes `close`. */
  const bridgeAgentTunnelLoopback = async (
    open: () => Promise<DirectTunnel>,
  ): Promise<{ readonly localPort: number; readonly close: () => void } | null> => {
    let preopened: DirectTunnel
    try {
      preopened = await open()
    } catch {
      return null
    }
    let first: DirectTunnel | null = preopened
    const activeSockets = new Set<Socket>()
    const activeTunnels = new Set<DirectTunnel>([preopened])

    const bridge = (socket: Socket, tunnel: DirectTunnel) => {
      activeTunnels.add(tunnel)
      const closeBoth = () => {
        activeTunnels.delete(tunnel)
        if (!socket.destroyed) socket.destroy()
        tunnel.close()
      }
      if (socket.destroyed) {
        closeBoth()
        return
      }
      socket.on("error", closeBoth)
      socket.on("close", () => {
        activeTunnels.delete(tunnel)
        tunnel.close()
      })
      tunnel.onData((chunk) => {
        if (!socket.destroyed) socket.write(chunk)
      })
      tunnel.onClose(() => {
        activeTunnels.delete(tunnel)
        if (!socket.destroyed) socket.end()
      })
      socket.on("data", (data: Buffer) => tunnel.send(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)))
    }

    const server = createServer({ allowHalfOpen: true }, (socket) => {
      activeSockets.add(socket)
      socket.once("close", () => void activeSockets.delete(socket))
      if (first) {
        const tunnel = first
        first = null
        bridge(socket, tunnel)
        return
      }
      socket.pause()
      void open()
        .then((tunnel) => {
          if (socket.destroyed) {
            tunnel.close()
            return
          }
          bridge(socket, tunnel)
          socket.resume()
        })
        .catch(() => {
          if (!socket.destroyed) socket.destroy()
        })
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
      const close = () => {
        try {
          server.close()
        } catch {
          // ignore
        }
        if (first) {
          try {
            first.close()
          } catch {
            // ignore
          }
          first = null
        }
        for (const t of [...activeTunnels]) {
          try {
            t.close()
          } catch {
            // ignore
          }
        }
        activeTunnels.clear()
        for (const sock of [...activeSockets]) {
          try {
            sock.destroy()
          } catch {
            // ignore
          }
        }
        activeSockets.clear()
      }
      return { localPort, close }
    } catch {
      preopened.close()
      server.close()
      return null
    }
  }

  /** A1 fix: track stdout+stderr emission and never retry or fall back to K8s WS after output or TimeoutError. */
  const tryAgentExec = async (
    podName: string,
    cmd: ReadonlyArray<string>,
    inSandbox: boolean,
    options: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void },
    running?: { readonly pod: string; readonly nodeName?: string; readonly podIp?: string; readonly agentNonce?: string },
  ): Promise<ExecResult | null> => {
    let emittedOutput = false
    let capturedStdout = ""
    let capturedStderr = ""
    const onStdout = (chunk: string) => {
      if (chunk.length > 0) emittedOutput = true
      capturedStdout += chunk
      options.onStdout?.(chunk)
    }
    const onStderr = (chunk: string) => {
      if (chunk.length > 0) emittedOutput = true
      capturedStderr += chunk
    }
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
          onStderr,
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
          if (retryCause instanceof Error && retryCause.name === "TimeoutError") {
            return { code: 124, stdout: capturedStdout, stderr: capturedStderr || `agent exec timed out after ${Math.round(options.timeoutMs / 1000)}s` }
          }
          if (!emittedOutput && retryCause instanceof AgentUnavailableError) return null
          throw retryCause
        }
      }
      if (cause instanceof Error && cause.name === "TimeoutError") {
        return { code: 124, stdout: capturedStdout, stderr: capturedStderr || `agent exec timed out after ${Math.round(options.timeoutMs / 1000)}s` }
      }
      if (!emittedOutput && cause instanceof AgentUnavailableError) return null
      throw cause
    }
  }

  const admitEdgePerson = async (
    running: { readonly pod: string; readonly boot: string; readonly nodeName?: string },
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

  const dispose = () => {
    unsubProxyRestart?.()
    unsubPodRemoved?.()
    unsubProxyRestart = null
    unsubPodRemoved = null
    hookedSchedulerKey = null
    cachedSharedProxyClient?.client.close()
    cachedSharedProxyClient = null
    cachedAgentClient?.client.close()
    cachedAgentClient = null
  }

  return {
    podRuntimeMeta,
    activeSnapshotSessions,
    activeNodeSessions,
    lastNodeInternalIpByNode,
    invalidateSharedProxyInfo,
    loadSharedProxyInfo,
    updateCachedProxyMaps,
    pickReadyNodeProxy,
    pickReadySnapshotProxy,
    getSharedProxyClient,
    getAgentClient,
    withProxyAuthRetry,
    resolveNodeInternalIp,
    lookupProxyForNode,
    handleProxyRestart,
    ensureProxyRestartHook,
    registerSharedSessionsForPod,
    warmTransportForNode,
    cleanupProxySessionsFor,
    resolveAgentTarget,
    openDirectTunnel,
    bridgeAgentTunnelLoopback,
    tryAgentExec,
    admitEdgePerson,
    dispose,
  }
}

export type SharedProxyManager = ReturnType<typeof createSharedProxyManager>
