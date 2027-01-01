/**
 * Shared DaemonSet proxy (`snapshot-proxy`, `node-proxy`) and in-pod `agent.py` integration:
 * discovery/caching, HMAC session registration/cleanup/restart re-sync, edge person admission,
 * agent exec/tunnel routing, and restore session payload helpers.
 */
import { randomBytes } from "node:crypto"
import { rmSync } from "node:fs"
import { bridgeDirectTunnelLoopback } from "../../core/loopback-bridge.ts"
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import { SbxError, type DirectTunnel, type FileReadStreamOptions, type FileWriteOptions, type FileWriteStream } from "../../core/provider.ts"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  derivePodAgentToken,
  SharedProxyClient,
  SharedProxyError,
  type AgentPortForwardFn,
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
  type ProxyCollectOptions,
  type ProxyPodInfo,
  type ProxyRestartEvent,
} from "./scheduler.ts"
import { AGENT_CERT_SHA256_ANN, AGENT_NONCE_ANN, nitroPrefix, type NitroConfig, type NitroTransport, type SnapshotFormat, type SnapshotManifest } from "./types.ts"
import { fail, readTtlJson, writeTtlJson, type KubeObject } from "./util.ts"

const SHARED_PROXY_TTL_MS = 300_000
const MAX_SESSION_TTL_SECONDS = 30 * 86_400
const ROLE = "sbxctl.dev/role"
const BOOT = "sbxctl.dev/boot"
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

export const AGENT_CONTROL_PORT = 19222

export class AgentPortForbiddenError extends SbxError {
  readonly status = 403 as const
  constructor(message: string, cause?: unknown) {
    super({ message, ...(cause !== undefined ? { cause } : {}) })
  }
}

export const randomPlaceholderAkid = () =>
  `AKIASBX${Array.from(randomBytes(13), (b) => BASE32_ALPHABET[b & 31]!).join("")}`

export const proxySessionId = (podName: string, boot: string) => `${podName}-${boot}`

export const proxyTargetOf = (proxy: ProxyPodInfo, port: 8081 | 8445, fallbackNs?: string | null): SharedProxyTarget => {
  const nsOpt = proxy.namespace ?? fallbackNs ?? undefined
  return { podName: proxy.podName, ...(nsOpt ? { namespace: nsOpt } : {}), ...(proxy.podIp ? { podIp: proxy.podIp } : {}), port }
}

export const wrapPortForward = (k8s: K8sClient | null): AgentPortForwardFn | undefined =>
  k8s?.portForward
    ? async (podName, port, opts) => {
        const res = await k8s.portForward!(podName, port, opts)
        return res.fallbackToKubectl || res.localPort === undefined
          ? { error: res.error ?? "portforward unavailable" }
          : { localPort: res.localPort, ...(res.close ? { close: res.close } : {}) }
      }
    : undefined

export const isTransientProxyError = (cause: unknown): boolean =>
  cause instanceof SharedProxyError && (cause.status === 0 || cause.status === 502 || cause.status === 503 || cause.status === 504)

export interface SharedProxyInfo {
  readonly adminKey: string | null
  readonly snapshotAdminKey: string | null
  readonly agentMasterKey: string | null
  readonly snapshotSvcIp: string | null
  readonly edgeSvcIp: string | null
  readonly egressSvcIp: string | null
  readonly egressCaCert: string | null
  readonly egressCaHash: string | null
  readonly systemNamespace: string | null
  readonly proxyApp?: string | null
  readonly proxyPrefix?: string | null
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
  readonly certSha256?: string
  readonly image?: string
  readonly arch?: string
  readonly baseSnapshotKey?: string
  readonly sharedProxy?: boolean
  readonly hasCustomSidecars?: boolean
  readonly nfsAbi?: string
}

export const metaToRunning = (
  meta: PodRuntimeMeta,
  extra?: { readonly companions?: ReadonlyArray<string>; readonly legacyDisk?: string; readonly bundleDelivered?: boolean },
) => ({
  pod: meta.podName,
  sandboxKey: meta.sandboxKey,
  boot: meta.boot,
  ...(meta.nodeName ? { nodeName: meta.nodeName } : {}),
  ...(meta.podIp ? { podIp: meta.podIp } : {}),
  ...(meta.podUid ? { podUid: meta.podUid } : {}),
  ...(meta.agentNonce ? { agentNonce: meta.agentNonce } : {}),
  ...(meta.certSha256 ? { certSha256: meta.certSha256 } : {}),
  ...(meta.image ? { image: meta.image } : {}),
  ...(meta.arch ? { arch: meta.arch } : {}),
  ...(meta.baseSnapshotKey ? { baseSnapshotKey: meta.baseSnapshotKey } : {}),
  ...(meta.sharedProxy ? { sharedProxy: true } : {}),
  ...(meta.hasCustomSidecars ? { hasCustomSidecars: true } : {}),
  ...(meta.nfsAbi ? { nfsAbi: meta.nfsAbi } : {}),
  companions: extra?.companions ?? ([] as ReadonlyArray<string>),
  ...(extra?.legacyDisk ? { legacyDisk: extra.legacyDisk } : {}),
  ...(extra?.bundleDelivered ? { bundleDelivered: true } : {}),
})

export const readSecretToken = (sec: KubeObject | null): string | null => {
  const rawB64 = sec?.data?.token ? String(sec.data.token) : ""
  const val = (rawB64 ? Buffer.from(rawB64, "base64").toString("utf8") : String(sec?.stringData?.token ?? "")).trim()
  return val || null
}

export const readSvcIp = (svc: KubeObject | null): string | null => {
  const ip = String(svc?.spec?.clusterIP ?? "").trim()
  return ip && ip !== "None" ? ip : null
}

export const inferSnapshotFormat = (part: { readonly dataKey: string; readonly format?: SnapshotFormat }): SnapshotFormat | undefined =>
  part.format ?? (part.dataKey.endsWith(".rafs") ? "rafs" : undefined)

type ManifestPartInput = {
  readonly id?: string
  readonly dataKey: string
  readonly compression: string
  readonly sizeBytes: number
  readonly unpackedBytes?: number
  readonly format?: SnapshotFormat
  readonly tocSizeBytes?: number
}

const formatPart = (part: ManifestPartInput) => {
  const fmt = inferSnapshotFormat(part)
  return {
    id: part.id ?? "",
    dataKey: part.dataKey,
    compression: part.compression,
    sizeBytes: part.sizeBytes,
    ...(part.unpackedBytes ? { unpackedBytes: part.unpackedBytes } : {}),
    ...(fmt === "rafs" ? { format: fmt } : {}),
    ...(part.tocSizeBytes ? { tocSizeBytes: part.tocSizeBytes } : {}),
  }
}

const trimPart = (part: ReturnType<typeof formatPart>) => ({
  compression: part.compression,
  ...(part.unpackedBytes ? { unpackedBytes: part.unpackedBytes } : {}),
  ...(part.format === "rafs" ? { format: "rafs" as const } : {}),
  ...(part.tocSizeBytes ? { tocSizeBytes: part.tocSizeBytes } : {}),
})

export const buildRestoreParts = (restore?: SnapshotManifest) => {
  const isDelta = restore?.kind === "delta" && Boolean(restore.base)
  const restoreBase = restore ? formatPart(isDelta ? restore.base! : restore) : undefined
  const restoreDelta = restore && isDelta ? formatPart(restore) : undefined
  const restoreDocker = restore?.dockerKey
    ? {
        key: restore.dockerKey,
        compression: restore.dockerCompression ?? restore.compression,
        size_bytes: restore.dockerSizeBytes ?? 0,
        ...(restore.dockerUnpackedBytes ? { unpacked_bytes: restore.dockerUnpackedBytes } : {}),
        owner: restore.dockerOwner ?? restore.id,
        digest: restore.dockerDigest ?? "",
      }
    : undefined
  const restoreJson = restoreBase
    ? JSON.stringify({
        base: trimPart(restoreBase),
        ...(restoreDelta ? { delta: trimPart(restoreDelta) } : {}),
        ...(restoreDocker ? { docker: { compression: restoreDocker.compression, ...(restoreDocker.unpacked_bytes ? { unpackedBytes: restoreDocker.unpacked_bytes } : {}) } } : {}),
      })
    : ""
  const restoreMetaJson = JSON.stringify({
    has_base: Boolean(restoreBase),
    ...(restoreBase ? { base_id: restoreBase.id } : {}),
    base_bytes: restoreBase?.sizeBytes ?? 0,
    base_unpacked_bytes: restoreBase?.unpackedBytes ?? 0,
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
  readonly nfsAbi?: string
  readonly restore?: SnapshotManifest
  readonly restoreLayers?: Readonly<Record<string, { readonly id?: string; readonly dataKey: string; readonly compression?: string; readonly sizeBytes?: number; readonly format?: SnapshotFormat; readonly tocSizeBytes?: number }>>
}): Record<string, unknown> => {
  const { restoreBase, restoreDelta, restoreDocker } = buildRestoreParts(opts.restore)
  const restoreLayers = opts.restoreLayers
    ? Object.fromEntries(
        Object.entries(opts.restoreLayers).map(([k, v]) => [k, formatPart({ ...v, compression: v.compression ?? "zstd", sizeBytes: v.sizeBytes ?? 0 })]),
      )
    : undefined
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
    ...(opts.nfsAbi ? { nfsAbi: opts.nfsAbi } : {}),
    ttlSeconds: opts.lifetimeSeconds > 0 ? Math.min(opts.lifetimeSeconds, MAX_SESSION_TTL_SECONDS) : MAX_SESSION_TTL_SECONDS,
    ...(restoreBase ? { restoreBase } : {}),
    ...(restoreDelta ? { restoreDelta } : {}),
    ...(restoreLayers && Object.keys(restoreLayers).length ? { restoreLayers } : {}),
    ...(restoreDocker
      ? {
          restoreDocker: {
            key: restoreDocker.key,
            compression: restoreDocker.compression,
            sizeBytes: restoreDocker.size_bytes,
            ...(restoreDocker.unpacked_bytes ? { unpackedBytes: restoreDocker.unpacked_bytes } : {}),
            owner: restoreDocker.owner,
            digest: restoreDocker.digest,
          },
        }
      : {}),
  }
}

const splitCsv = (raw?: string, lower = false) =>
  (raw ?? "").split(",").map((s) => (lower ? s.trim().toLowerCase() : s.trim())).filter(Boolean)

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
    const secretEntries = await Promise.all(
      (opts.edgeSidecar.secrets ?? []).map(async (s) => [s, opts.prefetchedSecrets?.get(s) ?? (await opts.readSecret(s))] as const),
    )
    const merged: Record<string, string> = { ...(opts.edgeSidecar.env ?? {}) }
    for (const [, map] of secretEntries) Object.assign(merged, map)

    const people: Record<string, { readonly token: string; readonly login: string }> = {}
    for (const [secName, map] of secretEntries) {
      if (!secName.startsWith("sbx-github-")) continue
      const person = secName.slice("sbx-github-".length)
      const upper = person.toUpperCase().replace(/[^A-Z0-9]/g, "_")
      const token = map[`SBX_GH_TOKEN_${upper}`]
      if (token) people[person] = { token, login: map[`SBX_GH_LOGIN_${upper}`] || "x-access-token" }
    }
    for (const [k, v] of Object.entries(merged)) {
      if (!k.startsWith("SBX_GH_TOKEN_") || !v) continue
      const suffix = k.slice("SBX_GH_TOKEN_".length)
      if (!Object.keys(people).some((p) => p.toUpperCase().replace(/[^A-Z0-9]/g, "_") === suffix)) {
        people[suffix.toLowerCase()] = { token: v, login: merged[`SBX_GH_LOGIN_${suffix}`] || "x-access-token" }
      }
    }

    const roleArn = opts.edgeSidecar.env?.AWS_ROLE_ARN || merged.AWS_ROLE_ARN || undefined
    // A role per person (an ARN with {person}): the node proxy assumes each person's with the
    // control plane's identity of the sandbox for them, as the edge sidecar does elsewhere.
    const rolePerPerson = opts.edgeSidecar.env?.SBX_AWS_ROLE_PER_PERSON || merged.SBX_AWS_ROLE_PER_PERSON || undefined
    const deny = splitCsv(opts.edgeSidecar.env?.SBX_AWS_DENY ?? merged.SBX_AWS_DENY, true)
    const ghDomains = splitCsv(opts.edgeSidecar.env?.SBX_GITHUB_DOMAINS)
    const staticKeys =
      !roleArn && !rolePerPerson && merged.AWS_ACCESS_KEY_ID && merged.AWS_SECRET_ACCESS_KEY
        ? {
            accessKeyId: merged.AWS_ACCESS_KEY_ID,
            secretAccessKey: merged.AWS_SECRET_ACCESS_KEY,
            ...(merged.AWS_SESSION_TOKEN ? { sessionToken: merged.AWS_SESSION_TOKEN } : {}),
          }
        : undefined

    edge = {
      // Whose sandbox it is: the node proxy holds no one else's GitHub token for it.
      ...(opts.edgeSidecar.env?.SBX_EDGE_OWNER ? { owner: opts.edgeSidecar.env.SBX_EDGE_OWNER } : {}),
      caCertPem: merged.SBX_CA_CERT ?? "",
      caKeyPem: merged.SBX_CA_KEY ?? "",
      intercept: splitCsv(opts.edgeSidecar.env?.SBX_INTERCEPT ?? "amazonaws.com"),
      // An edge without AWS (exchanges only, SBX_AWS_OFF): no AWS at all on the node proxy.
      ...(merged.SBX_AWS_OFF === "1"
        ? {}
        : {
            aws: {
              region: opts.edgeSidecar.env?.AWS_REGION || merged.AWS_REGION || opts.region,
              placeholderAkid: opts.placeholderAkid ?? "AKIASBXPLACEHOLDER00",
              ...(rolePerPerson ? { rolePerPerson } : roleArn ? { roleArn } : {}),
              ...(staticKeys ? { staticKeys } : {}),
              ...(deny.length ? { deny } : {}),
            },
          }),
      ...(ghDomains.length || Object.keys(people).length ? { github: { domains: ghDomains, people } } : {}),
      // Other services' tokens, by token exchange (EdgeExchange): the node proxy does what the
      // edge sidecar does elsewhere, with the maker's edge token (a sandbox acts as its maker).
      // The same identity (the maker's edge token) is what the maker's own role is assumed with
      // (a role per person), so it is there for that too, with no exchange.
      ...((merged.SBX_EDGE_EXCHANGES || rolePerPerson) && merged.SBX_EDGE_TOKEN && merged.SBX_IDENTITY_URL
        ? { exchange: { exchanges: merged.SBX_EDGE_EXCHANGES ? (JSON.parse(merged.SBX_EDGE_EXCHANGES) as unknown[]) : [], identityUrl: merged.SBX_IDENTITY_URL, token: merged.SBX_EDGE_TOKEN } }
        : {}),
      // The one store of sandbox secrets: no value here (this spec is kept on the node), only
      // where the node proxy fetches them, with the maker's edge token, which names them.
      ...(merged.SBX_SECRETS_URL && merged.SBX_EDGE_SECRETS && merged.SBX_EDGE_TOKEN
        ? {
            store: {
              url: merged.SBX_SECRETS_URL,
              token: merged.SBX_EDGE_TOKEN,
              names: JSON.parse(merged.SBX_EDGE_SECRETS) as string[],
              headers: merged.SBX_EDGE_HEADERS ? (JSON.parse(merged.SBX_EDGE_HEADERS) as unknown[]) : [],
              ...(merged.SBX_CA_SECRET ? { caSecret: merged.SBX_CA_SECRET } : {}),
            },
          }
        : {}),
    }
  }

  return {
    sessionId: opts.sessionId,
    podName: opts.podName,
    podUid: opts.podUid,
    podIp: opts.podIp,
    sandbox: opts.sandboxName,
    ttlSeconds: opts.lifetimeSeconds > 0 ? Math.min(opts.lifetimeSeconds, MAX_SESSION_TTL_SECONDS) : MAX_SESSION_TTL_SECONDS,
    ...(edge ? { edge } : {}),
    ...(opts.egressRoutes && Object.keys(opts.egressRoutes).length > 0 ? { egress: { routes: opts.egressRoutes } } : {}),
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
  const nsPrefix = nitroPrefix(ns)

  let sharedProxyMem: { readonly info: SharedProxyInfo; readonly cachedAt: number } | null = null
  let sharedProxyInFlight: Promise<SharedProxyInfo | null> | null = null
  const cachedSharedProxyClients = new Map<"node-proxy" | "snapshot-proxy", { readonly key: string; readonly client: SharedProxyClient }>()
  let cachedAgentClient: { readonly key: string; readonly client: AgentClient } | null = null

  const activeSnapshotSessions = new Map<string, ActiveProxySession>()
  const activeNodeSessions = new Map<string, ActiveProxySession>()
  const podRuntimeMeta = new Map<string, PodRuntimeMeta>()
  let lastNodeProxyByNode: Record<string, ProxyPodInfo> = {}
  let lastSnapshotProxyByNode: Record<string, ProxyPodInfo> = {}
  let lastBlobCacheByNode: Record<string, ProxyPodInfo> = {}
  const lastNodeInternalIpByNode: Record<string, string> = {}

  let hookedSchedulerKey: unknown = null
  let unsubProxyRestart: (() => void) | null = null
  let unsubPodRemoved: (() => void) | null = null

  const invalidateSharedProxyInfo = () => {
    sharedProxyMem = null
    for (const entry of cachedSharedProxyClients.values()) entry.client.close()
    cachedSharedProxyClients.clear()
    cachedAgentClient?.client.close()
    cachedAgentClient = null
    deps.onInvalidateBlobCache?.()
    if (isDefaultExec) {
      for (const path of [deps.sharedProxyDiskPath(), deps.blobCacheDiskPath()]) {
        try { rmSync(path, { force: true }) } catch {}
      }
    }
  }

  const refreshSharedProxyInfoOn401 = () => {
    sharedProxyMem = null
    return loadSharedProxyInfo(true)
  }

  const roleKeyFor = (info: SharedProxyInfo, role: "node-proxy" | "snapshot-proxy"): string | null =>
    role === "snapshot-proxy" ? (info.snapshotAdminKey ?? info.adminKey) : info.adminKey

  const loadSharedProxyInfo = async (forceRefresh = false): Promise<SharedProxyInfo | null> => {
    if (!k8s) return null
    if (!forceRefresh) {
      if (sharedProxyMem && Date.now() - sharedProxyMem.cachedAt < SHARED_PROXY_TTL_MS) return sharedProxyMem.info
      const hit = readTtlJson<SharedProxyInfo>(isDefaultExec, deps.sharedProxyDiskPath(), SHARED_PROXY_TTL_MS)
      if (hit) {
        const info: SharedProxyInfo = {
          adminKey: hit.value.adminKey ?? null,
          snapshotAdminKey: hit.value.snapshotAdminKey ?? hit.value.adminKey ?? null,
          agentMasterKey: hit.value.agentMasterKey ?? null,
          snapshotSvcIp: hit.value.snapshotSvcIp ?? null,
          edgeSvcIp: hit.value.edgeSvcIp ?? null,
          egressSvcIp: hit.value.egressSvcIp ?? null,
          egressCaCert: hit.value.egressCaCert ?? null,
          egressCaHash: hit.value.egressCaHash ?? null,
          systemNamespace: hit.value.systemNamespace ?? null,
          ...(hit.value.proxyApp !== undefined ? { proxyApp: hit.value.proxyApp } : {}),
          ...(hit.value.proxyPrefix !== undefined ? { proxyPrefix: hit.value.proxyPrefix } : {}),
        }
        sharedProxyMem = { info, cachedAt: hit.cachedAt }
        return info
      }
      if (sharedProxyInFlight) return sharedProxyInFlight
    }
    const fetchInfo = (async (): Promise<SharedProxyInfo> => {
      const systemNs = `${ns}-system`
      const tryPrefix = async (pfx: string, pfxApp: string): Promise<SharedProxyInfo & { readonly foundAny: boolean }> => {
        const sysAuth = await k8s.get("secret", `${pfx}-node-proxy-auth`, systemNs).catch(() => null)
        const hasSysNs = Boolean(sysAuth && sysAuth.metadata?.namespace === systemNs)
        const ctrlNsArg = hasSysNs ? systemNs : undefined
        const [authSec, snapAuthSec, agentSec, egressCaCm, snapSvc, edgeSvc, egressSvc] = await Promise.all([
          hasSysNs ? Promise.resolve(sysAuth) : k8s.get("secret", `${pfx}-node-proxy-auth`).catch(() => null),
          k8s.get("secret", `${pfx}-snapshot-proxy-auth`, ctrlNsArg).catch(() => null),
          k8s.get("secret", `${pfx}-agent-master`, ctrlNsArg).catch(() => null),
          k8s
            .get("configmap", `${pfx}-egress-ca-pub`)
            .catch(() => null)
            .then((cm) => cm ?? (ctrlNsArg ? k8s.get("configmap", `${pfx}-egress-ca-pub`, ctrlNsArg).catch(() => null) : null)),
          k8s.get("service", `${pfx}-snapshot`, ctrlNsArg).catch(() => null),
          k8s.get("service", `${pfx}-edge`, ctrlNsArg).catch(() => null),
          k8s.get("service", `${pfx}-egress`, ctrlNsArg).catch(() => null),
        ])
        const caCertRaw = egressCaCm?.data?.["ca.crt"] ? String(egressCaCm.data["ca.crt"]) : ""
        const caHashRaw = egressCaCm?.data?.["ca.hash"] ? String(egressCaCm.data["ca.hash"]).trim() : ""
        const adminKey = readSecretToken(authSec)
        const snapshotAdminKey = readSecretToken(snapAuthSec) ?? adminKey
        const agentMasterKey = readSecretToken(agentSec)
        const snapshotSvcIp = readSvcIp(snapSvc)
        const edgeSvcIp = readSvcIp(edgeSvc)
        const egressSvcIp = readSvcIp(egressSvc)
        const labeledApp =
          [authSec, snapAuthSec, agentSec, snapSvc, edgeSvc, egressSvc]
            .map((obj) => (obj?.metadata?.labels as Record<string, unknown> | undefined)?.["sbxctl.dev/app"])
            .find((v): v is string => typeof v === "string" && v.length > 0) ?? pfxApp
        const foundAny = Boolean(adminKey || snapshotAdminKey || agentMasterKey || snapshotSvcIp || edgeSvcIp || egressSvcIp)
        return {
          adminKey,
          snapshotAdminKey,
          agentMasterKey,
          snapshotSvcIp,
          edgeSvcIp,
          egressSvcIp,
          egressCaCert: caCertRaw.includes("BEGIN CERTIFICATE") ? caCertRaw : null,
          egressCaHash: /^[0-9a-f]{8}$/i.test(caHashRaw) ? caHashRaw.toLowerCase() : null,
          systemNamespace: hasSysNs ? systemNs : null,
          proxyApp: labeledApp,
          proxyPrefix: pfx,
          foundAny,
        }
      }
      const primary = await tryPrefix(config.prefix, config.app)
      const fallback = !primary.foundAny && nsPrefix !== config.prefix ? await tryPrefix(nsPrefix, ns) : null
      const chosen = fallback?.foundAny ? fallback : primary
      const { foundAny: _foundAny, ...info } = chosen
      const now = Date.now()
      sharedProxyMem = { info, cachedAt: now }
      writeTtlJson(isDefaultExec, deps.sharedProxyDiskPath(), info, now)
      return info
    })().finally(() => {
      if (sharedProxyInFlight === fetchInfo) sharedProxyInFlight = null
    })
    sharedProxyInFlight = fetchInfo
    return fetchInfo
  }

  const effectiveProxyApp = () => sharedProxyMem?.info.proxyApp || config.app

  const effectiveFallbackApp = (): string | undefined => {
    const resolved = sharedProxyMem?.info.proxyApp
    if (resolved) return resolved === config.app && config.prefix === nsPrefix && config.app !== ns ? ns : undefined
    return config.app !== ns ? ns : undefined
  }

  const proxyQuery = (): { readonly app: string; readonly opts: ProxyCollectOptions } => {
    const fb = effectiveFallbackApp()
    const sysNs = sharedProxyMem?.info.systemNamespace ?? `${ns}-system`
    return { app: effectiveProxyApp(), opts: { ...(fb ? { fallbackApp: fb } : {}), systemNamespace: sysNs } }
  }

  const resetCachedProxyMaps = () => {
    lastNodeProxyByNode = {}
    lastSnapshotProxyByNode = {}
    lastBlobCacheByNode = {}
  }

  const updateCachedProxyMaps = (
    nodeProxies: Record<string, ProxyPodInfo>,
    snapProxies: Record<string, ProxyPodInfo>,
    blobCaches?: Record<string, ProxyPodInfo>,
  ) => {
    const ingest = (map: Record<string, ProxyPodInfo> | undefined, assign: (v: Record<string, ProxyPodInfo>) => void) => {
      if (!map || !Object.keys(map).length) return
      assign({ ...map })
      for (const [nodeName, info] of Object.entries(map)) {
        if (info.nodeInternalIp) lastNodeInternalIpByNode[nodeName] = info.nodeInternalIp
      }
    }
    ingest(nodeProxies, (v) => { lastNodeProxyByNode = v })
    ingest(snapProxies, (v) => { lastSnapshotProxyByNode = v })
    ingest(blobCaches, (v) => { lastBlobCacheByNode = v })
  }

  const pickReadyProxy = (role: "node-proxy" | "snapshot-proxy", preferredNode?: string): ProxyPodInfo | undefined => {
    const q = proxyQuery()
    const liveAll = deps.schedulerClient()?.getProxyPods?.(clusterKey, q.app, q.opts)
    const live = role === "node-proxy" ? liveAll?.nodeProxyByNode : liveAll?.snapshotProxyByNode
    const map = live && Object.keys(live).length ? live : role === "node-proxy" ? lastNodeProxyByNode : lastSnapshotProxyByNode
    if (preferredNode && map[preferredNode]?.podIp && (role === "snapshot-proxy" || map[preferredNode]!.ready)) return map[preferredNode]
    const entries = Object.values(map)
    return entries.find((p) => p.ready && p.podIp) ?? entries.find((p) => p.podIp) ?? entries[0]
  }
  const pickReadyNodeProxy = (preferredNode?: string) => pickReadyProxy("node-proxy", preferredNode)
  const pickReadySnapshotProxy = (preferredNode?: string) => pickReadyProxy("snapshot-proxy", preferredNode)

  const listProxyPodsBySelector = async (labelSelector: string): Promise<KubeObject[]> => {
    if (!k8s) return []
    const info = sharedProxyMem?.info ?? (await loadSharedProxyInfo().catch(() => null))
    const sysNs = info?.systemNamespace ?? undefined
    if (sysNs) {
      const sysItems = await k8s.list("pod", { labelSelector, namespace: sysNs }).then((r) => r.items).catch(() => [])
      if (sysItems.length > 0) return sysItems
    }
    const defaultItems = await k8s.list("pod", { labelSelector }).then((r) => r.items).catch(() => [])
    if (defaultItems.length > 0 || sysNs || `${ns}-system` === ns) return defaultItems
    return k8s.list("pod", { labelSelector, namespace: `${ns}-system` }).then((r) => r.items).catch(() => [])
  }

  const listProxyPodsForRole = async (role: "node-proxy" | "snapshot-proxy"): Promise<KubeObject[]> => {
    if (!k8s) return []
    if (!sharedProxyMem) await loadSharedProxyInfo().catch(() => null)
    const primaryApp = effectiveProxyApp()
    const items = await listProxyPodsBySelector(`sbxctl.dev/app=${primaryApp},${ROLE}=${role}`)
    if (items.length > 0) return items
    const fb = effectiveFallbackApp()
    return fb && fb !== primaryApp ? listProxyPodsBySelector(`sbxctl.dev/app=${fb},${ROLE}=${role}`) : items
  }

  const portForwardFn = wrapPortForward(k8s)

  const getSharedProxyClient = (role: "node-proxy" | "snapshot-proxy", adminKey: string, systemNamespace?: string | null): SharedProxyClient => {
    if (transport.sharedProxyClient) return transport.sharedProxyClient
    const cacheKey = `${adminKey}|${systemNamespace ?? ""}`
    const hit = cachedSharedProxyClients.get(role)
    if (hit && hit.key === cacheKey) return hit.client
    hit?.client.close()
    const client = new SharedProxyClient({ adminKey, ...(portForwardFn ? { portForwardFn } : {}) })
    cachedSharedProxyClients.set(role, { key: cacheKey, client })
    return client
  }

  const getAgentClient = (agentMasterKey: string): AgentClient => {
    if (transport.agentClient) return transport.agentClient
    if (cachedAgentClient && cachedAgentClient.key === agentMasterKey) return cachedAgentClient.client
    cachedAgentClient?.client.close()
    const client = new AgentClient({
      gatewayHmacKey: agentMasterKey,
      ...(portForwardFn ? { portForwardFn } : {}),
      pickGatewayPod: async () => {
        const picked = pickReadyNodeProxy()
        if (picked?.podName) return picked.namespace ? { podName: picked.podName, namespace: picked.namespace } : picked.podName
        if (!k8s) return undefined
        const listed = await listProxyPodsForRole("node-proxy")
        const q = proxyQuery()
        updateCachedProxyMaps(collectProxyPodsByNode(listed.map(projectPod), new Map(), q.app, q.opts).nodeProxyByNode, {})
        const next = pickReadyNodeProxy()
        return next?.podName ? (next.namespace ? { podName: next.podName, namespace: next.namespace } : next.podName) : undefined
      },
    })
    cachedAgentClient = { key: agentMasterKey, client }
    return client
  }

  const withProxyAuthRetry = async <T>(
    role: "node-proxy" | "snapshot-proxy",
    runWithClient: (info: SharedProxyInfo, client: SharedProxyClient) => Promise<T>,
  ): Promise<T> => {
    let info = await loadSharedProxyInfo()
    let key = info ? roleKeyFor(info, role) : null
    if (!info || !key) throw fail(`shared ${role} admin key is not available on this cluster`)
    try {
      return await runWithClient(info, getSharedProxyClient(role, key, info.systemNamespace))
    } catch (cause) {
      if (cause instanceof SharedProxyError && cause.status === 401) {
        info = await refreshSharedProxyInfoOn401()
        key = info ? roleKeyFor(info, role) : null
        if (!info || !key) throw cause
        return await runWithClient(info, getSharedProxyClient(role, key, info.systemNamespace))
      }
      throw cause
    }
  }

  const resolveNodeInternalIp = async (nodeName: string): Promise<string | undefined> => {
    const cached = deps.schedulerClient()?.getNodeInternalIp?.(clusterKey, nodeName) ?? lastNodeInternalIpByNode[nodeName]
    if (cached || !k8s) return cached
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
      const q = proxyQuery()
      const live = deps.schedulerClient()?.getProxyPods?.(clusterKey, q.app, q.opts)
      const candidates = [
        knownByNode?.[nodeName],
        role === "node-proxy" ? live?.nodeProxyByNode[nodeName] : live?.snapshotProxyByNode[nodeName],
        role === "node-proxy" ? lastNodeProxyByNode[nodeName] : lastSnapshotProxyByNode[nodeName],
      ]
      return candidates.find((c) => c?.podIp && c.ready) ?? (requireReady ? null : candidates.find((c) => c?.podIp) ?? null)
    }
    const immediate = checkLocal()
    if (immediate?.podIp) return enrichNodeIp(immediate)
    if (!k8s) return null
    const deadline = Date.now() + waitTimeoutMs
    const knownNodeIp = await resolveNodeInternalIp(nodeName)
    const nodesMap = new Map<string, ReturnType<typeof projectNode>>()
    if (knownNodeIp) nodesMap.set(nodeName, projectNode({ metadata: { name: nodeName }, status: { internalIP: knownNodeIp } }))
    for (let attempt = 0; ; attempt++) {
      const listed = await listProxyPodsForRole(role)
      const q = proxyQuery()
      const maps = collectProxyPodsByNode(listed.map(projectPod), nodesMap, q.app, q.opts)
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

  const handleProxyRestart = async (ev: ProxyRestartEvent) => {
    if (ev.clusterKey !== clusterKey) return
    const sched = deps.schedulerClient()
    const now = Date.now()
    const sysNs = ev.namespace ?? sharedProxyMem?.info.systemNamespace ?? undefined
    const restartedProxy: ProxyPodInfo = {
      podName: ev.podName,
      podIp: ev.podIp,
      podUid: ev.podUid,
      ...(sysNs ? { namespace: sysNs } : {}),
      ...(lastNodeInternalIpByNode[ev.nodeName] ? { nodeInternalIp: lastNodeInternalIpByNode[ev.nodeName] } : {}),
      ready: true,
    }
    if (ev.role === "node-proxy") {
      lastNodeProxyByNode[ev.nodeName] = restartedProxy
      cachedAgentClient?.client.invalidateTunnel(clusterKey)
    } else {
      lastSnapshotProxyByNode[ev.nodeName] = restartedProxy
    }
    cachedSharedProxyClients.get(ev.role)?.client.invalidatePortForward()

    const sessionMap = ev.role === "node-proxy" ? activeNodeSessions : activeSnapshotSessions
    if (sessionMap.size === 0) return

    let liveByName: Map<string, ReturnType<typeof projectPod>> | null = null
    if (!sched?.isSnapshotFresh(clusterKey) || !sched.getPod) {
      if (!k8s) return
      const listed = await k8s.list("pod", { fieldSelector: `spec.nodeName=${ev.nodeName}` }).catch(() => null)
      if (!listed) return
      liveByName = new Map()
      for (const raw of listed.items) {
        const proj = projectPod(raw)
        const nm = String(proj.metadata?.name ?? "")
        if (nm) liveByName.set(nm, proj)
      }
    }

    const matching: Record<string, unknown>[] = []
    for (const [sid, s] of [...sessionMap.entries()]) {
      if (s.expiresAtMs <= now) { sessionMap.delete(sid); continue }
      if (s.nodeName !== ev.nodeName) continue
      const live = liveByName ? liveByName.get(s.podName) : sched!.getPod!(clusterKey, s.podName)
      const liveOk =
        live !== undefined &&
        !live.metadata?.deletionTimestamp &&
        live.status?.phase !== "Succeeded" &&
        live.status?.phase !== "Failed" &&
        live.spec?.nodeName === ev.nodeName &&
        (!s.podUid || live.uid === s.podUid) &&
        (!s.payload.podIp || live.podIP === s.payload.podIp)
      if (!liveOk) {
        sessionMap.delete(sid)
        podRuntimeMeta.delete(s.podName)
        continue
      }
      matching.push({ ...s.payload, ttlSeconds: Math.max(1, Math.floor((s.expiresAtMs - now) / 1000)) })
    }
    if (!matching.length) return
    const target = proxyTargetOf(restartedProxy, ev.role === "node-proxy" ? 8445 : 8081, sysNs)
    await withProxyAuthRetry(ev.role, (_info, client) => client.bulkSessions(target, matching)).catch(() => undefined)
  }

  const evictDeadPodSessions = (podName: string) => {
    podRuntimeMeta.delete(podName)
    for (const map of [activeSnapshotSessions, activeNodeSessions]) {
      for (const [sid, s] of [...map.entries()]) if (s.podName === podName) map.delete(sid)
    }
  }

  const ensureProxyRestartHook = (sched: NitroSchedulerClient | null) => {
    const key = deps.getInProcessScheduler() ?? sched
    if (!sched?.onProxyRestart || !key || hookedSchedulerKey === key) return
    unsubProxyRestart?.()
    unsubPodRemoved?.()
    hookedSchedulerKey = key
    unsubProxyRestart = sched.onProxyRestart((ev) => { void handleProxyRestart(ev) })
    unsubPodRemoved = sched.onPodRemoved?.((ev) => { if (ev.clusterKey === clusterKey) evictDeadPodSessions(ev.podName) }) ?? null
  }

  const prepareNodeProxySession = async (opts: {
    readonly podName: string
    readonly podUid: string
    readonly podIp: string
    readonly boot: string
    readonly sandboxName: string
    readonly lifetimeSeconds: number
    readonly edgeSidecar?: SidecarSpec
    readonly placeholderAkid?: string
    readonly egressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
    readonly prefetchedSecrets?: ReadonlyMap<string, Readonly<Record<string, string>>>
  }): Promise<{ readonly sessionId: string; readonly payload: Record<string, unknown> } | null> => {
    if (!opts.edgeSidecar && !opts.egressRoutes) return null
    const sessionId = proxySessionId(opts.podName, opts.boot)
    const payload = await buildNodeProxySessionPayload({
      sessionId,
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
    return { sessionId, payload }
  }

  const recordSession = (
    map: Map<string, ActiveProxySession>,
    opts: { readonly sessionId: string; readonly podName: string; readonly podUid: string; readonly sandboxKey: string; readonly nodeName: string; readonly payload: Record<string, unknown> },
  ) => {
    map.set(opts.sessionId, {
      sessionId: opts.sessionId,
      podName: opts.podName,
      podUid: opts.podUid,
      sandboxKey: opts.sandboxKey,
      nodeName: opts.nodeName,
      expiresAtMs: Date.now() + Number(opts.payload.ttlSeconds) * 1000,
      payload: opts.payload,
    })
  }
  const recordActiveNodeSession = (opts: { readonly sessionId: string; readonly podName: string; readonly podUid: string; readonly sandboxKey: string; readonly nodeName: string; readonly payload: Record<string, unknown> }) =>
    recordSession(activeNodeSessions, opts)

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
    readonly nfsAbi?: string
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
    const needNode = opts.registerNode && Boolean(opts.edgeSidecar || opts.egressRoutes)
    const [snapProxy, nodeProxy] = await Promise.all([
      opts.registerSnapshot ? lookupProxyForNode("snapshot-proxy", opts.nodeName, opts.snapshotProxyByNode) : Promise.resolve(null),
      needNode ? lookupProxyForNode("node-proxy", opts.nodeName, opts.nodeProxyByNode) : Promise.resolve(null),
    ])
    if (opts.registerSnapshot && !snapProxy) throw fail(`shared snapshot-proxy pod not found on node ${opts.nodeName}`)
    if (needNode && !nodeProxy) throw fail(`shared node-proxy pod not found on node ${opts.nodeName}`)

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
          ...(opts.nfsAbi ? { nfsAbi: opts.nfsAbi } : {}),
          ...(opts.restore ? { restore: opts.restore } : {}),
        })
      : null
    const nodePayload = opts.registerNode
      ? (await prepareNodeProxySession({
          podName: opts.podName,
          podUid: opts.podUid,
          podIp: opts.podIp,
          boot: opts.boot,
          sandboxName: opts.sandboxName,
          lifetimeSeconds: opts.lifetimeSeconds,
          ...(opts.edgeSidecar ? { edgeSidecar: opts.edgeSidecar } : {}),
          ...(opts.placeholderAkid ? { placeholderAkid: opts.placeholderAkid } : {}),
          ...(opts.egressRoutes ? { egressRoutes: opts.egressRoutes } : {}),
          ...(opts.prefetchedSecrets ? { prefetchedSecrets: opts.prefetchedSecrets } : {}),
        }))?.payload ?? null
      : null

    const sysNs = sharedProxyMem?.info.systemNamespace
    const regs = [
      ...(snapProxy && snapPayload ? [{ role: "snapshot-proxy" as const, port: 8081 as const, proxy: snapProxy, payload: snapPayload, map: activeSnapshotSessions, done: false }] : []),
      ...(nodeProxy && nodePayload ? [{ role: "node-proxy" as const, port: 8445 as const, proxy: nodeProxy, payload: nodePayload, map: activeNodeSessions, done: false }] : []),
    ]
    const regBackoffs = [100, 200, 300, 500, 1000]
    for (let attempt = 0; ; attempt++) {
      try {
        await Promise.all(
          regs
            .filter((r) => !r.done)
            .map((r) =>
              withProxyAuthRetry(r.role, (_info, c) => c.putSession(proxyTargetOf(r.proxy, r.port, sysNs), sid, r.payload)).then(() => {
                r.done = true
                recordSession(r.map, { sessionId: sid, podName: opts.podName, podUid: opts.podUid, sandboxKey: opts.sandboxKey, nodeName: opts.nodeName, payload: r.payload })
              }),
            ),
        )
        break
      } catch (cause) {
        if (!isTransientProxyError(cause) || attempt >= regBackoffs.length) {
          await Promise.all(
            regs
              .filter((r) => r.done)
              .map((r) => {
                r.map.delete(sid)
                return withProxyAuthRetry(r.role, (_info, c) => c.deleteSession(proxyTargetOf(r.proxy, r.port, sysNs), sid)).catch(() => undefined)
              }),
          )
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
    if (!info) return
    const warmOne = (need: boolean, role: "snapshot-proxy" | "node-proxy", port: 8081 | 8445, overrideMap?: Record<string, ProxyPodInfo>) => {
      if (!need) return
      const key = roleKeyFor(info, role)
      const proxy = overrideMap?.[nodeName] ?? pickReadyProxy(role, nodeName)
      const client = key ? getSharedProxyClient(role, key, info.systemNamespace) : null
      return client && proxy && typeof client.warmTransport === "function"
        ? client.warmTransport(proxyTargetOf(proxy, port, info.systemNamespace))
        : undefined
    }
    await Promise.all([
      warmOne(opts.needSnapshot, "snapshot-proxy", 8081, opts.snapshotProxyByNode),
      warmOne(opts.needNode, "node-proxy", 8445, opts.nodeProxyByNode),
    ])
  }

  const cleanupProxySessionsFor = async (
    sandboxOrPod: string,
    running?: { readonly pod: string; readonly boot: string; readonly nodeName?: string; readonly sharedProxy?: boolean },
  ): Promise<void> => {
    const collect = (map: Map<string, ActiveProxySession>) => {
      const items: Array<{ readonly sessionId: string; readonly nodeName: string }> = []
      const seen = new Set<string>()
      for (const [sid, s] of [...map.entries()]) {
        if (s.sandboxKey === sandboxOrPod || s.podName === sandboxOrPod || (running && s.podName === running.pod)) {
          map.delete(sid)
          seen.add(sid)
          items.push({ sessionId: sid, nodeName: s.nodeName })
        }
      }
      if (running?.sharedProxy && running.nodeName) {
        const sid = proxySessionId(running.pod, running.boot)
        if (!seen.has(sid)) items.push({ sessionId: sid, nodeName: running.nodeName })
      }
      return items
    }
    const snapToDelete = collect(activeSnapshotSessions)
    const nodeToDelete = collect(activeNodeSessions)
    if (!snapToDelete.length && !nodeToDelete.length) return

    const deleteWithRetry = async (role: "snapshot-proxy" | "node-proxy", port: 8081 | 8445, nodeName: string, sid: string) => {
      const proxy = await lookupProxyForNode(role, nodeName, undefined, 0)
      if (!proxy) return
      const target = proxyTargetOf(proxy, port, sharedProxyMem?.info.systemNamespace)
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          await withProxyAuthRetry(role, (_info, client) => client.deleteSession(target, sid))
          return
        } catch (cause) {
          if (!isTransientProxyError(cause) || attempt === 1) return
          await transport.sleep(100)
        }
      }
    }
    await Promise.all([
      ...snapToDelete.map((i) => deleteWithRetry("snapshot-proxy", 8081, i.nodeName, i.sessionId)),
      ...nodeToDelete.map((i) => deleteWithRetry("node-proxy", 8445, i.nodeName, i.sessionId)),
    ])
  }

  /** Build direct AgentClient target + client for a given sandbox IP/nonce/node (reusable for standby pre-resolve). */
  const buildAgentTarget = async (opts: {
    readonly podName: string
    readonly podIp: string
    readonly agentNonce: string
    readonly nodeName?: string
    readonly certSha256?: string
  }): Promise<{ readonly target: AgentTarget; readonly client: AgentClient } | null> => {
    const info = await loadSharedProxyInfo()
    const masterKey = info?.agentMasterKey
    if (!masterKey) return null
    const sched = deps.schedulerClient()
    let pickedProxy = pickReadyNodeProxy(opts.nodeName)
    let gatewayPodIp = pickedProxy?.podIp
    let gatewayPodName = pickedProxy?.podName
    let nodeInternalIp =
      (opts.nodeName ? sched?.getNodeInternalIp?.(clusterKey, opts.nodeName) ?? lastNodeInternalIpByNode[opts.nodeName] : undefined) ??
      (opts.nodeName ? pickedProxy?.nodeInternalIp : undefined)
    if (!gatewayPodIp && k8s) {
      const listed = await listProxyPodsForRole("node-proxy")
      const q = proxyQuery()
      updateCachedProxyMaps(collectProxyPodsByNode(listed.map(projectPod), new Map(), q.app, q.opts).nodeProxyByNode, {})
      pickedProxy = pickReadyNodeProxy(opts.nodeName)
      gatewayPodIp = pickedProxy?.podIp
      gatewayPodName = pickedProxy?.podName
      nodeInternalIp ??= opts.nodeName ? pickedProxy?.nodeInternalIp : undefined
    }
    if (!gatewayPodIp && !nodeInternalIp && !gatewayPodName && !transport.agentClient) return null
    const gatewayNamespace = pickedProxy?.namespace ?? info.systemNamespace ?? undefined
    const { podToken } = derivePodAgentToken(masterKey, ns, opts.podName, opts.agentNonce)
    return {
      target: {
        clusterKey,
        podIp: opts.podIp,
        podToken,
        ...(gatewayPodIp ? { gatewayPodIp } : {}),
        ...(nodeInternalIp ? { nodeInternalIp } : {}),
        ...(gatewayPodName ? { gatewayPodName } : {}),
        ...(gatewayNamespace ? { gatewayNamespace } : {}),
        ...(opts.certSha256 ? { certSha256: opts.certSha256 } : {}),
      },
      client: getAgentClient(masterKey),
    }
  }

  type RunningAgentRef = {
    readonly pod: string
    readonly boot?: string
    readonly expectedBoot?: string
    readonly nodeName?: string
    readonly podIp?: string
    readonly agentNonce?: string
    readonly certSha256?: string
  }

  const resolveAgentTarget = async (podName: string, running?: RunningAgentRef) => {
    const expectedBoot = running?.expectedBoot
    const rawMetaHit = podRuntimeMeta.get(podName)
    const metaHit = expectedBoot && rawMetaHit && rawMetaHit.boot !== expectedBoot ? undefined : rawMetaHit
    const useRunningDirect = !expectedBoot || running?.boot === expectedBoot
    let podIp = useRunningDirect ? (running?.podIp ?? metaHit?.podIp) : metaHit?.podIp
    let agentNonce = useRunningDirect ? (running?.agentNonce ?? metaHit?.agentNonce) : metaHit?.agentNonce
    let nodeName = useRunningDirect ? (running?.nodeName ?? metaHit?.nodeName) : metaHit?.nodeName
    let certSha256 = useRunningDirect ? (running?.certSha256 ?? metaHit?.certSha256) : metaHit?.certSha256
    let bootVerified = Boolean(!expectedBoot || (running?.boot && running.boot === expectedBoot) || (metaHit && metaHit.boot === expectedBoot))
    if (!podIp || !agentNonce || !bootVerified) {
      const sched = deps.schedulerClient()
      const cachedPod = sched?.waitForPod ? await sched.waitForPod(clusterKey, podName, () => true, 0).catch(() => null) : null
      if (cachedPod) {
        if (expectedBoot) {
          if (String(cachedPod.metadata?.labels?.[BOOT] ?? "") !== expectedBoot) return null
          bootVerified = true
        }
        podIp ??= String(cachedPod.podIP ?? cachedPod.status?.podIP ?? "") || undefined
        agentNonce ??= String(cachedPod.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "") || undefined
        nodeName ??= typeof cachedPod.spec?.nodeName === "string" ? cachedPod.spec.nodeName : undefined
        const cachedCert = String(cachedPod.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] ?? "").trim().toLowerCase()
        if (!certSha256 && /^[0-9a-f]{64}$/.test(cachedCert)) certSha256 = cachedCert
      }
    }
    if (!podIp || !agentNonce || (expectedBoot && !bootVerified)) return null
    return buildAgentTarget({ podName, podIp, agentNonce, ...(nodeName ? { nodeName } : {}), ...(certSha256 ? { certSha256 } : {}) })
  }

  const openDirectTunnel = async (running: RunningAgentRef, port: number): Promise<DirectTunnel | null> => {
    if (port === AGENT_CONTROL_PORT) throw new AgentPortForbiddenError(`cannot tunnel to agent control port ${AGENT_CONTROL_PORT}`)
    const call = async (ref: RunningAgentRef) => {
      const resolved = await resolveAgentTarget(running.pod, ref)
      return resolved ? resolved.client.openTunnel(resolved.target, port) : null
    }
    const mapErr = (cause: unknown) => {
      if (cause instanceof AgentRequestError && cause.status === 403) throw new AgentPortForbiddenError(cause.message)
    }
    try {
      return await call(running)
    } catch (cause) {
      mapErr(cause)
      if (cause instanceof AgentRequestError && cause.status === 401) {
        podRuntimeMeta.delete(running.pod)
        await refreshSharedProxyInfoOn401()
        try {
          return await call({ pod: running.pod, ...(running.boot ? { boot: running.boot, expectedBoot: running.boot } : {}) })
        } catch (retryCause) {
          mapErr(retryCause)
        }
      }
      return null
    }
  }

  const bridgeAgentTunnelLoopback = async (open: () => Promise<DirectTunnel>): Promise<{ readonly localPort: number; readonly close: () => void } | null> => {
    let preopened: DirectTunnel
    try { preopened = await open() } catch { return null }
    try {
      const { url, close } = await bridgeDirectTunnelLoopback(preopened, () => open().catch(() => null))
      return { localPort: Number(new URL(url).port), close }
    } catch {
      preopened.close()
      return null
    }
  }

  const tryAgentExec = async (
    podName: string,
    cmd: ReadonlyArray<string>,
    inSandbox: boolean,
    options: { timeoutMs: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void; onlyStream?: boolean },
    running?: RunningAgentRef,
  ): Promise<ExecResult | null> => {
    let emittedOutput = false
    let capturedStdout = ""
    let capturedStderr = ""
    const onStdout = (chunk: string) => {
      if (chunk.length > 0) emittedOutput = true
      if (!(options.onlyStream && options.onStdout)) capturedStdout += chunk
      options.onStdout?.(chunk)
    }
    const onStderr = (chunk: string) => {
      if (chunk.length > 0) emittedOutput = true
      capturedStderr += chunk
    }
    const transportTimeoutMs = options.timeoutMs > 0 ? options.timeoutMs + 10_000 : undefined
    const runOnce = async (targetRunning?: RunningAgentRef): Promise<ExecResult | null> => {
      const resolved = await resolveAgentTarget(podName, targetRunning)
      if (!resolved) return null
      const res = await resolved.client.exec(
        resolved.target,
        {
          cmd,
          inSandbox,
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          ...(options.env ? { env: options.env } : {}),
          ...(options.user ? { user: options.user } : {}),
          timeoutMs: options.timeoutMs,
        },
        { onStdout, onlyStream: options.onlyStream === true && options.onStdout !== undefined, onStderr, ...(transportTimeoutMs !== undefined ? { timeoutMs: transportTimeoutMs } : {}) },
      )
      if (res.certSha256) {
        const curMeta = podRuntimeMeta.get(podName)
        if (curMeta && !curMeta.certSha256) podRuntimeMeta.set(podName, { ...curMeta, certSha256: res.certSha256 })
      }
      return { code: res.exitCode, stdout: res.stdout, stderr: res.stderr }
    }
    const handleExecErr = (cause: unknown): ExecResult | null => {
      if (cause instanceof Error && cause.name === "TimeoutError") {
        return { code: 124, stdout: capturedStdout, stderr: capturedStderr || `agent exec timed out after ${Math.round(options.timeoutMs / 1000)}s` }
      }
      if (!emittedOutput && cause instanceof AgentUnavailableError) return null
      // Refused before anything was started (no such route, not signed in, too large): the other way can have it.
      if (!emittedOutput && cause instanceof AgentRequestError && cause.status >= 400 && cause.status < 500) return null
      throw cause
    }
    try {
      return await runOnce(running)
    } catch (cause) {
      if (!emittedOutput && cause instanceof AgentRequestError && cause.status === 401) {
        podRuntimeMeta.delete(podName)
        await refreshSharedProxyInfoOn401()
        const expectedBoot = running?.expectedBoot ?? running?.boot
        try {
          return await runOnce({ pod: podName, ...(expectedBoot ? { expectedBoot } : {}) })
        } catch (retryCause) {
          return handleExecErr(retryCause)
        }
      }
      return handleExecErr(cause)
    }
  }

  const tryAgentOpenFileWrite = async (
    podName: string,
    filePath: string,
    options?: FileWriteOptions,
    running?: RunningAgentRef,
  ): Promise<FileWriteStream | null> => {
    const resolved = await resolveAgentTarget(podName, running)
    if (!resolved) return null
    const uploadId = randomBytes(12).toString("hex")
    const timeoutMs = (options?.timeoutSeconds ?? 600) * 1000
    let size = 0
    let firstChunk = true
    let closed = false
    // Probe with an empty append (creates tmp file if route exists; returns 404 on older agent.py).
    try {
      await resolved.client.putFileChunk(resolved.target, {
        path: filePath,
        uploadId,
        op: "append",
        mkdir: options?.mkdir ?? true,
        ...(options?.user ? { user: options.user } : {}),
        chunk: new Uint8Array(),
        timeoutMs,
      })
      firstChunk = false
    } catch (cause) {
      if (cause instanceof AgentUnavailableError) return null
      if (cause instanceof AgentRequestError && cause.status === 404 && !/no such file/i.test(cause.message)) return null
      throw cause
    }
    return {
      write: async (chunk: Uint8Array) => {
        if (closed) throw new Error("file write stream is closed")
        size += chunk.byteLength
        const maxChunk = 256 * 1024
        for (let off = 0; off < chunk.byteLength; off += maxChunk) {
          const slice = chunk.subarray(off, Math.min(off + maxChunk, chunk.byteLength))
          await resolved.client.putFileChunk(resolved.target, {
            path: filePath,
            uploadId,
            op: "append",
            ...(firstChunk ? { mkdir: options?.mkdir ?? true } : {}),
            ...(options?.user ? { user: options.user } : {}),
            chunk: slice,
            timeoutMs,
          })
          firstChunk = false
        }
      },
      close: async () => {
        if (closed) return { size }
        closed = true
        const res = await resolved.client.putFileChunk(resolved.target, {
          path: filePath,
          uploadId,
          op: "commit",
          ...(options?.mode ? { mode: options.mode } : {}),
          ...(options?.user ? { user: options.user } : {}),
          timeoutMs,
        })
        return { size: res.size }
      },
      abort: async () => {
        if (closed) return
        closed = true
        await resolved.client
          .putFileChunk(resolved.target, {
            path: filePath,
            uploadId,
            op: "abort",
            ...(options?.user ? { user: options.user } : {}),
            timeoutMs: 15_000,
          })
          .catch(() => {})
      },
    }
  }

  const tryAgentReadFileStream = async (
    podName: string,
    filePath: string,
    options?: FileReadStreamOptions,
    running?: RunningAgentRef,
  ): Promise<ReadableStream<Uint8Array> | null> => {
    const resolved = await resolveAgentTarget(podName, running)
    if (!resolved) return null
    try {
      return await resolved.client.getFileStream(resolved.target, {
        path: filePath,
        ...(options?.user ? { user: options.user } : {}),
        timeoutMs: (options?.timeoutSeconds ?? 600) * 1000,
      })
    } catch (cause) {
      if (cause instanceof AgentUnavailableError) return null
      if (cause instanceof AgentRequestError && cause.status === 404 && !/no such file/i.test(cause.message)) return null
      throw cause
    }
  }

  const dispose = () => {
    unsubProxyRestart?.()
    unsubPodRemoved?.()
    unsubProxyRestart = null
    unsubPodRemoved = null
    hookedSchedulerKey = null
    for (const entry of cachedSharedProxyClients.values()) entry.client.close()
    cachedSharedProxyClients.clear()
    cachedAgentClient?.client.close()
    cachedAgentClient = null
  }

  return {
    podRuntimeMeta,
    activeSnapshotSessions,
    activeNodeSessions,
    lastNodeInternalIpByNode,
    getLastBlobCacheByNode: () => lastBlobCacheByNode,
    invalidateSharedProxyInfo,
    refreshSharedProxyInfoOn401,
    getSharedProxyInfo: () => sharedProxyMem?.info ?? null,
    knownSystemNamespace: () => sharedProxyMem?.info.systemNamespace ?? null,
    knownProxyApp: () => sharedProxyMem?.info.proxyApp ?? null,
    proxyQuery,
    resetCachedProxyMaps,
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
    prepareNodeProxySession,
    recordActiveNodeSession,
    registerSharedSessionsForPod,
    warmTransportForNode,
    cleanupProxySessionsFor,
    buildAgentTarget,
    resolveAgentTarget,
    openDirectTunnel,
    bridgeAgentTunnelLoopback,
    tryAgentExec,
    tryAgentOpenFileWrite,
    tryAgentReadFileStream,
    dispose,
  }
}

export type SharedProxyManager = ReturnType<typeof createSharedProxyManager>
