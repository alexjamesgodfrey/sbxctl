/**
 * Snapshot restore planning, signed `blob-cache` URLs, peer-blob resolution, and DaemonSet
 * pre-warming for the AWS Nitro provider.
 */
import { createHash, createHmac } from "node:crypto"
import { rfc3986 } from "../../core/aws-sigv4.ts"
import { PortForwardPool } from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import type { K8sClient } from "./k8s.ts"
import { collectProxyPodsByNode, findPeerBlobNode, projectPod, type NitroSchedulerClient, type ProxyCollectOptions, type ProxyPodInfo } from "./scheduler.ts"
import { buildRestoreParts, inferSnapshotFormat, wrapPortForward } from "./shared-proxies.ts"
import { nitroPrefix, type NitroConfig, type NitroTransport, type SnapshotFormat, type SnapshotManifest } from "./types.ts"
import { readTtlJson, writeTtlJson, type KubeObject } from "./util.ts"

const BLOB_CACHE_TTL_MS = 300_000
const ROLE = "sbxctl.dev/role"

export interface BlobCacheInfo {
  readonly url: string
  readonly key: string
  readonly app?: string
}

/** Generalized layer entry in `direct-restore.json`. */
export interface DirectRestoreLayer {
  readonly name: string
  readonly phase: "sync" | "async"
  readonly targetDir: string
  readonly compression: string
  readonly sizeBytes: number
  readonly unpackedBytes?: number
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
  readonly fallbackSizeBytes?: number
}

/** Extract unique S3 object keys referenced by a `SnapshotManifest` (base, delta, and docker). */
export const restoreBlobKeys = (restore?: SnapshotManifest): string[] =>
  restore
    ? [...new Set([restore.base?.dataKey, restore.dataKey, restore.dockerKey].filter((k): k is string => typeof k === "string" && k.length > 0))]
    : []

export const signBlobCacheUrl = (info: BlobCacheInfo, op: "GET" | "WARM" | "WARM:pin", key: string, expiresSeconds = 300, originUrl = ""): string => {
  const exp = Math.floor(Date.now() / 1000) + expiresSeconds
  const normalizedKey = key.replace(/^\/+/, "")
  const originHash = originUrl ? createHash("sha256").update(originUrl, "utf8").digest("hex") : ""
  const sig = createHmac("sha256", info.key).update(`${op}\n${normalizedKey}\n${originHash}\n${exp}`, "utf8").digest("hex")
  const encodedKey = normalizedKey.split("/").map((seg) => rfc3986(seg)).join("/")
  return `${info.url}/${op === "GET" ? "blobs" : "warm"}/${encodedKey}?exp=${exp}&sig=${sig}`
}

export const signBlobCachePeerBinding = (secret: string, key: string, peerUrl: string, expiresSeconds = 300): { readonly peerExp: string; readonly peerSig: string } => {
  const exp = Math.floor(Date.now() / 1000) + expiresSeconds
  const peerHash = createHash("sha256").update(peerUrl, "utf8").digest("hex")
  const sig = createHmac("sha256", secret).update(`PEER\n${key.replace(/^\/+/, "")}\n${peerHash}\n${exp}`, "utf8").digest("hex")
  return { peerExp: String(exp), peerSig: sig }
}

export interface RestoreHelperDeps {
  readonly config: NitroConfig
  readonly ns: string
  readonly systemNs: string
  readonly clusterKey: string
  readonly isDefaultExec: boolean
  readonly aws: AwsServices
  readonly k8s: K8sClient | null
  readonly transport: NitroTransport
  readonly schedulerClient: () => NitroSchedulerClient | null
  readonly blobCacheDiskPath: () => string
  readonly detectSystemNamespace: () => Promise<string | undefined>
  readonly updateCachedBlobCache: (blobCacheByNode: Readonly<Record<string, ProxyPodInfo>>) => void
  readonly getLastBlobCacheByNode: () => Readonly<Record<string, ProxyPodInfo>>
  readonly invalidateSharedProxyInfo: () => void
}

export const createRestoreHelpers = (deps: RestoreHelperDeps) => {
  const { config, clusterKey, isDefaultExec, aws, k8s, transport, schedulerClient } = deps
  const nsPrefix = nitroPrefix(deps.ns)
  let blobCacheMem: { readonly info: BlobCacheInfo | null; readonly cachedAt: number } | null = null

  const invalidateBlobCache = () => {
    blobCacheMem = null
  }

  const loadBlobCacheInfo = async (): Promise<BlobCacheInfo | null> => {
    if (!k8s) return null
    if (blobCacheMem && Date.now() - blobCacheMem.cachedAt < BLOB_CACHE_TTL_MS) return blobCacheMem.info
    const hit = readTtlJson<{ readonly url?: string; readonly key?: string; readonly app?: string }>(isDefaultExec, deps.blobCacheDiskPath(), BLOB_CACHE_TTL_MS)
    if (hit?.value.url && hit.value.key) {
      const info: BlobCacheInfo = { url: hit.value.url, key: hit.value.key, ...(hit.value.app ? { app: hit.value.app } : {}) }
      blobCacheMem = { info, cachedAt: hit.cachedAt }
      return info
    }
    const fetchForPrefix = async (pfx: string, pfxApp: string): Promise<BlobCacheInfo | null> => {
      const [sysSvc, sysSec] = await Promise.all([
        k8s.get("service", `${pfx}-blob-cache`, deps.systemNs).catch(() => null),
        k8s.get("secret", `${pfx}-blob-cache-auth`, deps.systemNs).catch(() => null),
      ])
      const [svc, sec] =
        sysSvc && sysSec && sysSvc.metadata?.namespace === deps.systemNs && sysSec.metadata?.namespace === deps.systemNs
          ? [sysSvc, sysSec]
          : await Promise.all([
              k8s.get("service", `${pfx}-blob-cache`).catch(() => null),
              k8s.get("secret", `${pfx}-blob-cache-auth`).catch(() => null),
            ])
      const ip = String(svc?.spec?.clusterIP ?? "")
      const rawB64 = sec?.data?.token ? String(sec.data.token) : ""
      const key = (rawB64 ? Buffer.from(rawB64, "base64").toString("utf8") : String(sec?.stringData?.token ?? "")).trim()
      if (!ip || ip === "None" || !key) return null
      const labeledApp =
        [svc, sec]
          .map((obj) => (obj?.metadata?.labels as Record<string, unknown> | undefined)?.["sbxctl.dev/app"])
          .find((v): v is string => typeof v === "string" && v.length > 0) ?? pfxApp
      return { url: `http://${ip}:8081`, key, app: labeledApp }
    }
    const info = (await fetchForPrefix(config.prefix, config.app)) ?? (nsPrefix !== config.prefix ? await fetchForPrefix(nsPrefix, deps.ns) : null)
    const now = Date.now()
    blobCacheMem = { info, cachedAt: now }
    if (!info) return null
    writeTtlJson(isDefaultExec, deps.blobCacheDiskPath(), info, now)
    return info
  }

  const blobCacheAppOf = (info: BlobCacheInfo | null): string => info?.app || config.app

  const blobCacheCollectOptsOf = (info: BlobCacheInfo | null): ProxyCollectOptions => {
    const fb =
      info?.app
        ? info.app === config.app && config.prefix === nsPrefix && config.app !== deps.ns
          ? deps.ns
          : undefined
        : config.app !== deps.ns
          ? deps.ns
          : undefined
    return { ...(fb ? { fallbackApp: fb } : {}), systemNamespace: deps.systemNs }
  }

  const resolvePeerBlobUrl = (opts: {
    readonly blobCacheInfo: BlobCacheInfo | null
    readonly key: string
    readonly targetNodeName?: string
    readonly expiresSeconds: number
    readonly clusterFetchNodes?: ReadonlyArray<KubeObject> | null
    readonly clusterFetchPods?: ReadonlyArray<KubeObject> | null
    readonly blobCacheByNode?: Readonly<Record<string, ProxyPodInfo>>
  }): string | undefined => {
    const { blobCacheInfo, key, targetNodeName, expiresSeconds } = opts
    if (!blobCacheInfo || !key) return undefined
    const sched = schedulerClient()
    let peer: ProxyPodInfo | null = null
    if (sched?.findPeerBlobHost) {
      peer = sched.findPeerBlobHost(clusterKey, key, targetNodeName, blobCacheAppOf(blobCacheInfo), blobCacheCollectOptsOf(blobCacheInfo))
    } else if (opts.clusterFetchPods != null) {
      const nodesByName = new Map<string, KubeObject>()
      for (const n of opts.clusterFetchNodes ?? []) {
        const nm = String(n?.metadata?.name ?? "")
        if (nm) nodesByName.set(nm, n)
      }
      peer = findPeerBlobNode({
        blobKey: key,
        ...(targetNodeName ? { excludeNodeName: targetNodeName } : {}),
        nodesByName,
        pods: opts.clusterFetchPods,
        blobCacheByNode:
          opts.blobCacheByNode && Object.keys(opts.blobCacheByNode).length ? opts.blobCacheByNode : deps.getLastBlobCacheByNode(),
        requireKnownNode: true,
      })
    }
    return peer?.podIp ? signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", key, expiresSeconds) : undefined
  }

  const buildDirectRestoreJson = async (
    bucket: string,
    restore: SnapshotManifest | undefined,
    blobCacheInfo: BlobCacheInfo | null,
    extraLayers: ReadonlyArray<{
      readonly name: string
      readonly phase: "sync" | "async"
      readonly targetDir: string
      readonly dataKey: string
      readonly compression: string
      readonly sizeBytes: number
      readonly unpackedBytes?: number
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
    const { restoreBase, restoreDelta, restoreDocker } = buildRestoreParts(restore)
    const dockerPart = restoreDocker
      ? {
          dataKey: restoreDocker.key,
          compression: restoreDocker.compression,
          sizeBytes: restoreDocker.size_bytes,
          ...(restoreDocker.unpacked_bytes ? { unpackedBytes: restoreDocker.unpacked_bytes } : {}),
        }
      : undefined

    const signPart = async (part: { readonly dataKey: string; readonly compression: string; readonly sizeBytes: number; readonly unpackedBytes?: number; readonly format?: SnapshotFormat; readonly tocSizeBytes?: number }) => {
      const s3Url = aws.presignS3Get ? await aws.presignS3Get(bucket, part.dataKey, ttl) : null
      const cacheUrl = blobCacheInfo ? signBlobCacheUrl(blobCacheInfo, "GET", part.dataKey, ttl) : ""
      const cacheWarmUrl = blobCacheInfo && s3Url ? signBlobCacheUrl(blobCacheInfo, "WARM", part.dataKey, ttl, s3Url) : ""
      let peerUrl = ""
      let peerExp = ""
      let peerSig = ""
      if (blobCacheInfo) {
        if (options?.resolvePeerUrl) peerUrl = (await options.resolvePeerUrl(part.dataKey)) ?? ""
        else {
          const peer = schedulerClient()?.findPeerBlobHost?.(
            clusterKey,
            part.dataKey,
            options?.targetNode,
            blobCacheAppOf(blobCacheInfo),
            blobCacheCollectOptsOf(blobCacheInfo),
          )
          if (peer?.podIp) peerUrl = signBlobCacheUrl({ url: `http://${peer.podIp}:8081`, key: blobCacheInfo.key }, "GET", part.dataKey, ttl)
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
        ...(part.unpackedBytes ? { unpackedBytes: part.unpackedBytes } : {}),
        ...(fmt === "rafs" ? { format: fmt } : {}),
        ...(part.tocSizeBytes ? { tocSizeBytes: part.tocSizeBytes } : {}),
        ...(cacheUrl ? { cacheUrl } : {}),
        ...(peerUrl ? { peerUrl, peerExp, peerSig } : {}),
        ...(s3Url ? { s3Url } : {}),
        ...(cacheWarmUrl ? { cacheWarmUrl } : {}),
      }
    }

    const [base, delta, docker, signedExtra] = await Promise.all([
      restoreBase ? signPart(restoreBase) : Promise.resolve(undefined),
      restoreDelta ? signPart(restoreDelta) : Promise.resolve(undefined),
      dockerPart ? signPart(dockerPart) : Promise.resolve(undefined),
      Promise.all(
        extraLayers.map(async (layer): Promise<DirectRestoreLayer | null> => {
          const [signed, fbS3Url] = await Promise.all([
            signPart(layer),
            layer.fallbackDataKey && aws.presignS3Get ? aws.presignS3Get(bucket, layer.fallbackDataKey, ttl) : Promise.resolve(null),
          ])
          const fbCacheUrl = layer.fallbackDataKey && blobCacheInfo ? signBlobCacheUrl(blobCacheInfo, "GET", layer.fallbackDataKey, ttl) : ""
          if (!signed.cacheUrl && !signed.s3Url) return null
          return {
            name: layer.name,
            phase: layer.phase,
            targetDir: layer.targetDir,
            ...signed,
            ...(fbCacheUrl ? { fallbackCacheUrl: fbCacheUrl } : {}),
            ...(fbS3Url ? { fallbackS3Url: fbS3Url } : {}),
            ...(fbCacheUrl || fbS3Url
              ? { fallbackCompression: layer.fallbackCompression ?? "zstd", ...(layer.fallbackSizeBytes ? { fallbackSizeBytes: layer.fallbackSizeBytes } : {}) }
              : {}),
          }
        }),
      ),
    ])
    const layers: DirectRestoreLayer[] = []
    if (base && (base.cacheUrl || base.s3Url)) layers.push({ name: "base", phase: "sync", targetDir: "base", ...base })
    if (delta && (delta.cacheUrl || delta.s3Url)) layers.push({ name: "delta", phase: "sync", targetDir: ".", ...delta })
    if (docker && (docker.cacheUrl || docker.s3Url)) layers.push({ name: "docker", phase: "sync", targetDir: ".", ...docker })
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

  const prewarmSnapshotBlobs = async (
    keys: ReadonlyArray<string>,
    options?: { readonly pin?: boolean; readonly nodes?: ReadonlyArray<string> },
  ): Promise<{ readonly warmed: number; readonly failed: number }> => {
    const uniqueKeys = [...new Set(keys.map((k) => k.trim().replace(/^\/+/, "")).filter(Boolean))]
    if (!uniqueKeys.length) return { warmed: 0, failed: 0 }
    const blobCacheInfo = await loadBlobCacheInfo()
    if (!blobCacheInfo || !aws.presignS3Get) return { warmed: 0, failed: 0 }

    const sched = schedulerClient()
    const sysNs = k8s ? await deps.detectSystemNamespace().catch(() => undefined) : undefined
    const bcApp = blobCacheAppOf(blobCacheInfo)
    const bcOpts: ProxyCollectOptions = { ...blobCacheCollectOptsOf(blobCacheInfo), ...(sysNs ? { systemNamespace: sysNs } : {}) }
    let targets: Array<ProxyPodInfo & { readonly nodeName?: string }> = sched?.listBlobCacheNodes?.(clusterKey, bcApp, bcOpts) ?? []
    if (!targets.length && k8s) {
      const listRole = async (appLabel: string) => {
        const selector = `sbxctl.dev/app=${appLabel},${ROLE}=blob-cache`
        const sysListed = sysNs ? await k8s.list("pod", { labelSelector: selector, namespace: sysNs }).then((r) => r.items).catch(() => []) : []
        return sysListed.length ? sysListed : await k8s.list("pod", { labelSelector: selector }).then((r) => r.items).catch(() => [])
      }
      let listed = await listRole(bcApp)
      if (!listed.length && bcOpts.fallbackApp && bcOpts.fallbackApp !== bcApp) listed = await listRole(bcOpts.fallbackApp)
      const { blobCacheByNode } = collectProxyPodsByNode(listed.map(projectPod), new Map(), bcApp, bcOpts)
      deps.updateCachedBlobCache(blobCacheByNode)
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
        const parsed = new URL(signBlobCacheUrl({ url: "http://blob-cache:8081", key: blobCacheInfo.key }, pin ? "WARM:pin" : "WARM", key, 300, s3Url))
        return { key, pathAndQuery: `${parsed.pathname}${parsed.search}`, body: JSON.stringify({ url: s3Url, pin }) }
      }),
    )

    const httpPostStatus = async (url: string, body: string, timeoutMs: number): Promise<number> => {
      const res = transport.fetch
        ? await transport.fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, timeoutMs })
        : await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(timeoutMs) })
      await res.body?.cancel().catch(() => undefined)
      return res.status
    }

    const pfPool = new PortForwardPool(wrapPortForward(k8s))
    let warmed = 0
    let failed = 0
    const sendTargetBlobs = async (target: ProxyPodInfo & { readonly nodeName?: string }) => {
      const targetNs = target.namespace ?? sysNs
      let directUnreachable = false
      const sendWarm = async (pathAndQuery: string, body: string): Promise<boolean> => {
        if (!directUnreachable && target.podIp && transport.fetch) {
          try {
            const status = await httpPostStatus(`http://${target.podIp}:8081${pathAndQuery}`, body, 500)
            if (status >= 200 && status < 300) return true
            if (status === 401 || status === 403) deps.invalidateSharedProxyInfo()
            if (!k8s || (status >= 400 && status < 500 && status !== 404)) return false
          } catch {
            directUnreachable = true
          }
        }
        if (k8s && target.podName) {
          const tunnelKey = `${targetNs ?? ""}/${target.podName}`
          for (let attempt = 0; attempt < 2; attempt++) {
            const tunnel = await pfPool.getOrOpen(tunnelKey, () => ({ podName: target.podName, ...(targetNs ? { namespace: targetNs } : {}) }), 8081)
            if (!tunnel) return false
            try {
              const status = await httpPostStatus(`http://127.0.0.1:${tunnel.localPort}${pathAndQuery}`, body, 15_000)
              if (status === 401 || status === 403) deps.invalidateSharedProxyInfo()
              return status >= 200 && status < 300
            } catch {
              pfPool.invalidate(tunnelKey, tunnel)
            }
          }
          return false
        }
        return false
      }

      const succeededKeys: string[] = []
      await Promise.all(
        signedBlobs.map(async (entry) => {
          if (!entry) { failed++; return }
          if (await sendWarm(entry.pathAndQuery, entry.body)) {
            warmed++
            succeededKeys.push(entry.key)
          } else {
            failed++
          }
        }),
      )
      if (succeededKeys.length && target.nodeName && sched) {
        sched.report(clusterKey, { nodeName: target.nodeName, blobs: succeededKeys, releaseLease: false })
      }
    }

    try {
      await Promise.all(targets.map(sendTargetBlobs))
    } finally {
      pfPool.close()
    }
    return { warmed, failed }
  }

  return { loadBlobCacheInfo, invalidateBlobCache, resolvePeerBlobUrl, buildDirectRestoreJson, prewarmSnapshotBlobs }
}
