/**
 * Snapshot restore validation and fast in-pod rollback orchestration (`POST /v1/rollback?stream=1`).
 */
import { randomBytes } from "node:crypto"
import type { SandboxSpec } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  SharedProxyError,
  type SharedProxyTarget,
} from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import type { K8sClient } from "./k8s.ts"
import { BASE_SNAPSHOT_ANN, type NitroSchedulerClient, type ProxyPodInfo } from "./scheduler.ts"
import {
  buildNodeProxySessionPayload,
  buildRestoreParts,
  buildSnapshotSessionPayload,
  proxySessionId,
  randomPlaceholderAkid,
  type ActiveProxySession,
  type SharedProxyManager,
} from "./shared-proxies.ts"
import {
  AGENT_NONCE_ANN,
  parseSnapshotId,
  SHARED_PROXY_ANN,
  shortMessage,
  type NitroConfig,
  type NitroTransport,
  type SnapshotManifest,
} from "./types.ts"

type KubeObject = Record<string, any>

export interface RollbackPodRef {
  readonly pod: string
  readonly boot: string
  readonly sandboxKey?: string
  readonly nodeName?: string
  readonly podIp?: string
  readonly podUid?: string
  readonly agentNonce?: string
  readonly image?: string
  readonly arch?: string
  readonly baseSnapshotKey?: string
  readonly sharedProxy?: boolean
  readonly companions: ReadonlyArray<string>
  readonly legacyDisk?: string
}

const IMAGE_ANN = "sbxctl.dev/image"
const ARCH_KEY = "sbxctl.dev/arch"

export const podImageOf = (p: KubeObject | null | undefined): string | undefined => {
  const containers = Array.isArray(p?.spec?.containers) ? (p.spec.containers as ReadonlyArray<KubeObject>) : undefined
  const fromContainer = containers?.find((c) => c?.name === "sandbox")?.image ?? containers?.[0]?.image
  if (typeof fromContainer === "string" && fromContainer) return fromContainer
  const fromAnn = p?.metadata?.annotations?.[IMAGE_ANN]
  return typeof fromAnn === "string" && fromAnn ? fromAnn : undefined
}

export const podArchOf = (p: KubeObject | null | undefined): string | undefined => {
  const fromLabel = p?.metadata?.labels?.[ARCH_KEY]
  if (typeof fromLabel === "string" && fromLabel) return fromLabel
  const fromSel = p?.spec?.nodeSelector?.["kubernetes.io/arch"]
  if (typeof fromSel === "string" && fromSel) return fromSel
  const fromAnn = p?.metadata?.annotations?.[ARCH_KEY]
  return typeof fromAnn === "string" && fromAnn ? fromAnn : undefined
}

const fail = (message: string) => new SbxError({ message })

export interface RollbackDeps {
  readonly config: NitroConfig
  readonly aws: AwsServices
  readonly k8s: K8sClient | null
  readonly transport: NitroTransport
  readonly clusterKey: string
  readonly schedulerClient: () => NitroSchedulerClient | null
  readonly sharedProxies: SharedProxyManager
  readonly get: (kind: string, name: string, namespace?: string) => Promise<KubeObject | null>
  readonly loadBlobCacheInfo: () => Promise<{ readonly url: string; readonly key: string } | null>
  readonly signBlobCacheUrl: (
    info: { readonly url: string; readonly key: string },
    op: "GET" | "WARM" | "WARM:pin",
    key: string,
    expiresSeconds?: number,
    originUrl?: string,
  ) => string
  readonly buildDirectRestoreJson: (
    bucket: string,
    restore: SnapshotManifest | undefined,
    blobCacheInfo: { readonly url: string; readonly key: string } | null,
    extraLayers?: ReadonlyArray<never>,
    options?: {
      readonly targetNode?: string
      readonly resolvePeerUrl?: (key: string) => string | undefined | Promise<string | undefined>
      readonly expiresSeconds?: number
    },
  ) => Promise<string>
  readonly restoreBlobKeys: (restore?: SnapshotManifest) => string[]
}

export const createRollbackHandlers = (deps: RollbackDeps) => {
  const {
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
  } = deps

  /**
   * Verify `snapshotId` is a valid, restorable S3-backed Nitro snapshot before stopping or modifying
   * any running sandbox. Refuses legacy `nitro:disk:<pvc>` EBS PVCs and missing S3 manifests.
   */
  const validateRestoreSnapshot = async (snapshotId: string): Promise<void> => {
    const parsed = parseSnapshotId(snapshotId)
    if (!parsed) throw fail(`${snapshotId} is not a snapshot of the nitro provider`)
    if (parsed.kind === "disk") {
      throw fail(
        `${snapshotId} is a legacy EBS PVC disk snapshot and cannot be rolled back; only S3-backed snapshots (nitro:s3:...) support restore`,
      )
    }
    const bucket = await aws.snapshotBucket()
    const manifest = await aws.readSnapshotManifest(bucket, parsed.id, { bypassCache: true })
    if (!manifest) throw fail(`snapshot ${snapshotId} not found in s3://${bucket}`)
  }

  /**
   * Fast in-pod rollback (`POST /v1/rollback?stream=1`) for a running shared-proxy Nitro pod.
   * Returns `{ restored: true }` on success, or `null` when preconditions are not met or agent is
   * unavailable so the engine falls back cleanly to terminate + wake.
   */
  const rollbackInPlace = async (
    running: RollbackPodRef,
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
    const metaHit = sharedProxies.podRuntimeMeta.get(running.pod)
    let podIp = running.podIp ?? metaHit?.podIp
    let agentNonce = running.agentNonce ?? metaHit?.agentNonce
    let nodeName = running.nodeName ?? metaHit?.nodeName
    let podUid = running.podUid ?? metaHit?.podUid
    let sharedProxy = running.sharedProxy ?? metaHit?.sharedProxy
    let runningImage = running.image ?? metaHit?.image
    let runningArch = running.arch ?? metaHit?.arch
    let currentBaseSnapshotKey = running.baseSnapshotKey ?? metaHit?.baseSnapshotKey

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
        currentBaseSnapshotKey ??=
          typeof podObj.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === "string" && podObj.metadata.annotations[BASE_SNAPSHOT_ANN]
            ? String(podObj.metadata.annotations[BASE_SNAPSHOT_ANN])
            : undefined
        if (sharedProxy === undefined) {
          sharedProxy = podObj.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
        }
      }
    }
    if (!sharedProxy || !podIp || !agentNonce || !nodeName || !runningImage) return null

    const sharedProxyInfo = await sharedProxies.loadSharedProxyInfo().catch(() => null)
    const snapshotAdminKey = sharedProxyInfo ? (sharedProxyInfo.snapshotAdminKey ?? sharedProxyInfo.adminKey) : null
    if (!sharedProxyInfo || !snapshotAdminKey || !sharedProxyInfo.agentMasterKey || !sharedProxyInfo.snapshotSvcIp) {
      return null
    }
    if (edgeSidecar && (!sharedProxyInfo.edgeSvcIp || !sharedProxyInfo.adminKey)) return null
    if (request.spec.egress.length > 0 && (!sharedProxyInfo.egressSvcIp || !sharedProxyInfo.adminKey)) return null

    const agentResolved = await sharedProxies.resolveAgentTarget(running.pod, {
      pod: running.pod,
      nodeName,
      podIp,
      agentNonce,
    })
    if (!agentResolved) return null

    const bucket = await aws.snapshotBucket()
    const manifest = await aws.readSnapshotManifest(bucket, parsed.id, { bypassCache: true })
    if (!manifest) throw fail(`snapshot ${request.snapshotId} not found in s3://${bucket}`)

    const defaultArch = config.platform.split("/")[1]!
    const targetArch = manifest.arch || defaultArch
    const currentArch = runningArch || defaultArch
    if (manifest.image !== runningImage || targetArch !== currentArch) return null

    const needsNodeProxy = Boolean(edgeSidecar || request.spec.egress.length > 0)
    const [snapProxy, nodeProxy] = await Promise.all([
      sharedProxies.lookupProxyForNode("snapshot-proxy", nodeName, undefined, 5_000),
      needsNodeProxy ? sharedProxies.lookupProxyForNode("node-proxy", nodeName, undefined, 5_000) : Promise.resolve(null),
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
    const prevSnapSession = sharedProxies.activeSnapshotSessions.get(sid)
    const prevNodeSession = sharedProxies.activeNodeSessions.get(sid)
    const remainingLifetimeSeconds =
      prevSnapSession && prevSnapSession.expiresAtMs > Date.now()
        ? Math.max(300, Math.min(86_400, Math.ceil((prevSnapSession.expiresAtMs - Date.now()) / 1000)))
        : 86_400

    const snapshotToken = randomBytes(32).toString("hex")
    const exitId = `${running.pod}-${running.boot}-exit`
    const sandboxName = running.sandboxKey ?? running.pod
    const existingAkid = (prevNodeSession?.payload?.edge as Record<string, any> | undefined)?.aws?.placeholderAkid as
      | string
      | undefined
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
      region: config.region,
      token: snapshotToken,
      exitId,
      lifetimeSeconds: remainingLifetimeSeconds,
      restore: manifest,
    })
    const nodePayload = needsNodeProxy
      ? await buildNodeProxySessionPayload({
          sessionId: sid,
          podName: running.pod,
          podUid: podUid ?? "",
          podIp,
          sandboxName,
          region: config.region,
          lifetimeSeconds: remainingLifetimeSeconds,
          ...(edgeSidecar ? { edgeSidecar } : {}),
          ...(placeholderAkid ? { placeholderAkid } : {}),
          ...(sharedEgressRoutes ? { egressRoutes: sharedEgressRoutes } : {}),
          readSecret: aws.readSecret,
        })
      : null

    // C9.3: preserve dynamically admitted GitHub people across in-pod rollbacks.
    if (edgeSidecar && nodePayload) {
      const prevPeople = (prevNodeSession?.payload?.edge as Record<string, any> | undefined)?.github?.people as
        | Record<string, { readonly token: string; readonly login: string }>
        | undefined
      const nextEdge = nodePayload.edge as Record<string, any> | undefined
      if (prevPeople && nextEdge) {
        nextEdge.github ??= { domains: [], people: {} }
        nextEdge.github.people ??= {}
        for (const [person, creds] of Object.entries(prevPeople)) {
          if (!(person in nextEdge.github.people)) {
            nextEdge.github.people[person] = creds
          }
        }
      }
    }

    const snapNs = snapProxy.namespace ?? sharedProxyInfo.systemNamespace ?? undefined
    const snapTarget: SharedProxyTarget = {
      podName: snapProxy.podName,
      ...(snapNs ? { namespace: snapNs } : {}),
      ...(snapProxy.podIp ? { podIp: snapProxy.podIp } : {}),
      port: 8081,
    }
    const nodeNs = nodeProxy ? (nodeProxy.namespace ?? sharedProxyInfo.systemNamespace ?? undefined) : undefined
    const nodeTarget: SharedProxyTarget | null = nodeProxy
      ? {
          podName: nodeProxy.podName,
          ...(nodeNs ? { namespace: nodeNs } : {}),
          ...(nodeProxy.podIp ? { podIp: nodeProxy.podIp } : {}),
          port: 8445,
        }
      : null

    let snapWritten = false
    let nodeWritten = false

    const restorePreviousSessions = async () => {
      const undoTasks: Array<Promise<unknown>> = []
      // Only roll back sessions that were already known in this process; never deleteSession
      // when prev*Session is undefined (e.g., fresh CLI invoke or concurrent HTTP 409 rollback).
      if (snapWritten && prevSnapSession) {
        undoTasks.push(
          sharedProxies
            .withProxyAuthRetry("snapshot-proxy", (_info, client) =>
              client.putSession(snapTarget, sid, prevSnapSession.payload),
            )
            .catch(() => undefined),
        )
      }
      if (nodeWritten && nodeTarget && prevNodeSession) {
        undoTasks.push(
          sharedProxies
            .withProxyAuthRetry("node-proxy", (_info, client) =>
              client.putSession(nodeTarget, sid, prevNodeSession.payload),
            )
            .catch(() => undefined),
        )
      }
      if (undoTasks.length) await Promise.all(undoTasks)
      if (prevSnapSession) sharedProxies.activeSnapshotSessions.set(sid, prevSnapSession)
      else sharedProxies.activeSnapshotSessions.delete(sid)
      if (prevNodeSession) sharedProxies.activeNodeSessions.set(sid, prevNodeSession)
      else sharedProxies.activeNodeSessions.delete(sid)
    }

    const regBackoffs = [100, 200, 300, 500]
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const tasks: Array<Promise<unknown>> = []
          if (!snapWritten) {
            tasks.push(
              sharedProxies
                .withProxyAuthRetry("snapshot-proxy", (_info, client) => client.putSession(snapTarget, sid, snapPayload))
                .then(() => {
                  snapWritten = true
                }),
            )
          }
          if (nodeTarget && nodePayload && !nodeWritten) {
            tasks.push(
              sharedProxies
                .withProxyAuthRetry("node-proxy", (_info, client) => client.putSession(nodeTarget, sid, nodePayload))
                .then(() => {
                  nodeWritten = true
                }),
            )
          }
          if (tasks.length) await Promise.all(tasks)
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
      // C9.2: clean up or restore whichever proxy write succeeded before returning null.
      await restorePreviousSessions()
      return null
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
      ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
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
      if (cause instanceof AgentUnavailableError) {
        await restorePreviousSessions()
        return null
      }
      if (cause instanceof AgentRequestError && cause.status === 401) {
        await sharedProxies.refreshSharedProxyInfoOn401().catch(() => null)
        await restorePreviousSessions()
        return null
      }
      if (cause instanceof AgentRequestError && cause.status === 403) {
        await restorePreviousSessions()
        return null
      }
      if (cause instanceof AgentRequestError && (cause.status === 404 || cause.status === 405 || cause.status === 501)) {
        await restorePreviousSessions()
        return null
      }
      await restorePreviousSessions()
      throw fail(`in-pod rollback failed: ${shortMessage(cause)}`)
    }
    if (streamRes.status === 409) {
      await restorePreviousSessions()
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
      const makeEntry = (sessPayload: Record<string, unknown>): ActiveProxySession => ({
        sessionId: sid,
        podName: running.pod,
        podUid: podUid ?? "",
        sandboxKey: sandboxName,
        nodeName,
        expiresAtMs: Date.now() + Number(sessPayload.ttlSeconds ?? remainingLifetimeSeconds) * 1000,
        payload: sessPayload,
      })
      sharedProxies.activeSnapshotSessions.set(sid, makeEntry(snapPayload))
      if (nodePayload) {
        sharedProxies.activeNodeSessions.set(sid, makeEntry(nodePayload))
      } else {
        // C9.3: always await stale node-proxy session revocation when [aws]/[egress] are disabled,
        // even in a fresh CLI process where prevNodeSession is undefined (ignoring 404).
        sharedProxies.activeNodeSessions.delete(sid)
        if (sharedProxyInfo.adminKey) {
          const staleNodeProxy = await sharedProxies
            .lookupProxyForNode("node-proxy", nodeName, undefined, 0)
            .catch(() => null)
          if (staleNodeProxy) {
            const staleNs = staleNodeProxy.namespace ?? sharedProxyInfo.systemNamespace ?? undefined
            const target: SharedProxyTarget = {
              podName: staleNodeProxy.podName,
              ...(staleNs ? { namespace: staleNs } : {}),
              ...(staleNodeProxy.podIp ? { podIp: staleNodeProxy.podIp } : {}),
              port: 8445,
            }
            try {
              await sharedProxies.withProxyAuthRetry("node-proxy", (_info, client) => client.deleteSession(target, sid))
            } catch (cause) {
              if (!(cause instanceof SharedProxyError && cause.status === 404)) throw cause
            }
          }
        }
      }

      const nextBaseSnapshotKey = manifest.base?.dataKey ?? manifest.dataKey
      sharedProxies.podRuntimeMeta.set(running.pod, {
        ...(metaHit ?? { podName: running.pod, boot: running.boot, sandboxKey: sandboxName }),
        nodeName,
        podIp,
        ...(podUid ? { podUid } : {}),
        agentNonce,
        image: runningImage,
        arch: currentArch,
        ...(nextBaseSnapshotKey ? { baseSnapshotKey: nextBaseSnapshotKey } : {}),
        sharedProxy: true,
      })
      // C9.4: keep strict 0 EKS API calls for same-base rollbacks; asynchronously patch annotation on base changes.
      if (nextBaseSnapshotKey && nextBaseSnapshotKey !== currentBaseSnapshotKey) {
        void k8s.patchAnnotations("pod", running.pod, { [BASE_SNAPSHOT_ANN]: nextBaseSnapshotKey }).catch(() => undefined)
      }

      const reportedBlobs = restoreBlobKeys(manifest)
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

  return {
    validateRestoreSnapshot,
    rollbackInPlace,
  }
}
