/**
 * Snapshot restore validation and fast in-pod rollback orchestration (`POST /v1/rollback?stream=1`).
 */
import { randomBytes } from "node:crypto"
import type { SandboxSpec } from "../../core/plugin.ts"
import { AgentRequestError, AgentUnavailableError, SharedProxyError } from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import { createBootStream } from "./claim.ts"
import type { K8sClient } from "./k8s.ts"
import { BASE_SNAPSHOT_ANN, type NitroSchedulerClient } from "./scheduler.ts"
import {
  buildNodeProxySessionPayload,
  buildRestoreParts,
  buildSnapshotSessionPayload,
  isTransientProxyError,
  proxySessionId,
  proxyTargetOf,
  randomPlaceholderAkid,
  type ActiveProxySession,
  type SharedProxyManager,
} from "./shared-proxies.ts"
import { AGENT_CERT_SHA256_ANN, AGENT_NONCE_ANN, parseSnapshotId, SHARED_PROXY_ANN, shortMessage, type NitroConfig, type NitroTransport, type SnapshotManifest } from "./types.ts"
import { fail, type KubeObject } from "./util.ts"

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
  for (const cand of [p?.metadata?.labels?.[ARCH_KEY], p?.spec?.nodeSelector?.["kubernetes.io/arch"], p?.metadata?.annotations?.[ARCH_KEY]]) {
    if (typeof cand === "string" && cand) return cand
  }
  return undefined
}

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
  readonly signBlobCacheUrl: (info: { readonly url: string; readonly key: string }, op: "GET" | "WARM" | "WARM:pin", key: string, expiresSeconds?: number, originUrl?: string) => string
  readonly buildDirectRestoreJson: (
    bucket: string,
    restore: SnapshotManifest | undefined,
    blobCacheInfo: { readonly url: string; readonly key: string } | null,
    extraLayers?: ReadonlyArray<never>,
    options?: { readonly targetNode?: string; readonly resolvePeerUrl?: (key: string) => string | undefined | Promise<string | undefined>; readonly expiresSeconds?: number },
  ) => Promise<string>
  readonly restoreBlobKeys: (restore?: SnapshotManifest) => string[]
}

export const createRollbackHandlers = (deps: RollbackDeps) => {
  const { config, aws, k8s, transport, clusterKey, schedulerClient, sharedProxies, get, loadBlobCacheInfo, buildDirectRestoreJson, restoreBlobKeys } = deps

  const validateRestoreSnapshot = async (snapshotId: string): Promise<void> => {
    const parsed = parseSnapshotId(snapshotId)
    if (!parsed) throw fail(`${snapshotId} is not a snapshot of the nitro provider`)
    if (parsed.kind === "disk") {
      throw fail(`${snapshotId} is a legacy EBS PVC disk snapshot and cannot be rolled back; only S3-backed snapshots (nitro:s3:...) support restore`)
    }
    const bucket = await aws.snapshotBucket()
    if (!(await aws.readSnapshotManifest(bucket, parsed.id, { bypassCache: true }))) {
      throw fail(`snapshot ${snapshotId} not found in s3://${bucket}`)
    }
  }

  const rollbackInPlace = async (
    running: {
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
      readonly companions: ReadonlyArray<string>
      readonly legacyDisk?: string
    },
    request: { readonly snapshotId: string; readonly spec: SandboxSpec; readonly getCompactBundle: () => Promise<string>; readonly onEvent?: (ev: string) => void },
  ): Promise<{ readonly restored: boolean } | null> => {
    if (!k8s || running.legacyDisk || config.disk !== "ephemeral") return null
    const parsed = parseSnapshotId(request.snapshotId)
    if (!parsed || parsed.kind !== "s3") return null

    const edgeSidecar = request.spec.sidecars.find((s) => s.name === "edge")
    if (request.spec.sidecars.some((s) => s.name !== "edge") || running.companions.length > 0) return null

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
    let certSha256 = running.certSha256 ?? metaHit?.certSha256

    if (!podIp || !agentNonce || !nodeName || !runningImage || sharedProxy === undefined || !certSha256) {
      const podObj =
        (sched?.waitForPod ? await sched.waitForPod(clusterKey, running.pod, () => true, 0).catch(() => null) : null) ??
        (await get("pod", running.pod).catch(() => null))
      if (podObj) {
        podIp ??= String(podObj.podIP ?? podObj.status?.podIP ?? "") || undefined
        agentNonce ??= String(podObj.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "") || undefined
        nodeName ??= typeof podObj.spec?.nodeName === "string" && podObj.spec.nodeName ? podObj.spec.nodeName : undefined
        podUid ??= String(podObj.metadata?.uid ?? podObj.uid ?? "") || undefined
        runningImage ??= podImageOf(podObj)
        runningArch ??= podArchOf(podObj)
        currentBaseSnapshotKey ??= typeof podObj.metadata?.annotations?.[BASE_SNAPSHOT_ANN] === "string" && podObj.metadata.annotations[BASE_SNAPSHOT_ANN] ? String(podObj.metadata.annotations[BASE_SNAPSHOT_ANN]) : undefined
        sharedProxy ??= podObj.metadata?.annotations?.[SHARED_PROXY_ANN] === "1"
        const rawCert = typeof podObj.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] === "string" ? podObj.metadata.annotations[AGENT_CERT_SHA256_ANN].trim().toLowerCase() : ""
        if (!certSha256 && /^[0-9a-f]{64}$/.test(rawCert)) certSha256 = rawCert
      }
    }
    if (!sharedProxy || !podIp || !agentNonce || !nodeName || !runningImage) return null

    const sharedProxyInfo = await sharedProxies.loadSharedProxyInfo().catch(() => null)
    const snapshotAdminKey = sharedProxyInfo ? (sharedProxyInfo.snapshotAdminKey ?? sharedProxyInfo.adminKey) : null
    if (!sharedProxyInfo || !snapshotAdminKey || !sharedProxyInfo.agentMasterKey || !sharedProxyInfo.snapshotSvcIp) return null
    if (edgeSidecar && (!sharedProxyInfo.edgeSvcIp || !sharedProxyInfo.adminKey)) return null
    if (request.spec.egress.length > 0 && (!sharedProxyInfo.egressSvcIp || !sharedProxyInfo.adminKey || !sharedProxyInfo.egressCaCert || !sharedProxyInfo.egressCaHash)) return null

    const agentResolved = await sharedProxies.resolveAgentTarget(running.pod, {
      pod: running.pod,
      boot: running.boot,
      expectedBoot: running.boot,
      nodeName,
      podIp,
      agentNonce,
      ...(certSha256 ? { certSha256 } : {}),
    })
    if (!agentResolved) return null

    const bucket = await aws.snapshotBucket()
    const manifest = await aws.readSnapshotManifest(bucket, parsed.id, { maxAgeMs: 5_000 })
    if (!manifest) throw fail(`snapshot ${request.snapshotId} not found in s3://${bucket}`)

    const defaultArch = config.platform.split("/")[1]!
    const currentArch = runningArch || defaultArch
    if (manifest.image !== runningImage || (manifest.arch || defaultArch) !== currentArch) return null

    const needsNodeProxy = Boolean(edgeSidecar || request.spec.egress.length > 0)
    const [snapProxy, nodeProxy] = await Promise.all([
      sharedProxies.lookupProxyForNode("snapshot-proxy", nodeName, undefined, 5_000),
      needsNodeProxy ? sharedProxies.lookupProxyForNode("node-proxy", nodeName, undefined, 5_000) : Promise.resolve(null),
    ])
    if (!snapProxy || (needsNodeProxy && !nodeProxy)) return null

    const blobCacheInfo = await loadBlobCacheInfo().catch(() => null)
    const [directRestoreJson, bundleB64, sharedEgressRoutes] = await Promise.all([
      buildDirectRestoreJson(bucket, manifest, blobCacheInfo, [], { targetNode: nodeName }),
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
    const existingAkid = (prevNodeSession?.payload?.edge as Record<string, any> | undefined)?.aws?.placeholderAkid as string | undefined
    const placeholderAkid = edgeSidecar ? (existingAkid || randomPlaceholderAkid()) : undefined
    const effectiveEnv = placeholderAkid && request.spec.env.AWS_ACCESS_KEY_ID
      ? { ...request.spec.env, AWS_ACCESS_KEY_ID: placeholderAkid }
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
      const prevPeople = (prevNodeSession?.payload?.edge as Record<string, any> | undefined)?.github?.people as Record<string, { readonly token: string; readonly login: string }> | undefined
      const nextEdge = nodePayload.edge as Record<string, any> | undefined
      if (prevPeople && nextEdge) {
        nextEdge.github ??= { domains: [], people: {} }
        nextEdge.github.people ??= {}
        for (const [person, creds] of Object.entries(prevPeople)) {
          if (!(person in nextEdge.github.people)) nextEdge.github.people[person] = creds
        }
      }
      // And the edge tokens of people let in since, for token exchanges.
      const prevEdgeTokens = (prevNodeSession?.payload?.edge as Record<string, any> | undefined)?.exchange?.people as Record<string, string> | undefined
      if (prevEdgeTokens && nextEdge?.exchange) {
        nextEdge.exchange.people ??= {}
        for (const [person, token] of Object.entries(prevEdgeTokens)) {
          if (!(person in nextEdge.exchange.people)) nextEdge.exchange.people[person] = token
        }
      }
    }

    const snapTarget = proxyTargetOf(snapProxy, 8081, sharedProxyInfo.systemNamespace)
    const nodeTarget = nodeProxy ? proxyTargetOf(nodeProxy, 8445, sharedProxyInfo.systemNamespace) : null
    const writes = [
      { role: "snapshot-proxy" as const, target: snapTarget, payload: snapPayload, prev: prevSnapSession, map: sharedProxies.activeSnapshotSessions, written: false },
      ...(nodeTarget && nodePayload ? [{ role: "node-proxy" as const, target: nodeTarget, payload: nodePayload, prev: prevNodeSession, map: sharedProxies.activeNodeSessions, written: false }] : []),
    ]

    const restorePreviousSessions = async () => {
      await Promise.all(
        writes
          .filter((w) => w.written && w.prev)
          .map((w) => sharedProxies.withProxyAuthRetry(w.role, (_info, client) => client.putSession(w.target, sid, w.prev!.payload)).catch(() => undefined)),
      )
      for (const w of writes) {
        if (w.prev) w.map.set(sid, w.prev)
        else w.map.delete(sid)
      }
    }

    const regBackoffs = [100, 200, 300, 500]
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          await Promise.all(
            writes.filter((w) => !w.written).map((w) =>
              sharedProxies.withProxyAuthRetry(w.role, (_info, c) => c.putSession(w.target, sid, w.payload)).then(() => { w.written = true }),
            ),
          )
          break
        } catch (cause) {
          if (!isTransientProxyError(cause) || attempt >= regBackoffs.length) throw cause
          await transport.sleep(regBackoffs[attempt]!)
        }
      }
    } catch {
      await restorePreviousSessions()
      return null
    }

    const restoreParts = buildRestoreParts(manifest)
    const rollbackHosts: string[] = []
    if (edgeSidecar && sharedProxyInfo.edgeSvcIp) rollbackHosts.push(`${sharedProxyInfo.edgeSvcIp} edge # sbx-nitro`)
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

    const ac = new AbortController()
    const stream = createBootStream(() => ac.abort())
    let streamRes: Awaited<ReturnType<typeof agentResolved.client.rollbackStream>>
    try {
      streamRes = await agentResolved.client.rollbackStream(
        agentResolved.target,
        payload,
        (rawLine) => {
          const line = rawLine.replace(/\r$/, "")
          if (line === "S:ready" || line === "S:failed" || line.startsWith("S:failed:")) {
            stream.pushLine(line)
            stream.finish()
          } else if (line.startsWith("S:") || line.startsWith("E:") || line.startsWith("P:")) {
            stream.pushLine(line)
          }
        },
        ac.signal,
      )
    } catch (cause) {
      await restorePreviousSessions()
      if (cause instanceof AgentRequestError && cause.status === 401) await sharedProxies.refreshSharedProxyInfoOn401().catch(() => null)
      if (cause instanceof AgentUnavailableError || (cause instanceof AgentRequestError && [401, 403, 404, 405, 501].includes(cause.status))) {
        return null
      }
      throw fail(`in-pod rollback failed: ${shortMessage(cause)}`)
    }
    if (streamRes.status === 409) {
      await restorePreviousSessions()
      throw fail(`in-pod rollback conflict on ${running.pod} (HTTP 409)`)
    }

    const doneSettled = streamRes.done.then(
      () => stream.finish(),
      (cause) => stream.finish({ ok: false, error: `in-pod rollback stream error: ${shortMessage(cause)}` }),
    )
    const outcome = await stream.consume((line) => request.onEvent?.(line), { timeoutSeconds: 600 })
    ac.abort()
    await doneSettled

    if (outcome.ok && !outcome.eof) {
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
        // C9.3: revoke stale node-proxy session when [aws]/[egress] are disabled.
        sharedProxies.activeNodeSessions.delete(sid)
        if (sharedProxyInfo.adminKey) {
          const staleNodeProxy = await sharedProxies.lookupProxyForNode("node-proxy", nodeName, undefined, 0).catch(() => null)
          if (staleNodeProxy) {
            const target = proxyTargetOf(staleNodeProxy, 8445, sharedProxyInfo.systemNamespace)
            try {
              await sharedProxies.withProxyAuthRetry("node-proxy", (_info, client) => client.deleteSession(target, sid))
            } catch {
              // Stale node-proxy session cleanup is best-effort once rollback succeeded.
            }
          }
        }
      }

      const nextBaseSnapshotKey = manifest.base?.dataKey ?? manifest.dataKey
      const pinnedCert = streamRes.certSha256 ?? agentResolved.target.certSha256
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
        ...(pinnedCert ? { certSha256: pinnedCert } : {}),
      })
      if (nextBaseSnapshotKey && nextBaseSnapshotKey !== currentBaseSnapshotKey) {
        void k8s.patchAnnotations("pod", running.pod, { [BASE_SNAPSHOT_ANN]: nextBaseSnapshotKey }).catch(() => undefined)
      }
      const reportedBlobs = restoreBlobKeys(manifest)
      if (sched && reportedBlobs.length) sched.report(clusterKey, { nodeName, blobs: reportedBlobs, releaseLease: false })
      return { restored: true }
    }

    if (outcome.error?.startsWith("S:failed")) throw fail(`in-pod rollback ${outcome.error.slice(2)}`)
    if (outcome.error?.includes("timed out")) throw fail("in-pod rollback timed out after 600s")
    if (outcome.error) throw fail(outcome.error)
    throw fail("in-pod rollback stream ended before ready")
  }

  return { validateRestoreSnapshot, rollbackInPlace }
}
