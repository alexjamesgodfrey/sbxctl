/**
 * Warm-standby and keyed-hold claiming for AWS Nitro:
 * - Fast zero-EKS agent claim (`/v1/claim-session` with async `PATCH /pods/<name>`)
 * - K8s-PATCH standby claim fallback (custom companion sidecars or Topology C WS `--claim`)
 * - Keyed reservation hold claiming and Pending slot watch loop
 */
import { randomBytes } from "node:crypto"
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import type { CreateRequest } from "../../core/provider.ts"
import { AgentRequestError, AgentUnavailableError, derivePodAgentToken, type AgentTarget } from "./agent-client.ts"
import { assembleClaimPayload, createBootStream, deliverWsClaim, type BootStream } from "./claim.ts"
import type { Running } from "./cluster.ts"
import { imageHasCurrentNfsAbi } from "./images.ts"
import { KubeStatusError, type K8sClient } from "./k8s.ts"
import { SBX_NFS_ABI } from "./nfs-image.ts"
import { BOOT, BOOTED, NFS_ABI, ROLE, RUNTIME_CFG_HASH, SANDBOX, STANDBY_CFG } from "./pods.ts"
import {
  BASE_SNAPSHOT_ANN,
  isHoldLabelMatch,
  isReadyHoldMatch,
  isReadyStandbyMatch,
  isStandbyLabelMatch,
  type NitroSchedulerClient,
  type PlanCreateRequest,
  type ProxyPodInfo,
} from "./scheduler.ts"
import { metaToRunning, type SharedProxyInfo, type SharedProxyManager } from "./shared-proxies.ts"
import { AGENT_CERT_SHA256_ANN, AGENT_NONCE_ANN, OWNER, RESERVATION_KEY, SHARED_PROXY_ANN, shortMessage, type NitroConfig, type SnapshotManifest } from "./types.ts"
import { escapeJsonPointer, fail, settled, type KubeObject } from "./util.ts"

export interface PendingClaimPatch {
  readonly boot: string
  readonly sandboxKey: string
  cancelled: boolean
  promise: Promise<void>
}

export interface CompanionBatch {
  readonly companionServices: ReadonlyArray<KubeObject>
  readonly companionPodNames: ReadonlyArray<string>
  readonly secretPromises: ReadonlyMap<string, Promise<KubeObject>>
  readonly chainedPodPs: ReadonlyArray<Promise<KubeObject>>
}

export interface ProxyMapSet {
  nodeProxyByNode: Record<string, ProxyPodInfo>
  snapshotProxyByNode: Record<string, ProxyPodInfo>
  blobCacheByNode: Record<string, ProxyPodInfo>
}

export const mergeProxyMaps = (dest: ProxyMapSet, src: Partial<ProxyMapSet>): void => {
  if (src.nodeProxyByNode && Object.keys(src.nodeProxyByNode).length) dest.nodeProxyByNode = src.nodeProxyByNode
  if (src.snapshotProxyByNode && Object.keys(src.snapshotProxyByNode).length) dest.snapshotProxyByNode = src.snapshotProxyByNode
  if (src.blobCacheByNode && Object.keys(src.blobCacheByNode).length) dest.blobCacheByNode = src.blobCacheByNode
}

export interface StandbyClaimContext {
  readonly sandbox: {
    readonly config: NitroConfig
    readonly ns: string
    readonly clusterKey: string
    readonly request: CreateRequest
    readonly pod: string
    readonly boot: string
    readonly first: boolean
    readonly image: string
    readonly arch: string
    readonly legacyDisk?: string
    readonly reserveKey?: string
    readonly restore?: SnapshotManifest
    readonly baseSnapshotKey?: string
    readonly reportedBlobs: ReadonlyArray<string>
    readonly lifetime: number
    readonly effectiveEnv: Readonly<Record<string, string>>
    readonly placeholderAkid?: string
    readonly edgeSidecar?: SidecarSpec
    readonly customSidecars: ReadonlyArray<SidecarSpec>
    readonly builtCustomSidecars: ReadonlyArray<ReadonlyArray<KubeObject>>
    readonly extraCaCerts?: ReadonlyArray<string>
    readonly sharedEgressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
    readonly prefetchedSecrets: ReadonlyMap<string, Readonly<Record<string, string>>>
    readonly restoreParts: { readonly restoreJson: string; readonly restoreMetaJson: string }
  }
  readonly proxy: {
    readonly sharedProxyInfo: SharedProxyInfo
    readonly useSharedSnapshotProxy: boolean
    readonly useSharedNodeProxy: boolean
    readonly hasAgentGateway: boolean
    readonly proxyMaps: ProxyMapSet
  }
  readonly plan: {
    readonly standbyPods: ReadonlyArray<KubeObject>
    readonly holdPods: ReadonlyArray<KubeObject>
    readonly planReq: PlanCreateRequest
    readonly standbyOrderIndex: ReadonlyMap<string, number>
    readonly holdOrderIndex: ReadonlyMap<string, number>
    readonly targetNode?: string
    readonly activeStandbyLeaseRef: { current?: string }
  }
  readonly deps: {
    readonly k8s: K8sClient
    readonly sched: NitroSchedulerClient | null
    readonly sharedProxies: SharedProxyManager
    readonly pendingClaimPatches: Map<string, PendingClaimPatch>
    readonly listPods: (labelSelector: string) => Promise<KubeObject[]>
    readonly buildDirectRestoreForNode: (targetNodeName?: string, expiresSeconds?: number) => Promise<string>
    readonly applyCustomCompanions: (next: ReadonlyArray<KubeObject>) => CompanionBatch
    readonly fence: (pod: string) => KubeObject
    readonly withPreferNode: (obj: KubeObject, nodeName?: string) => KubeObject
    readonly registerPodSessions: (opts: {
      readonly podName: string
      readonly podUid: string
      readonly podIp: string
      readonly nodeName: string
      readonly snapToken: string
      readonly exitId: string
      readonly registerSnapshot: boolean
      readonly registerNode: boolean
    }) => Promise<unknown>
    readonly runPodExec: (
      podName: string,
      container: string,
      commandVec: ReadonlyArray<string>,
      options: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void; maxRetries?: number },
    ) => Promise<ExecResult>
    readonly releaseActiveStandbyLease: (candName?: string) => void
    readonly releaseAllEvictLeases: () => void
    readonly setCleanupRunningRef: (running: Running | undefined) => void
    readonly announce: (message: string) => void
  }
}

export type StandbyClaimOutcome =
  | { readonly kind: "running"; readonly running: Running }
  | { readonly kind: "hold"; readonly claimedHoldPod: string; readonly claimedHoldNode?: string }
  | { readonly kind: "cold" }

const isPatchConflict = (err: unknown): boolean =>
  err instanceof KubeStatusError && (err.status === 404 || err.status === 409 || err.status === 422)

const newestFirst = (items: ReadonlyArray<KubeObject>) =>
  [...items].sort((a, b) => Date.parse(String(b.metadata?.creationTimestamp ?? "")) - Date.parse(String(a.metadata?.creationTimestamp ?? "")))

export const buildClaimPatchOps = (opts: {
  readonly fromRole: "standby" | "reservation" | "staging"
  readonly toRole: "sandbox" | "claimed"
  readonly pod: string
  readonly boot?: string
  readonly annotations?: Readonly<Record<string, string>>
  readonly resourceVersion?: string
}) => [
  ...(opts.resourceVersion !== undefined ? [{ op: "test", path: "/metadata/resourceVersion", value: opts.resourceVersion }] : []),
  { op: "test", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: opts.fromRole },
  { op: "replace", path: `/metadata/labels/${escapeJsonPointer(ROLE)}`, value: opts.toRole },
  { op: "add", path: `/metadata/labels/${escapeJsonPointer(SANDBOX)}`, value: opts.pod },
  ...(opts.boot !== undefined ? [{ op: "add", path: `/metadata/labels/${escapeJsonPointer(BOOT)}`, value: opts.boot }] : []),
  ...Object.entries(opts.annotations ?? {}).map(([ak, av]) => ({
    op: "add",
    path: `/metadata/annotations/${escapeJsonPointer(ak)}`,
    value: av,
  })),
]

export const claimStandbyOrHold = async (ctx: StandbyClaimContext): Promise<StandbyClaimOutcome> => {
  const { sandbox: sb, proxy, plan, deps } = ctx
  const { config, ns, clusterKey, request, pod, boot, first, image, arch, legacyDisk, reserveKey, restore, baseSnapshotKey, reportedBlobs } = sb
  const { sharedProxyInfo, useSharedSnapshotProxy, useSharedNodeProxy, hasAgentGateway, proxyMaps } = proxy
  const { k8s, sched, sharedProxies, pendingClaimPatches, releaseActiveStandbyLease, releaseAllEvictLeases, setCleanupRunningRef } = deps

  let claimedPod: string | null = null
  let claimedNode: string | undefined
  let claimedStandbyObj: KubeObject | undefined
  let claimedHoldPod: string | null = null
  let claimedHoldNode: string | undefined
  let agentGatewayUnavailable = false
  let claimedReserveToken: string | undefined
  let claimedAgentTarget: AgentTarget | undefined
  let claimedCertSha256: string | undefined

  const sortByOrder = (items: ReadonlyArray<KubeObject>, order: ReadonlyMap<string, number>) => {
    const baseSorted = newestFirst(items)
    return order.size
      ? baseSorted.sort((a, b) => (order.get(String(a.metadata?.name ?? "")) ?? 1e9) - (order.get(String(b.metadata?.name ?? "")) ?? 1e9))
      : baseSorted
  }

  const releaseStandbyAttempt = (candName: string) => {
    if (candName === plan.activeStandbyLeaseRef.current) releaseActiveStandbyLease(candName)
    else releaseActiveStandbyLease()
  }

  const markClaimedStandbyLeases = (candName: string) => {
    if (candName === plan.activeStandbyLeaseRef.current) plan.activeStandbyLeaseRef.current = undefined
    else releaseActiveStandbyLease()
    releaseAllEvictLeases()
  }

  const currentSharedProxyInfo = () => sharedProxies.getSharedProxyInfo() ?? sharedProxyInfo
  const currentMasterKey = () => currentSharedProxyInfo().agentMasterKey!
  const buildStandbyAgentTarget = (candName: string, candNode: string, candIp: string, candNonce: string, certSha256?: string): AgentTarget => {
    const infoNow = currentSharedProxyInfo()
    const { podToken } = derivePodAgentToken(infoNow.agentMasterKey!, ns, candName, candNonce)
    const sameNodeProxy = proxyMaps.nodeProxyByNode[candNode]
    const proxyRec =
      (sameNodeProxy?.ready && sameNodeProxy.podIp ? sameNodeProxy : undefined) ??
      sharedProxies.pickReadyNodeProxy(candNode) ??
      sameNodeProxy
    const nodeInternalIp =
      sched?.getNodeInternalIp?.(clusterKey, candNode) ??
      proxyRec?.nodeInternalIp ??
      sharedProxies.lastNodeInternalIpByNode[candNode]
    const gatewayNs = proxyRec?.namespace ?? infoNow.systemNamespace ?? undefined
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

  const buildStandbyClaimAnnotations = (companionsCount: number, certSha256?: string) => ({
    ...(first ? { [BOOTED]: boot } : {}),
    ...(baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: baseSnapshotKey } : {}),
    ...(certSha256 ? { [AGENT_CERT_SHA256_ANN]: certSha256 } : {}),
    [SHARED_PROXY_ANN]: companionsCount > 0 ? "companions" : "1",
  })

  const buildPayloadForNode = (opts: {
    readonly exitId: string
    readonly snapToken: string
    readonly directRestoreJson: string
    readonly bundleB64?: string
    readonly serviceIps?: ReadonlyMap<string, string>
  }) =>
    assembleClaimPayload({
      pod,
      sidecars: request.spec.sidecars,
      sharedProxyInfo: currentSharedProxyInfo(),
      ...(sb.sharedEgressRoutes ? { sharedEgressRoutes: sb.sharedEgressRoutes } : {}),
      ...(sb.extraCaCerts?.length ? { extraCaCerts: sb.extraCaCerts } : {}),
      useSharedNode: useSharedNodeProxy,
      useSharedSnap: useSharedSnapshotProxy,
      ...(opts.serviceIps ? { serviceIps: opts.serviceIps } : {}),
      diskMode: "ephemeral",
      diskGib: config.diskGiB,
      exitId: opts.exitId,
      restoreCompression: restore?.compression ?? "",
      restoreJson: sb.restoreParts.restoreJson,
      restoreMetaJson: sb.restoreParts.restoreMetaJson,
      timeoutSeconds: request.timeoutSeconds,
      token: opts.snapToken,
      directRestoreJson: opts.directRestoreJson,
      ...(config.snapshotFormat !== "auto" ? { snapshotFormat: config.snapshotFormat } : {}),
      ...(opts.bundleB64 ? { bundleB64: opts.bundleB64 } : {}),
      env: sb.effectiveEnv,
      command: request.command,
    })

  const tryClaimStandbyViaAgent = async (pods: ReadonlyArray<KubeObject>): Promise<Running | null> => {
    if (config.disk !== "ephemeral" || legacyDisk || sb.customSidecars.length > 0) return null
    const nowMs = Date.now()
    const agentCandidates = sortByOrder(pods.filter((item) => isReadyStandbyMatch(item, plan.planReq, nowMs)), plan.standbyOrderIndex).filter((cand) => {
      const candNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : ""
      return Boolean(cand.metadata?.annotations?.[AGENT_NONCE_ANN] && cand.status?.podIP && candNode && proxyMaps.snapshotProxyByNode[candNode]?.podIp)
    })
    if (!agentCandidates.length) return null

    const firstNode = String(agentCandidates[0]!.spec?.nodeName ?? "")
    const [bundleB64] = await Promise.all([
      request.getCompactBundle ? request.getCompactBundle() : Promise.resolve(undefined),
      firstNode
        ? sharedProxies
            .warmTransportForNode(firstNode, {
              needSnapshot: true,
              needNode: Boolean(sb.edgeSidecar || sb.sharedEgressRoutes),
              snapshotProxyByNode: proxyMaps.snapshotProxyByNode,
              nodeProxyByNode: proxyMaps.nodeProxyByNode,
            })
            .catch(() => undefined)
        : Promise.resolve(),
    ])
    const infoNow = currentSharedProxyInfo()
    const client = sharedProxies.getAgentClient(infoNow.agentMasterKey!)

    for (const cand of agentCandidates) {
      const candName = String(cand.metadata?.name ?? "")
      const candNode = String(cand.spec?.nodeName ?? "")
      const candIp = String(cand.status?.podIP ?? "")
      const candUid = String(cand.metadata?.uid ?? "")
      const candNonce = String(cand.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "")
      if (!candName || !candNode || !candIp || !candNonce) continue
      if ((sb.edgeSidecar || sb.sharedEgressRoutes) && !proxyMaps.nodeProxyByNode[candNode]?.podIp) continue

      const existingCert = String(cand.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] ?? "").trim().toLowerCase()
      let certSha256 = /^[0-9a-f]{64}$/.test(existingCert) ? existingCert : undefined
      const snapToken = randomBytes(32).toString("hex")
      const exitId = `${candName}-${boot}-exit`
      const candDirectRestoreJson = await deps.buildDirectRestoreForNode(candNode)
      const claimPayloadObj = buildPayloadForNode({ exitId, snapToken, directRestoreJson: candDirectRestoreJson, ...(bundleB64 ? { bundleB64 } : {}) })

      const target = buildStandbyAgentTarget(candName, candNode, candIp, candNonce, certSha256)
      const claimAc = new AbortController()
      const bootStream = createBootStream(() => claimAc.abort())
      const sameNodeProxy = proxyMaps.nodeProxyByNode[candNode]
      const hasSameNodeProxy = Boolean(sameNodeProxy?.ready && sameNodeProxy.podIp && sameNodeProxy.podName)
      const preparedNode =
        useSharedNodeProxy && infoNow.adminKey
          ? await sharedProxies.prepareNodeProxySession({
              podName: candName,
              podUid: candUid,
              podIp: candIp,
              boot,
              sandboxName: request.name,
              lifetimeSeconds: sb.lifetime,
              ...(sb.edgeSidecar ? { edgeSidecar: sb.edgeSidecar } : {}),
              ...(sb.placeholderAkid ? { placeholderAkid: sb.placeholderAkid } : {}),
              ...(sb.sharedEgressRoutes ? { egressRoutes: sb.sharedEgressRoutes } : {}),
              prefetchedSecrets: sb.prefetchedSecrets,
            })
          : null
      const autoStart = !Boolean(restore || candDirectRestoreJson) && (!preparedNode || hasSameNodeProxy)

      let claimDone: Promise<void>
      let sessionRegistered = false
      let agentStarted = false
      try {
        const push = (line: string) => bootStream.pushLine(line)
        let fellBack = typeof client.claimWithSession !== "function"
        if (!fellBack) {
          const sRes = await client.claimWithSession(target, {
            claim: { ...claimPayloadObj, deferStart: true },
            ...(preparedNode && infoNow.adminKey && hasSameNodeProxy && sameNodeProxy?.podName
              ? { sessionId: preparedNode.sessionId, session: preparedNode.payload, adminKey: infoNow.adminKey, expectedGatewayPodName: sameNodeProxy.podName }
              : {}),
            autoStart,
            onLine: push,
            signal: claimAc.signal,
          })
          if (sRes.status === 409) {
            if (candName === plan.activeStandbyLeaseRef.current) releaseActiveStandbyLease(candName)
            continue
          }
          if (sRes.status === 404) fellBack = true
          else {
            claimDone = sRes.done
            sessionRegistered = sRes.sessionRegistered
            agentStarted = sRes.agentStarted
            if (sRes.certSha256) certSha256 = sRes.certSha256
          }
        }
        if (fellBack) {
          const legacyRes = await client.claimStream(target, { ...claimPayloadObj, deferStart: true }, push, claimAc.signal)
          if (legacyRes.status === 409) {
            if (candName === plan.activeStandbyLeaseRef.current) releaseActiveStandbyLease(candName)
            continue
          }
          claimDone = legacyRes.done
          if (legacyRes.certSha256) certSha256 = legacyRes.certSha256
        }
      } catch (cause) {
        if (cause instanceof AgentUnavailableError) {
          agentGatewayUnavailable = true
          return null
        }
        releaseStandbyAttempt(candName)
        if (cause instanceof AgentRequestError && cause.status === 401) {
          await sharedProxies.refreshSharedProxyInfoOn401().catch(() => null)
          return null
        }
        if (typeof client.abortClaim === "function") await client.abortClaim(target).catch(() => undefined)
        throw cause
      }

      markClaimedStandbyLeases(candName)
      void claimDone!.then(
        () => bootStream.finish({ ok: true }),
        (err) => bootStream.finish({ ok: false, error: shortMessage(err) }),
      )

      const claimAnnotations = buildStandbyClaimAnnotations(0, certSha256)
      const targetWithCert = certSha256 && !target.certSha256 ? { ...target, certSha256 } : target
      const patchP = k8s
        .patchJson("pod", candName, buildClaimPatchOps({ fromRole: "standby", toRole: "sandbox", pod, boot, annotations: claimAnnotations }))
        .then((patched) => {
          if (patched.metadata?.deletionTimestamp) throw fail(`claimed standby pod ${candName} is terminating`)
          return patched
        })

      const pendingPatch: PendingClaimPatch = { boot, sandboxKey: pod, cancelled: false, promise: Promise.resolve() }
      pendingClaimPatches.set(candName, pendingPatch)

      if (sched) {
        sched.upsertPod(clusterKey, {
          ...cand,
          metadata: {
            ...cand.metadata,
            labels: { ...(cand.metadata?.labels ?? {}), [ROLE]: "sandbox", [SANDBOX]: pod, [BOOT]: boot },
            annotations: { ...(cand.metadata?.annotations ?? {}), ...claimAnnotations },
          },
        })
      }

      const candNfsAbi =
        (typeof cand.metadata?.annotations?.[NFS_ABI] === "string" && cand.metadata.annotations[NFS_ABI]
          ? String(cand.metadata.annotations[NFS_ABI])
          : undefined) ?? (imageHasCurrentNfsAbi(image) ? SBX_NFS_ABI : undefined)
      const meta = {
        podName: candName,
        boot,
        sandboxKey: pod,
        nodeName: candNode,
        podIp: candIp,
        ...(candUid ? { podUid: candUid } : {}),
        agentNonce: candNonce,
        ...(certSha256 ? { certSha256 } : {}),
        image,
        arch,
        ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
        ...(candNfsAbi ? { nfsAbi: candNfsAbi } : {}),
        sharedProxy: true,
        hasCustomSidecars: false,
      }
      const running: Running = {
        ...metaToRunning(meta, { bundleDelivered: Boolean(bundleB64) }),
        ...(bundleB64 ? { bootStream } : {}),
      }
      setCleanupRunningRef(running)

      if (sessionRegistered && preparedNode) {
        sharedProxies.recordActiveNodeSession({
          sessionId: preparedNode.sessionId,
          podName: candName,
          podUid: candUid,
          sandboxKey: pod,
          nodeName: candNode,
          payload: preparedNode.payload,
        })
      }

      const regSettledP = settled(
        deps.registerPodSessions({
          podName: candName,
          podUid: candUid,
          podIp: candIp,
          nodeName: candNode,
          snapToken,
          exitId,
          registerSnapshot: true,
          registerNode: useSharedNodeProxy && !sessionRegistered,
        }),
      )

      type PatchOutcome = { readonly ok: true; readonly pod: KubeObject } | { readonly ok: false; readonly error: unknown } | null
      let patchOutcome: PatchOutcome = null
      let cleanupPromise: Promise<void> | null = null

      const runCleanupOnce = (opts: { readonly deletePod: boolean; readonly abortAgentClaim?: boolean }): Promise<void> => {
        if (cleanupPromise) return cleanupPromise
        pendingPatch.cancelled = true
        if (pendingClaimPatches.get(candName) === pendingPatch) pendingClaimPatches.delete(candName)
        return (cleanupPromise = (async () => {
          claimAc.abort()
          const resolvedPatch = patchOutcome ?? await patchP.then(
            (patched) => ({ ok: true as const, pod: patched }),
            (error) => ({ ok: false as const, error }),
          )
          patchOutcome = resolvedPatch
          await regSettledP
          if (opts.abortAgentClaim && typeof client.abortClaim === "function") {
            await client.abortClaim(targetWithCert).catch(() => undefined)
          }
          sched?.releaseStandbyLease(clusterKey, candName, pod)
          let mayDeletePod = resolvedPatch.ok ? true : opts.deletePod && !isPatchConflict(resolvedPatch.error)
          if (!resolvedPatch.ok) {
            const curPod = await k8s.get("pod", candName).catch(() => null)
            const owner = curPod?.metadata?.labels?.[SANDBOX]
            if (owner) mayDeletePod = owner === pod
            else if (isPatchConflict(resolvedPatch.error)) mayDeletePod = false
          }
          await Promise.all([
            mayDeletePod ? k8s.deleteOne("pod", candName, { ignoreNotFound: true, wait: false }).catch(() => undefined) : Promise.resolve(),
            sharedProxies.cleanupProxySessionsFor(pod, running).catch(() => undefined),
          ])
          if (sharedProxies.podRuntimeMeta.get(candName)?.boot === boot) sharedProxies.podRuntimeMeta.delete(candName)
          setCleanupRunningRef(undefined)
          if (sched) {
            if (mayDeletePod) sched.removePod(clusterKey, candName)
            sched.invalidate(clusterKey, pod)
          }
        })())
      }

      pendingPatch.promise = patchP.then(
        (patched) => {
          patchOutcome = { ok: true, pod: patched }
          if (pendingClaimPatches.get(candName) === pendingPatch) pendingClaimPatches.delete(candName)
          if (pendingPatch.cancelled) return
          sched?.report(clusterKey, { podName: pod, nodeName: candNode, image, ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}), pod: patched })
        },
        (err) => {
          patchOutcome = { ok: false, error: err }
          if (pendingClaimPatches.get(candName) === pendingPatch) pendingClaimPatches.delete(candName)
          if (pendingPatch.cancelled) return
          bootStream.finish({ ok: false, error: `updating claimed standby pod ${candName}: ${shortMessage(err)}` })
          void runCleanupOnce({ deletePod: !isPatchConflict(err), abortAgentClaim: !agentStarted })
        },
      )

      const assertHealthy = async (opts: { readonly abortAgentClaim: boolean; readonly awaitPatch?: boolean }) => {
        const regRes = await regSettledP
        if (!regRes.ok) {
          await runCleanupOnce({ deletePod: !(patchOutcome && !patchOutcome.ok && isPatchConflict(patchOutcome.error)), abortAgentClaim: opts.abortAgentClaim })
          throw regRes.error
        }
        if (opts.awaitPatch) {
          try {
            await patchP
          } catch (cause) {
            await runCleanupOnce({ deletePod: !isPatchConflict(cause), abortAgentClaim: opts.abortAgentClaim })
            throw fail(`updating claimed standby pod ${candName}: ${shortMessage(cause)}`)
          }
        }
        if (cleanupPromise || (patchOutcome && !patchOutcome.ok)) {
          const err = patchOutcome && !patchOutcome.ok ? patchOutcome.error : fail("standby claim aborted")
          await runCleanupOnce({ deletePod: !isPatchConflict(err), abortAgentClaim: opts.abortAgentClaim })
          throw fail(`updating claimed standby pod ${candName}: ${shortMessage(err)}`)
        }
      }

      if (agentStarted) {
        void regSettledP.then((regRes) => {
          if (!regRes.ok && !cleanupPromise) {
            bootStream.finish({ ok: false, error: shortMessage(regRes.error) })
            void runCleanupOnce({ deletePod: !(patchOutcome && !patchOutcome.ok && isPatchConflict(patchOutcome.error)), abortAgentClaim: false })
          }
        })
      } else {
        await assertHealthy({ abortAgentClaim: true })
        try {
          if (typeof client.startStandby === "function") await client.startStandby(targetWithCert, { signal: claimAc.signal })
        } catch (cause) {
          await runCleanupOnce({ deletePod: true, abortAgentClaim: true })
          throw cause
        }
        await assertHealthy({ abortAgentClaim: true })
      }

      sharedProxies.podRuntimeMeta.set(candName, meta)
      if (!bundleB64) {
        await assertHealthy({ abortAgentClaim: !agentStarted, awaitPatch: true })
        return running
      }
      bootStream.setFinalize(() => assertHealthy({ abortAgentClaim: !agentStarted }))
      return running
    }
    return null
  }

  const tryClaimStandby = async (pods: ReadonlyArray<KubeObject>): Promise<boolean> => {
    if (config.disk !== "ephemeral" || legacyDisk) return false
    const candidates = sortByOrder(pods.filter((item) => isReadyStandbyMatch(item, plan.planReq, Date.now())), plan.standbyOrderIndex)
    if (!candidates.length) {
      releaseActiveStandbyLease()
      return false
    }
    const client = hasAgentGateway ? sharedProxies.getAgentClient(currentMasterKey()) : null
    for (const cand of candidates) {
      const candName = String(cand.metadata?.name ?? "")
      const rv = String(cand.metadata?.resourceVersion ?? "")
      if (!candName || !rv) continue
      const candNonce = String(cand.metadata?.annotations?.[AGENT_NONCE_ANN] ?? "")
      const candIp = String(cand.status?.podIP ?? "")
      const candNode = String(cand.spec?.nodeName ?? "")
      const existingCert = String(cand.metadata?.annotations?.[AGENT_CERT_SHA256_ANN] ?? "").trim().toLowerCase()
      let candCertSha256 = /^[0-9a-f]{64}$/.test(existingCert) ? existingCert : undefined

      let reservedToken: string | undefined
      let agentTarget: AgentTarget | undefined
      if (client && typeof client.reserveStandby === "function" && !agentGatewayUnavailable && candNonce && candIp && candNode) {
        agentTarget = buildStandbyAgentTarget(candName, candNode, candIp, candNonce, candCertSha256)
        const tok = randomBytes(16).toString("hex")
        try {
          const res = await client.reserveStandby(agentTarget, tok)
          if (res.status === 409) {
            if (candName === plan.activeStandbyLeaseRef.current) releaseActiveStandbyLease(candName)
            continue
          }
          if (res.certSha256) {
            candCertSha256 = res.certSha256
            agentTarget = { ...agentTarget, certSha256: res.certSha256 }
          }
          reservedToken = tok
        } catch (cause) {
          if (cause instanceof AgentUnavailableError) {
            agentGatewayUnavailable = true
            agentTarget = undefined
          } else {
            releaseStandbyAttempt(candName)
            throw cause
          }
        }
      }

      try {
        const annotations = buildStandbyClaimAnnotations(sb.customSidecars.length, candCertSha256)
        const patched = await k8s.patchJson("pod", candName, buildClaimPatchOps({ fromRole: "standby", toRole: "sandbox", pod, boot, annotations, resourceVersion: rv }))
        markClaimedStandbyLeases(candName)
        claimedPod = candName
        claimedNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
        claimedStandbyObj = patched
        claimedReserveToken = reservedToken
        claimedAgentTarget = agentTarget
        claimedCertSha256 = candCertSha256
        sched?.upsertPod(clusterKey, patched)
        return true
      } catch (cause) {
        if (reservedToken && agentTarget && typeof client?.abortClaim === "function") await client.abortClaim(agentTarget).catch(() => undefined)
        if (candName === plan.activeStandbyLeaseRef.current) releaseActiveStandbyLease(candName)
        if (isPatchConflict(cause)) {
          if (cause instanceof KubeStatusError && cause.status === 404) sched?.removePod(clusterKey, candName)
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
    const candidates = sortByOrder(pods.filter((item) => isReadyHoldMatch(item, plan.planReq, Date.now())), plan.holdOrderIndex)
    for (const cand of candidates) {
      const candName = String(cand.metadata?.name ?? "")
      const rv = String(cand.metadata?.resourceVersion ?? "")
      if (!candName || !rv) continue
      try {
        await k8s.patchJson("pod", candName, buildClaimPatchOps({ fromRole: "reservation", toRole: "claimed", pod, resourceVersion: rv }))
        claimedHoldPod = candName
        claimedHoldNode = cand.spec?.nodeName ? String(cand.spec.nodeName) : undefined
        sched?.removePod(clusterKey, candName)
        return true
      } catch (cause) {
        if (isPatchConflict(cause)) {
          if (cause instanceof KubeStatusError && cause.status === 404) sched?.removePod(clusterKey, candName)
          continue
        }
        throw cause
      }
    }
    return false
  }

  const agentClaimedRunning = await tryClaimStandbyViaAgent(plan.standbyPods)
  if (agentClaimedRunning) return { kind: "running", running: agentClaimedRunning }

  if (!(await tryClaimStandby(plan.standbyPods)) && reserveKey && !(await tryClaimHold(plan.holdPods))) {
    const hasPendingMatching = (pods: ReadonlyArray<KubeObject>) => {
      const now = Date.now()
      return pods.some((p) => !p.metadata?.deletionTimestamp && p.status?.phase === "Pending" && (isStandbyLabelMatch(p, plan.planReq, now) || isHoldLabelMatch(p, plan.planReq, now)))
    }
    const keySelector = `sbxctl.dev/app=${config.app},${RESERVATION_KEY}=${reserveKey}${plan.planReq.reserveOwner ? `,${OWNER}=${plan.planReq.reserveOwner}` : ""}`
    const waitForPendingKeyedSlot = async () => {
      deps.announce(`waiting for a reserved slot for key "${reserveKey}" to become ready`)
      for (const deadline = Date.now() + 300_000; Date.now() < deadline; ) {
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
            } else if (ev.object?.metadata?.name) {
              tracked.set(String(ev.object.metadata.name), ev.object)
            }
            const now = Date.now()
            const all = [...tracked.values()]
            if (all.some((p) => isReadyStandbyMatch(p, plan.planReq, now) || isReadyHoldMatch(p, plan.planReq, now))) return "ready" as const
            return !hasPendingMatching(all) ? ("empty" as const) : undefined
          },
          Math.max(1000, deadline - Date.now()),
        )
        if (found === "empty" || !found) break
        const current = [...tracked.values()]
        if (sched?.getProxyPods) {
          const q = sharedProxies.proxyQuery()
          mergeProxyMaps(proxyMaps, sched.getProxyPods(clusterKey, q.app, q.opts))
          sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
        }
        const refreshedAgent = await tryClaimStandbyViaAgent(current)
        if (refreshedAgent) return refreshedAgent
        if ((await tryClaimStandby(current)) || (await tryClaimHold(current)) || !hasPendingMatching(current)) break
      }
      return undefined
    }

    if (hasPendingMatching([...plan.standbyPods, ...plan.holdPods])) {
      const waitedAgent = await waitForPendingKeyedSlot()
      if (waitedAgent) return { kind: "running", running: waitedAgent }
    }
    if (!claimedPod && !claimedHoldPod) {
      let latest = await deps.listPods(keySelector)
      if (sched && latest.length) for (const p of latest) sched.upsertPod(clusterKey, p)
      if (latest.length && sched?.getProxyPods) {
        const q = sharedProxies.proxyQuery()
        mergeProxyMaps(proxyMaps, sched.getProxyPods(clusterKey, q.app, q.opts))
        sharedProxies.updateCachedProxyMaps(proxyMaps.nodeProxyByNode, proxyMaps.snapshotProxyByNode, proxyMaps.blobCacheByNode)
      }
      const refreshedAgent = await tryClaimStandbyViaAgent(latest)
      if (refreshedAgent) return { kind: "running", running: refreshedAgent }
      if (!((await tryClaimStandby(latest)) || (await tryClaimHold(latest))) && hasPendingMatching(latest)) {
        const waitedAgent = await waitForPendingKeyedSlot()
        if (waitedAgent) return { kind: "running", running: waitedAgent }
      }
      if (!claimedPod && !claimedHoldPod) {
        latest = await deps.listPods(keySelector)
        const liveSlots = latest.filter(
          (p) =>
            !p.metadata?.deletionTimestamp &&
            (!plan.planReq.reserveOwner || p.metadata?.labels?.[OWNER] === plan.planReq.reserveOwner) &&
            (p.metadata?.labels?.[ROLE] === "standby" || p.metadata?.labels?.[ROLE] === "reservation") &&
            p.status?.phase !== "Succeeded" &&
            p.status?.phase !== "Failed",
        )
        throw fail(
          liveSlots.length > 0
            ? `reservation key "${reserveKey}" has ${liveSlots.length} slot${liveSlots.length === 1 ? "" : "s"} on ${config.description}, but none match this sandbox (${request.cpu} vCPU, ${request.memoryMiB} MiB, ${arch}): check \`sbx reserve ls --key ${reserveKey}\` or reserve with matching settings`
            : `no reserved slots are available for key "${reserveKey}" on ${config.description}: hold room first with \`sbx reserve --count N --key ${reserveKey}\`, check \`sbx reserve ls\`, or omit --reserve-key`,
        )
      }
    }
  }

  // Standby K8s-PATCH path (custom companion sidecars or Topology C WS fallback).
  if (claimedPod) {
    const effectiveNode = claimedNode ?? plan.targetNode
    const claimedPodIp = String(claimedStandbyObj?.status?.podIP ?? "")
    const claimedPodUid = String(claimedStandbyObj?.metadata?.uid ?? "")
    const claimedNonce = claimedStandbyObj?.metadata?.annotations?.[AGENT_NONCE_ANN] ? String(claimedStandbyObj.metadata.annotations[AGENT_NONCE_ANN]) : undefined
    if (!effectiveNode || !claimedPodIp) throw fail(`claimed standby pod ${claimedPod} has no nodeName/podIP`)

    const customObjs = sb.builtCustomSidecars.flat().map((o) => deps.withPreferNode(o, effectiveNode))
    const { companionServices, companionPodNames, secretPromises, chainedPodPs } = deps.applyCustomCompanions(customObjs)
    const bundleB64P = request.getCompactBundle ? settled(request.getCompactBundle()) : null
    const snapToken = randomBytes(32).toString("hex")
    const exitId = `${claimedPod}-${boot}-exit`

    const [standbyDirectRestoreJson, , , createdServices, bundleRes] = await Promise.all([
      deps.buildDirectRestoreForNode(effectiveNode),
      sharedProxies.lookupProxyForNode("snapshot-proxy", effectiveNode, proxyMaps.snapshotProxyByNode, 60_000),
      useSharedNodeProxy || customObjs.length === 0 ? sharedProxies.lookupProxyForNode("node-proxy", effectiveNode, proxyMaps.nodeProxyByNode, 60_000) : Promise.resolve(null),
      Promise.all(companionServices.map((svc) => k8s.createOrApply(svc))),
      bundleB64P ?? Promise.resolve(null),
      deps.registerPodSessions({
        podName: claimedPod,
        podUid: claimedPodUid,
        podIp: claimedPodIp,
        nodeName: effectiveNode,
        snapToken,
        exitId,
        registerSnapshot: true,
        registerNode: useSharedNodeProxy,
      }),
      customObjs.some((o) => o.kind === "Pod") ? k8s.createOrApply(deps.fence(pod)) : Promise.resolve(null),
      Promise.all([...secretPromises.values()]),
    ])
    if (bundleRes && !bundleRes.ok) throw bundleRes.error
    const bundleB64 = bundleRes?.ok && bundleRes.value ? bundleRes.value : undefined
    const serviceIps = new Map(createdServices.map((s) => [String(s.metadata?.name ?? ""), String(s.spec?.clusterIP ?? "")]))
    const claimPayloadObj = buildPayloadForNode({ exitId, snapToken, directRestoreJson: standbyDirectRestoreJson, ...(bundleB64 ? { bundleB64 } : {}), serviceIps })
    const launchPath = claimedStandbyObj?.metadata?.labels?.[STANDBY_CFG] === RUNTIME_CFG_HASH ? "/run/sbx-runtime/launch.sh" : "/run/sbx-standby-bin/launch.sh"

    let bootStream: BootStream | undefined
    let claimedReservedViaAgent = false
    if (claimedReserveToken && claimedAgentTarget) {
      const client = sharedProxies.getAgentClient(currentMasterKey())
      const reserveAc = new AbortController()
      const reservedStream = createBootStream(() => reserveAc.abort())
      try {
        const res = await client.claimStream(claimedAgentTarget, { ...claimPayloadObj, reserveToken: claimedReserveToken }, (line) => reservedStream.pushLine(line), reserveAc.signal)
        if (res.status !== 200) {
          await client.abortClaim(claimedAgentTarget)
          claimedReserveToken = undefined
          throw fail(`standby pod ${claimedPod} lost atomic reservation on claim`)
        }
        if (res.certSha256) claimedCertSha256 = res.certSha256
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
      } catch (cause) {
        if (cause instanceof AgentUnavailableError) {
          await client.abortClaim(claimedAgentTarget)
          claimedReserveToken = undefined
        } else throw cause
      }
    }
    if (!claimedReservedViaAgent) {
      bootStream = await deliverWsClaim({
        podName: claimedPod,
        launchPath,
        claimPayloadObj,
        hasBundle: Boolean(bundleB64),
        maxRetries: 1,
        label: "claiming standby pod",
        companionPs: chainedPodPs,
        runPodExec: deps.runPodExec,
      })
    }

    sched?.report(clusterKey, {
      podName: pod,
      nodeName: effectiveNode,
      image,
      ...(reportedBlobs.length ? { blobs: reportedBlobs } : {}),
      ...(claimedStandbyObj ? { pod: claimedStandbyObj } : {}),
    })
    const claimedNfsAbi =
      (typeof claimedStandbyObj?.metadata?.annotations?.[NFS_ABI] === "string" && claimedStandbyObj.metadata.annotations[NFS_ABI]
        ? String(claimedStandbyObj.metadata.annotations[NFS_ABI])
        : undefined) ?? (imageHasCurrentNfsAbi(image) ? SBX_NFS_ABI : undefined)
    const meta = {
      podName: claimedPod,
      boot,
      sandboxKey: pod,
      nodeName: effectiveNode,
      podIp: claimedPodIp,
      ...(claimedPodUid ? { podUid: claimedPodUid } : {}),
      ...(claimedNonce ? { agentNonce: claimedNonce } : {}),
      ...(claimedCertSha256 ? { certSha256: claimedCertSha256 } : {}),
      image,
      arch,
      ...(baseSnapshotKey ? { baseSnapshotKey } : {}),
      ...(claimedNfsAbi ? { nfsAbi: claimedNfsAbi } : {}),
      sharedProxy: true,
      hasCustomSidecars: companionPodNames.length > 0,
    }
    sharedProxies.podRuntimeMeta.set(claimedPod, meta)
    return {
      kind: "running",
      running: {
        ...metaToRunning(meta, { companions: companionPodNames, bundleDelivered: Boolean(bundleB64) }),
        ...(bootStream ? { bootStream } : {}),
      },
    }
  }

  return claimedHoldPod
    ? { kind: "hold", claimedHoldPod, ...(claimedHoldNode ? { claimedHoldNode } : {}) }
    : { kind: "cold" }
}
