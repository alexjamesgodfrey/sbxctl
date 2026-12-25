/**
 * Unit and integration tests for PR 2:
 * - Pure locality scheduling, node headroom, and standby preemption (`src/providers/nitro/scheduling.ts`)
 * - In-process informer registry, Peak-50 monotonic RV & lease fixes, and eviction leases (`scheduler.ts`)
 * - Keyed reservations, `--no-scale`, standby preemption, Wave 1 dedup, and companion specs (`cluster.ts` / `reserve.ts`)
 * - Direct K8s WebSocket port-forwarding with 401 refresh and tracking (`types.ts`, `k8s.ts`, `cluster.ts`)
 * - AWS manifest L1/L2 cache, secret cache, and `AWS_CA_BUNDLE` forwarding (`aws.ts`)
 */
import { afterEach, describe, expect, test } from "bun:test"
import { rmSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { join } from "node:path"
import { readAwsCaBundle } from "../src/core/aws-sigv4.ts"
import { STATE_DIR } from "../src/core/host.ts"
import type { SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, type CreateRequest } from "../src/core/provider.ts"
import { runWithServedContext } from "../src/core/served.ts"
import { rootFromInput } from "../src/core/config.ts"
import { serve } from "../src/control/server.ts"
import { ssh } from "../src/plugins/ssh/index.ts"
import { derivePodAgentToken, AgentRequestError } from "../src/providers/nitro/agent-client.ts"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import type { ImageBuilder } from "../src/providers/nitro/images.ts"
import { nitro, resolveNitroOptions } from "../src/providers/nitro/index.ts"
import { createK8sClient } from "../src/providers/nitro/k8s.ts"
import { KubeStatusError } from "../src/providers/nitro/k8s.ts"
import { createReservations } from "../src/providers/nitro/reserve.ts"
import { collectProxyPodsByNode, isHoldLabelMatch, isStandbyLabelMatch } from "../src/providers/nitro/scheduling.ts"
import { buildNodeProxySessionPayload, buildSnapshotSessionPayload } from "../src/providers/nitro/shared-proxies.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  buildRequiredNodeAffinity,
  existingNodesHeadroom,
  getInProcessNitroScheduler,
  NitroSchedulerRegistry,
  parseCpuMilli,
  parseMemoryMiB,
  podRequests,
  projectNode,
  projectPod,
  rankHoldCandidates,
  rankNodes,
  rankStandbyCandidates,
  setInProcessNitroScheduler,
  type InformerK8sSource,
  type ProxyRestartEvent,
} from "../src/providers/nitro/scheduler.ts"
import { AGENT_NONCE_ANN, defaultNitroTransport, OWNER, RESERVATION_KEY, type NitroTransport } from "../src/providers/nitro/types.ts"
import { generateSelfSignedCa } from "../src/providers/nitro/x509.ts"
import { fakeNitro } from "./fake-nitro.ts"
import { createFakeK8sServer, createTestScope, imageHash16, makeK8sTransport, makeStubProxyAndAgentClients, mkHoldPod, mkNode, mkPod, mkStandbyPod, seedSharedProxiesOnFakeK8s, waitUntil } from "./helpers/nitro-cluster.ts"

const TEST_IMAGE = "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-base"
const TEST_IMG_HASH = imageHash16(TEST_IMAGE)
const IMAGE_SPEC = { base: "python:3.12-slim-bookworm", steps: [] }
const SPEC: SandboxSpec = { env: {}, egress: [], sidecars: [] }

const scope = createTestScope()
afterEach(async () => {
  setInProcessNitroScheduler(null)
  await scope.dispose()
})

const track = <T extends { stop: () => void }>(x: T): T => (scope.add(() => x.stop()), x)
const mkTmpDir = (prefix: string) => scope.mkTmpDir(prefix)

const stubImages = (image = TEST_IMAGE): ImageBuilder => ({
  ensure: async () => image,
  find: async () => image,
  invalidate: () => {},
})

const testConfig = (prefix: string, extra: Record<string, unknown> = {}) => {
  const cluster = `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
  const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${cluster}`)
  scope.add(() => {
    rmSync(`${ownPrefix}.kubeconfig`, { force: true })
    rmSync(`${ownPrefix}.token`, { force: true })
  })
  return resolveNitroOptions({ region: "us-west-2", cluster, ...extra })
}

const reqOf = (over: Partial<CreateRequest> = {}): CreateRequest => ({
  name: "sbx-api",
  image: { spec: IMAGE_SPEC },
  command: ["bash", "-c", "true"],
  spec: SPEC,
  cpu: 2,
  memoryMiB: 4096,
  timeoutSeconds: 3600,
  ...over,
})

const makeClusterEnv = (
  prefix: string,
  srvOpts: Parameters<typeof createFakeK8sServer>[0] = {},
  opts: {
    readonly configExtra?: Record<string, unknown>
    readonly seedNodes?: ReadonlyArray<string>
    readonly onExec?: Parameters<typeof makeStubProxyAndAgentClients>[1]
  } = {},
) => {
  const srv = track(createFakeK8sServer(srvOpts))
  if (opts.seedNodes) seedSharedProxiesOnFakeK8s(srv, { nodeNames: opts.seedNodes })
  const stubs = makeStubProxyAndAgentClients(srv, opts.onExec)
  const fake = fakeNitro()
  const config = testConfig(prefix, opts.configExtra)
  const transport = makeK8sTransport(srv, fake, opts.seedNodes ? { sharedProxyClient: stubs.sharedProxyClient, agentClient: stubs.agentClient } : {})
  const aws = createAwsServices(config, transport)
  const cluster = createCluster(config, aws, stubImages(), transport)
  return { srv, stubs, fake, config, transport, aws, cluster, clusterKey: `us-west-2:${config.cluster}:sbx` }
}

describe("scheduling.ts: pure resource parsing, ranking, headroom, preemption & projections", () => {
  test("parses CPU/memory quantities (including scientific notation) and podRequests (containers vs initContainers)", () => {
    for (const [inp, out] of [["2", 2000], ["500m", 500], ["1.5", 1500], ["2500000u", 2500], ["1e3m", 1000], ["5e6n", 5], [2, 2000], ["", 0], ["-1", 0], ["bad", 0]] as const) {
      expect(parseCpuMilli(inp)).toBe(out)
    }
    for (const [inp, out] of [["4096Mi", 4096], ["8Gi", 8192], ["1048576Ki", 1024], ["1e3Mi", 1000], [128 * 1024 * 1024, 128], ["bad", 0]] as const) {
      expect(parseMemoryMiB(inp)).toBe(out)
    }
    expect(podRequests(mkPod("p1", { cpu: "1500m", memory: "2Gi", initCpu: "3000m", initMemory: "1024Mi" }))).toEqual({ cpuMilli: 3000, memoryMiB: 2048 })
  })

  test("rankNodes filters unschedulable nodes and ranks Tier 3 > Tier 2 > Tier 1 with bin-packing & unkeyed hold preemption", () => {
    const blob = "snapshots/base.tar.zst"
    const nodes = [
      mkNode("n-unready", { ready: false, arch: "arm64", images: [TEST_IMAGE] }),
      mkNode("n-cordoned", { unschedulable: true, arch: "arm64", images: [TEST_IMAGE] }),
      mkNode("n-tainted", { taints: [{ key: "dedicated", effect: "NoSchedule" }], arch: "arm64" }),
      mkNode("n-amd64", { arch: "amd64", images: [TEST_IMAGE] }),
      mkNode("n-empty", { cpu: "16", memory: "64Gi" }),
      mkNode("n-img-loose", { cpu: "16", memory: "64Gi", images: [TEST_IMAGE] }),
      mkNode("n-img-tight", { cpu: "8", memory: "16Gi", images: [TEST_IMAGE] }),
      mkNode("n-img-blob", { cpu: "16", memory: "64Gi", images: [TEST_IMAGE] }),
      mkNode("n-hold-unkeyed", { cpu: "4", memory: "8Gi" }),
      mkNode("n-hold-keyed", { cpu: "4", memory: "8Gi" }),
    ]
    const pods = [
      mkPod("warm-blob", { nodeName: "n-img-blob", cpu: "1", memory: "1Gi", annotations: { [BASE_SNAPSHOT_ANN]: blob } }),
      mkHoldPod("hold-unkeyed", { nodeName: "n-hold-unkeyed", reqCpu: "4", reqMemory: "8Gi", priorityClassName: "sbx-reserve" }),
      mkHoldPod("hold-keyed", { nodeName: "n-hold-keyed", key: "eval-1", reqCpu: "4", reqMemory: "8Gi" }),
    ]

    const ranked = rankNodes(nodes, pods, {
      podName: "sbx-new",
      app: "sbx",
      arch: "arm64",
      cpuMilli: 2000,
      memoryMiB: 4096,
      image: TEST_IMAGE,
      baseSnapshotKey: blob,
      reservePriorityClass: "sbx-reserve",
    })

    expect(ranked.map((r) => r.nodeName)).toEqual([
      "n-img-blob",
      "n-img-tight",
      "n-img-loose",
      "n-hold-unkeyed",
      "n-empty",
    ])
    expect(ranked[0]).toMatchObject({ nodeName: "n-img-blob", tier: 2, hasImage: true, hasBaseBlob: true })
    expect(ranked[1]).toMatchObject({ nodeName: "n-img-tight", tier: 2, hasImage: true, hasBaseBlob: false })
    expect(ranked.find((r) => r.nodeName === "n-hold-keyed")).toBeUndefined()

    const affinity = buildLocalityNodeAffinity(ranked)
    expect(affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution).toHaveLength(5)
    expect(buildRequiredNodeAffinity(["n-img-blob"])?.nodeAffinity?.requiredDuringSchedulingIgnoredDuringExecution?.nodeSelectorTerms?.[0]?.matchExpressions?.[0]?.values).toEqual(["n-img-blob"])
  })

  test("counts what the runtime class adds to each pod, in the pods that are there and in the next one", () => {
    const withOverhead = (name: string, nodeName = "n1", runtimeClassName = "isolated-sandbox", memory = "256Mi") => {
      const pod = mkPod(name, { nodeName, cpu: "4", memory: "8192Mi" })
      return { ...pod, spec: { ...pod.spec, runtimeClassName, overhead: { memory } } }
    }
    const five = ["a", "b", "c", "d", "e"].map((name) => withOverhead(name))
    expect(podRequests(five[0]!)).toEqual({ cpuMilli: 4000, memoryMiB: 8448 })
    // The scheduler keeps projected pods, so the projection has to carry it.
    expect(podRequests(projectPod(five[0]!))).toEqual({ cpuMilli: 4000, memoryMiB: 8448 })

    // 50500 - 5 x 8448 = 8260 MiB: 8192 would go in, a sandbox of 8192 with its 256 does not.
    const full = [mkNode("n1", { cpu: "64", memory: "50500Mi", arch: "arm64" })]
    const ask = { arch: "arm64", cpuMilli: 4000, memoryMiB: 8192, runtimeClass: "isolated-sandbox" }
    const next = { ...ask, podName: "next", app: "sbx", image: TEST_IMAGE }
    expect(existingNodesHeadroom(full, five, ask).totalSlots).toBe(0)
    expect(rankNodes(full, five, next)).toEqual([])
    const roomy = [mkNode("n1", { cpu: "64", memory: "50688Mi", arch: "arm64" })]
    expect(existingNodesHeadroom(roomy, five, ask).totalSlots).toBe(1)
    expect(rankNodes(roomy, five, next).map((n) => n.nodeName)).toEqual(["n1"])
    // Another runtime class's pods say nothing of a sandbox's, projected or not.
    const other = withOverhead("other", "n2", "gvisor", "4Gi")
    expect(existingNodesHeadroom(roomy, [...five, other], ask).totalSlots).toBe(1)
    expect(rankNodes(roomy, [...five, other].map(projectPod), next).map((n) => n.nodeName)).toEqual(["n1"])
    expect(rankNodes(full, five.map(projectPod), next)).toEqual([])
    // One on its way there takes its overhead too.
    const leases = [{ podName: "coming", nodeName: "n1", cpuMilli: 4000, memoryMiB: 8192, expiresAtMs: Date.now() + 60_000 }]
    expect(rankNodes(roomy, five, next, { leases })).toEqual([])
  })

  test("rankNodes prefers direct-fit over standby eviction and only reclaims unkeyed same-app unleased standbys soonest-expiring first", () => {
    const nodes = [
      mkNode("n-direct", { cpu: "4", memory: "8Gi", images: [TEST_IMAGE] }),
      mkNode("n-evict", { cpu: "4", memory: "8Gi", images: [TEST_IMAGE] }),
      mkNode("n-keyed-only", { cpu: "4", memory: "8Gi", images: [TEST_IMAGE] }),
      mkNode("n-other-app", { cpu: "4", memory: "8Gi" }),
    ]
    const pods = [
      mkStandbyPod("sb-other-key", { app: "sbx", nodeName: "n-keyed-only", key: "eval-1", cpu: 3, memoryMiB: 6144 }),
      mkStandbyPod("sb-other-app", { app: "other", nodeName: "n-other-app", cpu: 3, memoryMiB: 6144 }),
      mkStandbyPod("sb-later", {
        app: "sbx",
        nodeName: "n-evict",
        cpu: 2,
        memoryMiB: 4096,
        expires: "2030-01-01T02:00:00.000Z",
      }),
      mkStandbyPod("sb-soonest", {
        app: "sbx",
        nodeName: "n-evict",
        cpu: 2,
        memoryMiB: 4096,
        expires: "2030-01-01T00:10:00.000Z",
      }),
    ]

    const ranked = rankNodes(nodes, pods, {
      podName: "sbx-cold",
      app: "sbx",
      arch: "arm64",
      cpuMilli: 2000,
      memoryMiB: 4096,
      image: TEST_IMAGE,
    })
    // Even though n-evict has the image, n-direct fits without eviction so it ranks above n-evict.
    expect(ranked[0]!.nodeName).toBe("n-direct")
    expect(ranked[0]!.evictStandbyPods).toBeUndefined()
    expect(ranked[1]!.nodeName).toBe("n-evict")
    expect(ranked[1]!.evictStandbyPods).toEqual(["sb-soonest"])
    expect(ranked.some((r) => r.nodeName === "n-keyed-only" || r.nodeName === "n-other-app")).toBe(false)
  })

  test("existingNodesHeadroom, rankStandbyCandidates, rankHoldCandidates, projectNode (zone), and projectPod behave accurately", () => {
    const nodes = [
      mkNode("n1", { cpu: "8", memory: "16Gi", arch: "arm64", zone: "us-west-2a", images: [TEST_IMAGE], internalIp: "10.0.0.1" }),
      mkNode("n2", { cpu: "4", memory: "8Gi", arch: "arm64", zone: "us-west-2b" }),
      mkNode("n-amd", { cpu: "16", memory: "64Gi", arch: "amd64" }),
    ]
    const pods = [
      mkPod("sbx-used", { nodeName: "n1", cpu: "2", memory: "4096Mi", annotations: { [BASE_SNAPSHOT_ANN]: "b1" } }),
      mkStandbyPod("sb-idle", { nodeName: "n1", cpu: 2, memoryMiB: 4096 }),
    ]

    const headroom = existingNodesHeadroom(nodes, pods, { arch: "arm64", cpuMilli: 2000, memoryMiB: 4096 })
    // n1: 8-4 = 4 CPU, 16G-8G = 8G -> 2 slots (standby counts as occupied); n2: 4 CPU, 8G -> 2 slots => 4 total
    expect(headroom.totalSlots).toBe(4)

    const rankedStandby = rankStandbyCandidates(
      [
        { name: "sb-a", nodeName: "n2", createdAtMs: 10 },
        { name: "sb-b", nodeName: "n2", createdAtMs: 20 },
        { name: "sb-blob", nodeName: "n1", createdAtMs: 5 },
      ],
      pods,
      { baseSnapshotKey: "b1" },
      undefined,
      { leasedNames: new Set(["sb-blob"]), roundRobinOffset: 1 },
    )
    expect(rankedStandby.map((s) => s.name)).toEqual(["sb-a", "sb-b", "sb-blob"])

    const rankedHolds = rankHoldCandidates(
      [
        { name: "h-cold", nodeName: "n2", createdAtMs: 50 },
        { name: "h-warm", nodeName: "n1", createdAtMs: 10 },
      ],
      nodes,
      pods,
      { image: TEST_IMAGE, baseSnapshotKey: "b1" },
    )
    expect(rankedHolds.map((h) => h.name)).toEqual(["h-warm", "h-cold"])

    const pn = projectNode({
      ...nodes[0]!,
      metadata: { ...nodes[0]!.metadata, managedFields: [{ manager: "kubelet" }] },
    })
    expect(pn.metadata.labels?.["topology.kubernetes.io/zone"]).toBe("us-west-2a")
    expect(pn.metadata.managedFields).toBeUndefined()
    expect(pn.status.addresses).toBeUndefined()
    expect(pn.internalIP).toBe("10.0.0.1")

    const pp = projectPod({
      ...mkPod("p", { uid: "u1", resourceVersion: "42", podIP: "10.0.0.9", ready: true, annotations: { "sbxctl.dev/booted": "1", "kubectl.kubernetes.io/last-applied": "huge" } }),
      spec: { nodeName: "n1", containers: [{ name: "c", image: "img", env: [{ name: "SECRET", value: "v" }] }], volumes: [{ name: "v" }] },
      status: { phase: "Running", podIP: "10.0.0.9", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 2 }] },
    })
    expect(pp).toMatchObject({ uid: "u1", podIP: "10.0.0.9", ready: true, restartCount: 2 })
    expect(pp.metadata.annotations).toEqual({ "sbxctl.dev/booted": "1" })
    expect((pp.spec.containers[0] as any).env).toBeUndefined()
  })
})

describe("NitroSchedulerRegistry: informer, Peak-50 RV/tombstones/leases, eviction leases & serve() seam", () => {
  test("informer watches ADDED/MODIFIED/DELETED/BOOKMARK, recovers from 410, isolates 403 nodes, and marks unsynced after 2 errors", async () => {
    const reg = track(new NitroSchedulerRegistry({ snapshotTtlMs: 5_000 }))
    let podWatchAttempts = 0
    let errorCount = 0

    const n1 = mkNode("n1", { resourceVersion: "1" })
    const p1 = mkPod("sbx-one", { phase: "Pending", nodeName: "n1", resourceVersion: "10" })
    const srv = track(
      createFakeK8sServer({
        initialNodes: [n1],
        initialPods: [p1],
        nodesForbidden: true,
        onWatch: async (kind, url, attempt) => {
          if (kind === "node") {
            return Response.json({ status: "Failure", reason: "Forbidden", code: 403 }, { status: 403 })
          }
          podWatchAttempts = attempt
          if (attempt === 1) {
            const stream = new ReadableStream({
              start(controller) {
                const enc = new TextEncoder()
                controller.enqueue(enc.encode(`${JSON.stringify({ type: "BOOKMARK", object: { kind: "Pod", metadata: { resourceVersion: "25" } } })}\n`))
                controller.enqueue(
                  enc.encode(
                    `${JSON.stringify({ type: "MODIFIED", object: mkPod("sbx-one", { phase: "Running", nodeName: "n1", resourceVersion: "26", ready: true }) })}\n`,
                  ),
                )
                setTimeout(() => controller.close(), 15)
              },
            })
            return new Response(stream, { status: 200 })
          }
          if (attempt === 2) {
            return Response.json({ status: "Failure", reason: "Expired", code: 410, message: "too old resource version" }, { status: 410 })
          }
          if (attempt === 3 || attempt === 4) {
            errorCount++
            return Response.json({ status: "Failure", reason: "InternalError", code: 500 }, { status: 500 })
          }
          return null
        },
      }),
    )

    const fake = fakeNitro()
    const k8s = createK8sClient({
      cluster: "inf-test",
      namespace: "sbx",
      ownKubeconfig: join(mkTmpDir("sbx-kcfg-"), "kc"),
      tokenFile: join(mkTmpDir("sbx-tok-"), "tok"),
      tokenKeptMs: 600_000,
      aws: createAwsServices(resolveNitroOptions({ region: "us-west-2", cluster: "inf-test" }), makeK8sTransport(srv, fake)),
      fetch: defaultNitroTransport.fetch!,
    })

    const synced = await reg.ensureInformer("c1", k8s)
    expect(synced).toBe(true)
    const snap = reg.snapshotState("c1")!
    expect(snap.informerSynced).toBe(true)
    expect(snap.nodesForbidden).toBe(true)

    await waitUntil(() => reg.getPod("c1", "sbx-one")?.status?.phase === "Running")
    expect(reg.getPod("c1", "sbx-one")?.metadata?.resourceVersion).toBe("26")

    const waiterP = reg.waitForPod("c1", "sbx-never", (p) => p.status?.phase === "Running", 5_000)
    await waitUntil(() => errorCount >= 2 && podWatchAttempts >= 4, 5_000)
    // Consecutive watch errors mark informerSynced=false and unblock/resolve waiters with null.
    expect(await waiterP).toBeNull()
    expect(reg.snapshotState("c1")?.informerSynced).toBe(false)
    reg.stopInformer("c1")
  })

  test("deleteBySelector performs a fresh post-delete list and completes immediately for synchronously deleted Pending pods", async () => {
    const dir = mkTmpDir("sbx-k8s-del-")
    const seen: string[] = []
    let mode: "sync" | "terminating" = "sync"

    const k8s = createK8sClient({
      cluster: "del-test",
      namespace: "sbx",
      ownKubeconfig: join(dir, "kc"),
      tokenFile: join(dir, "tok"),
      tokenKeptMs: 600_000,
      aws: {
        describeCluster: async () => ({
          endpoint: "https://k8s.example.test",
          certificateAuthority: { data: Buffer.from("ca").toString("base64") },
        }),
        eksToken: async () => "tok",
      } as any,
      fetch: async (url, init) => {
        const method = init?.method ?? "GET"
        const u = new URL(url)
        seen.push(`${method} ${u.pathname}${u.search}`)
        if (method === "DELETE") {
          const items =
            mode === "sync"
              ? [{ metadata: { name: "warm-r1-1" } }, { metadata: { name: "warm-r1-2" } }]
              : [{ metadata: { name: "warm-r2-1", deletionTimestamp: "2026-01-01T00:00:00Z" } }]
          return {
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ kind: "PodList", metadata: { resourceVersion: mode === "sync" ? "50" : "59" }, items }),
            body: null,
          }
        }
        if (method === "GET" && u.searchParams.get("watch") !== "true") {
          const items = mode === "sync" ? [] : [{ metadata: { name: "warm-r2-1", deletionTimestamp: "2026-01-01T00:00:00Z" } }]
          return {
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ kind: "PodList", metadata: { resourceVersion: mode === "sync" ? "51" : "60" }, items }),
            body: null,
          }
        }
        const enc = new TextEncoder()
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(enc.encode(`${JSON.stringify({ type: "DELETED", object: { metadata: { name: "warm-r2-1", resourceVersion: "61" } } })}\n`))
            controller.close()
          },
        })
        return { status: 200, headers: new Headers(), text: async () => "", body }
      },
    })

    // Case A: Pending pods synchronously removed at DELETE RV=50 must resolve via fresh GET list without opening a watch.
    await k8s.deleteBySelector("pod", "sbxctl.dev/reservation=r1", { wait: true, timeoutMs: 2_000 })
    expect(seen).toHaveLength(2)
    expect(seen[0]).toStartWith("DELETE /api/v1/namespaces/sbx/pods?labelSelector=")
    expect(seen[1]).toStartWith("GET /api/v1/namespaces/sbx/pods?labelSelector=")
    expect(seen.some((req) => req.includes("watch=true"))).toBe(false)

    // Case B: Terminating pods returned by the post-delete list watch from the fresh list RV=60 until DELETED.
    seen.length = 0
    mode = "terminating"
    await k8s.deleteBySelector("pod", "sbxctl.dev/reservation=r2", { wait: true, timeoutMs: 2_000 })
    expect(seen).toHaveLength(3)
    expect(seen[2]).toContain("watch=true")
    expect(seen[2]).toContain("resourceVersion=60")
  })

  test("Peak-50 Fix #1: rejects stale BigInt RVs (even across UID changes), guards phase regressions, enforces delete tombstones, and reconciles snapshots", async () => {
    const reg = track(new NitroSchedulerRegistry())
    const key = "us-west-2:c:sbx"
    const removedEvents: string[] = []
    const unsub = reg.onPodRemoved((ev) => removedEvents.push(ev.podName))

    reg.updateSnapshot(key, [mkNode("n1")], [mkPod("p1", { uid: "u1", phase: "Pending", resourceVersion: "900719925474099300" })], Date.now())

    // Waiter unblocks when valid higher BigInt RV arrives
    const waitP = reg.waitForPod(key, "p1", () => false, 10)
    expect(await waitP).toBeNull()

    // Strictly smaller BigInt RV (diff by 1 beyond MAX_SAFE_INTEGER) is rejected even across UID changes
    reg.upsertPod(key, mkPod("p1", { uid: "u2", phase: "Running", resourceVersion: "900719925474099299" }))
    expect(reg.getPod(key, "p1")?.status?.phase).toBe("Pending")

    // Valid higher BigInt RV is accepted
    reg.upsertPod(key, mkPod("p1", { uid: "u1", phase: "Running", nodeName: "n1", resourceVersion: "900719925474099305" }))
    expect(reg.getPod(key, "p1")?.status?.phase).toBe("Running")

    // Phase regression without RV (Running -> Pending) is rejected for matching/missing UID
    reg.upsertPod(key, mkPod("p1", { phase: "Pending" }))
    expect(reg.getPod(key, "p1")?.status?.phase).toBe("Running")

    // Replaced pod with new UID without RV is allowed
    reg.upsertPod(key, mkPod("p1", { uid: "u3", phase: "Pending" }))
    expect(reg.getPod(key, "p1")?.uid).toBe("u3")

    // Terminal transition emits onPodRemoved once
    reg.upsertPod(key, mkPod("p1", { uid: "u3", phase: "Succeeded", resourceVersion: "900719925474099310" }))
    expect(removedEvents).toEqual(["p1"])

    // Delete tombstone blocks stale snapshot resurrection
    reg.removePod(key, "p1")
    reg.updateSnapshot(key, [mkNode("n1")], [mkPod("p1", { uid: "u3", phase: "Running", resourceVersion: "900719925474099308" })], Date.now(), { force: true })
    expect(reg.getPod(key, "p1")).toBeUndefined()
    unsub()
  })

  test("Peak-50 Fix #2 & eviction leases: 50 concurrent planCreate calls yield 0 standby collisions, round-robin rotates, and evict leases are disjoint & released", () => {
    const reg = track(new NitroSchedulerRegistry({ standbyLeaseTtlMs: 2_000, leaseTtlMs: 5_000 }))
    const key = "us-west-2:c:sbx"
    const now = Date.now()
    const standbys = Array.from({ length: 50 }, (_, i) =>
      mkStandbyPod(`warm-${i}`, {
        nodeName: `n-${i % 5}`,
        image: TEST_IMAGE,
        resourceVersion: String(100 + i),
        creationTimestamp: new Date(now - (50 - i) * 1000).toISOString(),
      }),
    )
    const nodes = Array.from({ length: 5 }, (_, i) => mkNode(`n-${i}`, { cpu: "64", memory: "256Gi" }))
    reg.updateSnapshot(key, nodes, standbys, now, { force: true })

    const claims = Array.from({ length: 50 }, (_, i) =>
      reg.planCreate(
        key,
        {
          podName: `sbx-${i}`,
          app: "sbx",
          arch: "arm64",
          cpu: 2,
          memoryMiB: 4096,
          image: TEST_IMAGE,
          standbyFilter: { imageHash: TEST_IMG_HASH, diskGiB: 30, standbyCfgHash: standbys[0]!.metadata.labels["sbxctl.dev/standby-cfg"], timeoutSeconds: 3600 },
        },
        { nowMs: now },
      ),
    )
    const primary = claims.map((c) => c.leasedStandby)
    expect(new Set(primary).size).toBe(50)

    // Owner guard: non-owner cannot release; owner releases; after TTL expires it is unleased
    expect(reg.reserveStandbyLease(key, "warm-0", "intruder", 2000, now)).toBe(false)
    reg.releaseStandbyLease(key, "warm-0", "intruder")
    expect(reg.reserveStandbyLease(key, "warm-0", "intruder", 2000, now)).toBe(false)
    reg.releaseStandbyLease(key, "warm-0", "sbx-0")
    expect(reg.reserveStandbyLease(key, "warm-0", "sbx-0", 2000, now + 3_000)).toBe(true)

    // Eviction leases: disjoint victims across cold burst & kept while role=evicted, released on report/invalidate
    const key2 = "us-west-2:evict:sbx"
    const fullNode = mkNode("n-full", { cpu: "4", memory: "8Gi" })
    const ev1 = mkStandbyPod("warm-ev-1", { nodeName: "n-full", cpu: 2, memoryMiB: 4096, expires: "2030-01-01T00:05:00.000Z" })
    const ev2 = mkStandbyPod("warm-ev-2", { nodeName: "n-full", cpu: 2, memoryMiB: 4096, expires: "2030-01-01T00:10:00.000Z" })
    reg.updateSnapshot(key2, [fullNode], [ev1, ev2], now, { force: true })

    const d1 = reg.schedule(key2, { podName: "cold-1", app: "sbx", arch: "arm64", cpuMilli: 2000, memoryMiB: 4096, image: TEST_IMAGE }, { nowMs: now })
    const d2 = reg.schedule(key2, { podName: "cold-2", app: "sbx", arch: "arm64", cpuMilli: 2000, memoryMiB: 4096, image: TEST_IMAGE }, { nowMs: now })
    expect(d1.evictStandbyPods).toEqual(["warm-ev-1"])
    expect(d2.evictStandbyPods).toEqual(["warm-ev-2"])

    // Transitioning role=standby -> role=evicted retains the evict lease
    reg.upsertPod(key2, { ...ev1, metadata: { ...ev1.metadata, resourceVersion: "105", labels: { ...ev1.metadata.labels, "sbxctl.dev/role": "evicted" } } })
    expect(reg.reserveStandbyLease(key2, "warm-ev-1", "other", 5000, now)).toBe(false)
    // report(cold-1) releases owned evict lease
    reg.report(key2, { podName: "cold-1", releaseLease: true })
    expect(reg.reserveStandbyLease(key2, "warm-ev-1", "other", 5000, now)).toBe(true)
  })

  test("serve() wires and tears down getInProcessNitroScheduler() automatically", () => {
    const dir = mkTmpDir("sbx-serve-sched-")
    const root = rootFromInput(join(dir, "config.ts"), {
      profiles: { p: { provider: nitro({ region: "us-west-2" }), plugins: [ssh()], cpu: 2, memoryMiB: 4096 } },
    })
    const srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {} })
    try {
      expect(getInProcessNitroScheduler()).toBe(srv.nitroScheduler)
    } finally {
      srv.stop()
    }
    expect(getInProcessNitroScheduler()).toBeNull()
  })

  test("proxy discovery, waitForPod abort signal, onProxyRestart ready/unsubscribe, S6 multi-app isolation, and systemNamespace separation", async () => {
    const mkProxyPod = (app: string, role: string, name: string, uid: string, ip: string, o: { nodeName?: string; ns?: string; createdAt?: string; ready?: boolean; restartCount?: number } = {}) => ({
      kind: "Pod",
      metadata: { name, ...(o.ns ? { namespace: o.ns } : {}), uid, creationTimestamp: o.createdAt ?? "2026-01-01T00:00:00Z", labels: { "sbxctl.dev/app": app, "sbxctl.dev/role": role } },
      spec: { nodeName: o.nodeName ?? "node-a" },
      status: { phase: o.ready === false ? "Pending" : "Running", ...(o.ready === false ? {} : { podIP: ip }), conditions: [{ type: "Ready", status: o.ready === false ? "False" : "True" }], containerStatuses: [{ state: { running: {} }, ready: o.ready !== false, restartCount: o.restartCount ?? 0 }] },
    })

    const reg = track(new NitroSchedulerRegistry())
    const restarts: ProxyRestartEvent[] = []
    const unsub = reg.onProxyRestart((ev) => restarts.push(ev))
    await reg.ensureInformer("c1", {
      list: async (k) => ({ items: k === "node" ? [mkNode("node-a", { internalIp: "10.77.10.1" })] : [mkProxyPod("sbx", "node-proxy", "sbx-np-1", "uid-np-1", "10.77.10.20"), mkProxyPod("sbx", "snapshot-proxy", "sbx-sp-1", "uid-sp-1", "10.77.10.21")], resourceVersion: "1" }),
      watch: async () => new Promise<undefined>(() => {}),
    })
    expect(restarts).toEqual([])
    const plan = reg.planCreate("c1", { podName: "sbx-new", app: "sbx", arch: "arm64", cpu: 2, memoryMiB: 4096, image: "img:1" })
    expect(plan.nodeProxyByNode?.["node-a"]).toMatchObject({ podName: "sbx-np-1", podIp: "10.77.10.20", podUid: "uid-np-1", nodeInternalIp: "10.77.10.1", ready: true })
    expect(plan.snapshotProxyByNode?.["node-a"]).toMatchObject({ podName: "sbx-sp-1", podIp: "10.77.10.21" })

    const ac = new AbortController()
    const abortP = reg.waitForPod("c1", "sbx-aborted", () => true, 5_000, ac.signal)
    ac.abort()
    expect(await abortP).toBeNull()

    reg.upsertPod("c1", mkProxyPod("sbx", "node-proxy", "sbx-np-2", "uid-np-2", "10.77.10.30", { ready: false }))
    expect(restarts).toHaveLength(0)
    reg.upsertPod("c1", mkProxyPod("sbx", "node-proxy", "sbx-np-2", "uid-np-2", "10.77.10.30"))
    expect(restarts).toEqual([{ clusterKey: "c1", role: "node-proxy", nodeName: "node-a", podName: "sbx-np-2", podUid: "uid-np-2", podIp: "10.77.10.30" }])
    const spRestarted = mkProxyPod("sbx", "snapshot-proxy", "sbx-sp-1", "uid-sp-1", "10.77.10.21", { restartCount: 1 })
    reg.upsertPod("c1", spRestarted)
    reg.upsertPod("c1", spRestarted)
    expect(restarts).toHaveLength(2)
    unsub()
    reg.upsertPod("c1", mkProxyPod("sbx", "snapshot-proxy", "sbx-sp-1", "uid-sp-1", "10.77.10.21", { restartCount: 2 }))
    expect(restarts).toHaveLength(2)

    const s6Reg = new NitroSchedulerRegistry()
    const s6Events: ProxyRestartEvent[] = []
    s6Reg.onProxyRestart((ev) => s6Events.push(ev))
    const otherAppPod = mkProxyPod("app-b", "node-proxy", "app-b-np", "uid-b1", "10.0.1.9", { nodeName: "node-shared", createdAt: "2026-01-02T00:00:00Z" })
    s6Reg.updateSnapshot("c1", [], [mkProxyPod("app-a", "node-proxy", "app-a-np-new", "uid-new", "10.0.1.2", { nodeName: "node-shared", createdAt: "2026-01-02T00:00:00Z" }), otherAppPod])
    s6Reg.upsertPod("c1", mkProxyPod("app-a", "node-proxy", "app-a-np-old", "uid-old", "10.0.1.1", { nodeName: "node-shared", createdAt: "2026-01-01T00:00:00Z" }))
    expect(s6Events).toEqual([])
    s6Reg.removePod("c1", "app-a-np-new")
    s6Reg.upsertPod("c1", mkProxyPod("app-a", "node-proxy", "app-a-np-3", "uid-3", "10.0.1.3", { nodeName: "node-shared", createdAt: "2026-01-03T00:00:00Z" }))
    expect(s6Events).toMatchObject([{ nodeName: "node-shared", podName: "app-a-np-3", podIp: "10.0.1.3" }])
    s6Events.length = 0
    s6Reg.removePod("c1", "app-a-np-3")
    s6Reg.updateSnapshot("c1", [mkNode("node-other")], [otherAppPod])
    s6Reg.upsertPod("c1", mkProxyPod("app-a", "node-proxy", "app-a-np-4", "uid-4", "10.0.1.4", { nodeName: "node-shared", createdAt: "2026-01-04T00:00:00Z" }))
    expect(s6Events).toEqual([])
    s6Reg.stop()
    s6Reg.upsertPod("c1", mkProxyPod("app-a", "node-proxy", "app-a-np-5", "uid-5", "10.0.1.5", { nodeName: "node-shared", createdAt: "2026-01-05T00:00:00Z" }))
    expect(s6Events).toEqual([])

    const sysReg = track(new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 }))
    const src: InformerK8sSource = {
      systemNamespace: "sbx-system",
      list: async (k, o) =>
        k === "node"
          ? { items: [mkNode("n-sys", { internalIp: "10.0.1.50" })], resourceVersion: "1" }
          : o?.namespace === "sbx-system"
            ? { items: [mkProxyPod("sbx", "node-proxy", "sys-np", "u-sys-np", "10.88.0.10", { nodeName: "n-sys", ns: "sbx-system" }), mkProxyPod("sbx", "snapshot-proxy", "sys-sp", "u-sys-sp", "10.88.0.11", { nodeName: "n-sys", ns: "sbx-system" })], resourceVersion: "2" }
            : { items: [mkPod("primary-sbx", { nodeName: "n-sys", phase: "Running", podIP: "10.88.0.20" })], resourceVersion: "3" },
      watch: async (_k, o) => (await new Promise<void>((r) => (o.signal?.aborted ? r() : o.signal?.addEventListener("abort", () => r(), { once: true }))), undefined),
    }
    expect(await sysReg.ensureInformer("c-sys", src)).toBe(true)
    expect(sysReg.getPod("c-sys", "primary-sbx")?.metadata?.namespace).toBe("sbx")
    expect(sysReg.getProxyPods("c-sys", "sbx").nodeProxyByNode["n-sys"]).toMatchObject({ podName: "sys-np", namespace: "sbx-system", podIp: "10.88.0.10", nodeInternalIp: "10.0.1.50" })
  })

  test("shared-namespace proxy fallback (sbx-previews in sbx) keeps standby/hold/eviction isolation", async () => {
    const mkDaemonPod = (app: string, role: string, name: string, uid: string, ip: string, o: { nodeName?: string; ns?: string; createdAt?: string; annotations?: Record<string, string> } = {}) => ({
      kind: "Pod",
      metadata: {
        name,
        ...(o.ns ? { namespace: o.ns } : {}),
        uid,
        creationTimestamp: o.createdAt ?? "2026-01-01T00:00:00Z",
        labels: { "sbxctl.dev/app": app, "sbxctl.dev/role": role },
        ...(o.annotations ? { annotations: o.annotations } : {}),
      },
      spec: { nodeName: o.nodeName ?? "node-1" },
      status: { phase: "Running", podIP: ip, conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 0 }] },
    })

    // 1. collectProxyPodsByNode finds sbx daemons via fallbackApp while preferring systemNamespace over stale legacy namespace pods
    const nodesByName = new Map([
      ["node-1", projectNode(mkNode("node-1", { internalIp: "10.0.1.10" }))],
      ["node-2", projectNode(mkNode("node-2", { internalIp: "10.0.1.20" }))],
    ])
    const sysNp = projectPod(mkDaemonPod("sbx", "node-proxy", "sbx-np-sys", "u-np-sys", "10.77.8.10", { nodeName: "node-1", ns: "sbx-system", createdAt: "2026-01-01T01:00:00Z" }))
    const staleLegacyNp = projectPod(mkDaemonPod("sbx", "node-proxy", "sbx-np-old", "u-np-old", "10.77.8.99", { nodeName: "node-1", ns: "sbx", createdAt: "2026-01-01T02:00:00Z" }))
    const sysSp = projectPod(mkDaemonPod("sbx", "snapshot-proxy", "sbx-sp-sys", "u-sp-sys", "10.77.8.11", { nodeName: "node-1", ns: "sbx-system" }))
    const sysBc = projectPod(mkDaemonPod("sbx", "blob-cache", "sbx-bc-sys", "u-bc-sys", "10.77.8.12", { nodeName: "node-1", ns: "sbx-system" }))

    // Omitting fallbackApp keeps S6 multi-app isolation (sbx-previews ignores sbx daemons)
    const isolated = collectProxyPodsByNode([sysNp, staleLegacyNp, sysSp, sysBc], nodesByName, "sbx-previews")
    expect(isolated.nodeProxyByNode).toEqual({})
    expect(isolated.snapshotProxyByNode).toEqual({})
    expect(isolated.blobCacheByNode).toEqual({})

    // With fallbackApp + systemNamespace, finds sbx daemons in sbx-system and prefers sbx-system over newer stale legacy pod
    const resolved = collectProxyPodsByNode([staleLegacyNp, sysNp, sysSp, sysBc], nodesByName, "sbx-previews", { fallbackApp: "sbx", systemNamespace: "sbx-system" })
    expect(resolved.nodeProxyByNode["node-1"]).toMatchObject({ podName: "sbx-np-sys", namespace: "sbx-system", podIp: "10.77.8.10", nodeInternalIp: "10.0.1.10" })
    expect(resolved.snapshotProxyByNode["node-1"]).toMatchObject({ podName: "sbx-sp-sys", namespace: "sbx-system" })
    expect(resolved.blobCacheByNode["node-1"]).toMatchObject({ podName: "sbx-bc-sys", namespace: "sbx-system" })

    // 2. Dedicated sbx-previews daemons take precedence over sbx daemons when both exist
    const dedNp = projectPod(mkDaemonPod("sbx-previews", "node-proxy", "sbx-previews-np", "u-ded-np", "10.77.9.10", { nodeName: "node-1", ns: "sbx-system" }))
    const dedSp = projectPod(mkDaemonPod("sbx-previews", "snapshot-proxy", "sbx-previews-sp", "u-ded-sp", "10.77.9.11", { nodeName: "node-1", ns: "sbx-system" }))
    const dedBc = projectPod(mkDaemonPod("sbx-previews", "blob-cache", "sbx-previews-bc", "u-ded-bc", "10.77.9.12", { nodeName: "node-1", ns: "sbx-system" }))
    const dedicated = collectProxyPodsByNode([sysNp, sysSp, sysBc, dedNp, dedSp, dedBc], nodesByName, "sbx-previews", { fallbackApp: "sbx", systemNamespace: "sbx-system" })
    expect(dedicated.nodeProxyByNode["node-1"]?.podName).toBe("sbx-previews-np")
    expect(dedicated.snapshotProxyByNode["node-1"]?.podName).toBe("sbx-previews-sp")
    expect(dedicated.blobCacheByNode["node-1"]?.podName).toBe("sbx-previews-bc")

    // 3. NitroSchedulerRegistry.getProxyPods, findPeerBlobHost, listBlobCacheNodes, and planCreate resolve shared sbx daemons while isolating standby/hold/evict
    const reg = track(new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 }))
    const ck = "us-west-2:c-shared:sbx"
    const n1 = mkNode("node-1", { cpu: "4", memory: "8Gi", zone: "us-west-2a", internalIp: "10.0.1.10", images: [TEST_IMAGE] })
    const n2 = mkNode("node-2", { cpu: "4", memory: "8Gi", zone: "us-west-2a", internalIp: "10.0.1.20", images: [TEST_IMAGE] })
    const sbxPeerBc = mkDaemonPod("sbx", "blob-cache", "sbx-bc-n2", "u-bc-n2", "10.77.8.22", { nodeName: "node-2", ns: "sbx-system" })
    const sbxBlobPod = mkDaemonPod("sbx", "sandbox", "sbx-blob-owner", "u-sbx-blob", "10.77.0.50", { nodeName: "node-2", ns: "sbx", annotations: { [BASE_SNAPSHOT_ANN]: "snapshots/shared-base.tar.zst" } })
    const sbxStandbyOnTightN1 = mkStandbyPod("warm-sbx-only", { app: "sbx", nodeName: "node-1", cpu: 2, memoryMiB: 4096, image: TEST_IMAGE })
    const sbxHoldOnN1 = mkHoldPod("hold-sbx-only", { app: "sbx", nodeName: "node-1", key: "eval-k", cpu: 2, memoryMiB: 4096 })
    const previewHold = mkHoldPod("hold-preview-only", { app: "sbx-previews", nodeName: "node-2", key: "eval-k", cpu: 2, memoryMiB: 4096 })

    reg.updateSnapshot(ck, [n1, n2], [sysNp, staleLegacyNp, sysSp, sysBc, sbxPeerBc, sbxBlobPod, sbxStandbyOnTightN1, sbxHoldOnN1, previewHold], Date.now(), { force: true })

    expect(reg.getProxyPods(ck, "sbx-previews", { fallbackApp: "sbx", systemNamespace: "sbx-system" }).nodeProxyByNode["node-1"]).toMatchObject({ podName: "sbx-np-sys", namespace: "sbx-system" })
    expect(reg.getProxyPods(ck, "sbx-previews").nodeProxyByNode).toEqual({})
    expect(reg.listBlobCacheNodes(ck, "sbx-previews", { fallbackApp: "sbx", systemNamespace: "sbx-system" }).map((p) => p.podName)).toEqual(["sbx-bc-sys", "sbx-bc-n2"])
    expect(reg.findPeerBlobHost(ck, "snapshots/shared-base.tar.zst", "node-1", "sbx-previews", { fallbackApp: "sbx", systemNamespace: "sbx-system" })?.podIp).toBe("10.77.8.22")

    // Keyed planCreate: sees only previewHold (not sbxHoldOnN1 or sbxStandbyOnTightN1) and resolves sbx-system proxies
    const keyedPlan = reg.planCreate(ck, {
      podName: "preview-sbx-1", app: "sbx-previews", fallbackProxyApp: "sbx", systemNamespace: "sbx-system",
      arch: "arm64", cpu: 2, memoryMiB: 4096, image: TEST_IMAGE, reserveKey: "eval-k",
    })
    expect(keyedPlan.standbyPods).toEqual([])
    expect(keyedPlan.holdPods.map((p) => p.metadata.name)).toEqual(["hold-preview-only"])
    expect(keyedPlan.nodeProxyByNode?.["node-1"]).toMatchObject({ podName: "sbx-np-sys", namespace: "sbx-system" })
    expect(keyedPlan.snapshotProxyByNode?.["node-1"]).toMatchObject({ podName: "sbx-sp-sys", namespace: "sbx-system" })
    expect(keyedPlan.blobCacheByNode?.["node-1"]).toMatchObject({ podName: "sbx-bc-sys", namespace: "sbx-system" })

    // Unkeyed cold create on tight node-1 (occupied by sbx standby): never evicts sbx's standby pod!
    const fullN2 = mkNode("node-2", { cpu: "2", memory: "4Gi", zone: "us-west-2a", internalIp: "10.0.1.20" })
    const occupyingSbx = mkPod("sbx-running-n2", { nodeName: "node-2", cpu: "2", memory: "4096Mi", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox" } })
    const regIso = track(new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 }))
    const tightN1 = mkNode("node-1", { cpu: "2", memory: "4Gi", zone: "us-west-2a", internalIp: "10.0.1.10" })
    regIso.updateSnapshot("c-iso", [tightN1, fullN2], [sbxStandbyOnTightN1, occupyingSbx, sysNp, sysSp, sysBc], Date.now(), { force: true })
    const coldPlan = regIso.planCreate("c-iso", {
      podName: "preview-sbx-2", app: "sbx-previews", fallbackProxyApp: "sbx", systemNamespace: "sbx-system",
      arch: "arm64", cpu: 2, memoryMiB: 4096, image: TEST_IMAGE,
    })
    expect(coldPlan.standbyPods).toEqual([])
    expect(coldPlan.evictStandbyPods).toBeUndefined()
    expect(coldPlan.preferredNodes).toEqual([])

    // Dedicated override inside planCreate prefers sbx-previews daemons over sbx daemons
    reg.upsertPod(ck, dedNp)
    reg.upsertPod(ck, dedSp)
    reg.upsertPod(ck, dedBc)
    const dedPlan = reg.planCreate(ck, {
      podName: "preview-sbx-ded", app: "sbx-previews", systemNamespace: "sbx-system",
      arch: "arm64", cpu: 2, memoryMiB: 4096, image: TEST_IMAGE,
    })
    expect(dedPlan.nodeProxyByNode?.["node-1"]?.podName).toBe("sbx-previews-np")
    expect(dedPlan.snapshotProxyByNode?.["node-1"]?.podName).toBe("sbx-previews-sp")
    expect(dedPlan.blobCacheByNode?.["node-1"]?.podName).toBe("sbx-previews-bc")
  })
})

describe("keyed reservations, --no-scale, standby preemption, Wave 1 dedup & companion pod specs", () => {
  test("keyed standby isolation, 409/404 claim retry, and Wave 1 informer 0-LIST dedup", async () => {
    const { srv, stubs, cluster } = makeClusterEnv(
      "kstandby",
      {
        initialNodes: [mkNode("n1", { cpu: "16", memory: "64Gi", images: [TEST_IMAGE] })],
        initialPods: [
          mkStandbyPod("warm-unkeyed", { nodeName: "n1", image: TEST_IMAGE, resourceVersion: "10" }),
          mkStandbyPod("warm-other", { nodeName: "n1", key: "other", image: TEST_IMAGE, resourceVersion: "11" }),
          mkStandbyPod("warm-race-1", { nodeName: "n1", key: "eval-1", image: TEST_IMAGE, resourceVersion: "12", creationTimestamp: "2026-01-01T00:01:00.000Z" }),
          mkStandbyPod("warm-match-2", { nodeName: "n1", key: "eval-1", image: TEST_IMAGE, resourceVersion: "13", creationTimestamp: "2026-01-01T00:00:00.000Z" }),
        ],
        onPatchPod: (name) => (name === "warm-race-1" ? Response.json({ status: "Failure", reason: "Conflict", code: 409 }, { status: 409 }) : null),
        onExec: () => ({ code: 0, stdout: "" }),
      },
      { configExtra: { reserve: 8 }, seedNodes: ["n1"] },
    )

    const reg = track(new NitroSchedulerRegistry())
    setInProcessNitroScheduler(reg)

    const created = await cluster.create(reqOf({ name: "sbx-keyed", reserveKey: "eval-1" }), () => {})
    expect(created.pod).toBe("warm-match-2")
    expect(srv.pods.get("warm-unkeyed")?.metadata?.labels?.["sbxctl.dev/role"]).toBe("standby")
    expect(srv.pods.get("warm-other")?.metadata?.labels?.["sbxctl.dev/role"]).toBe("standby")
    expect(srv.counts.exec).toBe(1)
    expect(stubs.sessions.has("warm-match-2-" + created.boot)).toBe(true)

    // Wave 1 dedup: informer is now warm, so a second create executes ZERO node/pod LIST calls
    const listsBefore = srv.counts.listNodes + srv.counts.listPods
    const created2 = await cluster.create(reqOf({ name: "sbx-unkeyed" }), () => {})
    expect(created2.pod).toBe("warm-unkeyed")
    expect(srv.counts.listNodes + srv.counts.listPods).toBe(listsBefore)
  })

  test("keyed hold claim (priorityClassName omission), packed hold Wave 2 wait, NameInUse cleanup, and Pending->Running watch", async () => {
    const n1 = mkNode("n1", { cpu: "4", memory: "8Gi", images: [TEST_IMAGE] })
    const keyedHold = mkHoldPod("hold-k1", { nodeName: "n1", key: "eval-1", reqCpu: "2500m", reqMemory: "5120Mi", cpu: 2, memoryMiB: 4096 })
    const pendingKeyed = mkHoldPod("hold-pend", { nodeName: "n1", key: "eval-wait", phase: "Pending", cpu: 2, memoryMiB: 4096, resourceVersion: "50" })

    const deleteOrder: string[] = []
    let triggerDupRace = false
    const { srv, config, transport, cluster } = makeClusterEnv(
      "khold",
      {
        initialNodes: [n1],
        initialPods: [keyedHold, pendingKeyed],
        onPostPod: (obj) => {
          if (triggerDupRace && obj.metadata?.name === "sbx-dup-race" && !srv.pods.has("sbx-dup-race")) {
            srv.pods.set("sbx-dup-race", mkPod("sbx-dup-race", { phase: "Running", nodeName: "n1", resourceVersion: "90" }))
          }
          return null
        },
        onDeletePod: (name) => (deleteOrder.push(name), null),
      },
      { configExtra: { reserve: 8 }, seedNodes: ["n1"] },
    )
    const reservations = createReservations(config, cluster, stubImages(), transport)

    // Keyed reserve omits priorityClassName while unkeyed sets sbx-reserve
    const rKeyed = await reservations.reserve("team", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096, key: "k-check", image: IMAGE_SPEC }, () => {})
    const createdKeyHold = [...srv.pods.values()].find((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === rKeyed.id)
    expect(createdKeyHold?.spec?.priorityClassName).toBeUndefined()
    expect(createdKeyHold?.metadata?.labels?.[RESERVATION_KEY]).toBe("k-check")

    const rUnkeyed = await reservations.reserve("team", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096, image: IMAGE_SPEC }, () => {})
    const createdUnkeyedHold = [...srv.pods.values()].find((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === rUnkeyed.id)
    expect(createdUnkeyedHold?.spec?.priorityClassName).toBe("sbx-reserve")

    // Claim keyed hold on full node: hold-k1 deleted before sandbox pod is created
    const res = await cluster.create(reqOf({ name: "sbx-via-hold", reserveKey: "eval-1" }), () => {})
    expect(res.pod).toBe("sbx-via-hold")
    expect(deleteOrder).toContain("hold-k1")
    expect(srv.pods.has("hold-k1")).toBe(false)

    // Pending keyed slot transitions to Running over WATCH
    setTimeout(() => {
      const runningPend = mkHoldPod("hold-pend", { nodeName: "n1", key: "eval-wait", phase: "Running", cpu: 2, memoryMiB: 4096, resourceVersion: "51" })
      srv.pods.set("hold-pend", runningPend)
      srv.emitWatchEvent("pod", "MODIFIED", runningPend)
    }, 30)
    const waited = await cluster.create(reqOf({ name: "sbx-wait-key", reserveKey: "eval-wait" }), () => {})
    expect(waited.pod).toBe("sbx-wait-key")

    // NameInUse race after hold claim cleans up claimedHoldPod
    srv.pods.set("hold-dup-clean", mkHoldPod("hold-dup-clean", { nodeName: "n1", key: "eval-dup", cpu: 2, memoryMiB: 4096, resourceVersion: "81" }))
    triggerDupRace = true
    await expect(cluster.create(reqOf({ name: "sbx-dup-race", reserveKey: "eval-dup" }), () => {})).rejects.toBeInstanceOf(NameInUse)
    expect(srv.pods.has("hold-dup-clean")).toBe(false)

    // Missing reserve key gives clear actionable error
    await expect(cluster.create(reqOf({ name: "sbx-missing", reserveKey: "nonexistent" }), () => {})).rejects.toThrow('no reserved slots are available for key "nonexistent"')
  })

  test("--no-scale caps to existingNodesHeadroom, returns 0 cleanly when full, errors on 403 nodes, and release enforces servedAdmin()", async () => {
    const { srv, config, transport, cluster } = makeClusterEnv(
      "noscale",
      { initialNodes: [mkNode("n1", { cpu: "6", memory: "12Gi", arch: "arm64" })], initialPods: [] },
      { configExtra: { reserve: 10 } },
    )
    const reservations = createReservations(config, cluster, stubImages(), transport)

    // Each hold asks for 2000m + 500m = 2500m CPU, 4096 + 1024 = 5120Mi -> 6000/2500 = 2 slots fit on n1
    const r = await reservations.reserve("team", { count: 5, seconds: 600, cpu: 2, memoryMiB: 4096, noScale: true, image: IMAGE_SPEC }, () => {})
    expect(r.slots).toBe(2)

    // Now n1 has 6 - 5 = 1 CPU left -> 0 slots remaining
    const rZero = await reservations.reserve("team", { count: 2, seconds: 600, cpu: 2, memoryMiB: 4096, noScale: true, image: IMAGE_SPEC }, () => {})
    expect(rZero.slots).toBe(0)

    // Served non-admin cannot release someone else's reservation; admin can
    const createdPods = [...srv.pods.values()].filter((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === r.id)
    for (const p of createdPods) p.metadata.labels["sbxctl.dev/owner"] = "alice"

    await expect(
      runWithServedContext({ served: true, user: "bob", admin: false }, () => reservations.release("team", [r.id])),
    ).rejects.toThrow("an admin may release it")

    const releasedByAdmin = await runWithServedContext({ served: true, user: "bob", admin: true }, () => reservations.release("team", [r.id]))
    expect(releasedByAdmin).toHaveLength(1)

    // nodes 403 causes clear --no-scale failure
    srv.setNodesForbidden(true)
    await expect(
      reservations.reserve("team", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096, noScale: true, image: IMAGE_SPEC }, () => {}),
    ).rejects.toThrow("--no-scale needs permission to read cluster nodes")
  })

  test("control-plane standby preemption patches standby->evicted then deletes, aborts delete on 422, and omits runtimeClassName only on built-in companions", async () => {
    const fullNode = mkNode("n-full", { cpu: "4", memory: "8Gi", images: [TEST_IMAGE] })
    const victimOk = mkStandbyPod("warm-victim", { app: "sbx", nodeName: "n-full", cpu: 2, memoryMiB: 4096, expires: "2030-01-01T00:05:00.000Z", resourceVersion: "10" })
    const deletedNames: string[] = []
    let failEvictWith422 = false

    const { srv, stubs, cluster } = makeClusterEnv(
      "preempt",
      {
        initialNodes: [fullNode],
        initialPods: [victimOk],
        onPatchPod: (name, ops) => {
          if (failEvictWith422 && name === "warm-race" && ops.some((o: any) => o.value === "evicted")) {
            return Response.json({ status: "Failure", reason: "Invalid", code: 422 }, { status: 422 })
          }
          return null
        },
        onDeletePod: (name) => {
          deletedNames.push(name)
          return null
        },
      },
      { seedNodes: ["n-full", "n-full-2"] },
    )
    srv.nodes.delete("n-full-2")

    // Different CPU/mem forces cold create (does not claim 2-vCPU standby), triggers standby eviction of warm-victim
    await cluster.create(
      reqOf({
        name: "sbx-preempt",
        cpu: 3,
        memoryMiB: 4096,
        spec: {
          env: {},
          egress: [{ domain: "example.com", headers: { X: "1" } }],
          sidecars: [
            { name: "edge", image: IMAGE_SPEC, command: ["true"], memoryMiB: 128, ports: [443] },
            { name: "custom", image: IMAGE_SPEC, command: ["true"], memoryMiB: 128, ports: [9000] },
          ],
        },
      }),
      () => {},
    )
    expect(deletedNames).toContain("warm-victim")

    // Custom sidecar retains isolated-sandbox while built-in edge/egress/snapshot run via shared DaemonSets (0 per-pod companions)
    expect(srv.pods.get("sbx-preempt")?.spec?.runtimeClassName).toBe("isolated-sandbox")
    expect(srv.pods.get("sbx-preempt-custom")?.spec?.runtimeClassName).toBe("isolated-sandbox")
    expect(srv.pods.get("sbx-preempt-edge")).toBeUndefined()
    expect(srv.pods.get("sbx-preempt-egress")).toBeUndefined()
    expect(srv.pods.get("sbx-preempt-snapshot")).toBeUndefined()
    expect(stubs.claims.length).toBeGreaterThanOrEqual(1)

    // Now test 422 race aborts deletion safely
    deletedNames.length = 0
    failEvictWith422 = true
    const full2 = mkNode("n-full-2", { cpu: "4", memory: "8Gi" })
    const victimRace = mkStandbyPod("warm-race", { app: "sbx", nodeName: "n-full-2", cpu: 2, memoryMiB: 4096, resourceVersion: "20" })
    srv.nodes.clear()
    srv.nodes.set("n-full-2", full2)
    srv.pods.set("warm-race", victimRace)

    await cluster.create(reqOf({ name: "sbx-race-cold", cpu: 3, memoryMiB: 4096 }), () => {})
    expect(deletedNames).not.toContain("warm-race")
    expect(srv.pods.has("warm-race")).toBe(true)
  })
})

describe("direct K8s WebSocket portForward & cluster.forward / closeForwards", () => {
  test("bridges TCP<->WS (stripping 2-byte LE header), refreshes 401 token on 1st & 2nd conn, and falls back to kubectl on 500", async () => {
    let validToken = "tok-2"
    let tokenCalls = 0
    const srv = track(
      createFakeK8sServer({
        initialPods: [mkPod("sbx-pf", { phase: "Running", nodeName: "n1" })],
        validateToken: (token) => token === validToken,
        onPortForwardData: (ws, chunk) => ws.send(Uint8Array.from([0, ...Buffer.from(`echo:${Buffer.from(chunk).toString()}`)])),
      }),
    )

    const fake = fakeNitro()
    const config = testConfig("pf")
    const transport = makeK8sTransport(srv, fake, { eksToken: () => (++tokenCalls === 1 ? "tok-expired" : (validToken = `tok-fresh-${tokenCalls}`)) })
    const aws = createAwsServices(config, transport)
    const cluster = createCluster(config, aws, stubImages(), transport)

    const localPort = await cluster.forward("sbx-pf", 2222)
    expect(localPort).toBeGreaterThan(0)
    const roundTrip = (msg: string) =>
      new Promise<string>((resolve, reject) => {
        const sock = createConnection({ host: "127.0.0.1", port: localPort }, () => sock.write(msg))
        let got = ""
        const timer = setTimeout(() => (sock.destroy(), reject(new Error(`TCP roundtrip timeout (got=${got})`))), 3000)
        sock.on("data", (d) => { if ((got += d.toString()).includes(`echo:${msg}`)) { clearTimeout(timer); sock.destroy(); resolve(got) } })
        sock.on("error", (err) => (clearTimeout(timer), reject(err)))
      })

    expect(await roundTrip("hello-1")).toBe("echo:hello-1")
    const countAfterFirst = srv.counts.portForward
    // Expire token before 2nd TCP connection on same forwarded port to test 2nd-conn 401 refresh!
    validToken = "tok-must-refresh-2"
    expect(await roundTrip("hello-2")).toBe("echo:hello-2")
    expect(srv.counts.portForward).toBeGreaterThan(countAfterFirst)

    cluster.closeForwards("sbx-pf")

    // A held way in (`sbx _connect`) outlives the cluster's disposal, which closes every other one.
    const heldPort = await cluster.forward("sbx-pf", 2222, undefined, { held: true })
    const plainPort = await cluster.forward("sbx-pf", 2222)
    cluster.dispose()
    const reaches = (port: number) =>
      new Promise<boolean>((resolve) => {
        const sock = createConnection({ host: "127.0.0.1", port }, () => (sock.destroy(), resolve(true)))
        sock.on("error", () => resolve(false))
      })
    expect(await reaches(plainPort)).toBe(false)
    expect(await reaches(heldPort)).toBe(true)

    // Non-401 WebSocket error falls back cleanly to kubectl port-forward
    const fallbackTransport: NitroTransport = {
      ...transport,
      portForwardWs: async () => ({ fallbackToKubectl: true, error: "500" }),
    }
    const clusterFallback = createCluster(config, aws, stubImages(), fallbackTransport)
    const fbPort = await clusterFallback.forward("sbx-pf", 2222)
    expect(fbPort).toBeGreaterThanOrEqual(40000)
    expect(fake.forwards.length).toBe(1)
  })
})

describe("AWS manifest/secret cache and AWS_CA_BUNDLE forwarding", () => {
  test("readSnapshotManifest caches L1 & L2, honors bypassCache & maxAgeMs, deleteS3Snapshot invalidates, readSecret caches, and AWS_CA_BUNDLE sets tls.ca", async () => {
    const tmp = mkTmpDir("sbx-aws-cache-")
    const ca = generateSelfSignedCa("custom-aws-ca")
    const caPath = join(tmp, "bundle.pem")
    writeFileSync(caPath, ca.caCert)

    const prevEnv = {
      AWS_CA_BUNDLE: process.env.AWS_CA_BUNDLE,
      AWS_ACCESS_KEY_ID: process.env.AWS_ACCESS_KEY_ID,
      AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY,
    }
    scope.add(() => {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
      }
    })
    process.env.AWS_CA_BUNDLE = caPath
    expect(readAwsCaBundle()).toBe(ca.caCert)

    const fake = fakeNitro()
    const bucket = `cache-bkt-${Date.now()}`
    fake.s3Buckets.set(bucket, new Map([
      ["snapshots/s1.json", JSON.stringify({ version: 2, kind: "base", id: "s1", image: "img:1", arch: "arm64", compression: "zstd", dataKey: "snapshots/s1.tar.zst", sizeBytes: 12, sandbox: "api", createdAt: new Date().toISOString() })],
      ["snapshots/s1.tar.zst", "bytes"],
    ]))
    fake.secrets.set("sbx/secret/gh", { value: JSON.stringify({ TOKEN: "abc" }), arn: "arn:s", deleted: false })

    let s3GetCount = 0
    let secretGetCount = 0
    const countingTransport: NitroTransport = {
      ...fake.transport,
      exec: async (cmd, args, opts) => {
        if (cmd === "aws" && args[0] === "s3" && args[1] === "cp") s3GetCount++
        if (cmd === "aws" && args[0] === "secretsmanager" && args[1] === "get-secret-value") secretGetCount++
        return fake.transport.exec(cmd, args, opts)
      },
    }

    const aws1 = createAwsServices(resolveNitroOptions({ region: "us-west-2" }), countingTransport)
    expect((await aws1.readSnapshotManifest(bucket, "s1"))?.id).toBe("s1")
    expect(s3GetCount).toBe(1)
    expect((await aws1.readSnapshotManifest(bucket, "s1"))?.id).toBe("s1")
    expect(s3GetCount).toBe(1) // L1 hit

    await aws1.readSnapshotManifest(bucket, "s1", { bypassCache: true })
    expect(s3GetCount).toBe(2)

    await Bun.sleep(15)
    await aws1.readSnapshotManifest(bucket, "s1", { maxAgeMs: 5 })
    expect(s3GetCount).toBe(3)

    // secretCache 5m TTL
    expect(await aws1.readSecret("gh")).toEqual({ TOKEN: "abc" })
    expect(await aws1.readSecret("gh")).toEqual({ TOKEN: "abc" })
    expect(secretGetCount).toBe(1)

    // deleteS3Snapshot invalidates manifest cache
    await aws1.deleteS3Snapshot(bucket, "s1")
    expect(await aws1.readSnapshotManifest(bucket, "s1")).toBeNull()

    // Direct SigV4 fetch forwards readAwsCaBundle() via tls `ca` and exercises L2 disk manifest cache
    process.env.AWS_ACCESS_KEY_ID = "AKIAFAKE"
    process.env.AWS_SECRET_ACCESS_KEY = "secret"
    let seenCa: string | undefined
    let l2S3Gets = 0
    const diskManifest = {
      version: 2,
      kind: "base",
      id: "l2-snap",
      image: "img:1",
      arch: "arm64",
      compression: "zstd",
      dataKey: "snapshots/l2-snap.tar.zst",
      sizeBytes: 10,
      sandbox: "api",
      createdAt: new Date().toISOString(),
    }
    const l2Bucket = `l2-bkt-${Date.now()}`
    const httpTransport: NitroTransport = {
      exec: defaultNitroTransport.exec,
      forward: defaultNitroTransport.forward,
      sleep: async () => {},
      fetch: async (url, init) => {
        seenCa = init?.ca
        const res = (text: string) => ({ status: 200, headers: new Headers(), text: async () => text, body: null })
        if (url.startsWith("https://sts.")) return res("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:x</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>")
        if (url.includes("snapshots/l2-snap.json") && (!init?.method || init.method === "GET")) return (l2S3Gets++, res(JSON.stringify(diskManifest)))
        return res(url.includes("list-type=2") ? "<ListBucketResult></ListBucketResult>" : "")
      },
    }
    const httpAws1 = createAwsServices(resolveNitroOptions({ region: "us-west-2" }), httpTransport)
    await httpAws1.accountId()
    expect(seenCa).toBe(ca.caCert)
    expect((await httpAws1.readSnapshotManifest(l2Bucket, "l2-snap"))?.id).toBe("l2-snap")
    expect(l2S3Gets).toBe(1)

    // Fresh AwsServices instance hits L2 disk cache without an S3 GET
    const httpAws2 = createAwsServices(resolveNitroOptions({ region: "us-west-2" }), httpTransport)
    expect((await httpAws2.readSnapshotManifest(l2Bucket, "l2-snap"))?.id).toBe("l2-snap")
    expect(l2S3Gets).toBe(1)
    await httpAws2.deleteS3Snapshot(l2Bucket, "l2-snap")
  })
})

describe("PR #97 review fixes", () => {
  test("cleans up abandoned warm-* standby & companions before Wave B, closes forward aliases on stop, and captures SANDBOX on DELETED exitSnapshot", async () => {
    const deadWarm = mkPod("warm-old-1", {
      phase: "Succeeded",
      nodeName: "n1",
      labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-recreate" },
    })
    const staleSnap = mkPod("sbx-recreate-sn-old", {
      phase: "Running",
      nodeName: "n1",
      labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot", "sbxctl.dev/sandbox": "sbx-recreate" },
    })
    const freshStandby = mkStandbyPod("warm-fresh-1", { nodeName: "n1", image: TEST_IMAGE, resourceVersion: "25" })

    let claimedBeforeCleanup = false
    const { srv, cluster } = makeClusterEnv(
      "pr97-recreate",
      {
        initialNodes: [mkNode("n1", { cpu: "8", memory: "16Gi", images: [TEST_IMAGE] })],
        initialPods: [deadWarm, staleSnap, freshStandby],
        onPatchPod: (name) => {
          if (name === "warm-fresh-1" && (srv.pods.has("warm-old-1") || srv.pods.has("sbx-recreate-sn-old"))) {
            claimedBeforeCleanup = true
          }
          return null
        },
        onExec: () => ({ code: 0, stdout: "" }),
        onPortForwardData: (ws, chunk) => ws.send(Uint8Array.from([0, ...chunk])),
      },
      { configExtra: { reserve: 4 }, seedNodes: ["n1"] },
    )

    const created = await cluster.create(reqOf({ name: "sbx-recreate" }), () => {})
    expect(claimedBeforeCleanup).toBe(false)
    expect(created.pod).toBe("warm-fresh-1")
    expect(created.sandboxKey).toBe("sbx-recreate")
    expect(srv.pods.has("warm-old-1")).toBe(false)
    expect(srv.pods.has("sbx-recreate-sn-old")).toBe(false)

    // Forward tracked under pod + sandboxKey alias closes when stopped via sandboxKey
    const pfPort = await cluster.forward(created.pod, 2222, created.sandboxKey)
    const sock = await new Promise<ReturnType<typeof createConnection>>((resolve, reject) => {
      const s = createConnection({ host: "127.0.0.1", port: pfPort }, () => resolve(s))
      s.once("error", reject)
    })
    const closedP = new Promise<void>((resolve) => sock.once("close", () => resolve()))
    await cluster.stop("sbx-recreate")
    await closedP
    sock.destroy()

    // exitSnapshot captures SANDBOX label on DELETED watch event and cleans up sandboxKey
    const deletedWarm = mkPod("warm-exit-1", {
      phase: "Running",
      nodeName: "n1",
      labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b1234", "sbxctl.dev/sandbox": "sbx-exit-key" },
    })
    srv.pods.set("warm-exit-1", deletedWarm)
    srv.pods.set("sbx-exit-key-egress", mkPod("sbx-exit-key-egress", { phase: "Running", labels: { "sbxctl.dev/sandbox": "sbx-exit-key" } }))
    setTimeout(() => {
      srv.pods.delete("warm-exit-1")
      srv.emitWatchEvent("pod", "DELETED", deletedWarm)
    }, 30)
    const exited = await cluster.exitSnapshot("nitro:pod:warm-exit-1:b1234", 5)
    expect("none" in exited).toBe(true)
    expect(srv.pods.has("sbx-exit-key-egress")).toBe(false)
  })

  test("enforces owner isolation on keyed reservations in served mode and recovers sysNs informer on non-403 errors", async () => {
    const ownedStandby = mkStandbyPod("warm-alice", { nodeName: "n1", key: "team-k", image: TEST_IMAGE })
    ownedStandby.metadata.labels[OWNER] = "alice"
    const otherStandby = mkStandbyPod("warm-bob", { nodeName: "n1", key: "team-k", image: TEST_IMAGE })
    otherStandby.metadata.labels[OWNER] = "bob"
    const ownedHold = mkHoldPod("hold-alice", { nodeName: "n1", key: "team-k", cpu: 2, memoryMiB: 4096 })
    ownedHold.metadata.labels[OWNER] = "alice"
    const req = { podName: "sbx-t", app: "sbx", arch: "arm64", cpu: 2, memoryMiB: 4096, image: TEST_IMAGE, reserveKey: "team-k", reserveOwner: "bob" }
    expect(isStandbyLabelMatch(ownedStandby, req)).toBe(false)
    expect(isStandbyLabelMatch(otherStandby, req)).toBe(true)
    expect(isHoldLabelMatch(ownedHold, req)).toBe(false)

    const { srv, config, transport, cluster } = makeClusterEnv(
      "pr97-owner",
      {
        initialNodes: [mkNode("n1", { cpu: "8", memory: "16Gi", images: [TEST_IMAGE] })],
        initialPods: [],
      },
      { configExtra: { reserve: 4 }, seedNodes: ["n1"] },
    )
    const reservations = createReservations(config, cluster, stubImages(), transport)
    const aliceRes = await runWithServedContext({ served: true, user: "alice", admin: false }, () =>
      reservations.reserve("team", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096, key: "alice-secret-key", image: IMAGE_SPEC }, () => {}),
    )
    const bobList = await runWithServedContext({ served: true, user: "bob", admin: false }, () => reservations.list("team"))
    expect(bobList).toEqual([])
    await expect(
      runWithServedContext({ served: true, user: "bob", admin: false }, () => reservations.release("team", { key: "missing-k" })),
    ).rejects.toThrow("profile team holds no reservation with key \"missing-k\" (it holds none)")
    await expect(
      runWithServedContext({ served: true, user: "bob", admin: false }, () => reservations.release("team", ["missing-id"])),
    ).rejects.toThrow("profile team holds no reservation missing-id (it holds none)")
    // Keyed standby/hold labels carry OWNER
    const alicePod = [...srv.pods.values()].find((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === aliceRes.id)
    expect(alicePod?.metadata?.labels?.[OWNER]).toBe("alice")

    // ensureInformer: transient sysNs error starts sysNs watch loop and recovers; 403 skips cleanly
    const reg = track(new NitroSchedulerRegistry())
    let sysListCalls = 0
    const sysWatches: string[] = []
    const transientSource: InformerK8sSource = {
      systemNamespace: "sbx-system",
      list: async (kind, opts) => {
        if (opts?.namespace === "sbx-system" && ++sysListCalls === 1) throw new KubeStatusError("ServiceUnavailable", 503, "ServiceUnavailable")
        return { items: kind === "node" ? [mkNode("n-sys", { arch: "arm64" })] : [], resourceVersion: "1" }
      },
      watch: async <T>(kind: "pod" | "node", opts: { readonly signal?: AbortSignal; readonly namespace?: string }, onEvent: (ev: any) => T | undefined) => {
        if (kind === "pod" && opts.namespace === "sbx-system") {
          sysWatches.push("started")
          onEvent({
            type: "INITIAL",
            items: [mkPod("np-sys", { phase: "Running", nodeName: "n-sys", labels: { "sbxctl.dev/role": "node-proxy", "sbxctl.dev/app": "sbx" } })],
          })
        }
        await new Promise<void>((res) => opts.signal?.addEventListener("abort", () => res(), { once: true }))
        return undefined
      },
    }
    expect(await reg.ensureInformer("c-transient", transientSource)).toBe(true)
    await waitUntil(() => sysWatches.length > 0 && Boolean(reg.getProxyPods("c-transient", "sbx").nodeProxyByNode["n-sys"]))

    const regForbidden = track(new NitroSchedulerRegistry())
    const forbiddenWatches: string[] = []
    const forbiddenSource: InformerK8sSource = {
      systemNamespace: "sbx-system",
      list: async (kind, opts) => {
        if (opts?.namespace === "sbx-system") throw new KubeStatusError("Forbidden", 403, "Forbidden")
        return { items: kind === "node" ? [mkNode("n-sys")] : [], resourceVersion: "1" }
      },
      watch: async (_kind, opts) => {
        if (opts.namespace === "sbx-system") forbiddenWatches.push("should-not-start")
        await new Promise<void>((res) => opts.signal?.addEventListener("abort", () => res(), { once: true }))
        return undefined
      },
    }
    expect(await regForbidden.ensureInformer("c-403", forbiddenSource)).toBe(true)
    await Bun.sleep(20)
    expect(forbiddenWatches).toEqual([])
  })
})

describe("Peak-50 Seam: cluster.ts 50-way warm-standby concurrency and standby lease release", () => {
  const mkPeak50Harness = async (standbyCount: number) => {
    const now = Date.now()
    const standbys = Array.from({ length: standbyCount }, (_, i) => {
      const idx = i + 1
      const name = `warm-p50-${String(idx).padStart(2, "0")}`
      return mkStandbyPod(name, {
        nodeName: "node-p50",
        image: TEST_IMAGE,
        uid: `uid-${name}`,
        resourceVersion: String(20 + idx),
        creationTimestamp: new Date(now - (standbyCount - idx) * 1000).toISOString(),
        expires: new Date(now + 300_000).toISOString(),
        activeDeadlineSeconds: 90000,
        startTime: new Date(now - (standbyCount - idx) * 1000).toISOString(),
        podIP: `10.20.2.${idx}`,
        annotations: { [AGENT_NONCE_ANN]: `nonce-${idx}` },
      })
    })
    const srv = track(createFakeK8sServer({
      initialNodes: [mkNode("node-p50", { cpu: "192", memory: "384Gi", images: [TEST_IMAGE], zone: "us-west-2a", internalIp: "10.20.0.10" })],
      initialPods: standbys,
    }))
    seedSharedProxiesOnFakeK8s(srv, { nodeNames: ["node-p50"] })
    const claimedIps = new Set<string>()
    let [claimAttempts, conflict409s, nodePutCalls, snapshotPutCalls] = [0, 0, 0, 0]
    let failWith: Error | null = null
    const stubs = makeStubProxyAndAgentClients(srv, {
      onPutSession: (target) => { if (target.port === 8081) snapshotPutCalls++; else nodePutCalls++ },
      onClaimWithSession: async (target, req) => {
        claimAttempts++
        if (failWith) throw failWith
        await Bun.sleep(5)
        if (claimedIps.has(target.podIp)) { conflict409s++; return { status: 409 as const, topology: "direct" as const } }
        claimedIps.add(target.podIp)
        return { status: 200 as const, topology: "direct" as const, done: Promise.resolve(), sessionRegistered: Boolean(req.sessionId && req.session), agentStarted: Boolean(req.autoStart) }
      },
    })
    const reg = track(new NitroSchedulerRegistry({ standbyLeaseTtlMs: 5_000 }))
    setInProcessNitroScheduler(reg)
    const config = testConfig("p50")
    const transport = makeK8sTransport(srv, fakeNitro(), { sharedProxyClient: stubs.sharedProxyClient, agentClient: stubs.agentClient })
    const cluster = createCluster(config, createAwsServices(config, transport), stubImages(), transport)
    const clusterKey = `us-west-2:${config.cluster}:sbx`
    await cluster.loadSharedProxyInfo()
    reg.updateSnapshot(clusterKey, [...srv.nodes.values()], [...srv.pods.values()])
    return {
      reg, cluster, clusterKey,
      setFailWith: (e: Error | null) => { failWith = e },
      getStats: () => ({ claimAttempts, conflict409s, claimedCount: claimedIps.size, nodePutCalls, snapshotPutCalls, patchCount: srv.counts.patchPod }),
    }
  }

  test("50 concurrent cluster.create() warm-standby claims produce 0 409 retries, skip :8445 PUT via claimWithSession, and claim 50 distinct pods", async () => {
    const h = await mkPeak50Harness(50)
    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        h.cluster.create(reqOf({ name: `burst-${String(i + 1).padStart(2, "0")}`, getCompactBundle: async () => "H4sIAAAAAAAA/burst" }), () => {}),
      ),
    )
    expect(new Set(results.map((r) => r.pod)).size).toBe(50)
    const streams = await Promise.all(results.map((r) => r.bootStream!.consume(() => {})))
    expect(streams.every((s) => s.ok)).toBe(true)
    expect(h.getStats()).toMatchObject({ claimedCount: 50, claimAttempts: 50, conflict409s: 0, nodePutCalls: 0, snapshotPutCalls: 50 })
    await h.cluster.flushPendingPatches()
    expect(h.getStats().patchCount).toBe(50)
  })

  test("cluster.create() releases standby lease on non-409 agent failure so the next caller immediately reuses that pod", async () => {
    const h = await mkPeak50Harness(1)
    h.setFailWith(new AgentRequestError("agent 500", 500, "boom"))
    await expect(h.cluster.create(reqOf({ name: "fail-first" }), () => {})).rejects.toThrow("agent 500")
    expect(h.reg.snapshotState(h.clusterKey)?.standbyLeases).toEqual([])
    h.setFailWith(null)
    const ok = await h.cluster.create(reqOf({ name: "succeed-second" }), () => {})
    expect(ok.pod).toBe("warm-p50-01")
    await h.cluster.flushPendingPatches()
  })

  test("PR #100 fixes: cold listProxyPodsBySelector finds sbx-system, 30d session TTL, standby 409 conflict cleanup safety, and 401 masterKey refresh", async () => {
    // 1. 30d session TTL instead of 86,400s cap
    const snapUnlimited = buildSnapshotSessionPayload({
      sessionId: "s-1", podName: "p-1", podUid: "u-1", podIp: "10.0.0.1", boot: "b1", sandboxName: "s1",
      image: TEST_IMAGE, arch: "arm64", bucket: "b", region: "us-west-2", token: "tok", exitId: "ex-1", lifetimeSeconds: 0,
    })
    expect(snapUnlimited.ttlSeconds).toBe(30 * 86_400)
    const nodeTenDays = await buildNodeProxySessionPayload({
      sessionId: "s-2", podName: "p-2", podUid: "u-2", podIp: "10.0.0.2", sandboxName: "s2", region: "us-west-2", lifetimeSeconds: 10 * 86_400, readSecret: async () => ({}),
    })
    expect(nodeTenDays.ttlSeconds).toBe(10 * 86_400)
    // Exchanges: the node proxy is given them, the maker's edge token and where to ask for the
    // sandbox's identity, from the edge sidecar's environment.
    const exchanges = [{ id: "svc", domains: ["api.svc.test"], tokenEndpoint: "https://auth.svc.test/token", audience: "https://auth.svc.test", header: "Authorization", format: "Bearer {token}" }]
    const withExchange = await buildNodeProxySessionPayload({
      sessionId: "s-3", podName: "p-3", podUid: "u-3", podIp: "10.0.0.3", sandboxName: "s3", region: "us-west-2", lifetimeSeconds: 0, readSecret: async () => ({}),
      edgeSidecar: { name: "edge", image: "x", command: [], env: { SBX_INTERCEPT: "amazonaws.com,api.svc.test", SBX_EDGE_EXCHANGES: JSON.stringify(exchanges), SBX_EDGE_TOKEN: "edge-tok", SBX_IDENTITY_URL: "https://cp.test/v1/sandbox/identity-token" } } as never,
    })
    expect((withExchange.edge as Record<string, unknown>).exchange).toEqual({ exchanges, identityUrl: "https://cp.test/v1/sandbox/identity-token", token: "edge-tok" })
    expect((withExchange.edge as Record<string, unknown>).intercept).toEqual(["amazonaws.com", "api.svc.test"])
    const without = await buildNodeProxySessionPayload({
      sessionId: "s-4", podName: "p-4", podUid: "u-4", podIp: "10.0.0.4", sandboxName: "s4", region: "us-west-2", lifetimeSeconds: 0, readSecret: async () => ({}),
      edgeSidecar: { name: "edge", image: "x", command: [], env: { SBX_INTERCEPT: "amazonaws.com" } } as never,
    })
    expect(without.edge as Record<string, unknown>).not.toHaveProperty("exchange")
    // An edge without AWS (exchanges only): no AWS on the node proxy at all.
    const awsOff = await buildNodeProxySessionPayload({
      sessionId: "s-5", podName: "p-5", podUid: "u-5", podIp: "10.0.0.5", sandboxName: "s5", region: "us-west-2", lifetimeSeconds: 0, readSecret: async () => ({}),
      edgeSidecar: { name: "edge", image: "x", command: [], env: { SBX_INTERCEPT: "api.svc.test", SBX_AWS_OFF: "1", SBX_EDGE_EXCHANGES: JSON.stringify(exchanges), SBX_EDGE_TOKEN: "edge-tok", SBX_IDENTITY_URL: "https://cp.test/v1/sandbox/identity-token" } } as never,
    })
    expect(awsOff.edge as Record<string, unknown>).not.toHaveProperty("aws")
    expect((awsOff.edge as Record<string, unknown>).exchange).toBeDefined()
    // A role per person: the node proxy is given the template, never a role it would assume with
    // the provider's identity, and the session's identity even with no exchange.
    const perPerson = await buildNodeProxySessionPayload({
      sessionId: "s-6", podName: "p-6", podUid: "u-6", podIp: "10.0.0.6", sandboxName: "s6", region: "us-west-2", lifetimeSeconds: 0, readSecret: async () => ({}), placeholderAkid: "AKIASBXSESSION000000",
      edgeSidecar: { name: "edge", image: "x", command: [], env: { SBX_INTERCEPT: "amazonaws.com", AWS_REGION: "us-west-2", SBX_AWS_ROLE_PER_PERSON: "arn:aws:iam::123456789012:role/{person}-dev", SBX_EDGE_TOKEN: "edge-tok", SBX_IDENTITY_URL: "https://cp.test/v1/sandbox/identity-token" } } as never,
    })
    expect((perPerson.edge as Record<string, any>).aws).toEqual({ region: "us-west-2", placeholderAkid: "AKIASBXSESSION000000", rolePerPerson: "arn:aws:iam::123456789012:role/{person}-dev" })
    expect((perPerson.edge as Record<string, unknown>).exchange).toEqual({ exchanges: [], identityUrl: "https://cp.test/v1/sandbox/identity-token", token: "edge-tok" })

    // 2. Cold listProxyPodsBySelector discovers ${ns}-system even before loadSharedProxyInfo()
    const srvSys = track(createFakeK8sServer({
      initialNodes: [mkNode("n-sys", { cpu: "8", memory: "16Gi", images: [TEST_IMAGE], internalIp: "10.30.0.10" })],
      initialPods: [],
    }))
    srvSys.others.set("namespaces//sbx-system", { apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx-system" } })
    const seededSys = seedSharedProxiesOnFakeK8s(srvSys, { namespace: "sbx-system", nodeNames: ["n-sys"] })
    const deletedTargets: Array<{ port: number; namespace?: string; sid: string }> = []
    const stubsSys = makeStubProxyAndAgentClients(srvSys, {
      onDeleteSession: (target, sid) => {
        deletedTargets.push({ port: target.port, ...(target.namespace ? { namespace: target.namespace } : {}), sid })
      },
    })
    const cfgSys = testConfig("cold-sys")
    const baseTransportSys = makeK8sTransport(srvSys, fakeNitro(), { sharedProxyClient: stubsSys.sharedProxyClient, agentClient: stubsSys.agentClient })
    const transportSys: NitroTransport = { ...baseTransportSys, sleep: (ms) => new Promise((r) => setTimeout(r, ms)) }
    // Create running pod on warm cluster, then stop from a FRESH cold cluster with empty sharedProxyMem!
    const podRunning = mkPod("sbx-cold-rm", {
      phase: "Running",
      nodeName: "n-sys",
      uid: "uid-cold-rm",
      podIP: "10.30.1.5",
      labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-cold-rm", "sbxctl.dev/boot": "bcold1" },
      annotations: { "sbxctl.dev/shared-proxy": "1", "sbxctl.dev/agent-nonce": "ncold" },
    })
    srvSys.pods.set("sbx-cold-rm", podRunning)
    const freshCluster = createCluster(cfgSys, createAwsServices(cfgSys, transportSys), stubImages(), transportSys)
    await freshCluster.stop("sbx-cold-rm", {
      running: { pod: "sbx-cold-rm", sandboxKey: "sbx-cold-rm", boot: "bcold1", nodeName: "n-sys", podIp: "10.30.1.5", podUid: "uid-cold-rm", sharedProxy: true, companions: [] },
    })
    expect(srvSys.requests.some((r) => r.path === "/api/v1/namespaces/sbx-system/pods")).toBe(true)
    expect(deletedTargets.some((d) => d.port === 8081 && d.sid === "sbx-cold-rm-bcold1")).toBe(true)
    expect(deletedTargets.some((d) => d.port === 8445 && d.sid === "sbx-cold-rm-bcold1")).toBe(true)

    // 3. Standby 401 refresh updates masterKey for fallback + early regSettledP rejection does not delete pod won by another caller
    const standbys = [
      mkStandbyPod("warm-r401", { nodeName: "n-sys", image: TEST_IMAGE, uid: "uid-r401", resourceVersion: "1", podIP: "10.30.1.20", annotations: { [AGENT_NONCE_ANN]: "n-r401" } }),
    ]
    srvSys.pods.set("warm-r401", standbys[0]!)
    const rotatedKey = "rotated-agent-master-key-32bytes"
    const seenTokens: string[] = []
    let claimStep = 0
    const rotatedStubs = makeStubProxyAndAgentClients(srvSys, {
      onClaimWithSession: async (target) => {
        claimStep++
        if (claimStep === 1) {
          // Rotate secret in fake K8s before throwing 401 so refreshSharedProxyInfoOn401 reads rotatedKey
          srvSys.others.set("secrets/sbx-system/sbx-agent-master", {
            apiVersion: "v1", kind: "Secret", metadata: { name: "sbx-agent-master", namespace: "sbx-system" },
            data: { token: Buffer.from(rotatedKey).toString("base64") },
          })
          throw new AgentRequestError("unauthorized", 401)
        }
        return { status: 200 as const, topology: "direct" as const, done: Promise.resolve(), sessionRegistered: true, agentStarted: true }
      },
      onClaimStream: async (target) => {
        seenTokens.push(target.podToken)
        return { status: 200 as const, topology: "direct" as const, done: Promise.resolve() }
      },
    })
    // Override agentClient with reserveStandby spy so tryClaimStandby sends rotated podToken
    const reserveTokens: string[] = []
    const origReserve = rotatedStubs.agentClient.reserveStandby.bind(rotatedStubs.agentClient)
    const wrappedAgent = {
      ...rotatedStubs.agentClient,
      reserveStandby: async (target: any, tok: string, opts?: any) => {
        reserveTokens.push(target.podToken)
        return origReserve(target, tok, opts)
      },
    }
    const reg = track(new NitroSchedulerRegistry())
    setInProcessNitroScheduler(reg)
    const tRot = makeK8sTransport(srvSys, fakeNitro(), { sharedProxyClient: rotatedStubs.sharedProxyClient, agentClient: wrappedAgent as any })
    const cRot = createCluster(cfgSys, createAwsServices(cfgSys, tRot), stubImages(), tRot)
    const ck = `us-west-2:${cfgSys.cluster}:sbx`
    await cRot.loadSharedProxyInfo()
    reg.updateSnapshot(ck, [...srvSys.nodes.values()], [...srvSys.pods.values()])
    const rotRunning = await cRot.create(reqOf({ name: "sbx-rot-1", getCompactBundle: async () => "H4sIAAAAAAAA/rot" }), () => {})
    expect(rotRunning.pod).toBe("warm-r401")
    expect(reserveTokens[0]).toBe(derivePodAgentToken(rotatedKey, "sbx", "warm-r401", "n-r401").podToken)
    if (rotRunning.bootStream) await rotRunning.bootStream.consume(() => {})

    // 4. Early regSettledP rejection while K8s PATCH fails with 409 conflict owned by another caller does not delete other caller's pod
    const conflictPod = mkStandbyPod("warm-race", { nodeName: "n-sys", image: TEST_IMAGE, uid: "uid-race", resourceVersion: "1000", podIP: "10.30.1.30", annotations: { [AGENT_NONCE_ANN]: "n-race" } })
    srvSys.pods.set("warm-race", conflictPod)
    srvSys.emitWatchEvent("pod", "ADDED", conflictPod)
    reg.updateSnapshot(ck, [...srvSys.nodes.values()], [...srvSys.pods.values()], Date.now(), { force: true })
    let releaseConflictPatch!: () => void
    const origFetch = tRot.fetch!
    const tRace: NitroTransport = {
      ...tRot,
      fetch: async (url, init) => {
        if (init?.method === "PATCH" && url.endsWith("/pods/warm-race")) {
          // Simulate another caller winning warm-race while our PATCH is in flight!
          const cur = structuredClone(srvSys.pods.get("warm-race")!)
          cur.metadata.labels["sbxctl.dev/role"] = "sandbox"
          cur.metadata.labels["sbxctl.dev/sandbox"] = "other-caller"
          srvSys.pods.set("warm-race", cur)
          await new Promise<void>((res) => { releaseConflictPatch = res })
          return {
            status: 409,
            headers: new Headers(),
            text: async () => JSON.stringify({ kind: "Status", status: "Failure", reason: "Conflict", message: "Operation cannot be fulfilled on pods", code: 409 }),
            body: null,
          }
        }
        return origFetch(url, init)
      },
      sharedProxyClient: {
        ...rotatedStubs.sharedProxyClient,
        putSession: async (target: any, sid: string, payload: Record<string, unknown>, opts?: any) => {
          if (target.port === 8081 && sid.startsWith("warm-race-")) {
            await Bun.sleep(10)
            releaseConflictPatch?.()
            throw new Error("reg failed on race")
          }
          return rotatedStubs.sharedProxyClient.putSession(target, sid, payload, opts)
        },
      } as any,
    }
    const cRace = createCluster(cfgSys, createAwsServices(cfgSys, tRace), stubImages(), tRace)
    await cRace.loadSharedProxyInfo()
    await expect(cRace.create(reqOf({ name: "sbx-loser" }), () => {})).rejects.toThrow("reg failed on race")
    expect(srvSys.pods.get("warm-race")?.metadata?.labels?.["sbxctl.dev/sandbox"]).toBe("other-caller")
    void seenTokens
    void seededSys
  })
})
