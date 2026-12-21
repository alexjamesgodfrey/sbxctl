/**
 * Sandbox resizing (`sbx resize` and `sbx up --cpu/--memory`): resource parsing, pre-staging before
 * sleep/snapshot/wake across the engine, control plane, and AWS Nitro provider, and cleanup on failure.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { CoreSettings, SandboxContext, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest, type ProviderInstance } from "../src/core/provider.ts"
import { nitroWith, SBX_NFS_ABI, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { BOOT, NFS_ABI, ROLE, RUNTIME_CFG_HASH, SANDBOX, STAGING_FOR } from "../src/providers/nitro/pods.ts"
import { NitroSchedulerRegistry } from "../src/providers/nitro/scheduler.ts"
import { AGENT_NONCE_ANN } from "../src/providers/nitro/types.ts"
import { fileState } from "../src/state/file.ts"
import { fakeNitro } from "./fake-nitro.ts"
import { fakeProvider } from "./fake-provider.ts"
import {
  createFakeK8sServer,
  imageHash16,
  makeK8sTransport,
  makeStubProxyAndAgentClients,
  mkNode,
  mkPod,
  mkStandbyPod,
  seedSharedProxiesOnFakeK8s,
} from "./helpers/nitro-cluster.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-resize-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR, { recursive: true })
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const { makeEngine } = await import("../src/core/engine.ts")
const { sandboxReport } = await import("../src/core/report.ts")
const {
  effectiveResourcesOf,
  parseCpu,
  parseMemoryMiB,
  reportedResourcesOf,
  resourceOverrideOf,
  runningResourcesOf,
  toCoreSize,
} = await import("../src/core/resources.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { withRequestContext } = await import("../src/core/context.ts")
const { STATE_DIR } = await import("../src/core/host.ts")
const { teamFileOnly } = await import("../src/core/team-settings.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { ownResize, serve } = await import("../src/control/server.ts")
const { signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { guest } = await import("../src/plugins/guest/index.ts")
const state = await import("../src/core/state.ts")

let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
let said: string[] = []

beforeEach(() => {
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation(() => {})
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = {
  currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(),
  currentTimeMillis: real.currentTimeMillis,
  currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(),
  currentTimeNanos: real.currentTimeNanos,
  monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(),
  monotonicTimeNanos: real.monotonicTimeNanos,
  sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)),
}
const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))
const refused = async (effect: Effect.Effect<unknown, SbxError>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect.pipe(Effect.provideService(Clock.Clock, quick)))
  if (Exit.isSuccess(exit)) throw new Error("expected failure, got success")
  const error = Cause.squash(exit.cause)
  if (!(error instanceof SbxError)) throw error
  return error.message
}

const SETTINGS: CoreSettings = {
  cpu: 4,
  memoryMiB: 8192,
  timeoutHours: 24,
  idleMinutes: 30,
  keepSnapshots: 2,
  git: { name: "Test User", email: "test@example.com" },
  welcome: { enabled: true, prompt: "hi" },
  repos: [],
  repoPanes: {},
  image: [],
  ports: [],
  preview: {},
}

describe("resources parsing and resolution", () => {
  test("parses valid CPU and memory inputs and rejects bad ones with hints", () => {
    expect(parseCpu(4)).toBe(4)
    expect(parseCpu("8")).toBe(8)
    expect(parseCpu(" 0.5 ")).toBe(0.5)
    expect(() => parseCpu("0")).toThrow(/positive number/)
    expect(() => parseCpu("-2")).toThrow(/positive number/)
    expect(() => parseCpu("1025")).toThrow(/positive number/)
    expect(() => parseCpu("4cores")).toThrow(/positive number/)

    expect(parseMemoryMiB(16384)).toBe(16384)
    expect(parseMemoryMiB("16384")).toBe(16384)
    expect(parseMemoryMiB("16G")).toBe(16384)
    expect(parseMemoryMiB("16GiB")).toBe(16384)
    expect(parseMemoryMiB("16 GB")).toBe(16384)
    expect(parseMemoryMiB("1.5g")).toBe(1536)
    expect(parseMemoryMiB("512M")).toBe(512)
    expect(parseMemoryMiB("512Mi")).toBe(512)
    expect(() => parseMemoryMiB("16")).toThrow(/did you mean 16G/)
    expect(() => parseMemoryMiB(16)).toThrow(/did you mean 16G/)
    expect(() => parseMemoryMiB("64M")).toThrow(/at least 128 MiB/)
    expect(() => parseMemoryMiB("0G")).toThrow(/positive/)
    expect(() => parseMemoryMiB("16TB")).toThrow(/MiB/)
  })

  test("resolves per-sandbox overrides without affecting untouched sandboxes", () => {
    const store = new state.Store(":memory:")
    const plain = store.create("plain", "work", null, null, "/work/work")
    const resized = store.create("big", "work", null, null, "/work/work")
    store.plugin("big", "core").set({ size: toCoreSize({ cpu: 8, memoryMiB: 16384 }), resources: { cpu: 8, memory_mb: 16384 } })

    const defaults = { cpu: 4, memoryMiB: 8192 }
    expect(resourceOverrideOf(store.get("plain")!)).toBeNull()
    expect(effectiveResourcesOf(store.get("plain")!, defaults)).toEqual({ cpu: 4, memoryMiB: 8192 })
    expect(effectiveResourcesOf(store.get("plain")!, { cpu: 2, memoryMiB: 4096 })).toEqual({ cpu: 2, memoryMiB: 4096 })

    const big = store.get("big")!
    expect(resourceOverrideOf(big)).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect(effectiveResourcesOf(big, defaults)).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect(runningResourcesOf(big, defaults)).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect(reportedResourcesOf(big)).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect(plain.status).toBe("new")
  })
})

describe("engine resize lifecycle", () => {
  const makeHarness = async (extraPlugins: SandboxPlugin[] = [], settings: Partial<CoreSettings> = {}) => {
    const provider = fakeProvider()
    const store = new state.Store(":memory:")
    const profile = rootFromInput(join(TMP, "work.ts"), {
      profiles: { work: { provider: provider.definition, plugins: extraPlugins, ...SETTINGS, ...settings } },
    }).profile("work")
    const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))
    return { provider, store, profile, engine }
  }

  test("awake resize pre-stages before snapshot, sleeps, saves override, wakes from new snapshot, and persists across sleep/up", async () => {
    const hookPlugin: SandboxPlugin = {
      id: "tracer",
      kind: "tool",
      beforeSleep: () => {
        provider.timeline.push("plugin beforeSleep")
      },
      afterBoot: () => {
        provider.timeline.push("plugin afterBoot")
      },
    }
    const { provider, store, engine } = await makeHarness([hookPlugin])

    await run(engine.up("app", { open: false }))
    expect(provider.instances).toHaveLength(1)
    expect(provider.instances[0]!.request.cpu).toBe(4)
    expect(provider.instances[0]!.request.memoryMiB).toBe(8192)
    provider.timeline.length = 0

    const res = await run(engine.resize("app", { cpu: 8, memoryMiB: 16384, open: false }))
    expect(res).toMatchObject({
      sandbox: "app",
      changed: true,
      before: { cpu: 4, memoryMiB: 8192 },
      resources: { cpu: 8, memoryMiB: 16384 },
      status: "awake",
    })
    expect(provider.preparedCalls).toHaveLength(1)
    expect(provider.preparedCalls[0]).toMatchObject({
      name: "sbx-app",
      currentInstanceId: "sb-1",
      cpu: 8,
      memoryMiB: 16384,
    })
    expect(provider.releasedPrepared).toBe(0)

    // Verify exact order: prepare happens while old instance is still awake, BEFORE beforeSleep/snapshot/terminate,
    // and waking consumes the prepared token.
    const idxPrepare = provider.timeline.indexOf("prepare sbx-app (8cpu 16384MiB)")
    const idxBeforeSleep = provider.timeline.indexOf("plugin beforeSleep")
    const idxSnap = provider.timeline.findIndex((l) => l.startsWith("snapshot sb-1 ->"))
    const idxTerm = provider.timeline.indexOf("terminate sb-1")
    const idxCreate = provider.timeline.indexOf("create sbx-app (prepared)")
    expect(idxPrepare).toBeGreaterThanOrEqual(0)
    expect(idxBeforeSleep).toBeGreaterThan(idxPrepare)
    expect(idxSnap).toBeGreaterThan(idxBeforeSleep)
    expect(idxTerm).toBeGreaterThan(idxSnap)
    expect(idxCreate).toBeGreaterThan(idxTerm)

    const inst2 = provider.instances[1]!
    expect(inst2.request.cpu).toBe(8)
    expect(inst2.request.memoryMiB).toBe(16384)
    expect(inst2.request.image).toEqual({ snapshot: res.snapshotId! })
    expect(sandboxReport(store.get("app")!).resources).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect((await run(engine.plan("app"))).resources).toMatchObject({ cpu: 8, memoryMiB: 16384 })

    // Partial resize updates only memory and keeps cpu=8.
    const res2 = await run(engine.resize("app", { memoryMiB: 32768, open: false }))
    expect(res2.before).toEqual({ cpu: 8, memoryMiB: 16384 })
    expect(res2.resources).toEqual({ cpu: 8, memoryMiB: 32768 })
    expect(provider.instances[2]!.request).toMatchObject({ cpu: 8, memoryMiB: 32768 })

    // Normal sleep + up preserves the resized resources.
    await run(engine.sleep("app"))
    await run(engine.up("app", { open: false }))
    expect(provider.instances[3]!.request).toMatchObject({ cpu: 8, memoryMiB: 32768 })

    // --reset restores profile defaults (4/8192).
    const res3 = await run(engine.resize("app", { reset: true, open: false }))
    expect(res3.changed).toBe(true)
    expect(res3.before).toEqual({ cpu: 8, memoryMiB: 32768 })
    expect(res3.resources).toEqual({ cpu: 4, memoryMiB: 8192 })
    expect(store.plugin("app", "core").get().size).toBeUndefined()
    expect(provider.instances[4]!.request).toMatchObject({ cpu: 4, memoryMiB: 8192 })
  })

  test("no-op resize, asleep resize (--no-wake and wake), and awake --no-wake", async () => {
    const { provider, store, engine } = await makeHarness()
    await run(engine.up("box", { open: false }))

    // Already awake at 4/8192 -> no prepare/sleep/create.
    const noop = await run(engine.resize("box", { cpu: 4, memoryMiB: 8192, open: false }))
    expect(noop).toMatchObject({ changed: false, before: { cpu: 4, memoryMiB: 8192 }, resources: { cpu: 4, memoryMiB: 8192 }, status: "awake" })
    expect(provider.preparedCalls).toHaveLength(0)
    expect(provider.instances).toHaveLength(1)

    // Awake with --no-wake skips prepare, snapshots & sleeps, saves new size without waking.
    const sleepResize = await run(engine.resize("box", { cpu: 8, wake: false, open: false }))
    expect(sleepResize).toMatchObject({ changed: true, before: { cpu: 4, memoryMiB: 8192 }, resources: { cpu: 8, memoryMiB: 8192 }, status: "asleep" })
    expect(provider.preparedCalls).toHaveLength(0)
    expect(provider.instances[0]!.running).toBe(false)
    expect(sandboxReport(store.get("box")!).resources).toEqual({ cpu: 8, memoryMiB: 8192 })

    // While asleep, --no-wake updates override without booting.
    const asleepNoWake = await run(engine.resize("box", { memoryMiB: 16384, wake: false }))
    expect(asleepNoWake).toMatchObject({ changed: true, before: { cpu: 8, memoryMiB: 8192 }, resources: { cpu: 8, memoryMiB: 16384 }, status: "asleep" })
    expect(provider.instances).toHaveLength(1)

    // While asleep with wake=true, wakes from saved snapshot at new size (without prepare).
    const asleepWake = await run(engine.resize("box", { cpu: 16, open: false }))
    expect(asleepWake).toMatchObject({ changed: true, before: { cpu: 8, memoryMiB: 16384 }, resources: { cpu: 16, memoryMiB: 16384 }, status: "awake" })
    expect(provider.instances).toHaveLength(2)
    expect(provider.instances[1]!.request).toMatchObject({ cpu: 16, memoryMiB: 16384 })
  })

  test("failure during prepare leaves running sandbox untouched; failure during snapshot releases prepared resources", async () => {
    const { provider, store, engine } = await makeHarness()
    await run(engine.up("safe", { open: false }))

    provider.failing.prepare = "capacity unavailable"
    expect(await refused(engine.resize("safe", { cpu: 16, memoryMiB: 32768, open: false }))).toContain("capacity unavailable")
    expect(provider.instances[0]!.running).toBe(true)
    expect(provider.instances).toHaveLength(1)
    expect(store.get("safe")!.status).toBe("awake")
    expect(resourceOverrideOf(store.get("safe")!)).toBeNull()
    delete provider.failing.prepare

    provider.failing.snapshot = "snapshot upload failed"
    provider.timeline.length = 0
    expect(await refused(engine.resize("safe", { cpu: 16, memoryMiB: 32768, open: false }))).toContain("snapshot upload failed")
    expect(provider.releasedPrepared).toBe(1)
    expect(provider.timeline).toContain("release prepare sbx-safe")
    expect(provider.instances[0]!.running).toBe(true)
    expect(store.get("safe")!.status).toBe("awake")
    expect(resourceOverrideOf(store.get("safe")!)).toBeNull()
  })

  test("sbx up --cpu/--memory sets size on new and asleep sandboxes, and refuses mismatched size on awake sandbox", async () => {
    const { provider, store, engine } = await makeHarness()

    await run(engine.up("sized", { cpu: 6, memoryMiB: 12288, open: false }))
    expect(provider.instances[0]!.request).toMatchObject({ cpu: 6, memoryMiB: 12288 })
    expect(sandboxReport(store.get("sized")!).resources).toEqual({ cpu: 6, memoryMiB: 12288 })

    // Calling up on awake sandbox with matching size succeeds (no-op); mismatched size refuses with sbx resize hint.
    await run(engine.up("sized", { cpu: 6, open: false }))
    const err = await refused(engine.up("sized", { cpu: 8, open: false }))
    expect(err).toContain("sbx resize sized --cpu 8")
    expect(resourceOverrideOf(store.get("sized")!)).toEqual({ cpu: 6, memoryMiB: 12288 })

    // When asleep, up --cpu/--memory applies on wake.
    await run(engine.sleep("sized"))
    await run(engine.up("sized", { cpu: 8, memoryMiB: 16384, open: false }))
    expect(provider.instances[1]!.request).toMatchObject({ cpu: 8, memoryMiB: 16384 })
  })
})

describe("control plane resize (control: both)", () => {
  test("forwards resize to server, updates shared state, and introduces locally on wake", async () => {
    const provider = fakeProvider()
    const stateFile = join(TMP, "cp-resize-state.db")
    const serverIntroduced: string[] = []
    const clientIntroduced: string[] = []
    const netPlugin = (sink: string[]): SandboxPlugin => ({
      id: "mocknet",
      kind: "network",
      ready: (_ctx, inst) => {
        sink.push(inst.id)
      },
      info: (_ctx, inst) => [`https://${inst.id}.example.test`],
    })
    const serverRoot = rootFromInput(join(TMP, "cp-server.ts"), {
      profiles: {
        team: {
          provider: provider.definition,
          plugins: [netPlugin(serverIntroduced)],
          state: fileState({ path: stateFile }),
          ...SETTINGS,
        },
      },
    })
    const srv = serve({ root: serverRoot, host: "127.0.0.1", port: 0, say: () => {}, store: new state.Store(":memory:"), wakeEveryMs: 0 })
    const base = `http://127.0.0.1:${srv.server.port}`

    try {
      const clientProfile = rootFromInput(join(TMP, "cp-client.ts"), {
        profiles: {
          team: {
            provider: provider.definition,
            plugins: [netPlugin(clientIntroduced)],
            control: { url: base },
            ...SETTINGS,
          },
        },
      }).profile("team")
      const clientStore = new state.Store(":memory:")
      const clientEngine = await Effect.runPromise(makeEngine(clientProfile, clientStore).pipe(Effect.provide(clientProfile.provider.layer)))

      await run(clientEngine.up("cpbox", { open: false }))
      serverIntroduced.length = 0
      clientIntroduced.length = 0

      const resized = await run(clientEngine.resize("cpbox", { cpu: 8, memoryMiB: 16384, open: false }))
      expect(resized).toMatchObject({
        sandbox: "cpbox",
        changed: true,
        before: { cpu: 4, memoryMiB: 8192 },
        resources: { cpu: 8, memoryMiB: 16384 },
        status: "awake",
      })
      expect(provider.preparedCalls).toHaveLength(1)
      expect(provider.instances).toHaveLength(2)
      expect(provider.instances[1]!.request).toMatchObject({ cpu: 8, memoryMiB: 16384 })
      expect(serverIntroduced).toEqual(["sb-2"])
      expect(clientIntroduced).toEqual(["sb-2"])
      expect(sandboxReport(clientStore.get("cpbox")!).resources).toEqual({ cpu: 8, memoryMiB: 16384 })

      // Already awake at target size -> no-op, does not re-introduce.
      serverIntroduced.length = 0
      clientIntroduced.length = 0
      const noop = await run(clientEngine.resize("cpbox", { cpu: 8, memoryMiB: 16384, open: false }))
      expect(noop.changed).toBe(false)
      expect(serverIntroduced).toEqual([])
      expect(clientIntroduced).toEqual([])
    } finally {
      await srv.stop()
    }
  })
})

describe("AWS Nitro pre-staging for resize", () => {
  const SPEC: SandboxSpec = { env: { GIT_TERMINAL_PROMPT: "0" }, egress: [], sidecars: [] }
  const IMAGE = { base: "python:3.12-slim-trixie", steps: [{ id: "base", order: 10, commands: ["RUN echo hi"] }] }

  const makeNitroHarness = async () => {
    const fake = fakeNitro()
    const imgUri = await Effect.runPromise(
      Effect.gen(function* () {
        return "123.dkr.ecr.us-west-2.amazonaws.com/sbx:base-resize"
      }),
    )
    const srv = createFakeK8sServer({
      initialNodes: [mkNode("node-r1", { cpu: "64", memory: "128Gi", zone: "us-west-2a", internalIp: "10.0.5.10", images: [imgUri] })],
      newPodPhase: "Running",
      newPodNodeName: "node-r1",
    })
    const [blobCacheKey, adminKey, snapAdminKey, agentMasterKey] = [
      randomBytes(32).toString("hex"),
      randomBytes(32).toString("hex"),
      randomBytes(32).toString("hex"),
      randomBytes(32).toString("hex"),
    ]
    seedSharedProxiesOnFakeK8s(srv, { namespace: "sbx", nodeNames: ["node-r1"], adminKey, snapshotAdminKey: snapAdminKey, agentMasterKey, blobCacheKey })
    const stubs = makeStubProxyAndAgentClients(srv)
    delete (stubs.agentClient as any).claimWithSession
    const clusterName = `resize-test-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`
    const transport = makeK8sTransport(srv, fake, {
      sharedProxyClient: stubs.sharedProxyClient,
      agentClient: stubs.agentClient,
      execWs: async () => ({ code: 0, stdout: "", stderr: "" }),
      portForwardWs: async () => ({ localPort: 45556 }),
    })
    const def = nitroWith({ region: "us-west-2", cluster: clusterName }, {
      transport,
      imageBuilder: { ensure: async () => imgUri, find: async () => imgUri },
    })
    const service = await Effect.runPromise(
      Effect.gen(function* () {
        return yield* SandboxProvider
      }).pipe(Effect.provide(def.layer)),
    )
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)

    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    return {
      fake,
      srv,
      imgUri,
      stubs,
      service,
      cleanup: () => {
        reg.stop()
        srv.stop()
        setInProcessNitroScheduler(null)
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
      },
    }
  }

  test("cold pre-staging creates isolated stage-* pod, survives old pod stop(), and claims staging -> sandbox", async () => {
    const h = await makeNitroHarness()
    try {
      // Seed running old pod `sbx-app`.
      h.srv.pods.set(
        "sbx-app",
        mkPod("sbx-app", {
          phase: "Running",
          nodeName: "node-r1",
          podIP: "10.77.5.10",
          image: h.imgUri,
          cpu: "4",
          memory: "8192Mi",
          ready: true,
          labels: { "sbxctl.dev/app": "sbx", [SANDBOX]: "sbx-app", [ROLE]: "sandbox", [BOOT]: "boot1" },
          annotations: { "sbxctl.dev/shared-proxy": "1", [AGENT_NONCE_ANN]: "old-nonce", [NFS_ABI]: SBX_NFS_ABI },
        }),
      )

      const prepared = await run(
        h.service.prepare!(
          {
            name: "sbx-app",
            currentInstanceId: "nitro:pod:sbx-app:boot1",
            spec: SPEC,
            cpu: 8,
            memoryMiB: 16384,
            timeoutSeconds: 3600,
          },
          { announceBuild: () => {} },
        ),
      )
      expect(prepared).not.toBeNull()

      // Staged pod exists with role=staging, staging-for=sbx-app, NO sbxctl.dev/sandbox label, and 8 CPU / 16384Mi.
      const stagePods = [...h.srv.pods.values()].filter((p) => p.metadata?.labels?.[ROLE] === "staging")
      expect(stagePods).toHaveLength(1)
      const stagePod = stagePods[0]!
      const stageName = stagePod.metadata.name as string
      expect(stageName.startsWith("stage-sbx-app-")).toBe(true)
      expect(stagePod.metadata.labels[SANDBOX]).toBeUndefined()
      expect(stagePod.metadata.labels[STAGING_FOR]).toBe("sbx-app")
      expect(stagePod.spec.containers[0].resources.requests).toMatchObject({ cpu: "8", memory: "16384Mi" })

      // Stopping the old sandbox pod deletes `sbx-app` and MUST NOT touch `stage-*`.
      const oldInst = await run(h.service.find("nitro:pod:sbx-app:boot1"))
      expect(oldInst).not.toBeNull()
      await run(oldInst!.terminate)
      expect(h.srv.pods.has("sbx-app")).toBe(false)
      expect(h.srv.pods.has(stageName)).toBe(true)

      // Claiming `create({ prepared })` claims that exact staged pod and patches staging -> sandbox.
      const nextInst = await run(
        h.service.create(
          {
            name: "sbx-app",
            image: { spec: IMAGE },
            command: ["sleep", "infinity"],
            spec: SPEC,
            cpu: 8,
            memoryMiB: 16384,
            timeoutSeconds: 3600,
            prepared: prepared!,
          },
          { announceBuild: () => {} },
        ),
      )
      expect(nextInst.id.startsWith(`nitro:pod:${stageName}:`)).toBe(true)
      const claimed = h.srv.pods.get(stageName)!
      expect(claimed.metadata.labels[ROLE]).toBe("sandbox")
      expect(claimed.metadata.labels[SANDBOX]).toBe("sbx-app")
      expect(claimed.metadata.labels[STAGING_FOR]).toBeUndefined()
      expect(h.stubs.claims.some((c) => c.podIp === claimed.status.podIP)).toBe(true)

      // Releasing an already-consumed handle is a safe no-op.
      await run(prepared!.release)
      expect(h.srv.pods.has(stageName)).toBe(true)

      // Unconsumed staged pod is deleted by release().
      const extra = await run(
        h.service.prepare!(
          {
            name: "sbx-other",
            baseSnapshotId: undefined,
            currentInstanceId: undefined,
            spec: SPEC,
            cpu: 8,
            memoryMiB: 16384,
            timeoutSeconds: 3600,
          },
          { announceBuild: () => {} },
        ).pipe(Effect.catch(() => Effect.succeed(null))),
      )
      expect(extra).toBeNull() // no image known when neither currentInstanceId nor baseSnapshotId is supplied

      const abortable = await run(
        h.service.prepare!(
          {
            name: "sbx-abort",
            currentInstanceId: nextInst.id,
            spec: SPEC,
            cpu: 16,
            memoryMiB: 32768,
            timeoutSeconds: 3600,
          },
          { announceBuild: () => {} },
        ),
      )
      expect(abortable).not.toBeNull()
      const abortPodName = [...h.srv.pods.values()].find((p) => p.metadata?.labels?.[ROLE] === "staging" && p.metadata?.labels?.[STAGING_FOR] === "sbx-abort")!.metadata.name as string
      await run(abortable!.release)
      expect(h.srv.pods.has(abortPodName)).toBe(false)
    } finally {
      h.cleanup()
    }
  })

  test("warm standby pod at target size is staged (standby -> staging) and reverted on release or claimed on create", async () => {
    const h = await makeNitroHarness()
    try {
      const ts = new Date().toISOString()
      h.srv.pods.set(
        "sbx-app",
        mkPod("sbx-app", {
          phase: "Running",
          nodeName: "node-r1",
          podIP: "10.77.5.10",
          image: h.imgUri,
          cpu: "4",
          memory: "8192Mi",
          ready: true,
          labels: { "sbxctl.dev/app": "sbx", [SANDBOX]: "sbx-app", [ROLE]: "sandbox", [BOOT]: "boot1" },
          annotations: { "sbxctl.dev/shared-proxy": "1", [AGENT_NONCE_ANN]: "old-nonce", [NFS_ABI]: SBX_NFS_ABI },
        }),
      )
      h.srv.pods.set(
        "warm-big-1",
        mkStandbyPod("warm-big-1", {
          image: h.imgUri,
          imageHash: imageHash16(h.imgUri),
          cpu: 8,
          memoryMiB: 16384,
          standbyCfgHash: RUNTIME_CFG_HASH,
          nodeName: "node-r1",
          podIP: "10.77.5.20",
          creationTimestamp: ts,
          startTime: ts,
          activeDeadlineSeconds: 90000,
          expires: new Date(Date.now() + 300_000).toISOString(),
          annotations: { [AGENT_NONCE_ANN]: "warm-nonce" },
        }),
      )

      const prepared1 = await run(
        h.service.prepare!(
          { name: "sbx-app", currentInstanceId: "nitro:pod:sbx-app:boot1", spec: SPEC, cpu: 8, memoryMiB: 16384, timeoutSeconds: 3600 },
          { announceBuild: () => {} },
        ),
      )
      expect(prepared1).not.toBeNull()
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[ROLE]).toBe("staging")
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[STAGING_FOR]).toBe("sbx-app")
      expect(h.stubs.agentCalls.some((c) => c.op === "reserveStandby" && c.target.podIp === "10.77.5.20")).toBe(true)

      // Release reverts warm-big-1 back to standby, drops STAGING_FOR, and calls abortClaim.
      await run(prepared1!.release)
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[ROLE]).toBe("standby")
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[STAGING_FOR]).toBeUndefined()
      expect(h.stubs.aborted).toContain("10.77.5.20")

      // Prepare again, sleep old pod, and claim via create().
      const prepared2 = await run(
        h.service.prepare!(
          { name: "sbx-app", currentInstanceId: "nitro:pod:sbx-app:boot1", spec: SPEC, cpu: 8, memoryMiB: 16384, timeoutSeconds: 3600 },
          { announceBuild: () => {} },
        ),
      )
      const oldInst = await run(h.service.find("nitro:pod:sbx-app:boot1"))
      await run(oldInst!.terminate)
      const created = await run(
        h.service.create(
          {
            name: "sbx-app",
            image: { spec: IMAGE },
            command: ["sleep", "infinity"],
            spec: SPEC,
            cpu: 8,
            memoryMiB: 16384,
            timeoutSeconds: 3600,
            prepared: prepared2!,
          },
          { announceBuild: () => {} },
        ),
      )
      expect(created.id.startsWith("nitro:pod:warm-big-1:")).toBe(true)
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[ROLE]).toBe("sandbox")
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[SANDBOX]).toBe("sbx-app")
      expect(h.srv.pods.get("warm-big-1")!.metadata.labels[STAGING_FOR]).toBeUndefined()
    } finally {
      h.cleanup()
    }
  })
})

describe("in-sandbox self_resize config and control-plane gating", () => {
  const GUEST_MAIN = join(import.meta.dir, "..", "src/guest/main.ts")

  test("TOML and TS config parse [sandbox] self_resize (default off) and refuse non-booleans", () => {
    const file = join(TMP, "self-resize.toml")
    writeFileSync(
      file,
      [
        "[defaults.ssh]",
        "enabled = true",
        "[defaults.sandbox]",
        "self_resize = true",
        "",
        "[profiles.inherited.modal]",
        'profile = "m"',
        "",
        "[profiles.explicit-off.modal]",
        'profile = "m"',
        "[profiles.explicit-off.sandbox]",
        "self_resize = false",
        "",
        "[profiles.bad.modal]",
        'profile = "m"',
        "[profiles.bad.sandbox]",
        'self_resize = "yes"',
      ].join("\n"),
    )
    const root = tomlRoot(file)
    expect(root.profile("inherited").settings.selfResize).toBe(true)
    expect(root.profile("explicit-off").settings.selfResize).toBeUndefined()
    expect(() => root.profile("bad")).toThrow(/\[sandbox\] self_resize is true or false/)

    const plainFile = join(TMP, "self-resize-default.toml")
    writeFileSync(plainFile, ['[profiles.plain.modal]', 'profile = "m"', '[profiles.plain.ssh]', "enabled = true"].join("\n"))
    expect(tomlRoot(plainFile).profile("plain").settings.selfResize).toBeUndefined()

    const provider = fakeProvider().definition
    const tsRoot = rootFromInput(join(TMP, "ts-self-resize.ts"), {
      profiles: {
        off: { provider, ...SETTINGS },
        on: { provider, ...SETTINGS, selfResize: true },
        bad: { provider, ...SETTINGS, selfResize: "nope" as never },
      },
    })
    expect(tsRoot.profile("off").settings.selfResize).toBeUndefined()
    expect(tsRoot.profile("on").settings.selfResize).toBe(true)
    expect(() => tsRoot.profile("bad")).toThrow(/selfResize is true or false/)

    expect(teamFileOnly("sandbox.self_resize")).toBeString()
  })

  test("ownResize accepts valid own-sandbox resize flags and rejects other targets or unknown flags", () => {
    expect(ownResize(["resize", "box", "--cpu", "8"], "box")).toBe(true)
    expect(ownResize(["resize", "--cpu", "8", "--memory=16G", "--no-open", "--json", "box"], "box")).toBe(true)
    expect(ownResize(["resize", "--reset", "--no-wake", "--wait-setup", "box"], "box")).toBe(true)

    expect(ownResize(["resize", "other", "--cpu", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "--cpu", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "box", "extra", "--cpu", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "box", "--cpu"], "box")).toBe(false)
    expect(ownResize(["resize", "box", "--cpu="], "box")).toBe(false)
    expect(ownResize(["resize", "box", "--unknown", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "-p", "other", "box", "--cpu", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "--provider", "fake", "box", "--cpu", "8"], "box")).toBe(false)
    expect(ownResize(["resize", "box", "--", "other"], "box")).toBe(false)
    expect(ownResize(["sleep", "box"], "box")).toBe(false)
  })

  test("guest() writes selfResize: true in /run/sbx/guest.json only when enabled", () => {
    const plugin = guest()
    const makeCtx = (selfResize?: boolean): SandboxContext => ({
      profile: {
        name: "work",
        base: "work",
        dir: EMPTY_DIR,
        providerDir: EMPTY_DIR,
        flags: "-p work",
        sandboxUrl: "http://127.0.0.1:9999",
      },
      provider: {
        name: "fake",
        description: "Fake",
        app: "sbx",
        capabilities: new Set(["snapshots"]),
        lifetimeLimit: true,
        identity: async () => ({ issuer: "", audience: "", subjects: [], account: "test" }),
        hasSecret: async () => false,
        putSecret: async () => {},
        readSecret: async () => ({}),
      },
      registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } },
      say: () => {},
      settings: { ...SETTINGS, ...(selfResize !== undefined ? { selfResize } : {}) },
      planning: false,
      sandbox: {
        name: "app",
        repo: null,
        branch: null,
        workdir: "/work/app",
        repos: [],
        extraRepos: [],
        firstBoot: true,
        kind: "dev",
        owner: "ada",
      },
      state: { get: () => ({}), set: () => {} },
      local: { get: () => ({}), set: () => {} },
    })

    const offGuest = plugin.guest!(makeCtx(undefined)) as { files?: ReadonlyArray<{ path: string; content: string }> }
    const offJson = JSON.parse(offGuest.files!.find((f) => f.path === "/run/sbx/guest.json")!.content) as Record<string, unknown>
    expect(offJson.selfResize).toBeUndefined()

    const onGuest = plugin.guest!(makeCtx(true)) as { files?: ReadonlyArray<{ path: string; content: string }> }
    const onJson = JSON.parse(onGuest.files!.find((f) => f.path === "/run/sbx/guest.json")!.content) as Record<string, unknown>
    expect(onJson.selfResize).toBe(true)
  })

  test("engine.resize enforces SBX_SANDBOX_CALLER defense-in-depth", async () => {
    const pOff = fakeProvider()
    const sOff = new state.Store(":memory:")
    const profOff = rootFromInput(join(TMP, "eng-off.ts"), { profiles: { work: { provider: pOff.definition, ...SETTINGS } } }).profile("work")
    const engOff = await Effect.runPromise(makeEngine(profOff, sOff).pipe(Effect.provide(pOff.layer)))
    await run(engOff.up("box-a", { open: false }))
    const callerEnv = { SBX_SANDBOX_CALLER: JSON.stringify({ profile: "work", sandbox: "box-a", owner: "ada" }) }
    const deniedOff = await withRequestContext({ env: callerEnv, stdout: [], stderr: [] }, () =>
      refused(engOff.resize("box-a", { cpu: 8, open: false })),
    )
    expect(deniedOff).toContain("self_resize = false")

    const pOn = fakeProvider()
    const sOn = new state.Store(":memory:")
    const profOn = rootFromInput(join(TMP, "eng-on.ts"), {
      profiles: { work: { provider: pOn.definition, ...SETTINGS, selfResize: true } },
    }).profile("work")
    const engOn = await Effect.runPromise(makeEngine(profOn, sOn).pipe(Effect.provide(pOn.layer)))
    await run(engOn.up("box-a", { open: false }))
    await run(engOn.up("box-b", { open: false }))
    const deniedCross = await withRequestContext({ env: callerEnv, stdout: [], stderr: [] }, () =>
      refused(engOn.resize("box-b", { cpu: 8, open: false })),
    )
    expect(deniedCross).toContain("box-a may only resize itself, not box-b")
  })

  test("control-plane v1 token gating and guest CLI `sbx resize` end-to-end", async () => {
    const providerLocked = fakeProvider()
    const providerFlex = fakeProvider()
    const signingKey = randomBytes(32).toString("hex")
    const root = rootFromInput(join(TMP, "cp-self-resize.ts"), {
      profiles: {
        locked: { provider: providerLocked.definition, ...SETTINGS },
        flexible: { provider: providerFlex.definition, ...SETTINGS, selfResize: true },
      },
    })
    const srv = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      store: new state.Store(":memory:"),
      wakeEveryMs: 0,
      telemetrySecret: signingKey,
    })
    const base = `http://127.0.0.1:${srv.server.port}`

    try {
      // Boot one sandbox on each profile through client engines.
      const clientLocked = rootFromInput(join(TMP, "cp-self-locked.ts"), {
        profiles: { locked: { provider: providerLocked.definition, control: { url: base }, ...SETTINGS } },
      }).profile("locked")
      const clientFlex = rootFromInput(join(TMP, "cp-self-flex.ts"), {
        profiles: { flexible: { provider: providerFlex.definition, control: { url: base }, ...SETTINGS, selfResize: true } },
      }).profile("flexible")

      const engLocked = await Effect.runPromise(makeEngine(clientLocked, new state.Store(":memory:")).pipe(Effect.provide(clientLocked.provider.layer)))
      const engFlex = await Effect.runPromise(makeEngine(clientFlex, new state.Store(":memory:")).pipe(Effect.provide(clientFlex.provider.layer)))
      await run(engLocked.up("lockedbox", { open: false }))
      await run(engFlex.up("selfbox", { open: false }))

      const lockedTok = signSandboxToken({ profile: "locked", sandbox: "lockedbox", owner: "ada", bootId: "b1", ttlSeconds: 300 }, signingKey)
      const flexTok = signSandboxToken({ profile: "flexible", sandbox: "selfbox", owner: "ada", bootId: "b2", ttlSeconds: 300 }, signingKey)

      // 1) Profile with self_resize disabled rejects POST /v1/call with 403 and leaves sandbox untouched.
      const resLocked = await fetch(`${base}/v1/call`, {
        method: "POST",
        headers: { authorization: `Bearer ${lockedTok}`, "content-type": "application/json" },
        body: JSON.stringify({ command: "resize", args: ["lockedbox"], options: { cpu: "8", json: true } }),
      })
      expect(resLocked.status).toBe(403)
      expect(((await resLocked.json()) as { error: string }).error).toContain("self_resize = true")
      expect(providerLocked.preparedCalls).toHaveLength(0)

      // 2) Enabled profile rejects resizing another sandbox.
      const resOther = await fetch(`${base}/v1/call`, {
        method: "POST",
        headers: { authorization: `Bearer ${flexTok}`, "content-type": "application/json" },
        body: JSON.stringify({ argv: ["resize", "otherbox", "--cpu", "8", "--json"] }),
      })
      expect(resOther.status).toBe(403)
      expect(((await resOther.json()) as { error: string }).error).toContain("for itself (selfbox)")

      // 3) Guest CLI argument validation and end-to-end resize via POST /v1/call.
      const guestDir = join(TMP, "guest-resize-cli")
      mkdirSync(guestDir, { recursive: true })
      const cfgPath = join(guestDir, "guest.json")
      const tokPath = join(guestDir, "token")
      const runGuest = async (...args: string[]) => {
        const proc = Bun.spawn([process.execPath, GUEST_MAIN, ...args], {
          env: { PATH: process.env.PATH ?? "", HOME: guestDir, SBX_GUEST_CONFIG: cfgPath, SBX_GUEST_TOKEN_FILE: tokPath },
          stdout: "pipe",
          stderr: "pipe",
        })
        const [stdout, stderr, status] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
          proc.exited,
        ])
        return { status, stdout, stderr }
      }

      // Write disabled profile config & token.
      writeFileSync(
        cfgPath,
        JSON.stringify({ v: 1, version: "test", commit: "", profile: "locked", sandbox: "lockedbox", owner: "ada", bootId: "b1", repo: null, branch: null, workdir: "/work", api: base }),
      )
      writeFileSync(tokPath, lockedTok)

      expect((await runGuest("resize", "lockedbox", "--cpu", "8")).status).toBe(2)
      expect((await runGuest("resize")).status).toBe(1)
      expect((await runGuest("resize", "--reset", "--cpu", "8")).status).toBe(1)

      const guestLockedDeny = await runGuest("resize", "--cpu", "8", "--json")
      expect(guestLockedDeny.status).toBe(1)
      expect(guestLockedDeny.stderr).toContain("self_resize = true")

      // Switch to enabled profile config & token and resize via guest CLI (--json).
      writeFileSync(
        cfgPath,
        JSON.stringify({ v: 1, version: "test", commit: "", profile: "flexible", sandbox: "selfbox", owner: "ada", bootId: "b2", repo: null, branch: null, workdir: "/work", api: base, selfResize: true }),
      )
      writeFileSync(tokPath, flexTok)

      const guestUp = await runGuest("resize", "--cpu", "8", "--memory", "16G", "--json")
      expect(guestUp.status).toBe(0)
      const upDoc = JSON.parse(guestUp.stdout) as {
        changed: boolean
        before: { cpu: number; memoryMiB: number }
        resources: { cpu: number; memoryMiB: number }
        sandbox: { name: string; status: string; resources: { cpu: number; memoryMiB: number } }
      }
      expect(upDoc.changed).toBe(true)
      expect(upDoc.before).toEqual({ cpu: 4, memoryMiB: 8192 })
      expect(upDoc.resources).toEqual({ cpu: 8, memoryMiB: 16384 })
      expect(upDoc.sandbox.resources).toEqual({ cpu: 8, memoryMiB: 16384 })
      expect(providerFlex.preparedCalls).toHaveLength(1)
      expect(providerFlex.instances.at(-1)!.request).toMatchObject({ cpu: 8, memoryMiB: 16384 })

      // Reset back to defaults via guest CLI (human output).
      const guestReset = await runGuest("resize", "--reset")
      expect(guestReset.status).toBe(0)
      expect(guestReset.stdout).toContain("resized selfbox: 8 CPU / 16384 MiB → 4 CPU / 8192 MiB")
      expect(providerFlex.instances.at(-1)!.request).toMatchObject({ cpu: 4, memoryMiB: 8192 })
    } finally {
      await srv.stop()
    }
  })
})
