import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type Server } from "node:http"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import {
  BASE_SNAPSHOT_ANN,
  createInProcessSchedulerClient,
  createNitroSchedulerClient,
  existingNodesHeadroom,
  isReclaimableStandby,
  NitroSchedulerRegistry,
  OVERLAY_ANN,
  rankNodes,
  rankStandbyCandidates,
  startNitroSchedulerServer,
  type KubeObject,
} from "../src/providers/nitro/scheduler.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { imageHash, resolveNitroOptions, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { createAwsServices, generateEphemeralCa } from "../src/providers/nitro/aws.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { AGENT_NONCE_ANN, defaultNitroTransport, RESERVATION_KEY, type NitroTransport } from "../src/providers/nitro/types.ts"
import {
  AgentRequestError,
  type AgentClaimStreamResult,
  type AgentClient,
  type AgentTarget,
  type SharedProxyClient,
} from "../src/providers/nitro/agent-client.ts"
import type { ImageSpec } from "../src/core/plugin.ts"
import { STATE_DIR } from "../src/core/host.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")
const hasPython = spawnSync("python3", ["--version"]).status === 0

const cleanups: Array<() => Promise<void> | void> = []

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!
    try {
      await fn()
    } catch {
      // ignore cleanup errors
    }
  }
})

function mkTmpDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function trackChild(child: ChildProcess): ChildProcess {
  cleanups.push(async () => {
    if (child.exitCode === null && !child.killed) {
      child.kill("SIGTERM")
      await new Promise<void>((res) => {
        const t = setTimeout(() => {
          try {
            child.kill("SIGKILL")
          } catch {
            // ignore
          }
          res()
        }, 4000)
        child.once("exit", () => {
          clearTimeout(t)
          res()
        })
      })
    }
  })
  return child
}

async function stopChild(child: ChildProcess): Promise<number | null> {
  if (child.exitCode !== null) return child.exitCode
  const exitP = new Promise<number | null>((res) => child.once("exit", (code) => res(code)))
  child.kill("SIGTERM")
  return await exitP
}

function signCache(secret: string, op: string, key: string, exp: number, origin = ""): string {
  const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
  return createHmac("sha256", secret).update(`${op}\n${key}\n${originHash}\n${exp}`).digest("hex")
}

function signAdminHeaders(
  key: string,
  method: string,
  pathWithQuery: string,
  body: string | Buffer = "",
): Record<string, string> {
  const ts = String(Math.floor(Date.now() / 1000))
  const bodyBuf = typeof body === "string" ? Buffer.from(body, "utf8") : body
  const bodyHash = createHash("sha256").update(bodyBuf).digest("hex")
  const canonical = `${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${bodyHash}`
  const sig = createHmac("sha256", key).update(canonical).digest("hex")
  return {
    "X-Sbx-Timestamp": ts,
    "X-Sbx-Signature": sig,
  }
}

async function waitReadyPort(path: string, child: ChildProcess, timeoutMs = 8000): Promise<number> {
  let stderr = ""
  child.stderr?.on("data", (d) => (stderr += String(d)))
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`blob-cache exited early (code=${child.exitCode}): ${stderr}`)
    }
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim()
      const port = Number(raw)
      if (Number.isInteger(port) && port > 0) return port
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready file ${path}; stderr=${stderr}`)
}

async function waitReadyJson<T>(path: string, child: ChildProcess, timeoutMs = 8000): Promise<T> {
  let stderr = ""
  child.stderr?.on("data", (d) => (stderr += String(d)))
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`daemon exited early (code=${child.exitCode}): ${stderr}`)
    }
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim()
      if (raw) return JSON.parse(raw) as T
    }
    await Bun.sleep(25)
  }
  throw new Error(`timeout waiting for ready file ${path}; stderr=${stderr}`)
}

async function startBlobCache(
  dir: string,
  cfg: Record<string, unknown>,
  name = "bc",
): Promise<{ port: number; base: string; proc: ChildProcess; stdout: () => string; stderr: () => string }> {
  const cfgPath = join(dir, `${name}-cfg.json`)
  const readyPath = join(dir, `${name}-ready`)
  if (existsSync(readyPath)) rmSync(readyPath)
  writeFileSync(
    cfgPath,
    JSON.stringify({
      listen: "127.0.0.1",
      port: 0,
      ready_file: readyPath,
      ...cfg,
    }),
  )
  const proc = trackChild(spawn("python3", [BLOB_CACHE_PY, cfgPath], { stdio: ["ignore", "pipe", "pipe"] }))
  let out = ""
  let err = ""
  proc.stdout?.on("data", (d) => (out += String(d)))
  proc.stderr?.on("data", (d) => (err += String(d)))
  const port = await waitReadyPort(readyPath, proc)
  return { port, base: `http://127.0.0.1:${port}`, proc, stdout: () => out, stderr: () => err }
}

interface StreamingFakeS3 {
  readonly port: number
  readonly endpoint: string
  readonly objects: Map<string, { readonly sha256: string; readonly size: number }>
  readonly singlePuts: Array<{ readonly key: string; readonly contentLength: number; readonly shaHeader: string }>
  readonly multipartUploads: Array<{ readonly key: string; readonly partSizes: number[]; readonly totalBytes: number }>
  readonly close: () => Promise<void>
}

async function startStreamingFakeS3(bucket: string): Promise<StreamingFakeS3> {
  const objects = new Map<string, { readonly sha256: string; readonly size: number }>()
  const singlePuts: Array<{ readonly key: string; readonly contentLength: number; readonly shaHeader: string }> = []
  const multipartUploads: Array<{ readonly key: string; readonly partSizes: number[]; readonly totalBytes: number }> = []
  const multiparts = new Map<string, { key: string; parts: Map<number, Buffer> }>()
  let mpSeq = 0

  const server: Server = createServer((req: IncomingMessage, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
    const prefix = `/${bucket}/`
    const key = parsed.pathname.startsWith(prefix) ? decodeURIComponent(parsed.pathname.slice(prefix.length)) : ""
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on("end", () => {
      const body = Buffer.concat(chunks)
      if (req.method === "POST" && parsed.searchParams.has("uploads")) {
        mpSeq++
        const uploadId = `mp-${mpSeq}`
        multiparts.set(uploadId, { key, parts: new Map() })
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
        return
      }
      if (req.method === "PUT" && parsed.searchParams.has("uploadId")) {
        const uploadId = parsed.searchParams.get("uploadId")!
        const pnum = Number(parsed.searchParams.get("partNumber") ?? "1")
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end("no such upload")
          return
        }
        mp.parts.set(pnum, body)
        const etag = `"${createHash("md5").update(body).digest("hex")}"`
        res.writeHead(200, { ETag: etag })
        res.end()
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploadId")) {
        const uploadId = parsed.searchParams.get("uploadId")!
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end("no such upload")
          return
        }
        const ordered = [...mp.parts.entries()].sort((a, b) => a[0] - b[0])
        const partSizes = ordered.map(([, buf]) => buf.length)
        const hasher = createHash("sha256")
        let totalBytes = 0
        for (const [, buf] of ordered) {
          hasher.update(buf)
          totalBytes += buf.length
        }
        objects.set(mp.key, { sha256: hasher.digest("hex"), size: totalBytes })
        multipartUploads.push({ key: mp.key, partSizes, totalBytes })
        multiparts.delete(uploadId)
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<CompleteMultipartUploadResult></CompleteMultipartUploadResult>")
        return
      }
      if (req.method === "DELETE" && parsed.searchParams.has("uploadId")) {
        multiparts.delete(parsed.searchParams.get("uploadId")!)
        res.writeHead(204)
        res.end()
        return
      }
      if (req.method === "PUT") {
        const sha = createHash("sha256").update(body).digest("hex")
        objects.set(key, { sha256: sha, size: body.length })
        singlePuts.push({
          key,
          contentLength: Number(req.headers["content-length"] ?? 0),
          shaHeader: String(req.headers["x-amz-content-sha256"] ?? ""),
        })
        res.writeHead(200, { ETag: `"${sha.slice(0, 16)}"` })
        res.end()
        return
      }
      if (req.method === "HEAD") {
        const obj = objects.get(key)
        if (!obj) {
          res.writeHead(404)
          res.end()
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.size) })
        res.end()
        return
      }
      res.writeHead(404)
      res.end("not found")
    })
  })

  await new Promise<void>((resolveReady) => server.listen(0, "127.0.0.1", () => resolveReady()))
  const addr = server.address() as { port: number }
  const close = () => new Promise<void>((res) => server.close(() => res()))
  cleanups.push(close)
  return {
    port: addr.port,
    endpoint: `http://127.0.0.1:${addr.port}`,
    objects,
    singlePuts,
    multipartUploads,
    close,
  }
}

const mkNode = (name: string, opts: { cpu?: string; memory?: string; arch?: string; images?: string[] } = {}): KubeObject => ({
  kind: "Node",
  metadata: { name, labels: { "kubernetes.io/arch": opts.arch ?? "arm64" } },
  spec: {},
  status: {
    conditions: [{ type: "Ready", status: "True" }],
    allocatable: { cpu: opts.cpu ?? "32", memory: opts.memory ?? "64Gi", pods: "110" },
    ...(opts.images?.length ? { images: opts.images.map((img) => ({ names: [img] })) } : {}),
  },
})

const mkStandbyPod = (
  name: string,
  nodeName: string,
  opts: { createdAt?: string; uid?: string; rv?: string; annotations?: Record<string, string> } = {},
): KubeObject => ({
  kind: "Pod",
  metadata: {
    name,
    uid: opts.uid ?? `uid-${name}`,
    resourceVersion: opts.rv ?? "100",
    creationTimestamp: opts.createdAt ?? "2026-01-01T00:00:00Z",
    labels: {
      "sbxctl.dev/app": "sbx",
      "sbxctl.dev/role": "standby",
      "sbxctl.dev/image-hash": "img1",
      "sbxctl.dev/arch": "arm64",
      "sbxctl.dev/cpu": "2",
      "sbxctl.dev/mem": "2048",
      "sbxctl.dev/disk-gib": "10",
      "sbxctl.dev/standby-cfg": "cfg1",
    },
    ...(opts.annotations ? { annotations: opts.annotations } : {}),
  },
  spec: {
    nodeName,
    containers: [{ image: "img:1", resources: { requests: { cpu: "2", memory: "2048Mi" } } }],
  },
  status: {
    phase: "Running",
    podIP: `10.0.0.${Math.max(1, (parseInt(name.replace(/\D/g, ""), 10) || 1) % 250)}`,
    containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
  },
})

// ---------------------------------------------------------------- Fix #1: Stale resourceVersion race in upsertPod()

describe("Peak-50 Fix #1: NitroSchedulerRegistry.upsertPod() stale resourceVersion & phase regression guard", () => {
  test("rejects strictly smaller resourceVersion (including BigInt > MAX_SAFE_INTEGER) and notifies waitForPod on valid updates", async () => {
    const reg = new NitroSchedulerRegistry()
    try {
      await reg.ensureInformer("c1", {
        list: async (kind) => ({ items: kind === "node" ? [mkNode("n1")] : [], resourceVersion: "1" }),
        watch: async () => new Promise<undefined>(() => {}),
      })

      const waiting = reg.waitForPod("c1", "sbx-race", (p) => p.status?.phase === "Running", 2_000)

      // Watch delivers MODIFIED Running at rv=11 first.
      reg.upsertPod("c1", {
        metadata: { name: "sbx-race", uid: "uid-1", resourceVersion: "11" },
        spec: { nodeName: "n1" },
        status: { phase: "Running", podIP: "10.0.1.10" },
      })

      const resolved = await waiting
      expect(resolved?.status?.phase).toBe("Running")
      expect(resolved?.metadata?.resourceVersion).toBe("11")

      // Delayed POST /pods response arrives with older rv=10 and Pending phase -> MUST be rejected!
      reg.upsertPod("c1", {
        metadata: { name: "sbx-race", uid: "uid-1", resourceVersion: "10" },
        spec: {},
        status: { phase: "Pending" },
      })

      // Subsequent waitForPod sees Running (not regressed to Pending!) immediately.
      const afterStale = await reg.waitForPod("c1", "sbx-race", (p) => p.status?.phase === "Running", 50)
      expect(afterStale?.status?.phase).toBe("Running")
      expect(afterStale?.metadata?.resourceVersion).toBe("11")
      expect(afterStale?.podIP).toBe("10.0.1.10")

      // BigInt comparison for > Number.MAX_SAFE_INTEGER resourceVersions.
      const waitBig = reg.waitForPod("c1", "sbx-race", (p) => p.metadata?.resourceVersion === "90071992547409930", 500)
      reg.upsertPod("c1", {
        metadata: { name: "sbx-race", uid: "uid-1", resourceVersion: "90071992547409930" },
        spec: { nodeName: "n1" },
        status: { phase: "Running", podIP: "10.0.1.10" },
      })
      expect((await waitBig)?.metadata?.resourceVersion).toBe("90071992547409930")

      // Strictly smaller BigInt (off by 1 beyond 2^53) MUST be rejected!
      reg.upsertPod("c1", {
        metadata: { name: "sbx-race", uid: "uid-1", resourceVersion: "90071992547409929" },
        spec: { nodeName: "n1" },
        status: { phase: "Running", podIP: "10.0.1.99" },
      })
      const afterBigStale = await reg.waitForPod("c1", "sbx-race", () => true, 50)
      expect(afterBigStale?.metadata?.resourceVersion).toBe("90071992547409930")
      expect(afterBigStale?.podIP).toBe("10.0.1.10")
    } finally {
      reg.stop()
    }
  })

  test("refuses Running/Succeeded/Failed -> Pending regression even without resourceVersion, but accepts new pod with new uid", async () => {
    const reg = new NitroSchedulerRegistry()
    try {
      await reg.ensureInformer("c1", {
        list: async (kind) => ({ items: kind === "node" ? [mkNode("n1")] : [], resourceVersion: "1" }),
        watch: async () => new Promise<undefined>(() => {}),
      })

      for (const phase of ["Running", "Succeeded", "Failed"] as const) {
        const name = `sbx-${phase.toLowerCase()}`
        reg.upsertPod("c1", {
          metadata: { name, uid: `uid-${phase}` },
          spec: { nodeName: "n1" },
          status: { phase, podIP: "10.0.2.1" },
        })
        // Synthetic Pending update with no rv and matching uid -> MUST be rejected.
        reg.upsertPod("c1", {
          metadata: { name, uid: `uid-${phase}` },
          spec: {},
          status: { phase: "Pending" },
        })
        // Also with non-numeric rv -> safe fallback, still rejected!
        reg.upsertPod("c1", {
          metadata: { name, uid: `uid-${phase}`, resourceVersion: "opaque-rv" },
          spec: {},
          status: { phase: "Pending" },
        })
        const cur = await reg.waitForPod("c1", name, () => true, 50)
        expect(cur?.status?.phase).toBe(phase)

        // Recreated pod with the same name and a NEW uid -> MUST be accepted even if Pending and smaller rv!
        const waitNew = reg.waitForPod("c1", name, (p) => p.uid === `uid-${phase}-v2`, 500)
        reg.upsertPod("c1", {
          metadata: { name, uid: `uid-${phase}-v2`, resourceVersion: "1" },
          spec: {},
          status: { phase: "Pending" },
        })
        const replaced = await waitNew
        expect(replaced?.uid).toBe(`uid-${phase}-v2`)
        expect(replaced?.status?.phase).toBe("Pending")
        expect(replaced?.metadata?.resourceVersion).toBe("1")
      }
    } finally {
      reg.stop()
    }
  })

  test("rejects stale Pending update even when uid is missing on synthetic update", async () => {
    const reg = new NitroSchedulerRegistry()
    reg.updateSnapshot("c1", [mkNode("n1")], [])
    reg.upsertPod("c1", {
      metadata: { name: "sbx-nouid", resourceVersion: "20" },
      spec: { nodeName: "n1" },
      status: { phase: "Running", podIP: "10.0.3.1" },
    })
    // Missing uid + older rv -> rejected
    reg.upsertPod("c1", {
      metadata: { name: "sbx-nouid", resourceVersion: "19" },
      spec: {},
      status: { phase: "Running", podIP: "10.0.3.99" },
    })
    // Missing uid + no rv + Pending regression -> rejected
    reg.upsertPod("c1", {
      metadata: { name: "sbx-nouid" },
      spec: {},
      status: { phase: "Pending" },
    })
    const cur = await reg.waitForPod("c1", "sbx-nouid", () => true, 50)
    expect(cur?.status?.phase).toBe("Running")
    expect(cur?.podIP).toBe("10.0.3.1")
    expect(cur?.metadata?.resourceVersion).toBe("20")
  })
})

// ---------------------------------------------------------------- Fix #2: Eliminate O(N^2) warm-standby 409 thundering herd

describe("Peak-50 Fix #2: Warm-standby leases, tie randomization, expiry, and releaseStandbyLease", () => {
  const basePlanReq = (podName: string) => ({
    podName,
    app: "sbx",
    arch: "arm64",
    cpu: 2,
    memoryMiB: 2048,
    image: "img:1",
    standbyFilter: {
      imageHash: "img1",
      diskGiB: 10,
      standbyCfgHash: "cfg1",
      timeoutSeconds: 300,
    },
  })

  test("50 concurrent planCreate calls return 50 distinct primary standby pods (0 collisions)", async () => {
    const nodes = Array.from({ length: 5 }, (_, i) => mkNode(`node-${i}`, { images: ["img:1"] }))
    const standbyPods = Array.from({ length: 50 }, (_, i) =>
      mkStandbyPod(`standby-${String(i).padStart(2, "0")}`, `node-${i % 5}`, {
        createdAt: `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`,
      }),
    )

    const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000, standbyLeaseTtlMs: 5_000 })
    const t0 = 1_700_000_000_000
    reg.updateSnapshot("c1", nodes, standbyPods, t0)

    const plans = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        Promise.resolve(reg.planCreate("c1", basePlanReq(`sbx-${i}`), { nowMs: t0 })),
      ),
    )

    const topFromOrder = plans.map((p) => p.standbyOrder[0]!)
    const topFromPods = plans.map((p) => String(p.standbyPods[0]?.metadata?.name ?? ""))
    expect(new Set(topFromOrder).size).toBe(50)
    expect(topFromPods).toEqual(topFromOrder)

    // Dry-run pre-check (`reserveLease: false`) must NOT steal or mutate leases.
    const regDry = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000, standbyLeaseTtlMs: 5_000 })
    regDry.updateSnapshot("c1", nodes, standbyPods.slice(0, 2), t0)
    const dryPlan = regDry.planCreate("c1", basePlanReq("sbx-dry"), { reserveLease: false, nowMs: t0 })
    expect(dryPlan.standbyOrder.length).toBe(2)
    expect(regDry.snapshotState("c1")?.standbyLeases).toEqual([])
  })

  test("standby leases move leased pods to the back, expire after TTL, and release cleanly via API + upsertPod + removePod", async () => {
    const nodes = [mkNode("node-ov", { images: ["img:1"] }), mkNode("node-cold", { images: ["img:1"] })]
    const pods = [
      mkStandbyPod("standby-ov", "node-ov", {
        annotations: { [OVERLAY_ANN]: "overlays/o1.tar.zst", [BASE_SNAPSHOT_ANN]: "snapshots/b1.tar.zst" },
      }),
      mkStandbyPod("standby-cold", "node-cold"),
    ]
    const srv = startNitroSchedulerServer({ snapshotTtlMs: 60_000, standbyLeaseTtlMs: 5_000 })
    cleanups.push(() => srv.stop())

    const t0 = Date.now()
    srv.registry.updateSnapshot("c1", nodes, pods, t0)
    const req = (name: string) => ({
      ...basePlanReq(name),
      baseSnapshotKey: "snapshots/b1.tar.zst",
      overlayKey: "overlays/o1.tar.zst",
    })

    // First caller gets the overlay-warm pod first and leases it.
    const p1 = srv.registry.planCreate("c1", req("sbx-1"), { nowMs: t0 })
    expect(p1.standbyOrder).toEqual(["standby-ov", "standby-cold"])
    expect(p1.standbyPods.map((p) => p.metadata.name)).toEqual(["standby-ov", "standby-cold"])

    // Second caller sees standby-ov leased, so standby-cold is prioritized and standby-ov moves to the back!
    const p2 = srv.registry.planCreate("c1", req("sbx-2"), { nowMs: t0 + 100 })
    expect(p2.standbyOrder).toEqual(["standby-cold", "standby-ov"])
    expect(p2.standbyPods.map((p) => p.metadata.name)).toEqual(["standby-cold", "standby-ov"])

    // Explicit release via HTTP client (`POST /v1/standby-lease-release`) immediately restores standby-ov!
    const httpClient = createNitroSchedulerClient(srv.url, srv.token)
    await httpClient.releaseStandbyLease("c1", "standby-ov")
    const p3 = srv.registry.planCreate("c1", req("sbx-3"), { nowMs: t0 + 200 })
    expect(p3.standbyOrder[0]).toBe("standby-ov")

    // In-process client releaseStandbyLease also works.
    const inProc = createInProcessSchedulerClient(srv.registry)
    await inProc.releaseStandbyLease("c1", "standby-ov")
    expect(srv.registry.snapshotState("c1")?.standbyLeases).not.toContain("standby-ov")

    // Re-lease standby-ov, then let TTL expire -> standby-ov is unleased and chosen first again.
    const p4 = srv.registry.planCreate("c1", req("sbx-4"), { nowMs: t0 + 300 })
    expect(p4.standbyOrder[0]).toBe("standby-ov")
    const pAfterExpiry = srv.registry.planCreate("c1", req("sbx-5"), { nowMs: t0 + 6_000 })
    expect(pAfterExpiry.standbyOrder[0]).toBe("standby-ov")

    // Automatic lease release when upsertPod flips role !== "standby".
    srv.registry.upsertPod("c1", {
      ...pods[0]!,
      metadata: {
        ...pods[0]!.metadata,
        resourceVersion: "101",
        labels: { ...pods[0]!.metadata.labels, "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-5" },
      },
    })
    expect(srv.registry.snapshotState("c1")?.standbyLeases).not.toContain("standby-ov")

    // Lease standby-cold, then removePod deletes it -> lease is automatically cleared.
    const p6 = srv.registry.planCreate("c1", req("sbx-6"), { nowMs: t0 + 6_100 })
    expect(p6.standbyOrder[0]).toBe("standby-cold")
    srv.registry.removePod("c1", "standby-cold")
    expect(srv.registry.snapshotState("c1")?.standbyLeases).toEqual([])
  })

  test("rankStandbyCandidates breaks equal-tier ties via roundRobinOffset and randomizeTies while preserving unleased + locality priority", () => {
    const cands = Array.from({ length: 12 }, (_, i) => ({
      name: `standby-${i}`,
      nodeName: "node-a",
      createdAtMs: 1000 + i,
    }))
    const leased = new Set(["standby-0", "standby-1"])
    // Round-robin offset rotates through all 10 unleased pods with 0 collisions, while leased stay at the back.
    const rrFirsts = new Set<string>()
    for (let offset = 0; offset < 10; offset++) {
      const ranked = rankStandbyCandidates(cands, [], {}, undefined, { leasedNames: leased, roundRobinOffset: offset })
      expect(new Set(ranked.slice(-2).map((c) => c.name))).toEqual(leased)
      rrFirsts.add(ranked[0]!.name)
    }
    expect(rrFirsts.size).toBe(10)

    // Explicit randomizeTies: true also breaks equal-tier ties randomly while keeping leased pods at the back.
    const seenRandom = new Set<string>()
    for (let i = 0; i < 30; i++) {
      const ranked = rankStandbyCandidates(cands, [], {}, undefined, {
        leasedNames: leased,
        randomizeTies: true,
      })
      expect(new Set(ranked.slice(-2).map((c) => c.name))).toEqual(leased)
      seenRandom.add(ranked[0]!.name)
    }
    expect(seenRandom.size).toBeGreaterThan(1)
  })
})

// ---------------------------------------------------------------- Fix #3a: Lock-free coalesced pins.json fsync

describe("Peak-50 Fix #3a: blob-cache.py lock-free coalesced pins.json fsync & restart durability", () => {
  test.skipIf(!hasPython)(
    "10 concurrent PUT ?pin=pending_s3 + DELETE /pin persist deterministically across SIGTERM restart",
    async () => {
      const dir = mkTmpDir("sbx-peak50-pins-")
      const cacheDir = join(dir, "cache")
      const secret = "peak50-pins-secret"
      const exp = Math.floor(Date.now() / 1000) + 300

      const bc = await startBlobCache(dir, {
        cache_dir: cacheDir,
        max_bytes: 50 * 1024 * 1024,
        hmac_key: secret,
        drain_timeout_seconds: 0,
      })

      const keys = Array.from({ length: 10 }, (_, i) => `snapshots/peak50-${i}.tar.zst`)
      const putResults = await Promise.all(
        keys.map(async (key, i) => {
          const sig = signCache(secret, "PUT:pending_s3", key, exp)
          const payload = randomBytes(4096 + i * 17)
          const r = await fetch(`${bc.base}/blobs/${key}?exp=${exp}&sig=${sig}&pin=pending_s3`, {
            method: "PUT",
            body: new Uint8Array(payload),
          })
          return { status: r.status, body: (await r.json()) as { pinned: string } }
        }),
      )
      for (const res of putResults) {
        expect(res.status).toBe(200)
        expect(res.body.pinned).toBe("pending_s3")
      }

      // Concurrently unpin the even keys while leaving odd keys pinned as pending_s3.
      const unpinKeys = keys.filter((_, i) => i % 2 === 0)
      const keepKeys = keys.filter((_, i) => i % 2 === 1)
      const unpinResults = await Promise.all(
        unpinKeys.map(async (key) => {
          const sig = signCache(secret, "UNPIN:pending_s3", key, exp)
          const r = await fetch(`${bc.base}/pin/${key}?exp=${exp}&sig=${sig}&kind=pending_s3`, {
            method: "DELETE",
          })
          return r.status
        }),
      )
      expect(unpinResults).toEqual(unpinKeys.map(() => 200))

      // Clean SIGTERM must run flush_pins_sync() synchronously before exiting.
      await stopChild(bc.proc)
      expect(existsSync(join(cacheDir, "pins.json"))).toBe(true)

      // Restart on the same cache_dir and verify exact durability of all 10 keys.
      const bc2 = await startBlobCache(
        dir,
        {
          cache_dir: cacheDir,
          max_bytes: 50 * 1024 * 1024,
          hmac_key: secret,
          drain_timeout_seconds: 0,
        },
        "bc2",
      )
      for (const key of keepKeys) {
        const sig = signCache(secret, "GET", key, exp)
        const h = await fetch(`${bc2.base}/blobs/${key}?exp=${exp}&sig=${sig}`, { method: "HEAD" })
        expect(h.status).toBe(200)
        expect(h.headers.get("x-sbx-pinned")).toBe("pending_s3")
      }
      for (const key of unpinKeys) {
        const sig = signCache(secret, "GET", key, exp)
        const h = await fetch(`${bc2.base}/blobs/${key}?exp=${exp}&sig=${sig}`, { method: "HEAD" })
        expect(h.status).toBe(200)
        expect(h.headers.get("x-sbx-pinned")).toBe("0")
      }
    },
  )

  test.skipIf(!hasPython)("BlobStore._lock is never held during pins.json fsync and concurrent mutations coalesce", () => {
    const dir = mkTmpDir("sbx-peak50-pins-unit-")
    const script = `
import importlib.util, json, os, threading, time
spec = importlib.util.spec_from_file_location("blob_cache", ${JSON.stringify(BLOB_CACHE_PY)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

store = mod.BlobStore(${JSON.stringify(join(dir, "cache"))}, max_bytes=10*1024*1024, hmac_key=b"test-secret")
lock_held_during_io = []
orig_write = store._write_pins_payload
def instrumented_write(payload):
    lock_held_during_io.append(store._lock.locked())
    time.sleep(0.03)
    return orig_write(payload)
store._write_pins_payload = instrumented_write

# Seed 10 blobs and pin all 10 concurrently while flusher is busy -> must coalesce into << 10 fsyncs!
barrier = threading.Barrier(10)
def worker(i):
    key = f"snapshots/c-{i}.tar.zst"
    tmp = store.new_temp_path()
    with open(tmp, "wb") as f:
        f.write(b"x" * 128)
    barrier.wait()
    store.commit_temp(key, tmp, 128, pin_kind="pending_s3")
    try:
        os.unlink(tmp)
    except OSError:
        pass

threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
for t in threads: t.start()
for t in threads: t.join()
store.flush_pins_sync()
store.close()

with open(store.pins_path, encoding="utf-8") as f:
    saved = json.load(f)

assert not any(lock_held_during_io), f"_lock was held during pins.json write: {lock_held_during_io}"
assert len(saved["pins"]) == 10, f"expected 10 persisted pins, got {len(saved['pins'])}"
assert store._pins_flush_count < 10, f"expected coalescing (<10 flushes), got {store._pins_flush_count}"
print(json.dumps({"flushes": store._pins_flush_count, "pins": len(saved["pins"])}))
`
    const r = spawnSync("python3", ["-c", script], {
      encoding: "utf8",
      env: {
        ...process.env,
        AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
        AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      },
    })
    if (r.status !== 0) throw new Error(`python check failed: ${r.stderr}\n${r.stdout}`)
    const parsed = JSON.parse(r.stdout.trim()) as { flushes: number; pins: number }
    expect(parsed.pins).toBe(10)
    expect(parsed.flushes).toBeLessThan(10)
  })

  test.skipIf(!hasPython)("_pin_flusher_loop backs off on persistent OSError and store.close() exits promptly without spinning or 5s hang", () => {
    const cacheDir = mkTmpDir("sbx-p50-pins-err-")
    const script = `
import importlib.util, json, time
spec = importlib.util.spec_from_file_location("bc", ${JSON.stringify(BLOB_CACHE_PY)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

store = mod.BlobStore(${JSON.stringify(cacheDir)}, max_bytes=10 * 1024 * 1024, hmac_key=b"test-secret")
attempts = 0
def always_fail(payload):
    global attempts
    attempts += 1
    return False
store._write_pins_payload = always_fail

tmp = store.new_temp_path()
with open(tmp, "wb") as f:
    f.write(b"hello")
store.commit_temp("k-err", tmp, 5, pin_kind="pending_s3")
time.sleep(0.25)
attempts_before_close = attempts

t0 = time.monotonic()
store.close()
close_ms = (time.monotonic() - t0) * 1000.0
alive_after_close = store._pins_thread.is_alive()

assert attempts_before_close <= 3, f"expected backoff (<=3 attempts in 250ms), got {attempts_before_close}"
assert close_ms < 1000.0, f"store.close() hung for {close_ms:.1f}ms"
assert not alive_after_close, "pin flusher thread still alive after close()"
print(json.dumps({"attempts": attempts_before_close, "close_ms": close_ms}))
`
    const r = spawnSync("python3", ["-c", script], { encoding: "utf8" })
    if (r.status !== 0) throw new Error(`backoff check failed: ${r.stderr}\n${r.stdout}`)
    const parsed = JSON.parse(r.stdout.trim()) as { attempts: number; close_ms: number }
    expect(parsed.attempts).toBeLessThanOrEqual(3)
    expect(parsed.close_ms).toBeLessThan(1000)
  })
})

// ---------------------------------------------------------------- Fix #3b: Chunked streaming S3 write-back

describe("Peak-50 Fix #3b: snapshot-daemon.py chunked streaming S3 write-back (<=16 MiB PUT & >16 MiB multipart)", () => {
  test.skipIf(!hasPython)(
    "streams <=16 MiB blobs via single PutObject (1 MiB chunks) and >16 MiB blobs via 8 MiB multipart upload with bounded memory",
    async () => {
      const dir = mkTmpDir("sbx-peak50-wb-")
      const cacheDir = join(dir, "cache")
      const bucket = "peak50-bucket"
      const cacheSecret = "peak50-cache-key"
      const adminKey = "peak50-admin-key"
      const snapToken = "peak50-snap-token"

      const s3 = await startStreamingFakeS3(bucket)
      const bc = await startBlobCache(dir, {
        cache_dir: cacheDir,
        max_bytes: 128 * 1024 * 1024,
        hmac_key: cacheSecret,
        drain_timeout_seconds: 0,
      })

      const sdCfgPath = join(dir, "sd-cfg.json")
      const sdReadyPath = join(dir, "sd-ready.json")
      writeFileSync(
        sdCfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          ready_file: sdReadyPath,
          bucket,
          region: "us-east-1",
          s3_endpoint: s3.endpoint,
          hmac_key: adminKey,
          allow_any_peer_ip: true,
          cache_url: bc.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          state_file: join(dir, "sd-state.bin"),
        }),
      )
      const sdProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfgPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          },
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number }>(sdReadyPath, sdProc)
      const dataBase = `http://127.0.0.1:${ready.port}`
      const adminBase = `http://127.0.0.1:${ready.adminPort}`

      // Register tenant session
      const sessBody = JSON.stringify({
        podName: "sbx-wb",
        podUid: "uid-wb",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sbx-wb",
        image: "img:1",
        arch: "arm64",
        bucket,
        region: "us-east-1",
        token: snapToken,
      })
      const putSess = await fetch(`${adminBase}/admin/sessions/sess-wb`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/sess-wb", sessBody),
        },
        body: sessBody,
      })
      expect(putSess.status).toBe(200)

      // Helper: request local write-through presign, PUT blob to local blob-cache, then /commit.
      const writeThroughAndCommit = async (snapId: string, payload: Buffer): Promise<string> => {
        const initResp = await fetch(`${dataBase}/presign/upload/local?id=${snapId}&compression=zstd&part=upper`, {
          method: "POST",
          headers: { "X-Sbx-Snapshot-Token": snapToken },
        })
        expect(initResp.status).toBe(200)
        const initJson = (await initResp.json()) as { mode: string; key: string; cachePutUrl: string }
        expect(initJson.mode).toBe("local-write-through")
        const putCache = await fetch(initJson.cachePutUrl, { method: "PUT", body: new Uint8Array(payload) })
        expect(putCache.status).toBe(200)

        const commitResp = await fetch(`${dataBase}/commit?id=${snapId}&kind=base&docker=none`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Sbx-Snapshot-Token": snapToken },
          body: JSON.stringify({ localFlushedKeys: [initJson.key] }),
        })
        expect(commitResp.status).toBe(200)
        return initJson.key
      }

      // Case 1: <= 16 MiB blob (4 MiB) -> streamed single PutObject (0 multipart uploads).
      const smallBuf = Buffer.alloc(4 * 1024 * 1024)
      for (let i = 0; i < smallBuf.length; i += 4096) smallBuf.writeUInt32BE(i, i)
      const smallSha = createHash("sha256").update(smallBuf).digest("hex")
      const smallKey = await writeThroughAndCommit("sbx-wb-b1-small", smallBuf)

      // Case 2: > 16 MiB blob (17 MiB) -> 8 MiB multipart streaming (parts: 8 MiB, 8 MiB, 1 MiB).
      const largeBuf = Buffer.alloc(17 * 1024 * 1024)
      for (let i = 0; i < largeBuf.length; i += 4096) largeBuf.writeUInt32BE(i ^ 0x5a5a5a5a, i)
      const largeSha = createHash("sha256").update(largeBuf).digest("hex")
      const largeKey = await writeThroughAndCommit("sbx-wb-b1-large", largeBuf)

      // Wait for async writebacks to finish uploading both blobs and unpinning them in blob-cache.
      const exp = Math.floor(Date.now() / 1000) + 300
      const deadline = Date.now() + 15_000
      while (Date.now() < deadline) {
        if (s3.objects.has(smallKey) && s3.objects.has(largeKey)) {
          const h1 = await fetch(`${bc.base}/blobs/${smallKey}?exp=${exp}&sig=${signCache(cacheSecret, "GET", smallKey, exp)}`, {
            method: "HEAD",
          })
          const h2 = await fetch(`${bc.base}/blobs/${largeKey}?exp=${exp}&sig=${signCache(cacheSecret, "GET", largeKey, exp)}`, {
            method: "HEAD",
          })
          if (h1.headers.get("x-sbx-pinned") === "0" && h2.headers.get("x-sbx-pinned") === "0") break
        }
        await Bun.sleep(50)
      }

      // Verify Case 1 (single PutObject stream, exact SHA-256)
      expect(s3.objects.get(smallKey)).toEqual({ sha256: smallSha, size: smallBuf.length })
      const smallPut = s3.singlePuts.find((p) => p.key === smallKey)
      expect(smallPut).toBeDefined()
      expect(smallPut!.contentLength).toBe(smallBuf.length)
      expect(smallPut!.shaHeader).toBe("UNSIGNED-PAYLOAD")

      // Verify Case 2 (8 MiB multipart streaming, exact SHA-256)
      expect(s3.objects.get(largeKey)).toEqual({ sha256: largeSha, size: largeBuf.length })
      const largeMp = s3.multipartUploads.find((m) => m.key === largeKey)
      expect(largeMp).toBeDefined()
      expect(largeMp!.partSizes).toEqual([8 * 1024 * 1024, 8 * 1024 * 1024, 1 * 1024 * 1024])
      expect(s3.singlePuts.find((p) => p.key === largeKey)).toBeUndefined()
    },
  )

  test.skipIf(!hasPython)("tracemalloc confirms peak Python heap stays bounded during 16 MiB PUT and 20 MiB multipart flush", () => {
    const script = `
import hashlib, importlib.util, io, json, socketserver, threading, tracemalloc
from http.server import HTTPServer, BaseHTTPRequestHandler

spec = importlib.util.spec_from_file_location("snapshot_daemon", ${JSON.stringify(SNAPSHOT_DAEMON_PY)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Streaming fake S3 that hashes on the fly without retaining full payload in memory.
s3_hashes = {}
mp_parts = {}
class S3H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        cl = int(self.headers.get("Content-Length") or "0")
        if cl: self.rfile.read(cl)
        if "uploads" in self.path:
            mp_parts["u1"] = []
            self.send_response(200); self.send_header("Content-Type", "application/xml"); self.end_headers()
            self.wfile.write(b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>")
        else:
            key = self.path.split("?", 1)[0]
            h = hashlib.sha256()
            for part_h in mp_parts.pop("u1", []):
                h.update(part_h.encode())
            s3_hashes[key] = h.hexdigest()
            self.send_response(200); self.send_header("Content-Type", "application/xml"); self.end_headers()
            self.wfile.write(b"<CompleteMultipartUploadResult/>")
    def do_PUT(self):
        cl = int(self.headers.get("Content-Length") or "0")
        rem = cl
        h = hashlib.sha256()
        while rem > 0:
            chunk = self.rfile.read(min(1024 * 1024, rem))
            if not chunk: break
            h.update(chunk)
            rem -= len(chunk)
        digest = h.hexdigest()
        if "uploadId=" in self.path:
            mp_parts["u1"].append(digest)
            self.send_response(200); self.send_header("ETag", f'"{digest[:16]}"'); self.send_header("Content-Length", "0"); self.end_headers()
        else:
            key = self.path.split("?", 1)[0]
            s3_hashes[key] = digest
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()

class LocalHTTPServer(HTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

srv = LocalHTTPServer(("127.0.0.1", 0), S3H)
t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()

class PatternStream:
    def __init__(self, total):
        self.rem = total
        self.closed = False
    def read(self, n=-1):
        if self.rem <= 0: return b""
        k = self.rem if n < 0 else min(n, self.rem)
        self.rem -= k
        return b"A" * k
    def close(self):
        self.closed = True

class DummyConn:
    def close(self): pass

creds = mod.CredentialProvider({"static_credentials": {"access_key": "AK", "secret_key": "SK"}})
state = mod.DaemonState({
    "bucket": "b",
    "region": "us-east-1",
    "s3_endpoint": f"http://127.0.0.1:{srv.server_address[1]}",
}, creds, b"hmac")

# 1. Measure peak memory for 16 MiB single PutObject stream (must be << 16 MiB!)
state._open_cache_blob_stream = lambda key, timeout=30.0: (DummyConn(), PatternStream(16 * 1024 * 1024), 16 * 1024 * 1024)
tracemalloc.start()
tracemalloc.reset_peak()
n1 = state._flush_blob_once({"key": "snapshots/s16.tar.zst", "bucket": "b", "region": "us-east-1", "contentType": "application/octet-stream"})
_, peak16 = tracemalloc.get_traced_memory()

# 2. Measure peak memory for 20 MiB multipart stream with 8 MiB parts (must stay <= 12 MiB!)
state._open_cache_blob_stream = lambda key, timeout=30.0: (DummyConn(), PatternStream(20 * 1024 * 1024), 20 * 1024 * 1024)
tracemalloc.reset_peak()
n2 = state._flush_blob_once({"key": "snapshots/s20.tar.zst", "bucket": "b", "region": "us-east-1", "contentType": "application/octet-stream"})
_, peak20 = tracemalloc.get_traced_memory()
tracemalloc.stop()
srv.shutdown()

assert n1 == 16 * 1024 * 1024 and n2 == 20 * 1024 * 1024
assert peak16 <= 6 * 1024 * 1024, f"16 MiB PUT stream peak too high: {peak16}"
assert peak20 <= 12 * 1024 * 1024, f"20 MiB multipart stream peak too high: {peak20}"
print(json.dumps({"peak16": peak16, "peak20": peak20}))
`
    const r = spawnSync("python3", ["-c", script], {
      encoding: "utf8",
      env: {
        ...process.env,
        AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
        AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      },
    })
    if (r.status !== 0) throw new Error(`tracemalloc check failed: ${r.stderr}\n${r.stdout}`)
    const parsed = JSON.parse(r.stdout.trim()) as { peak16: number; peak20: number }
    expect(parsed.peak16).toBeLessThanOrEqual(6 * 1024 * 1024)
    expect(parsed.peak20).toBeLessThanOrEqual(12 * 1024 * 1024)
  })
})

// ---------------------------------------------------------------- Seam: cluster.ts 50-way warm-standby concurrency & lease release

describe("Peak-50 Seam: cluster.ts 50-way warm-standby concurrency and standby lease release", () => {
  const mkClusterHarness = async (opts: { readonly standbyCount: number }) => {
    const dir = mkTmpDir("sbx-p50-cluster-")
    const ca = generateEphemeralCa("p50-ca")
    const req = spawnSync(
      "openssl",
      ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"],
      { encoding: "utf8" },
    )
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync(
      "openssl",
      ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")],
      { encoding: "utf8" },
    )

    const imgSpec: ImageSpec = { base: "debian:bookworm-slim", steps: [{ id: "base", order: 1, commands: ["RUN echo hi"] }] }
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(imgSpec, "linux/arm64")}`
    const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
    const launchShSrc = readFileSync(join(GUEST_DIR, "launch.sh"), "utf8")
    const layerPySrc = readFileSync(join(GUEST_DIR, "layer.py"), "utf8")
    const agentPySrc = readFileSync(join(GUEST_DIR, "agent.py"), "utf8")
    const runtimeCfgHash = createHash("sha256").update(`${launchShSrc}\0${layerPySrc}\0${agentPySrc}`).digest("hex").slice(0, 12)
    const adminKey = randomBytes(32).toString("hex")
    const agentMasterKey = randomBytes(32).toString("hex")

    const objects = new Map<string, KubeObject>()
    objects.set("nodes//node-p50", {
      kind: "Node",
      metadata: { name: "node-p50", labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": "us-west-2a" } },
      spec: {},
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        addresses: [{ type: "InternalIP", address: "10.20.0.10" }],
        allocatable: { cpu: "192", memory: "384Gi", pods: "200" },
        images: [{ names: [imgUri] }],
      },
    })
    objects.set("secrets/sbx/sbx-node-proxy-auth", {
      kind: "Secret",
      metadata: { name: "sbx-node-proxy-auth", namespace: "sbx" },
      data: { token: Buffer.from(adminKey).toString("base64") },
    })
    objects.set("secrets/sbx/sbx-agent-master", {
      kind: "Secret",
      metadata: { name: "sbx-agent-master", namespace: "sbx" },
      data: { token: Buffer.from(agentMasterKey).toString("base64") },
    })
    objects.set("services/sbx/sbx-snapshot", {
      kind: "Service",
      metadata: { name: "sbx-snapshot", namespace: "sbx" },
      spec: { clusterIP: "172.20.80.10" },
    })
    objects.set("services/sbx/sbx-edge", {
      kind: "Service",
      metadata: { name: "sbx-edge", namespace: "sbx" },
      spec: { clusterIP: "172.20.80.11" },
    })
    objects.set("pods/sbx/sbx-snapshot-proxy-n1", {
      kind: "Pod",
      metadata: { name: "sbx-snapshot-proxy-n1", namespace: "sbx", uid: "uid-sp-1", resourceVersion: "10", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
      spec: { nodeName: "node-p50" },
      status: { phase: "Running", podIP: "10.20.1.10", containerStatuses: [{ ready: true, state: { running: {} } }] },
    })
    objects.set("pods/sbx/sbx-node-proxy-n1", {
      kind: "Pod",
      metadata: { name: "sbx-node-proxy-n1", namespace: "sbx", uid: "uid-np-1", resourceVersion: "10", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
      spec: { nodeName: "node-p50" },
      status: { phase: "Running", podIP: "10.20.1.11", containerStatuses: [{ ready: true, state: { running: {} } }] },
    })
    const now = Date.now()
    for (let i = 1; i <= opts.standbyCount; i++) {
      const name = `warm-p50-${String(i).padStart(2, "0")}`
      objects.set(`pods/sbx/${name}`, {
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          resourceVersion: String(20 + i),
          creationTimestamp: new Date(now - (opts.standbyCount - i) * 1000).toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(now + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: `nonce-${i}`,
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-p50" },
        status: {
          phase: "Running",
          podIP: `10.20.2.${i}`,
          startTime: new Date(now - (opts.standbyCount - i) * 1000).toISOString(),
          containerStatuses: [{ ready: true, state: { running: {} } }],
        },
      })
    }

    let rv = 500
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(httpReq) {
        const url = new URL(httpReq.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNamespaced = parts.includes("namespaces")
        const nsIdx = parts.indexOf("namespaces")
        const plural = isNamespaced ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
        const name = isNamespaced ? parts[nsIdx + 3] : parts[3]
        if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
          return new Response(new ReadableStream<Uint8Array>({ start() {} }), { status: 200 })
        }
        if (httpReq.method === "GET" && !name) {
          const prefix = isNamespaced ? `${plural}/sbx/` : `${plural}//`
          const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (httpReq.method === "GET" && name) {
          const found = objects.get(`${plural}/${isNamespaced ? "sbx" : ""}/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (httpReq.method === "PATCH" && name) {
          const cur = objects.get(`${plural}/sbx/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const ops = JSON.parse(await httpReq.text()) as Array<{ op: string; path: string; value?: unknown }>
          for (const op of ops) {
            if (op.op === "replace" || op.op === "add") {
              if (op.path.startsWith("/metadata/labels/")) {
                cur.metadata.labels ??= {}
                cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
              } else if (op.path.startsWith("/metadata/annotations/")) {
                cur.metadata.annotations ??= {}
                cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
              }
            }
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (httpReq.method === "DELETE") {
          if (name) objects.delete(`${plural}/sbx/${name}`)
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })
    cleanups.push(() => server.stop(true))

    const claimedIps = new Set<string>()
    let conflict409s = 0
    let claimAttempts = 0
    let customClaimHandler: ((target: AgentTarget, onLine: (l: string) => void) => Promise<AgentClaimStreamResult>) | null = null

    const mockAgentClient = {
      claimStream: async (target: AgentTarget, _payload: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => {
        claimAttempts++
        if (customClaimHandler) return customClaimHandler(target, onLine)
        // Simulate realistic async agent round-trip so all 50 callers overlap in flight.
        await new Promise((r) => setTimeout(r, 5))
        if (claimedIps.has(target.podIp)) {
          conflict409s++
          return { status: 409, topology: "direct" }
        }
        claimedIps.add(target.podIp)
        return {
          status: 200,
          topology: "direct",
          done: (async () => {
            onLine("S:booting")
            onLine("S:ready")
          })(),
        }
      },
      invalidateTunnel: () => {},
      close: () => {},
    } as unknown as AgentClient

    const mockSharedProxyClient = {
      putSession: async () => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
      deleteSession: async () => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
    } as unknown as SharedProxyClient

    const clusterName = `p50-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    cleanups.push(() => {
      setInProcessNitroScheduler(null)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
    })

    const transport: NitroTransport = {
      ...defaultNitroTransport,
      sleep: async () => {},
      sharedProxyClient: mockSharedProxyClient,
      agentClient: mockAgentClient,
      exec: async (cmd, args) => {
        if (cmd === "aws" && args[0] === "configure") {
          return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAP50", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
        }
        if (cmd === "aws" && args[0] === "ecr" && args[1] === "describe-images") {
          return { code: 0, stdout: JSON.stringify({ imageDetails: [{ imageTags: [`sbx-${imageHash(imgSpec, "linux/arm64")}`] }] }), stderr: "" }
        }
        if (cmd === "aws" && args[0] === "s3api" && args[1] === "head-bucket") {
          return { code: 0, stdout: "{}", stderr: "" }
        }
        return { code: 0, stdout: "{}", stderr: "" }
      },
      fetch: async (url, init) => {
        if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
        if (url.startsWith("https://sts.")) {
          return {
            status: 200,
            headers: new Headers(),
            text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
            body: null,
          }
        }
        if (url.startsWith("https://eks.")) {
          return {
            status: 200,
            headers: new Headers(),
            text: async () =>
              JSON.stringify({
                cluster: {
                  status: "ACTIVE",
                  version: "1.37",
                  endpoint: `https://127.0.0.1:${server.port}`,
                  certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") },
                },
              }),
            body: null,
          }
        }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
    }

    const reg = new NitroSchedulerRegistry({ standbyLeaseTtlMs: 5_000 })
    setInProcessNitroScheduler(reg)
    const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
    const awsSvc = createAwsServices(cfg, transport)
    const imgBuilder = createImageBuilder(cfg, awsSvc, transport)
    const cluster = createCluster(cfg, awsSvc, imgBuilder, transport)
    const clusterKey = `us-west-2:${clusterName}:sbx`
    await cluster.loadSharedProxyInfo()
    reg.updateSnapshot(
      clusterKey,
      [...objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
      [...objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
    )

    return {
      reg,
      cluster,
      clusterKey,
      imgSpec,
      getStats: () => ({ claimAttempts, conflict409s, claimedCount: claimedIps.size }),
      setCustomClaimHandler: (fn: typeof customClaimHandler) => {
        customClaimHandler = fn
      },
    }
  }

  test("50 concurrent cluster.create() warm-standby claims produce 0 409 retries and claim 50 distinct pods", async () => {
    const h = await mkClusterHarness({ standbyCount: 50 })

    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        h.cluster.create(
          {
            name: `burst-${String(i + 1).padStart(2, "0")}`,
            image: { spec: h.imgSpec },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["bash", "-c", "sleep 60"],
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/burst",
          },
          () => {},
        ),
      ),
    )

    const claimedPods = new Set(results.map((r) => r.pod))
    expect(claimedPods.size).toBe(50)
    const stats = h.getStats()
    expect(stats.claimedCount).toBe(50)
    expect(stats.claimAttempts).toBe(50)
    expect(stats.conflict409s).toBe(0)
  })

  test("cluster.create() releases standby lease on non-409 agent failure so the next caller immediately reuses that pod", async () => {
    const h = await mkClusterHarness({ standbyCount: 1 })

    // First caller hits a non-409 500 error from agent -> MUST release its standby lease immediately.
    h.setCustomClaimHandler(async () => {
      throw new AgentRequestError("agent 500", 500, "boom")
    })
    await expect(
      h.cluster.create(
        {
          name: "fail-first",
          image: { spec: h.imgSpec },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["bash", "-c", "sleep 60"],
          spec: { env: {}, sidecars: [], egress: [] },
        },
        () => {},
      ),
    ).rejects.toThrow("agent 500")

    // Lease must already be released (not stuck for 5s).
    expect(h.reg.snapshotState(h.clusterKey)?.standbyLeases).toEqual([])

    // Second caller claims the single standby pod cleanly.
    h.setCustomClaimHandler(null)
    const ok = await h.cluster.create(
      {
        name: "succeed-second",
        image: { spec: h.imgSpec },
        cpu: 2,
        memoryMiB: 4096,
        timeoutSeconds: 3600,
        command: ["bash", "-c", "sleep 60"],
        spec: { env: {}, sidecars: [], egress: [] },
      },
      () => {},
    )
    expect(ok.pod).toBe("warm-p50-01")
  })
})

describe("control-plane warm standby preemption & existing node headroom", () => {
  const mkNodeObj = (
    name: string,
    opts: { readonly cpu?: string; readonly memory?: string; readonly arch?: string; readonly ready?: boolean; readonly unschedulable?: boolean; readonly images?: string[]; readonly taints?: Array<{ effect: string }> } = {},
  ): KubeObject => ({
    kind: "Node",
    metadata: { name, labels: { "kubernetes.io/arch": opts.arch ?? "arm64" } },
    spec: {
      ...(opts.unschedulable ? { unschedulable: true } : {}),
      ...(opts.taints ? { taints: opts.taints } : {}),
    },
    status: {
      conditions: [{ type: "Ready", status: opts.ready === false ? "False" : "True" }],
      allocatable: { cpu: opts.cpu ?? "16", memory: opts.memory ?? "64Gi", pods: "110" },
      ...(opts.images?.length ? { images: [{ names: opts.images }] } : {}),
    },
  })

  const mkPodObj = (
    name: string,
    nodeName: string,
    opts: {
      readonly cpu?: string
      readonly memory?: string
      readonly role?: string
      readonly app?: string
      readonly reserveKey?: string
      readonly expiresAt?: string
      readonly createdAt?: string
    } = {},
  ): KubeObject => ({
    kind: "Pod",
    metadata: {
      name,
      namespace: "sbx",
      creationTimestamp: opts.createdAt ?? "2026-12-09T00:00:00Z",
      labels: {
        "sbxctl.dev/app": opts.app ?? "sbx",
        "sbxctl.dev/role": opts.role ?? "standby",
        ...(opts.reserveKey ? { [RESERVATION_KEY]: opts.reserveKey } : {}),
      },
      ...(opts.expiresAt ? { annotations: { "sbxctl.dev/expires": opts.expiresAt } } : {}),
    },
    spec: {
      nodeName,
      containers: [{ name: "sandbox", resources: { requests: { cpu: opts.cpu ?? "4", memory: opts.memory ?? "8Gi" } } }],
    },
    status: { phase: "Running", podIP: "10.0.1.10", containerStatuses: [{ ready: true, state: { running: {} } }] },
  })

  test("rankNodes prefers direct-fit over eviction and only reclaims unkeyed, same-app, unleased standby pods soonest-expiring first", () => {
    const imgNew = "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-new"
    const nodes = [
      mkNodeObj("n-evict", { cpu: "8", memory: "16Gi", images: [imgNew] }),
      mkNodeObj("n-direct", { cpu: "8", memory: "16Gi", images: [imgNew] }),
      mkNodeObj("n-keyed", { cpu: "8", memory: "16Gi", images: [imgNew] }),
      mkNodeObj("n-other-app", { cpu: "8", memory: "16Gi", images: [imgNew] }),
    ]
    const pods = [
      mkPodObj("live-ev", "n-evict", { cpu: "4", memory: "8Gi", role: "sandbox" }),
      mkPodObj("w-later", "n-evict", {
        cpu: "4",
        memory: "8Gi",
        expiresAt: "2026-12-09T02:00:00Z",
        createdAt: "2026-12-09T00:00:00Z",
      }),
      mkPodObj("live-dir", "n-direct", { cpu: "4", memory: "8Gi", role: "sandbox" }),
      mkPodObj("w-keyed", "n-keyed", { cpu: "8", memory: "16Gi", reserveKey: "bench-k1" }),
      mkPodObj("w-other", "n-other-app", { cpu: "8", memory: "16Gi", app: "other" }),
    ]

    expect(isReclaimableStandby(pods[1]!, "sbx")).toBe(true)
    expect(isReclaimableStandby(pods[3]!, "sbx")).toBe(false)
    expect(isReclaimableStandby(pods[4]!, "sbx")).toBe(false)

    // Same tier: n-direct (0 evictions) beats n-evict (1 eviction), while n-keyed and n-other-app are excluded.
    const ranked = rankNodes(nodes, pods, {
      podName: "cold-1",
      app: "sbx",
      arch: "arm64",
      cpuMilli: 4000,
      memoryMiB: 8192,
      image: imgNew,
    })
    expect(ranked.map((r) => [r.nodeName, r.evictStandbyPods ?? []])).toEqual([
      ["n-direct", []],
      ["n-evict", ["w-later"]],
    ])

    // Keyed cold request NEVER evicts unkeyed standbys.
    const keyedRanked = rankNodes([mkNodeObj("n-only-evict", { cpu: "8", memory: "16Gi" })], [mkPodObj("w-unkeyed", "n-only-evict", { cpu: "8", memory: "16Gi" })], {
      podName: "cold-keyed",
      app: "sbx",
      arch: "arm64",
      cpuMilli: 4000,
      memoryMiB: 8192,
      image: imgNew,
      reserveKey: "isolated",
    })
    expect(keyedRanked).toEqual([])

    // Multi-victim accumulation sorts soonest-expiring first, then oldest-created, excluding leased standbys.
    const multiNode = [mkNodeObj("n-multi", { cpu: "8", memory: "16Gi" })]
    const multiPods = [
      mkPodObj("w-keep-exp-late", "n-multi", { cpu: "2", memory: "4Gi", expiresAt: "2026-12-09T04:00:00Z", createdAt: "2026-12-09T00:01:00Z" }),
      mkPodObj("w-leased-soon", "n-multi", { cpu: "2", memory: "4Gi", expiresAt: "2026-12-09T00:10:00Z" }),
      mkPodObj("w-v2-old", "n-multi", { cpu: "2", memory: "4Gi", expiresAt: "2026-12-09T02:00:00Z", createdAt: "2026-12-09T00:02:00Z" }),
      mkPodObj("w-v1-soon", "n-multi", { cpu: "2", memory: "4Gi", expiresAt: "2026-12-09T01:00:00Z", createdAt: "2026-12-09T00:05:00Z" }),
    ]
    const multiRanked = rankNodes(
      multiNode,
      multiPods,
      { podName: "cold-big", app: "sbx", arch: "arm64", cpuMilli: 4000, memoryMiB: 8192, image: imgNew },
      { leasedStandbyNames: new Set(["w-leased-soon"]) },
    )
    expect(multiRanked).toHaveLength(1)
    expect(multiRanked[0]!.evictStandbyPods).toEqual(["w-v1-soon", "w-v2-old"])
  })

  test("NitroSchedulerRegistry leases disjoint eviction victims across concurrent cold bursts and releases owned leases", () => {
    const reg = new NitroSchedulerRegistry({ standbyLeaseTtlMs: 5_000 })
    const clusterKey = "k-evict-burst"
    const now = Date.now()
    const nodes = [mkNodeObj("node-16", { cpu: "16", memory: "32Gi" })]
    const pods = Array.from({ length: 4 }, (_, i) => {
      const p = mkPodObj(`warm-${i + 1}`, "node-16", {
        cpu: "4",
        memory: "8Gi",
        expiresAt: new Date(now + (i + 1) * 60_000).toISOString(),
        createdAt: new Date(now - (10 - i) * 1000).toISOString(),
      })
      p.metadata.labels["sbxctl.dev/image-hash"] = "imgold0000000000"
      return p
    })
    reg.updateSnapshot(clusterKey, nodes, pods, now)
    const standbyFilter = { imageHash: "imgnew0000000000", diskGiB: 30, standbyCfgHash: "cfg-new", timeoutSeconds: 3600 }

    const picked: string[] = []
    for (let i = 1; i <= 4; i++) {
      const plan = reg.planCreate(
        clusterKey,
        { podName: `cold-${i}`, app: "sbx", arch: "arm64", cpu: 4, memoryMiB: 8192, image: "img-new", standbyFilter },
        { nowMs: now },
      )
      expect(plan.topNode).toBe("node-16")
      expect(plan.evictStandbyPods).toHaveLength(1)
      picked.push(plan.evictStandbyPods![0]!)
    }
    expect(picked).toEqual(["warm-1", "warm-2", "warm-3", "warm-4"])

    // A 5th concurrent caller sees all capacity consumed/spoken for -> no room on node-16.
    const fifth = reg.planCreate(
      clusterKey,
      { podName: "cold-5", app: "sbx", arch: "arm64", cpu: 4, memoryMiB: 8192, image: "img-new", standbyFilter },
      { nowMs: now },
    )
    expect(fifth.topNode).toBeUndefined()

    // report() and invalidate() release owned eviction leases for their cold caller only.
    reg.report(clusterKey, { podName: "cold-1", nodeName: "node-16", image: "img-new" })
    reg.invalidate(clusterKey, "cold-2")
    const remainingLeases = reg.snapshotState(clusterKey)!.standbyLeases.sort()
    expect(remainingLeases).toEqual(["warm-3", "warm-4"])
  })

  test("existingNodesHeadroom sums spare slots across Ready matching-arch nodes while counting standbys as occupied", () => {
    const nodes = [
      mkNodeObj("n-ready-1", { cpu: "16", memory: "64Gi", arch: "arm64" }),
      mkNodeObj("n-ready-not", { cpu: "16", memory: "64Gi", arch: "arm64", ready: false }),
      mkNodeObj("n-tainted", { cpu: "16", memory: "64Gi", arch: "arm64", taints: [{ effect: "NoSchedule" }] }),
      mkNodeObj("n-amd64", { cpu: "16", memory: "64Gi", arch: "amd64" }),
    ]
    const pods = [
      mkPodObj("sbx-1", "n-ready-1", { cpu: "4", memory: "8Gi", role: "sandbox" }),
      mkPodObj("warm-1", "n-ready-1", { cpu: "2", memory: "4Gi", role: "standby" }),
    ]
    const hr = existingNodesHeadroom(nodes, pods, { arch: "arm64", cpuMilli: 4000, memoryMiB: 8192 })
    expect(hr.totalSlots).toBe(2)
    expect(hr.nodes).toEqual([
      {
        nodeName: "n-ready-1",
        freeCpuMilli: 10000,
        freeMemoryMiB: 53248,
        freePods: 108,
        slots: 2,
      },
    ])
  })

  test("cluster.create() atomically evicts standby via PATCH+DELETE on cold mismatch, and backs off on 422 claim conflict", async () => {
    const runEvictionScenario = async (opts: { readonly conflictPatch422: boolean }) => {
      const ca = generateEphemeralCa("k8s-evict-test")
      const dir = mkdtempSync(join(tmpdir(), "sbx-evict-k8s-"))
      cleanups.push(() => rmSync(dir, { recursive: true, force: true }))
      writeFileSync(join(dir, "ca.crt"), ca.caCert)
      writeFileSync(join(dir, "ca.key"), ca.caKey)
      writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1,DNS:localhost\n")
      const keyRes = spawnSync("openssl", ["genrsa", "-out", join(dir, "k.key"), "2048"])
      if (keyRes.status !== 0) throw new Error("openssl genrsa failed")
      const csr = spawnSync("openssl", ["req", "-new", "-key", join(dir, "k.key"), "-subj", "/CN=localhost", "-out", join(dir, "k.csr")])
      if (csr.status !== 0) throw new Error("openssl req failed")
      const signed = spawnSync(
        "openssl",
        ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", join(dir, "ext.cnf")],
        { encoding: "utf8" },
      )
      if (signed.status !== 0) throw new Error("openssl x509 failed")

      const imgOldSpec: ImageSpec = { base: "python:3.12-slim", steps: [] }
      const imgNewSpec: ImageSpec = { base: "ubuntu:24.04", steps: [] }
      const imgNewUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(imgNewSpec, "linux/arm64")}`
      const { createHash } = await import("node:crypto")
      const oldImgHash = createHash("sha256").update("123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-old").digest("hex").slice(0, 16)

      const objects = new Map<string, KubeObject>()
      objects.set("nodes//node-e1", {
        kind: "Node",
        metadata: { name: "node-e1", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "8", memory: "16Gi", pods: "110" },
          addresses: [{ type: "InternalIP", address: "10.30.0.1" }],
          images: [{ names: [imgNewUri] }],
        },
      })
      const sysNs = "sbx-system"
      const masterKey = randomBytes(32).toString("hex")
      objects.set(`secrets/${sysNs}/sbx-agent-master`, {
        kind: "Secret",
        metadata: { name: "sbx-agent-master", namespace: sysNs },
        data: { token: Buffer.from(masterKey, "utf8").toString("base64") },
      })
      objects.set(`secrets/${sysNs}/sbx-snapshot-proxy-auth`, {
        kind: "Secret",
        metadata: { name: "sbx-snapshot-proxy-auth", namespace: sysNs },
        data: { token: Buffer.from("snap-admin", "utf8").toString("base64") },
      })
      objects.set(`secrets/${sysNs}/sbx-node-proxy-auth`, {
        kind: "Secret",
        metadata: { name: "sbx-node-proxy-auth", namespace: sysNs },
        data: { token: Buffer.from("node-admin", "utf8").toString("base64") },
      })
      objects.set(`services/${sysNs}/sbx-snapshot`, {
        kind: "Service",
        metadata: { name: "sbx-snapshot", namespace: sysNs },
        spec: { clusterIP: "10.96.30.10" },
      })
      objects.set(`services/${sysNs}/sbx-edge`, {
        kind: "Service",
        metadata: { name: "sbx-edge", namespace: sysNs },
        spec: { clusterIP: "10.96.30.11" },
      })
      objects.set(`pods/sbx/sbx-snapshot-proxy-e1`, {
        kind: "Pod",
        metadata: { name: "sbx-snapshot-proxy-e1", namespace: "sbx", uid: "uid-sp-e1", resourceVersion: "1", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
        spec: { nodeName: "node-e1" },
        status: { phase: "Running", podIP: "10.30.1.10", containerStatuses: [{ ready: true, state: { running: {} } }] },
      })
      objects.set(`pods/sbx/sbx-node-proxy-e1`, {
        kind: "Pod",
        metadata: { name: "sbx-node-proxy-e1", namespace: "sbx", uid: "uid-np-e1", resourceVersion: "1", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
        spec: { nodeName: "node-e1" },
        status: { phase: "Running", podIP: "10.30.1.11", containerStatuses: [{ ready: true, state: { running: {} } }] },
      })

      for (let i = 1; i <= 2; i++) {
        const wName = `warm-old-${i}`
        objects.set(`pods/sbx/${wName}`, {
          kind: "Pod",
          metadata: {
            name: wName,
            namespace: "sbx",
            uid: `uid-${wName}`,
            resourceVersion: String(10 + i),
            creationTimestamp: new Date(Date.now() - (5 - i) * 60_000).toISOString(),
            labels: {
              "sbxctl.dev/app": "sbx",
              "sbxctl.dev/role": "standby",
              "sbxctl.dev/image-hash": oldImgHash,
              "sbxctl.dev/arch": "arm64",
              "sbxctl.dev/cpu": "4",
              "sbxctl.dev/mem": "8192",
            },
            annotations: { "sbxctl.dev/expires": new Date(Date.now() + i * 60_000).toISOString() },
          },
          spec: {
            nodeName: "node-e1",
            containers: [{ name: "sandbox", resources: { requests: { cpu: "4", memory: "8Gi" } } }],
          },
          status: { phase: "Running", podIP: `10.30.2.${i}`, containerStatuses: [{ ready: true, state: { running: {} } }] },
        })
      }

      const opsLog: string[] = []
      let rv = 100
      const server = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
        async fetch(httpReq) {
          const url = new URL(httpReq.url)
          const parts = url.pathname.split("/").filter(Boolean)
          const isNamespaced = parts.includes("namespaces")
          const nsIdx = parts.indexOf("namespaces")
          const reqNs = isNamespaced ? parts[nsIdx + 1] : undefined
          const plural = isNamespaced ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
          const name = isNamespaced ? parts[nsIdx + 3] : parts[3]

          if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
            return new Response(new ReadableStream<Uint8Array>({ start() {} }), { status: 200 })
          }
          if (httpReq.method === "GET" && !name) {
            const prefix = isNamespaced ? `${plural}/${reqNs}/` : `${plural}//`
            const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o)
            return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
          }
          if (httpReq.method === "GET" && name) {
            const found = objects.get(`${plural}/${isNamespaced ? reqNs : ""}/${name}`)
            return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
          }
          if (httpReq.method === "POST" && plural === "pods") {
            const pod = JSON.parse(await httpReq.text()) as KubeObject
            const pName = String(pod.metadata?.name ?? "")
            opsLog.push(`POST:${pName}`)
            pod.metadata.uid = `uid-${pName}`
            pod.metadata.resourceVersion = String(++rv)
            pod.spec.nodeName = "node-e1"
            pod.status = { phase: "Running", podIP: "10.30.9.9", containerStatuses: [{ ready: true, state: { running: {} } }] }
            objects.set(`pods/sbx/${pName}`, pod)
            return Response.json(pod, { status: 201 })
          }
          if (httpReq.method === "POST" && plural === "configmaps") {
            const cm = JSON.parse(await httpReq.text()) as KubeObject
            const cName = String(cm.metadata?.name ?? "")
            cm.metadata.resourceVersion = String(++rv)
            objects.set(`configmaps/sbx/${cName}`, cm)
            return Response.json(cm, { status: 201 })
          }
          if (httpReq.method === "PATCH" && name) {
            const cur = objects.get(`${plural}/sbx/${name}`)
            if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
            opsLog.push(`PATCH:${name}`)
            if (opts.conflictPatch422 && name.startsWith("warm-old-")) {
              // Simulate a concurrent sandbox claiming the standby right before eviction patched it.
              cur.metadata.labels["sbxctl.dev/role"] = "sandbox"
              return Response.json({ kind: "Status", status: "Failure", reason: "Invalid", message: "test operation failed" }, 422)
            }
            const parsedPatch = JSON.parse(await httpReq.text()) as unknown
            if (Array.isArray(parsedPatch)) {
              for (const op of parsedPatch as Array<{ op: string; path: string; value?: unknown }>) {
                if (op.op === "test" && op.path.startsWith("/metadata/labels/")) {
                  const keyName = op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")
                  if (cur.metadata?.labels?.[keyName] !== op.value) {
                    return Response.json({ kind: "Status", status: "Failure", reason: "Invalid", message: "test operation failed" }, 422)
                  }
                }
                if (op.op === "replace" || op.op === "add") {
                  if (op.path.startsWith("/metadata/labels/")) {
                    cur.metadata.labels ??= {}
                    cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
                  } else if (op.path.startsWith("/metadata/annotations/")) {
                    cur.metadata.annotations ??= {}
                    cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
                  }
                }
              }
            } else if (parsedPatch && typeof parsedPatch === "object") {
              const merge = parsedPatch as { metadata?: { labels?: Record<string, string>; annotations?: Record<string, string> } }
              if (merge.metadata?.labels) cur.metadata.labels = { ...cur.metadata.labels, ...merge.metadata.labels }
              if (merge.metadata?.annotations) cur.metadata.annotations = { ...cur.metadata.annotations, ...merge.metadata.annotations }
            }
            cur.metadata.resourceVersion = String(++rv)
            return Response.json(cur)
          }
          if (httpReq.method === "DELETE" && name) {
            opsLog.push(`DELETE:${name}`)
            objects.delete(`${plural}/sbx/${name}`)
            return Response.json({ kind: "Status", status: "Success" })
          }
          return Response.json({}, { status: 200 })
        },
      })
      cleanups.push(() => server.stop(true))

      const mockAgentClient = {
        claimStream: async (_t: AgentTarget, _p: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => ({
          status: 200,
          topology: "direct",
          done: (async () => {
            onLine("S:ready")
          })(),
        }),
        invalidateTunnel: () => {},
        close: () => {},
      } as unknown as AgentClient
      const mockSharedProxyClient = {
        putSession: async () => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
        deleteSession: async () => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
      } as unknown as SharedProxyClient

      const clusterName = `ev-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
      const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
      cleanups.push(() => {
        setInProcessNitroScheduler(null)
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
      })

      const transport: NitroTransport = {
        ...defaultNitroTransport,
        sleep: async () => {},
        sharedProxyClient: mockSharedProxyClient,
        agentClient: mockAgentClient,
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAEV", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          if (cmd === "aws" && args[0] === "ecr" && args[1] === "describe-images") {
            return { code: 0, stdout: JSON.stringify({ imageDetails: [{ imageTags: [`sbx-${imageHash(imgNewSpec, "linux/arm64")}`] }] }), stderr: "" }
          }
          return { code: 0, stdout: "{}", stderr: "" }
        },
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          if (url.startsWith("https://sts.")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
              body: null,
            }
          }
          if (url.startsWith("https://eks.")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () =>
                JSON.stringify({
                  cluster: {
                    status: "ACTIVE",
                    version: "1.37",
                    endpoint: `https://127.0.0.1:${server.port}`,
                    certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") },
                  },
                }),
              body: null,
            }
          }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }

      const reg = new NitroSchedulerRegistry({ standbyLeaseTtlMs: 5_000 })
      setInProcessNitroScheduler(reg)
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
      const awsSvc = createAwsServices(cfg, transport)
      const imgBuilder = createImageBuilder(cfg, awsSvc, transport)
      const cluster = createCluster(cfg, awsSvc, imgBuilder, transport)
      const clusterKey = `us-west-2:${clusterName}:sbx`
      await cluster.loadSharedProxyInfo()
      reg.updateSnapshot(
        clusterKey,
        [...objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
        [...objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
      )

      const created = await cluster.create(
        {
          name: "cold-new",
          image: { spec: imgNewSpec },
          cpu: 4,
          memoryMiB: 8192,
          timeoutSeconds: 3600,
          command: ["bash", "-c", "true"],
          spec: { env: {}, sidecars: [], egress: [] },
        },
        () => {},
      )
      return { created, opsLog, objects, reg, clusterKey }
    }

    // 1. Atomic PATCH (role: standby -> evicted) followed by DELETE wait=true BEFORE cold pod POST.
    const okRun = await runEvictionScenario({ conflictPatch422: false })
    expect(okRun.created.pod).toBe("cold-new")
    const patchIdx = okRun.opsLog.indexOf("PATCH:warm-old-1")
    const delIdx = okRun.opsLog.indexOf("DELETE:warm-old-1")
    const postIdx = okRun.opsLog.indexOf("POST:cold-new")
    expect(patchIdx).toBeGreaterThan(-1)
    expect(delIdx).toBeGreaterThan(patchIdx)
    expect(postIdx).toBeGreaterThan(delIdx)
    expect(okRun.objects.has("pods/sbx/warm-old-1")).toBe(false)
    expect(okRun.objects.has("pods/sbx/warm-old-2")).toBe(true)

    // 2. Concurrent claim race (422 on test role==standby): MUST NOT delete claimed live standby pod.
    const conflictRun = await runEvictionScenario({ conflictPatch422: true })
    expect(conflictRun.created.pod).toBe("cold-new")
    expect(conflictRun.opsLog).toContain("PATCH:warm-old-1")
    expect(conflictRun.opsLog).not.toContain("DELETE:warm-old-1")
    expect(conflictRun.objects.get("pods/sbx/warm-old-1")?.metadata?.labels?.["sbxctl.dev/role"]).toBe("sandbox")
    expect(conflictRun.reg.snapshotState(conflictRun.clusterKey)?.standbyLeases).toEqual([])
  })
})
