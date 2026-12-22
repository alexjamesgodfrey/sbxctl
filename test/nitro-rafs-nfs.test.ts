import { afterEach, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { join } from "node:path"
import { spawn, spawnSync } from "node:child_process"
import { Effect, Layer } from "effect"
import { makeEngine } from "../src/core/engine.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type ProviderDefinition } from "../src/core/provider.ts"
import { ABOUT } from "../src/core/settings.ts"
import { Store } from "../src/core/state.ts"
import { layered, profileInput } from "../src/core/toml.ts"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { buildClaimPayload } from "../src/providers/nitro/claim.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { nitroWith, resolveNitroOptions, SBX_NFS_IMAGE_STEP, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { NitroSchedulerRegistry } from "../src/providers/nitro/scheduler.ts"
import { buildRestoreParts, buildSnapshotSessionPayload } from "../src/providers/nitro/shared-proxies.ts"
import type { SnapshotManifest } from "../src/providers/nitro/types.ts"
import { fakeNitro } from "./fake-nitro.ts"
import { fakeProvider } from "./fake-provider.ts"
import {
  COMP,
  createNfsRpcClient,
  createTestScope,
  DAEMON_BIN,
  EXT,
  freePort,
  GUEST_DIR,
  hasCurl,
  hasJq,
  hasPython,
  isPidAlive,
  LAUNCH_SH,
  listenHttp,
  makeArchive,
  NFS_BIN,
  rawHttp,
  registerSnapshotSession,
  runCmd,
  runLaunchLib,
  runPyModule,
  signCache,
  stageGuestRuntime,
  startRangeFakeS3,
  startRustBlobCache,
  startSnapshotDaemon,
  waitUntil,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(() => scope.dispose())

const detBytes = (size: number, mult = 2654435761, add = 0): Buffer => {
  const b = Buffer.alloc(size)
  for (let i = 0; i < size; i += 4) b.writeUInt32LE((i * mult + add) >>> 0, i)
  return b
}

const startTestNfsDaemon = (work: string, layersJson = "{}\n") => {
  if (!NFS_BIN) throw new Error("sbx-nfs binary unavailable")
  const [ctrlSock, cfgFile, portFile, pidFile] = ["sbx-nfs.sock", "sbx-lazy-layers.json", "sbx-nfs.port", "sbx-nfs.pid"].map((s) => join(work, s)) as [string, string, string, string]
  writeFileSync(cfgFile, layersJson)
  const r = spawnSync(NFS_BIN, ["daemon", "--control-sock", ctrlSock, "--config-file", cfgFile, "--port-file", portFile, "--pid-file", pidFile, "--no-mount", "--daemon"], { encoding: "utf8" })
  expect(r.status, r.stderr).toBe(0)
  const pid = Number(readFileSync(pidFile, "utf8").trim())
  scope.trackPid(pid)
  return { ctrlSock, cfgFile, portFile, pidFile, pid }
}

async function verifyRafsRead(work: string, ctrlSock: string, blobBytes: Buffer, blobName: string, dirParts: string[], fileName: string, expected: string, keepExisting: boolean) {
  const s3 = await startRangeFakeS3(scope, "bkt-rafs")
  s3.objects.set(blobName, blobBytes)
  const mRes = await rawHttp({
    socketPath: ctrlSock, method: "POST", path: "/mount-stack", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ keep_existing: keepExisting, layers: [{ part: "base", mount: join(work, "mp"), url: `${s3.url}/${blobName}` }] }),
  })
  expect(mRes.status).toBe(200)
  const nfsPort = Number((JSON.parse(mRes.body.toString()) as Record<string, unknown>).nfsPort)
  const rpc = await createNfsRpcClient(scope, nfsPort)
  let fh = await rpc.mount("/base")
  for (const d of dirParts) fh = await rpc.lookup(fh, d)
  const rd = await rpc.read(await rpc.lookup(fh, fileName), 0n, Math.max(64, expected.length + 16))
  expect(rd.data.toString()).toBe(expected)
  rpc.close()
  return { mRes, rd }
}

describe("Rust blob-cache sparse block-cached range proxy", () => {
  if (!DAEMON_BIN) return

  test("serves 1-RTT cold suffix Range GETs, hits NVMe warm ranges, coalesces 32 concurrent misses, reuses origin TCP conn & recovers on close, pulls sparse from peer, and promotes on full coverage", async () => {
    const work = scope.mkTmpDir("sbx-sparse-bc-")
    const s3 = await startRangeFakeS3(scope, "sbx-bucket")
    const blob = detBytes(1536 * 1024)
    const key = "snapshots/sparse-test.rafs"
    s3.objects.set(key, blob)

    const [dirA, dirB] = [join(work, "nodeA"), join(work, "nodeB")]
    mkdirSync(dirA, { recursive: true }); mkdirSync(dirB, { recursive: true })
    const secret = "test-shared-secret"
    const bcA = await startRustBlobCache(scope, dirA, { cache_dir: dirA, hmac_key: secret, max_bytes: 32 * 1024 * 1024, sparse_window_bytes: 256 * 1024, sparse_coalesce_bytes: 2 * 1024 * 1024 }, "nodeA")
    const bcB = await startRustBlobCache(scope, dirB, { cache_dir: dirB, hmac_key: secret, max_bytes: 32 * 1024 * 1024, peer_port: bcA.port, sparse_window_bytes: 256 * 1024, sparse_coalesce_bytes: 2 * 1024 * 1024 }, "nodeB")

    const originUrl = `${s3.url}/sbx-bucket/${key}`
    const ptUrlA = bcA.pullThroughUrl(key, originUrl)

    // 1. Cold suffix Range GET on Node A -> 1 RTT to S3, fullGets == 0, HEAD still 404
    const suffixResp = await rawHttp({ port: bcA.port, path: new URL(ptUrlA).pathname + new URL(ptUrlA).search, headers: { Range: "bytes=-65536" } })
    expect(suffixResp.status).toBe(206)
    expect(suffixResp.headers["x-sbx-sparse"]).toBe("1")
    expect(suffixResp.headers["x-sbx-cache-pull"]).toBe("1")
    expect(suffixResp.headers["x-sbx-cache-hit"]).toBe("0")
    expect(Buffer.compare(suffixResp.body, blob.subarray(blob.length - 65536))).toBe(0)
    expect(s3.fullGets).toBe(0)
    expect(s3.rangeGets).toBe(1)
    expect(s3.acceptedConns).toBe(1)
    expect((await bcA.head(key)).status).toBe(404)

    // 2. Warm NVMe hit on overlapping tail -> 0 extra S3 calls
    const warmTail = await rawHttp({ port: bcA.port, path: new URL(bcA.url("GET", key)).pathname + new URL(bcA.url("GET", key)).search, headers: { Range: `bytes=${blob.length - 32768}-${blob.length - 1}` } })
    expect(warmTail.status).toBe(206)
    expect(warmTail.headers["x-sbx-cache-hit"]).toBe("1")
    expect(warmTail.headers["x-sbx-cache-pull"]).toBe("0")
    expect(Buffer.compare(warmTail.body, blob.subarray(blob.length - 32768))).toBe(0)
    expect(s3.rangeGets).toBe(1)

    // 3. 32x concurrent misses on cold window 0 coalesce into 1 upstream Range GET over reused connection
    const s3BeforeBurst = s3.rangeGets
    const ptPathQ = new URL(ptUrlA).pathname + new URL(ptUrlA).search
    const burst = await Promise.all(Array.from({ length: 32 }, (_, i) => rawHttp({ port: bcA.port, path: ptPathQ, headers: { Range: `bytes=${i * 4096}-${i * 4096 + 4095}` } })))
    burst.forEach((r, i) => {
      expect(r.status).toBe(206)
      expect(Buffer.compare(r.body, blob.subarray(i * 4096, i * 4096 + 4096))).toBe(0)
    })
    expect(s3.rangeGets - s3BeforeBurst).toBe(1)
    expect(s3.acceptedConns).toBe(1)

    // Destroy idle origin TCP socket and verify clean reconnect on next cold window
    s3.closeIdleSockets()
    await Bun.sleep(40)
    const win1 = await rawHttp({ port: bcA.port, path: ptPathQ, headers: { Range: `bytes=${256 * 1024}-${512 * 1024 - 1}` } })
    expect(win1.status).toBe(206)
    expect(Buffer.compare(win1.body, blob.subarray(256 * 1024, 512 * 1024))).toBe(0)
    expect(s3.acceptedConns).toBe(2)

    // 4. Intra-AZ peer sparse hit on Node B -> 0 S3 calls
    const peerUrlB = bcB.pullThroughUrl(key, originUrl, 600, bcA.url("GET", key))
    const s3BeforePeer = s3.rangeGets
    const peerResp = await rawHttp({ port: bcB.port, path: new URL(peerUrlB).pathname + new URL(peerUrlB).search, headers: { Range: "bytes=0-131071" } })
    expect(peerResp.status).toBe(206)
    expect(peerResp.headers["x-sbx-cache-pull"]).toBe("1")
    expect(Buffer.compare(peerResp.body, blob.subarray(0, 131072))).toBe(0)
    expect(s3.rangeGets).toBe(s3BeforePeer)

    // 5. Fill remaining windows on Node A -> promotes sparse entry to dense (HEAD 200)
    for (let w = 512 * 1024; w < blob.length; w += 256 * 1024) {
      const end = Math.min(blob.length - 1, w + 256 * 1024 - 1)
      const r = await rawHttp({ port: bcA.port, path: ptPathQ, headers: { Range: `bytes=${w}-${end}` } })
      expect(r.status).toBe(206)
      expect(Buffer.compare(r.body, blob.subarray(w, end + 1))).toBe(0)
    }
    const headComplete = await bcA.head(key)
    expect(headComplete.status).toBe(200)
    expect(Number(headComplete.headers.get("content-length"))).toBe(blob.length)

    // 6. Stats telemetry (including origin conn reuse & idle close)
    const [statsB, statsA] = [await bcB.stats(), await bcA.stats()]
    expect(statsB.sparseCount).toBeGreaterThanOrEqual(1)
    expect(statsB.sparsePeerHits).toBeGreaterThanOrEqual(1)
    expect(statsB.sparseOriginHits).toBe(0)
    expect(statsA.sparseOriginHits).toBeGreaterThanOrEqual(1)
    expect(statsA.sparseWindowHits).toBeGreaterThanOrEqual(1)
    expect(statsA.originConnReuses).toBeGreaterThanOrEqual(2)
    expect(statsA.originConnIdle).toBeGreaterThanOrEqual(1)
  })

  test("sparse+PUT commit race, ETag/If-Match/412 retry, and invalid Range non-poisoning", async () => {
    const work = scope.mkTmpDir("sbx-bc-reg-")
    const cacheKey = "bc-reg-hmac"
    const [v1Data, v2Data] = [Buffer.alloc(1024 * 1024, 0x41), Buffer.alloc(1024 * 1024, 0x42)]
    let [curTag, flip] = ['"etag-v1"', false]
    const srv = scope.trackServer(
      createServer((req, res) => {
        if (flip && curTag === '"etag-v1"' && req.headers.range?.includes("262144-")) curTag = '"etag-v2"'
        if (req.headers["if-match"] && req.headers["if-match"] !== curTag) return void res.writeHead(412).end("Precondition Failed")
        const buf = curTag === '"etag-v1"' ? v1Data : v2Data
        const m = /^bytes=(\d+)-(\d+)$/.exec(String(req.headers.range || ""))
        if (m) {
          const [s, e] = [Number(m[1]), Number(m[2])]
          if (s >= buf.length || e >= buf.length || e < s) return void res.writeHead(416, { "Content-Range": `bytes */${buf.length}` }).end()
          const slice = buf.subarray(s, e + 1)
          return void res.writeHead(206, { ETag: curTag, "Content-Range": `bytes ${s}-${e}/${buf.length}`, "Content-Length": String(slice.length) }).end(slice)
        }
        res.writeHead(200, { ETag: curTag, "Content-Length": String(buf.length) }).end(buf)
      }),
    )
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
    const originPort = (srv.address() as { port: number }).port
    const bc = await startRustBlobCache(scope, work, { cache_dir: join(work, "cache"), hmac_key: cacheKey, max_bytes: 64 * 1024 * 1024, sparse_window_bytes: 256 * 1024, sparse_coalesce_bytes: 256 * 1024 }, "bc-reg")
    const ptUrl = bc.pullThroughUrl("snapshots/race.rafs", `http://127.0.0.1:${originPort}/snapshots/race.rafs`)

    expect((await fetch(ptUrl, { headers: { Range: "bytes=-0" } })).status).toBe(416)
    expect((await fetch(ptUrl, { headers: { Range: "bytes=99999999-100000100" } })).status).toBe(416)
    expect([200, 400]).toContain((await fetch(bc.pullThroughUrl("snapshots/bad-syntax.rafs", `http://127.0.0.1:${originPort}/snapshots/bad-syntax.rafs`), { headers: { Range: "bytes=not-a-number" } })).status)

    const r1 = await fetch(ptUrl, { headers: { Range: "bytes=0-1023" } })
    expect(r1.status).toBe(206); expect(r1.headers.get("etag")).toBe('"etag-v1"')
    expect(Buffer.from(await r1.arrayBuffer()).equals(v1Data.subarray(0, 1024))).toBe(true)
    expect((await fetch(ptUrl, { method: "HEAD" })).status).toBe(404)

    flip = true
    const r2 = await fetch(ptUrl, { headers: { Range: "bytes=262144-263167" } })
    expect(r2.status).toBe(206); expect(r2.headers.get("etag")).toBe('"etag-v2"')
    expect(Buffer.from(await r2.arrayBuffer()).equals(v2Data.subarray(262144, 263168))).toBe(true)

    for (const off of [0, 524288, 786432]) expect((await fetch(ptUrl, { headers: { Range: `bytes=${off}-${off + 63}` } })).status).toBe(206)
    const headPromoted = await bc.head("snapshots/race.rafs")
    expect(headPromoted.status).toBe(200); expect(headPromoted.headers.get("etag")).toBe('"etag-v2"')

    const raceKey = "snapshots/commit-race.bin"
    const racePayload = Buffer.alloc(512 * 1024, 0x5a)
    const [gResList, putRes] = await Promise.all([
      Promise.all(Array.from({ length: 6 }, (_, i) => fetch(bc.pullThroughUrl(raceKey, `http://127.0.0.1:${originPort}/${raceKey}`), { headers: { Range: `bytes=${i * 1024}-${i * 1024 + 511}` } }).then((r) => r.status))),
      bc.put(raceKey, racePayload, "pending_s3"),
    ])
    expect(putRes.status).toBe(200)
    expect(gResList.every((s) => s === 206 || s === 200)).toBe(true)
    const fullAfter = await fetch(bc.url("GET", raceKey))
    expect(fullAfter.status).toBe(200)
    expect(Buffer.from(await fullAfter.arrayBuffer()).equals(racePayload)).toBe(true)
  })
})

describe("Control-plane, config, imageSteps, agent.py, and snapshot-daemon wiring for .rafs", () => {
  test("settings, resolveNitroOptions, and TOML profileInput validate nitro.snapshot_format", () => {
    expect(ABOUT["nitro.snapshot_format"]).toBeTruthy()
    expect(resolveNitroOptions({ region: "us-west-2" }).snapshotFormat).toBe("auto")
    expect(resolveNitroOptions({ region: "us-west-2", snapshotFormat: "rafs" }).snapshotFormat).toBe("rafs")
    expect(resolveNitroOptions({ region: "us-west-2", snapshotFormat: "tar" }).snapshotFormat).toBe("tar")
    expect(() => resolveNitroOptions({ region: "us-west-2", snapshotFormat: "invalid" as any })).toThrow()
    expect(profileInput("work", layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "rafs" }, ssh: { enabled: true } } } }, "work")).provider?.name).toBe("nitro")
    expect(() => profileInput("work", layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "bogus" }, ssh: { enabled: true } } } }, "work"))).toThrow()
  })

  test("SBX_NFS_IMAGE_STEP attaches via Nitro provider imageSteps()", async () => {
    expect(SBX_NFS_IMAGE_STEP.id).toBe("sbx-nfs")
    expect(SBX_NFS_IMAGE_STEP.order).toBe(86)
    const cmds = SBX_NFS_IMAGE_STEP.commands.join("\n")
    expect(cmds).toContain("/usr/local/bin/sbx-nfs")
    expect(cmds).toContain("cargo build --manifest-path")
    for (const line of SBX_NFS_IMAGE_STEP.commands) expect(line.length).toBeLessThan(65535)

    const work = scope.mkTmpDir("sbx-imagesteps-plan-")
    const settings: CoreSettings = { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "Test", email: "t@e.com" }, welcome: { enabled: true, prompt: "hi" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} }
    const planWith = async (def: ProviderDefinition, layer: Layer.Layer<SandboxProvider, SbxError>, dbName: string) => {
      const store = new Store(join(work, dbName))
      scope.add(() => store.close())
      return Effect.runPromise(Effect.scoped(Effect.gen(function* () { return yield* (yield* makeEngine({ name: "work", base: "work", dir: work, provider: def, plugins: [{ kind: "tool", id: "dummy", sandbox: () => ({}) } as SandboxPlugin], settings, shared: false, source: "" }, store)).plan("box") }).pipe(Effect.provide(layer))))
    }
    const nitroDef = nitroWith({ region: "us-west-2", cluster: "sbx", snapshotBucket: "sbx-bkt" }, { transport: fakeNitro().transport })
    expect((await planWith(nitroDef, nitroDef.layer, "nitro.db")).image.steps.find((s) => s.id === "sbx-nfs")?.commands.join("\n")).toContain("/usr/local/bin/sbx-nfs")
    const otherDef = fakeProvider()
    expect((await planWith(otherDef.definition, otherDef.layer, "other.db")).image.steps.find((s) => s.id === "sbx-nfs")).toBeUndefined()
  })

  test("restore helpers, buildClaimPayload, cluster.buildDirectRestoreJson, and deleteS3Snapshot handle .rafs", async () => {
    const manifest: SnapshotManifest = { version: 2, kind: "base", id: "base-img-1", image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:test", arch: "arm64", compression: "zstd", format: "rafs", tocSizeBytes: 12345, unpackedBytes: 999888777, dataKey: "snapshots/base-img-1.rafs", sizeBytes: 98765432, createdAt: "2026-01-01T00:00:00Z" }
    const parts = buildRestoreParts(manifest)
    expect(parts.restoreBase?.format).toBe("rafs")
    expect(parts.restoreBase?.tocSizeBytes).toBe(12345)
    expect(JSON.parse(parts.restoreJson).base).toEqual({ compression: "zstd", unpackedBytes: 999888777, format: "rafs", tocSizeBytes: 12345 })

    const snapPayload = buildSnapshotSessionPayload({ sessionId: "p-b1", podName: "p", podUid: "u", podIp: "10.0.0.5", boot: "b1", sandboxName: "sb", image: manifest.image, arch: "arm64", bucket: "bkt", region: "us-west-2", token: "tok", exitId: "exit-1", lifetimeSeconds: 3600, restore: manifest })
    expect((snapPayload.restoreBase as Record<string, unknown>).format).toBe("rafs")
    expect((snapPayload.restoreBase as Record<string, unknown>).tocSizeBytes).toBe(12345)

    const baseClaim = { diskMode: "ephemeral", diskGib: 30, hosts: [], egressCaCrt: "", egressCaHash: "", snapshotUrl: "http://10.0.0.2:8080", exitId: "e1", restoreCompression: "zstd", restoreJson: "", restoreMetaJson: "{}", timeoutSeconds: 3600, token: "t", directRestoreJson: "", env: {}, command: ["true"] }
    expect(buildClaimPayload({ ...baseClaim, snapshotFormat: "rafs" }).snapshotFormat).toBe("rafs")
    expect(buildClaimPayload({ ...baseClaim, snapshotFormat: "auto" }).snapshotFormat).toBeUndefined()

    const fake = fakeNitro()
    const cfg = resolveNitroOptions({ region: "us-west-2", snapshotBucket: "sbx-del-bkt" })
    const bkt = new Map<string, string>([["snapshots/orphan-rafs.rafs", "RAFS_DUMMY"]])
    fake.s3Buckets.set("sbx-del-bkt", bkt)
    const awsSvc = createAwsServices(cfg, fake.transport)
    await awsSvc.deleteS3Snapshot("sbx-del-bkt", "orphan-rafs")
    expect(bkt.has("snapshots/orphan-rafs.rafs")).toBe(false)

    setInProcessNitroScheduler(new NitroSchedulerRegistry())
    const cluster = createCluster(cfg, awsSvc, createImageBuilder(cfg, awsSvc, fake.transport), fake.transport)
    try {
      const dr = JSON.parse(await cluster.buildDirectRestoreJson("sbx-bkt", manifest, { url: "http://10.0.0.9:8081", key: "cache-sec" }, [
        { name: "repo-ovl", phase: "sync", targetDir: "/work/repo", dataKey: "overlays/repo-1.rafs", compression: "zstd", sizeBytes: 55555, unpackedBytes: 123456, format: "rafs", tocSizeBytes: 2048, fallbackDataKey: "overlays/repo-1.tar.zst", fallbackCompression: "zstd" },
      ])) as Record<string, any>
      expect(dr.base.format).toBe("rafs"); expect(dr.base.tocSizeBytes).toBe(12345); expect(dr.base.unpackedBytes).toBe(999888777)
      expect(dr.layers[1].format).toBe("rafs"); expect(dr.layers[1].fallbackCacheUrl).toContain("/blobs/overlays/repo-1.tar.zst")
      const ttlRem = Number(/[?&]exp=(\d+)/.exec(dr.base.cacheUrl)![1]) - Math.floor(Date.now() / 1000)
      expect(ttlRem).toBeGreaterThan(600); expect(ttlRem).toBeLessThanOrEqual(910)
    } finally {
      cluster.dispose()
      setInProcessNitroScheduler(null)
    }
  })

  if (hasPython) {
    test("agent.py strips .rafs base IDs, validates snapshotFormat, and synthesizes format=rafs metadata on rollback", async () => {
      const r = await runPyModule(
        `import agent, json, os, tempfile
assert agent._extract_base_id_from_direct({"base": {"cacheUrl": "http://10.0.0.1:8081/blobs/snapshots/base-abc-1.rafs?exp=99"}}, "") == "base-abc-1"
assert agent._extract_base_id_from_direct({"base": {"s3Url": "https://bkt.s3.amazonaws.com/snapshots/base-xyz.tar.zst"}}, "") == "base-xyz"
with tempfile.TemporaryDirectory() as d:
    s1 = os.path.join(d, "s1"); agent.stage_rollback_payload({"command": ["true"], "snapshotFormat": ""}, s1)
    assert open(os.path.join(s1, "snapshot-format")).read() == "auto"
    s1b = os.path.join(d, "s1b")
    agent.stage_rollback_payload({"command": ["true"], "snapshotFormat": "rafs", "directRestoreJson": {"layers": [{"name": "base", "phase": "sync", "targetDir": "base", "compression": "zstd", "sizeBytes": 4096, "unpackedBytes": 8192, "format": "rafs", "tocSizeBytes": 512, "cacheUrl": "http://10.0.0.1:8081/blobs/snapshots/b-1.rafs?exp=99"}]}}, s1b)
    rj = json.loads(open(os.path.join(s1b, "restore.json")).read())
    assert open(os.path.join(s1b, "snapshot-format")).read() == "rafs" and rj["base"]["format"] == "rafs" and rj["base"]["tocSizeBytes"] == 512 and rj["base"]["unpackedBytes"] == 8192
    try: agent.stage_rollback_payload({"command": ["true"], "snapshotFormat": "bogus"}, os.path.join(d, "s2")); raise AssertionError("expected ValueError")
    except ValueError: pass`,
      )
      expect(r.status, r.stderr).toBe(0)
    })
  }

  if (DAEMON_BIN && NFS_BIN) {
    test("sbx-node-daemon snapshot-proxy supports format=rafs local-write-through, tocSizeBytes, async writeback, /presign/restore, and rejects eager rafs in sbx-nfs", async () => {
      const work = scope.mkTmpDir("sbx-daemon-rafs-")
      const s3 = await startRangeFakeS3(scope, "sbx-sd-bkt")
      const bc = await startRustBlobCache(scope, work, { cache_dir: join(work, "bc"), hmac_key: "daemon-cache-sec", max_bytes: 16 * 1024 * 1024 }, "bc")
      const sd = await startSnapshotDaemon(scope, work, { hmac_key: "daemon-admin-sec", s3_endpoint: s3.url, cache_url: bc.base, cache_key: "daemon-cache-sec", async_s3_writeback: true }, "sd")

      const tok = "a".repeat(64)
      await registerSnapshotSession(sd.adminPort, "daemon-admin-sec", { sessionId: "pod1-b1", podName: "pod1", podUid: "uid1", podIp: "127.0.0.1", boot: "b1", sandbox: "sb1", image: "img:1", arch: "amd64", bucket: "sbx-sd-bkt", region: "us-west-2", token: tok, exitId: "pod1-b1-exit", ttlSeconds: 300 })

      expect((await rawHttp({ port: sd.port, method: "POST", path: "/presign/upload/local?id=pod1-b1-bad&compression=zstd&part=docker&format=rafs", headers: { "X-Sbx-Snapshot-Token": tok } })).status).toBe(400)
      const presignLoc = await rawHttp({ port: sd.port, method: "POST", path: "/presign/upload/local?id=pod1-b1-lazy-1&compression=zstd&part=upper&format=rafs", headers: { "X-Sbx-Snapshot-Token": tok } })
      expect(presignLoc.status).toBe(200)
      const locInfo = JSON.parse(presignLoc.body.toString()) as { key: string; contentType: string; cachePutUrl: string }
      expect(locInfo.key).toBe("snapshots/pod1-b1-lazy-1.rafs")
      expect(locInfo.contentType).toBe("application/octet-stream")

      const sampleImg = Buffer.from("RAFS_V6\0dummy-payload-bytes-for-test")
      const putU = new URL(locInfo.cachePutUrl)
      expect((await rawHttp({ port: Number(putU.port), method: "PUT", path: `${putU.pathname}${putU.search}`, headers: { "Content-Type": "application/octet-stream" }, body: sampleImg })).status).toBe(200)
      expect((await rawHttp({ port: sd.port, method: "POST", path: "/presign/upload/finish?id=pod1-b1-lazy-1&part=upper", headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" }, body: JSON.stringify({ sizeBytes: sampleImg.length, tocSizeBytes: 512, localFlushed: true }) })).status).toBe(200)
      const commitObj = JSON.parse((await rawHttp({ port: sd.port, method: "POST", path: "/commit?id=pod1-b1-lazy-1&kind=base", headers: { "X-Sbx-Snapshot-Token": tok } })).body.toString()) as Record<string, unknown>
      expect(commitObj.format).toBe("rafs"); expect(commitObj.tocSizeBytes).toBe(512)

      await waitUntil(() => s3.objects.has("snapshots/pod1-b1-lazy-1.rafs"), 5000, 25)
      expect(s3.objects.get("snapshots/pod1-b1-lazy-1.rafs")?.toString()).toBe(sampleImg.toString())
      const manifest = JSON.parse(s3.objects.get("snapshots/pod1-b1-lazy-1.json")!.toString()) as Record<string, unknown>
      expect(manifest.format).toBe("rafs"); expect(manifest.tocSizeBytes).toBe(512); expect(manifest.dataKey).toBe("snapshots/pod1-b1-lazy-1.rafs")

      const tok2 = "b".repeat(64)
      const refSpec = { id: "pod1-b1-lazy-1", dataKey: "snapshots/pod1-b1-lazy-1.rafs", compression: "zstd", sizeBytes: sampleImg.length, format: "rafs", tocSizeBytes: 512 }
      await registerSnapshotSession(sd.adminPort, "daemon-admin-sec", { sessionId: "pod2-b1", podName: "pod2", podUid: "uid2", podIp: "127.0.0.1", boot: "b1", sandbox: "sb1", image: "img:1", arch: "amd64", bucket: "sbx-sd-bkt", region: "us-west-2", token: tok2, exitId: "pod2-b1-exit", ttlSeconds: 300, restoreBase: refSpec, restoreLayers: { repo: { ...refSpec, id: "repo-ovl" } } })
      for (const [p, expectedPart] of [["/presign/restore?part=base", "base"], ["/presign/restore?part=layer&name=repo", "layer:repo"]] as const) {
        const res = await rawHttp({ port: sd.port, method: "GET", path: p, headers: { "X-Sbx-Snapshot-Token": tok2 } })
        expect(res.status).toBe(200)
        const obj = JSON.parse(res.body.toString()) as Record<string, unknown>
        expect(obj.part).toBe(expectedPart); expect(obj.format).toBe("rafs"); expect(obj.tocSizeBytes).toBe(512); expect(String(obj.pullThroughUrl)).toContain("origin_exp=")
      }

      const [tokFile, rJson] = [join(work, "tok"), join(work, "restore.json")]
      writeFileSync(tokFile, tok2); writeFileSync(rJson, JSON.stringify({ base: { compression: "zstd", format: "rafs", tocSizeBytes: 512 } }))
      const lr = await runCmd(NFS_BIN!, ["restore", "--url", `http://127.0.0.1:${sd.port}`, "--token-file", tokFile, "--disk", join(work, "sidecar-disk"), "--restore-json", rJson], { timeoutMs: 15_000 })
      expect(lr.status).not.toBe(0); expect(lr.stderr.toLowerCase()).toContain("rafs")
    })
  }
})

describe("Compiled Rust sbx-nfs daemon and launch.sh RAFS upload E2E", () => {
  if (NFS_BIN) {
    const nfsBin = NFS_BIN
    test("sbx-nfs daemon --no-mount serves /health, /mount-stack, /unmount-part, /shutdown, and live TCP MOUNTv3 + NFSv3 READ over HTTP Range", async () => {
      expect(spawnSync(nfsBin, ["--version"], { encoding: "utf8" }).status).toBe(0)
      const work = scope.mkTmpDir("sbx-nfs-e2e-")
      const [srcDir, rafsBlob] = [join(work, "src"), join(work, "base.rafs")]
      mkdirSync(srcDir, { recursive: true })
      writeFileSync(join(srcDir, "hello.txt"), "hello-sbx-nfs-tcp\n", { mode: 0o644 })
      expect(spawnSync(nfsBin, ["pack", "--src", srcDir, "-o", rafsBlob], { encoding: "utf8" }).status).toBe(0)

      const { ctrlSock } = startTestNfsDaemon(work)
      const health = JSON.parse((await rawHttp({ socketPath: ctrlSock, path: "/health" })).body.toString()) as Record<string, unknown>
      expect(health.ok).toBe(true); expect(health.mode).toBe("nfs")

      const { mRes } = await verifyRafsRead(work, ctrlSock, readFileSync(rafsBlob), "base.rafs", [], "hello.txt", "hello-sbx-nfs-tcp\n", true)
      expect((JSON.parse(mRes.body.toString()) as Record<string, unknown>).mode).toBe("nfs")
      expect((await rawHttp({ socketPath: ctrlSock, method: "POST", path: "/unmount-part", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ part: "base" }) })).status).toBe(200)
      expect((await rawHttp({ socketPath: ctrlSock, method: "POST", path: "/shutdown", headers: { "Content-Type": "application/json" }, body: "{}" })).status).toBe(200)
    })

    if (hasPython) {
      test("sbx-nfs snapshot pipes Rust RAFS pack in-process with zero temp files and passes sbx-nfs daemon READ", async () => {
        const work = scope.mkTmpDir("sbx-rust-stream-pipe-")
        const [diskDir, runDir] = [join(work, "disk"), join(work, "run")]
        const [nitroDir, snapDir] = [join(runDir, "sbx-nitro"), join(runDir, "sbx-snapshot")]
        for (const d of [join(diskDir, "upper", "dir"), join(diskDir, "docker"), nitroDir, snapDir]) mkdirSync(d, { recursive: true })
        writeFileSync(join(snapDir, "token"), "tok-stream")
        writeFileSync(join(diskDir, "upper", "dir", "streamed.txt"), "rust-stream-verified\n".repeat(10))

        let streamedBuf = Buffer.alloc(0)
        let commitBody: { tocSizeBytes?: number } = {}
        const mockSrv = await listenHttp(scope, (req, body, res) => {
          const u = new URL(req.url ?? "/", "http://127.0.0.1")
          if (u.pathname === "/health") return void res.writeHead(200).end("ok\n")
          if (u.pathname.startsWith("/presign/")) return void res.writeHead(404, { "Content-Type": "application/json" }).end('{"error":"not found"}')
          if (u.pathname === "/upload") { streamedBuf = Buffer.from(body); return void res.writeHead(200, { "Content-Type": "application/json" }).end('{"ok":true}') }
          if (u.pathname === "/commit") { commitBody = JSON.parse(body.toString("utf8") || "{}"); return void res.writeHead(200, { "Content-Type": "application/json" }).end('{"ok":true}') }
          res.writeHead(404).end()
        })
        writeFileSync(join(nitroDir, "disk-mode"), "ephemeral")
        writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${mockSrv.port}`)
        writeFileSync(join(nitroDir, "snapshot-format"), "rafs")

        const res = await runCmd(
          NFS_BIN!,
          ["snapshot", "--id", "s-rust", "--disk", diskDir, "--run-dir", runDir, "--nitro-dir", nitroDir, "--snapshot-dir", snapDir],
          { env: { ...(process.env as Record<string, string>), SBX_LAZY_DIRECT_UPLOAD: "0" }, timeoutMs: 15_000 },
        )
        expect(res.status, res.stderr).toBe(0)
        expect(res.stderr).toContain("sbx-timing: phase=rafs_pack mode=rust")
        expect(readdirSync(diskDir).filter((n) => n.startsWith(".sbx-pack-"))).toEqual([])
        expect((commitBody.tocSizeBytes ?? 0) > 0).toBe(true)

        const { ctrlSock } = startTestNfsDaemon(work)
        await verifyRafsRead(work, ctrlSock, streamedBuf, "s.rafs", ["dir"], "streamed.txt", "rust-stream-verified\n".repeat(10), false)
      })
    }

    if (DAEMON_BIN) {
      test("sbx-nfs snapshot uses direct Rust RAFS upload on happy path and falls back to --sync-s3 on exit 75", async () => {
        const work = scope.mkTmpDir("sbx-direct-launch-")
        const s3 = await startRangeFakeS3(scope, "sbx-direct-bkt")
        const [cacheKey, adminKey, tok] = ["direct-cache-sec", "direct-admin-sec", "b".repeat(64)]
        const regSession = { sessionId: "pod1-b1", podName: "pod1", podUid: "uid-direct-1", podIp: "127.0.0.1", boot: "b1", sandbox: "sb-direct", image: "img:1", arch: "amd64", bucket: "sbx-direct-bkt", region: "us-west-2", token: tok, exitId: "pod1-b1-exit", ttlSeconds: 300 }

        const [diskDir, runDir] = [join(work, "disk"), join(work, "run")]
        const [nitroDir, snapDir] = [join(runDir, "sbx-nitro"), join(runDir, "sbx-snapshot")]
        for (const d of [join(diskDir, "upper", "etc/ssl/certs"), join(diskDir, "upper", "work"), join(diskDir, "docker"), nitroDir, snapDir]) mkdirSync(d, { recursive: true })
        writeFileSync(join(diskDir, "upper", "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
        writeFileSync(join(diskDir, "upper", "etc/ssl/certs/ca-certificates.crt"), detBytes(200 * 1024, 1103515245))
        writeFileSync(join(diskDir, "upper", "work/data.bin"), detBytes(100 * 1024, 1664525, 1013904223))
        writeFileSync(join(nitroDir, "disk-mode"), "ephemeral")
        writeFileSync(join(nitroDir, "snapshot-format"), "rafs")
        writeFileSync(join(snapDir, "token"), `${tok}\n`)

        const bc = await startRustBlobCache(scope, work, { cache_dir: join(work, "bc1"), hmac_key: cacheKey, max_bytes: 16 * 1024 * 1024 }, "bc1")
        const sd1 = await startSnapshotDaemon(scope, work, { hmac_key: adminKey, s3_endpoint: s3.url, cache_url: bc.base, cache_key: cacheKey, async_s3_writeback: true }, "sd1")
        await registerSnapshotSession(sd1.adminPort, adminKey, regSession)

        writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${sd1.port}`)
        const r1 = await runCmd(NFS_BIN!, ["snapshot", "--id", "pod1-b1-direct-1", "--disk", diskDir, "--run-dir", runDir, "--nitro-dir", nitroDir, "--snapshot-dir", snapDir])
        expect(r1.status, r1.stderr).toBe(0); expect(r1.stderr).toContain("sbx-timing: phase=rafs_pack mode=rust_direct")
        await waitUntil(() => s3.objects.has("snapshots/pod1-b1-direct-1.rafs"), 5000, 25)
        const man1 = JSON.parse(s3.objects.get("snapshots/pod1-b1-direct-1.json")!.toString("utf8")) as { format?: string; sizeBytes?: number }
        expect(man1.format).toBe("rafs")
        const head1 = await bc.head("snapshots/pod1-b1-direct-1.rafs")
        expect(head1.status).toBe(200); expect(Number(head1.headers.get("content-length"))).toBe(man1.sizeBytes!)

        const bcSmall = await startRustBlobCache(scope, work, { cache_dir: join(work, "bc_small"), hmac_key: cacheKey, max_bytes: 16 * 1024 }, "bc_small")
        const sd2 = await startSnapshotDaemon(scope, work, { hmac_key: adminKey, s3_endpoint: s3.url, cache_url: bcSmall.base, cache_key: cacheKey, async_s3_writeback: true }, "sd2")
        await registerSnapshotSession(sd2.adminPort, adminKey, regSession)
        writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${sd2.port}`)
        const r2 = await runCmd(NFS_BIN!, ["snapshot", "--id", "pod1-b1-direct-75", "--disk", diskDir, "--run-dir", runDir, "--nitro-dir", nitroDir, "--snapshot-dir", snapDir])
        expect(r2.status, r2.stderr).toBe(0); expect(r2.stderr).toContain("rejected large rafs object (code=75); retrying sync S3")
        const man2 = JSON.parse(s3.objects.get("snapshots/pod1-b1-direct-75.json")!.toString("utf8")) as { sizeBytes?: number }
        expect(s3.objects.get("snapshots/pod1-b1-direct-75.rafs")?.length).toBe(man2.sizeBytes!)
      })

      test("sbx-nfs snapshot RAFS virtual rebase passes --base-dir, skips merge (merge_ms=0), and preserves whiteouts/opaque dirs", async () => {
        const work = scope.mkTmpDir("sbx-rafs-vrebase-")
        const s3 = await startRangeFakeS3(scope, "sbx-vr-bkt")
        const [cacheKey, adminKey, tok] = ["vr-cache-sec", "vr-admin-sec", "c".repeat(64)]
        const bc = await startRustBlobCache(scope, work, { cache_dir: join(work, "bc"), hmac_key: cacheKey, max_bytes: 16 * 1024 * 1024 }, "bc")
        const sd = await startSnapshotDaemon(scope, work, { hmac_key: adminKey, s3_endpoint: s3.url, cache_url: bc.base, cache_key: cacheKey, async_s3_writeback: true }, "sd")
        await registerSnapshotSession(sd.adminPort, adminKey, { sessionId: "pod1-b1", podName: "pod1", podUid: "uid-vr-1", podIp: "127.0.0.1", boot: "b1", sandbox: "sb-vr", image: "img:1", arch: "amd64", bucket: "sbx-vr-bkt", region: "us-west-2", token: tok, exitId: "pod1-b1-exit", ttlSeconds: 300 })

        const [disk, root, run] = [join(work, "disk"), join(work, "root"), join(work, "run")]
        const [nitro, snapDir] = [join(run, "sbx-nitro"), join(run, "sbx-snapshot")]
        for (const d of [join(disk, "base", "upper", "etc"), join(disk, "upper", "etc"), join(disk, "docker"), root, nitro, snapDir]) mkdirSync(d, { recursive: true })
        writeFileSync(join(disk, "base", "upper", "etc", "base.txt"), "base-keep")
        writeFileSync(join(disk, "base", "upper", "etc", "over.txt"), "old")
        writeFileSync(join(disk, "upper", "etc", "over.txt"), "new-longer")
        writeFileSync(join(run, "sbx-root-ready"), "")
        writeFileSync(join(nitro, "disk-mode"), "ephemeral")
        writeFileSync(join(nitro, "snapshot-url"), `http://127.0.0.1:${sd.port}`)
        writeFileSync(join(nitro, "snapshot-format"), "rafs")
        writeFileSync(join(nitro, "restore-meta.json"), JSON.stringify({ has_base: false, has_docker: false }))
        writeFileSync(join(snapDir, "token"), `${tok}\n`)

        const snapId = "pod1-b1-vrebase1"
        const res = await runCmd("bash", [LAUNCH_SH, "--snapshot", snapId], {
          env: { ...(process.env as Record<string, string>), SBX_DISK_DIR: disk, SBX_ROOT_DIR: root, SBX_RUN_DIR: run, SBX_NITRO_DIR: nitro, SBX_RUNTIME_DIR: GUEST_DIR, SBX_SNAPSHOT_DIR: snapDir, SBX_NFS_BIN: NFS_BIN! },
        })
        expect(res.status, res.stderr).toBe(0)
        expect(res.stderr).toContain("kind=base")
        expect(res.stderr).toContain("merge_ms=0")
        await waitUntil(() => s3.objects.has(`snapshots/${snapId}.rafs`), 5000, 25)
        const man = JSON.parse(s3.objects.get(`snapshots/${snapId}.json`)!.toString("utf8")) as { format?: string; unpackedBytes?: number }
        expect(man.format).toBe("rafs")
        expect(man.unpackedBytes).toBe(Buffer.byteLength("base-keep") + Buffer.byteLength("new-longer"))

        const { ctrlSock } = startTestNfsDaemon(work)
        await verifyRafsRead(work, ctrlSock, s3.objects.get(`snapshots/${snapId}.rafs`)!, "vr.rafs", ["etc"], "base.txt", "base-keep", false)
      })
    }
  }

  if (NFS_BIN) {
    test("sbx-nfs pack --live tolerates vanished files/errors and sbx-nfs snapshot rejects legacy .tar.zst upload keys", async () => {
      const work = scope.mkTmpDir("sbx-rafs-sleep-guard-")
      const [diskDir, runDir] = [join(work, "disk"), join(work, "run")]
      const [nitroDir, snapDir] = [join(runDir, "sbx-nitro"), join(runDir, "sbx-snapshot")]
      for (const d of [join(diskDir, "upper"), join(diskDir, "docker"), nitroDir, snapDir]) mkdirSync(d, { recursive: true })
      writeFileSync(join(diskDir, "upper", "keep.txt"), "ok\n")
      writeFileSync(join(snapDir, "token"), "t")
      writeFileSync(join(nitroDir, "disk-mode"), "ephemeral")
      writeFileSync(join(nitroDir, "snapshot-format"), "rafs")

      const packOut = join(work, "live.rafs")
      const okRes = await runCmd(NFS_BIN!, ["pack", "--src", join(diskDir, "upper"), "--live", "-o", packOut], { timeoutMs: 5_000 })
      expect(okRes.status, okRes.stderr).toBe(0)
      expect(okRes.stderr).toContain("sbx-timing: phase=rafs_pack")

      const badRes = await runCmd(NFS_BIN!, ["pack", "--src", join(work, "missing-dir"), "--live", "-o", join(work, "bad.rafs")], { timeoutMs: 5_000 })
      expect(badRes.status).not.toBe(0)
      expect(badRes.stderr).toContain("missing-dir")

      let [cachePutHits, mockPort] = [0, 0]
      const mockProxy = Bun.serve({
        hostname: "127.0.0.1", port: 0,
        fetch: (req) => {
          const p = new URL(req.url).pathname
          if (p === "/health") return new Response("ok\n")
          if (p === "/abort") return Response.json({ aborted: true })
          if (p === "/presign/upload/local") return Response.json({ cachePutUrl: `http://127.0.0.1:${mockPort}/cache-put`, key: "snapshots/s1.tar.zst", contentType: "application/zstd" })
          if (p === "/cache-put") { cachePutHits++; return new Response("ok") }
          return new Response("not found", { status: 404 })
        },
      })
      mockPort = mockProxy.port ?? 0; scope.add(() => mockProxy.stop(true))
      writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${mockProxy.port}`)

      for (const directFlag of ["1", "0"]) {
        const upRes = await runCmd(NFS_BIN!, ["snapshot", "--id", `s1-${directFlag}`, "--disk", diskDir, "--run-dir", runDir, "--nitro-dir", nitroDir, "--snapshot-dir", snapDir], { env: { ...(process.env as Record<string, string>), SBX_LAZY_DIRECT_UPLOAD: directFlag }, timeoutMs: 5_000 })
        expect(upRes.status).not.toBe(0)
        expect(upRes.stderr).toContain("snapshot-proxy does not support format=rafs")
      }
      expect(cachePutHits).toBe(0)
    })
  }
})

describe("launch.sh lazy lifecycle, disk-fit, and hardening regressions", () => {
  test("_sbx_lazy_backend, sbx-nfs restore RAFS guard, _sbx_is_lazy_mp_live, _sbx_build_lowerdir, and _sbx_http_health_code work cleanly", async () => {
    const work = scope.mkTmpDir("sbx-nfs-launch-")
    const [fakeProcNfs, fakeProcNone, fakeNfs, restoreJson, tokFile] = ["proc_nfs", "proc_none", "sbx-nfs", "restore.json", "tok"].map((s) => join(work, s)) as [string, string, string, string, string]
    writeFileSync(fakeProcNfs, "nodev\toverlay\nnodev\tnfs\n"); writeFileSync(fakeProcNone, "nodev\toverlay\n")
    writeFileSync(fakeNfs, "#!/bin/sh\nexit 0\n", { mode: 0o755 }); writeFileSync(restoreJson, JSON.stringify({ base: { format: "rafs", compression: "zstd" } }))
    writeFileSync(tokFile, "tok")
    const deadPort = await freePort()

    const [diskDir, runDir, ovl1, ovl2, lazyBase] = [join(work, "disk"), join(work, "run"), join(work, "ovl1"), join(work, "ovl2"), join(work, "nr", "base")]
    for (const d of [diskDir, runDir, ovl1, ovl2, lazyBase]) mkdirSync(d, { recursive: true })
    writeFileSync(join(runDir, "sbx-lazy-overlay-mounts"), `${ovl1}\n${ovl2}\n`)
    writeFileSync(join(runDir, "sbx-base-lazy-mount"), `${lazyBase}\n`)

    const res = await runLaunchLib(
      scope,
      `DISK="${diskDir}" RUN_DIR="${runDir}"
echo "B_NFS=$(SBX_PROC_FILESYSTEMS="${fakeProcNfs}" SBX_NFS_BIN="${fakeNfs}" _sbx_lazy_backend)"
echo "B_DIS=$(SBX_PROC_FILESYSTEMS="${fakeProcNfs}" SBX_NFS_BIN="${fakeNfs}" SBX_DISABLE_NFS=1 _sbx_lazy_backend || echo NONE)"
echo "B_FORCE_FUSE=$(SBX_PROC_FILESYSTEMS="${fakeProcNone}" SBX_NFS_BIN="${fakeNfs}" SBX_LAZY_BACKEND=fuse _sbx_lazy_backend || echo NONE)"
SBX_LAZY_ROOT="${work}/nr"; _sbx_is_path_mounted() { [ "$1" = "${lazyBase}" ]; }
_sbx_is_lazy_mp_live "${lazyBase}" && echo "LIVE_OK"; echo "LOWERDIR=$(_sbx_build_lowerdir)"
printf 'CODES=%s|%s\\n' "$(_sbx_http_health_code "http://127.0.0.1:${deadPort}/health" "tok")" "$(_sbx_http_health_code "http://127.0.0.1:${deadPort}/health")"
_sbx_wait_snapshot_health "http://127.0.0.1:${deadPort}" "tok" 2 || echo "WAIT_FAILED:$health_tries"`,
      { rtDir: GUEST_DIR },
    )
    expect(res.status).toBe(0)
    for (const needle of ["B_NFS=nfs", "B_DIS=NONE", "B_FORCE_FUSE=NONE", "LIVE_OK", `LOWERDIR=${ovl2}:${ovl1}:${lazyBase}:/`, "CODES=000|000", "WAIT_FAILED:3"]) {
      expect(res.stdout).toContain(needle)
    }
    if (NFS_BIN) {
      const blocked = await runCmd(NFS_BIN, ["restore", "--disk", diskDir, "--restore-json", restoreJson, "--url", `http://127.0.0.1:${deadPort}`, "--token-file", tokFile], {
        env: { ...(process.env as Record<string, string>), SBX_PROC_FILESYSTEMS: fakeProcNone, SBX_NFS_BIN: NFS_BIN },
        timeoutMs: 5_000,
      })
      expect(blocked.status).not.toBe(0)
    }
  })

  if (hasPython && hasCurl && hasJq && NFS_BIN) {
    test("launch.sh handles NFS unavailable cleanly (uses .tar.zst/.tar.gz fallback URL when present, fails explicitly without fallback)", async () => {
      const work = scope.mkTmpDir("sbx-nonfs-fb-")
      const fbExt = `tar.${EXT}`
      const s3 = await startRangeFakeS3(scope, "sbx-fb-bkt")
      s3.objects.set("snapshots/base-fb.rafs", Buffer.from("RAFS_DUMMY"))
      s3.objects.set(`snapshots/base-fb.${fbExt}`, makeArchive({ "upper/app/hello.txt": "from-tar-fallback\n" }))
      s3.objects.set("overlays/ovl-fb.rafs", Buffer.from("RAFS_DUMMY"))
      s3.objects.set(`overlays/ovl-fb.${fbExt}`, makeArchive({ "repo.txt": "from-ovl-tar-fallback\n" }))
      const rt = join(work, "rt"); stageGuestRuntime(rt)

      const runRestoreCase = async (tag: string, directObj: object) => {
        const [disk, run, snap, nitro] = [join(work, `disk${tag}`), join(work, `run${tag}`), join(work, `snap${tag}`), join(work, `nitro${tag}`)]
        for (const d of [disk, run, snap, nitro]) mkdirSync(d, { recursive: true })
        writeFileSync(join(snap, "token"), "tok"); writeFileSync(join(nitro, "restore.json"), "{}")
        const dr = join(snap, "direct-restore.json"); writeFileSync(dr, JSON.stringify(directObj))
        const res = await runCmd("bash", [join(rt, "launch.sh"), "--restore", disk, join(nitro, "restore.json"), "http://127.0.0.1:9", join(snap, "token"), NFS_BIN ?? "", dr], {
          env: { ...(process.env as Record<string, string>), SBX_DISK_DIR: disk, SBX_ROOT_DIR: join(work, `root${tag}`), SBX_RUN_DIR: run, SBX_RUNTIME_DIR: rt, SBX_SNAPSHOT_DIR: snap, SBX_NITRO_DIR: nitro, SBX_DISABLE_NFS: "1", ...(NFS_BIN ? { SBX_NFS_BIN: NFS_BIN } : {}) }, timeoutMs: 15_000,
        })
        return { res, disk }
      }

      const rA = await runRestoreCase("A", { base: { format: "rafs", compression: "zstd", sizeBytes: 10, s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.rafs` } })
      expect(rA.res.status).not.toBe(0); expect(rA.res.stderr.toLowerCase()).toContain("sbx-nfs")
      const rB = await runRestoreCase("B", {
        base: { format: "rafs", compression: "zstd", sizeBytes: 10, s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.rafs`, fallbackS3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.${fbExt}`, fallbackCompression: COMP },
        layers: [{ name: "repo", phase: "sync", targetDir: "/work/repo", format: "rafs", compression: "zstd", sizeBytes: 10, s3Url: `${s3.url}/sbx-fb-bkt/overlays/ovl-fb.rafs`, fallbackS3Url: `${s3.url}/sbx-fb-bkt/overlays/ovl-fb.${fbExt}`, fallbackCompression: COMP }],
      })
      expect(rB.res.status).toBe(0)
      expect(readFileSync(join(rB.disk, "base", "upper", "app", "hello.txt"), "utf8")).toBe("from-tar-fallback\n")
      expect(readFileSync(join(rB.disk, "lazy-fallback", "1", "work", "repo", "repo.txt"), "utf8")).toBe("from-ovl-tar-fallback\n")
    })
  }

  if (NFS_BIN && hasJq) {
    test("disk-fit check skips lazy .rafs layers when NFS is available and rejects oversized eager layers with exit 28", async () => {
      const work = scope.mkTmpDir("sbx-rafs-fit-")
      const disk = join(work, "disk"); mkdirSync(disk, { recursive: true })
      const [fakeProcNfs, fakeNfs, rafsDirect, mixedDirect] = ["proc_nfs", "sbx-nfs", "rafs-direct.json", "mixed-direct.json"].map((s) => join(work, s)) as [string, string, string, string]
      writeFileSync(fakeProcNfs, "nodev\toverlay\nnodev\tnfs\n"); writeFileSync(fakeNfs, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      const hugeBytes = 100 * 1024 * 1024 * 1024 * 1024
      writeFileSync(rafsDirect, JSON.stringify({ base: { format: "rafs", compression: "zstd", sizeBytes: 1024, unpackedBytes: hugeBytes, s3Url: "http://127.0.0.1:9/base.rafs" }, layers: [{ name: "base", phase: "sync", targetDir: "base", format: "rafs", compression: "zstd", sizeBytes: 1024, unpackedBytes: hugeBytes, s3Url: "http://127.0.0.1:9/base.rafs" }] }))
      writeFileSync(mixedDirect, JSON.stringify({ base: { format: "rafs", compression: "zstd", sizeBytes: 1024, unpackedBytes: hugeBytes, s3Url: "http://127.0.0.1:9/base.rafs" }, delta: { compression: "zstd", sizeBytes: 1024, unpackedBytes: hugeBytes, s3Url: "http://127.0.0.1:9/delta.tar.zst" } }))

      const lazyEnv = { ...(process.env as Record<string, string>), SBX_PROC_FILESYSTEMS: fakeProcNfs, SBX_NFS_BIN: fakeNfs, SBX_DISK_BACKING_DIR: work }
      expect((await runLaunchLib(scope, `_sbx_check_disk_fit "${disk}" "${rafsDirect}" "" "${NFS_BIN}"`, { rtDir: GUEST_DIR, env: lazyEnv })).status).toBe(0)
      expect(spawnSync(NFS_BIN!, ["restore", "--check-fit", "--disk", disk, "--backing", work, "--direct-json", rafsDirect, "--skip-rafs"], { encoding: "utf8" }).status).toBe(0)
      expect((await runLaunchLib(scope, `_sbx_check_disk_fit "${disk}" "${mixedDirect}" "" "${NFS_BIN}"`, { rtDir: GUEST_DIR, env: lazyEnv })).status).toBe(28)
      expect((await runLaunchLib(scope, `_sbx_check_disk_fit "${disk}" "${rafsDirect}" "" "${NFS_BIN}"`, { rtDir: GUEST_DIR, env: { ...(process.env as Record<string, string>), SBX_DISABLE_NFS: "1", SBX_DISK_BACKING_DIR: work, SBX_NFS_BIN: NFS_BIN! } })).status).toBe(28)
      expect(spawnSync(NFS_BIN!, ["restore", "--check-fit", "--disk", disk, "--backing", work, "--direct-json", rafsDirect], { encoding: "utf8" }).status).toBe(28)
    })

    test("sbx-nfs sync-lazy-layers / _sbx_sync_lazy_layers_json writes pullThrough, peer, refresh URLs, and honors keep_existing=1", async () => {
      const work = scope.mkTmpDir("sbx-sync-lazy-")
      const [rtDir, runDir, snapDir] = [join(work, "rt"), join(work, "run"), join(work, "snap")]
      stageGuestRuntime(rtDir); mkdirSync(runDir, { recursive: true }); mkdirSync(snapDir, { recursive: true }); writeFileSync(join(snapDir, "token"), "tok-sync")

      const directJson = join(work, "direct.json")
      writeFileSync(directJson, JSON.stringify({
        base: { format: "rafs", cacheUrl: "http://10.0.0.2:8081/blobs/snapshots/b1.rafs?exp=10", cacheWarmUrl: "http://10.0.0.2:8081/warm/snapshots/b1.rafs?exp=10", peerUrl: "http://10.0.0.3:8081/blobs/snapshots/b1.rafs?exp=10", peerExp: "999", peerSig: "psig", s3Url: "https://s3.example/b1.rafs", sizeBytes: 4096, tocSizeBytes: 512 },
        layers: [{ name: "repo", phase: "sync", targetDir: "/work/repo", format: "rafs", cacheUrl: "http://10.0.0.2:8081/blobs/overlays/r1.rafs?exp=10", s3Url: "https://s3.example/r1.rafs", sizeBytes: 1024, tocSizeBytes: 256 }],
      }))
      const syncEnv = { ...(process.env as Record<string, string>), RUNTIME_DIR: rtDir, SBX_RUNTIME_DIR: rtDir, RUN_DIR: runDir, SBX_RUN_DIR: runDir, SNAPSHOT_DIR: snapDir, SBX_SNAPSHOT_DIR: snapDir }
      expect((await runLaunchLib(scope, `_sbx_sync_lazy_layers_json "${directJson}" "http://127.0.0.1:9" "${join(snapDir, "token")}" 1`, { rtDir, env: syncEnv, timeoutMs: 10_000 })).status).toBe(0)

      const out = JSON.parse(readFileSync(join(runDir, "sbx-lazy-layers.json"), "utf8")) as { layers: Record<string, { url?: string; fallback_url?: string; refresh_url?: string; refresh_token_file?: string; size_bytes?: number }> }
      expect(out.layers.base?.url).toContain("blobs/snapshots/b1.rafs"); expect(out.layers.base?.url).toContain("origin="); expect(out.layers.base?.url).toContain("peer=")
      expect(out.layers.base?.fallback_url).toBe("https://s3.example/b1.rafs"); expect(out.layers.base?.refresh_url).toContain("/presign/restore?part=base")
      expect(out.layers.base?.refresh_token_file).toBe(join(snapDir, "token")); expect(out.layers.base?.size_bytes).toBe(4096)
      expect(out.layers.repo?.refresh_url).toContain("/presign/restore?part=layer&name=repo"); expect(out.layers.repo?.size_bytes).toBe(1024)

      const deltaDirect = join(work, "direct-delta.json")
      writeFileSync(deltaDirect, JSON.stringify({ delta: { format: "rafs", cacheUrl: "http://10.0.0.2:8081/blobs/snapshots/d1.rafs?exp=10", s3Url: "https://s3.example/d1.rafs", sizeBytes: 512 } }))
      expect((await runLaunchLib(scope, `_sbx_sync_lazy_layers_json "${deltaDirect}" "http://127.0.0.1:9" "${join(snapDir, "token")}" 1`, { rtDir, env: syncEnv, timeoutMs: 10_000 })).status).toBe(0)
      const outKeep = JSON.parse(readFileSync(join(runDir, "sbx-lazy-layers.json"), "utf8")) as typeof out
      expect(outKeep.layers.base?.url).toBe(out.layers.base?.url); expect(outKeep.layers.delta?.url).toContain("blobs/snapshots/d1.rafs")
    })

    test("Tier-2 same_base=1 preserves sbx-base-lazy-mount, _sbx_hup_lazy_mounts skips SIGHUP on mounted sbx-nfs, and --unmount-lazy cleans state", async () => {
      const work = scope.mkTmpDir("sbx-t2-keep-")
      const [disk, runDir, snapDir, nitroDir, rtDir, lazyBase] = [join(work, "disk"), join(work, "run"), join(work, "snap"), join(work, "nitro"), join(work, "rt"), join(work, "base-lazy")]
      for (const d of [disk, runDir, snapDir, nitroDir, lazyBase]) mkdirSync(d, { recursive: true })
      stageGuestRuntime(rtDir)
      writeFileSync(join(runDir, "sbx-base-lazy-mount"), `${lazyBase}\n`); writeFileSync(join(runDir, "sbx-lazy.pids"), `99999|${lazyBase}|1\n`)
      writeFileSync(join(snapDir, "token"), "tok"); writeFileSync(join(nitroDir, "snapshot-format"), "   \n")
      const badDirect = join(snapDir, "direct-restore.json")
      writeFileSync(badDirect, JSON.stringify({ base: { format: "rafs", compression: "zstd", s3Url: "http://127.0.0.1:9/base.rafs" }, delta: { compression: "invalid-comp", s3Url: "http://127.0.0.1:9/delta.tar" } }))

      const baseEnv = { ...(process.env as Record<string, string>), SBX_LAUNCH_LIB_ONLY: "1", SBX_DISK_DIR: disk, SBX_ROOT_DIR: join(work, "root"), SBX_RUN_DIR: runDir, SBX_RUNTIME_DIR: rtDir, SBX_SNAPSHOT_DIR: snapDir, SBX_NITRO_DIR: nitroDir, SBX_LAZY_BASE_DIR: lazyBase }
      const res = await runCmd("bash", ["-c", `source "$1" && SBX_RESTORE_RETURN_ON_ERR=1 SBX_SKIP_BASE_RESTORE=1 _sbx_restore_layers "$2" "" "" "$3" "$4" "$5"`, "_", join(rtDir, "launch.sh"), disk, join(snapDir, "token"), NFS_BIN!, badDirect], { env: { ...baseEnv, SBX_NFS_BIN: NFS_BIN! }, timeoutMs: 10_000 })
      expect(res.status).not.toBe(0); expect(existsSync(join(runDir, "sbx-base-lazy-mount"))).toBe(true); expect(readFileSync(join(runDir, "sbx-lazy.pids"), "utf8")).toContain(`99999|${lazyBase}|1`)

      const victim = scope.trackChild(spawn("python3", ["-c", "import signal, sys, time; signal.signal(signal.SIGHUP, lambda *_: sys.exit(99)); time.sleep(10)"]))
      await Bun.sleep(120)
      writeFileSync(join(runDir, "sbx-lazy.pids"), `${victim.pid}|${lazyBase}|1\n`)
      expect((await runCmd("bash", ["-c", `source "$1" && _sbx_hup_lazy_mounts`, "_", join(rtDir, "launch.sh")], { env: baseEnv, timeoutMs: 5_000 })).status).toBe(0)
      await Bun.sleep(80); expect(victim.exitCode).toBeNull()

      if (NFS_BIN) {
        const d = startTestNfsDaemon(runDir, '{"layers":{}}\n')
        expect((await runCmd("bash", [join(rtDir, "launch.sh"), "--unmount-lazy", "0"], { env: { ...baseEnv, SBX_LAUNCH_LIB_ONLY: "0" }, timeoutMs: 10_000 })).status).toBe(0)
        expect(existsSync(join(runDir, "sbx-lazy.pids"))).toBe(false); expect(existsSync(d.pidFile)).toBe(false); expect(existsSync(d.cfgFile)).toBe(false); expect(isPidAlive(d.pid)).toBe(false)
      }
    })

    test("launch.sh _sbx_ensure_lazy_daemon and sbx-nfs daemon close inherited disk-lock FD 8", async () => {
      const work = scope.mkTmpDir("sbx-fd8-lock-")
      const [run1, run2, procFsNfs, fakeNfs] = [join(work, "run1"), join(work, "run2"), join(work, "proc-nfs"), join(work, "sbx-nfs-mock")]
      mkdirSync(run1, { recursive: true }); mkdirSync(run2, { recursive: true }); writeFileSync(procFsNfs, "nodev\toverlay\nnodev\tnfs\n")
      writeFileSync(fakeNfs, `#!/usr/bin/env python3\nimport os, sys, time\nargs = sys.argv[1:]\npid_file = args[args.index("--pid-file")+1]; port_file = args[args.index("--port-file")+1]; sock = args[args.index("--control-sock")+1]\nr_fd, w_fd = os.pipe(); os.set_inheritable(w_fd, True)\nif os.fork() > 0:\n    os.close(w_fd)\n    while os.read(r_fd, 64): pass\n    os._exit(0)\nos.close(r_fd); os.setsid(); dn = os.open("/dev/null", os.O_RDWR)\nfor f in (0, 1, 2): os.dup2(dn, f)\nif dn > 2: os.close(dn)\nopen(pid_file, "w").write(f"{os.getpid()}\\n"); open(port_file, "w").write("12345\\n"); open(sock, "w").write("")\nos.write(w_fd, b"OK\\n"); os.close(w_fd); time.sleep(30)`, { mode: 0o755 })

      const pipeFd8Probe = `import os, select, subprocess, sys
r_fd, w_fd = os.pipe()
if w_fd != 8: os.dup2(w_fd, 8); os.close(w_fd)
os.set_inheritable(8, True)
if sys.argv[1] == "launch":
    script = f'''set -euo pipefail
SBX_LAUNCH_LIB_ONLY=1 source "{sys.argv[2]}"
RUN_DIR="{sys.argv[3]}" RUNTIME_DIR="{sys.argv[4]}" LAZY_ROOT="{sys.argv[3]}/lazy"
LAZY_CTRL_SOCK="{sys.argv[3]}/sbx-nfs.sock" LAZY_LAYERS_FILE="{sys.argv[3]}/sbx-lazy-layers.json"
LAZY_DAEMON_PORT_FILE="{sys.argv[3]}/sbx-nfs.port" LAZY_DAEMON_PID_FILE="{sys.argv[3]}/sbx-nfs.pid"
SBX_PROC_FILESYSTEMS="{sys.argv[5]}" SBX_NFS_BIN="{sys.argv[6]}" SBX_DISABLE_NFS=0 SBX_LAZY_BACKEND=nfs
echo '{{"layers":{{}}}}' > "$LAZY_LAYERS_FILE"
port=$(_sbx_ensure_lazy_daemon); [ "$port" = "12345" ]; cat "$LAZY_DAEMON_PID_FILE"'''
    p = subprocess.Popen(["bash", "-c", script], pass_fds=(8,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    os.close(8); out, err = p.communicate(timeout=10); assert p.returncode == 0, err; pid = int(out.strip())
else:
    p = subprocess.Popen([sys.argv[2], "daemon", "--control-sock", sys.argv[3], "--config-file", sys.argv[4], "--port-file", sys.argv[5], "--pid-file", sys.argv[6], "--no-mount", "--daemon"], pass_fds=(8,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    os.close(8); out, err = p.communicate(timeout=10); assert p.returncode == 0, err; pid = int(open(sys.argv[6]).read().strip())
print(f"PID={pid}")
ready, _, _ = select.select([r_fd], [], [], 2.0)
assert ready and os.read(r_fd, 1) == b"", "FD 8 stayed open in child daemon"
os.kill(pid, 0)`

      const resNfs = await runCmd("python3", ["-c", pipeFd8Probe, "launch", LAUNCH_SH, run1, GUEST_DIR, procFsNfs, fakeNfs], { timeoutMs: 15_000 })
      const m1 = resNfs.stdout.match(/PID=(\d+)/); if (m1?.[1]) scope.trackPid(Number(m1[1]))
      expect(resNfs.status, resNfs.stderr).toBe(0); expect(m1?.[1]).toBeTruthy()

      if (NFS_BIN) {
        const directLayers = join(run2, "layers.json"); writeFileSync(directLayers, '{"layers":{}}')
        const resDirect = await runCmd("python3", ["-c", pipeFd8Probe, "direct", NFS_BIN, join(run2, "ctrl.sock"), directLayers, join(run2, "port"), join(run2, "pid")], { timeoutMs: 15_000 })
        const m2 = resDirect.stdout.match(/PID=(\d+)/); if (m2?.[1]) scope.trackPid(Number(m2[1]))
        expect(resDirect.status, resDirect.stderr).toBe(0); expect(m2?.[1]).toBeTruthy()
      }
    })
  }
})
