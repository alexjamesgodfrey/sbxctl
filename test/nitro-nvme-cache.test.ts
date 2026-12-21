import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs"
import { join } from "node:path"
import {
  COMP,
  DAEMON_BIN,
  EXT,
  GUEST_DIR,
  LAUNCH_SH,
  NFS_BIN,
  createTestScope,
  hasCurl,
  hasJq,
  hasPython,
  makeArchive,
  rawHttp,
  registerSnapshotSession,
  runCmd,
  signAdminHeaders,
  signCache,
  startRangeFakeS3,
  startRustBlobCache,
  startSnapshotDaemon,
  stopProc,
  waitForStdout,
  waitUntil,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(async () => {
  await scope.dispose()
})
afterAll(() => {
  rmSync(join(GUEST_DIR, "__pycache__"), { recursive: true, force: true })
})

async function startWriteThroughEnv(
  dir: string,
  opts: { bucket?: string; blobPutDelayMs?: number; maxBytes?: number; partSizeBytes?: number; cacheName?: string; daemonName?: string } = {},
) {
  const bucket = opts.bucket ?? "test-nvme-bucket"
  const [cacheSecret, adminSecret, sbxToken] = ["wb-cache-secret", "wb-admin-secret", "wb-sandbox-token-1"]
  const s3 = await startRangeFakeS3(scope, bucket, { delayMs: opts.blobPutDelayMs ?? 0 })
  const bc = await startRustBlobCache(scope, dir, { cache_dir: join(dir, opts.cacheName ?? "blob-cache"), max_bytes: opts.maxBytes ?? 8 * 1024 * 1024, hmac_key: cacheSecret }, opts.cacheName ?? "bc")
  const sd = await startSnapshotDaemon(
    scope, dir,
    {
      admin_listen: "127.0.0.1", hmac_key: adminSecret, bucket, s3_endpoint: s3.url, unsigned_payload: false, cache_url: bc.base, cache_key: cacheSecret,
      async_s3_writeback: true, node_name: "ip-10-77-1-42.us-west-2.compute.internal", state_file: join(dir, `${opts.daemonName ?? "sd"}-state.enc`),
      writeback_retry_base_seconds: 0.05, ...(opts.partSizeBytes ? { part_size_bytes: opts.partSizeBytes } : {}),
    },
    opts.daemonName ?? "sd",
  )
  await registerSnapshotSession(sd.adminPort, adminSecret, { sessionId: "s1", podName: "sbx-pod-1", podIp: "127.0.0.1", boot: "b1", token: sbxToken, bucket, region: "us-west-2", image: "test-img:latest", arch: "arm64" })
  return { bucket, cacheSecret, adminSecret, sbxToken, s3, bc, sd }
}

describe("Rust sbx-node-daemon blob-cache pinned tier, HEAD, stats, HMAC, and peer pull-through", () => {
  test.skipIf(!DAEMON_BIN)(
    "protects user and pending_s3 pins from LRU eviction, persists pins.json, enforces PUT ?pin=user/HMAC/50% cap, and supports parallel range fetch",
    async () => {
      const dir = scope.mkTmpDir("sbx-nvme-pins-")
      const cacheDir = join(dir, "cache")
      const secret = "pin-tier-secret"
      const exp = Math.floor(Date.now() / 1000) + 600
      const warmBlob = randomBytes(1500)
      const s3 = await startRangeFakeS3(scope, "bkt-pins")
      s3.objects.set("baked.tar.zst", warmBlob)

      const bcCfg = { cache_dir: cacheDir, max_bytes: 10000, hmac_key: secret }
      const bc = await startRustBlobCache(scope, dir, bcCfg, "bc1")

      const [kUser, kUnpin1, kUnpin2, kUnpin3] = ["overlays/baked-base.tar.zst", "snapshots/u1.tar.zst", "snapshots/u2.tar.zst", "snapshots/u3.tar.zst"]
      expect((await bc.put(kUser, randomBytes(3000))).status).toBe(200)
      expect((await bc.pin(kUser, "user")).status).toBe(200)
      for (const k of [kUnpin1, kUnpin2, kUnpin3]) expect((await bc.put(k, randomBytes(3000))).status).toBe(200)

      const headUser = await bc.head(kUser)
      expect(headUser.status).toBe(200)
      expect(headUser.headers.get("content-length")).toBe("3000")
      expect(headUser.headers.get("x-sbx-pinned")).toBe("user")
      expect((await bc.head(kUnpin1)).status).toBe(404)
      expect((await bc.head(kUnpin3)).headers.get("x-sbx-pinned")).toBe("0")

      // POST /warm/<key> with { url, pin: true }
      const kWarm = "overlays/warmed.tar.zst"
      const warmOrigin = `${s3.url}/baked.tar.zst`
      const warmResp = await fetch(`${bc.base}/warm/${kWarm}?exp=${exp}&sig=${signCache(secret, "WARM:pin", kWarm, exp, warmOrigin)}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: warmOrigin, pin: true }),
      })
      expect([200, 202]).toContain(warmResp.status)
      await waitUntil(async () => {
        const h = await bc.head(kWarm)
        return h.status === 200 && h.headers.get("x-sbx-pinned") === "user"
      })
      expect((await bc.head(kWarm)).headers.get("x-sbx-pinned")).toBe("user")

      // PUT pending_s3 blob (5000B): total pinned = 9500
      const kPending = "snapshots/pending-1.tar.zst"
      expect((await bc.put(kPending, randomBytes(5000), "pending_s3")).status).toBe(200)
      expect((await bc.head(kPending)).headers.get("x-sbx-pinned")).toBe("pending_s3")
      expect((await fetch(`${bc.base}/stats?exp=${exp}&sig=bad`)).status).toBe(403)
      const st = await bc.stats()
      expect(st).toMatchObject({ bytes: 9500, pinnedBytes: 4500, pendingS3Bytes: 5000, count: 3, pinnedCount: 2, pendingS3Count: 1 })

      // 507 when pinned tier cannot evict enough for 1000B
      const kOverflow = "snapshots/overflow.tar.zst"
      expect((await bc.put(kOverflow, randomBytes(1000))).status).toBe(507)
      expect((await bc.head(kPending)).status).toBe(200)
      expect((await bc.head(kUser)).status).toBe(200)

      // Restart and verify persisted pins.json + op-bound HMAC separation + 50% pending_s3 cap
      expect(existsSync(join(cacheDir, "pins.json"))).toBe(true)
      await stopProc(bc.proc)
      const bc2 = await startRustBlobCache(scope, dir, bcCfg, "bc2")
      expect((await bc2.head(kUser)).headers.get("x-sbx-pinned")).toBe("user")
      expect((await bc2.head(kWarm)).headers.get("x-sbx-pinned")).toBe("user")
      expect((await bc2.head(kPending)).headers.get("x-sbx-pinned")).toBe("pending_s3")
      expect(await bc2.stats()).toMatchObject({ bytes: st.bytes, pinnedBytes: st.pinnedBytes, pendingS3Bytes: st.pendingS3Bytes, count: st.count, pinnedCount: st.pinnedCount, pendingS3Count: st.pendingS3Count })

      // Unpin pending_s3 -> next PUT evicts kPending
      expect((await fetch(`${bc2.base}/pin/${kPending}?exp=${exp}&sig=${signCache(secret, "UNPIN:pending_s3", kPending, exp)}&kind=pending_s3`, { method: "DELETE" })).status).toBe(200)
      expect((await bc2.head(kPending)).headers.get("x-sbx-pinned")).toBe("0")
      expect((await bc2.put(kOverflow, randomBytes(2000))).status).toBe(200)
      expect((await bc2.head(kPending)).status).toBe(404)
      expect((await bc2.head(kUser)).status).toBe(200)

      const aKey = "snapshots/audit-key.tar.zst"
      expect((await fetch(`${bc2.base}/blobs/${aKey}?exp=${exp}&sig=${signCache(secret, "PUT", aKey, exp)}&pin=user`, { method: "PUT", body: new Uint8Array(randomBytes(64)) })).status).toBe(403)
      expect((await fetch(bc2.url("GET", aKey), { method: "PUT", body: new Uint8Array(randomBytes(64)) })).status).toBe(403)
      expect((await fetch(`${bc2.base}/blobs/${aKey}?exp=${exp}&sig=${signCache(secret, "PUT", aKey, exp)}&pin=pending_s3`, { method: "PUT", body: new Uint8Array(randomBytes(64)) })).status).toBe(403)
      expect((await fetch(`${bc2.base}/warm/${aKey}?exp=${exp}&sig=${signCache(secret, "WARM", aKey, exp, "http://127.0.0.1:9/x")}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "http://127.0.0.1:9/x", pin: true }) })).status).toBe(403)
      expect((await fetch(`${bc2.base}/stats?exp=${exp}&sig=${signCache(secret, "WARM", "_stats", exp)}`)).status).toBe(403)
      expect((await bc2.put("snapshots/too-big-pending.tar.zst", randomBytes(5500), "pending_s3")).status).toBe(507)
      expect((await bc2.put(aKey, "abc")).status).toBe(200)
      expect((await fetch(`${bc2.base}/pin/${aKey}?exp=${exp}&sig=${signCache(secret, "PIN:pending_s3", aKey, exp)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind: "pending_s3" }) })).status).toBe(200)
      await stopProc(bc2.proc)

      // Parallel multi-worker range fetch (>= range_threshold_bytes with Accept-Ranges)
      const bigPayload = randomBytes(32_768)
      s3.objects.set("parallel.rafs", bigPayload)
      const reqsBefore = s3.rangeGets
      const bcPar = await startRustBlobCache(scope, dir, { cache_dir: join(dir, "cache-par"), max_bytes: 2 * 1024 * 1024, hmac_key: secret, range_threshold_bytes: 16384, range_chunk_bytes: 8192, range_workers: 4 }, "parallel")
      const rPar = await fetch(bcPar.pullThroughUrl("snapshots/parallel.rafs", `${s3.url}/parallel.rafs`))
      expect(rPar.status).toBe(200)
      expect(Buffer.from(await rPar.arrayBuffer()).equals(bigPayload)).toBe(true)
      expect(s3.rangeGets - reqsBefore).toBeGreaterThanOrEqual(4)
    },
  )

  test.skipIf(!DAEMON_BIN)(
    "supports intra-AZ peer pull-through + launch.sh --restore peer (0 S3 hits), peer 404 fallback, and strict peer/CGNAT/IMDS SSRF/HMAC rejection",
    async () => {
      const dir = scope.mkTmpDir("sbx-nvme-peer-")
      const secret = "shared-cluster-blob-secret"
      const exp = Math.floor(Date.now() / 1000) + 600
      const blobPeerHit = makeArchive({ "upper/from-peer.txt": "restored-via-peer-nvme" })
      const blobS3Only = randomBytes(18 * 1024)
      const s3 = await startRangeFakeS3(scope, "bkt-peer")
      s3.objects.set("peer-hit.tar.zst", blobPeerHit)
      s3.objects.set("s3-fallback.tar.zst", blobS3Only)

      const peerA = await startRustBlobCache(scope, dir, { cache_dir: join(dir, "cache-a"), max_bytes: 8 * 1024 * 1024, hmac_key: secret }, "peerA")
      const hitKey = `snapshots/peer-hit.tar.${EXT}`
      expect((await peerA.put(hitKey, blobPeerHit)).status).toBe(200)

      const nodeB = await startRustBlobCache(scope, dir, { cache_dir: join(dir, "cache-b"), max_bytes: 8 * 1024 * 1024, hmac_key: secret, peer_port: peerA.port }, "nodeB")
      const hitOrigin = `${s3.url}/peer-hit.tar.zst`
      const peerHitUrl = peerA.url("GET", hitKey)
      const r1 = await fetch(nodeB.pullThroughUrl(hitKey, hitOrigin, 600, peerHitUrl))
      expect(r1.status).toBe(200)
      expect(Buffer.from(await r1.arrayBuffer()).equals(blobPeerHit)).toBe(true)
      expect(s3.requests.filter((r) => r.key === "peer-hit.tar.zst").length).toBe(0)
      expect(await waitForStdout(nodeB.stdout, "source=peer")).toContain("source=peer")
      expect((await nodeB.head(hitKey)).status).toBe(200)

      if (hasPython && hasCurl && hasJq && NFS_BIN) {
        const disk = join(dir, "disk")
        mkdirSync(disk, { recursive: true })
        const [restoreJson, directJson, tok] = [join(dir, "r.json"), join(dir, "d.json"), join(dir, "tok")]
        writeFileSync(restoreJson, "{}"); writeFileSync(tok, "unused")
        const launchKey = `snapshots/launch-peer.tar.${EXT}`
        expect((await peerA.put(launchKey, blobPeerHit)).status).toBe(200)
        const getSig = signCache(secret, "GET", launchKey, exp)
        const lpUrl = `${peerA.base}/blobs/${launchKey}?exp=${exp}&sig=${getSig}`
        const entry = {
          name: "base", phase: "sync", targetDir: "base", cacheUrl: `${nodeB.base}/blobs/${launchKey}?exp=${exp}&sig=${getSig}`,
          s3Url: hitOrigin, cacheWarmUrl: `${nodeB.base}/warm/${launchKey}?exp=${exp}&sig=${signCache(secret, "WARM", launchKey, exp, hitOrigin)}`,
          peerUrl: lpUrl, peerExp: String(exp), peerSig: signCache(secret, "PEER", launchKey, exp, lpUrl), compression: COMP, sizeBytes: blobPeerHit.length,
        }
        writeFileSync(directJson, JSON.stringify({ pullThrough: true, base: entry, layers: [entry] }))
        expect((await runCmd("bash", [LAUNCH_SH, "--restore", disk, restoreJson, "", tok, NFS_BIN ?? "", directJson])).status).toBe(0)
        expect(readFileSync(join(disk, "base", "upper", "from-peer.txt"), "utf8")).toBe("restored-via-peer-nvme")
        expect(s3.requests.filter((r) => r.key === "peer-hit.tar.zst").length).toBe(0)
      }

      // Peer 404 falls back transparently to origin
      const fbKey = "snapshots/s3-fallback.tar.zst"
      const r2 = await fetch(nodeB.pullThroughUrl(fbKey, `${s3.url}/s3-fallback.tar.zst`, 600, peerA.url("GET", fbKey)))
      expect(r2.status).toBe(200)
      expect(Buffer.from(await r2.arrayBuffer()).equals(blobS3Only)).toBe(true)
      expect(s3.requests.filter((r) => r.key === "s3-fallback.tar.zst").length).toBeGreaterThanOrEqual(1)
      expect(await waitForStdout(nodeB.stdout, "source=origin")).toContain("source=origin")

      // Strict SSRF (peer, CGNAT, IMDS /warm/) + PEER HMAC validation
      const strictNode = await startRustBlobCache(
        scope, dir,
        { cache_dir: join(dir, "cache-strict"), max_bytes: 1024 * 1024, hmac_key: secret, allow_loopback_peer: false, allow_insecure_origin: false, allow_private_origin: false },
        "strict",
      )
      const sKey = "snapshots/ssrf-peer.tar.zst"
      const sGetSig = signCache(secret, "GET", sKey, exp)
      const strictOrigin = "https://example.com/peer-hit.tar.zst"
      const makeStrictReq = (peerUrl: string, withPeerBinding = true) =>
        fetch(
          `${strictNode.base}/blobs/${sKey}?exp=${exp}&sig=${sGetSig}&origin=${encodeURIComponent(strictOrigin)}&origin_exp=${exp}&origin_sig=${signCache(secret, "WARM", sKey, exp, strictOrigin)}&peer=${encodeURIComponent(peerUrl)}${withPeerBinding ? `&peer_exp=${exp}&peer_sig=${signCache(secret, "PEER", sKey, exp, peerUrl)}` : ""}`,
        )

      const forgedRfc1918Peer = `http://10.77.99.99:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`
      expect((await makeStrictReq(forgedRfc1918Peer, false)).status).toBe(403)
      const otherPeerSig = signCache(secret, "PEER", sKey, exp, `http://10.77.1.1:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`)
      expect((await fetch(`${strictNode.base}/blobs/${sKey}?exp=${exp}&sig=${sGetSig}&origin=${encodeURIComponent(strictOrigin)}&origin_exp=${exp}&origin_sig=${signCache(secret, "WARM", sKey, exp, strictOrigin)}&peer=${encodeURIComponent(forgedRfc1918Peer)}&peer_exp=${exp}&peer_sig=${otherPeerSig}`)).status).toBe(403)

      for (const bad of [
        `http://169.254.169.254:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://127.0.0.1:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://8.8.8.8:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://peer.sbx.svc.cluster.local:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://10.0.1.5:9090/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://10.0.1.5:abc/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://10.0.1.5:99999/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://10.0.1.5:8081/blobs/snapshots/other-key.tar.zst?exp=${exp}&sig=${signCache(secret, "GET", "snapshots/other-key.tar.zst", exp)}`,
        `https://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`,
        `http://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}&origin=https://example.com/a`,
      ]) {
        expect((await makeStrictReq(bad, true)).status).toBe(400)
      }
      expect((await makeStrictReq(`http://10.0.1.5:8081/blobs/${sKey}`, true)).status).toBe(403)
      expect((await makeStrictReq(`http://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${"0".repeat(64)}`, true)).status).toBe(403)

      const cgnatRes = await fetch(strictNode.pullThroughUrl("snapshots/cgnat.tar.zst", "https://100.64.0.1/secret.tar.zst"))
      expect([400, 403]).toContain(cgnatRes.status)
      expect(await cgnatRes.text()).toMatch(/non-public|rejected|private/i)

      const warmOrigin = "https://169.254.169.254/latest/meta-data"
      const warmRes = await fetch(`${strictNode.base}/warm/snapshots/imds.tar.zst?exp=${exp}&sig=${signCache(secret, "WARM", "snapshots/imds.tar.zst", exp, warmOrigin)}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: warmOrigin }),
      })
      expect([400, 403]).toContain(warmRes.status)
      expect(await warmRes.text()).toMatch(/non-public|rejected|private/i)
    },
  )
})

describe("sbx-node-daemon snapshot-proxy + Rust blob-cache + sbx-nfs write-through, SIGTERM drain, parallel upper+docker, and 507/exit-75 fallbacks", () => {
  test.skipIf(!NFS_BIN || !DAEMON_BIN)(
    "sbx-nfs snapshot writes through to local Rust blob-cache, commits before slow S3 finishes, rejects cross-tenant keys, flushes & unpins, drains on SIGTERM, and falls back on small/large 507",
    async () => {
      const dir = scope.mkTmpDir("sbx-nvme-wb-")
      const { adminSecret, sbxToken, s3, bc, sd } = await startWriteThroughEnv(dir, { blobPutDelayMs: 600 })
      const [disk1, run1] = [join(dir, "disk1"), join(dir, "run1")]
      const [nitro1, snap1] = [join(run1, "sbx-nitro"), join(run1, "sbx-snapshot")]
      for (const d of [join(disk1, "upper"), join(disk1, "docker"), nitro1, snap1]) mkdirSync(d, { recursive: true })
      writeFileSync(join(disk1, "upper", "hello.txt"), "write-through-nvme-" + "x".repeat(512))
      writeFileSync(join(nitro1, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro1, "snapshot-url"), `http://127.0.0.1:${sd.port}`)
      writeFileSync(join(snap1, "token"), sbxToken)

      // 1. sbx-nfs snapshot -> writes directly to local blob-cache with pin=pending_s3 and commits before slow S3 finishes
      const snapId = "sbx-pod-1-b1-snap1"
      const expectedKey = `snapshots/${snapId}.tar.${EXT}`
      const t0 = Date.now()
      const upRes = await runCmd(NFS_BIN!, ["snapshot", "--id", snapId, "--disk", disk1, "--run-dir", run1, "--nitro-dir", nitro1, "--snapshot-dir", snap1])
      expect(upRes.status, upRes.stderr).toBe(0)
      expect(Date.now() - t0).toBeLessThan(550)
      expect(upRes.stderr).toContain("mode=local_write_through")

      const headBefore = await bc.head(expectedKey)
      expect(headBefore.status).toBe(200)
      expect(headBefore.headers.get("x-sbx-pinned")).toBe("pending_s3")
      expect(s3.objects.has(expectedKey)).toBe(false)
      expect(JSON.parse(s3.objects.get(`snapshots/${snapId}.json`)!.toString("utf8")).cacheNode).toBe("ip-10-77-1-42.us-west-2.compute.internal")

      expect((await rawHttp({ port: sd.port, method: "POST", path: `/commit?id=${snapId}&kind=base&docker=none`, headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" }, body: JSON.stringify({ localFlushedKeys: ["snapshots/other-pod-snap.tar.zst"] }) })).status).toBe(403)

      const pend1 = await rawHttp({ port: sd.adminPort, path: "/admin/pending-uploads", headers: signAdminHeaders(adminSecret, "GET", "/admin/pending-uploads") })
      expect(JSON.parse(pend1.body.toString("utf8")).count).toBe(1)
      await waitUntil(async () => JSON.parse((await rawHttp({ port: sd.adminPort, path: "/admin/pending-uploads", headers: signAdminHeaders(adminSecret, "GET", "/admin/pending-uploads") })).body.toString("utf8")).count === 0, 4000, 50)
      const s3Obj = s3.objects.get(expectedKey)!
      expect(s3Obj).toBeTruthy()
      const listRes = await runCmd("bash", ["-c", `${COMP === "zstd" ? "zstd -d -c" : "gzip -d -c"} | tar -tf -`], { stdin: s3Obj })
      expect(listRes.status).toBe(0)
      expect(listRes.stdout).toContain("upper/hello.txt")
      expect((await bc.head(expectedKey)).headers.get("x-sbx-pinned")).toBe("0")

      // 2. Immediate SIGTERM drain
      const snapId2 = "sbx-pod-1-b1-snap2"
      const archive2 = Buffer.from("must-flush-on-sigterm")
      const loc2 = JSON.parse((await rawHttp({ port: sd.port, method: "POST", path: `/presign/upload/local?id=${snapId2}&compression=zstd&part=upper`, headers: { "X-Sbx-Snapshot-Token": sbxToken } })).body.toString("utf8")) as { key: string; cachePutUrl: string }
      expect((await fetch(loc2.cachePutUrl, { method: "PUT", body: new Uint8Array(archive2) })).status).toBe(200)
      expect((await rawHttp({ port: sd.port, method: "POST", path: `/commit?id=${snapId2}&kind=base&docker=none`, headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" }, body: JSON.stringify({ localFlushedKeys: [loc2.key] }) })).status).toBe(200)
      expect(s3.objects.has(loc2.key)).toBe(false)
      expect(await stopProc(sd.proc)).toBe(0)
      expect(s3.objects.get(loc2.key)?.equals(archive2)).toBe(true)
      expect((await bc.head(loc2.key)).headers.get("x-sbx-pinned")).toBe("0")

      // 3. Small 507 (presigned_single) & large >part_size 507 (exit 75 -> internal sync-s3 multipart retry)
      const dirFull = scope.mkTmpDir("sbx-nvme-507fb-")
      const { bc: bcFull, sd: fullDaemon, s3: s3Full, sbxToken: fullTok } = await startWriteThroughEnv(dirFull, { bucket: "large-507-bucket", maxBytes: 4096, partSizeBytes: 5 * 1024 * 1024, cacheName: "bc-full", daemonName: "sd-full" })
      expect((await bcFull.put("snapshots/pinned-filler.tar.zst", randomBytes(1980), "pending_s3")).status).toBe(200)
      const [fbDisk, fbRun] = [join(dirFull, "fb-disk"), join(dirFull, "fb-run")]
      const [fbNitro, fbSnap] = [join(fbRun, "sbx-nitro"), join(fbRun, "sbx-snapshot")]
      for (const d of [join(fbDisk, "upper"), join(fbDisk, "docker"), fbNitro, fbSnap]) mkdirSync(d, { recursive: true })
      writeFileSync(join(fbDisk, "upper", "fallback.txt"), "fell-back-to-s3-after-507".repeat(40))
      writeFileSync(join(fbNitro, "disk-mode"), "ephemeral")
      writeFileSync(join(fbNitro, "snapshot-url"), `http://127.0.0.1:${fullDaemon.port}`)
      writeFileSync(join(fbSnap, "token"), fullTok)
      const fbRes = await runCmd(NFS_BIN!, ["snapshot", "--id", "sbx-pod-1-b1-snap507", "--disk", fbDisk, "--run-dir", fbRun, "--nitro-dir", fbNitro, "--snapshot-dir", fbSnap])
      expect(fbRes.status, fbRes.stderr).toBe(0)
      expect(fbRes.stderr).toContain("HTTP 507")
      expect(fbRes.stderr).toContain("mode=presigned_single")
      expect(s3Full.objects.has(`snapshots/sbx-pod-1-b1-snap507.tar.${EXT}`)).toBe(true)

      const [r75Disk, r75Run] = [join(dirFull, "r75-disk"), join(dirFull, "r75-run")]
      const [r75Nitro, r75Snap] = [join(r75Run, "sbx-nitro"), join(r75Run, "sbx-snapshot")]
      for (const d of [join(r75Disk, "upper"), join(r75Disk, "docker"), r75Nitro, r75Snap]) mkdirSync(d, { recursive: true })
      writeFileSync(join(r75Disk, "upper", "big.bin"), randomBytes(128 * 1024))
      writeFileSync(join(r75Nitro, "disk-mode"), "ephemeral")
      writeFileSync(join(r75Nitro, "snapshot-url"), `http://127.0.0.1:${fullDaemon.port}`)
      writeFileSync(join(r75Snap, "token"), fullTok)
      const r75 = await runCmd(NFS_BIN!, ["snapshot", "--id", "sbx-pod-1-b1-direct75", "--disk", r75Disk, "--run-dir", r75Run, "--nitro-dir", r75Nitro, "--snapshot-dir", r75Snap], { env: { ...(process.env as Record<string, string>), SBX_UPLOAD_PART_SIZE_BYTES: "32768" } })
      expect(r75.status, r75.stderr).toBe(0)
      expect(r75.stderr).toContain("code=75")
      expect(r75.stderr).toContain("retrying sync S3")
      expect(s3Full.objects.has(`snapshots/sbx-pod-1-b1-direct75.tar.${EXT}`)).toBe(true)

      const [snapDisk, snapRoot, snapRun] = [join(dirFull, "big-disk"), join(dirFull, "big-root"), join(dirFull, "big-run")]
      const [snapNitro, snapDir] = [join(snapRun, "sbx-nitro"), join(snapRun, "sbx-snapshot")]
      for (const d of [join(snapDisk, "upper"), join(snapDisk, "docker"), snapRoot, snapNitro, snapDir]) mkdirSync(d, { recursive: true })
      writeFileSync(join(snapDisk, "upper", "huge.bin"), randomBytes(17 * 1024 * 1024))
      writeFileSync(join(snapRun, "sbx-root-ready"), "")
      writeFileSync(join(snapNitro, "disk-mode"), "ephemeral")
      writeFileSync(join(snapNitro, "snapshot-url"), `http://127.0.0.1:${fullDaemon.port}`)
      writeFileSync(join(snapDir, "token"), fullTok)
      const bigSnapId = "sbx-pod-1-b1-retry507"
      const rLaunch = await runCmd("bash", [LAUNCH_SH, "--snapshot", bigSnapId], { env: { ...(process.env as Record<string, string>), SBX_DISK_DIR: snapDisk, SBX_ROOT_DIR: snapRoot, SBX_RUN_DIR: snapRun, SBX_NITRO_DIR: snapNitro, SBX_RUNTIME_DIR: GUEST_DIR, SBX_SNAPSHOT_DIR: snapDir, SBX_NFS_BIN: NFS_BIN! } })
      expect(rLaunch.status).toBe(0)
      expect(rLaunch.stderr).toMatch(/falling back to S3|code=75/)
      expect(s3Full.objects.has(`snapshots/${bigSnapId}.tar.${EXT}`)).toBe(true)
      expect(s3Full.objects.has(`snapshots/${bigSnapId}.json`)).toBe(true)
    },
  )

  test.skipIf(!NFS_BIN || !DAEMON_BIN)(
    "sbx-nfs snapshot uploads upper and docker in parallel, merges both localFlushedKeys into commit, and aborts cleanly on partial failure",
    async () => {
      const dir = scope.mkTmpDir("sbx-par-snap-")
      const { sbxToken, s3, sd } = await startWriteThroughEnv(dir, { bucket: "par-bkt" })
      const [disk, root, run] = [join(dir, "disk"), join(dir, "root"), join(dir, "run")]
      const [nitro, snapDir] = [join(run, "sbx-nitro"), join(run, "sbx-snapshot")]
      for (const d of [join(disk, "upper"), join(disk, "docker"), root, nitro, snapDir]) mkdirSync(d, { recursive: true })
      writeFileSync(join(disk, "upper", "app.txt"), "upper-payload-data\n".repeat(128))
      writeFileSync(join(disk, "docker", "img.tar"), "docker-payload-data\n".repeat(128))
      writeFileSync(join(run, "sbx-root-ready"), "")
      writeFileSync(join(nitro, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro, "snapshot-url"), `http://127.0.0.1:${sd.port}`)
      writeFileSync(join(snapDir, "token"), sbxToken)

      const env = { ...(process.env as Record<string, string>), SBX_DISK_DIR: disk, SBX_ROOT_DIR: root, SBX_RUN_DIR: run, SBX_NITRO_DIR: nitro, SBX_RUNTIME_DIR: GUEST_DIR, SBX_SNAPSHOT_DIR: snapDir, SBX_NFS_BIN: NFS_BIN! }
      const snapId = "sbx-pod-1-b1-par1"
      const ok = await runCmd("bash", [LAUNCH_SH, "--snapshot", snapId], { env })
      expect(ok.status, ok.stderr).toBe(0)
      await waitUntil(() => s3.objects.has(`snapshots/${snapId}.tar.${EXT}`) && s3.objects.has(`snapshots/${snapId}.docker.tar.${EXT}`), 4000, 25)
      const man = JSON.parse(s3.objects.get(`snapshots/${snapId}.json`)!.toString("utf8")) as Record<string, any>
      expect(man.dockerKey).toBe(`snapshots/${snapId}.docker.tar.${EXT}`)

      // Failure of one part aborts the snapshot cleanly.
      let [abortHits, failPort] = [0, 0]
      const failProxy = Bun.serve({
        hostname: "127.0.0.1", port: 0,
        async fetch(req) {
          const u = new URL(req.url)
          if (u.pathname === "/health") return new Response("ok\n")
          if (u.pathname === "/abort") { abortHits++; return Response.json({ aborted: true }) }
          if (u.pathname === "/presign/upload/local" && u.searchParams.get("part") === "docker") return new Response("boom", { status: 400 })
          if (u.pathname === "/presign/upload/local") return Response.json({ cachePutUrl: `http://127.0.0.1:${failPort}/put-ok`, key: "snapshots/ok.tar.zst", contentType: "application/zstd" })
          if (u.pathname === "/put-ok") { await req.arrayBuffer(); return new Response("ok") }
          if (u.pathname === "/presign/upload/finish") return Response.json({ ok: true })
          return new Response("no", { status: 404 })
        },
      })
      failPort = failProxy.port ?? 0
      scope.add(() => failProxy.stop(true))
      writeFileSync(join(nitro, "snapshot-url"), `http://127.0.0.1:${failProxy.port}`)
      const bad = await runCmd("bash", [LAUNCH_SH, "--snapshot", "sbx-pod-1-b1-parfail"], { env })
      expect(bad.status).not.toBe(0)
      expect(abortHits).toBe(1)
    },
  )
})
