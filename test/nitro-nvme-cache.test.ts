import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { randomBytes } from "node:crypto"
import { existsSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import {
  COMP,
  DAEMON_BIN,
  EXT,
  GUEST_DIR,
  createTestScope,
  hasPython,
  makeArchive,
  signCache,
  startRangeFakeS3,
  startRustBlobCache,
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
