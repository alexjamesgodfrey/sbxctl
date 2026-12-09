import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type Server } from "node:http"
import { join, resolve } from "node:path"
import { BenchScope, hasPython, signAdminHeaders, signCache, waitReadyJson, waitReadyPort } from "../lib/proc.ts"
import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")

interface FakeS3Handle {
  readonly endpoint: string
  readonly objects: Map<string, { readonly sha256: string; readonly size: number }>
  readonly data: Map<string, Buffer>
  getCount: number
  putDelayMs: number
  getDelayMs: number
  readonly storeBodies: boolean
}

async function startFakeS3(scope: BenchScope, bucket: string, storeBodies = true): Promise<FakeS3Handle> {
  const objects = new Map<string, { readonly sha256: string; readonly size: number }>()
  const data = new Map<string, Buffer>()
  const multiparts = new Map<string, { readonly key: string; readonly parts: Map<number, Buffer> }>()
  let mpSeq = 0

  const state: FakeS3Handle = {
    endpoint: "",
    objects,
    data,
    getCount: 0,
    putDelayMs: 0,
    getDelayMs: 0,
    storeBodies,
  }

  const srv: Server = createServer((req: IncomingMessage, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
    const prefix = `/${bucket}/`
    const key = parsed.pathname.startsWith(prefix) ? decodeURIComponent(parsed.pathname.slice(prefix.length)) : parsed.pathname.slice(1)
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on("end", async () => {
      const body = Buffer.concat(chunks)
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
      if (req.method === "GET") {
        state.getCount++
        if (state.getDelayMs > 0) await Bun.sleep(state.getDelayMs)
        const buf = data.get(key)
        if (!buf) {
          res.writeHead(404)
          res.end("not found")
          return
        }
        res.writeHead(200, { "Content-Length": String(buf.length) })
        res.end(buf)
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploads")) {
        mpSeq++
        const uploadId = `mp-${mpSeq}`
        multiparts.set(uploadId, { key, parts: new Map() })
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
        return
      }
      if (req.method === "PUT" && parsed.searchParams.has("uploadId")) {
        if (state.putDelayMs > 0) await Bun.sleep(state.putDelayMs)
        const uploadId = parsed.searchParams.get("uploadId")!
        const pnum = Number(parsed.searchParams.get("partNumber") ?? "1")
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end("no upload")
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
          res.end("no upload")
          return
        }
        const ordered = [...mp.parts.entries()].sort((a, b) => a[0] - b[0]).map(([, b]) => b)
        const full = Buffer.concat(ordered)
        const sha256 = createHash("sha256").update(full).digest("hex")
        objects.set(mp.key, { sha256, size: full.length })
        if (state.storeBodies) data.set(mp.key, full)
        multiparts.delete(uploadId)
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<CompleteMultipartUploadResult/>")
        return
      }
      if (req.method === "PUT") {
        if (state.putDelayMs > 0 && !key.endsWith(".json")) await Bun.sleep(state.putDelayMs)
        const sha256 = createHash("sha256").update(body).digest("hex")
        objects.set(key, { sha256, size: body.length })
        if (state.storeBodies) data.set(key, body)
        res.writeHead(200, { ETag: `"${sha256.slice(0, 16)}"` })
        res.end()
        return
      }
      res.writeHead(404)
      res.end()
    })
  })
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()))
  scope.onCleanup(() => new Promise<void>((res) => srv.close(() => res())))
  const port = (srv.address() as { port: number }).port
  return Object.assign(state, { endpoint: `http://127.0.0.1:${port}` })
}

async function startBlobCacheDaemon(scope: BenchScope, dir: string, name: string, cfg: Record<string, unknown>) {
  const cfgPath = join(dir, `${name}-cfg.json`)
  const readyPath = join(dir, `${name}-ready`)
  writeFileSync(cfgPath, JSON.stringify({ listen: "127.0.0.1", port: 0, ready_file: readyPath, ...cfg }))
  const proc = scope.trackChild(spawn("python3", [BLOB_CACHE_PY, cfgPath], { stdio: ["ignore", "pipe", "pipe"] }))
  const port = await waitReadyPort(readyPath, proc)
  return { port, base: `http://127.0.0.1:${port}`, proc }
}

/** Pin a blob across both current (`PIN:user`) and baseline PR #59 (`WARM`) HMAC op schemes. */
async function pinUserCompat(base: string, secret: string, key: string, exp: number): Promise<Response> {
  for (const op of ["PIN:user", "WARM"] as const) {
    const sig = signCache(secret, op, key, exp)
    const r = await fetch(`${base}/pin/${key}?exp=${exp}&sig=${sig}&kind=user`, { method: "POST" })
    if (r.status !== 403) return r
  }
  return new Response("pin failed", { status: 403 })
}

export const storageCacheSuite: LoopbackSuite = {
  name: "storage-cache",
  description: "Local write-through sleep writeback, intra-AZ peer pull-through (seq + 4-way conc.), and pinned vs churn hit",
  cases: [
    "storage.sleep-writeback",
    "storage.peer-pullthrough-seq",
    "storage.peer-pullthrough-conc4",
    "storage.pinned-hit-vs-churn",
  ],
  async run(ctx: LoopbackRunContext): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    if (!hasPython) {
      return this.cases.map((id) => ({
        id,
        suite: "storage-cache",
        mode: "loopback",
        description: "Skipped (python3 unavailable)",
        wallMs: 0,
        passed: false,
        error: "python3 not installed",
      }))
    }

    const results: BenchmarkCaseResult[] = []

    // 1. Sleep write-through vs synchronous direct S3 upload+commit
    {
      const scope = new BenchScope()
      try {
        const dir = scope.mkTmpDir("sbx-bench-wb-")
        const blobBytes = (ctx.quick ? 16 : 64) * 1024 * 1024
        const payload = randomBytes(blobBytes)
        const payloadSha = createHash("sha256").update(payload).digest("hex")
        const bucket = "bench-wb-bucket"
        const cacheKey = "bench-cache-hmac-secret"
        const adminKey = "bench-admin-hmac-secret"
        const snapToken = "bench-snap-token"

        ctx.log(`[storage-cache] benchmarking ${(blobBytes / (1024 * 1024)).toFixed(0)} MiB sleep writeback vs direct S3...`)
        const s3 = await startFakeS3(scope, bucket, false)
        // Simulate realistic 150ms VPC S3 PUT / multipart part RTT.
        s3.putDelayMs = 150

        const bc = await startBlobCacheDaemon(scope, dir, "bc-wb", {
          cache_dir: join(dir, "cache"),
          max_bytes: Math.max(256 * 1024 * 1024, blobBytes * 4),
          hmac_key: cacheKey,
          drain_timeout_seconds: 0,
        })

        const sdCfg = join(dir, "sd-cfg.json")
        const sdReady = join(dir, "sd-ready.json")
        writeFileSync(
          sdCfg,
          JSON.stringify({
            listen: "127.0.0.1",
            port: 0,
            admin_listen: "127.0.0.1",
            admin_port: 0,
            ready_file: sdReady,
            bucket,
            region: "us-east-1",
            s3_endpoint: s3.endpoint,
            hmac_key: adminKey,
            allow_any_peer_ip: true,
            cache_url: bc.base,
            cache_key: cacheKey,
            async_s3_writeback: true,
            state_file: join(dir, "sd-state.bin"),
          }),
        )
        const sdProc = scope.trackChild(
          spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfg], {
            stdio: ["ignore", "pipe", "pipe"],
            env: {
              ...process.env,
              AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
              AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            },
          }),
        )
        const sdInfo = await waitReadyJson<{ port: number; adminPort: number }>(sdReady, sdProc)
        const dataBase = `http://127.0.0.1:${sdInfo.port}`
        const adminBase = `http://127.0.0.1:${sdInfo.adminPort}`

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
          headers: { "Content-Type": "application/json", ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/sess-wb", sessBody) },
          body: sessBody,
        })
        if (!putSess.ok) throw new Error(`putSession failed: ${putSess.status}`)

        // Async local write-through path
        const wt0 = performance.now()
        const initRes = await fetch(`${dataBase}/presign/upload/local?id=sbx-wb-b1-local&compression=zstd&part=upper`, {
          method: "POST",
          headers: { "X-Sbx-Snapshot-Token": snapToken },
        })
        if (!initRes.ok) throw new Error(`presign/upload/local failed: ${initRes.status}`)
        const initJson = (await initRes.json()) as { key: string; cachePutUrl: string }
        const putRes = await fetch(initJson.cachePutUrl, { method: "PUT", body: new Uint8Array(payload) })
        if (!putRes.ok) throw new Error(`cache PUT failed: ${putRes.status}`)
        const commitRes = await fetch(`${dataBase}/commit?id=sbx-wb-b1-local&kind=base&docker=none`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Sbx-Snapshot-Token": snapToken },
          body: JSON.stringify({ localFlushedKeys: [initJson.key] }),
        })
        if (!commitRes.ok) throw new Error(`commit failed: ${commitRes.status}`)
        const localWritebackMs = performance.now() - wt0

        // Wait for background S3 flush to verify durability & 0 re-downloads
        const deadline = Date.now() + 20_000
        while (Date.now() < deadline && !s3.objects.has(initJson.key)) await Bun.sleep(25)
        const s3Obj = s3.objects.get(initJson.key)
        const verified = s3Obj?.sha256 === payloadSha && s3Obj.size === blobBytes && s3.getCount === 0

        // Direct-to-S3 synchronous baseline (presigned direct upload with simulated VPC S3 delay)
        const ds0 = performance.now()
        const directRes = await fetch(`${s3.endpoint}/${bucket}/snapshots/bench-wb-direct.tar.zst`, {
          method: "PUT",
          body: new Uint8Array(payload),
        })
        if (!directRes.ok) throw new Error(`direct S3 PUT failed: ${directRes.status}`)
        const directS3Ms = performance.now() - ds0

        const sizeMiB = blobBytes / (1024 * 1024)
        results.push({
          id: "storage.sleep-writeback",
          suite: "storage-cache",
          mode: "loopback",
          description: `${sizeMiB.toFixed(0)} MiB blocking sleep write-through + commit vs direct S3 (150ms S3 latency)`,
          wallMs: Math.round(localWritebackMs * 100) / 100,
          latency: summarizeLatencies([localWritebackMs], 1),
          throughput: { value: Math.round(((sizeMiB * 1000) / localWritebackMs) * 100) / 100, unit: "MiB/s" },
          metrics: {
            blobMiB: sizeMiB,
            localWritebackMs: Math.round(localWritebackMs * 100) / 100,
            directS3Ms: Math.round(directS3Ms * 100) / 100,
            speedup: Math.round((directS3Ms / localWritebackMs) * 100) / 100,
            s3ReDownloads: s3.getCount,
            verifiedSha256: verified,
          },
          passed: verified,
          ...(!verified ? { error: "background S3 writeback mismatch or re-download occurred" } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 2 & 3. Cross-node intra-AZ peer pull-through (sequential and 4-way concurrent)
    {
      const scope = new BenchScope()
      try {
        const dir = scope.mkTmpDir("sbx-bench-peer-")
        const secret = "bench-peer-secret"
        const exp = Math.floor(Date.now() / 1000) + 600
        const count = ctx.quick ? 8 : 16
        const chunkBytes = 1024 * 1024
        ctx.log(`[storage-cache] benchmarking cross-node ${count}x1 MiB peer pull-through (seq & 4-way)...`)

        const origin = await startFakeS3(scope, "origin", true)
        origin.getDelayMs = 35 // realistic S3 GET TTFB for 1 MiB objects

        const peerA = await startBlobCacheDaemon(scope, dir, "peerA", {
          cache_dir: join(dir, "cache-a"),
          max_bytes: 128 * 1024 * 1024,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        })
        const nodeBSeq = await startBlobCacheDaemon(scope, dir, "nodeBSeq", {
          cache_dir: join(dir, "cache-b-seq"),
          max_bytes: 128 * 1024 * 1024,
          hmac_key: secret,
          peer_port: peerA.port,
          allow_loopback_peer: true,
          allow_insecure_origin: true,
          allow_private_origin: true,
        })
        const nodeBConc = await startBlobCacheDaemon(scope, dir, "nodeBConc", {
          cache_dir: join(dir, "cache-b-conc"),
          max_bytes: 128 * 1024 * 1024,
          hmac_key: secret,
          peer_port: peerA.port,
          allow_loopback_peer: true,
          allow_insecure_origin: true,
          allow_private_origin: true,
        })
        const nodeS3Only = await startBlobCacheDaemon(scope, dir, "nodeS3Only", {
          cache_dir: join(dir, "cache-s3-only"),
          max_bytes: 128 * 1024 * 1024,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        })

        const items = await Promise.all(
          Array.from({ length: count }, async (_, i) => {
            const key = `snapshots/peer-${i}.tar.zst`
            const buf = randomBytes(chunkBytes)
            origin.data.set(key, buf)
            const putSig = signCache(secret, "PUT", key, exp)
            const putRes = await fetch(`${peerA.base}/blobs/${key}?exp=${exp}&sig=${putSig}`, {
              method: "PUT",
              body: new Uint8Array(buf),
            })
            if (!putRes.ok) throw new Error(`seed peerA failed: ${putRes.status}`)

            const originUrl = `${origin.endpoint}/origin/${key}`
            const getSig = signCache(secret, "GET", key, exp)
            const warmSig = signCache(secret, "WARM", key, exp, originUrl)
            const peerUrl = `${peerA.base}/blobs/${key}?exp=${exp}&sig=${getSig}`
            const peerSig = signCache(secret, "PEER", key, exp, peerUrl)
            return {
              key,
              ptPeerUrl: (base: string) =>
                `${base}/blobs/${key}?exp=${exp}&sig=${getSig}` +
                `&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}` +
                `&peer=${encodeURIComponent(peerUrl)}&peer_exp=${exp}&peer_sig=${peerSig}`,
              ptS3Url: (base: string) =>
                `${base}/blobs/${key}?exp=${exp}&sig=${getSig}` +
                `&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`,
            }
          }),
        )

        // Sequential peer pull-through vs sequential S3 pull-through
        origin.getCount = 0
        const seqTimes: number[] = []
        const seqWall0 = performance.now()
        for (const it of items) {
          const t0 = performance.now()
          const r = await fetch(it.ptPeerUrl(nodeBSeq.base))
          if (!r.ok) throw new Error(`peer seq pull failed: ${r.status}`)
          await r.arrayBuffer()
          seqTimes.push(performance.now() - t0)
        }
        const seqWall = performance.now() - seqWall0
        const peerSeqS3Gets = origin.getCount

        const s3SeqWall0 = performance.now()
        for (const it of items) {
          const r = await fetch(it.ptS3Url(nodeS3Only.base))
          if (!r.ok) throw new Error(`s3 seq pull failed: ${r.status}`)
          await r.arrayBuffer()
        }
        const s3SeqWall = performance.now() - s3SeqWall0

        results.push({
          id: "storage.peer-pullthrough-seq",
          suite: "storage-cache",
          mode: "loopback",
          description: `Cross-node sequential ${count}x1 MiB pull-through from Peer vs S3 (35ms origin latency)`,
          wallMs: Math.round(seqWall * 100) / 100,
          latency: summarizeLatencies(seqTimes, count),
          throughput: { value: Math.round(((count * 1000) / seqWall) * 100) / 100, unit: "MiB/s" },
          metrics: {
            s3SeqWallMs: Math.round(s3SeqWall * 100) / 100,
            speedupVsS3: Math.round((s3SeqWall / seqWall) * 100) / 100,
            s3Gets: peerSeqS3Gets,
          },
          passed: peerSeqS3Gets === 0,
          ...(peerSeqS3Gets !== 0 ? { error: `expected 0 S3 GETs on peer hit, got ${peerSeqS3Gets}` } : {}),
        })

        // 4-way concurrent peer pull-through
        origin.getCount = 0
        const concTimes: number[] = []
        const concWall0 = performance.now()
        let cursor = 0
        await Promise.all(
          Array.from({ length: 4 }, async () => {
            while (cursor < items.length) {
              const idx = cursor++
              const it = items[idx]!
              const t0 = performance.now()
              const r = await fetch(it.ptPeerUrl(nodeBConc.base))
              if (!r.ok) throw new Error(`peer conc pull failed: ${r.status}`)
              await r.arrayBuffer()
              concTimes.push(performance.now() - t0)
            }
          }),
        )
        const concWall = performance.now() - concWall0
        const peerConcS3Gets = origin.getCount

        results.push({
          id: "storage.peer-pullthrough-conc4",
          suite: "storage-cache",
          mode: "loopback",
          description: `Cross-node 4-way concurrent ${count}x1 MiB pull-through from Peer (0 S3 GETs)`,
          wallMs: Math.round(concWall * 100) / 100,
          latency: summarizeLatencies(concTimes, count),
          throughput: { value: Math.round(((count * 1000) / concWall) * 100) / 100, unit: "MiB/s" },
          metrics: { s3Gets: peerConcS3Gets, chunks: count },
          passed: peerConcS3Gets === 0,
          ...(peerConcS3Gets !== 0 ? { error: `expected 0 S3 GETs on peer conc hit, got ${peerConcS3Gets}` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 4. Pinned warm hit vs evicted miss under LRU churn
    {
      const scope = new BenchScope()
      try {
        const dir = scope.mkTmpDir("sbx-bench-pin-")
        const secret = "bench-pin-secret"
        const exp = Math.floor(Date.now() / 1000) + 600
        const blobSize = (ctx.quick ? 4 : 16) * 1024 * 1024
        ctx.log(`[storage-cache] benchmarking ${(blobSize / (1024 * 1024)).toFixed(0)} MiB pinned warm hit vs evicted miss...`)

        const origin = await startFakeS3(scope, "pin-origin", true)
        origin.getDelayMs = 200
        const bc = await startBlobCacheDaemon(scope, dir, "bc-pin", {
          cache_dir: join(dir, "cache"),
          max_bytes: Math.floor(blobSize * 3.5),
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        })

        const pinnedKey = "overlays/pinned-warm.tar.zst"
        const evictedKey = "snapshots/unpinned-evict.tar.zst"
        const pinnedBuf = randomBytes(blobSize)
        const evictedBuf = randomBytes(blobSize)
        origin.data.set(evictedKey, evictedBuf)

        const putBlob = async (k: string, b: Buffer) => {
          const sig = signCache(secret, "PUT", k, exp)
          const r = await fetch(`${bc.base}/blobs/${k}?exp=${exp}&sig=${sig}`, { method: "PUT", body: new Uint8Array(b) })
          if (!r.ok) throw new Error(`PUT ${k} failed: ${r.status}`)
        }

        await putBlob(pinnedKey, pinnedBuf)
        const pinRes = await pinUserCompat(bc.base, secret, pinnedKey, exp)
        if (!pinRes.ok) throw new Error(`PIN ${pinnedKey} failed: ${pinRes.status}`)
        await putBlob(evictedKey, evictedBuf)

        // Churn 3x unpinned blobs so unpinned control blob is evicted while pinned blob survives
        for (let i = 0; i < 3; i++) {
          await putBlob(`snapshots/churn-${i}.tar.zst`, randomBytes(blobSize))
        }

        origin.getCount = 0
        const warmHits: number[] = []
        const pinnedGetUrl = `${bc.base}/blobs/${pinnedKey}?exp=${exp}&sig=${signCache(secret, "GET", pinnedKey, exp)}`
        const wall0 = performance.now()
        for (let i = 0; i < 5; i++) {
          const t0 = performance.now()
          const r = await fetch(pinnedGetUrl)
          if (!r.ok) throw new Error(`pinned GET failed: ${r.status}`)
          await r.arrayBuffer()
          warmHits.push(performance.now() - t0)
        }
        const hitWall = performance.now() - wall0
        const s3GetsOnPinned = origin.getCount

        const missOrigin = `${origin.endpoint}/pin-origin/${evictedKey}`
        const missUrl =
          `${bc.base}/blobs/${evictedKey}?exp=${exp}&sig=${signCache(secret, "GET", evictedKey, exp)}` +
          `&origin=${encodeURIComponent(missOrigin)}&origin_exp=${exp}&origin_sig=${signCache(secret, "WARM", evictedKey, exp, missOrigin)}`
        const m0 = performance.now()
        const missRes = await fetch(missUrl)
        if (!missRes.ok) throw new Error(`evicted miss GET failed: ${missRes.status}`)
        await missRes.arrayBuffer()
        const evictedMissMs = performance.now() - m0

        const stats = summarizeLatencies(warmHits, warmHits.length)
        const sizeMiB = blobSize / (1024 * 1024)
        results.push({
          id: "storage.pinned-hit-vs-churn",
          suite: "storage-cache",
          mode: "loopback",
          description: `${sizeMiB.toFixed(0)} MiB pinned blob warm hit under LRU churn vs 200ms evicted origin miss`,
          wallMs: Math.round(hitWall * 100) / 100,
          latency: stats,
          throughput: { value: Math.round(((sizeMiB * 1000) / Math.max(stats.p50Ms, 0.01)) * 100) / 100, unit: "MiB/s" },
          metrics: {
            warmHitP50Ms: stats.p50Ms,
            evictedMissMs: Math.round(evictedMissMs * 100) / 100,
            speedup: Math.round((evictedMissMs / Math.max(stats.p50Ms, 0.01)) * 100) / 100,
            s3GetsOnPinned,
          },
          passed: s3GetsOnPinned === 0 && origin.getCount >= 1,
          ...(s3GetsOnPinned !== 0 ? { error: `pinned blob unexpectedly fell back to origin` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    return results
  },
}
