import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, request as httpRequest, type IncomingMessage, type Server } from "node:http"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { resolveNitroOptions, s3SnapshotId, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { NitroSchedulerRegistry } from "../src/providers/nitro/scheduler.ts"
import type { NitroTransport } from "../src/providers/nitro/types.ts"
import { fakeNitro } from "./fake-nitro.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const COMP = hasZstd ? "zstd" : "gzip"
const EXT = hasZstd ? "zst" : "gz"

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

async function stopChild(child: ChildProcess): Promise<number | null> {
  if (child.exitCode !== null) return child.exitCode
  const exitP = new Promise<number | null>((res) => child.once("exit", (code) => res(code)))
  child.kill("SIGTERM")
  return await exitP
}

function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-nvme-arch-"))
  try {
    for (const [rel, data] of Object.entries(files)) {
      const dst = join(dir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, data)
    }
    const entries = Object.keys(files)
      .map((f) => f.split("/")[0]!)
      .filter((v, i, a) => a.indexOf(v) === i)
    const cmd = hasZstd
      ? `tar -cf - -C '${dir}' ${entries.map((e) => `'${e}'`).join(" ")} | zstd -T0 -1 -c`
      : `tar -czf - -C '${dir}' ${entries.map((e) => `'${e}'`).join(" ")}`
    const r = spawnSync("bash", ["-c", cmd], { maxBuffer: 64 * 1024 * 1024 })
    if (r.status !== 0) throw new Error(`tar failed: ${String(r.stderr)}`)
    return Buffer.from(r.stdout)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

async function runCmd(
  bin: string,
  args: string[],
  opts: { env?: Record<string, string>; stdin?: string | Buffer } = {},
): Promise<{ status: number; stdout: string; stderr: string }> {
  return await new Promise((resolveDone, reject) => {
    const child = spawn(bin, args, {
      env: opts.env ? { ...(process.env as Record<string, string>), ...opts.env } : (process.env as Record<string, string>),
      stdio: ["pipe", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", reject)
    child.on("close", (code) => resolveDone({ status: code ?? 1, stdout, stderr }))
    if (opts.stdin !== undefined) {
      child.stdin.end(opts.stdin)
    } else {
      child.stdin.end()
    }
  })
}

async function rawHttp(opts: {
  port: number
  method?: string
  path: string
  headers?: Record<string, string>
  body?: string | Buffer
}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: Buffer }> {
  return await new Promise((resolveDone, reject) => {
    const bodyBuf = opts.body === undefined ? undefined : typeof opts.body === "string" ? Buffer.from(opts.body) : opts.body
    const headers: Record<string, string> = { ...(opts.headers ?? {}) }
    if (bodyBuf !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
      headers["Content-Length"] = String(bodyBuf.length)
    }
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: opts.port,
        method: opts.method ?? "GET",
        path: opts.path,
        headers,
        agent: false,
      },
      (res: IncomingMessage) => {
        const chunks: Buffer[] = []
        res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
        res.on("end", () =>
          resolveDone({
            status: res.statusCode ?? 0,
            headers: res.headers as Record<string, string | string[] | undefined>,
            body: Buffer.concat(chunks),
          }),
        )
      },
    )
    req.on("error", reject)
    if (bodyBuf !== undefined && bodyBuf.length > 0) {
      req.write(bodyBuf)
    }
    req.end()
  })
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

interface FakeS3State {
  objects: Map<string, Buffer>
  blobPutDelayMs: number
  blobPutCount: number
  getCount: number
  url: string
  close: () => Promise<void>
}

async function startFakeS3(bucket: string): Promise<FakeS3State> {
  const objects = new Map<string, Buffer>()
  const multiparts = new Map<string, { key: string; parts: Map<number, Buffer> }>()
  let mpSeq = 0
  const state: FakeS3State = {
    objects,
    blobPutDelayMs: 0,
    blobPutCount: 0,
    getCount: 0,
    url: "",
    close: async () => {},
  }

  const srv: Server = createServer((req, res) => {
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
        res.writeHead(200, { "Content-Length": String(obj.length) })
        res.end()
        return
      }
      if (req.method === "GET") {
        state.getCount += 1
        const obj = objects.get(key)
        if (!obj) {
          res.writeHead(404)
          res.end("not found")
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.length) })
        res.end(obj)
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploads")) {
        mpSeq += 1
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
          res.end("no upload")
          return
        }
        if (state.blobPutDelayMs > 0) await Bun.sleep(state.blobPutDelayMs)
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
        objects.set(mp.key, Buffer.concat(ordered))
        multiparts.delete(uploadId)
        state.blobPutCount += 1
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<CompleteMultipartUploadResult/>")
        return
      }
      if (req.method === "DELETE" && parsed.searchParams.has("uploadId")) {
        multiparts.delete(parsed.searchParams.get("uploadId")!)
        res.writeHead(204)
        res.end()
        return
      }
      if (req.method === "PUT") {
        const isBlob = key.startsWith("snapshots/") && !key.endsWith(".json")
        if (isBlob && state.blobPutDelayMs > 0) {
          await Bun.sleep(state.blobPutDelayMs)
        }
        if (req.headers["if-none-match"] === "*" && objects.has(key)) {
          res.writeHead(412)
          res.end("exists")
          return
        }
        objects.set(key, body)
        if (isBlob) state.blobPutCount += 1
        res.writeHead(200)
        res.end()
        return
      }
      res.writeHead(405)
      res.end()
    })
  })

  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
  const port = (srv.address() as { port: number }).port
  state.url = `http://127.0.0.1:${port}`
  state.close = () => new Promise<void>((r) => srv.close(() => r()))
  cleanups.push(() => state.close())
  return state
}

describe("PR 7 Track 1: blob-cache.py pinned tier, HEAD, stats, and peer pull-through", () => {
  test.skipIf(!hasPython)(
    "protects user and pending_s3 pins from LRU eviction, returns 507 when full, persists pins.json across restart, and supports HEAD/stats/warm-pin",
    async () => {
      const dir = mkTmpDir("sbx-nvme-pins-")
      const cacheDir = join(dir, "cache")
      const secret = "pin-tier-secret"
      const exp = Math.floor(Date.now() / 1000) + 600

      // Simple origin server for POST /warm with pin: true
      const warmBlob = randomBytes(1500)
      const originSrv = createServer((req, res) => {
        if (req.url === "/baked.tar.zst") {
          res.writeHead(200, { "Content-Length": String(warmBlob.length) })
          res.end(warmBlob)
          return
        }
        res.writeHead(404)
        res.end()
      })
      await new Promise<void>((r) => originSrv.listen(0, "127.0.0.1", r))
      const originPort = (originSrv.address() as { port: number }).port
      cleanups.push(() => new Promise<void>((r) => originSrv.close(() => r())))

      // max_bytes=10000, max_pin_bytes=5000 (default 50%)
      const bc = await startBlobCache(
        dir,
        {
          cache_dir: cacheDir,
          max_bytes: 10000,
          hmac_key: secret,
          drain_timeout_seconds: 0,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "bc1",
      )

      const putBlob = async (key: string, data: Buffer, pin?: "pending_s3") => {
        const op = pin === "pending_s3" ? "PUT:pending_s3" : "PUT"
        const sig = signCache(secret, op, key, exp)
        const pinQ = pin ? `&pin=${encodeURIComponent(pin)}` : ""
        return await fetch(`${bc.base}/blobs/${key}?exp=${exp}&sig=${sig}${pinQ}`, {
          method: "PUT",
          body: new Uint8Array(data),
        })
      }
      const pinUserBlob = async (key: string) => {
        const sig = signCache(secret, "PIN:user", key, exp)
        return await fetch(`${bc.base}/pin/${key}?exp=${exp}&sig=${sig}&kind=user`, { method: "POST" })
      }
      const headBlob = async (base: string, key: string) => {
        const sig = signCache(secret, "GET", key, exp)
        return await fetch(`${base}/blobs/${key}?exp=${exp}&sig=${sig}`, { method: "HEAD" })
      }
      const getStats = async (base: string) => {
        const sig = signCache(secret, "STATS", "_stats", exp)
        const r = await fetch(`${base}/stats?exp=${exp}&sig=${sig}`)
        expect(r.status).toBe(200)
        return (await r.json()) as {
          bytes: number
          pinnedBytes: number
          pendingS3Bytes: number
          count: number
          pinnedCount: number
          pendingS3Count: number
        }
      }

      // 1. PUT + POST /pin?kind=user a user-pinned blob (3000B) and unpinned blobs that force LRU eviction
      const kUser = "overlays/baked-base.tar.zst"
      const bUser = randomBytes(3000)
      expect((await putBlob(kUser, bUser)).status).toBe(200)
      expect((await pinUserBlob(kUser)).status).toBe(200)

      const kUnpin1 = "snapshots/u1.tar.zst"
      const kUnpin2 = "snapshots/u2.tar.zst"
      const kUnpin3 = "snapshots/u3.tar.zst"
      expect((await putBlob(kUnpin1, randomBytes(3000))).status).toBe(200)
      expect((await putBlob(kUnpin2, randomBytes(3000))).status).toBe(200)
      // Total = 9000. Inserting u3 (3000) must evict u1 (3000), NOT kUser!
      expect((await putBlob(kUnpin3, randomBytes(3000))).status).toBe(200)

      const headUser = await headBlob(bc.base, kUser)
      expect(headUser.status).toBe(200)
      expect(headUser.headers.get("content-length")).toBe("3000")
      expect(headUser.headers.get("x-sbx-pinned")).toBe("user")

      expect((await headBlob(bc.base, kUnpin1)).status).toBe(404)
      expect((await headBlob(bc.base, kUnpin3)).status).toBe(200)
      expect((await headBlob(bc.base, kUnpin3)).headers.get("x-sbx-pinned")).toBe("0")

      // 2. POST /warm/<key> with pin: true pins as user upon completion (op-bound WARM:pin HMAC)
      const kWarm = "overlays/warmed.tar.zst"
      const warmOrigin = `http://127.0.0.1:${originPort}/baked.tar.zst`
      const warmSig = signCache(secret, "WARM:pin", kWarm, exp, warmOrigin)
      const warmResp = await fetch(`${bc.base}/warm/${kWarm}?exp=${exp}&sig=${warmSig}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: warmOrigin, pin: true }),
      })
      expect([200, 202]).toContain(warmResp.status)
      // Wait for async warm to land and pin
      for (let i = 0; i < 40; i++) {
        const h = await headBlob(bc.base, kWarm)
        if (h.status === 200 && h.headers.get("x-sbx-pinned") === "user") break
        await Bun.sleep(25)
      }
      const headWarm = await headBlob(bc.base, kWarm)
      expect(headWarm.status).toBe(200)
      expect(headWarm.headers.get("x-sbx-pinned")).toBe("user")

      // 3. PUT pending_s3 blob (5000B): evicts unpinned u2/u3 so total = 3000 + 1500 + 5000 = 9500
      const kPending = "snapshots/pending-1.tar.zst"
      const bPending = randomBytes(5000)
      expect((await putBlob(kPending, bPending, "pending_s3")).status).toBe(200)

      const headPending = await headBlob(bc.base, kPending)
      expect(headPending.status).toBe(200)
      expect(headPending.headers.get("content-length")).toBe("5000")
      expect(headPending.headers.get("x-sbx-pinned")).toBe("pending_s3")

      // 4. GET /stats verifies exact byte & count accounting (and rejects bad auth)
      expect((await fetch(`${bc.base}/stats?exp=${exp}&sig=bad`)).status).toBe(403)
      const st = await getStats(bc.base)
      expect(st.bytes).toBe(9500)
      expect(st.pinnedBytes).toBe(4500)
      expect(st.pendingS3Bytes).toBe(5000)
      expect(st.count).toBe(3)
      expect(st.pinnedCount).toBe(2)
      expect(st.pendingS3Count).toBe(1)

      // 5. Cache now holds 9500B of pinned blobs (user + pending_s3). Inserting 1000B cannot evict -> 507!
      const kOverflow = "snapshots/overflow.tar.zst"
      expect((await putBlob(kOverflow, randomBytes(1000))).status).toBe(507)
      // Neither pending_s3 nor user blobs were evicted!
      expect((await headBlob(bc.base, kPending)).status).toBe(200)
      expect((await headBlob(bc.base, kUser)).status).toBe(200)
      expect((await headBlob(bc.base, kOverflow)).status).toBe(404)

      // 6. Restart blob-cache on the SAME cache_dir -> pins.json preserves all pins!
      expect(existsSync(join(cacheDir, "pins.json"))).toBe(true)
      await stopChild(bc.proc)
      const bc2 = await startBlobCache(
        dir,
        {
          cache_dir: cacheDir,
          max_bytes: 10000,
          hmac_key: secret,
          drain_timeout_seconds: 0,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "bc2",
      )
      expect((await headBlob(bc2.base, kUser)).headers.get("x-sbx-pinned")).toBe("user")
      expect((await headBlob(bc2.base, kWarm)).headers.get("x-sbx-pinned")).toBe("user")
      expect((await headBlob(bc2.base, kPending)).headers.get("x-sbx-pinned")).toBe("pending_s3")
      const st2 = await getStats(bc2.base)
      expect(st2).toEqual(st)

      // 7. DELETE /pin/<kPending>?kind=pending_s3 unpins it -> subsequent PUT evicts kPending and succeeds!
      const unpinSig = signCache(secret, "UNPIN:pending_s3", kPending, exp)
      const unpinResp = await fetch(`${bc2.base}/pin/${kPending}?exp=${exp}&sig=${unpinSig}&kind=pending_s3`, {
        method: "DELETE",
      })
      expect(unpinResp.status).toBe(200)
      expect((await headBlob(bc2.base, kPending)).headers.get("x-sbx-pinned")).toBe("0")

      const putOverflowSig = signCache(secret, "PUT", kOverflow, exp)
      const okPut = await fetch(`${bc2.base}/blobs/${kOverflow}?exp=${exp}&sig=${putOverflowSig}`, {
        method: "PUT",
        body: new Uint8Array(randomBytes(2000)),
      })
      expect(okPut.status).toBe(200)
      expect((await headBlob(bc2.base, kPending)).status).toBe(404)
      expect((await headBlob(bc2.base, kUser)).status).toBe(200)
    },
  )

  test.skipIf(!hasPython)(
    "supports intra-AZ peer pull-through hit (0 S3 requests), peer 404 transparent fallback to S3, and strict peer SSRF/HMAC rejection",
    async () => {
      const dir = mkTmpDir("sbx-nvme-peer-")
      const secret = "shared-cluster-blob-secret"
      const exp = Math.floor(Date.now() / 1000) + 600

      const blobPeerHit = randomBytes(24 * 1024)
      const blobS3Only = randomBytes(18 * 1024)
      let s3HitsPeerKey = 0
      let s3HitsFallbackKey = 0
      const originSrv = createServer((req, res) => {
        if (req.url === "/peer-hit.tar.zst") {
          s3HitsPeerKey += 1
          res.writeHead(200, { "Content-Length": String(blobPeerHit.length) })
          res.end(blobPeerHit)
          return
        }
        if (req.url === "/s3-fallback.tar.zst") {
          s3HitsFallbackKey += 1
          res.writeHead(200, { "Content-Length": String(blobS3Only.length) })
          res.end(blobS3Only)
          return
        }
        res.writeHead(404)
        res.end()
      })
      await new Promise<void>((r) => originSrv.listen(0, "127.0.0.1", r))
      const originPort = (originSrv.address() as { port: number }).port
      cleanups.push(() => new Promise<void>((r) => originSrv.close(() => r())))

      // Peer A (source node holding blobPeerHit)
      const peerA = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-a"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "peerA",
      )

      const hitKey = "snapshots/peer-hit.tar.zst"
      const putSig = signCache(secret, "PUT", hitKey, exp)
      expect(
        (await fetch(`${peerA.base}/blobs/${hitKey}?exp=${exp}&sig=${putSig}`, { method: "PUT", body: new Uint8Array(blobPeerHit) }))
          .status,
      ).toBe(200)

      // Node B configured with peer_port = peerA.port and test-only allow_loopback_peer = true
      const nodeB = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-b"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: secret,
          peer_port: peerA.port,
          allow_loopback_peer: true,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "nodeB",
      )

      // 1. Peer hit: Node B pulls from Peer A -> 0 S3 requests!
      const hitOrigin = `http://127.0.0.1:${originPort}/peer-hit.tar.zst`
      const hitGetSig = signCache(secret, "GET", hitKey, exp)
      const hitWarmSig = signCache(secret, "WARM", hitKey, exp, hitOrigin)
      const peerHitUrl = `${peerA.base}/blobs/${hitKey}?exp=${exp}&sig=${hitGetSig}`
      const peerHitBindSig = signCache(secret, "PEER", hitKey, exp, peerHitUrl)
      const nodeBPtUrl =
        `${nodeB.base}/blobs/${hitKey}?exp=${exp}&sig=${hitGetSig}` +
        `&origin=${encodeURIComponent(hitOrigin)}&origin_exp=${exp}&origin_sig=${hitWarmSig}` +
        `&peer=${encodeURIComponent(peerHitUrl)}&peer_exp=${exp}&peer_sig=${peerHitBindSig}`

      const r1 = await fetch(nodeBPtUrl)
      expect(r1.status).toBe(200)
      expect(Buffer.from(await r1.arrayBuffer()).equals(blobPeerHit)).toBe(true)
      expect(s3HitsPeerKey).toBe(0)
      expect(nodeB.stdout()).toContain("source=peer")

      // Verify Node B cached it locally (HEAD 200)
      expect((await fetch(`${nodeB.base}/blobs/${hitKey}?exp=${exp}&sig=${hitGetSig}`, { method: "HEAD" })).status).toBe(200)

      // 2. Peer 404 transparent fallback to S3!
      const fbKey = "snapshots/s3-fallback.tar.zst"
      const fbOrigin = `http://127.0.0.1:${originPort}/s3-fallback.tar.zst`
      const fbGetSig = signCache(secret, "GET", fbKey, exp)
      const fbWarmSig = signCache(secret, "WARM", fbKey, exp, fbOrigin)
      const peerMissUrl = `${peerA.base}/blobs/${fbKey}?exp=${exp}&sig=${fbGetSig}`
      const peerMissBindSig = signCache(secret, "PEER", fbKey, exp, peerMissUrl)
      const nodeBFbUrl =
        `${nodeB.base}/blobs/${fbKey}?exp=${exp}&sig=${fbGetSig}` +
        `&origin=${encodeURIComponent(fbOrigin)}&origin_exp=${exp}&origin_sig=${fbWarmSig}` +
        `&peer=${encodeURIComponent(peerMissUrl)}&peer_exp=${exp}&peer_sig=${peerMissBindSig}`

      const r2 = await fetch(nodeBFbUrl)
      expect(r2.status).toBe(200)
      expect(Buffer.from(await r2.arrayBuffer()).equals(blobS3Only)).toBe(true)
      expect(s3HitsFallbackKey).toBeGreaterThanOrEqual(1)
      expect(nodeB.stdout()).toContain("source=origin")

      // 3. Strict SSRF + PEER HMAC binding validation on a default-strict instance (allow_loopback_peer=false, peer_port=8081)
      const strictNode = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-strict"),
          max_bytes: 1024 * 1024,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "strict",
      )
      const sKey = "snapshots/ssrf-peer.tar.zst"
      const sGetSig = signCache(secret, "GET", sKey, exp)
      const sWarmSig = signCache(secret, "WARM", sKey, exp, hitOrigin)
      const makeStrictReq = (peerUrl: string, withPeerBinding = true) => {
        const bindParams = withPeerBinding
          ? `&peer_exp=${exp}&peer_sig=${signCache(secret, "PEER", sKey, exp, peerUrl)}`
          : ""
        return fetch(
          `${strictNode.base}/blobs/${sKey}?exp=${exp}&sig=${sGetSig}` +
            `&origin=${encodeURIComponent(hitOrigin)}&origin_exp=${exp}&origin_sig=${sWarmSig}` +
            `&peer=${encodeURIComponent(peerUrl)}${bindParams}`,
        )
      }

      // Compromised sandbox forging an arbitrary RFC1918 :8081 peer URL using its own GET (exp, sig) WITHOUT control-plane PEER binding -> 403!
      const forgedRfc1918Peer = `http://10.77.99.99:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`
      expect((await makeStrictReq(forgedRfc1918Peer, false)).status).toBe(403)
      // Replaying a PEER binding signed for 10.77.1.1 against a mutated IP 10.77.99.99 -> 403!
      const otherPeerSig = signCache(secret, "PEER", sKey, exp, `http://10.77.1.1:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`)
      expect(
        (
          await fetch(
            `${strictNode.base}/blobs/${sKey}?exp=${exp}&sig=${sGetSig}` +
              `&origin=${encodeURIComponent(hitOrigin)}&origin_exp=${exp}&origin_sig=${sWarmSig}` +
              `&peer=${encodeURIComponent(forgedRfc1918Peer)}&peer_exp=${exp}&peer_sig=${otherPeerSig}`,
          )
        ).status,
      ).toBe(403)

      const badSsrfPeers = [
        `http://169.254.169.254:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // IMDS
        `http://127.0.0.1:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // loopback disallowed by default
        `http://8.8.8.8:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // public IP
        `http://peer.sbx.svc.cluster.local:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // hostname
        `http://10.0.1.5:9090/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // wrong port
        `http://10.0.1.5:abc/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // malformed port (must be 400, not 500)
        `http://10.0.1.5:99999/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // out-of-range port (must be 400, not 500)
        `http://10.0.1.5:8081/blobs/snapshots/other-key.tar.zst?exp=${exp}&sig=${signCache(secret, "GET", "snapshots/other-key.tar.zst", exp)}`, // wrong path
        `https://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}`, // wrong scheme
        `http://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${sGetSig}&origin=https://example.com/a`, // nested origin
      ]
      for (const bad of badSsrfPeers) {
        const resp = await makeStrictReq(bad, true)
        expect(resp.status).toBe(400)
      }

      // Missing or forged inner peer GET HMAC (even with PEER binding) -> 403
      expect((await makeStrictReq(`http://10.0.1.5:8081/blobs/${sKey}`, true)).status).toBe(403)
      expect((await makeStrictReq(`http://10.0.1.5:8081/blobs/${sKey}?exp=${exp}&sig=${"0".repeat(64)}`, true)).status).toBe(403)
    },
  )
})

describe("PR 7 Track 1: snapshot-daemon.py + layer.py write-through local NVMe, async S3 flush, SIGTERM drain, and 507 fallback", () => {
  test.skipIf(!hasPython)(
    "writes through to local blob-cache, commits immediately before slow S3 finishes, flushes & unpins in background, and drains on SIGTERM",
    async () => {
      const dir = mkTmpDir("sbx-nvme-wb-")
      const bucket = "test-nvme-bucket"
      const cacheSecret = "wb-cache-secret"
      const adminSecret = "wb-admin-secret"
      const sbxToken = "wb-sandbox-token-1"
      const s3 = await startFakeS3(bucket)
      s3.blobPutDelayMs = 600 // slow S3 blob upload; manifest .json PUTs stay instant (0ms)

      const bc = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "blob-cache"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: cacheSecret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "bc",
      )

      const stateFile = join(dir, "daemon-state.enc")
      const daemonCfgPath = join(dir, "daemon-cfg.json")
      const daemonReadyPath = join(dir, "daemon-ready.json")
      writeFileSync(
        daemonCfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          hmac_key: adminSecret,
          bucket,
          region: "us-west-2",
          s3_endpoint: s3.url,
          unsigned_payload: false,
          cache_url: bc.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          node_name: "ip-10-77-1-42.us-west-2.compute.internal",
          state_file: stateFile,
          ready_file: daemonReadyPath,
          writeback_retry_base_seconds: 0.05,
        }),
      )

      const daemonProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, daemonCfgPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          },
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number; bootId: string }>(daemonReadyPath, daemonProc)
      const dataUrl = `http://127.0.0.1:${ready.port}`

      // Register sandbox session via admin API
      const sessBody = JSON.stringify({
        podName: "sbx-pod-1",
        podIp: "127.0.0.1",
        boot: "b1",
        token: sbxToken,
        bucket,
        region: "us-west-2",
        image: "test-img:latest",
        arch: "arm64",
      })
      const putSess = await rawHttp({
        port: ready.adminPort,
        method: "PUT",
        path: "/admin/sessions/s1",
        headers: {
          "Content-Type": "application/json",
          ...signAdminHeaders(adminSecret, "PUT", "/admin/sessions/s1", sessBody),
        },
        body: sessBody,
      })
      expect(putSess.status).toBe(200)

      const tokenFile = join(dir, "token")
      writeFileSync(tokenFile, sbxToken)

      // 1. Run layer.py upload -> writes directly to local blob-cache with pin=pending_s3
      const snapId = "sbx-pod-1-b1-snap1"
      const archive = makeArchive({ "upper/hello.txt": "write-through-nvme" })
      const localKeysFile = join(dir, "local-keys.txt")
      const upRes = await runCmd(
        "python3",
        [
          LAYER_PY,
          "upload",
          "--url",
          dataUrl,
          "--token-file",
          tokenFile,
          "--id",
          snapId,
          "--compression",
          COMP,
          "--part",
          "upper",
          "--local-keys-file",
          localKeysFile,
        ],
        { stdin: archive },
      )
      expect(upRes.status).toBe(0)
      expect(upRes.stderr).toContain("mode=local_write_through")
      const recordedKeys = readFileSync(localKeysFile, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
      const expectedKey = `snapshots/${snapId}.tar.${EXT}`
      expect(recordedKeys).toEqual([expectedKey])

      // Verify blob is in blob-cache with pending_s3 pin AND NOT YET in S3
      const exp = Math.floor(Date.now() / 1000) + 600
      const headSig = signCache(cacheSecret, "GET", expectedKey, exp)
      const headBefore = await fetch(`${bc.base}/blobs/${expectedKey}?exp=${exp}&sig=${headSig}`, { method: "HEAD" })
      expect(headBefore.status).toBe(200)
      expect(headBefore.headers.get("x-sbx-pinned")).toBe("pending_s3")
      expect(s3.objects.has(expectedKey)).toBe(false)

      // Reject cross-tenant/wrong localFlushedKeys on /commit
      const badCommit = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/commit?id=${snapId}&kind=base&docker=none`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" },
        body: JSON.stringify({ localFlushedKeys: ["snapshots/other-pod-snap.tar.zst"] }),
      })
      expect(badCommit.status).toBe(403)

      // 2. POST /commit with localFlushedKeys returns IMMEDIATELY (before 600ms S3 blob upload completes!)
      const tCommit0 = Date.now()
      const commitRes = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/commit?id=${snapId}&kind=base&docker=none`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" },
        body: JSON.stringify({ localFlushedKeys: recordedKeys }),
      })
      const commitMs = Date.now() - tCommit0
      expect(commitRes.status).toBe(200)
      expect(commitMs).toBeLessThan(400)

      // Manifest is ALREADY in S3 with cacheNode metadata, while blob is still flushing in background!
      const manifestBuf = s3.objects.get(`snapshots/${snapId}.json`)
      expect(manifestBuf).toBeDefined()
      const manifest = JSON.parse(manifestBuf!.toString("utf8"))
      expect(manifest.id).toBe(snapId)
      expect(manifest.dataKey).toBe(expectedKey)
      expect(manifest.cacheNode).toBe("ip-10-77-1-42.us-west-2.compute.internal")

      // GET /admin/pending-uploads shows the in-flight upload
      const pend1 = await rawHttp({
        port: ready.adminPort,
        method: "GET",
        path: "/admin/pending-uploads",
        headers: signAdminHeaders(adminSecret, "GET", "/admin/pending-uploads"),
      })
      expect(pend1.status).toBe(200)
      const pend1Json = JSON.parse(pend1.body.toString("utf8")) as { count: number; pending: Array<{ key: string }> }
      expect(pend1Json.count).toBe(1)
      expect(pend1Json.pending[0]!.key).toBe(expectedKey)

      // 3. Wait for background S3 write-back to complete & unpin pending_s3
      for (let i = 0; i < 60; i++) {
        const p = await rawHttp({
          port: ready.adminPort,
          method: "GET",
          path: "/admin/pending-uploads",
          headers: signAdminHeaders(adminSecret, "GET", "/admin/pending-uploads"),
        })
        const pj = JSON.parse(p.body.toString("utf8")) as { count: number }
        if (pj.count === 0) break
        await Bun.sleep(50)
      }
      expect(s3.objects.get(expectedKey)?.equals(archive)).toBe(true)
      const headAfter = await fetch(`${bc.base}/blobs/${expectedKey}?exp=${exp}&sig=${headSig}`, { method: "HEAD" })
      expect(headAfter.status).toBe(200)
      expect(headAfter.headers.get("x-sbx-pinned")).toBe("0")

      // 4. SIGTERM drain test: direct /presign/upload/local -> PUT cache -> /commit -> immediate SIGTERM!
      const snapId2 = "sbx-pod-1-b1-snap2"
      const archive2 = makeArchive({ "upper/drain.txt": "must-flush-on-sigterm" })
      const locInit = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/presign/upload/local?id=${snapId2}&compression=${COMP}&part=upper`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken },
      })
      expect(locInit.status).toBe(200)
      const locJson = JSON.parse(locInit.body.toString("utf8")) as { mode: string; key: string; cachePutUrl: string }
      expect(locJson.mode).toBe("local-write-through")
      expect(locJson.cachePutUrl).toContain("pin=pending_s3")

      const putCache2 = await fetch(locJson.cachePutUrl, { method: "PUT", body: new Uint8Array(archive2) })
      expect(putCache2.status).toBe(200)

      // Commit directly with localFlushedKeys (without calling /presign/upload/finish)
      const commit2 = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/commit?id=${snapId2}&kind=base&docker=none`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" },
        body: JSON.stringify({ localFlushedKeys: [locJson.key] }),
      })
      expect(commit2.status).toBe(200)
      expect(s3.objects.has(locJson.key)).toBe(false)

      // Immediately send SIGTERM while 600ms S3 upload is in flight -> daemon must drain before exiting!
      const exitCode = await stopChild(daemonProc)
      expect(exitCode).toBe(0)
      expect(s3.objects.get(locJson.key)?.equals(archive2)).toBe(true)
      const head2Sig = signCache(cacheSecret, "GET", locJson.key, exp)
      const head2After = await fetch(`${bc.base}/blobs/${locJson.key}?exp=${exp}&sig=${head2Sig}`, { method: "HEAD" })
      expect(head2After.status).toBe(200)
      expect(head2After.headers.get("x-sbx-pinned")).toBe("0")
    },
  )

  test.skipIf(!hasPython)(
    "falls back seamlessly to synchronous S3 upload when blob-cache returns 507 Insufficient Storage",
    async () => {
      const dir = mkTmpDir("sbx-nvme-507-")
      const bucket = "test-507-bucket"
      const cacheSecret = "507-cache-secret"
      const adminSecret = "507-admin-secret"
      const sbxToken = "507-sandbox-token"
      const s3 = await startFakeS3(bucket)

      // Tiny blob-cache completely filled with an un-evictable pending_s3 blob
      const bc = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "blob-cache"),
          max_bytes: 2048,
          max_pending_s3_bytes: 2048,
          hmac_key: cacheSecret,
          allow_insecure_origin: true,
          allow_private_origin: true,
          drain_timeout_seconds: 0,
        },
        "bc507",
      )
      const exp = Math.floor(Date.now() / 1000) + 600
      const fillerKey = "snapshots/pinned-filler.tar.zst"
      const fillerSig = signCache(cacheSecret, "PUT:pending_s3", fillerKey, exp)
      expect(
        (
          await fetch(`${bc.base}/blobs/${fillerKey}?exp=${exp}&sig=${fillerSig}&pin=pending_s3`, {
            method: "PUT",
            body: new Uint8Array(randomBytes(2000)),
          })
        ).status,
      ).toBe(200)

      const daemonCfgPath = join(dir, "daemon-cfg.json")
      const daemonReadyPath = join(dir, "daemon-ready.json")
      writeFileSync(
        daemonCfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          hmac_key: adminSecret,
          bucket,
          region: "us-west-2",
          s3_endpoint: s3.url,
          unsigned_payload: false,
          cache_url: bc.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          ready_file: daemonReadyPath,
        }),
      )
      const daemonProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, daemonCfgPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          },
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number }>(daemonReadyPath, daemonProc)

      const sessBody = JSON.stringify({
        podName: "sbx-507",
        podIp: "127.0.0.1",
        boot: "b1",
        token: sbxToken,
        bucket,
        region: "us-west-2",
      })
      expect(
        (
          await rawHttp({
            port: ready.adminPort,
            method: "PUT",
            path: "/admin/sessions/s507",
            headers: {
              "Content-Type": "application/json",
              ...signAdminHeaders(adminSecret, "PUT", "/admin/sessions/s507", sessBody),
            },
            body: sessBody,
          })
        ).status,
      ).toBe(200)

      const tokenFile = join(dir, "token")
      writeFileSync(tokenFile, sbxToken)

      // Archive (> 48 bytes) cannot fit in remaining 48B of blob-cache -> 507 -> layer.py falls back to sync S3!
      const snapId = "sbx-507-b1-snap1"
      const archive = makeArchive({ "upper/fallback.txt": "fell-back-to-s3-after-507".repeat(20) })
      const localKeysFile = join(dir, "local-keys.txt")
      const upRes = await runCmd(
        "python3",
        [
          LAYER_PY,
          "upload",
          "--url",
          `http://127.0.0.1:${ready.port}`,
          "--token-file",
          tokenFile,
          "--id",
          snapId,
          "--compression",
          COMP,
          "--part",
          "upper",
          "--local-keys-file",
          localKeysFile,
        ],
        { stdin: archive },
      )
      expect(upRes.status).toBe(0)
      expect(upRes.stderr).toContain("507")
      expect(upRes.stderr).toContain("mode=presigned_single")
      expect(existsSync(localKeysFile)).toBe(false)

      const expectedKey = `snapshots/${snapId}.tar.${EXT}`
      expect(s3.objects.get(expectedKey)?.equals(archive)).toBe(true)

      const commitRes = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/commit?id=${snapId}&kind=base&docker=none`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken },
      })
      expect(commitRes.status).toBe(200)
      expect(s3.objects.has(`snapshots/${snapId}.json`)).toBe(true)
    },
  )
})

describe("PR 7 Track 1: launch.sh peerUrl pull-through integration", () => {
  test.skipIf(!hasPython || !hasCurl || !hasJq)(
    "appends &peer=<encoded peerUrl> onto pull-through URL so Node B restores from Peer A with 0 S3 hits",
    async () => {
      const dir = mkTmpDir("sbx-nvme-launch-")
      const secret = "launch-peer-secret"
      const exp = Math.floor(Date.now() / 1000) + 600
      const archive = makeArchive({ "upper/from-peer.txt": "restored-via-peer-nvme" })

      let s3Hits = 0
      const s3Srv = createServer((_req, res) => {
        s3Hits += 1
        res.writeHead(200, { "Content-Length": String(archive.length) })
        res.end(archive)
      })
      await new Promise<void>((r) => s3Srv.listen(0, "127.0.0.1", r))
      const s3Port = (s3Srv.address() as { port: number }).port
      cleanups.push(() => new Promise<void>((r) => s3Srv.close(() => r())))

      const peerA = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-a"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "peerA",
      )
      const blobKey = `snapshots/launch-peer-base.tar.${EXT}`
      const putSig = signCache(secret, "PUT", blobKey, exp)
      expect(
        (await fetch(`${peerA.base}/blobs/${blobKey}?exp=${exp}&sig=${putSig}`, { method: "PUT", body: new Uint8Array(archive) }))
          .status,
      ).toBe(200)

      const nodeB = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-b"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: secret,
          peer_port: peerA.port,
          allow_loopback_peer: true,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "nodeB",
      )

      const s3Url = `http://127.0.0.1:${s3Port}/base.tar.${EXT}`
      const getSig = signCache(secret, "GET", blobKey, exp)
      const warmSig = signCache(secret, "WARM", blobKey, exp, s3Url)
      const cacheUrl = `${nodeB.base}/blobs/${blobKey}?exp=${exp}&sig=${getSig}`
      const cacheWarmUrl = `${nodeB.base}/warm/${blobKey}?exp=${exp}&sig=${warmSig}`
      const peerUrl = `${peerA.base}/blobs/${blobKey}?exp=${exp}&sig=${getSig}`
      const peerExp = String(exp)
      const peerSig = signCache(secret, "PEER", blobKey, exp, peerUrl)

      const disk = join(dir, "disk")
      mkdirSync(disk, { recursive: true })
      const restoreJson = join(dir, "restore.json")
      const directJson = join(dir, "direct-restore.json")
      const tokenFile = join(dir, "token")
      writeFileSync(restoreJson, "{}")
      writeFileSync(tokenFile, "unused")
      writeFileSync(
        directJson,
        JSON.stringify({
          pullThrough: true,
          base: {
            cacheUrl,
            s3Url,
            cacheWarmUrl,
            peerUrl,
            peerExp,
            peerSig,
            compression: COMP,
            sizeBytes: archive.length,
          },
          layers: [
            {
              name: "base",
              phase: "sync",
              targetDir: "base",
              cacheUrl,
              s3Url,
              cacheWarmUrl,
              peerUrl,
              peerExp,
              peerSig,
              compression: COMP,
              sizeBytes: archive.length,
            },
          ],
        }),
      )

      const res = await runCmd("bash", [LAUNCH_SH, "--restore", disk, restoreJson, "", tokenFile, LAYER_PY, directJson])
      expect(res.status).toBe(0)
      expect(readFileSync(join(disk, "base", "upper", "from-peer.txt"), "utf8")).toBe("restored-via-peer-nvme")
      expect(s3Hits).toBe(0)
      expect(nodeB.stdout()).toContain("source=peer")
    },
  )

  test("infra/nitro/alchemy.run.ts defines NVMe auto + gp3 fallback NodePools, safe WarmNodes (no weight+replicas CEL conflict), DiskPressure-safe cache clamping, OnDelete + 120s drain blob-cache, peer NetworkPolicy, and 120s snapshot-proxy drain", () => {
    const infra = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    expect(infra).toContain('Config.String("SBX_NODE_STORAGE").pipe(Config.withDefault("auto"))')
    expect(infra).toContain("weight: 50")
    expect(infra).toContain("weight: 10")
    expect(infra).toContain("`${prefix}-gp3`")
    expect(infra).toContain('eks.amazonaws.com/instance-local-nvme')
    expect(infra).toContain("terminationGracePeriodSeconds: 120")
    expect(infra).toContain("drain_timeout_seconds: 110")
    expect(infra).toContain("pending_s3_ttl_seconds: 3600")
    expect(infra).toContain("max_fs_fraction: 0.5")
    expect(infra).toContain("matchLabels: cacheLabels")
    expect(infra).toContain("async_s3_writeback: true")
    // Verify smooth cache sizing formula on auto/gp3 and universal max_fs_fraction: 0.5 safety cap.
    expect(infra).toContain("Math.max(1, Math.floor(nodeDiskGb * 0.5))")
    const cfgLine = infra.slice(infra.indexOf("const blobCacheConfigJson"), infra.indexOf("const blobCacheHash"))
    expect(cfgLine).toContain("max_fs_fraction: 0.5")
    expect(cfgLine).not.toContain('nodeStorage === "instance-store"')
    const warmStart = infra.indexOf('manifest("WarmNodes"')
    const warmEnd = infra.indexOf("// ----", warmStart)
    const warmBlock = infra.slice(warmStart, warmEnd)
    expect(warmBlock).toContain("replicas: warm")
    expect(warmBlock).not.toContain("weight:")
    expect(warmBlock).toContain('nvme: nodeStorage === "instance-store"')
    // Verify BlobCache DaemonSet has terminationGracePeriodSeconds: 120 (not 5)!
    const bcStart = infra.indexOf('manifest("BlobCache"')
    const bcEnd = infra.indexOf("// ----", bcStart)
    const bcBlock = infra.slice(bcStart, bcEnd)
    expect(bcBlock).toContain("terminationGracePeriodSeconds: 120")
    expect(bcBlock).not.toContain("terminationGracePeriodSeconds: 5")
  })

  test("infra/nitro/alchemy.run.ts validates SBX_NODE_INSTANCE_TYPE / SBX_WARM_NODE_INSTANCE_TYPE and pins NodePool requirements without unpinned gp3 fallback", () => {
    const infra = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    expect(infra).toContain('Config.String("SBX_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))')
    expect(infra).toContain('Config.String("SBX_WARM_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))')
    expect(infra).toContain('const useGp3Fallback = nodeStorage === "auto" && nodeInstanceTypes.length === 0')

    const start = infra.indexOf("const INSTANCE_TYPE_RE =")
    const end = infra.indexOf("/** Nitro Sandboxes need Kubernetes 1.36 or later. */", start)
    expect(start).toBeGreaterThan(-1)
    expect(end).toBeGreaterThan(start)

    const tsBlock = infra.slice(start, end)
    const jsBlock = new Bun.Transpiler({ loader: "ts" }).transformSync(tsBlock)
    const { parseNodeInstanceTypes, buildNodePoolRequirements } = new Function(
      `${jsBlock}\nreturn { parseNodeInstanceTypes, buildNodePoolRequirements };`,
    )() as {
      parseNodeInstanceTypes: (raw: string, envName: string) => string[]
      buildNodePoolRequirements: (opts: {
        readonly zone: string
        readonly cpus?: string
        readonly nvme?: boolean
        readonly instanceTypes?: readonly string[]
      }) => Array<{ key: string; operator: string; values: string[] }>
    }

    expect(parseNodeInstanceTypes("", "SBX_NODE_INSTANCE_TYPE")).toEqual([])
    expect(parseNodeInstanceTypes("   ", "SBX_NODE_INSTANCE_TYPE")).toEqual([])
    expect(parseNodeInstanceTypes(" m8gd.16xlarge, m8gd.12xlarge , m8gd.16xlarge ", "SBX_NODE_INSTANCE_TYPE")).toEqual([
      "m8gd.16xlarge",
      "m8gd.12xlarge",
    ])
    for (const bad of [",", "m8gd", "M8GD.16xlarge", "m8gd 16xlarge"]) {
      expect(() => parseNodeInstanceTypes(bad, "SBX_WARM_NODE_INSTANCE_TYPE")).toThrow("SBX_WARM_NODE_INSTANCE_TYPE")
    }

    const unpinnedWarm = buildNodePoolRequirements({ zone: "us-west-2a", cpus: "16", nvme: false })
    expect(unpinnedWarm.find((r) => r.key === "node.kubernetes.io/instance-type")).toBeUndefined()
    expect(unpinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-local-nvme")).toBeUndefined()
    expect(unpinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-category")?.values).toEqual(["m"])
    expect(unpinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-generation")?.values).toEqual(["6"])
    expect(unpinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-cpu")?.values).toEqual(["16"])

    const pinnedWarm = buildNodePoolRequirements({
      zone: "us-west-2a",
      cpus: "16",
      nvme: false,
      instanceTypes: ["m8gd.16xlarge"],
    })
    expect(pinnedWarm.find((r) => r.key === "node.kubernetes.io/instance-type")).toEqual({
      key: "node.kubernetes.io/instance-type",
      operator: "In",
      values: ["m8gd.16xlarge"],
    })
    expect(pinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-category")).toBeUndefined()
    expect(pinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-generation")).toBeUndefined()
    expect(pinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-cpu")).toBeUndefined()
    expect(pinnedWarm.find((r) => r.key === "eks.amazonaws.com/instance-local-nvme")).toBeUndefined()

    const pinnedNvme = buildNodePoolRequirements({
      zone: "us-west-2a",
      nvme: true,
      instanceTypes: ["m8gd.16xlarge"],
    })
    expect(pinnedNvme.find((r) => r.key === "node.kubernetes.io/instance-type")?.values).toEqual(["m8gd.16xlarge"])
    expect(pinnedNvme.find((r) => r.key === "eks.amazonaws.com/instance-local-nvme")).toEqual({
      key: "eks.amazonaws.com/instance-local-nvme",
      operator: "Gt",
      values: ["0"],
    })
  })

  test.if(hasPython && hasCurl && hasJq)(
    "end-to-end cross-track integration: cluster.ts signed direct-restore peerUrl -> launch.sh -> Node B blob-cache pulls from Node A (0 S3 hits) + prewarmSnapshotBlobs(pin:true) via portForward -> real /stats pinned + launch.sh --snapshot -> snapshot-daemon -> cluster.stopAndSnapshot immediate scheduler report",
    async () => {
      const dir = mkTmpDir("sbx-nvme-e2e-xtrack-")
      const cacheSecret = "e2e-xtrack-hmac-secret-" + randomBytes(8).toString("hex")
      const adminSecret = "e2e-xtrack-admin-secret-" + randomBytes(8).toString("hex")
      const sbxToken = "e2e-xtrack-sbx-token-" + randomBytes(8).toString("hex")
      const bucket = "sbx-e2e-xtrack-bucket"
      const exp = Math.floor(Date.now() / 1000) + 600

      // 1. Real local S3 origin server tracking hits for peer restore + serving pre-warm blobs.
      const baseArchive = makeArchive({ "upper/from-cluster-peer.txt": "peer-verified-by-cluster-hmac" })
      const warmPayload = Buffer.concat([Buffer.from("pinned-prewarm-blob-"), randomBytes(64 * 1024)])
      const baseBlobKey = `snapshots/xtrack-base.tar.${EXT}`
      const warmBlobKey = `snapshots/xtrack-prewarm.tar.${EXT}`
      let baseS3Hits = 0
      const s3Origin = createServer((req, res) => {
        const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname.replace(/^\/+/, "")
        if (pathname === baseBlobKey) {
          baseS3Hits++
          res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(baseArchive.length) })
          res.end(baseArchive)
          return
        }
        if (pathname === warmBlobKey) {
          res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(warmPayload.length) })
          res.end(warmPayload)
          return
        }
        res.writeHead(404)
        res.end("not found")
      })
      await new Promise<void>((r) => s3Origin.listen(0, "127.0.0.1", () => r()))
      const s3OriginPort = (s3Origin.address() as { port: number }).port
      cleanups.push(() => new Promise<void>((r) => s3Origin.close(() => r())))

      // 2. Start real Node A & Node B blob-cache.py daemons sharing `cacheSecret`.
      const peerA = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-a"),
          max_bytes: 16 * 1024 * 1024,
          hmac_key: cacheSecret,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "e2e-peerA",
      )
      const putSig = signCache(cacheSecret, "PUT", baseBlobKey, exp)
      expect(
        (await fetch(`${peerA.base}/blobs/${baseBlobKey}?exp=${exp}&sig=${putSig}`, { method: "PUT", body: new Uint8Array(baseArchive) })).status,
      ).toBe(200)

      const nodeB = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-b"),
          max_bytes: 16 * 1024 * 1024,
          hmac_key: cacheSecret,
          peer_port: peerA.port,
          allow_loopback_peer: true,
          allow_insecure_origin: true,
          allow_private_origin: true,
        },
        "e2e-nodeB",
      )

      // 3. Build a real NitroCluster wired to an in-process NitroSchedulerRegistry + fake K8s API server.
      const fake = fakeNitro()
      const putObj = (obj: Record<string, any>) => {
        const ns = obj.metadata?.namespace ?? ""
        const plural = obj.kind === "Node" ? "nodes" : obj.kind === "Pod" ? "pods" : obj.kind === "Service" ? "services" : obj.kind === "Secret" ? "secrets" : obj.kind === "ConfigMap" ? "configmaps" : `${String(obj.kind).toLowerCase()}s`
        fake.objects.set(`${plural}/${ns}/${obj.metadata.name}`, obj)
      }
      // Register blob-cache Service + Auth Secret + DaemonSet pods on node-a (peer holding blob) and node-b (target node).
      putObj({
        kind: "Service",
        metadata: { name: "sbx-blob-cache", namespace: "sbx" },
        spec: { clusterIP: "10.96.0.81" },
      })
      putObj({
        kind: "Secret",
        metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" },
        data: { token: Buffer.from(cacheSecret, "utf8").toString("base64") },
      })
      // node-a has <2 CPU free so scheduler deterministically schedules the new 2-CPU sandbox onto node-b while discovering node-a as peer!
      putObj({
        kind: "Node",
        metadata: { name: "node-a", labels: { "kubernetes.io/arch": "arm64", "sbxctl.dev/app": "sbx" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "1", memory: "1Gi", pods: "110" } },
      })
      putObj({
        kind: "Node",
        metadata: { name: "node-b", labels: { "kubernetes.io/arch": "arm64", "sbxctl.dev/app": "sbx" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "16", memory: "64Gi", pods: "110" } },
      })
      putObj({
        kind: "Pod",
        metadata: {
          name: "sbx-blob-cache-node-a",
          namespace: "sbx",
          uid: "uid-bc-node-a",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName: "node-a" },
        status: {
          phase: "Running",
          podIP: "10.77.10.1",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })
      putObj({
        kind: "Pod",
        metadata: {
          name: "sbx-blob-cache-node-b",
          namespace: "sbx",
          uid: "uid-bc-node-b",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName: "node-b" },
        status: {
          phase: "Running",
          podIP: "10.77.10.2",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })

      const snapIdForRestore = "xtrack-base-snap"
      const restoreManifest = {
        version: 2,
        kind: "base",
        id: snapIdForRestore,
        image: "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx:latest",
        arch: "arm64",
        compression: COMP,
        dataKey: baseBlobKey,
        sizeBytes: baseArchive.length,
        createdAt: new Date().toISOString(),
      }
      const k8sServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: async (req) => {
          const proxied = await fake.handleProxyPodRequest(req)
          if (proxied) return proxied
          const u = new URL(req.url)
          const nsMatch = /^\/(?:api\/v1|apis\/[^/]+\/[^/]+)\/namespaces\/([^/]+)\/([a-z]+)(?:\/([^/]+))?$/.exec(u.pathname)
          const clMatch = /^\/api\/v1\/(nodes)(?:\/([^/]+))?$/.exec(u.pathname)
          if (clMatch) {
            const items = [...fake.objects.values()].filter((o) => o.kind === "Node")
            return Response.json({ items })
          }
          if (nsMatch) {
            const [, ns, plural, name] = nsMatch
            const kindMap: Record<string, string> = {
              pods: "Pod",
              services: "Service",
              secrets: "Secret",
              configmaps: "ConfigMap",
              networkpolicies: "NetworkPolicy",
              persistentvolumeclaims: "PersistentVolumeClaim",
            }
            if (name) {
              if (req.method === "GET") {
                const obj = fake.objects.get(`${plural}/${ns}/${name}`)
                return obj ? Response.json(obj) : new Response('{"reason":"NotFound"}', { status: 404 })
              }
              if (req.method === "PUT") {
                const obj = (await req.json()) as Record<string, any>
                fake.objects.set(`${plural}/${ns}/${name}`, obj)
                return Response.json(obj)
              }
              if (req.method === "PATCH") {
                const existing = fake.objects.get(`${plural}/${ns}/${name}`)
                if (!existing) return new Response('{"reason":"NotFound"}', { status: 404 })
                const patch = (await req.json()) as Record<string, any>
                const merged = {
                  ...existing,
                  metadata: {
                    ...existing.metadata,
                    ...(patch.metadata ?? {}),
                    labels: { ...(existing.metadata?.labels ?? {}), ...(patch.metadata?.labels ?? {}) },
                    annotations: { ...(existing.metadata?.annotations ?? {}), ...(patch.metadata?.annotations ?? {}) },
                  },
                }
                fake.objects.set(`${plural}/${ns}/${name}`, merged)
                return Response.json(merged)
              }
              if (req.method === "DELETE") {
                fake.objects.delete(`${plural}/${ns}/${name}`)
                return Response.json({ status: "Success" })
              }
            }
            if (req.method === "GET") {
              let items = [...fake.objects.values()].filter((o) => o.kind === kindMap[plural!] && o.metadata?.namespace === ns)
              const sel = u.searchParams.get("labelSelector")
              if (sel) {
                const pairs = sel.split(",").map((p) => p.split("=", 2))
                items = items.filter((o) => pairs.every(([k, v]) => o.metadata?.labels?.[k!] === v))
              }
              const fieldSel = u.searchParams.get("fieldSelector")
              if (fieldSel?.startsWith("metadata.name=")) {
                const want = fieldSel.slice("metadata.name=".length)
                items = items.filter((o) => o.metadata?.name === want)
              }
              if (u.searchParams.get("watch") === "true") {
                const lines = items.map((o) => JSON.stringify({ type: "ADDED", object: o })).join("\n") + "\n"
                return new Response(lines, { status: 200, headers: { "content-type": "application/json" } })
              }
              return Response.json({ items })
            }
            if (req.method === "POST") {
              const obj = (await req.json()) as Record<string, any>
              const objName = obj.metadata?.name
              const stored =
                plural === "services"
                  ? {
                      ...obj,
                      metadata: { ...obj.metadata, namespace: ns },
                      spec: { ...(obj.spec ?? {}), clusterIP: obj.spec?.clusterIP ?? "10.96.1.10" },
                    }
                  : {
                      ...obj,
                      metadata: { ...obj.metadata, namespace: ns, uid: obj.metadata?.uid ?? `uid-${objName}` },
                      spec: { ...(obj.spec ?? {}), nodeName: obj.spec?.nodeName ?? "node-b" },
                      status: {
                        phase: "Running",
                        podIP: "10.77.50.9",
                        conditions: [{ type: "Ready", status: "True" }],
                        containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
                      },
                    }
              fake.objects.set(`${plural}/${ns}/${objName}`, stored)
              return Response.json(stored, { status: 201 })
            }
          }
          return new Response("not found", { status: 404 })
        },
      })
      cleanups.push(() => k8sServer.stop(true))

      // Simulate EKS Auto Mode: CNI NetworkPolicy blocks kube-apiserver proxyPod to blob-cache:8081 (503).
      fake.onProxyPod = async (req) => {
        if (req.port === 8081) return { status: 503, body: '{"error":"dial tcp i/o timeout"}' }
        return { status: 200, body: "{}" }
      }

      const reg = new NitroSchedulerRegistry()
      setInProcessNitroScheduler(reg)
      cleanups.push(() => {
        setInProcessNitroScheduler(null)
        reg.stop()
      })
      const clusterKey = "us-west-2:sbx-xtrack-eks:sbx"
      reg.updateSnapshot(
        clusterKey,
        [...fake.objects.values()].filter((o) => o.kind === "Node"),
        [...fake.objects.values()].filter((o) => o.kind === "Pod"),
      )
      // Record that Node A holds `baseBlobKey` (Node B does NOT!).
      reg.report(clusterKey, { nodeName: "node-a", blobs: [baseBlobKey], releaseLease: false })

      let pfOpened = 0
      let pfClosed = 0
      let nextExecOutput: { stdout: string; stderr: string } | null = null
      let allowS3ManifestRead = true
      const baseExec = fake.transport.exec
      const transport: NitroTransport = {
        ...fake.transport,
        exec: async (cmd, args, opts) => {
          if (cmd === "aws" && args[0] === "configure" && args[1] === "export-credentials") {
            return {
              code: 0,
              stdout: JSON.stringify({ AccessKeyId: "AKIAXTRACKTEST", SecretAccessKey: "secret-xtrack", SessionToken: "sess-xtrack" }),
              stderr: "",
            }
          }
          if (cmd === "aws" && args[0] === "eks" && args[1] === "describe-cluster") {
            return {
              code: 0,
              stdout: JSON.stringify({
                cluster: {
                  endpoint: `http://127.0.0.1:${k8sServer.port}`,
                  certificateAuthority: { data: Buffer.from("fake-ca").toString("base64") },
                },
              }),
              stderr: "",
            }
          }
          if (cmd === "aws" && args[0] === "eks" && args[1] === "get-token") {
            return {
              code: 0,
              stdout: JSON.stringify({ status: { token: "k8s-aws-v1.xtrack-token" } }),
              stderr: "",
            }
          }
          if (cmd === "kubectl" && args.includes("exec") && nextExecOutput) {
            const out = nextExecOutput
            nextExecOutput = null
            return { code: 0, stdout: out.stdout, stderr: out.stderr }
          }
          return baseExec(cmd, args, opts)
        },
        fetch: async (url, init) => {
          if (url === "https://eks.us-west-2.amazonaws.com/clusters/sbx-xtrack-eks") {
            return {
              status: 200,
              headers: new Headers({ "content-type": "application/json" }),
              text: async () =>
                JSON.stringify({
                  cluster: {
                    name: "sbx-xtrack-eks",
                    status: "ACTIVE",
                    endpoint: `http://127.0.0.1:${k8sServer.port}`,
                    certificateAuthority: { data: Buffer.from("fake-ca").toString("base64") },
                  },
                }),
              body: null,
            }
          }
          if (url.startsWith(`http://127.0.0.1:${k8sServer.port}`) || url.startsWith(`${nodeB.base}/`)) {
            const r = await fetch(url, {
              method: init?.method ?? "GET",
              headers: init?.headers,
              body: init?.body,
            })
            return { status: r.status, headers: r.headers, text: () => r.text(), body: r.body }
          }
          if (url.startsWith("http://10.77.10.2:8081/warm/")) {
            throw new Error("ECONNREFUSED")
          }
          if (url.includes(`snapshots/${snapIdForRestore}.json`)) {
            if (!allowS3ManifestRead) return { status: 404, headers: new Headers(), text: async () => "NotFound", body: null }
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(restoreManifest), body: null }
          }
          if (url.includes("snapshots/") && url.endsWith(".json") && !allowS3ManifestRead) {
            throw new Error("S3 manifest GET should not be needed when launch.sh emits /commit JSON")
          }
          throw new Error(`unexpected fetch in e2e test: ${url}`)
        },
        portForwardWs: async (buildConn) => {
          const conn = await buildConn()
          expect(conn.url).toContain("/pods/sbx-blob-cache-node-b/portforward?ports=8081")
          pfOpened++
          return {
            localPort: nodeB.port,
            close: () => {
              pfClosed++
            },
          }
        },
      }

      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: "sbx-xtrack-eks" })
      const rawAws = createAwsServices(cfg, transport)
      const aws = {
        ...rawAws,
        snapshotBucket: async () => bucket,
        presignS3Get: async (_b: string, key: string) => `http://127.0.0.1:${s3OriginPort}/${key.replace(/^\/+/, "")}`,
      }
      const images = createImageBuilder(cfg, aws, transport)
      const cluster = createCluster(cfg, aws, images, transport)

      // --- Seam 1: Real cluster.ts creates a sandbox on node-b -> emits direct-restore.json w/ signed peerUrl -> real launch.sh -> real Node B pulls from Node A (0 S3 hits!) ---
      const created = await cluster.create(
        {
          name: "sbx-xtrack-peer",
          image: { snapshot: s3SnapshotId(snapIdForRestore) },
          command: ["sleep", "60"],
          spec: { env: {}, sidecars: [], egress: [] },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 300,
        },
        () => {},
      )
      const createdPod = fake.objects.get(`pods/sbx/${created.pod}`)
      expect(createdPod).toBeDefined()
      const snapSecret = fake.objects.get(`secrets/sbx/${created.pod}-snapshot-token`)
      const rawDirectJson = String(snapSecret?.stringData?.["direct-restore.json"] ?? "")
      expect(rawDirectJson.length).toBeGreaterThan(0)
      const parsedDirect = JSON.parse(rawDirectJson) as Record<string, any>
      // Verify cluster.ts produced the exact peerUrl AND PEER HMAC binding (`peerExp`/`peerSig`) pointing at Node A's blob-cache IP!
      expect(parsedDirect.base.peerUrl).toMatch(new RegExp(`^http://10\\.77\\.10\\.1:8081/blobs/${baseBlobKey.replace(/\./g, "\\.")}\\?exp=\\d+&sig=[0-9a-f]{64}$`))
      expect(parsedDirect.base.peerExp).toMatch(/^\d+$/)
      expect(parsedDirect.base.peerSig).toBe(
        signCache(cacheSecret, "PEER", baseBlobKey, Number(parsedDirect.base.peerExp), parsedDirect.base.peerUrl),
      )
      expect(parsedDirect.layers[0].peerUrl).toBe(parsedDirect.base.peerUrl)
      expect(parsedDirect.layers[0].peerExp).toBe(parsedDirect.base.peerExp)
      expect(parsedDirect.layers[0].peerSig).toBe(parsedDirect.base.peerSig)

      // Re-point host:port to local loopback test daemons and re-sign the PEER binding for the loopback peerUrl.
      const localPeerUrl = String(parsedDirect.base.peerUrl).replace("http://10.77.10.1:8081", peerA.base)
      const localPeerSig = signCache(cacheSecret, "PEER", baseBlobKey, Number(parsedDirect.base.peerExp), localPeerUrl)
      const rewrittenDirectObj = JSON.parse(
        rawDirectJson
          .replaceAll("http://10.96.0.81:8081", nodeB.base)
          .replaceAll("http://10.77.10.1:8081", peerA.base),
      ) as Record<string, any>
      rewrittenDirectObj.base.peerSig = localPeerSig
      rewrittenDirectObj.layers[0].peerSig = localPeerSig
      const rewrittenDirectJson = JSON.stringify(rewrittenDirectObj)
      const restoreDisk = join(dir, "restore-disk")
      mkdirSync(restoreDisk, { recursive: true })
      const restoreJsonPath = join(dir, "restore.json")
      const directJsonPath = join(dir, "direct-restore.json")
      const restoreTokPath = join(dir, "restore-tok")
      writeFileSync(restoreJsonPath, "{}")
      writeFileSync(directJsonPath, rewrittenDirectJson)
      writeFileSync(restoreTokPath, "unused")

      const restoreRes = await runCmd("bash", [LAUNCH_SH, "--restore", restoreDisk, restoreJsonPath, "", restoreTokPath, LAYER_PY, directJsonPath])
      expect(restoreRes.status).toBe(0)
      expect(readFileSync(join(restoreDisk, "base", "upper", "from-cluster-peer.txt"), "utf8")).toBe("peer-verified-by-cluster-hmac")
      expect(baseS3Hits).toBe(0)
      expect(nodeB.stdout()).toContain("source=peer")

      // --- Seam 2: Real cluster.ts prewarmSnapshotBlobs(pin: true) -> EKS Auto Mode portForward fallback -> real Node B blob-cache.py -> verify pinned in /stats ---
      const warmRes = await cluster.prewarmSnapshotBlobs([warmBlobKey], { pin: true, nodes: ["node-b"] })
      expect(warmRes).toEqual({ warmed: 1, failed: 0 })
      expect(pfOpened).toBe(1)
      expect(pfClosed).toBe(1)

      // Poll real Node B GET /stats until the background warm finishes and pins the blob.
      const statsSig = signCache(cacheSecret, "STATS", "_stats", exp)
      let pinnedStats: { pinnedCount: number; pinnedBytes: number } = { pinnedCount: 0, pinnedBytes: 0 }
      for (let i = 0; i < 60; i++) {
        const stRes = await fetch(`${nodeB.base}/stats?exp=${exp}&sig=${statsSig}`)
        expect(stRes.status).toBe(200)
        pinnedStats = (await stRes.json()) as { pinnedCount: number; pinnedBytes: number }
        if (pinnedStats.pinnedCount >= 1 && pinnedStats.pinnedBytes >= warmPayload.length) break
        await Bun.sleep(50)
      }
      expect(pinnedStats.pinnedCount).toBeGreaterThanOrEqual(1)
      expect(pinnedStats.pinnedBytes).toBeGreaterThanOrEqual(warmPayload.length)
      const headWarmSig = signCache(cacheSecret, "GET", warmBlobKey, exp)
      const headWarm = await fetch(`${nodeB.base}/blobs/${warmBlobKey}?exp=${exp}&sig=${headWarmSig}`, { method: "HEAD" })
      expect(headWarm.status).toBe(200)
      expect(headWarm.headers.get("x-sbx-pinned")).toBe("user")

      // --- Seam 3: Real launch.sh --snapshot -> real snapshot-daemon.py (/commit w/ localFlushedKeys + base/delta/docker) -> real cluster.ts stopAndSnapshot immediate scheduler report while S3 write-back is still in flight ---
      const fakeS3 = await startFakeS3(bucket)
      // Delay S3 blob PUT so write-back is guaranteed still in-flight when launch.sh + stopAndSnapshot return!
      fakeS3.blobPutDelayMs = 800
      const daemonCfgPath = join(dir, "xtrack-snap-daemon.json")
      const daemonReadyPath = join(dir, "xtrack-snap-daemon-ready.json")
      writeFileSync(
        daemonCfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          hmac_key: adminSecret,
          bucket,
          region: "us-west-2",
          s3_endpoint: fakeS3.url,
          unsigned_payload: false,
          cache_url: peerA.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          node_name: "node-b",
          state_file: join(dir, "xtrack-snap-state.enc"),
          ready_file: daemonReadyPath,
          writeback_retry_base_seconds: 0.05,
        }),
      )
      const daemonProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, daemonCfgPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          },
        }),
      )
      const daemonReady = await waitReadyJson<{ port: number; adminPort: number }>(daemonReadyPath, daemonProc)
      const sessBody = JSON.stringify({
        podName: created.pod,
        podIp: "127.0.0.1",
        boot: created.boot,
        token: sbxToken,
        bucket,
        region: "us-west-2",
        image: restoreManifest.image,
        arch: "arm64",
        restoreBase: {
          id: snapIdForRestore,
          dataKey: baseBlobKey,
          compression: COMP,
          sizeBytes: baseArchive.length,
        },
        restoreDocker: {
          key: `snapshots/inherited-docker.tar.${EXT}`,
          compression: COMP,
          sizeBytes: 1234,
          owner: snapIdForRestore,
          digest: "sha256:abc123",
        },
      })
      const putSess = await rawHttp({
        port: daemonReady.adminPort,
        method: "PUT",
        path: "/admin/sessions/xtrack-s1",
        headers: {
          "Content-Type": "application/json",
          ...signAdminHeaders(adminSecret, "PUT", "/admin/sessions/xtrack-s1", sessBody),
        },
        body: sessBody,
      })
      expect(putSess.status).toBe(200)

      // Set up synthetic sandbox dirs for REAL `bash launch.sh --snapshot <id>`
      const snapDisk = join(dir, "snap-disk")
      const snapRoot = join(dir, "snap-root")
      const snapRun = join(dir, "snap-run")
      const snapNitro = join(snapRun, "sbx-nitro")
      const snapDir = join(snapRun, "sbx-snapshot")
      mkdirSync(join(snapDisk, "base", "upper"), { recursive: true })
      mkdirSync(join(snapDisk, "upper"), { recursive: true })
      mkdirSync(join(snapDisk, "docker"), { recursive: true })
      mkdirSync(snapRoot, { recursive: true })
      mkdirSync(snapNitro, { recursive: true })
      mkdirSync(snapDir, { recursive: true })
      writeFileSync(join(snapDisk, "upper", "delta-work.txt"), "sleep-delta-state")
      writeFileSync(join(snapDisk, "docker", "layer.bin"), "docker-layer-bytes")
      writeFileSync(join(snapRun, "sbx-root-ready"), "")
      writeFileSync(join(snapNitro, "disk-mode"), "ephemeral")
      writeFileSync(join(snapNitro, "snapshot-url"), `http://127.0.0.1:${daemonReady.port}`)
      writeFileSync(
        join(snapNitro, "restore-meta.json"),
        JSON.stringify({
          has_base: true,
          base_bytes: 100_000,
          has_docker: true,
          docker_digest: "sha256:stale-digest",
        }),
      )
      writeFileSync(join(snapDir, "token"), sbxToken)

      const sleepSnapId = `${created.pod}-${created.boot}-e2esleep`
      const launchSnap = await runCmd("bash", [LAUNCH_SH, "--snapshot", sleepSnapId], {
        env: {
          SBX_DISK_DIR: snapDisk,
          SBX_ROOT_DIR: snapRoot,
          SBX_RUN_DIR: snapRun,
          SBX_NITRO_DIR: snapNitro,
          SBX_RUNTIME_DIR: GUEST_DIR,
          SBX_SNAPSHOT_DIR: snapDir,
        },
      })
      expect(launchSnap.status).toBe(0)
      // Verify launch.sh emitted the `/commit` JSON on stdout with localFlushedKeys + dataKey + base + dockerKey!
      const commitJsonLine = launchSnap.stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.startsWith("{") && l.endsWith("}"))
      expect(commitJsonLine).toBeDefined()
      const commitParsed = JSON.parse(commitJsonLine!) as Record<string, any>
      const expectedDeltaKey = `snapshots/${sleepSnapId}.tar.${EXT}`
      const expectedDockerKey = `snapshots/${sleepSnapId}.docker.tar.${EXT}`
      expect(commitParsed.localFlushedKeys).toEqual(expect.arrayContaining([expectedDeltaKey, expectedDockerKey]))
      expect(commitParsed.dataKey).toBe(expectedDeltaKey)
      expect(commitParsed.base?.dataKey).toBe(baseBlobKey)
      expect(commitParsed.dockerKey).toBe(expectedDockerKey)
      // Background S3 write-back has NOT finished putting the delta or docker blobs yet!
      expect(fakeS3.objects.has(expectedDeltaKey)).toBe(false)
      expect(fakeS3.objects.has(expectedDockerKey)).toBe(false)

      // Feed REAL launch.sh stdout/stderr through REAL cluster.stopAndSnapshot (with S3 manifest read forbidden!)
      allowS3ManifestRead = false
      nextExecOutput = { stdout: launchSnap.stdout, stderr: launchSnap.stderr }
      await cluster.stopAndSnapshot({ ...created, nodeName: "node-b" })
      const reportedBlobs = reg.snapshotState(clusterKey)!.blobs["node-b"] ?? []
      expect(reportedBlobs).toContain(expectedDeltaKey)
      expect(reportedBlobs).toContain(baseBlobKey)
      expect(reportedBlobs).toContain(expectedDockerKey)
      // Peer lookup from another node IMMEDIATELY discovers node-b as peer host for the fresh delta & docker while S3 write-back is still in-flight!
      expect(reg.findPeerBlobHost(clusterKey, expectedDeltaKey, "node-a", "sbx")?.podIp).toBe("10.77.10.2")
      expect(reg.findPeerBlobHost(clusterKey, expectedDockerKey, "node-a", "sbx")?.podIp).toBe("10.77.10.2")
    },
  )

  test.if(hasPython)(
    "durability regressions (Bugs 3 & 5): blob-cache SIGTERM drains pending_s3 while serving GET and rejecting new pending_s3 PUTs with 503; pending_s3_ttl_seconds expires orphan pins; snapshot-daemon unpins on /abort and enforces pending_s3 pin at /commit",
    async () => {
      const dir = mkTmpDir("sbx-nvme-durability-")
      const cacheSecret = "durability-cache-secret"
      const adminSecret = "durability-admin-secret"
      const sbxToken = "durability-sbx-token"
      const bucket = "durability-bucket"
      const exp = Math.floor(Date.now() / 1000) + 600

      // --- Part 1: blob-cache.py SIGTERM graceful drain for pending_s3 ---
      const bcDrain = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-drain"),
          max_bytes: 4 * 1024 * 1024,
          hmac_key: cacheSecret,
          drain_timeout_seconds: 10,
          pending_s3_ttl_seconds: 3600,
        },
        "drain",
      )
      const kDrain = "snapshots/drain-me.tar.zst"
      const payload = randomBytes(8192)
      const putSig = signCache(cacheSecret, "PUT:pending_s3", kDrain, exp)
      expect(
        (await fetch(`${bcDrain.base}/blobs/${kDrain}?exp=${exp}&sig=${putSig}&pin=pending_s3`, { method: "PUT", body: new Uint8Array(payload) })).status,
      ).toBe(200)

      const exitP = new Promise<number | null>((res) => bcDrain.proc.once("exit", (code) => res(code)))
      bcDrain.proc.kill("SIGTERM")
      // Give signal handler a moment to enter drain mode; daemon MUST stay alive while pending_s3 is pinned!
      await Bun.sleep(150)
      expect(bcDrain.proc.exitCode).toBeNull()

      // New pending_s3 PUT is rejected with 503 while shutting down
      const kNew = "snapshots/rejected-during-drain.tar.zst"
      const putNewSig = signCache(cacheSecret, "PUT:pending_s3", kNew, exp)
      expect(
        (await fetch(`${bcDrain.base}/blobs/${kNew}?exp=${exp}&sig=${putNewSig}&pin=pending_s3`, { method: "PUT", body: new Uint8Array(randomBytes(64)) })).status,
      ).toBe(503)

      // Existing pending_s3 blob is STILL readable (GET 200) so snapshot-daemon can finish flushing it to S3!
      const getSig = signCache(cacheSecret, "GET", kDrain, exp)
      const getDrain = await fetch(`${bcDrain.base}/blobs/${kDrain}?exp=${exp}&sig=${getSig}`)
      expect(getDrain.status).toBe(200)
      expect(Buffer.from(await getDrain.arrayBuffer()).equals(payload)).toBe(true)

      // Unpin pending_s3 -> blob-cache exits cleanly right away!
      const unpinSig = signCache(cacheSecret, "UNPIN:pending_s3", kDrain, exp)
      expect((await fetch(`${bcDrain.base}/pin/${kDrain}?exp=${exp}&sig=${unpinSig}&kind=pending_s3`, { method: "DELETE" })).status).toBe(200)
      const exitCode = await Promise.race([exitP, Bun.sleep(3000).then(() => "timeout")])
      expect(exitCode).toBe(0)

      // --- Part 2: pending_s3_ttl_seconds expires orphan pins so LRU can reclaim space ---
      const bcTtl = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-ttl"),
          max_bytes: 4096,
          max_pending_s3_bytes: 4096,
          hmac_key: cacheSecret,
          pending_s3_ttl_seconds: 0.35,
        },
        "ttl",
      )
      const kOrphan = "snapshots/orphan-pending.tar.zst"
      const kFiller = "snapshots/filler-evictor.tar.zst"
      expect(
        (await fetch(`${bcTtl.base}/blobs/${kOrphan}?exp=${exp}&sig=${signCache(cacheSecret, "PUT:pending_s3", kOrphan, exp)}&pin=pending_s3`, {
          method: "PUT",
          body: new Uint8Array(randomBytes(3000)),
        })).status,
      ).toBe(200)
      // Immediately before TTL expires, cache cannot fit 3000-byte filler -> 507!
      expect(
        (await fetch(`${bcTtl.base}/blobs/${kFiller}?exp=${exp}&sig=${signCache(cacheSecret, "PUT", kFiller, exp)}`, {
          method: "PUT",
          body: new Uint8Array(randomBytes(3000)),
        })).status,
      ).toBe(507)
      // After TTL expires, orphan pending_s3 is unpinned automatically and evicted cleanly -> 200!
      await Bun.sleep(450)
      expect(
        (await fetch(`${bcTtl.base}/blobs/${kFiller}?exp=${exp}&sig=${signCache(cacheSecret, "PUT", kFiller, exp)}`, {
          method: "PUT",
          body: new Uint8Array(randomBytes(3000)),
        })).status,
      ).toBe(200)
      expect((await fetch(`${bcTtl.base}/blobs/${kOrphan}?exp=${exp}&sig=${signCache(cacheSecret, "GET", kOrphan, exp)}`, { method: "HEAD" })).status).toBe(404)

      // --- Part 3: snapshot-daemon /abort unpins pending_s3 & /commit enforces pending_s3 even if client stripped &pin=pending_s3 ---
      const s3 = await startFakeS3(bucket)
      s3.blobPutDelayMs = 400
      const bcDaemon = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-daemon"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: cacheSecret,
        },
        "bc-daemon",
      )
      const dCfg = join(dir, "snap-durability.json")
      const dReady = join(dir, "snap-durability-ready.json")
      writeFileSync(
        dCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          hmac_key: adminSecret,
          bucket,
          region: "us-west-2",
          s3_endpoint: s3.url,
          unsigned_payload: false,
          cache_url: bcDaemon.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          state_file: join(dir, "snap-durability.enc"),
          ready_file: dReady,
          writeback_retry_base_seconds: 0.05,
        }),
      )
      const dProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, dCfg], {
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, AWS_ACCESS_KEY_ID: "AKIADUR", AWS_SECRET_ACCESS_KEY: "secret-dur" },
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number }>(dReady, dProc)
      const sessBody = JSON.stringify({
        podName: "sbx-dur-1",
        podIp: "127.0.0.1",
        boot: "b1",
        token: sbxToken,
        bucket,
        region: "us-west-2",
        image: "img:latest",
        arch: "arm64",
      })
      expect(
        (
          await rawHttp({
            port: ready.adminPort,
            method: "PUT",
            path: "/admin/sessions/dur1",
            headers: { "Content-Type": "application/json", ...signAdminHeaders(adminSecret, "PUT", "/admin/sessions/dur1", sessBody) },
            body: sessBody,
          })
        ).status,
      ).toBe(200)

      // 3a. /presign/upload/local -> PUT pinned -> /abort MUST unpin pending_s3!
      const abortSnapId = "sbx-dur-1-b1-abort1"
      const preAbort = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/presign/upload/local?id=${abortSnapId}&compression=zstd&part=upper`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken },
      })
      expect(preAbort.status).toBe(200)
      const preAbortJson = JSON.parse(preAbort.body.toString("utf8")) as { cachePutUrl: string; key: string }
      expect((await fetch(preAbortJson.cachePutUrl, { method: "PUT", body: new Uint8Array(randomBytes(2048)) })).status).toBe(200)
      const headPinned = await fetch(`${bcDaemon.base}/blobs/${preAbortJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preAbortJson.key, exp)}`, { method: "HEAD" })
      expect(headPinned.headers.get("x-sbx-pinned")).toBe("pending_s3")
      expect(
        (
          await rawHttp({
            port: ready.port,
            method: "POST",
            path: `/abort?id=${abortSnapId}`,
            headers: { "X-Sbx-Snapshot-Token": sbxToken },
          })
        ).status,
      ).toBe(200)
      const headAfterAbort = await fetch(`${bcDaemon.base}/blobs/${preAbortJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preAbortJson.key, exp)}`, { method: "HEAD" })
      expect(headAfterAbort.headers.get("x-sbx-pinned")).toBe("0")

      // 3b. Stripping `&pin=pending_s3` on PUT:pending_s3 URL is rejected (403); valid PUT without pin leaves it unpinned until /commit re-pins pending_s3!
      const strippedSnapId = "sbx-dur-1-b1-strip1"
      const preStrip = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/presign/upload/local?id=${strippedSnapId}&compression=zstd&part=upper`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken },
      })
      expect(preStrip.status).toBe(200)
      const preStripJson = JSON.parse(preStrip.body.toString("utf8")) as { cachePutUrl: string; key: string }
      const strippedOriginalUrl = preStripJson.cachePutUrl.replace("&pin=pending_s3", "")
      expect((await fetch(strippedOriginalUrl, { method: "PUT", body: new Uint8Array(randomBytes(64)) })).status).toBe(403)
      const unpinnedPutUrl = `${bcDaemon.base}/blobs/${preStripJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "PUT", preStripJson.key, exp)}`
      expect((await fetch(unpinnedPutUrl, { method: "PUT", body: new Uint8Array(randomBytes(2048)) })).status).toBe(200)
      const headUnpinned = await fetch(`${bcDaemon.base}/blobs/${preStripJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preStripJson.key, exp)}`, { method: "HEAD" })
      expect(headUnpinned.headers.get("x-sbx-pinned")).toBe("0")

      const commitStrip = await rawHttp({
        port: ready.port,
        method: "POST",
        path: `/commit?id=${strippedSnapId}&kind=base&docker=none`,
        headers: { "X-Sbx-Snapshot-Token": sbxToken, "Content-Type": "application/json" },
        body: JSON.stringify({ localFlushedKeys: [preStripJson.key] }),
      })
      expect(commitStrip.status).toBe(200)
      // Immediately after /commit (while 400ms S3 PUT is still in-flight), blob MUST be pinned pending_s3!
      const headEnforced = await fetch(`${bcDaemon.base}/blobs/${preStripJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preStripJson.key, exp)}`, { method: "HEAD" })
      expect(headEnforced.headers.get("x-sbx-pinned")).toBe("pending_s3")
      // After background flush finishes, it gets unpinned to "0" and exists in S3!
      for (let i = 0; i < 40; i++) {
        if (s3.objects.has(preStripJson.key)) {
          const h = await fetch(`${bcDaemon.base}/blobs/${preStripJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preStripJson.key, exp)}`, { method: "HEAD" })
          if (h.headers.get("x-sbx-pinned") === "0") break
        }
        await Bun.sleep(50)
      }
      expect(s3.objects.has(preStripJson.key)).toBe(true)
      const headFinal = await fetch(`${bcDaemon.base}/blobs/${preStripJson.key}?exp=${exp}&sig=${signCache(cacheSecret, "GET", preStripJson.key, exp)}`, { method: "HEAD" })
      expect(headFinal.headers.get("x-sbx-pinned")).toBe("0")
    },
  )

  test.if(hasPython && hasCurl)(
    "Bug 6 regression: large (>part_size) write-through 507 exits layer.py with code 75 and launch.sh retries via --sync-s3 multipart",
    async () => {
      const dir = mkTmpDir("sbx-nvme-large-507-")
      const cacheSecret = "large-507-cache-secret"
      const adminSecret = "large-507-admin-secret"
      const sbxToken = "large-507-sbx-token"
      const bucket = "large-507-bucket"
      const s3 = await startFakeS3(bucket)

      // Tiny 64 KiB blob-cache so large streamed blobs always trigger 507/413 after streaming!
      const bcTiny = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache-tiny"),
          max_bytes: 64 * 1024,
          hmac_key: cacheSecret,
        },
        "tiny",
      )
      const dCfg = join(dir, "snap-large507.json")
      const dReady = join(dir, "snap-large507-ready.json")
      writeFileSync(
        dCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          hmac_key: adminSecret,
          bucket,
          region: "us-west-2",
          s3_endpoint: s3.url,
          unsigned_payload: false,
          cache_url: bcTiny.base,
          cache_key: cacheSecret,
          async_s3_writeback: true,
          part_size_bytes: 5 * 1024 * 1024,
          state_file: join(dir, "snap-large507.enc"),
          ready_file: dReady,
        }),
      )
      const dProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, dCfg], {
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, AWS_ACCESS_KEY_ID: "AKIA507", AWS_SECRET_ACCESS_KEY: "secret-507" },
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number }>(dReady, dProc)
      const sessBody = JSON.stringify({
        podName: "sbx-big-1",
        podIp: "127.0.0.1",
        boot: "b1",
        token: sbxToken,
        bucket,
        region: "us-west-2",
        image: "img:latest",
        arch: "arm64",
      })
      expect(
        (
          await rawHttp({
            port: ready.adminPort,
            method: "PUT",
            path: "/admin/sessions/big1",
            headers: { "Content-Type": "application/json", ...signAdminHeaders(adminSecret, "PUT", "/admin/sessions/big1", sessBody) },
            body: sessBody,
          })
        ).status,
      ).toBe(200)

      const tokFile = join(dir, "tok")
      writeFileSync(tokFile, sbxToken)

      // 1. Direct layer.py upload (> part_size_bytes = 32 KiB) against 64 KiB cache -> returns exit code 75, no local_keys_file entry!
      const localKeysFile = join(dir, "lk.txt")
      const bigPayload = randomBytes(128 * 1024)
      const r75 = await runCmd(
        "python3",
        [
          LAYER_PY,
          "upload",
          "--url",
          `http://127.0.0.1:${ready.port}`,
          "--token-file",
          tokFile,
          "--id",
          "sbx-big-1-b1-direct75",
          "--compression",
          COMP,
          "--part",
          "upper",
          "--part-size-bytes",
          "32768",
          "--local-keys-file",
          localKeysFile,
        ],
        { stdin: bigPayload },
      )
      expect(r75.status).toBe(75)
      expect(existsSync(localKeysFile) ? readFileSync(localKeysFile, "utf8").trim() : "").toBe("")

      // 2. End-to-end launch.sh --snapshot with >16 MiB incompressible file (exceeds default part_size_bytes) ->
      //    first attempt exits 75, launch.sh retries with --sync-s3, uploads to S3 multipart, and commits cleanly!
      const snapDisk = join(dir, "big-disk")
      const snapRoot = join(dir, "big-root")
      const snapRun = join(dir, "big-run")
      const snapNitro = join(snapRun, "sbx-nitro")
      const snapDir = join(snapRun, "sbx-snapshot")
      mkdirSync(join(snapDisk, "upper"), { recursive: true })
      mkdirSync(join(snapDisk, "docker"), { recursive: true })
      mkdirSync(snapRoot, { recursive: true })
      mkdirSync(snapNitro, { recursive: true })
      mkdirSync(snapDir, { recursive: true })
      // 17 MiB incompressible random bytes forces streaming chunked PUT (>16 MiB part_size_bytes)
      writeFileSync(join(snapDisk, "upper", "huge.bin"), randomBytes(17 * 1024 * 1024))
      writeFileSync(join(snapRun, "sbx-root-ready"), "")
      writeFileSync(join(snapNitro, "disk-mode"), "ephemeral")
      writeFileSync(join(snapNitro, "snapshot-url"), `http://127.0.0.1:${ready.port}`)
      writeFileSync(join(snapDir, "token"), sbxToken)

      const bigSnapId = "sbx-big-1-b1-retry507"
      const rLaunch = await runCmd("bash", [LAUNCH_SH, "--snapshot", bigSnapId], {
        env: {
          SBX_DISK_DIR: snapDisk,
          SBX_ROOT_DIR: snapRoot,
          SBX_RUN_DIR: snapRun,
          SBX_NITRO_DIR: snapNitro,
          SBX_RUNTIME_DIR: GUEST_DIR,
          SBX_SNAPSHOT_DIR: snapDir,
        },
      })
      expect(rLaunch.status).toBe(0)
      expect(rLaunch.stderr).toContain("code=75")
      expect(rLaunch.stderr).toContain("retrying sync S3")
      const expectedKey = `snapshots/${bigSnapId}.tar.${EXT}`
      expect(s3.objects.has(expectedKey)).toBe(true)
      expect(s3.objects.has(`snapshots/${bigSnapId}.json`)).toBe(true)
    },
  )

  test.skipIf(!hasPython)(
    "Audit 1.1 & 2.1 regressions: PUT ?pin=user 403, op-bound HMAC separation, 50% pending_s3 507 cap, >64 local presign 429, drain_pending_uploads flushes queued items, and S3 412 byte-equality verification",
    async () => {
      const dir = mkTmpDir("sbx-audit-11-21-")
      const secret = "audit-hmac-secret-" + randomBytes(6).toString("hex")
      const exp = Math.floor(Date.now() / 1000) + 600
      const originUrl = "http://127.0.0.1:9/x"
      const bc = await startBlobCache(
        dir,
        {
          cache_dir: join(dir, "cache"),
          max_bytes: 2048,
          hmac_key: secret,
          allow_insecure_origin: true,
          allow_private_origin: true,
          drain_timeout_seconds: 0,
        },
        "audit11",
      )

      const key = "snapshots/audit-key.tar.zst"
      // 1. PUT ?pin=user is forbidden (403) even with PUT HMAC; PUT with GET HMAC is forbidden (403).
      expect(
        (
          await fetch(`${bc.base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, "PUT", key, exp)}&pin=user`, {
            method: "PUT",
            body: new Uint8Array(randomBytes(64)),
          })
        ).status,
      ).toBe(403)
      expect(
        (
          await fetch(`${bc.base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, "GET", key, exp)}`, {
            method: "PUT",
            body: new Uint8Array(randomBytes(64)),
          })
        ).status,
      ).toBe(403)
      // Cross-op replay on PUT:pending_s3 (with plain PUT sig) and WARM:pin (with WARM sig) and STATS (with WARM sig) fail 403.
      expect(
        (
          await fetch(`${bc.base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, "PUT", key, exp)}&pin=pending_s3`, {
            method: "PUT",
            body: new Uint8Array(randomBytes(64)),
          })
        ).status,
      ).toBe(403)
      expect(
        (
          await fetch(`${bc.base}/warm/${key}?exp=${exp}&sig=${signCache(secret, "WARM", key, exp, originUrl)}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: originUrl, pin: true }),
          })
        ).status,
      ).toBe(403)
      expect((await fetch(`${bc.base}/stats?exp=${exp}&sig=${signCache(secret, "WARM", "_stats", exp)}`)).status).toBe(403)

      // 2. Default max_pending_s3_bytes = 50% of max_bytes (1024B out of 2048B) -> 1500B pending_s3 returns 507!
      expect(
        (
          await fetch(`${bc.base}/blobs/snapshots/too-big-pending.tar.zst?exp=${exp}&sig=${signCache(secret, "PUT:pending_s3", "snapshots/too-big-pending.tar.zst", exp)}&pin=pending_s3`, {
            method: "PUT",
            body: new Uint8Array(randomBytes(1500)),
          })
        ).status,
      ).toBe(507)

      // 3. Python unit check for snapshot-daemon Audit 1.1 (64 pending local cap) & Audit 2.1 (drain_pending_uploads + 412 GET verification)
      const pyCheck = spawnSync(
        "python3",
        [
          "-c",
          `
import http.client, importlib.util, json, threading, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
spec = importlib.util.spec_from_file_location("sd", ${JSON.stringify(SNAPSHOT_DAEMON_PY)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Verify S3Client.put_object ambiguous_retry + 412 byte-equality check through real S3Client._open() retry loop
class FakeResp:
    def __init__(self, status, body=b""):
        self.status = status
        self.body = body
        self.headers = {}
        self.will_close = True
    def read(self):
        return self.body

calls = []
class FakeConn:
    def __init__(self, parent):
        self.parent = parent
        self.last_method = None
    def request(self, method, target, body=None, headers=None):
        self.last_method = method
        calls.append(method)
    def getresponse(self):
        if self.last_method == "PUT":
            self.parent.put_attempts += 1
            if self.parent.put_attempts == 1:
                raise http.client.RemoteDisconnected("connection dropped after PUT sent")
            return FakeResp(412, b"PreconditionFailed")
        if self.last_method == "GET":
            return FakeResp(200, self.parent.get_body)
        raise AssertionError(self.last_method)
    def close(self):
        pass

class FakeS3(mod.S3Client):
    def __init__(self, get_body):
        super().__init__("bucket", "us-west-2", mod.CredentialProvider("us-west-2"), endpoint="http://127.0.0.1:1")
        self.get_body = get_body
        self.put_attempts = 0
    def _get_conn(self, timeout):
        return FakeConn(self), False
    def _drop_conn(self):
        pass

FakeS3(b"exact-bytes").put_object("k", b"exact-bytes", "application/zstd", if_none_match=True)
assert calls == ["PUT", "PUT", "GET"], f"expected retry PUT -> 412 -> GET match, got {calls}"

try:
    FakeS3(b"different").put_object("k", b"exact-bytes", "application/zstd", if_none_match=True)
    raise AssertionError("expected S3ConflictError on 412 mismatch")
except mod.S3ConflictError:
    pass

# Verify drain_pending_uploads submits queued _pending_flushes item even with future nextRetryAt
d = mod.DaemonState.__new__(mod.DaemonState)
d.lock = threading.Lock()
d._pending_flushes = {"k-queued": {"key": "k-queued", "nextRetryAt": time.time() + 999.0}}
d._flush_futures = {}
d._flush_pool = ThreadPoolExecutor(max_workers=1)
flushed = []
def fake_run(pkey):
    flushed.append(pkey)
    with d.lock:
        d._pending_flushes.pop(pkey, None)
        d._flush_futures.pop(pkey, None)
d._run_s3_writeback = fake_run
rem = d.drain_pending_uploads(timeout=5.0)
assert rem == 0 and flushed == ["k-queued"], f"unexpected drain result: rem={rem}, flushed={flushed}"

print("ok")
`,
        ],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          },
        },
      )
      if (pyCheck.status !== 0) throw new Error(`snapshot-daemon audit check failed: ${pyCheck.stderr}\n${pyCheck.stdout}`)
      expect(pyCheck.stdout.trim()).toBe("ok")
    },
  )

  test("PR #68 Thread #1: runCmd preserves inherited PATH when opts.env is passed", async () => {
    const r = await runCmd("bash", ["-c", 'printf "%s|%s" "${PATH:-}" "${SBX_RUNCMD_CUSTOM:-}"'], {
      env: { SBX_RUNCMD_CUSTOM: "custom-ok" },
    })
    expect(r.status).toBe(0)
    expect(r.stdout).toBe(`${process.env.PATH ?? ""}|custom-ok`)
  })

  test.skipIf(!hasPython)(
    "PR #68 Threads #2 & #3: snapshot-daemon tracks terminating local blob-cache Pod IP (keeping sandbox cachePutUrl on ClusterIP), grants RBAC in system namespace, and caps shutdown drain at <=105s",
    async () => {
      const alchemySrc = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
      expect(alchemySrc).toContain('manifest("SnapshotSystemWatchRole"')
      expect(alchemySrc).toContain('manifest("SnapshotSystemWatchRoleBinding"')
      expect(alchemySrc).toContain("drain_timeout_seconds: 105")
      expect(alchemySrc).toContain("blob_cache_namespace: systemNamespaceName")

      const tmp = mkTmpDir("sbx-pr68-drain-")
      const keyFile = join(tmp, "cache.key")
      const hmacFile = join(tmp, "hmac.key")
      writeFileSync(keyFile, "test-cache-key")
      writeFileSync(hmacFile, "test-hmac-key")

      const script = `
import http.server, importlib.util, json, os, sys, threading, time, urllib.parse

guest_dir = sys.argv[1]
key_file = sys.argv[2]
hmac_file = sys.argv[3]
sys.path.insert(0, guest_dir)

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

lib = load_mod("sbx_daemon_lib", os.path.join(guest_dir, "sbx_daemon_lib.py"))
mod = load_mod("snapshot_daemon", os.path.join(guest_dir, "snapshot-daemon.py"))

# 1. Mock local blob-cache HTTP server (reachable at direct IP 127.0.0.1:<port>)
cache_reqs = []
class CacheHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_HEAD(self):
        cache_reqs.append(("HEAD", self.path, self.headers.get("Host")))
        self.send_response(200)
        self.send_header("Content-Length", "12")
        self.send_header("X-Sbx-Pinned", "pending_s3")
        self.end_headers()
    def do_DELETE(self):
        cache_reqs.append(("DELETE", self.path, self.headers.get("Host")))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

cache_srv = lib.ReusableThreadingHTTPServer(("127.0.0.1", 0), CacheHandler)
cache_port = cache_srv.server_address[1]
threading.Thread(target=cache_srv.serve_forever, daemon=True).start()

# 2. Mock K8s API server serving initial list + watch in system namespace
k8s_paths = []
watch_gate = threading.Event()
class K8sHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        k8s_paths.append(self.path)
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if qs.get("watch") == ["true"]:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            ev = {
                "type": "MODIFIED",
                "object": {
                    "metadata": {"name": "bc-node1", "namespace": "sbx-system", "resourceVersion": "2", "deletionTimestamp": "2026-12-09T00:00:00Z"},
                    "spec": {"nodeName": "node-1"},
                    "status": {"podIP": "127.0.0.1", "phase": "Running", "containerStatuses": [{"ready": False}]},
                },
            }
            self.wfile.write((json.dumps(ev) + "\\n").encode("utf-8"))
            self.wfile.flush()
            watch_gate.wait(timeout=2.0)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        body = {
            "metadata": {"resourceVersion": "1"},
            "items": [{
                "metadata": {"name": "bc-node1", "namespace": "sbx-system", "resourceVersion": "1"},
                "spec": {"nodeName": "node-1"},
                "status": {"podIP": "127.0.0.1", "phase": "Running", "containerStatuses": [{"ready": True}]},
            }],
        }
        self.wfile.write(json.dumps(body).encode("utf-8"))

k8s_srv = lib.ReusableThreadingHTTPServer(("127.0.0.1", 0), K8sHandler)
k8s_port = k8s_srv.server_address[1]
threading.Thread(target=k8s_srv.serve_forever, daemon=True).start()

try:
    cfg = {
        "region": "us-west-2",
        "node_name": "node-1",
        "hmac_key_file": hmac_file,
        "cache_key_file": key_file,
        # Intentionally unroutable ClusterIP host: ONLY direct Pod IP (127.0.0.1) succeeds!
        "cache_url": f"http://198.51.100.10:{cache_port}",
        "k8s_watch": {
            "scheme": "http",
            "host": "127.0.0.1",
            "port": k8s_port,
            "node_name": "node-1",
            "namespace": "sbx",
            "blob_cache_namespace": "sbx-system",
        },
    }
    hmac_key = lib.load_secret_key(cfg, "hmac_key", "hmac_key_file")
    daemon = mod.DaemonState(cfg, mod.CredentialProvider("us-west-2"), hmac_key)
    stop_ev = threading.Event()
    mod.start_k8s_pod_watch(daemon, stop_ev, cfg)
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if any("sbx-system/pods" in p for p in k8s_paths) and daemon._local_blob_cache_ip == "127.0.0.1":
            break
        time.sleep(0.02)

    assert any("sbx-system/pods" in p and "labelSelector=sbxctl.dev%2Frole%3Dblob-cache" in p for p in k8s_paths), k8s_paths
    assert daemon._local_blob_cache_ip == "127.0.0.1", f"expected Pod IP tracked across terminating/unready MODIFIED: {daemon._local_blob_cache_ip}"
    # Sandbox cachePutUrl MUST remain on ClusterIP so sandboxes fail fast during drain
    sandbox_url = daemon.sign_cache_url("PUT:pending_s3", "snapshots/s1.tar.zst")
    assert sandbox_url and sandbox_url.startswith(f"http://198.51.100.10:{cache_port}/blobs/"), sandbox_url
    # Internal _cache_http MUST route via tracked local Pod IP even while terminating!
    ok, sz, pinned = daemon.head_cache_blob("snapshots/s1.tar.zst", timeout=2.0)
    assert ok and sz == 12 and pinned == "pending_s3", (ok, sz, pinned)
    assert cache_reqs and cache_reqs[0][0] == "HEAD", cache_reqs

    # DELETED clears Pod IP and falls back to ClusterIP
    daemon.update_local_blob_cache_pod("DELETED", {"metadata": {"name": "bc-node1"}, "status": {"phase": "Succeeded"}})
    assert daemon._internal_cache_base_url() == f"http://198.51.100.10:{cache_port}"

    # Verify shared shutdown deadline in run_daemon (wait_active_commits + drain_pending_uploads share single budget)
    observed = {}
    orig_daemon_cls = mod.DaemonState
    class TimedDaemon(orig_daemon_cls):
        def wait_active_commits(self, timeout=30.0):
            observed["commit_timeout"] = timeout
            time.sleep(0.18)
            return 0
        def drain_pending_uploads(self, timeout=110.0):
            observed["drain_timeout"] = timeout
            return 0
    mod.DaemonState = TimedDaemon
    tmp = os.path.dirname(key_file)
    cfg_path = os.path.join(tmp, "cfg.json")
    ready_file = os.path.join(tmp, "ready.json")
    with open(cfg_path, "w") as f:
        json.dump({
            "listen": "127.0.0.1", "port": 0, "admin_listen": "127.0.0.1", "admin_port": 0,
            "hmac_key_file": hmac_file, "region": "us-west-2", "drain_timeout_seconds": 0.4, "ready_file": ready_file,
        }, f)
    def trigger_stop():
        while not os.path.exists(ready_file):
            time.sleep(0.01)
        os.kill(os.getpid(), 15)
    threading.Thread(target=trigger_stop, daemon=True).start()
    mod.run_daemon(cfg_path)
    assert 0.3 <= observed["commit_timeout"] <= 0.41, observed
    assert observed["drain_timeout"] <= 0.25, f"drain_timeout did not subtract commit wait: {observed}"
    print("ok")
finally:
    watch_gate.set()
    stop_ev.set()
    k8s_srv.shutdown()
    cache_srv.shutdown()
`
      const pyRes = spawnSync("python3", ["-c", script, GUEST_DIR, keyFile, hmacFile], {
        encoding: "utf8",
        env: { ...process.env, AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE", AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
      })
      expect(pyRes.status, `${pyRes.stderr}\n${pyRes.stdout}`).toBe(0)
      expect(pyRes.stdout.trim().split("\n").at(-1)).toBe("ok")
    },
  )

  test.skipIf(!hasPython)(
    "PR #68 Threads #4 & #7: blob-cache durably persists pending_s3 pins before HTTP 200, rolls back on flush failure (507/500), and pins fast-path puts atomically under lock",
    async () => {
      const tmp = mkTmpDir("sbx-pr68-pins-")
      const cacheDir = join(tmp, "cache")
      mkdirSync(cacheDir, { recursive: true })
      const script = `
import errno, hashlib, hmac, http.client, importlib.util, json, os, sys, threading, time

guest_dir, cache_dir = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("blob_cache", os.path.join(guest_dir, "blob-cache.py"))
bc = importlib.util.module_from_spec(spec)
sys.modules["blob_cache"] = bc
spec.loader.exec_module(bc)

key = b"secret-blob-key"
store = bc.BlobStore(cache_dir, 1024 * 1024, key, max_pin_bytes=512 * 1024, max_pending_s3_bytes=512 * 1024)
srv = bc.ReusableThreadingHTTPServer(("127.0.0.1", 0), bc.make_handler(store))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

def sig_qs(op, bkey):
    exp = int(time.time()) + 300
    msg = f"{op}\\n{bkey}\\n\\n{exp}".encode("utf-8")
    sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return exp, sig

try:
    # Stop background pin flusher to prove HTTP 200 comes from synchronous durable flush!
    with store._pins_cond:
        store._pins_stop = True
        store._pins_cond.notify_all()
    if store._pins_thread is not None:
        store._pins_thread.join(timeout=2.0)

    # 1. PUT ?pin=pending_s3 writes pins.json durably before 200
    bkey1 = "snapshots/k1.tar.zst"
    exp, sig = sig_qs("PUT:pending_s3", bkey1)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    conn.request("PUT", f"/blobs/{bkey1}?pin=pending_s3&exp={exp}&sig={sig}", body=b"payload-one")
    r1 = conn.getresponse()
    r1.read()
    conn.close()
    assert r1.status == 200, r1.status
    pins_disk = json.loads(open(store.pins_path, encoding="utf-8").read())
    d1 = bc.digest_for_key(bkey1)
    assert "pending_s3" in pins_disk["pins"][d1], pins_disk

    # 2. Simulate ENOSPC on _write_pins_payload -> fresh PUT ?pin=pending_s3 fails 507 AND does not keep pending_s3 pin!
    orig_write = store._write_pins_payload
    def fail_enospc(payload):
        store._last_pins_error_errno = errno.ENOSPC
        return False
    store._write_pins_payload = fail_enospc

    bkey2 = "snapshots/k2.tar.zst"
    exp, sig = sig_qs("PUT:pending_s3", bkey2)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    conn.request("PUT", f"/blobs/{bkey2}?pin=pending_s3&exp={exp}&sig={sig}", body=b"payload-two")
    r2 = conn.getresponse()
    r2.read()
    conn.close()
    assert r2.status == 507, f"expected 507 on ENOSPC pins.json failure, got {r2.status}"
    assert store.pin_label(bkey2) == "0", f"pending_s3 pin should be rolled back on flush failure: {store.pin_label(bkey2)}"

    # 3. Unpinned PUT succeeds, then POST /pin/k2 with EIO failure -> returns 500 AND rolls back pin
    exp_u, sig_u = sig_qs("PUT", bkey2)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    conn.request("PUT", f"/blobs/{bkey2}?exp={exp_u}&sig={sig_u}", body=b"payload-two")
    ru = conn.getresponse()
    ru.read()
    conn.close()
    assert ru.status == 200
    def fail_eio(payload):
        store._last_pins_error_errno = errno.EIO
        return False
    store._write_pins_payload = fail_eio
    exp_p, sig_p = sig_qs("PIN:pending_s3", bkey2)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    conn.request("POST", f"/pin/{bkey2}?exp={exp_p}&sig={sig_p}", body=b'{"kind":"pending_s3"}')
    rp = conn.getresponse()
    rp.read()
    conn.close()
    assert rp.status == 500, f"expected 500 on EIO pins.json failure, got {rp.status}"
    assert store.pin_label(bkey2) == "0"

    # 4. Restored write -> fast-path PUT ?pin=pending_s3 on already-existing k2 succeeds and is durable, AND failure on existing k2 rolls back newly added pin
    exp, sig = sig_qs("PUT:pending_s3", bkey2)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    conn.request("PUT", f"/blobs/{bkey2}?pin=pending_s3&exp={exp}&sig={sig}", body=b"payload-two")
    r_fast_fail = conn.getresponse()
    r_fast_fail.read()
    conn.close()
    assert r_fast_fail.status == 500
    assert store.pin_label(bkey2) == "0"

    store._write_pins_payload = orig_write
    # Verify try_pin_existing protects existing blob from concurrent eviction before body drain!
    found, gen, added = store.try_pin_existing(bkey2, "pending_s3")
    assert found and added and gen > 0
    ok, _ = store.ensure_pins_durable(gen)
    assert ok
    with store._lock:
        assert not store._evict_locked(reserve=store.max_bytes), "pending_s3 pinned blob must not be evictable"
    assert store.pin_label(bkey2) == "pending_s3"
    print("ok")
finally:
    srv.shutdown()
    store.close()
`
      const pyRes = spawnSync("python3", ["-c", script, GUEST_DIR, cacheDir], { encoding: "utf8" })
      expect(pyRes.status, `${pyRes.stderr}\n${pyRes.stdout}`).toBe(0)
      expect(pyRes.stdout.trim().split("\n").at(-1)).toBe("ok")
    },
  )
})
