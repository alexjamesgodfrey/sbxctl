import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac } from "node:crypto"
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { access, lstat, readdir, readFile, stat, writeFile } from "node:fs/promises"
import { createServer, request as httpRequest, type IncomingMessage, type Server } from "node:http"
import { createConnection } from "node:net"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { ABOUT } from "../src/core/settings.ts"
import { layered, profileInput } from "../src/core/toml.ts"
import { base as basePlugin } from "../src/plugins/base/index.ts"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { buildClaimPayload } from "../src/providers/nitro/claim.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { resolveNitroOptions, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { NitroSchedulerRegistry } from "../src/providers/nitro/scheduler.ts"
import { buildRestoreParts, buildSnapshotSessionPayload } from "../src/providers/nitro/shared-proxies.ts"
import type { NitroTransport, SnapshotManifest } from "../src/providers/nitro/types.ts"
import { fakeNitro } from "./fake-nitro.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const NYDUS_PY = join(GUEST_DIR, "nydus.py")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")
const AGENT_PY = join(GUEST_DIR, "agent.py")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")

const NYDUS_VERSION = "v2.4.6"
const NYDUS_SHA256: Record<string, string> = {
  x64: "0647336102a9fb50490100a0bd1a6fd1ea31e063108333f3109d1881b64b08a4",
  arm64: "c23f0e87aebda171f62feecb4ed94d908dcf731be52ed5b961b667318b617164",
}

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const isLinux = process.platform === "linux"
const hasFuse = isLinux && existsSync("/dev/fuse")
const canMountFuseAndOverlay = (() => {
  if (!hasFuse || (typeof process.getuid === "function" && process.getuid() !== 0)) return false
  try {
    const fs = readFileSync("/proc/filesystems", "utf8")
    return /\bfuse\b/.test(fs) && /\boverlay\b/.test(fs)
  } catch {
    return false
  }
})()

let cachedNydusBins: { nydusd: string; nydusImage: string } | null = null

function findBinPair(dir: string): { nydusd: string; nydusImage: string } | null {
  const nd = join(dir, "nydusd")
  const ni = join(dir, "nydus-image")
  return existsSync(nd) && existsSync(ni) ? { nydusd: nd, nydusImage: ni } : null
}

function ensureTestNydusBins(): { nydusd: string; nydusImage: string } {
  if (cachedNydusBins && existsSync(cachedNydusBins.nydusd) && existsSync(cachedNydusBins.nydusImage)) {
    return cachedNydusBins
  }
  const envNd = process.env.SBX_NYDUSD_BIN?.trim()
  const envNi = process.env.SBX_NYDUS_IMAGE_BIN?.trim()
  if (envNd && envNi && existsSync(envNd) && existsSync(envNi)) {
    cachedNydusBins = { nydusd: envNd, nydusImage: envNi }
    return cachedNydusBins
  }
  const cacheDir = join(tmpdir(), `sbx-nydus-${NYDUS_VERSION}-${process.arch}`)
  for (const candDir of [
    `/tmp/nydus-${NYDUS_VERSION}/nydus-static`,
    "/usr/local/bin",
    "/usr/bin",
    join(cacheDir, "nydus-static"),
  ]) {
    const hit = findBinPair(candDir)
    if (hit) {
      cachedNydusBins = hit
      return hit
    }
  }
  if (!isLinux) throw new Error("Nydus static binaries are only supported on Linux")
  const arch = process.arch === "arm64" ? "arm64" : process.arch === "x64" ? "amd64" : ""
  const sha = NYDUS_SHA256[process.arch]
  if (!arch || !sha) throw new Error(`unsupported arch for Nydus ${NYDUS_VERSION}: ${process.arch}`)
  mkdirSync(cacheDir, { recursive: true })
  const tgz = join(cacheDir, `nydus-${NYDUS_VERSION}.tgz`)
  const url = `https://github.com/dragonflyoss/nydus/releases/download/${NYDUS_VERSION}/nydus-static-${NYDUS_VERSION}-linux-${arch}.tgz`
  const dl = spawnSync("curl", ["-fsSL", url, "-o", tgz], { encoding: "utf8", timeout: 120_000 })
  if (dl.status !== 0) {
    throw new Error(`failed downloading Nydus ${NYDUS_VERSION}: ${dl.stderr}`)
  }
  const actual = createHash("sha256").update(readFileSync(tgz)).digest("hex")
  if (actual !== sha) {
    rmSync(tgz, { force: true })
    throw new Error(`Nydus ${NYDUS_VERSION} checksum mismatch: ${actual} !== ${sha}`)
  }
  const untar = spawnSync("tar", ["-xzf", tgz, "-C", cacheDir], { encoding: "utf8" })
  if (untar.status !== 0) throw new Error(`tar extract Nydus failed: ${untar.stderr}`)
  const extracted = findBinPair(join(cacheDir, "nydus-static"))
  if (!extracted) throw new Error("extracted Nydus archive missing nydusd / nydus-image")
  cachedNydusBins = extracted
  return extracted
}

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

function trackMount(mp: string): void {
  cleanups.push(() => {
    spawnSync("umount", [mp], { stdio: "ignore" })
    if (existsSync("/proc/mounts") && readFileSync("/proc/mounts", "utf8").includes(` ${mp} `)) {
      spawnSync("umount", ["-l", mp], { stdio: "ignore" })
    }
  })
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

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
  } catch {
    return false
  }
  if (process.platform === "linux") {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
      const closeIdx = stat.lastIndexOf(")")
      if (closeIdx !== -1 && stat.slice(closeIdx + 2, closeIdx + 3) === "Z") return false
    } catch {
      // already exited/reaped
    }
  }
  return true
}

function trackPid(pid: number): void {
  if (!Number.isInteger(pid) || pid <= 1) return
  cleanups.push(() => {
    if (!isPidAlive(pid)) return
    try {
      process.kill(pid, "SIGTERM")
    } catch {
      return
    }
    const deadline = Date.now() + 1500
    while (Date.now() < deadline && isPidAlive(pid)) {
      Bun.sleepSync(20)
    }
    if (isPidAlive(pid)) {
      try {
        process.kill(pid, "SIGKILL")
      } catch {
        // ignore
      }
    }
  })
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
  return { "X-Sbx-Timestamp": ts, "X-Sbx-Signature": sig }
}

async function waitReadyPort(path: string, child: ChildProcess, timeoutMs = 8000): Promise<number> {
  let stderr = ""
  child.stderr?.on("data", (d) => (stderr += String(d)))
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`process exited early (code=${child.exitCode}): ${stderr}`)
    if (existsSync(path)) {
      const port = Number(readFileSync(path, "utf8").trim())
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
    if (child.exitCode !== null) throw new Error(`daemon exited early (code=${child.exitCode}): ${stderr}`)
    if (existsSync(path)) {
      try {
        return JSON.parse(readFileSync(path, "utf8")) as T
      } catch {
        // retry
      }
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready json ${path}; stderr=${stderr}`)
}

async function runCmd(
  bin: string,
  args: string[],
  opts: { env?: Record<string, string>; stdin?: string | Buffer; timeoutMs?: number } = {},
): Promise<{ status: number; stdout: string; stderr: string }> {
  return await new Promise((resolveDone, reject) => {
    const child = spawn(bin, args, {
      env: opts.env ?? (process.env as Record<string, string>),
      stdio: ["pipe", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    let timer: ReturnType<typeof setTimeout> | undefined
    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        child.kill("SIGKILL")
        reject(new Error(`command timed out after ${opts.timeoutMs}ms: ${bin} ${args.join(" ")}`))
      }, opts.timeoutMs)
    }
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", (err) => {
      if (timer) clearTimeout(timer)
      reject(err)
    })
    child.on("close", (code) => {
      if (timer) clearTimeout(timer)
      resolveDone({ status: code ?? 1, stdout, stderr })
    })
    if (opts.stdin !== undefined) child.stdin.end(opts.stdin)
    else child.stdin.end()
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
      { host: "127.0.0.1", port: opts.port, method: opts.method ?? "GET", path: opts.path, headers, agent: false },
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
    if (bodyBuf !== undefined && bodyBuf.length > 0) req.write(bodyBuf)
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
      allow_insecure_origin: true,
      allow_private_origin: true,
      allow_loopback_peer: true,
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

interface RangeFakeS3State {
  objects: Map<string, Buffer>
  contentTypes: Map<string, string>
  rangeGets: number
  fullGets: number
  bytesServed: number
  requests: Array<{ method: string; key: string; range: string | null }>
  url: string
  close: () => Promise<void>
}

function parseHttpRange(header: string, total: number): [number, number] | null {
  const m = /^bytes=(\d*)-(\d*)$/i.exec(header.trim())
  if (!m) return null
  if (!m[1] && m[2]) {
    const suffix = Number(m[2])
    if (!Number.isFinite(suffix) || suffix <= 0) return null
    const start = Math.max(0, total - suffix)
    return [start, Math.max(start, total - 1)]
  }
  const start = Number(m[1] || "0")
  const end = m[2] ? Math.min(total - 1, Number(m[2])) : total - 1
  if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= total) return null
  return [start, end]
}

async function startRangeFakeS3(bucket: string): Promise<RangeFakeS3State> {
  const objects = new Map<string, Buffer>()
  const contentTypes = new Map<string, string>()
  const multiparts = new Map<string, { key: string; contentType: string; parts: Map<number, Buffer> }>()
  let mpSeq = 0
  const state: RangeFakeS3State = {
    objects,
    contentTypes,
    rangeGets: 0,
    fullGets: 0,
    bytesServed: 0,
    requests: [],
    url: "",
    close: async () => {},
  }

  const srv: Server = createServer((req, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
    const prefix = `/${bucket}/`
    const key = parsed.pathname.startsWith(prefix) ? decodeURIComponent(parsed.pathname.slice(prefix.length)) : parsed.pathname.slice(1)
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on("end", () => {
      const body = Buffer.concat(chunks)
      if (req.method === "HEAD") {
        const obj = objects.get(key)
        if (!obj) {
          res.writeHead(404)
          res.end()
          return
        }
        const etag = `"${createHash("md5").update(obj).digest("hex")}"`
        res.writeHead(200, { "Content-Length": String(obj.length), ETag: etag, "Accept-Ranges": "bytes" })
        res.end()
        return
      }
      if (req.method === "GET") {
        const rangeHdr = typeof req.headers.range === "string" ? req.headers.range : null
        state.requests.push({ method: "GET", key, range: rangeHdr })
        const obj = objects.get(key)
        if (!obj) {
          res.writeHead(404)
          res.end("not found")
          return
        }
        const etag = `"${createHash("md5").update(obj).digest("hex")}"`
        if (rangeHdr) {
          const span = parseHttpRange(rangeHdr, obj.length)
          if (!span) {
            res.writeHead(416, { "Content-Range": `bytes */${obj.length}` })
            res.end()
            return
          }
          const [start, end] = span
          const slice = obj.subarray(start, end + 1)
          state.rangeGets += 1
          state.bytesServed += slice.length
          res.writeHead(206, {
            "Content-Type": contentTypes.get(key) ?? "application/octet-stream",
            "Content-Length": String(slice.length),
            "Content-Range": `bytes ${start}-${end}/${obj.length}`,
            "Accept-Ranges": "bytes",
            ETag: etag,
          })
          res.end(slice)
          return
        }
        state.fullGets += 1
        state.bytesServed += obj.length
        res.writeHead(200, {
          "Content-Type": contentTypes.get(key) ?? "application/octet-stream",
          "Content-Length": String(obj.length),
          "Accept-Ranges": "bytes",
          ETag: etag,
        })
        res.end(obj)
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploads")) {
        mpSeq += 1
        const uploadId = `mp-${mpSeq}`
        multiparts.set(uploadId, {
          key,
          contentType: String(req.headers["content-type"] ?? "application/octet-stream"),
          parts: new Map(),
        })
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
        return
      }
      if (req.method === "PUT" && parsed.searchParams.has("uploadId")) {
        const mp = multiparts.get(parsed.searchParams.get("uploadId")!)
        if (!mp) {
          res.writeHead(404)
          res.end()
          return
        }
        mp.parts.set(Number(parsed.searchParams.get("partNumber") ?? "1"), body)
        res.writeHead(200, { ETag: `"${createHash("md5").update(body).digest("hex")}"` })
        res.end()
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploadId")) {
        const uploadId = parsed.searchParams.get("uploadId")!
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end()
          return
        }
        const ordered = [...mp.parts.entries()].sort((a, b) => a[0] - b[0]).map(([, b]) => b)
        objects.set(mp.key, Buffer.concat(ordered))
        contentTypes.set(mp.key, mp.contentType)
        multiparts.delete(uploadId)
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<CompleteMultipartUploadResult/>")
        return
      }
      if (req.method === "PUT") {
        if (req.headers["if-none-match"] === "*" && objects.has(key)) {
          res.writeHead(412)
          res.end("<Error><Code>PreconditionFailed</Code></Error>")
          return
        }
        objects.set(key, body)
        if (req.headers["content-type"]) contentTypes.set(key, String(req.headers["content-type"]))
        res.writeHead(200, { ETag: `"${createHash("md5").update(body).digest("hex")}"` })
        res.end()
        return
      }
      if (req.method === "DELETE") {
        if (parsed.searchParams.has("uploadId")) multiparts.delete(parsed.searchParams.get("uploadId")!)
        else objects.delete(key)
        res.writeHead(204)
        res.end()
        return
      }
      res.writeHead(405)
      res.end()
    })
  })

  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()))
  const addr = srv.address() as { port: number }
  state.url = `http://127.0.0.1:${addr.port}`
  state.close = () => new Promise((res) => srv.close(() => res()))
  cleanups.push(() => state.close())
  return state
}

function makeFakeS3Transport(s3Url: string, bucket: string): NitroTransport {
  const exec: NitroTransport["exec"] = async (command, args) => {
    if (command === "aws" && args[0] === "configure" && args[1] === "export-credentials") {
      return { code: 2, stdout: "", stderr: "Unknown options: export-credentials" }
    }
    if (command === "aws" && args[0] === "s3" && args[1] === "cp") {
      const s3Path = args[2] ?? ""
      const prefix = `s3://${bucket}/`
      const key = s3Path.startsWith(prefix) ? s3Path.slice(prefix.length) : s3Path
      const res = await fetch(`${s3Url}/${bucket}/${key}`)
      if (res.status === 404) return { code: 1, stdout: "", stderr: "An error occurred (404) when calling the GetObject operation: Key does not exist" }
      return { code: res.ok ? 0 : 1, stdout: await res.text(), stderr: "" }
    }
    if (command === "aws" && args[0] === "s3" && args[1] === "rm") {
      const s3Path = args[2] ?? ""
      const prefix = `s3://${bucket}/`
      const key = s3Path.startsWith(prefix) ? s3Path.slice(prefix.length) : s3Path
      const res = await fetch(`${s3Url}/${bucket}/${key}`, { method: "DELETE" })
      return { code: res.ok || res.status === 404 ? 0 : 1, stdout: "", stderr: "" }
    }
    if (command === "aws" && args[0] === "s3api" && args[1] === "delete-object") {
      const kIdx = args.indexOf("--key")
      const key = kIdx >= 0 ? args[kIdx + 1]! : ""
      const res = await fetch(`${s3Url}/${bucket}/${key}`, { method: "DELETE" })
      return { code: res.ok || res.status === 404 || res.status === 204 ? 0 : 1, stdout: "", stderr: "" }
    }
    if (command === "aws" && args[0] === "s3api" && args[1] === "list-objects-v2") {
      return { code: 0, stdout: JSON.stringify({ Contents: [] }), stderr: "" }
    }
    if (command === "aws" && args[0] === "s3api" && args[1] === "head-object") {
      const kIdx = args.indexOf("--key")
      const key = kIdx >= 0 ? args[kIdx + 1]! : ""
      const res = await fetch(`${s3Url}/${bucket}/${key}`, { method: "HEAD" })
      return { code: res.ok ? 0 : 1, stdout: res.ok ? JSON.stringify({ ContentLength: Number(res.headers.get("content-length") ?? 0) }) : "", stderr: "" }
    }
    return { code: 0, stdout: "", stderr: "" }
  }
  return {
    exec,
    sleep: (ms) => Bun.sleep(ms),
    forward: async () => 0,
    fetch: (url, init) => fetch(url, init as RequestInit),
  }
}

function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-lazy-arch-"))
  try {
    for (const [rel, data] of Object.entries(files)) {
      const dst = join(dir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, data)
    }
    const entries = Object.keys(files)
      .map((f) => f.split("/")[0])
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

describe("Nydus RAFS v6 packer, inspector, and boot extractor (nydus.py)", () => {
  if (!hasPython) return

  test("validates Option (A) prefixes and rejects unsafe path traversal prefixes", () => {
    const py = spawnSync(
      "python3",
      [
        "-c",
        `import importlib.util, sys
spec = importlib.util.spec_from_file_location("nydus", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
assert m.normalize_prefix("/work/repo/") == "work/repo"
assert m.normalize_prefix("") == ""
assert m.normalize_prefix(".") == ""
for bad in ("../escape", "work/../repo", "a\\x00b", "bad space"):
    try:
        m.normalize_prefix(bad)
    except ValueError:
        continue
    raise AssertionError(f"accepted unsafe prefix: {bad!r}")
`,
        NYDUS_PY,
      ],
      { encoding: "utf8" },
    )
    expect(py.status).toBe(0)
  })

  if (isLinux) {
    test("packs single-object RAFS v6 blobs (with Option A --prefix), excludes throwaway dirs, inspects & extracts image.boot in 1 RTT", async () => {
      const { nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-nydus-py-")
      const src = join(work, "src")
      const ovlSrc = join(work, "ovl-src")
      const imgPath = join(work, "image.nydus")
      const ovlImgPath = join(work, "ovl.nydus")
      const metaPath = join(work, "meta.json")
      const bootLocal = join(work, "local.boot")
      const bootHttp = join(work, "http.boot")

      mkdirSync(join(src, "etc"), { recursive: true })
      mkdirSync(join(src, "tmp"), { recursive: true })
      mkdirSync(join(src, "var", "cache", "apt", "archives"), { recursive: true })
      writeFileSync(join(src, "etc", "hello.txt"), "hello nydus!\n", { mode: 0o640 })
      const dupBlock = Buffer.alloc(160 * 1024)
      for (let i = 0; i < dupBlock.length; i++) dupBlock[i] = (i * 31 + 7) & 0xff
      writeFileSync(join(src, "etc", "dup-a.bin"), dupBlock)
      writeFileSync(join(src, "etc", "dup-b.bin"), dupBlock)
      writeFileSync(join(src, "etc", "orig.txt"), "shared inode data\n")
      symlinkSync("hello.txt", join(src, "etc", "hello.lnk"))
      writeFileSync(join(src, "tmp", "scratch.txt"), "ignore-me")
      writeFileSync(join(src, "var", "cache", "apt", "archives", "pkg.deb"), "ignore-deb")

      mkdirSync(join(ovlSrc, "opaque_dir"), { recursive: true })
      writeFileSync(join(ovlSrc, "repo-file.txt"), "overlay-data\n")
      symlinkSync("repo-file.txt", join(ovlSrc, "repo.lnk"))

      const pyPrep = spawnSync(
        "python3",
        [
          "-c",
          `import os, sys
src, ovl = sys.argv[1:3]
os.link(os.path.join(src, "etc", "orig.txt"), os.path.join(src, "etc", "hard.txt"))
try:
    os.setxattr(os.path.join(src, "etc", "hello.txt"), b"security.selinux", b"system_u:object_r:container_file_t:s0")
except OSError:
    pass
try:
    os.mknod(os.path.join(ovl, "old.txt"), 0o20000 | 0o000, os.makedev(0, 0))
    os.setxattr(os.path.join(ovl, "opaque_dir"), b"trusted.overlay.opaque", b"y")
    os.setxattr(os.path.join(ovl, "repo-file.txt"), b"security.selinux", b"system_u:object_r:container_file_t:s0")
except OSError:
    pass
`,
          src,
          ovlSrc,
        ],
        { encoding: "utf8" },
      )
      expect(pyPrep.status).toBe(0)

      const packBase = await runCmd("python3", [
        NYDUS_PY,
        "pack",
        "--src",
        src,
        "-o",
        imgPath,
        "--exclude-throwaway",
        "--meta-out",
        metaPath,
        "--nydus-image",
        nydusImage,
      ])
      if (packBase.status !== 0) throw new Error(`nydus pack failed: ${packBase.stderr}`)
      expect(packBase.status).toBe(0)
      const meta = JSON.parse(readFileSync(metaPath, "utf8")) as Record<string, number | string>
      expect(meta.format).toBe("nydus")
      expect(meta.sizeBytes).toBe(statSync(imgPath).size)
      expect(meta.tocFetchHintBytes).toBe(Number(meta.tocSizeBytes) + 4096)

      // Option (A): pack repo overlay with --prefix work/repo
      const packOvl = await runCmd("python3", [
        NYDUS_PY,
        "pack",
        "--src",
        ovlSrc,
        "--prefix",
        "work/repo",
        "-o",
        ovlImgPath,
        "--nydus-image",
        nydusImage,
      ])
      if (packOvl.status !== 0) throw new Error(`nydus prefix pack failed: ${packOvl.stderr}`)
      expect(packOvl.status).toBe(0)

      const insp = spawnSync("python3", [NYDUS_PY, "inspect", "--file", imgPath], { encoding: "utf8" })
      expect(insp.status).toBe(0)
      const inspObj = JSON.parse(insp.stdout) as Record<string, unknown>
      expect(inspObj.format).toBe("nydus")
      expect(inspObj.trailer).toBe("rafs.blob.toc")
      expect(inspObj.sizeBytes).toBe(meta.sizeBytes)

      const ebLocal = await runCmd("python3", [NYDUS_PY, "extract-boot", "--local-file", imgPath, "--out", bootLocal])
      expect(ebLocal.status).toBe(0)
      expect(existsSync(bootLocal)).toBe(true)
      const baseBootBytes = readFileSync(bootLocal)
      expect(baseBootBytes.includes("selinux")).toBe(false)
      expect(baseBootBytes.includes("container_file_t")).toBe(false)

      const ovlBoot = join(work, "ovl.boot")
      const ebOvl = await runCmd("python3", [NYDUS_PY, "extract-boot", "--local-file", ovlImgPath, "--out", ovlBoot])
      expect(ebOvl.status).toBe(0)
      const ovlBootBytes = readFileSync(ovlBoot)
      expect(ovlBootBytes.includes("selinux")).toBe(false)
      expect(ovlBootBytes.includes("container_file_t")).toBe(false)
      // EROFS stores trusted.overlay. prefix by index + "opaque" suffix in image.boot
      expect(ovlBootBytes.includes("opaque")).toBe(true)

      // 1-RTT HTTP Range inspect & extract-boot
      const s3 = await startRangeFakeS3("sbx-test")
      s3.objects.set("snapshots/base-1.nydus", readFileSync(imgPath))
      const urlInspect = await runCmd("python3", [NYDUS_PY, "inspect", "--url", `${s3.url}/sbx-test/snapshots/base-1.nydus`])
      expect(urlInspect.status).toBe(0)
      expect(s3.rangeGets).toBe(1)
      expect(s3.fullGets).toBe(0)

      const urlBoot = await runCmd("python3", [
        NYDUS_PY,
        "extract-boot",
        "--url",
        `${s3.url}/sbx-test/snapshots/base-1.nydus`,
        "--out",
        bootHttp,
      ])
      expect(urlBoot.status).toBe(0)
      const urlBootObj = JSON.parse(urlBoot.stdout.trim()) as Record<string, number>
      expect(urlBootObj.tocRtts).toBe(1)
      expect(s3.fullGets).toBe(0)
      expect(Buffer.compare(readFileSync(bootHttp), readFileSync(bootLocal))).toBe(0)

      // Integrity check: corrupting trailing rafs.blob.toc tar header fails loudly
      const corruptedToc = Buffer.from(readFileSync(imgPath))
      corruptedToc[corruptedToc.length - 10] = corruptedToc[corruptedToc.length - 10]! ^ 0xff
      const badPath = join(work, "bad-toc.nydus")
      writeFileSync(badPath, corruptedToc)
      const badRes = spawnSync("python3", [NYDUS_PY, "inspect", "--file", badPath], { encoding: "utf8" })
      expect(badRes.status).not.toBe(0)
    })

    test("excludes overlayfs origin xattrs on first attempt and retries malformed pax extension caused by newline xattrs", async () => {
      const { nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-nydus-xattr-nl-")

      // 1. Directory with user.kept + (when root) trusted.overlay.opaque="y" and trusted.overlay.origin containing 0x0a.
      const srcClean = join(work, "src-clean")
      const outClean = join(work, "clean.nydus")
      const bootClean = join(work, "clean.boot")
      mkdirSync(join(srcClean, "opaq"), { recursive: true })
      writeFileSync(join(srcClean, "opaq", "file.txt"), "hello\n")

      const prep1 = spawnSync(
        "python3",
        [
          "-c",
          `import os, sys
src = sys.argv[1]
os.setxattr(os.path.join(src, "opaq", "file.txt"), "user.kept", b"ok")
if hasattr(os, "geteuid") and os.geteuid() == 0:
    os.setxattr(os.path.join(src, "opaq"), "trusted.overlay.opaque", b"y")
    os.setxattr(os.path.join(src, "opaq", "file.txt"), "trusted.overlay.origin", b"\\x00\\xfb\\x01\\x01\\n\\x12\\x34")
`,
          srcClean,
        ],
        { encoding: "utf8" },
      )
      expect(prep1.status).toBe(0)

      const packClean = await runCmd("python3", [
        NYDUS_PY,
        "pack",
        "--src",
        srcClean,
        "-o",
        outClean,
        "--nydus-image",
        nydusImage,
      ])
      if (packClean.status !== 0) throw new Error(`clean pack failed: ${packClean.stderr}`)
      expect(packClean.stderr).not.toContain("retrying after malformed pax extension")

      const ebClean = await runCmd("python3", [NYDUS_PY, "extract-boot", "--local-file", outClean, "--out", bootClean])
      expect(ebClean.status).toBe(0)
      const bootCleanBytes = readFileSync(bootClean)
      expect(bootCleanBytes.includes("kept")).toBe(true)
      expect(bootCleanBytes.includes("origin")).toBe(false)
      if (typeof process.geteuid === "function" && process.geteuid() === 0) {
        expect(bootCleanBytes.includes("opaque")).toBe(true)
      }

      // 2. Custom xattr containing 0x0a triggers malformed pax extension retry fallback and excludes only the offending xattr.
      const srcFallback = join(work, "src-fallback")
      const outFallback = join(work, "fallback.nydus")
      const bootFallback = join(work, "fallback.boot")
      mkdirSync(srcFallback, { recursive: true })
      writeFileSync(join(srcFallback, "f.txt"), "data\n")

      const prep2 = spawnSync(
        "python3",
        [
          "-c",
          `import os, sys
p = os.path.join(sys.argv[1], "f.txt")
os.setxattr(p, "user.kept", b"ok")
os.setxattr(p, "user.bad_nl", b"line1\\nline2")
`,
          srcFallback,
        ],
        { encoding: "utf8" },
      )
      expect(prep2.status).toBe(0)

      const packFallback = await runCmd("python3", [
        NYDUS_PY,
        "pack",
        "--src",
        srcFallback,
        "-o",
        outFallback,
        "--nydus-image",
        nydusImage,
      ])
      if (packFallback.status !== 0) throw new Error(`fallback pack failed: ${packFallback.stderr}`)
      expect(packFallback.stderr).toContain("retrying after malformed pax extension")
      expect(packFallback.stderr).toContain("user.bad_nl")

      const inspFallback = spawnSync("python3", [NYDUS_PY, "inspect", "--file", outFallback], { encoding: "utf8" })
      expect(inspFallback.status).toBe(0)
      expect((JSON.parse(inspFallback.stdout) as { format?: string }).format).toBe("nydus")

      const ebFallback = await runCmd("python3", [NYDUS_PY, "extract-boot", "--local-file", outFallback, "--out", bootFallback])
      expect(ebFallback.status).toBe(0)
      const bootFallbackBytes = readFileSync(bootFallback)
      expect(bootFallbackBytes.includes("kept")).toBe(true)
      expect(bootFallbackBytes.includes("bad_nl")).toBe(false)
    })
  }
})

describe("blob-cache.py sparse block-cached range proxy", () => {
  if (!hasPython) return

  test("serves 1-RTT cold suffix Range GETs, hits NVMe warm ranges, coalesces 32 concurrent misses (singleflight), pulls sparse ranges from Intra-AZ peer, and promotes on full coverage", async () => {
    const work = mkTmpDir("sbx-sparse-bc-")
    const s3 = await startRangeFakeS3("sbx-bucket")

    // Build a 1.5 MiB deterministic payload (6 x 256 KiB sparse windows)
    const blob = Buffer.alloc(1536 * 1024)
    for (let i = 0; i < blob.length; i += 4) {
      blob.writeUInt32LE((i * 2654435761) >>> 0, i)
    }
    const key = "snapshots/sparse-test.nydus"
    s3.objects.set(key, blob)

    const dirA = join(work, "nodeA")
    const dirB = join(work, "nodeB")
    mkdirSync(dirA, { recursive: true })
    mkdirSync(dirB, { recursive: true })
    const secret = "test-shared-secret"
    const bcA = await startBlobCache(dirA, { cache_dir: dirA, hmac_key: secret, max_bytes: 32 * 1024 * 1024 }, "nodeA")
    const bcB = await startBlobCache(dirB, { cache_dir: dirB, hmac_key: secret, max_bytes: 32 * 1024 * 1024, peer_port: bcA.port }, "nodeB")

    const exp = Math.floor(Date.now() / 1000) + 300
    const originUrl = `${s3.url}/sbx-bucket/${key}`
    const getSig = signCache(secret, "GET", key, exp)
    const warmSig = signCache(secret, "WARM", key, exp, originUrl)

    // 1. Cold suffix Range GET on Node A -> 1 RTT to S3, fullGets == 0, HEAD still 404
    const suffixResp = await rawHttp({
      port: bcA.port,
      path: `/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`,
      headers: { Range: "bytes=-65536" },
    })
    expect(suffixResp.status).toBe(206)
    expect(suffixResp.headers["x-sbx-cache-source"]).toBe("origin")
    expect(Buffer.compare(suffixResp.body, blob.subarray(blob.length - 65536))).toBe(0)
    expect(s3.fullGets).toBe(0)
    expect(s3.rangeGets).toBe(1)

    const headPartial = await rawHttp({ port: bcA.port, method: "HEAD", path: `/blobs/${key}?exp=${exp}&sig=${getSig}` })
    expect(headPartial.status).toBe(404)

    // 2. Warm NVMe hit on overlapping tail range -> 0 extra S3 calls
    const warmTail = await rawHttp({
      port: bcA.port,
      path: `/blobs/${key}?exp=${exp}&sig=${getSig}`,
      headers: { Range: `bytes=${blob.length - 32768}-${blob.length - 1}` },
    })
    expect(warmTail.status).toBe(206)
    expect(warmTail.headers["x-sbx-cache-source"]).toBe("sparse")
    expect(Buffer.compare(warmTail.body, blob.subarray(blob.length - 32768))).toBe(0)
    expect(s3.rangeGets).toBe(1)

    // 3. 32x concurrent requests for the same cold 256 KiB window [0..256KiB) coalesce into 1 upstream S3 Range GET
    const s3BeforeBurst = s3.rangeGets
    const burstReqs = await Promise.all(
      Array.from({ length: 32 }, (_, idx) => {
        const off = idx * 4096
        return rawHttp({
          port: bcA.port,
          path: `/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`,
          headers: { Range: `bytes=${off}-${off + 4095}` },
        })
      }),
    )
    for (let idx = 0; idx < 32; idx++) {
      expect(burstReqs[idx]!.status).toBe(206)
      expect(Buffer.compare(burstReqs[idx]!.body, blob.subarray(idx * 4096, idx * 4096 + 4096))).toBe(0)
    }
    expect(s3.rangeGets - s3BeforeBurst).toBe(1)
    expect(s3.fullGets).toBe(0)

    // 4. Intra-AZ peer sparse hit on Node B (window 0 already cached sparsely on Node A -> 0 S3 calls)
    const peerUrl = `${bcA.base}/blobs/${key}?exp=${exp}&sig=${getSig}`
    const peerSig = signCache(secret, "PEER", key, exp, peerUrl)
    const s3BeforePeer = s3.rangeGets
    const peerResp = await rawHttp({
      port: bcB.port,
      path: `/blobs/${key}?exp=${exp}&sig=${getSig}&peer=${encodeURIComponent(peerUrl)}&peer_exp=${exp}&peer_sig=${peerSig}&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`,
      headers: { Range: "bytes=0-131071" },
    })
    expect(peerResp.status).toBe(206)
    expect(peerResp.headers["x-sbx-cache-source"]).toBe("peer")
    expect(Buffer.compare(peerResp.body, blob.subarray(0, 131072))).toBe(0)
    expect(s3.rangeGets).toBe(s3BeforePeer)

    // 5. Fill remaining middle windows on Node A and verify sparse -> complete promotion (HEAD 404 -> 200)
    for (let wStart = 256 * 1024; wStart < blob.length; wStart += 256 * 1024) {
      const wEnd = Math.min(blob.length - 1, wStart + 256 * 1024 - 1)
      const partResp = await rawHttp({
        port: bcA.port,
        path: `/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`,
        headers: { Range: `bytes=${wStart}-${wEnd}` },
      })
      expect(partResp.status).toBe(206)
      expect(Buffer.compare(partResp.body, blob.subarray(wStart, wEnd + 1))).toBe(0)
    }
    const headComplete = await rawHttp({ port: bcA.port, method: "HEAD", path: `/blobs/${key}?exp=${exp}&sig=${getSig}` })
    expect(headComplete.status).toBe(200)
    expect(Number(headComplete.headers["content-length"])).toBe(blob.length)

    // 6. Stats telemetry check
    const statsRes = await rawHttp({
      port: bcB.port,
      path: `/stats?exp=${exp}&sig=${signCache(secret, "STATS", "_stats", exp)}`,
    })
    expect(statsRes.status).toBe(200)
    const stats = JSON.parse(statsRes.body.toString("utf8")) as Record<string, number>
    expect(stats.sparseCount).toBeGreaterThanOrEqual(1)
    expect(stats.sparsePeerHits).toBeGreaterThanOrEqual(1)
  })
})

describe("Control-plane, config, and snapshot-daemon wiring for .nydus", () => {
  test("resolveNitroOptions, TOML defaults, ABOUT descriptions, image step, restore helpers, and deleteS3Snapshot work cleanly", async () => {
    expect(ABOUT["nitro.snapshot_format"]).toBeTruthy()
    expect(resolveNitroOptions({ region: "us-west-2" }).snapshotFormat).toBe("auto")
    expect(resolveNitroOptions({ region: "us-west-2", snapshotFormat: "nydus" }).snapshotFormat).toBe("nydus")
    expect(() => resolveNitroOptions({ region: "us-west-2", snapshotFormat: "invalid" as any })).toThrow()

    const parsedProfile = profileInput(
      "work",
      layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "nydus" }, ssh: { enabled: true } } } }, "work"),
    )
    expect(parsedProfile.provider?.name).toBe("nitro")
    expect(() =>
      profileInput(
        "work",
        layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "bogus" }, ssh: { enabled: true } } } }, "work"),
      ),
    ).toThrow()

    const baseSteps = basePlugin().image!({ settings: { image: [] }, provider: { name: "nitro" } } as any)
    const lazyStep = baseSteps.find((s) => s.id === "nydus")
    expect(lazyStep).toBeDefined()
    expect(lazyStep!.order).toBe(85)
    expect(lazyStep!.commands.length).toBe(1)
    expect(lazyStep!.commands[0]).toContain("/usr/local/bin/nydusd")
    expect(lazyStep!.commands[0]).toContain("/usr/local/bin/nydus-image")
    expect(lazyStep!.commands[0]).toContain("sha256sum")
    expect(lazyStep!.commands[0]).toContain("mktemp -d")
    expect(lazyStep!.commands[0]).toContain("rm -rf")
    expect(basePlugin().image!({ settings: { image: [] }, provider: { name: "docker" } } as any).find((s) => s.id === "nydus")).toBeUndefined()
    expect(basePlugin().image!({ settings: { image: [] } } as any).find((s) => s.id === "nydus")).toBeUndefined()

    const manifest: SnapshotManifest = {
      version: 2,
      kind: "base",
      id: "base-img-1",
      image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:test",
      arch: "arm64",
      compression: "zstd",
      format: "nydus",
      tocSizeBytes: 12345,
      dataKey: "snapshots/base-img-1.nydus",
      sizeBytes: 98765432,
      createdAt: "2026-01-01T00:00:00Z",
    }
    const parts = buildRestoreParts(manifest)
    expect(parts.restoreBase?.format).toBe("nydus")
    expect(parts.restoreBase?.tocSizeBytes).toBe(12345)
    expect(JSON.parse(parts.restoreJson).base).toEqual({ compression: "zstd", format: "nydus", tocSizeBytes: 12345 })

    const snapPayload = buildSnapshotSessionPayload({
      sessionId: "p-b1",
      podName: "p",
      podUid: "u",
      podIp: "10.0.0.5",
      boot: "b1",
      sandboxName: "sb",
      image: manifest.image,
      arch: "arm64",
      bucket: "bkt",
      region: "us-west-2",
      token: "tok",
      exitId: "exit-1",
      lifetimeSeconds: 3600,
      restore: manifest,
    })
    expect((snapPayload.restoreBase as any).format).toBe("nydus")
    expect((snapPayload.restoreBase as any).tocSizeBytes).toBe(12345)

    expect(buildClaimPayload({
      diskMode: "ephemeral",
      diskGib: 30,
      hosts: [],
      egressCaCrt: "",
      egressCaHash: "",
      snapshotUrl: "http://10.0.0.2:8080",
      exitId: "e1",
      restoreCompression: "zstd",
      restoreJson: "",
      restoreMetaJson: "{}",
      timeoutSeconds: 3600,
      token: "t",
      directRestoreJson: "",
      snapshotFormat: "nydus",
      env: {},
      command: ["true"],
    }).snapshotFormat).toBe("nydus")

    const s3 = await startRangeFakeS3("sbx-del-bkt")
    s3.objects.set("snapshots/orphan-nydus.nydus", Buffer.from("NYDUS_DUMMY"))
    const cfg = resolveNitroOptions({ region: "us-west-2", snapshotBucket: "sbx-del-bkt" })
    const awsSvc = createAwsServices(cfg, makeFakeS3Transport(s3.url, "sbx-del-bkt"))
    await awsSvc.deleteS3Snapshot("sbx-del-bkt", "orphan-nydus")
    expect(s3.objects.has("snapshots/orphan-nydus.nydus")).toBe(false)

    // Verify cluster.buildDirectRestoreJson propagates format, tocSizeBytes & fallbackUrls
    const fake = fakeNitro()
    setInProcessNitroScheduler(new NitroSchedulerRegistry())
    const images = createImageBuilder(cfg, awsSvc, fake.transport)
    const cluster = createCluster(cfg, awsSvc, images, fake.transport)
    try {
      const drRaw = await cluster.buildDirectRestoreJson(
        "sbx-bkt",
        manifest,
        { url: "http://10.0.0.9:8081", key: "cache-sec" },
        [
          {
            name: "repo-ovl",
            phase: "sync",
            targetDir: "/work/repo",
            dataKey: "overlays/repo-1.nydus",
            compression: "zstd",
            sizeBytes: 55555,
            format: "nydus",
            tocSizeBytes: 2048,
            fallbackDataKey: "overlays/repo-1.tar.zst",
            fallbackCompression: "zstd",
          },
        ],
      )
      const dr = JSON.parse(drRaw) as any
      expect(dr.base.format).toBe("nydus")
      expect(dr.base.tocSizeBytes).toBe(12345)
      expect(dr.layers[1].format).toBe("nydus")
      expect(dr.layers[1].fallbackCacheUrl).toContain("/blobs/overlays/repo-1.tar.zst")
      const expM = /[?&]exp=(\d+)/.exec(dr.base.cacheUrl)
      expect(expM).toBeTruthy()
      const ttlRem = Number(expM![1]) - Math.floor(Date.now() / 1000)
      expect(ttlRem).toBeGreaterThan(600)
      expect(ttlRem).toBeLessThanOrEqual(910)
    } finally {
      cluster.dispose()
      setInProcessNitroScheduler(null)
    }
  })

  if (hasPython) {
    test("snapshot-daemon.py supports format=nydus local-write-through, tocSizeBytes, async writeback, /presign/restore, and delta inheritance", async () => {
      const work = mkTmpDir("sbx-daemon-nydus-")
      const s3 = await startRangeFakeS3("sbx-sd-bkt")
      const bcDir = join(work, "bc")
      mkdirSync(bcDir, { recursive: true })
      const cacheKey = "daemon-cache-sec"
      const adminKey = "daemon-admin-sec"
      const bc = await startBlobCache(bcDir, { cache_dir: bcDir, hmac_key: cacheKey, max_bytes: 16 * 1024 * 1024 }, "bc")

      const sdReady = join(work, "sd-ready.json")
      const sdCfg = join(work, "sd-cfg.json")
      writeFileSync(
        sdCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_port: 0,
          hmac_key: adminKey,
          s3_endpoint: s3.url,
          unsigned_payload: true,
          allow_any_peer_ip: true,
          cache_url: bc.base,
          cache_key: cacheKey,
          async_s3_writeback: true,
          ready_file: sdReady,
          region: "us-west-2",
        }),
      )
      const sdProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfg], {
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            AWS_REGION: "us-west-2",
          },
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      const ports = await waitReadyJson<{ port: number; adminPort: number }>(sdReady, sdProc)

      const tok = "a".repeat(64)
      const regBody = JSON.stringify({
        sessionId: "pod1-b1",
        podName: "pod1",
        podUid: "uid1",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sb1",
        image: "img:1",
        arch: "amd64",
        bucket: "sbx-sd-bkt",
        region: "us-west-2",
        token: tok,
        exitId: "pod1-b1-exit",
        ttlSeconds: 300,
      })
      const regRes = await rawHttp({
        port: ports.adminPort,
        method: "PUT",
        path: "/admin/sessions/pod1-b1",
        headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/pod1-b1", regBody), "Content-Type": "application/json" },
        body: regBody,
      })
      expect(regRes.status).toBe(200)

      // Reject format=nydus on part=docker
      const badDoc = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/presign/upload/local?id=pod1-b1-bad&compression=zstd&part=docker&format=nydus",
        headers: { "X-Sbx-Snapshot-Token": tok },
      })
      expect(badDoc.status).toBe(400)

      // Local write-through upload with format=nydus
      const presignLoc = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/presign/upload/local?id=pod1-b1-lazy-1&compression=zstd&part=upper&format=nydus",
        headers: { "X-Sbx-Snapshot-Token": tok },
      })
      expect(presignLoc.status).toBe(200)
      const locInfo = JSON.parse(presignLoc.body.toString("utf8")) as { key: string; contentType: string; cachePutUrl: string }
      expect(locInfo.key).toBe("snapshots/pod1-b1-lazy-1.nydus")
      expect(locInfo.contentType).toBe("application/octet-stream")

      const sampleImg = Buffer.from("NYDUS_V6\0dummy-payload-bytes-for-test")
      const putUrl = new URL(locInfo.cachePutUrl)
      const putRes = await rawHttp({
        port: Number(putUrl.port),
        method: "PUT",
        path: `${putUrl.pathname}${putUrl.search}`,
        headers: { "Content-Type": "application/octet-stream" },
        body: sampleImg,
      })
      expect(putRes.status).toBe(200)

      const finBody = JSON.stringify({ sizeBytes: sampleImg.length, tocSizeBytes: 512, localFlushed: true })
      const finRes = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/presign/upload/finish?id=pod1-b1-lazy-1&part=upper",
        headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" },
        body: finBody,
      })
      expect(finRes.status).toBe(200)

      const commitRes = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/commit?id=pod1-b1-lazy-1&kind=base",
        headers: { "X-Sbx-Snapshot-Token": tok },
      })
      expect(commitRes.status).toBe(200)
      const commitObj = JSON.parse(commitRes.body.toString("utf8")) as Record<string, unknown>
      expect(commitObj.format).toBe("nydus")
      expect(commitObj.tocSizeBytes).toBe(512)

      // Poll until async S3 writeback puts snapshots/pod1-b1-lazy-1.nydus
      const deadline = Date.now() + 5000
      while (!s3.objects.has("snapshots/pod1-b1-lazy-1.nydus") && Date.now() < deadline) await Bun.sleep(25)
      expect(s3.objects.get("snapshots/pod1-b1-lazy-1.nydus")?.toString()).toBe(sampleImg.toString())

      const manifest = JSON.parse(s3.objects.get("snapshots/pod1-b1-lazy-1.json")!.toString("utf8")) as Record<string, unknown>
      expect(manifest.format).toBe("nydus")
      expect(manifest.tocSizeBytes).toBe(512)
      expect(manifest.dataKey).toBe("snapshots/pod1-b1-lazy-1.nydus")

      // Register second session waking from pod1-b1-lazy-1 and verify /presign/restore + delta base ref
      const tok2 = "b".repeat(64)
      const reg2Body = JSON.stringify({
        sessionId: "pod2-b1",
        podName: "pod2",
        podUid: "uid2",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sb1",
        image: "img:1",
        arch: "amd64",
        bucket: "sbx-sd-bkt",
        region: "us-west-2",
        token: tok2,
        exitId: "pod2-b1-exit",
        ttlSeconds: 300,
        restoreBase: {
          id: "pod1-b1-lazy-1",
          dataKey: "snapshots/pod1-b1-lazy-1.nydus",
          compression: "zstd",
          sizeBytes: sampleImg.length,
          format: "nydus",
          tocSizeBytes: 512,
        },
      })
      expect(
        (
          await rawHttp({
            port: ports.adminPort,
            method: "PUT",
            path: "/admin/sessions/pod2-b1",
            headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/pod2-b1", reg2Body), "Content-Type": "application/json" },
            body: reg2Body,
          })
        ).status,
      ).toBe(200)

      const prRes = await rawHttp({
        port: ports.port,
        method: "GET",
        path: "/presign/restore?part=base",
        headers: { "X-Sbx-Snapshot-Token": tok2 },
      })
      expect(prRes.status).toBe(200)
      const prObj = JSON.parse(prRes.body.toString("utf8")) as Record<string, unknown>
      expect(prObj.format).toBe("nydus")
      expect(prObj.tocSizeBytes).toBe(512)
      expect(prObj.key).toBe("snapshots/pod1-b1-lazy-1.nydus")
    })
  }
})

describe("Nydus FUSE daemon, multi-lowerdir OverlayFS, and launch.sh lifecycle", () => {
  if (isLinux) {
    test("nydusd and nydus-image static binaries are present and executable", () => {
      const { nydusd, nydusImage } = ensureTestNydusBins()
      expect(existsSync(nydusd)).toBe(true)
      expect(existsSync(nydusImage)).toBe(true)
      expect(spawnSync(nydusd, ["--version"], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync(nydusImage, ["--version"], { encoding: "utf8" }).status).toBe(0)
    })
  }

  if (hasPython && hasCurl && hasJq && isLinux) {
    test("launch.sh handles /dev/fuse unavailable cleanly (uses .tar.zst fallback URL when present, fails explicitly without fallback)", async () => {
      const { nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-nofuse-fb-")
      const baseSrc = join(work, "base-src")
      const ovlSrc = join(work, "ovl-src")
      mkdirSync(join(baseSrc, "app"), { recursive: true })
      mkdirSync(ovlSrc, { recursive: true })
      writeFileSync(join(baseSrc, "app", "hello.txt"), "from-base-nydus\n")
      writeFileSync(join(ovlSrc, "repo.txt"), "from-ovl-nydus\n")

      const baseImg = join(work, "base.nydus")
      const ovlImg = join(work, "ovl.nydus")
      expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", baseSrc, "-o", baseImg, "--nydus-image", nydusImage]).status).toBe(0)
      expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", ovlSrc, "--prefix", "work/repo", "-o", ovlImg, "--nydus-image", nydusImage]).status).toBe(0)
      const baseTarFallback = makeArchive({ "upper/app/hello.txt": "from-tar-fallback\n" })
      const ovlTarFallback = makeArchive({ "repo.txt": "from-ovl-tar-fallback\n" })

      const s3 = await startRangeFakeS3("sbx-fb-bkt")
      s3.objects.set("snapshots/base-fb.nydus", readFileSync(baseImg))
      s3.objects.set(`snapshots/base-fb.${hasZstd ? "tar.zst" : "tar.gz"}`, baseTarFallback)
      s3.objects.set("overlays/ovl-fb.nydus", readFileSync(ovlImg))
      s3.objects.set(`overlays/ovl-fb.${hasZstd ? "tar.zst" : "tar.gz"}`, ovlTarFallback)

      const rt = join(work, "rt")
      mkdirSync(rt, { recursive: true })
      for (const f of ["launch.sh", "layer.py", "nydus.py"]) {
        writeFileSync(join(rt, f), readFileSync(join(GUEST_DIR, f)))
      }
      chmodSync(join(rt, "launch.sh"), 0o755)

      // Case A: .nydus without fallback URL under SBX_DISABLE_FUSE=1 fails cleanly with an actionable error
      const diskA = join(work, "diskA")
      const runA = join(work, "runA")
      const snapA = join(work, "snapA")
      const nitroA = join(work, "nitroA")
      for (const d of [diskA, runA, snapA, nitroA]) mkdirSync(d, { recursive: true })
      writeFileSync(join(snapA, "token"), "tok")
      writeFileSync(join(nitroA, "restore.json"), "{}")
      const drA = join(snapA, "direct-restore.json")
      writeFileSync(
        drA,
        JSON.stringify({
          base: { format: "nydus", compression: "zstd", sizeBytes: statSync(baseImg).size, s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.nydus` },
        }),
      )
      const rA = await runCmd(
        "bash",
        [join(rt, "launch.sh"), "--restore", diskA, join(nitroA, "restore.json"), "http://127.0.0.1:9", join(snapA, "token"), join(rt, "layer.py"), drA],
        {
          env: {
            ...process.env,
            SBX_DISK_DIR: diskA,
            SBX_ROOT_DIR: join(work, "rootA"),
            SBX_RUN_DIR: runA,
            SBX_RUNTIME_DIR: rt,
            SBX_SNAPSHOT_DIR: snapA,
            SBX_NITRO_DIR: nitroA,
            SBX_DISABLE_FUSE: "1",
          },
          timeoutMs: 15_000,
        },
      )
      expect(rA.status).not.toBe(0)
      expect(rA.stderr).toContain("/dev/fuse")

      // Case B: .tar.zst fallbackUrl restores both base and repo overlay cleanly when SBX_DISABLE_FUSE=1
      const diskB = join(work, "diskB")
      const runB = join(work, "runB")
      const snapB = join(work, "snapB")
      const nitroB = join(work, "nitroB")
      for (const d of [diskB, runB, snapB, nitroB]) mkdirSync(d, { recursive: true })
      writeFileSync(join(snapB, "token"), "tok")
      writeFileSync(join(nitroB, "restore.json"), "{}")
      const fbExt = hasZstd ? "tar.zst" : "tar.gz"
      const fbComp = hasZstd ? "zstd" : "gzip"
      const drB = join(snapB, "direct-restore.json")
      writeFileSync(
        drB,
        JSON.stringify({
          base: {
            format: "nydus",
            compression: "zstd",
            sizeBytes: statSync(baseImg).size,
            s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.nydus`,
            fallbackS3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.${fbExt}`,
            fallbackCompression: fbComp,
          },
          layers: [
            {
              name: "repo",
              phase: "sync",
              targetDir: "/work/repo",
              format: "nydus",
              compression: "zstd",
              sizeBytes: statSync(ovlImg).size,
              s3Url: `${s3.url}/sbx-fb-bkt/overlays/ovl-fb.nydus`,
              fallbackS3Url: `${s3.url}/sbx-fb-bkt/overlays/ovl-fb.${fbExt}`,
              fallbackCompression: fbComp,
            },
          ],
        }),
      )
      const rB = await runCmd(
        "bash",
        [join(rt, "launch.sh"), "--restore", diskB, join(nitroB, "restore.json"), "http://127.0.0.1:9", join(snapB, "token"), join(rt, "layer.py"), drB],
        {
          env: {
            ...process.env,
            SBX_DISK_DIR: diskB,
            SBX_ROOT_DIR: join(work, "rootB"),
            SBX_RUN_DIR: runB,
            SBX_RUNTIME_DIR: rt,
            SBX_SNAPSHOT_DIR: snapB,
            SBX_NITRO_DIR: nitroB,
            SBX_DISABLE_FUSE: "1",
          },
          timeoutMs: 15_000,
        },
      )
      expect(rB.status).toBe(0)
      expect(readFileSync(join(diskB, "base", "upper", "app", "hello.txt"), "utf8")).toBe("from-tar-fallback\n")
      expect(readFileSync(join(diskB, "lazy-fallback", "1", "work", "repo", "repo.txt"), "utf8")).toBe("from-ovl-tar-fallback\n")
    })
  }

  if (canMountFuseAndOverlay && hasPython && hasCurl && hasJq) {
    test("mounts real nydusd FUSE + multi-lowerdir OverlayFS with Option (A) prefix, whiteouts, opaque dirs, copy-up isolation, corruption EIO, and 16-thread stress", async () => {
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-fuse-ovl-")
      const s3 = await startRangeFakeS3("sbx-fuse-bkt")
      const bcDir = join(work, "bc")
      mkdirSync(bcDir, { recursive: true })
      const cacheKey = "fuse-test-sec"
      const bc = await startBlobCache(bcDir, { cache_dir: bcDir, hmac_key: cacheKey, max_bytes: 64 * 1024 * 1024 }, "bc")

      // Build base image
      const baseSrc = join(work, "base-src")
      mkdirSync(join(baseSrc, "work", "repo", "keep"), { recursive: true })
      mkdirSync(join(baseSrc, "work", "repo", "replaced"), { recursive: true })
      mkdirSync(join(baseSrc, "baseonly"), { recursive: true })
      writeFileSync(join(baseSrc, "work", "repo", "keep", "a.txt"), "base-keep-a\n")
      writeFileSync(join(baseSrc, "work", "repo", "old.txt"), "should-be-whited-out\n")
      writeFileSync(join(baseSrc, "work", "repo", "override.txt"), "from-base\n")
      writeFileSync(join(baseSrc, "work", "repo", "replaced", "stale.txt"), "stale-in-opaque\n")
      writeFileSync(join(baseSrc, "baseonly", "orig.txt"), "hardlink-data\n")
      const bigPayload = Buffer.alloc(600 * 1024)
      for (let i = 0; i < bigPayload.length; i += 4) bigPayload.writeUInt32LE((i * 1103515245 + 12345) >>> 0, i)
      writeFileSync(join(baseSrc, "baseonly", "big.bin"), bigPayload)
      writeFileSync(join(baseSrc, "baseonly", "zero.bin"), Buffer.concat([Buffer.from("HEAD"), Buffer.alloc(384 * 1024, 0), Buffer.from("TAIL")]))

      // Build overlay image (Option A packed at work/repo: whiteout old.txt, opaque replaced/, override override.txt, symlink, hardlink)
      const ovlSrc = join(work, "ovl-src")
      mkdirSync(join(ovlSrc, "replaced"), { recursive: true })
      writeFileSync(join(ovlSrc, "override.txt"), "from-overlay\n")
      writeFileSync(join(ovlSrc, "replaced", "fresh.txt"), "fresh-in-opaque\n")
      symlinkSync("override.txt", join(ovlSrc, "override.lnk"))
      expect(
        spawnSync(
          "python3",
          [
            "-c",
            `import os, sys
base, ovl = sys.argv[1:3]
os.link(os.path.join(base, "baseonly", "orig.txt"), os.path.join(base, "baseonly", "hard.txt"))
os.mknod(os.path.join(ovl, "old.txt"), 0o20000 | 0o000, os.makedev(0, 0))
os.setxattr(os.path.join(ovl, "replaced"), b"trusted.overlay.opaque", b"y")
`,
            baseSrc,
            ovlSrc,
          ],
          { encoding: "utf8" },
        ).status,
      ).toBe(0)

      const baseImgPath = join(work, "base.nydus")
      const ovlImgPath = join(work, "ovl.nydus")
      expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", baseSrc, "-o", baseImgPath, "--nydus-image", nydusImage]).status).toBe(0)
      expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", ovlSrc, "--prefix", "work/repo", "-o", ovlImgPath, "--nydus-image", nydusImage]).status).toBe(0)

      s3.objects.set("snapshots/fuse-base.nydus", readFileSync(baseImgPath))
      s3.objects.set("overlays/fuse-ovl.nydus", readFileSync(ovlImgPath))

      const exp = Math.floor(Date.now() / 1000) + 300
      const ptUrl = (k: string) => {
        const orig = `${s3.url}/sbx-fuse-bkt/${k}`
        const getSig = signCache(cacheKey, "GET", k, exp)
        const warmSig = signCache(cacheKey, "WARM", k, exp, orig)
        return `${bc.base}/blobs/${k}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(orig)}&origin_exp=${exp}&origin_sig=${warmSig}`
      }

      const proxyCfg = join(work, "proxy.json")
      const proxyPortFile = join(work, "proxy.port")
      const proxyPidFile = join(work, "proxy.pid")
      writeFileSync(
        proxyCfg,
        JSON.stringify({
          layers: {
            base: { url: ptUrl("snapshots/fuse-base.nydus") },
            overlay: { url: ptUrl("overlays/fuse-ovl.nydus") },
          },
        }),
      )
      const pxStart = await runCmd("python3", [NYDUS_PY, "proxy", "--config-file", proxyCfg, "--port-file", proxyPortFile, "--pid-file", proxyPidFile, "--daemon"])
      expect(pxStart.status).toBe(0)
      const proxyPid = Number(readFileSync(proxyPidFile, "utf8").trim())
      const proxyPort = Number(readFileSync(proxyPortFile, "utf8").trim())
      trackPid(proxyPid)

      const baseMp = join(work, "sbx-base-lazy")
      const ovlMp = join(work, "sbx-overlay-lazy")
      const upper = join(work, "upper")
      const ovlWork = join(work, "ovlwork")
      const merged = join(work, "merged")
      for (const d of [baseMp, ovlMp, upper, ovlWork, merged]) mkdirSync(d, { recursive: true })

      const basePidFile = join(work, "base.pid")
      const ovlPidFile = join(work, "ovl.pid")
      const [m1, m2] = await Promise.all([
        runCmd(
          "python3",
          [NYDUS_PY, "mount", "--part", "base", "--mount", baseMp, "--proxy-url", `http://127.0.0.1:${proxyPort}`, "--cache-dir", join(work, "cache-base"), "--pid-file", basePidFile, "--nydusd", nydusd, "--url", ptUrl("snapshots/fuse-base.nydus")],
          { timeoutMs: 15_000 },
        ),
        runCmd(
          "python3",
          [NYDUS_PY, "mount", "--part", "overlay", "--mount", ovlMp, "--proxy-url", `http://127.0.0.1:${proxyPort}`, "--cache-dir", join(work, "cache-ovl"), "--pid-file", ovlPidFile, "--nydusd", nydusd, "--url", ptUrl("overlays/fuse-ovl.nydus")],
          { timeoutMs: 15_000 },
        ),
      ])
      if (m1.status !== 0) throw new Error(`m1 failed (${m1.status}): ${m1.stderr}\nbc=${bc.stderr()}`)
      if (m2.status !== 0) throw new Error(`m2 failed (${m2.status}): ${m2.stderr}`)
      trackPid(Number(readFileSync(basePidFile, "utf8").trim()))
      trackMount(baseMp)
      trackPid(Number(readFileSync(ovlPidFile, "utf8").trim()))
      trackMount(ovlMp)
      expect(m1.stderr).toContain("toc_rtts=1")

      // Only TOC suffix requests should have hit S3 at mount time!
      expect(s3.fullGets).toBe(0)
      expect(s3.rangeGets).toBe(2)

      const mOvl = await runCmd("mount", ["-t", "overlay", "overlay", "-o", `lowerdir=${ovlMp}:${baseMp},upperdir=${upper},workdir=${ovlWork}`, merged], { timeoutMs: 10_000 })
      expect(mOvl.status).toBe(0)
      trackMount(merged)

      const existsAsync = (p: string) => access(p).then(() => true, () => false)

      // Overlay precedence, Option (A) prefix, symlink, hardlink, whiteout hiding, opaque hiding, base inheritance, copy-up
      expect(await readFile(join(merged, "work", "repo", "keep", "a.txt"), "utf8")).toBe("base-keep-a\n")
      expect(await readFile(join(merged, "work", "repo", "override.txt"), "utf8")).toBe("from-overlay\n")
      expect(readlinkSync(join(merged, "work", "repo", "override.lnk"))).toBe("override.txt")
      expect((await stat(join(merged, "baseonly", "orig.txt"))).ino).toBe((await stat(join(merged, "baseonly", "hard.txt"))).ino)
      expect(await existsAsync(join(merged, "work", "repo", "old.txt"))).toBe(false)
      expect(await existsAsync(join(merged, "work", "repo", "replaced", "stale.txt"))).toBe(false)
      expect(await readFile(join(merged, "work", "repo", "replaced", "fresh.txt"), "utf8")).toBe("fresh-in-opaque\n")
      expect(await readdir(join(merged, "work", "repo", "replaced"))).toEqual(["fresh.txt"])

      // Copy-up write lands only in upper/
      await writeFile(join(merged, "work", "repo", "keep", "a.txt"), "mutated-in-upper\n")
      expect(await readFile(join(upper, "work", "repo", "keep", "a.txt"), "utf8")).toBe("mutated-in-upper\n")
      expect(await readFile(join(baseMp, "work", "repo", "keep", "a.txt"), "utf8")).toBe("base-keep-a\n")

      // 16-thread concurrent read stress test on cold uncached multi-chunk file
      const stressPy = await runCmd(
        "python3",
        [
          "-c",
          `import concurrent.futures, hashlib, sys
path, exp_hex = sys.argv[1:3]
def read_full(_):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    res = list(pool.map(read_full, range(16)))
assert all(h == exp_hex for h in res), res[:3]
`,
          join(merged, "baseonly", "big.bin"),
          createHash("sha256").update(bigPayload).digest("hex"),
        ],
        { timeoutMs: 15_000 },
      )
      expect(stressPy.status).toBe(0)

      // Sparse zero-hole file intact
      const zOut = await readFile(join(merged, "baseonly", "zero.bin"))
      expect(zOut.subarray(0, 4).toString()).toBe("HEAD")
      expect(zOut.subarray(zOut.length - 4).toString()).toBe("TAIL")
      expect(zOut.length).toBe(384 * 1024 + 8)

      // Corruption -> EIO check on an uncached Zstd data chunk in image.blob
      const badImg = Buffer.from(readFileSync(baseImgPath))
      const badInsp = JSON.parse(
        spawnSync("python3", [NYDUS_PY, "inspect", "--file", baseImgPath], { encoding: "utf8" }).stdout,
      ) as { entries?: { "image.blob"?: { compressedSize?: number } } }
      const blobEnd = Number(badInsp.entries?.["image.blob"]?.compressedSize ?? 4096)
      for (let off = 16; off < Math.max(64, blobEnd - 64); off += 4096) {
        badImg[off] = badImg[off]! ^ 0xff
      }
      const badPath = join(work, "corrupt.nydus")
      writeFileSync(badPath, badImg)
      const corruptSrv = await startRangeFakeS3("sbx-corrupt-bkt")
      corruptSrv.objects.set("corrupt.nydus", badImg)
      const cProxyCfg = join(work, "cproxy.json")
      const cProxyPortF = join(work, "cproxy.port")
      const cProxyPidF = join(work, "cproxy.pid")
      const corruptUrl = `${corruptSrv.url}/sbx-corrupt-bkt/corrupt.nydus`
      writeFileSync(cProxyCfg, JSON.stringify({ layers: { corrupt: { url: corruptUrl } } }))
      expect(
        (await runCmd("python3", [NYDUS_PY, "proxy", "--config-file", cProxyCfg, "--port-file", cProxyPortF, "--pid-file", cProxyPidF, "--daemon"])).status,
      ).toBe(0)
      trackPid(Number(readFileSync(cProxyPidF, "utf8").trim()))
      const cPort = Number(readFileSync(cProxyPortF, "utf8").trim())

      const corruptMp = join(work, "corrupt-mp")
      const corruptPidF = join(work, "corrupt.pid")
      mkdirSync(corruptMp, { recursive: true })
      const mCorrupt = await runCmd(
        "python3",
        [NYDUS_PY, "mount", "--part", "corrupt", "--mount", corruptMp, "--proxy-url", `http://127.0.0.1:${cPort}`, "--cache-dir", join(work, "cache-corrupt"), "--pid-file", corruptPidF, "--nydusd", nydusd, "--local-file", badPath],
        { timeoutMs: 10_000 },
      )
      expect(mCorrupt.status).toBe(0)
      trackPid(Number(readFileSync(corruptPidF, "utf8").trim()))
      trackMount(corruptMp)
      let gotErr = false
      try {
        await readFile(join(corruptMp, "baseonly", "big.bin"))
      } catch {
        gotErr = true
      }
      expect(gotErr).toBe(true)
    })

    test("launch.sh full end-to-end: SBX_SNAPSHOT_FORMAT=nydus base snapshot -> snapshot-daemon -> lazy wake -> rebase merge -> rollback", async () => {
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-launch-e2e-")
      const s3 = await startRangeFakeS3("sbx-e2e-bkt")
      const bcDir = join(work, "bc")
      mkdirSync(bcDir, { recursive: true })
      const cacheKey = "e2e-cache-key"
      const adminKey = "e2e-admin-key"
      const bc = await startBlobCache(bcDir, { cache_dir: bcDir, hmac_key: cacheKey, max_bytes: 64 * 1024 * 1024 }, "bc")

      const sdReady = join(work, "sd-ready.json")
      const sdCfg = join(work, "sd-cfg.json")
      writeFileSync(
        sdCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_port: 0,
          hmac_key: adminKey,
          s3_endpoint: s3.url,
          unsigned_payload: true,
          allow_any_peer_ip: true,
          cache_url: bc.base,
          cache_key: cacheKey,
          async_s3_writeback: true,
          ready_file: sdReady,
          region: "us-west-2",
        }),
      )
      const sdProc = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfg], {
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            AWS_REGION: "us-west-2",
          },
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      const ports = await waitReadyJson<{ port: number; adminPort: number }>(sdReady, sdProc)
      const snapTok = "c".repeat(64)

      const regBody = JSON.stringify({
        sessionId: "p1-b1",
        podName: "p1",
        podUid: "u1",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sb-e2e",
        image: "img:1",
        arch: "amd64",
        bucket: "sbx-e2e-bkt",
        region: "us-west-2",
        token: snapTok,
        exitId: "p1-b1-exit",
        ttlSeconds: 300,
      })
      expect(
        (
          await rawHttp({
            port: ports.adminPort,
            method: "PUT",
            path: "/admin/sessions/p1-b1",
            headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/p1-b1", regBody), "Content-Type": "application/json" },
            body: regBody,
          })
        ).status,
      ).toBe(200)

      // 1. Simulate awake sandbox creating files under disk1/upper, then running launch.sh --snapshot with snapshot-format=nydus
      const disk1 = join(work, "disk1")
      const root1 = join(work, "root1")
      const run1 = join(work, "run1")
      const nitro1 = join(work, "nitro1")
      const snap1 = join(work, "snap1")
      const rt = join(work, "rt")
      for (const d of [join(disk1, "upper", "srv"), join(disk1, "docker"), root1, run1, nitro1, snap1, rt]) {
        mkdirSync(d, { recursive: true })
      }
      for (const f of ["launch.sh", "layer.py", "nydus.py"]) writeFileSync(join(rt, f), readFileSync(join(GUEST_DIR, f)))
      chmodSync(join(rt, "launch.sh"), 0o755)
      writeFileSync(join(disk1, "upper", "srv", "app.txt"), "baked-v1\n")
      writeFileSync(join(run1, "sbx-root-ready"), "")
      writeFileSync(join(nitro1, "snapshot-url"), `http://127.0.0.1:${ports.port}`)
      writeFileSync(join(nitro1, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro1, "snapshot-format"), "nydus")
      writeFileSync(join(snap1, "token"), snapTok)

      const snapRes = await runCmd("bash", [join(rt, "launch.sh"), "--snapshot", "p1-b1-base-nydus-e2e"], {
        env: {
          ...process.env,
          SBX_DISK_DIR: disk1,
          SBX_ROOT_DIR: root1,
          SBX_RUN_DIR: run1,
          SBX_NITRO_DIR: nitro1,
          SBX_SNAPSHOT_DIR: snap1,
          SBX_RUNTIME_DIR: rt,
          SBX_NYDUS_IMAGE_BIN: nydusImage,
        },
        timeoutMs: 20_000,
      })
      if (snapRes.status !== 0) throw new Error(`snapshot failed: ${snapRes.stderr}`)
      expect(snapRes.status).toBe(0)
      const snapOut = JSON.parse(snapRes.stdout.trim()) as Record<string, unknown>
      expect(snapOut.format).toBe("nydus")

      const dl = Date.now() + 5000
      while (!s3.objects.has("snapshots/p1-b1-base-nydus-e2e.nydus") && Date.now() < dl) await Bun.sleep(25)
      expect(s3.objects.has("snapshots/p1-b1-base-nydus-e2e.nydus")).toBe(true)

      // 2. Wake a second sandbox lazily from snapshots/p1-b1-base-nydus-e2e.nydus via launch.sh --restore + rebase merge
      const disk2 = join(work, "disk2")
      const root2 = join(work, "root2")
      const run2 = join(work, "run2")
      const nitro2 = join(work, "nitro2")
      const snap2 = join(work, "snap2")
      const lazyBase2 = join(work, "base-lazy-2")
      const lazyOvlPrefix2 = join(work, "ovl-lazy-2")
      for (const d of [disk2, root2, run2, nitro2, snap2]) mkdirSync(d, { recursive: true })
      writeFileSync(join(snap2, "token"), snapTok)
      writeFileSync(join(nitro2, "restore.json"), JSON.stringify({ base: { compression: "zstd", format: "nydus" } }))
      writeFileSync(
        join(nitro2, "restore-meta.json"),
        JSON.stringify({ has_base: true, base_id: "p1-b1-base-nydus-e2e", base_bytes: 1000000, has_docker: false }),
      )
      writeFileSync(join(nitro2, "snapshot-url"), `http://127.0.0.1:${ports.port}`)
      writeFileSync(join(nitro2, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro2, "snapshot-format"), "nydus")

      const exp = Math.floor(Date.now() / 1000) + 300
      const baseKey = "snapshots/p1-b1-base-nydus-e2e.nydus"
      const baseOrig = `${s3.url}/sbx-e2e-bkt/${baseKey}`
      const dr2 = join(snap2, "direct-restore.json")
      writeFileSync(
        dr2,
        JSON.stringify({
          pullThrough: true,
          base: {
            id: "p1-b1-base-nydus-e2e",
            format: "nydus",
            compression: "zstd",
            sizeBytes: s3.objects.get(baseKey)!.length,
            cacheUrl: `${bc.base}/blobs/${baseKey}?exp=${exp}&sig=${signCache(cacheKey, "GET", baseKey, exp)}`,
            cacheWarmUrl: `${bc.base}/warm/${baseKey}?exp=${exp}&sig=${signCache(cacheKey, "WARM", baseKey, exp, baseOrig)}`,
            s3Url: baseOrig,
          },
        }),
      )

      const env2 = {
        ...process.env,
        SBX_DISK_DIR: disk2,
        SBX_ROOT_DIR: root2,
        SBX_RUN_DIR: run2,
        SBX_NITRO_DIR: nitro2,
        SBX_SNAPSHOT_DIR: snap2,
        SBX_RUNTIME_DIR: rt,
        SBX_NYDUSD_BIN: nydusd,
        SBX_NYDUS_IMAGE_BIN: nydusImage,
        SBX_LAZY_BASE_DIR: lazyBase2,
        SBX_LAZY_OVERLAY_PREFIX: lazyOvlPrefix2,
      }
      const rest2 = await runCmd("bash", [join(rt, "launch.sh"), "--restore", disk2, join(nitro2, "restore.json"), `http://127.0.0.1:${ports.port}`, join(snap2, "token"), join(rt, "layer.py"), dr2], {
        env: env2,
        timeoutMs: 15_000,
      })
      if (rest2.status !== 0) throw new Error(`restore2 failed: ${rest2.stderr}`)
      expect(rest2.status).toBe(0)
      const pidLine = readFileSync(join(run2, "sbx-lazy.pids"), "utf8").trim()
      trackPid(Number(pidLine.split("|")[0]))
      if (existsSync(join(run2, "nydus-proxy.pid"))) {
        trackPid(Number(readFileSync(join(run2, "nydus-proxy.pid"), "utf8").trim()))
      }
      trackMount(lazyBase2)
      expect(readFileSync(join(run2, "sbx-base-lazy-mount"), "utf8").trim()).toBe(lazyBase2)
      expect(readFileSync(join(lazyBase2, "srv", "app.txt"), "utf8")).toBe("baked-v1\n")

      // Add delta write in disk2/upper and trigger merge cleanly
      mkdirSync(join(disk2, "upper", "srv"), { recursive: true })
      writeFileSync(join(disk2, "upper", "srv", "delta.txt"), "delta-v2\n")
      writeFileSync(join(run2, "sbx-root-ready"), "")
      const stageDir = join(work, "stage-rebase")
      const mergeRes = await runCmd("python3", [LAYER_PY, "merge", "--disk", disk2, "--base-dir", lazyBase2, "--dest", stageDir])
      expect(mergeRes.status).toBe(0)
      expect(readFileSync(join(stageDir, "upper", "srv", "app.txt"), "utf8")).toBe("baked-v1\n")
      expect(readFileSync(join(stageDir, "upper", "srv", "delta.txt"), "utf8")).toBe("delta-v2\n")

      // Clean unmount via launch.sh helper
      const umRes = await runCmd("bash", [join(rt, "launch.sh"), "--unmount-lazy", "0"], { env: env2 })
      expect(umRes.status).toBe(0)
      expect(existsSync(join(run2, "sbx-lazy.pids"))).toBe(false)
      expect(existsSync(join(run2, "nydus-proxy.pid"))).toBe(false)
      expect(existsSync(join(run2, "nydus-layers.json"))).toBe(false)
    })
  }
})

describe("Nydus & PR #71 review hardening regressions", () => {
  if (hasPython) {
    test("nydus.py: rejects malformed trailers, corrupted rafs.blob.toc bounds/duplicates, tampered boot digest, and handles FIFO early errors", async () => {
      const work = mkTmpDir("sbx-nydus-reg-")
      const src = join(work, "src")
      mkdirSync(src, { recursive: true })
      writeFileSync(join(src, "a.txt"), "ok\n")

      const py = spawnSync(
        "python3",
        [
          "-c",
          `import hashlib, importlib.util, io, os, stat, struct, sys, tarfile
spec = importlib.util.spec_from_file_location("nydus", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def make_tar_hdr(name: str, sz: int) -> bytes:
    buf = io.BytesIO()
    ti = tarfile.TarInfo(name=name)
    ti.size = sz
    raw = ti.tobuf(tarfile.USTAR_FORMAT)
    return raw

# 1. Corrupt tar trailer checksum rejected
hdr_bad = bytearray(make_tar_hdr("rafs.blob.toc", 128))
hdr_bad[0] = ord("X")
try:
    m.parse_nydus_toc_tail(b"\\x00" * 128 + bytes(hdr_bad), 256 + 512)
    raise AssertionError("accepted corrupt tar trailer checksum")
except ValueError:
    pass

# 2. Out-of-bounds coff+csz rejected
ent_oob = struct.pack("<II16s32sQQQ", m.TOC_FLAG_NONE, 0, b"image.boot", b"\\x00" * 32, 999999, 100, 100).ljust(128, b"\\x00")
blob_oob = ent_oob + make_tar_hdr("rafs.blob.toc", 128)
try:
    m.parse_nydus_toc_tail(blob_oob, len(blob_oob))
    raise AssertionError("accepted out-of-bounds TOC entry")
except ValueError:
    pass

# 3. Duplicate TOC entry names rejected
ent_a = struct.pack("<II16s32sQQQ", m.TOC_FLAG_NONE, 0, b"image.boot", b"\\x00" * 32, 0, 16, 16).ljust(128, b"\\x00")
blob_dup = b"\\x00" * 32 + ent_a + ent_a + make_tar_hdr("rafs.blob.toc", 256)
try:
    m.parse_nydus_toc_tail(blob_dup, len(blob_dup))
    raise AssertionError("accepted duplicate TOC entry")
except ValueError:
    pass

# 4. Tampered image.boot SHA-256 rejected
boot_raw = b"valid-boot-bytes"
bad_dig = b"\\xff" * 32
ent_dig = struct.pack("<II16s32sQQQ", m.TOC_FLAG_NONE, 0, b"image.boot", bad_dig, 0, len(boot_raw), len(boot_raw)).ljust(128, b"\\x00")
blob_dig = boot_raw + ent_dig + make_tar_hdr("rafs.blob.toc", 128)
try:
    m.extract_boot_from_tail(blob_dig, 0, len(blob_dig))
    raise AssertionError("accepted tampered image.boot digest")
except ValueError:
    pass
`,
          NYDUS_PY,
        ],
        { encoding: "utf8" },
      )
      if (py.status !== 0) throw new Error(`nydus hardening failed:\n${py.stderr}\n${py.stdout}`)
      expect(py.status).toBe(0)

      if (isLinux) {
        // Early failure in tar-rafs when nydus-image binary fails immediately must NOT deadlock on FIFO
        const badNi = join(work, "bad-nydus-image")
        writeFileSync(badNi, "#!/bin/sh\necho boom >&2\nexit 42\n", { mode: 0o755 })
        const t0 = Date.now()
        const failRes = await runCmd(
          "python3",
          [NYDUS_PY, "pack", "--src", src, "--prefix", "work/repo", "-o", join(work, "fail.nydus"), "--nydus-image", badNi],
          { timeoutMs: 5_000 },
        )
        expect(failRes.status).not.toBe(0)
        expect(Date.now() - t0).toBeLessThan(3000)
      }
    })

    test("blob-cache.py: sparse+PUT commit race, ETag/If-Match/412 retry, and invalid Range non-poisoning", async () => {
      const work = mkTmpDir("sbx-bc-reg-")
      const cacheKey = "bc-reg-hmac"
      const exp = Math.floor(Date.now() / 1000) + 300

      // Mutable mock origin supporting ETag v1 -> 412 -> ETag v2 + delayed v1 first half
      const v1Data = Buffer.alloc(1024 * 1024, 0x41) // 1 MiB 'A'
      const v2Data = Buffer.alloc(1024 * 1024, 0x42) // 1 MiB 'B'
      let curTag = '"etag-v1"'
      let flipToV2OnSecondHalf = false
      const originSrv = createServer((req, res) => {
        const key = (req.url || "").split("?")[0]
        const ifMatch = req.headers["if-match"]
        if (flipToV2OnSecondHalf && curTag === '"etag-v1"' && req.headers.range?.includes("262144-")) {
          curTag = '"etag-v2"'
        }
        if (ifMatch && ifMatch !== curTag) {
          res.writeHead(412, { "Content-Type": "text/plain" })
          res.end("Precondition Failed")
          return
        }
        const activeBuf = curTag === '"etag-v1"' ? v1Data : v2Data
        const rng = /^bytes=(\d+)-(\d+)$/.exec(String(req.headers.range || ""))
        if (rng) {
          const s = Number(rng[1])
          const e = Number(rng[2])
          if (s >= activeBuf.length || e >= activeBuf.length || e < s) {
            res.writeHead(416, { "Content-Range": `bytes */${activeBuf.length}` })
            res.end()
            return
          }
          const slice = activeBuf.subarray(s, e + 1)
          res.writeHead(206, {
            ETag: curTag,
            "Content-Range": `bytes ${s}-${e}/${activeBuf.length}`,
            "Content-Length": String(slice.length),
          })
          res.end(slice)
          return
        }
        res.writeHead(200, { ETag: curTag, "Content-Length": String(activeBuf.length) })
        res.end(activeBuf)
      })
      await new Promise<void>((resolveListen) => originSrv.listen(0, "127.0.0.1", resolveListen))
      cleanups.push(() => new Promise<void>((r) => originSrv.close(() => r())))
      const originPort = (originSrv.address() as { port: number }).port

      const bc = await startBlobCache(
        work,
        {
          cache_dir: join(work, "cache"),
          hmac_key: cacheKey,
          max_bytes: 64 * 1024 * 1024,
          sparse_window_bytes: 256 * 1024,
          sparse_coalesce_bytes: 256 * 1024,
        },
        "bc-reg",
      )
      const bcBase = bc.base

      const key = "snapshots/race.nydus"
      const origUrl = `http://127.0.0.1:${originPort}/${key}`
      const getSig = signCache(cacheKey, "GET", key, exp)
      const warmSig = signCache(cacheKey, "WARM", key, exp, origUrl)
      const ptUrl = `${bcBase}/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(origUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`

      // 1. Out-of-bounds / zero-suffix Range must return 416 and NOT poison init flight
      const zeroSufRng = await fetch(ptUrl, { headers: { Range: "bytes=-0" } })
      expect(zeroSufRng.status).toBe(416)
      const oobRng = await fetch(ptUrl, { headers: { Range: "bytes=99999999-100000100" } })
      expect(oobRng.status).toBe(416)

      // Direct Python check: malformed Range syntax returns 400 and never populates _sparse_init
      const directBadRange = spawnSync(
        "python3",
        [
          "-c",
          `import importlib.util, tempfile, sys
spec = importlib.util.spec_from_file_location("blob_cache", sys.argv[1])
bc_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc_mod)
with tempfile.TemporaryDirectory() as td:
    st = bc_mod.BlobStore(td, 1024*1024, b"k", allow_insecure_origin=True, allow_private_origin=True)
    try:
        res, code, err, src, _ = st.fetch_range("snapshots/bad.nydus", "bytes=not-a-number", "http://127.0.0.1:9/x", pinned_ip="127.0.0.1")
        assert res is None and code == 400, (res, code, err)
        assert len(st._sparse_init) == 0
    finally:
        st.close()
`,
          BLOB_CACHE_PY,
        ],
        { encoding: "utf8" },
      )
      expect(directBadRange.status).toBe(0)

      // 2. First sparse fetch (window 0 -> 'A's with ETag v1), then origin flips to v2 and rejects If-Match: v1 -> retry recovers cleanly!
      const r1 = await fetch(ptUrl, { headers: { Range: "bytes=0-1023" } })
      expect(r1.status).toBe(206)
      expect(r1.headers.get("etag")).toBe('"etag-v1"')
      expect(Buffer.from(await r1.arrayBuffer()).equals(v1Data.subarray(0, 1024))).toBe(true)

      const headSparse = await fetch(ptUrl, { method: "HEAD" })
      expect(headSparse.status).toBe(404)

      flipToV2OnSecondHalf = true
      const r2 = await fetch(ptUrl, { headers: { Range: "bytes=262144-263167" } })
      expect(r2.status).toBe(206)
      expect(r2.headers.get("etag")).toBe('"etag-v2"')
      expect(Buffer.from(await r2.arrayBuffer()).equals(v2Data.subarray(262144, 263168))).toBe(true)

      // Finish remaining sparse windows for v2 -> promotes to complete _lru and preserves ETag on HEAD
      for (const off of [0, 524288, 786432]) {
        const wRes = await fetch(ptUrl, { headers: { Range: `bytes=${off}-${off + 63}` } })
        expect(wRes.status).toBe(206)
      }
      const headPromoted = await fetch(`${bcBase}/blobs/${key}?exp=${exp}&sig=${getSig}`, { method: "HEAD" })
      expect(headPromoted.status).toBe(200)
      expect(headPromoted.headers.get("etag")).toBe('"etag-v2"')

      // 3. Concurrent range GETs + full-blob PUT commit_temp_tracked race
      const raceKey = "snapshots/commit-race.bin"
      const racePayload = Buffer.alloc(512 * 1024, 0x5a)
      const raceOrig = `http://127.0.0.1:${originPort}/${raceKey}`
      // Override origin temporarily? Reuse key via a dedicated path in same origin
      const raceGetUrl = `${bcBase}/blobs/${raceKey}?exp=${exp}&sig=${signCache(cacheKey, "GET", raceKey, exp)}&origin=${encodeURIComponent(raceOrig)}&origin_exp=${exp}&origin_sig=${signCache(cacheKey, "WARM", raceKey, exp, raceOrig)}`
      const forbiddenPut = await fetch(`${bcBase}/blobs/${raceKey}?pin=user&exp=${exp}&sig=${signCache(cacheKey, "PUT:user", raceKey, exp)}`, {
        method: "PUT",
        body: racePayload,
      })
      expect(forbiddenPut.status).toBe(403)
      const racePutUrl = `${bcBase}/blobs/${raceKey}?pin=pending_s3&exp=${exp}&sig=${signCache(cacheKey, "PUT:pending_s3", raceKey, exp)}`
      // Fire sparse ranges + full PUT concurrently
      const [gResList, putRes] = await Promise.all([
        Promise.all(
          Array.from({ length: 6 }, (_, i) =>
            fetch(raceGetUrl, { headers: { Range: `bytes=${i * 1024}-${i * 1024 + 511}` } }).then(async (r) => ({
              status: r.status,
              buf: Buffer.from(await r.arrayBuffer()),
            })),
          ),
        ),
        fetch(racePutUrl, { method: "PUT", body: racePayload }),
      ])
      expect(putRes.status).toBe(200)
      const fullAfter = await fetch(`${bcBase}/blobs/${raceKey}?exp=${exp}&sig=${signCache(cacheKey, "GET", raceKey, exp)}`)
      expect(fullAfter.status).toBe(200)
      const afterBuf = Buffer.from(await fullAfter.arrayBuffer())
      expect(afterBuf.equals(racePayload)).toBe(true)
      expect(gResList.every((g) => g.status === 206 || g.status === 200)).toBe(true)
    })

    test("snapshot-daemon.py, agent.py, layer.py, and launch.sh: pullThroughUrl, part=layer, snapshotFormat validation, sidecar nydus presign/error handling, and Tier-2 base preservation", async () => {
      const { nydusImage } = isLinux ? ensureTestNydusBins() : { nydusImage: "" }
      const work = mkTmpDir("sbx-wiring-reg-")
      const adminKey = "reg-admin-key"
      const cacheKey = "reg-cache-hmac"
      const snapTok = "reg-snap-tok"

      // Pack a real .nydus on Linux (or valid dummy on macOS) for snapshot-daemon /presign/restore wiring
      let imgBytes = Buffer.from("NYDUS_TEST_BLOB_PLACEHOLDER")
      if (isLinux) {
        const imgSrc = join(work, "sidecar-src")
        mkdirSync(join(imgSrc, "upper", "app"), { recursive: true })
        writeFileSync(join(imgSrc, "upper", "app", "sidecar.txt"), "from-sidecar-nydus\n")
        const imgFile = join(work, "sidecar-base.nydus")
        expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", join(imgSrc, "upper"), "-o", imgFile, "--nydus-image", nydusImage]).status).toBe(0)
        imgBytes = readFileSync(imgFile)
      }

      const s3 = await startRangeFakeS3("sbx-wire-bkt")
      s3.objects.set("snapshots/sidecar-base.nydus", imgBytes)

      const cfgPath = join(work, "sd.json")
      const readyPath = join(work, "sd.ready")
      writeFileSync(
        cfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_port: 0,
          hmac_key: adminKey,
          region: "us-west-2",
          bucket: "sbx-wire-bkt",
          s3_endpoint: s3.url,
          unsigned_payload: true,
          cache_url: "http://127.0.0.1:18081",
          cache_key: cacheKey,
          allow_any_peer_ip: true,
          ready_file: readyPath,
          state_file: join(work, "sd.state"),
        }),
      )
      const sdChild = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], {
          env: { ...process.env, AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE", AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", AWS_REGION: "us-west-2" },
          stdio: ["ignore", "ignore", "pipe"],
        }),
      )
      const ports = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, sdChild)

      const sessBody = JSON.stringify({
        sessionId: "p-wire-1",
        podName: "p-wire",
        podUid: "uid-wire",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sb-wire",
        image: "img:1",
        arch: "arm64",
        bucket: "sbx-wire-bkt",
        region: "us-west-2",
        token: snapTok,
        exitId: "p-wire-b1-exit",
        ttlSeconds: 600,
        restoreBase: {
          id: "sidecar-base",
          dataKey: "snapshots/sidecar-base.nydus",
          compression: "zstd",
          sizeBytes: imgBytes.length,
          format: "nydus",
          tocSizeBytes: 512,
        },
        restoreLayers: {
          repo: {
            id: "repo-ovl",
            dataKey: "snapshots/sidecar-base.nydus",
            compression: "zstd",
            sizeBytes: imgBytes.length,
            format: "nydus",
            tocSizeBytes: 512,
          },
        },
      })
      expect(
        (
          await rawHttp({
            port: ports.adminPort,
            method: "PUT",
            path: "/admin/sessions/p-wire-1",
            headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/p-wire-1", sessBody), "Content-Type": "application/json" },
            body: sessBody,
          })
        ).status,
      ).toBe(200)

      // 1. /presign/restore?part=base emits pullThroughUrl; ?part=layer&name=repo resolves restoreLayers
      const bPresign = await rawHttp({
        port: ports.port,
        method: "GET",
        path: "/presign/restore?part=base",
        headers: { "X-Sbx-Snapshot-Token": snapTok },
      })
      expect(bPresign.status).toBe(200)
      const bObj = JSON.parse(bPresign.body.toString("utf8")) as Record<string, unknown>
      expect(typeof bObj.pullThroughUrl).toBe("string")
      expect(String(bObj.pullThroughUrl)).toContain("origin_exp=")
      expect(String(bObj.pullThroughUrl)).toContain("origin_sig=")

      const lPresign = await rawHttp({
        port: ports.port,
        method: "GET",
        path: "/presign/restore?part=layer&name=repo",
        headers: { "X-Sbx-Snapshot-Token": snapTok },
      })
      expect(lPresign.status).toBe(200)
      const lObj = JSON.parse(lPresign.body.toString("utf8")) as Record<string, unknown>
      expect(lObj.part).toBe("layer:repo")
      expect(lObj.format).toBe("nydus")
      expect(lObj.tocSizeBytes).toBe(512)
      expect(typeof lObj.pullThroughUrl).toBe("string")

      // 2. layer.py restore fails clearly on format=nydus when FUSE mount isn't active
      const sidecarDisk = join(work, "sidecar-disk")
      const tokFile = join(work, "tok")
      const rJson = join(work, "restore.json")
      writeFileSync(tokFile, snapTok)
      writeFileSync(rJson, JSON.stringify({ base: { compression: "zstd", format: "nydus", tocSizeBytes: 512 } }))
      const lrRes = await runCmd("python3", [LAYER_PY, "restore", "--url", `http://127.0.0.1:${ports.port}`, "--token-file", tokFile, "--disk", sidecarDisk, "--restore-json", rJson], { timeoutMs: 15_000 })
      expect(lrRes.status).not.toBe(0)
      expect(lrRes.stderr.toLowerCase()).toContain("nydus")

      // 3. agent.py stage_rollback_payload validates snapshotFormat (empty -> auto, nydus -> nydus, invalid -> ValueError)
      const agentPyCheck = spawnSync(
        "python3",
        [
          "-c",
          `import importlib.util, os, tempfile, sys
spec = importlib.util.spec_from_file_location("agent", sys.argv[1])
ag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ag)
with tempfile.TemporaryDirectory() as d:
    s1 = os.path.join(d, "s1")
    ag.stage_rollback_payload({"command": ["true"], "snapshotFormat": ""}, s1)
    assert open(os.path.join(s1, "snapshot-format")).read() == "auto"
    s1b = os.path.join(d, "s1b")
    ag.stage_rollback_payload({"command": ["true"], "snapshotFormat": "nydus"}, s1b)
    assert open(os.path.join(s1b, "snapshot-format")).read() == "nydus"
    try:
        ag.stage_rollback_payload({"command": ["true"], "snapshotFormat": "bogus"}, os.path.join(d, "s2"))
        raise AssertionError("expected invalid snapshotFormat rejection")
    except ValueError:
        pass
`,
          AGENT_PY,
        ],
        { encoding: "utf8" },
      )
      if (agentPyCheck.status !== 0) {
        throw new Error(`agentPyCheck failed (${agentPyCheck.status}):\n${agentPyCheck.stderr}\n${agentPyCheck.stdout}`)
      }
      expect(agentPyCheck.status).toBe(0)
    })

    test("launch.sh: Tier-2 same_base=1 preserves sbx-base-lazy-mount and _sbx_hup_lazy_mounts never kills mounted nydusd", async () => {
      if (!hasJq) return
      const work = mkTmpDir("sbx-t2-keep-")
      const disk = join(work, "disk")
      const runDir = join(work, "run")
      const snapDir = join(work, "snap")
      const nitroDir = join(work, "nitro")
      const rtDir = join(work, "rt")
      const lazyBase = join(work, "base-lazy")
      for (const d of [disk, runDir, snapDir, nitroDir, rtDir, lazyBase]) mkdirSync(d, { recursive: true })
      for (const f of ["launch.sh", "layer.py", "nydus.py"]) {
        writeFileSync(join(rtDir, f), readFileSync(join(GUEST_DIR, f)))
      }
      chmodSync(join(rtDir, "launch.sh"), 0o755)

      writeFileSync(join(runDir, "sbx-base-lazy-mount"), `${lazyBase}\n`)
      writeFileSync(join(runDir, "sbx-lazy.pids"), `99999|${lazyBase}|1\n`)
      writeFileSync(join(snapDir, "token"), "tok")
      writeFileSync(join(nitroDir, "snapshot-format"), "   \n")
      const badDirect = join(snapDir, "direct-restore.json")
      writeFileSync(
        badDirect,
        JSON.stringify({
          base: { format: "nydus", compression: "zstd", s3Url: "http://127.0.0.1:9/base.nydus" },
          delta: { compression: "invalid-comp", s3Url: "http://127.0.0.1:9/delta.tar" },
        }),
      )

      const res = await runCmd(
        "bash",
        [
          "-c",
          `source "$1" && _sbx_direct_restore "$2" "" "$3" "$4"`,
          "_",
          join(rtDir, "launch.sh"),
          disk,
          badDirect,
          join(rtDir, "layer.py"),
        ],
        {
          env: {
            ...process.env,
            SBX_LAUNCH_LIB_ONLY: "1",
            SBX_DISK_DIR: disk,
            SBX_ROOT_DIR: join(work, "root"),
            SBX_RUN_DIR: runDir,
            SBX_RUNTIME_DIR: rtDir,
            SBX_SNAPSHOT_DIR: snapDir,
            SBX_NITRO_DIR: nitroDir,
            SBX_LAZY_BASE_DIR: lazyBase,
            SBX_SKIP_BASE_RESTORE: "1",
          },
          timeoutMs: 10_000,
        },
      )
      expect(res.status).not.toBe(0)
      expect(existsSync(join(runDir, "sbx-base-lazy-mount"))).toBe(true)
      expect(readFileSync(join(runDir, "sbx-lazy.pids"), "utf8")).toContain(`99999|${lazyBase}|1`)

      // Verify _sbx_hup_lazy_mounts NEVER sends SIGHUP to nydusd PIDs in sbx-lazy.pids
      const victim = trackChild(spawn("python3", ["-c", "import signal, sys, time; signal.signal(signal.SIGHUP, lambda *_: sys.exit(99)); print('up', flush=True); time.sleep(10)"]))
      await Bun.sleep(120)
      writeFileSync(join(runDir, "sbx-lazy.pids"), `${victim.pid}|${lazyBase}|1\n`)
      const hupRes = await runCmd(
        "bash",
        ["-c", `source "$1" && _sbx_hup_lazy_mounts`, "_", join(rtDir, "launch.sh")],
        {
          env: {
            ...process.env,
            SBX_LAUNCH_LIB_ONLY: "1",
            SBX_DISK_DIR: disk,
            SBX_ROOT_DIR: join(work, "root"),
            SBX_RUN_DIR: runDir,
            SBX_RUNTIME_DIR: rtDir,
            SBX_SNAPSHOT_DIR: snapDir,
            SBX_NITRO_DIR: nitroDir,
          },
          timeoutMs: 5_000,
        },
      )
      expect(hupRes.status).toBe(0)
      await Bun.sleep(80)
      expect(victim.exitCode).toBeNull()
    })
  }

  if (canMountFuseAndOverlay && hasPython) {
    test("nydus.py proxy + nydusd: hides secrets from /proc/<pid>/cmdline, cleans stale filecache, auto-refreshes 403 & 502 via X-Sbx-Snapshot-Token, handles SIGHUP & chunked & negative mtime", async () => {
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("sbx-nydus-hardening-")
      const srcRoot = join(work, "src")
      mkdirSync(join(srcRoot, "dir"), { recursive: true })
      writeFileSync(join(srcRoot, "dir", "hello.txt"), "hello-from-nydus\n")
      const bigData = Buffer.alloc(192 * 1024, 0x6b)
      writeFileSync(join(srcRoot, "dir", "chunked.bin"), bigData)

      const negFile = join(srcRoot, "dir", "neg-mtime.txt")
      writeFileSync(negFile, "neg\n")
      spawnSync("python3", ["-c", "import os, sys; os.utime(sys.argv[1], ns=(-1500000000, -1500000000))", negFile])

      const imgPath = join(work, "hardening.nydus")
      expect(spawnSync("python3", [NYDUS_PY, "pack", "--src", srcRoot, "--prefix", "custom/nested", "-o", imgPath, "--nydus-image", nydusImage]).status).toBe(0)

      const srvScript = join(work, "mock_refresh_srv.py")
      const readyPath = join(work, "srv.ready")
      writeFileSync(
        srvScript,
        `import http.server, json, sys, urllib.parse
from socketserver import ThreadingMixIn

DATA = open(sys.argv[1], "rb").read()
READY = sys.argv[2]
STATE = {"gen": 1}

class FastSrv(ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
    def do_GET(self):
        p = urllib.parse.urlsplit(self.path)
        if p.path == "/presign/restore":
            tok = self.headers.get("X-Sbx-Snapshot-Token", "")
            if tok != "refresh-secret-tok":
                self.send_response(403); self.end_headers(); return
            STATE["gen"] += 1
            base = f"http://127.0.0.1:{self.server.server_port}"
            body = json.dumps({
                "url": f"{base}/blob/v{STATE['gen']}?secret=fresh",
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        rng = self.headers.get("Range", "")
        if p.path == "/blob/v1":
            if not rng.startswith("bytes=-"):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        if p.path == "/blob/v502":
            msg = b'{"error":"origin HTTP 403: AccessDenied"}'
            self.send_response(502)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return
        if not rng.startswith("bytes="):
            self.send_response(400); self.end_headers(); return
        spec = rng[6:]
        if spec.startswith("-"):
            n = int(spec[1:])
            s = max(0, len(DATA) - n)
            e = len(DATA) - 1
        else:
            a, b = spec.split("-", 1)
            s = int(a); e = int(b) if b else len(DATA) - 1
        e = min(e, len(DATA) - 1)
        slice_b = DATA[s:e+1]
        if p.path == "/blob/v3":
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {s}-{e}/{len(DATA)}")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            pos = 0
            while pos < len(slice_b):
                blk = slice_b[pos:pos+4096]
                pos += len(blk)
                self.wfile.write(f"{len(blk):x}\\r\\n".encode("ascii") + blk + b"\\r\\n")
            self.wfile.write(b"0\\r\\n\\r\\n")
            return
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {s}-{e}/{len(DATA)}")
        self.send_header("Content-Length", str(len(slice_b)))
        self.end_headers()
        self.wfile.write(slice_b)

srv = FastSrv(("127.0.0.1", 0), H)
open(READY, "w").write(str(srv.server_port))
srv.serve_forever()
`,
      )
      const srvChild = trackChild(spawn("python3", [srvScript, imgPath, readyPath], { stdio: ["ignore", "ignore", "pipe"] }))
      const srvPort = await waitReadyPort(readyPath, srvChild)

      const mp = join(work, "mp")
      const pidFile = join(work, "nydusd.pid")
      const tokFile = join(work, "snap.tok")
      const proxyCfgFile = join(work, "proxy.json")
      const proxyPortFile = join(work, "proxy.port")
      const proxyPidFile = join(work, "proxy.pid")
      const cacheDir = join(work, "cache")
      mkdirSync(mp, { recursive: true })
      mkdirSync(cacheDir, { recursive: true })
      // Pre-seed a stale filecache blob that cmd_mount must clean before mounting!
      const staleBlob = join(cacheDir, "blob.data")
      writeFileSync(staleBlob, "STALE_DATA_FROM_PRIOR_SNAPSHOT")
      writeFileSync(tokFile, "refresh-secret-tok\n")
      chmodSync(tokFile, 0o400)

      writeFileSync(
        proxyCfgFile,
        JSON.stringify({
          layers: {
            base: {
              url: `http://127.0.0.1:${srvPort}/blob/v1?secret=INITIAL_CMDLINE_LEAK_GUARD`,
              refresh_url: `http://127.0.0.1:${srvPort}/presign/restore?part=base`,
              refresh_token_file: tokFile,
            },
            ovl502: {
              url: `http://127.0.0.1:${srvPort}/blob/v502?secret=INITIAL_CMDLINE_LEAK_GUARD`,
              refresh_url: `http://127.0.0.1:${srvPort}/presign/restore?part=base`,
              refresh_token_file: tokFile,
            },
          },
        }),
      )
      const pxStart = await runCmd("python3", [NYDUS_PY, "proxy", "--config-file", proxyCfgFile, "--port-file", proxyPortFile, "--pid-file", proxyPidFile, "--daemon"])
      expect(pxStart.status).toBe(0)
      const proxyPid = Number(readFileSync(proxyPidFile, "utf8").trim())
      const proxyPort = Number(readFileSync(proxyPortFile, "utf8").trim())
      trackPid(proxyPid)

      const cfgFile = join(work, "mount.cfg")
      writeFileSync(
        cfgFile,
        [
          `url=http://127.0.0.1:${srvPort}/blob/v1?secret=INITIAL_CMDLINE_LEAK_GUARD`,
          `refresh_url=http://127.0.0.1:${srvPort}/presign/restore?part=base`,
          `refresh_token_file=${tokFile}`,
        ].join("\n") + "\n",
      )

      const mountRes = await runCmd(
        "bash",
        [
          "-c",
          'exec python3 "$1" mount --part base --mount "$2" --proxy-url "$3" --cache-dir "$4" --pid-file "$5" --nydusd "$6" --config-fd 3 3<"$7"',
          "_",
          NYDUS_PY,
          mp,
          `http://127.0.0.1:${proxyPort}`,
          cacheDir,
          pidFile,
          nydusd,
          cfgFile,
        ],
        { timeoutMs: 10_000 },
      )
      if (mountRes.status !== 0) throw new Error(`mount failed: ${mountRes.stderr}`)
      const nydusdPid = Number(readFileSync(pidFile, "utf8").trim())
      trackPid(nydusdPid)
      trackMount(mp)

      // 1. Stale filecache blob from previous mount was evicted cleanly
      expect(existsSync(staleBlob)).toBe(false)

      // 2. /proc/<pid>/cmdline must NOT expose URL secrets on proxy or nydusd
      for (const procPid of [proxyPid, nydusdPid]) {
        const cmdline = await readFile(`/proc/${procPid}/cmdline`)
        expect(cmdline.toString("utf8")).not.toContain("INITIAL_CMDLINE_LEAK_GUARD")
        expect(cmdline.toString("utf8")).not.toContain("refresh-secret-tok")
      }

      // 3. Negative mtime file is readable cleanly
      const negSt = await lstat(join(mp, "custom", "nested", "dir", "neg-mtime.txt"))
      expect(negSt.isFile()).toBe(true)

      // 4. Read triggers 403 on v1 inside nydus proxy -> automatic X-Sbx-Snapshot-Token refresh to v2 -> succeeds!
      expect(await readFile(join(mp, "custom", "nested", "dir", "hello.txt"), "utf8")).toBe("hello-from-nydus\n")

      // 5. Blob-cache 502 wrapping origin HTTP 403 triggers proxy refresh cleanly too
      const res502 = await rawHttp({
        port: proxyPort,
        method: "GET",
        path: "/blobs/ovl502",
        headers: { Range: "bytes=-64" },
      })
      expect(res502.status).toBe(206)

      // 6. Update proxy config to /blob/v3 (Transfer-Encoding: chunked) & SIGHUP proxy -> uncached chunked.bin succeeds!
      writeFileSync(
        proxyCfgFile,
        JSON.stringify({
          layers: {
            base: {
              url: `http://127.0.0.1:${srvPort}/blob/v3?secret=reloaded`,
              refresh_url: `http://127.0.0.1:${srvPort}/presign/restore?part=base`,
              refresh_token_file: tokFile,
            },
          },
        }),
      )
      process.kill(proxyPid, "SIGHUP")
      await Bun.sleep(30)
      const gotBig = await readFile(join(mp, "custom", "nested", "dir", "chunked.bin"))
      expect(gotBig.equals(bigData)).toBe(true)
    })

    test("nydus.py daemon --control-sock: /health, /mount-stack pre-seeds blob.meta, keep_existing reload, /shutdown", async () => {
      if (!canMountFuseAndOverlay || !hasPython) return
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("nydus-daemon-sock-")
      const srcBase = join(work, "src-base")
      const srcOvl = join(work, "src-ovl")
      const mpBase = join(work, "mp-base")
      const mpOvl = join(work, "mp-ovl")
      const cacheBase = join(work, "cache", "base")
      const cacheOvl = join(work, "cache", "overlay")
      const pidBase = join(work, "base.pid")
      const pidOvl = join(work, "ovl.pid")
      const ctrlSock = join(work, "nydus-ctrl.sock")
      const cfgFile = join(work, "layers.json")
      const portFile = join(work, "daemon.port")
      const pidFile = join(work, "daemon.pid")
      const tokFile = join(work, "refresh.tok")
      const baseNydus = join(work, "base.nydus")
      const ovlNydus = join(work, "overlay.nydus")
      mkdirSync(join(srcBase, "app"), { recursive: true })
      mkdirSync(join(srcOvl, "plugin"), { recursive: true })
      mkdirSync(mpBase, { recursive: true })
      mkdirSync(mpOvl, { recursive: true })
      mkdirSync(cacheBase, { recursive: true })
      mkdirSync(cacheOvl, { recursive: true })
      writeFileSync(join(srcBase, "app", "hello.txt"), "hello-from-daemon\n")
      writeFileSync(join(srcOvl, "plugin", "extra.txt"), "hello-from-overlay\n")
      writeFileSync(tokFile, "daemon-refresh-secret-tok\n")
      writeFileSync(cfgFile, "{}\n")

      const pBase = await runCmd("python3", [NYDUS_PY, "pack", "--src", srcBase, "-o", baseNydus, "--nydus-image", nydusImage])
      expect(pBase.status).toBe(0)
      const pOvl = await runCmd("python3", [NYDUS_PY, "pack", "--src", srcOvl, "-o", ovlNydus, "--nydus-image", nydusImage])
      expect(pOvl.status).toBe(0)
      const baseBytes = readFileSync(baseNydus)
      const ovlBytes = readFileSync(ovlNydus)

      const v2RangeRequests: Array<{ path: string; range: string | undefined }> = []
      const srv = createServer((req, res) => {
        const u = new URL(req.url || "/", "http://127.0.0.1")
        if (req.method === "GET" && u.pathname === "/presign/restore") {
          if (req.headers["x-sbx-snapshot-token"] !== "daemon-refresh-secret-tok") {
            res.writeHead(403)
            res.end("forbidden")
            return
          }
          const part = u.searchParams.get("part") === "overlay" ? "overlay" : "base"
          const targetPath = part === "overlay" ? "/blob/ovl" : "/blob/base-v2"
          res.writeHead(200, { "content-type": "application/json" })
          res.end(JSON.stringify({ url: `http://127.0.0.1:${srvPort}${targetPath}?secret=REFRESHED` }))
          return
        }
        if (u.pathname === "/blob/base-v1") {
          // Tail TOC Range read succeeds on initial mount; chunk reads simulate URL expiration (403)
          const rng = req.headers.range
          if (rng && rng.startsWith("bytes=-")) {
            const suf = Number(rng.slice(7))
            const start = Math.max(0, baseBytes.length - suf)
            const body = baseBytes.subarray(start)
            res.writeHead(206, {
              "content-length": String(body.length),
              "content-range": `bytes ${start}-${baseBytes.length - 1}/${baseBytes.length}`,
            })
            res.end(body)
            return
          }
          res.writeHead(403)
          res.end("expired")
          return
        }
        if (u.pathname === "/blob/base-v2" || u.pathname === "/blob/ovl") {
          const buf = u.pathname === "/blob/ovl" ? ovlBytes : baseBytes
          const rng = req.headers.range
          if (u.pathname === "/blob/base-v2") {
            v2RangeRequests.push({ path: u.pathname, range: rng })
          }
          if (rng && rng.startsWith("bytes=")) {
            const spec = rng.slice(6).trim()
            const [a, b] = spec.split("-", 2)
            let start = 0
            let end = buf.length - 1
            if (a === "") {
              start = Math.max(0, buf.length - Number(b))
            } else {
              start = Number(a)
              if (b) end = Math.min(buf.length - 1, Number(b))
            }
            const body = buf.subarray(start, end + 1)
            res.writeHead(206, {
              "content-length": String(body.length),
              "content-range": `bytes ${start}-${end}/${buf.length}`,
            })
            res.end(body)
            return
          }
          res.writeHead(200, { "content-length": String(buf.length) })
          res.end(buf)
          return
        }
        res.writeHead(404)
        res.end()
      })
      cleanups.push(() => {
        try {
          srv.close()
        } catch {
          // already closed
        }
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      const srvPort = (srv.address() as { port: number }).port

      const unixJson = (method: "GET" | "POST", path: string, body?: unknown) =>
        new Promise<{ status: number; body: Record<string, unknown> }>((resolvePromise, reject) => {
          const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8")
          const req = httpRequest(
            {
              socketPath: ctrlSock,
              path,
              method,
              headers: payload
                ? { "content-type": "application/json", "content-length": String(payload.byteLength) }
                : undefined,
            },
            (res) => {
              const chunks: Buffer[] = []
              res.on("data", (c: Buffer) => chunks.push(c))
              res.on("end", () => {
                resolvePromise({
                  status: res.statusCode ?? 0,
                  body: JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>,
                })
              })
            },
          )
          req.on("error", reject)
          if (payload) req.write(payload)
          req.end()
        })

      const startDaemon = await runCmd("python3", [
        NYDUS_PY,
        "daemon",
        "--control-sock",
        ctrlSock,
        "--config-file",
        cfgFile,
        "--port-file",
        portFile,
        "--pid-file",
        pidFile,
        "--daemon",
      ])
      expect(startDaemon.status).toBe(0)
      const daemonPid = Number(readFileSync(pidFile, "utf8").trim())
      const daemonPort = Number(readFileSync(portFile, "utf8").trim())
      trackPid(daemonPid)

      const health = await unixJson("GET", "/health")
      expect(health.status).toBe(200)
      expect(health.body.ok).toBe(true)
      expect(health.body.port).toBe(daemonPort)
      expect(health.body.pid).toBe(daemonPid)

      const mountBase = await unixJson("POST", "/mount-stack", {
        keep_existing: false,
        layers: [
          {
            part: "base",
            url: `http://127.0.0.1:${srvPort}/blob/base-v1?secret=UNIX_CMDLINE_LEAK_GUARD`,
            refresh_url: `http://127.0.0.1:${srvPort}/presign/restore?part=base`,
            refresh_token_file: tokFile,
            mount: mpBase,
            cache_dir: cacheBase,
            pid_file: pidBase,
            nydusd,
            mode: "auto",
          },
        ],
      })
      expect(mountBase.status).toBe(200)
      expect(mountBase.body.ok).toBe(true)
      trackMount(mpBase)
      const baseNydusdPid = Number(readFileSync(pidBase, "utf8").trim())
      trackPid(baseNydusdPid)

      // Pre-seeded blob.meta must already exist from tail extraction
      expect(existsSync(join(cacheBase, "base.blob.meta"))).toBe(true)

      // Neither daemon nor nydusd /proc/<pid>/cmdline may expose presigned secrets
      for (const procPid of [daemonPid, baseNydusdPid]) {
        const cmdline = (await readFile(`/proc/${procPid}/cmdline`)).toString("utf8")
        expect(cmdline).not.toContain("UNIX_CMDLINE_LEAK_GUARD")
        expect(cmdline).not.toContain("daemon-refresh-secret-tok")
      }

      // First file read refreshes v1 -> v2 and triggers only a single chunk Range GET (no extra blob.meta GET)
      v2RangeRequests.length = 0
      expect(await readFile(join(mpBase, "app", "hello.txt"), "utf8")).toBe("hello-from-daemon\n")
      expect(v2RangeRequests.length).toBe(1)

      // Add overlay via POST /mount-stack with keep_existing: true and verify both layers remain readable
      const mountOvl = await unixJson("POST", "/mount-stack", {
        keep_existing: true,
        layers: [
          {
            part: "overlay",
            url: `http://127.0.0.1:${srvPort}/blob/ovl?secret=OVL_SECRET`,
            mount: mpOvl,
            cache_dir: cacheOvl,
            pid_file: pidOvl,
            nydusd,
            mode: "auto",
          },
        ],
      })
      expect(mountOvl.status).toBe(200)
      expect(mountOvl.body.ok).toBe(true)
      trackMount(mpOvl)
      const ovlNydusdPid = Number(readFileSync(pidOvl, "utf8").trim())
      trackPid(ovlNydusdPid)

      expect(await readFile(join(mpBase, "app", "hello.txt"), "utf8")).toBe("hello-from-daemon\n")
      expect(await readFile(join(mpOvl, "plugin", "extra.txt"), "utf8")).toBe("hello-from-overlay\n")

      // Unmount FUSE mounts before shutting down the daemon cleanly via POST /shutdown
      await runCmd("umount", [mpOvl])
      await runCmd("umount", [mpBase])
      const shut = await unixJson("POST", "/shutdown", {})
      expect(shut.status).toBe(200)
      expect(shut.body.ok).toBe(true)
      const deadDeadline = Date.now() + 2000
      let stillAlive = true
      while (Date.now() < deadDeadline) {
        try {
          process.kill(daemonPid, 0)
          const st = readFileSync(`/proc/${daemonPid}/stat`, "utf8")
          const ci = st.lastIndexOf(")")
          if (ci !== -1 && st.slice(ci + 2, ci + 3) === "Z") {
            stillAlive = false
            break
          }
          await Bun.sleep(20)
        } catch {
          stillAlive = false
          break
        }
      }
      expect(stillAlive).toBe(false)
    })

    test("nydus.py daemon --nydus-root shares 1 nydusd --apisock across /base + /overlay, supports OverlayFS whiteouts and /unmount-part keep_base", async () => {
      if (!canMountFuseAndOverlay || !hasPython) return
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("nydus-shared-root-")
      const srcBase = join(work, "src-base")
      const srcOvl = join(work, "src-ovl")
      const nydusRoot = join(work, "nydus-root")
      const merged = join(work, "merged")
      const upper = join(work, "upper")
      const ovlWork = join(work, "work")
      const cacheBase = join(work, "cache", "base")
      const cacheOvl = join(work, "cache", "overlay")
      const pidBase = join(work, "base.pid")
      const pidOvl = join(work, "ovl.pid")
      const ctrlSock = join(work, "ctrl.sock")
      const cfgFile = join(work, "layers.json")
      const portFile = join(work, "daemon.port")
      const pidFile = join(work, "daemon.pid")
      const nydusdPidFile = join(work, "nydusd.pid")
      const baseNydus = join(work, "base.nydus")
      const ovlNydus = join(work, "ovl.nydus")

      for (const d of [join(srcBase, "srv", "replaced"), join(srcOvl, "replaced"), nydusRoot, merged, upper, ovlWork, cacheBase, cacheOvl]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(join(srcBase, "srv", "keep.txt"), "from-base\n")
      writeFileSync(join(srcBase, "srv", "rm-me.txt"), "stale-base\n")
      writeFileSync(join(srcBase, "srv", "replaced", "old.txt"), "old-dir-entry\n")
      writeFileSync(join(srcOvl, "replaced", "fresh.txt"), "fresh-overlay\n")
      const pyWhiteout = spawnSync("python3", [
        "-c",
        `import os, sys; o = sys.argv[1]; os.mknod(os.path.join(o, "rm-me.txt"), 0o20000 | 0o000, os.makedev(0, 0)); os.setxattr(os.path.join(o, "replaced"), b"trusted.overlay.opaque", b"y")`,
        srcOvl,
      ])
      expect(pyWhiteout.status).toBe(0)
      writeFileSync(cfgFile, "{}\n")

      expect((await runCmd("python3", [NYDUS_PY, "pack", "--src", srcBase, "-o", baseNydus, "--nydus-image", nydusImage])).status).toBe(0)
      expect((await runCmd("python3", [NYDUS_PY, "pack", "--src", srcOvl, "--prefix", "srv", "-o", ovlNydus, "--nydus-image", nydusImage])).status).toBe(0)

      const blobs: Record<string, Buffer> = {
        "/base.nydus": readFileSync(baseNydus),
        "/ovl.nydus": readFileSync(ovlNydus),
      }
      const srv = createServer((req, res) => {
        const u = new URL(req.url || "/", "http://127.0.0.1")
        const buf = blobs[u.pathname]
        if (!buf) {
          res.writeHead(404)
          res.end()
          return
        }
        const rng = req.headers.range
        if (rng && rng.startsWith("bytes=")) {
          const [a, b] = rng.slice(6).trim().split("-", 2)
          const start = a === "" ? Math.max(0, buf.length - Number(b)) : Number(a)
          const end = a === "" || !b ? buf.length - 1 : Math.min(buf.length - 1, Number(b))
          const body = buf.subarray(start, end + 1)
          res.writeHead(206, {
            "content-length": String(body.length),
            "content-range": `bytes ${start}-${end}/${buf.length}`,
          })
          res.end(body)
          return
        }
        res.writeHead(200, { "content-length": String(buf.length) })
        res.end(buf)
      })
      cleanups.push(() => {
        try {
          srv.close()
        } catch {
          // ignore
        }
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      const srvPort = (srv.address() as { port: number }).port

      const unixJson = (method: "GET" | "POST", path: string, body?: unknown) =>
        new Promise<{ status: number; body: Record<string, unknown> }>((resolvePromise, reject) => {
          const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8")
          const req = httpRequest(
            {
              socketPath: ctrlSock,
              path,
              method,
              headers: payload
                ? { "content-type": "application/json", "content-length": String(payload.byteLength) }
                : undefined,
            },
            (res) => {
              const chunks: Buffer[] = []
              res.on("data", (c: Buffer) => chunks.push(c))
              res.on("end", () => {
                resolvePromise({
                  status: res.statusCode ?? 0,
                  body: JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>,
                })
              })
            },
          )
          req.on("error", reject)
          if (payload) req.write(payload)
          req.end()
        })

      const start = await runCmd("python3", [
        NYDUS_PY,
        "daemon",
        "--control-sock",
        ctrlSock,
        "--config-file",
        cfgFile,
        "--port-file",
        portFile,
        "--pid-file",
        pidFile,
        "--nydusd",
        nydusd,
        "--nydus-root",
        nydusRoot,
        "--nydusd-pid-file",
        nydusdPidFile,
        "--fuse-threads",
        "2",
        "--daemon",
      ])
      expect(start.status).toBe(0)
      const daemonPid = Number(readFileSync(pidFile, "utf8").trim())
      const sharedNydusdPid = Number(readFileSync(nydusdPidFile, "utf8").trim())
      trackPid(daemonPid)
      trackPid(sharedNydusdPid)
      trackMount(nydusRoot)

      const health = await unixJson("GET", "/health")
      expect(health.status).toBe(200)
      expect(health.body.nydusRoot).toBe(nydusRoot)
      expect(health.body.nydusdPid).toBe(sharedNydusdPid)

      const mountRes = await unixJson("POST", "/mount-stack", {
        keep_existing: false,
        layers: [
          {
            part: "base",
            url: `http://127.0.0.1:${srvPort}/base.nydus`,
            mount: join(nydusRoot, "base"),
            cache_dir: cacheBase,
            pid_file: pidBase,
            mode: "auto",
          },
          {
            part: "overlay",
            url: `http://127.0.0.1:${srvPort}/ovl.nydus`,
            mount: join(nydusRoot, "overlay"),
            cache_dir: cacheOvl,
            pid_file: pidOvl,
            mode: "auto",
          },
        ],
      })
      expect(mountRes.status).toBe(200)
      expect(mountRes.body.ok).toBe(true)
      expect(Number(readFileSync(pidBase, "utf8").trim())).toBe(sharedNydusdPid)
      expect(Number(readFileSync(pidOvl, "utf8").trim())).toBe(sharedNydusdPid)

      const ovlMnt = await runCmd("mount", [
        "-t",
        "overlay",
        "overlay",
        "-o",
        `lowerdir=${join(nydusRoot, "overlay")}:${join(nydusRoot, "base")},upperdir=${upper},workdir=${ovlWork}`,
        merged,
      ])
      expect(ovlMnt.status).toBe(0)
      trackMount(merged)

      expect(await readFile(join(merged, "srv", "keep.txt"), "utf8")).toBe("from-base\n")
      expect(existsSync(join(merged, "srv", "rm-me.txt"))).toBe(false)
      expect(existsSync(join(merged, "srv", "replaced", "old.txt"))).toBe(false)
      expect(await readFile(join(merged, "srv", "replaced", "fresh.txt"), "utf8")).toBe("fresh-overlay\n")

      // Unmount overlayfs, drop /overlay via keep_base=true, and confirm /base stays live
      expect((await runCmd("umount", [merged])).status).toBe(0)
      const umPart = await unixJson("POST", "/unmount-part", { keep_base: true })
      expect(umPart.status).toBe(200)
      expect(existsSync(join(nydusRoot, "overlay", "replaced", "fresh.txt"))).toBe(false)
      expect(await readFile(join(nydusRoot, "base", "srv", "keep.txt"), "utf8")).toBe("from-base\n")

      const shut = await unixJson("POST", "/shutdown", {})
      expect(shut.status).toBe(200)
      const umDeadline = Date.now() + 2000
      while (Date.now() < umDeadline && readFileSync("/proc/mounts", "utf8").includes(` ${nydusRoot} `)) {
        await Bun.sleep(20)
      }
      expect(readFileSync("/proc/mounts", "utf8")).not.toContain(` ${nydusRoot} `)
    })

    test("nydus.py pack tiered ordering co-locates <=64 KiB files into <=2 HTTP Range GETs while preserving hardlinks, whiteouts, opaque dirs, and excluding throwaway", async () => {
      if (!canMountFuseAndOverlay || !hasPython) return
      const { nydusd, nydusImage } = ensureTestNydusBins()
      const work = mkTmpDir("nydus-tiered-pack-")
      const src = join(work, "src")
      const srcOvl = join(work, "src-ovl")
      const mp = join(work, "mp")
      const cacheDir = join(work, "cache")
      const pidFile = join(work, "nydusd.pid")
      const ctrlSock = join(work, "ctrl.sock")
      const cfgFile = join(work, "layers.json")
      const dPortFile = join(work, "daemon.port")
      const dPidFile = join(work, "daemon.pid")
      const baseNydus = join(work, "tiered.nydus")
      const ovlNydus = join(work, "tiered-ovl.nydus")

      mkdirSync(join(src, "tmp"), { recursive: true })
      mkdirSync(join(src, "var", "lib", "apt", "lists"), { recursive: true })
      mkdirSync(join(src, "var", "cache", "apt", "archives", "partial"), { recursive: true })
      mkdirSync(join(srcOvl, "replaced"), { recursive: true })
      mkdirSync(mp, { recursive: true })
      mkdirSync(cacheDir, { recursive: true })
      writeFileSync(join(src, "tmp", "junk.tmp"), "throwaway\n")
      writeFileSync(join(src, "var", "lib", "apt", "lists", "Packages"), "throwaway\n")
      writeFileSync(join(src, "var", "cache", "apt", "archives", "pkg.deb"), "throwaway-deb\n")

      const smallFiles: string[] = []
      const pyGen = spawnSync(
        "python3",
        [
          "-c",
          `import os, sys
src, ovl = sys.argv[1], sys.argv[2]
for i in range(20):
    d = os.path.join(src, f"srv/pkg-{i:02d}")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, f"mod_{i:02d}.ts"), "w").write(f"export const ID = {i};\\n" * 40)
    open(os.path.join(d, f"big_{i:02d}.bin"), "wb").write(os.urandom(320 * 1024))
os.makedirs(os.path.join(src, "srv/hl"), exist_ok=True)
open(os.path.join(src, "srv/hl/a.txt"), "w").write("hardlink-shared\\n")
os.link(os.path.join(src, "srv/hl/a.txt"), os.path.join(src, "srv/hl/b.txt"))
open(os.path.join(src, "srv/rm-target.txt"), "w").write("old\\n")
os.setxattr(os.path.join(src, "srv/pkg-00/mod_00.ts"), b"user.sbx", b"kept")
try:
    os.setxattr(os.path.join(src, "srv/pkg-00/mod_00.ts"), b"security.selinux", b"unconfined_u:object_r:user_tmp_t:s0")
except OSError:
    pass
os.mknod(os.path.join(ovl, "rm-target.txt"), 0o20000 | 0o000, os.makedev(0, 0))
os.setxattr(os.path.join(ovl, "replaced"), b"trusted.overlay.opaque", b"y")
open(os.path.join(ovl, "replaced/new.txt"), "w").write("opaque-new\\n")
`,
          src,
          srcOvl,
        ],
      )
      expect(pyGen.status).toBe(0)
      for (let i = 0; i < 20; i++) smallFiles.push(`srv/pkg-${String(i).padStart(2, "0")}/mod_${String(i).padStart(2, "0")}.ts`)

      expect((await runCmd("python3", [NYDUS_PY, "pack", "--src", src, "--exclude-throwaway", "-o", baseNydus, "--nydus-image", nydusImage])).status).toBe(0)
      expect((await runCmd("python3", [NYDUS_PY, "pack", "--src", srcOvl, "--prefix", "srv", "-o", ovlNydus, "--nydus-image", nydusImage])).status).toBe(0)
      const imgBytes = readFileSync(baseNydus)
      const rangeReqs: string[] = []
      const srv = createServer((req, res) => {
        const u = new URL(req.url || "/", "http://127.0.0.1")
        if (u.pathname !== "/tiered.nydus") {
          res.writeHead(404)
          res.end()
          return
        }
        const rng = req.headers.range
        if (rng && rng.startsWith("bytes=")) {
          rangeReqs.push(rng)
          const [a, b] = rng.slice(6).trim().split("-", 2)
          const start = a === "" ? Math.max(0, imgBytes.length - Number(b)) : Number(a)
          const end = a === "" || !b ? imgBytes.length - 1 : Math.min(imgBytes.length - 1, Number(b))
          const body = imgBytes.subarray(start, end + 1)
          res.writeHead(206, {
            "content-length": String(body.length),
            "content-range": `bytes ${start}-${end}/${imgBytes.length}`,
          })
          res.end(body)
          return
        }
        res.writeHead(200, { "content-length": String(imgBytes.length) })
        res.end(imgBytes)
      })
      cleanups.push(() => {
        try {
          srv.close()
        } catch {
          // ignore
        }
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      const srvPort = (srv.address() as { port: number }).port

      writeFileSync(cfgFile, "{}\n")
      const start = await runCmd("python3", [
        NYDUS_PY,
        "daemon",
        "--control-sock",
        ctrlSock,
        "--config-file",
        cfgFile,
        "--port-file",
        dPortFile,
        "--pid-file",
        dPidFile,
        "--daemon",
      ])
      expect(start.status).toBe(0)
      trackPid(Number(readFileSync(dPidFile, "utf8").trim()))

      const mountRes = await new Promise<{ status: number }>((resolvePromise, reject) => {
        const body = Buffer.from(
          JSON.stringify({
            keep_existing: false,
            layers: [
              {
                part: "base",
                url: `http://127.0.0.1:${srvPort}/tiered.nydus`,
                mount: mp,
                cache_dir: cacheDir,
                pid_file: pidFile,
                nydusd,
                mode: "auto",
              },
            ],
          }),
          "utf8",
        )
        const req = httpRequest(
          {
            socketPath: ctrlSock,
            path: "/mount-stack",
            method: "POST",
            headers: { "content-type": "application/json", "content-length": String(body.byteLength) },
          },
          (res) => {
            res.resume()
            res.on("end", () => resolvePromise({ status: res.statusCode ?? 0 }))
          },
        )
        req.on("error", reject)
        req.write(body)
        req.end()
      })
      expect(mountRes.status).toBe(200)
      trackMount(mp)
      trackPid(Number(readFileSync(pidFile, "utf8").trim()))

      // Only measure Range GETs triggered by reading all 20 small .ts files scattered across 20 dirs
      rangeReqs.length = 0
      for (const rel of smallFiles) {
        const txt = await readFile(join(mp, rel), "utf8")
        expect(txt).toContain("export const ID = ")
      }
      expect(rangeReqs.length).toBeLessThanOrEqual(2)

      // Throwaway excluded, hardlinks preserved, user xattr kept, security.selinux excluded
      expect(existsSync(join(mp, "tmp", "junk.tmp"))).toBe(false)
      expect(existsSync(join(mp, "var", "lib", "apt", "lists", "Packages"))).toBe(false)
      expect(existsSync(join(mp, "var", "cache", "apt", "archives", "pkg.deb"))).toBe(false)
      expect(await readFile(join(mp, "srv", "hl", "a.txt"), "utf8")).toBe("hardlink-shared\n")
      expect(await readFile(join(mp, "srv", "hl", "b.txt"), "utf8")).toBe("hardlink-shared\n")
      const xaCheck = spawnSync("python3", [
        "-c",
        `import os, sys; xa = os.listxattr(sys.argv[1]); assert "user.sbx" in xa, xa; assert "security.selinux" not in xa, xa`,
        join(mp, "srv", "pkg-00", "mod_00.ts"),
      ])
      expect(xaCheck.status).toBe(0)
    })
  }

  test("nydus.py skips UNIX sockets, launch.sh passes --live for sleep allow_warn=1 and surfaces pack stderr, and layer.py rejects legacy .tar.zst upload keys", async () => {
    if (!hasPython) return
    const work = mkTmpDir("sbx-nydus-sleep-guard-")
    const src = join(work, "src")
    mkdirSync(src, { recursive: true })
    writeFileSync(join(src, "keep.txt"), "ok\n")

    // 1. nydus.py _build_tiered_tar_filelist skips UNIX domain sockets (and cmd_pack ignores them cleanly on Linux).
    const sockCheck = spawnSync(
      "python3",
      [
        "-c",
        `import importlib.util, os, socket, sys
spec = importlib.util.spec_from_file_location("nydus", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock_path = os.path.join(sys.argv[2], "live.sock")
sock.bind(sock_path)
try:
    paths = m._build_tiered_tar_filelist(sys.argv[2], True)
    assert "./live.sock" not in paths, f"unexpected socket in {paths}"
    assert "./keep.txt" in paths, f"missing keep.txt in {paths}"
finally:
    sock.close()
`,
        NYDUS_PY,
        src,
      ],
      { encoding: "utf8" },
    )
    if (sockCheck.status !== 0) {
      throw new Error(`sockCheck failed (${sockCheck.status}):\n${sockCheck.stderr}\n${sockCheck.stdout}`)
    }

    // 2. launch.sh _sbx_upload_part_nydus forwards --live when is_live=0, allow_warn=1 and preserves trailing pack error detail.
    const fakeNydusImage = join(work, "nydus-image")
    writeFileSync(fakeNydusImage, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
    const fakeNydusPy = join(work, "fake_nydus.py")
    writeFileSync(
      fakeNydusPy,
      `import os, sys
if os.environ.get("FAKE_NYDUS_FAIL") == "1":
    sys.stderr.write("first noise\\ntar stream failed (2): ./vanished: No such file\\n")
    sys.exit(1)
out_idx = sys.argv.index("-o") + 1
open(sys.argv[out_idx], "wb").write(b"fake-nydus")
open(os.environ["ARGS_OUT"], "w").write(" ".join(sys.argv[1:]))
sys.stderr.write("sbx-timing: phase=nydus_pack size=10 toc=1 boot=1 prefix=/ ms=1\\n")
`,
    )
    const fakeLayerPy = join(work, "fake_layer.py")
    writeFileSync(fakeLayerPy, "import sys\nopen(sys.argv[1] + '.ran', 'w').write('ok') if False else None\n")
    const tokFile = join(work, "tok")
    mkdirSync(join(work, "snap"), { recursive: true })
    writeFileSync(join(work, "snap", "token"), "t")
    writeFileSync(tokFile, "t")
    const argsOut = join(work, "pack-args.txt")
    const diskDir = join(work, "disk")
    mkdirSync(diskDir, { recursive: true })

    const okRes = spawnSync(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
DISK="${diskDir}"
RUN_DIR="${work}"
NITRO_DIR="${work}"
SNAPSHOT_DIR="${join(work, "snap")}"
_sbx_find_nydus_image() { echo "${fakeNydusImage}"; }
_sbx_upload_part_nydus "${fakeNydusPy}" "${fakeLayerPy}" "http://127.0.0.1:9" "s1" "${src}" "" "" "0" "1"`,
      ],
      { env: { ...process.env, ARGS_OUT: argsOut, SBX_NYDUS_PACKER: "python" }, encoding: "utf8" },
    )
    expect(okRes.status).toBe(0)
    expect(readFileSync(argsOut, "utf8")).toContain("--live")
    expect(okRes.stderr).toContain("sbx-timing: phase=nydus_pack")

    const failRes = spawnSync(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
DISK="${diskDir}"
RUN_DIR="${work}"
NITRO_DIR="${work}"
SNAPSHOT_DIR="${join(work, "snap")}"
_sbx_find_nydus_image() { echo "${fakeNydusImage}"; }
_sbx_upload_part_nydus "${fakeNydusPy}" "${fakeLayerPy}" "http://127.0.0.1:9" "s1" "${src}" "" "" "0" "1"`,
      ],
      { env: { ...process.env, ARGS_OUT: argsOut, FAKE_NYDUS_FAIL: "1", SBX_NYDUS_PACKER: "python" }, encoding: "utf8" },
    )
    expect(failRes.status).not.toBe(0)
    expect(failRes.stderr).toContain("sbx: snapshot nydus pack failed (tar stream failed (2): ./vanished: No such file)")

    // 3. layer.py upload --format nydus rejects legacy snapshot-proxy returning a .tar.zst key before PUTting bytes.
    let cachePutHits = 0
    let mockPort = 0
    const mockProxy = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (req) => {
        const u = new URL(req.url)
        if (u.pathname === "/presign/upload/local") {
          return Response.json({
            cachePutUrl: `http://127.0.0.1:${mockPort}/cache-put`,
            key: "snapshots/s1.tar.zst",
            contentType: "application/zstd",
          })
        }
        if (u.pathname === "/cache-put") {
          cachePutHits++
          return new Response("ok", { status: 200 })
        }
        return new Response("not found", { status: 404 })
      },
    })
    mockPort = mockProxy.port ?? 0
    cleanups.push(() => mockProxy.stop(true))
    const blobFile = join(work, "sample.nydus")
    writeFileSync(blobFile, Buffer.alloc(1024, 0x41))
    const upRes = await runCmd(
      "python3",
      [
        LAYER_PY,
        "upload",
        "--url",
        `http://127.0.0.1:${mockPort}`,
        "--token-file",
        tokFile,
        "--id",
        "s1",
        "--compression",
        "zstd",
        "--part",
        "upper",
        "--format",
        "nydus",
      ],
      { stdin: readFileSync(blobFile), timeoutMs: 5_000 },
    )
    expect(upRes.status).not.toBe(0)
    expect(upRes.stderr).toContain("snapshot-proxy does not support format=nydus")
    expect(cachePutHits).toBe(0)
  })

  test("launch.sh _sbx_http_health_code returns 000 on connect error so _sbx_wait_snapshot_health retries, and _sbx_fuse_available honors SBX_DISABLE_FUSE", async () => {
    const work = mkTmpDir("sbx-health-fuse-")
    const closedSrv = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("ok") })
    const deadPort = closedSrv.port!
    closedSrv.stop(true)

    const codeRes = spawnSync(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
c1=$(_sbx_http_health_code "http://127.0.0.1:${deadPort}/health" "tok")
c2=$(_sbx_http_health_code "http://127.0.0.1:${deadPort}/health")
printf '%s|%s\n' "$c1" "$c2"
_sbx_wait_snapshot_health "http://127.0.0.1:${deadPort}" "tok" 2 || echo "WAIT_FAILED:$health_tries"
SBX_DISABLE_FUSE=1 _sbx_fuse_available && echo "FUSE_ENABLED_UNEXPECTED" || echo "FUSE_DISABLED_OK"
fake_proc="${work}/filesystems"
printf 'nodev\toverlay\n' > "$fake_proc"
SBX_PROC_FILESYSTEMS="$fake_proc" _sbx_fuse_available && echo "NOFUSE_UNEXPECTED" || echo "NOFUSE_OK"`,
      ],
      { encoding: "utf8" },
    )
    expect(codeRes.status).toBe(0)
    expect(codeRes.stdout).toContain("000|000")
    expect(codeRes.stdout).toContain("WAIT_FAILED:3")
    expect(codeRes.stdout).toContain("FUSE_DISABLED_OK")
    expect(codeRes.stdout).toContain("NOFUSE_OK")
  })

  test("launch.sh _sbx_lazy_backend prefers sbx-nfs over FUSE, _sbx_restore_json_can_fallback honors NFS, and base image compiles sbx-nfs", () => {
    const work = mkTmpDir("sbx-nfs-launch-")
    const fakeProcNfs = join(work, "proc_nfs")
    const fakeProcFuse = join(work, "proc_fuse")
    const fakeProcNone = join(work, "proc_none")
    writeFileSync(fakeProcNfs, "nodev\toverlay\nnodev\tnfs\n")
    writeFileSync(fakeProcFuse, "nodev\toverlay\nnodev\tfuse\n")
    writeFileSync(fakeProcNone, "nodev\toverlay\n")

    const fakeNfs = join(work, "sbx-nfs")
    const fakeNydusd = join(work, "nydusd")
    writeFileSync(fakeNfs, "#!/bin/sh\nexit 0\n")
    writeFileSync(fakeNydusd, "#!/bin/sh\nexit 0\n")
    chmodSync(fakeNfs, 0o755)
    chmodSync(fakeNydusd, 0o755)

    const restoreJson = join(work, "restore.json")
    writeFileSync(restoreJson, JSON.stringify({ base: { format: "nydus", compression: "zstd" } }))

    const res = spawnSync(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
echo "B_NFS=$(SBX_PROC_FILESYSTEMS="${fakeProcNfs}" SBX_NFS_BIN="${fakeNfs}" SBX_DISABLE_FUSE=1 _sbx_lazy_backend)"
echo "B_DIS=$(SBX_PROC_FILESYSTEMS="${fakeProcNfs}" SBX_NFS_BIN="${fakeNfs}" SBX_DISABLE_NFS=1 SBX_DISABLE_FUSE=1 _sbx_lazy_backend || echo NONE)"
echo "B_FORCE_FUSE=$(SBX_PROC_FILESYSTEMS="${fakeProcNone}" SBX_NFS_BIN="${fakeNfs}" SBX_NYDUSD_BIN="${fakeNydusd}" SBX_LAZY_BACKEND=fuse _sbx_lazy_backend || echo NONE)"
SBX_PROC_FILESYSTEMS="${fakeProcNfs}" SBX_NFS_BIN="${fakeNfs}" SBX_DISABLE_FUSE=1 _sbx_restore_json_can_fallback "${restoreJson}" && echo "FB_NFS_OK" || echo "FB_NFS_FAIL"
SBX_PROC_FILESYSTEMS="${fakeProcNone}" SBX_NFS_BIN="${fakeNfs}" SBX_DISABLE_FUSE=1 _sbx_restore_json_can_fallback "${restoreJson}" && echo "FB_NONE_UNEXPECTED" || echo "FB_NONE_BLOCKED"
SBX_LAZY_NYDUS_ROOT="${work}/nr"
_sbx_is_path_mounted() { [ "$1" = "${work}/nr/base" ]; }
_sbx_is_lazy_mp_live "${work}/nr/base" && echo "LIVE_OK" || echo "LIVE_FAIL"`,
      ],
      { encoding: "utf8" },
    )
    expect(res.status).toBe(0)
    expect(res.stdout).toContain("B_NFS=nfs")
    expect(res.stdout).toContain("B_DIS=NONE")
    expect(res.stdout).toContain("B_FORCE_FUSE=NONE")
    expect(res.stdout).toContain("FB_NFS_OK")
    expect(res.stdout).toContain("FB_NONE_BLOCKED")
    expect(res.stdout).toContain("LIVE_OK")

    const nitroSteps = basePlugin().image!({ settings: { image: [] }, provider: { name: "nitro" } } as any)
    const nfsStep = nitroSteps.find((s) => s.id === "sbx-nfs")
    expect(nfsStep).toBeDefined()
    expect(nfsStep!.order).toBe(86)
    const nfsCmds = nfsStep!.commands.join("\n")
    expect(nfsCmds).toContain("/usr/local/bin/sbx-nfs")
    expect(nfsCmds).toContain("cargo build --manifest-path")
    for (const line of nfsStep!.commands) {
      expect(line.length).toBeLessThan(65535)
    }
    expect(basePlugin().image!({ settings: { image: [] }, provider: { name: "docker" } } as any).find((s) => s.id === "sbx-nfs")).toBeUndefined()
  })

  test("sbx-nfs daemon --no-mount serves /health, /mount-stack, and live TCP MOUNTv3 + NFSv3 READ over HTTP Range", async () => {
    const nfsBin = [process.env.SBX_NFS_BIN, "/tmp/sbx-nfs-build/sbx-nfs", "/usr/local/bin/sbx-nfs"].find(
      (p) => typeof p === "string" && p.length > 0 && existsSync(p),
    )
    const niBin = existsSync("/tmp/sbx-nfs-build/nydus-image")
      ? "/tmp/sbx-nfs-build/nydus-image"
      : ensureTestNydusBins().nydusImage
    if (!nfsBin || !niBin) return

    const work = mkTmpDir("sbx-nfs-e2e-")
    const srcDir = join(work, "src")
    mkdirSync(srcDir, { recursive: true })
    writeFileSync(join(srcDir, "hello.txt"), "hello-sbx-nfs-tcp\n")
    chmodSync(join(srcDir, "hello.txt"), 0o644)

    const nydusBlob = join(work, "base.nydus")
    const pk = spawnSync("python3", [NYDUS_PY, "pack", "--src", srcDir, "-o", nydusBlob, "--nydus-image", niBin], { encoding: "utf8" })
    expect(pk.status).toBe(0)
    const blobBytes = readFileSync(nydusBlob)

    // Serve the .nydus file over HTTP Range
    const srv = createServer((req, res) => {
      const rng = req.headers.range
      if (typeof rng === "string" && rng.startsWith("bytes=")) {
        const spec = rng.slice(6)
        let start = 0
        let end = blobBytes.length - 1
        if (spec.startsWith("-")) {
          const suf = Number(spec.slice(1))
          start = Math.max(0, blobBytes.length - suf)
        } else {
          const [a, b] = spec.split("-")
          start = Number(a)
          if (b) end = Math.min(blobBytes.length - 1, Number(b))
        }
        const slice = blobBytes.subarray(start, end + 1)
        res.writeHead(206, {
          "Content-Range": `bytes ${start}-${end}/${blobBytes.length}`,
          "Content-Length": String(slice.length),
          "Accept-Ranges": "bytes",
        })
        res.end(slice)
        return
      }
      res.writeHead(200, { "Content-Length": String(blobBytes.length) })
      res.end(blobBytes)
    })
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
    const addr = srv.address() as { port: number }
    const blobUrl = `http://127.0.0.1:${addr.port}/base.nydus`

    const ctrlSock = join(work, "ctrl.sock")
    const portFile = join(work, "proxy.port")
    const pidFile = join(work, "daemon.pid")
    const startDaemon = spawnSync(
      nfsBin,
      ["daemon", "--control-sock", ctrlSock, "--port-file", portFile, "--pid-file", pidFile, "--no-mount", "--daemon"],
      { encoding: "utf8" },
    )
    expect(startDaemon.status).toBe(0)

    const unixReq = (method: string, path: string, bodyObj?: unknown): Promise<any> =>
      new Promise((resolveReq, rejectReq) => {
        const body = bodyObj === undefined ? "" : JSON.stringify(bodyObj)
        const req = httpRequest(
          { socketPath: ctrlSock, method, path, headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } },
          (res) => {
            const chunks: Buffer[] = []
            res.on("data", (c) => chunks.push(c))
            res.on("end", () => {
              try {
                resolveReq(JSON.parse(Buffer.concat(chunks).toString("utf8")))
              } catch (e) {
                rejectReq(e)
              }
            })
          },
        )
        req.on("error", rejectReq)
        if (body) req.write(body)
        req.end()
      })

    try {
      const health = await unixReq("GET", "/health")
      expect(health.ok).toBe(true)
      expect(health.mode).toBe("nfs")
      const nfsPort = Number(health.nfsPort)
      expect(nfsPort).toBeGreaterThan(0)

      const mres = await unixReq("POST", "/mount-stack", {
        keep_existing: true,
        layers: [{ part: "base", mount: join(work, "mnt-base"), url: blobUrl }],
      })
      expect(mres.ok).toBe(true)
      expect(mres.mode).toBe("nfs")

      // Send raw RPC record for MOUNTv3 MNT /base, NFSv3 LOOKUP hello.txt, NFSv3 READ
      const sock = createConnection({ host: "127.0.0.1", port: nfsPort })
      await new Promise<void>((r) => sock.once("connect", r))
      const recvBufs: Buffer[] = []
      let recvLen = 0
      const readExactly = async (n: number): Promise<Buffer> => {
        while (recvLen < n) {
          await new Promise<void>((r) => sock.once("data", (d: Buffer) => {
            recvBufs.push(d)
            recvLen += d.length
            r()
          }))
        }
        const merged = Buffer.concat(recvBufs)
        recvBufs.length = 0
        if (merged.length > n) {
          recvBufs.push(merged.subarray(n))
          recvLen = merged.length - n
        } else {
          recvLen = 0
        }
        return merged.subarray(0, n)
      }
      const xdrOpaque = (b: Buffer): Buffer => {
        const pad = (4 - (b.length % 4)) % 4
        const out = Buffer.alloc(4 + b.length + pad)
        out.writeUInt32BE(b.length, 0)
        b.copy(out, 4)
        return out
      }
      const callRpc = async (xid: number, prog: number, vers: number, proc: number, args: Buffer): Promise<Buffer> => {
        const hdr = Buffer.alloc(40)
        ;[xid, 0, 2, prog, vers, proc, 0, 0, 0, 0].forEach((v, idx) => hdr.writeUInt32BE(v, idx * 4))
        const payload = Buffer.concat([hdr, args])
        const rm = Buffer.alloc(4)
        rm.writeUInt32BE((0x80000000 | payload.length) >>> 0, 0)
        sock.write(Buffer.concat([rm, payload]))
        const rh = await readExactly(4)
        const rlen = rh.readUInt32BE(0) & 0x7fffffff
        return readExactly(rlen)
      }

      const mntRes = await callRpc(1, 100005, 3, 1, xdrOpaque(Buffer.from("/base")))
      expect(mntRes.readUInt32BE(24)).toBe(0)
      const rootFhLen = mntRes.readUInt32BE(28)
      const rootFh = mntRes.subarray(32, 32 + rootFhLen)

      const lkRes = await callRpc(2, 100003, 3, 3, Buffer.concat([xdrOpaque(rootFh), xdrOpaque(Buffer.from("hello.txt"))]))
      expect(lkRes.readUInt32BE(24)).toBe(0)
      const fFhLen = lkRes.readUInt32BE(28)
      const fFh = lkRes.subarray(32, 32 + fFhLen)

      const tailArgs = Buffer.alloc(12)
      tailArgs.writeBigUInt64BE(0n, 0)
      tailArgs.writeUInt32BE(64, 8)
      const rdRes = await callRpc(3, 100003, 3, 6, Buffer.concat([xdrOpaque(fFh), tailArgs]))
      expect(rdRes.readUInt32BE(24)).toBe(0)
      const hasAttr = rdRes.readUInt32BE(28)
      let off = 32 + (hasAttr ? 84 : 0)
      const rcount = rdRes.readUInt32BE(off)
      const reof = rdRes.readUInt32BE(off + 4)
      const rlen = rdRes.readUInt32BE(off + 8)
      const content = rdRes.subarray(off + 12, off + 12 + rlen).toString("utf8")
      expect(rcount).toBe(18)
      expect(reof).toBe(1)
      expect(content).toBe("hello-sbx-nfs-tcp\n")
      sock.destroy()

      await unixReq("POST", "/unmount-part", { part: "base" })
      await unixReq("POST", "/shutdown", {})
    } finally {
      srv.close()
      try {
        const dp = Number(readFileSync(pidFile, "utf8").trim())
        if (dp > 1) process.kill(dp, "SIGKILL")
      } catch {}
    }
  })

  test("launch.sh _sbx_upload_part_nydus streams Rust sbx-nfs pack -o - with zero temp .nydus files, passing nydus.py inspect, nydus-image check, and sbx-nfs daemon READ", async () => {
    const nfsBin = [process.env.SBX_NFS_BIN, "/tmp/sbx-nfs-build/sbx-nfs", "/usr/local/bin/sbx-nfs"].find(
      (p) => typeof p === "string" && p.length > 0 && existsSync(p),
    )
    const niBin = existsSync("/tmp/sbx-nfs-build/nydus-image")
      ? "/tmp/sbx-nfs-build/nydus-image"
      : ensureTestNydusBins().nydusImage
    if (!nfsBin || !hasPython) return

    const work = mkTmpDir("sbx-rust-stream-pipe-")
    const diskDir = join(work, "disk")
    const snapDir = join(work, "snap")
    const srcDir = join(work, "src")
    mkdirSync(diskDir, { recursive: true })
    mkdirSync(snapDir, { recursive: true })
    mkdirSync(join(srcDir, "dir"), { recursive: true })
    writeFileSync(join(snapDir, "token"), "tok-stream")
    writeFileSync(join(srcDir, "dir", "streamed.txt"), "rust-stream-verified\n".repeat(10))

    const streamedOut = join(work, "streamed.nydus")
    const tocMetaFile = join(work, "toc-meta.json")
    const metaAtEofFile = join(work, "meta-at-eof.txt")
    const diskTmpCountFile = join(work, "disk-tmp-count.txt")
    const fakeLayerPy = join(work, "fake_layer_stream.py")
    writeFileSync(
      fakeLayerPy,
      `import glob, os, sys
raw = sys.stdin.buffer.read()
open(os.environ["STREAMED_OUT"], "wb").write(raw)
tmps = glob.glob(os.path.join(os.environ["DISK_DIR"], ".sbx-pack-*"))
open(os.environ["DISK_TMP_COUNT"], "w").write(str(len(tmps)))
toc_arg = sys.argv[sys.argv.index("--toc-meta-file") + 1]
open(os.environ["META_AT_EOF"], "w").write(open(toc_arg).read() if os.path.isfile(toc_arg) else "MISSING")
`,
    )

    const res = spawnSync(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
DISK="${diskDir}"
RUN_DIR="${work}"
NITRO_DIR="${work}"
SNAPSHOT_DIR="${snapDir}"
SBX_NFS_BIN="${nfsBin}"
_sbx_upload_part_nydus "${NYDUS_PY}" "${fakeLayerPy}" "http://127.0.0.1:9" "s-rust" "${srcDir}" "" "${tocMetaFile}" "1" "1"`,
      ],
      {
        env: {
          ...process.env,
          STREAMED_OUT: streamedOut,
          DISK_DIR: diskDir,
          DISK_TMP_COUNT: diskTmpCountFile,
          META_AT_EOF: metaAtEofFile,
        },
        encoding: "utf8",
      },
    )
    if (res.status !== 0) {
      throw new Error(`streamed _sbx_upload_part_nydus failed (${res.status}):\n${res.stderr}`)
    }
    expect(res.stderr).toContain("sbx-timing: phase=nydus_pack mode=rust")
    expect(readFileSync(diskTmpCountFile, "utf8").trim()).toBe("0")
    expect(readdirSync(diskDir)).toEqual([])
    const metaParsed = JSON.parse(readFileSync(metaAtEofFile, "utf8")) as { format?: string; compressor?: string; tocSizeBytes?: number }
    expect(metaParsed.format).toBe("nydus")
    expect(metaParsed.compressor).toBe("lz4_block")
    expect((metaParsed.tocSizeBytes ?? 0) > 0).toBe(true)

    const insp = spawnSync("python3", [NYDUS_PY, "inspect", "--file", streamedOut], { encoding: "utf8" })
    expect(insp.status).toBe(0)
    expect((JSON.parse(insp.stdout) as { format?: string }).format).toBe("nydus")

    const bootOut = join(work, "extracted.boot")
    const eb = spawnSync("python3", [NYDUS_PY, "extract-boot", "--local-file", streamedOut, "--out", bootOut], { encoding: "utf8" })
    expect(eb.status).toBe(0)
    if (niBin) {
      const chk = spawnSync(niBin, ["check", "-B", bootOut], { encoding: "utf8" })
      expect(chk.status).toBe(0)
    }

    // Also serve streamedOut and verify sbx-nfs daemon reads dir/streamed.txt over live TCP NFSv3
    const blobBytes = readFileSync(streamedOut)
    const srv = createServer((req, resHttp) => {
      const rng = req.headers.range
      if (typeof rng === "string" && rng.startsWith("bytes=")) {
        const spec = rng.slice(6)
        const [a, b] = spec.split("-")
        const start = a === "" ? Math.max(0, blobBytes.length - Number(b)) : Number(a)
        const end = a === "" || !b ? blobBytes.length - 1 : Math.min(blobBytes.length - 1, Number(b))
        const slice = blobBytes.subarray(start, end + 1)
        resHttp.writeHead(206, {
          "Content-Range": `bytes ${start}-${end}/${blobBytes.length}`,
          "Content-Length": String(slice.length),
          "Accept-Ranges": "bytes",
        })
        resHttp.end(slice)
        return
      }
      resHttp.writeHead(200, { "Content-Length": String(blobBytes.length) })
      resHttp.end(blobBytes)
    })
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
    const addr = srv.address() as { port: number }
    const ctrlSock = join(work, "ctrl.sock")
    const cfgFile = join(work, "layers.json")
    const portFile = join(work, "daemon.port")
    const pidFile = join(work, "daemon.pid")
    writeFileSync(cfgFile, "{}\n")

    const startDaemon = await runCmd(nfsBin, [
      "daemon",
      "--control-sock",
      ctrlSock,
      "--config-file",
      cfgFile,
      "--port-file",
      portFile,
      "--pid-file",
      pidFile,
      "--no-mount",
      "--daemon",
    ])
    expect(startDaemon.status).toBe(0)
    try {
      const mRes = await new Promise<{ status: number; body: Record<string, unknown> }>((resolvePromise, reject) => {
        const payload = Buffer.from(
          JSON.stringify({
            keep_existing: false,
            layers: [{ part: "base", url: `http://127.0.0.1:${addr.port}/s.nydus`, mount: join(work, "mp") }],
          }),
          "utf8",
        )
        const req = httpRequest(
          {
            socketPath: ctrlSock,
            path: "/mount-stack",
            method: "POST",
            headers: { "content-type": "application/json", "content-length": String(payload.byteLength) },
          },
          (r) => {
            const chunks: Buffer[] = []
            r.on("data", (c: Buffer) => chunks.push(c))
            r.on("end", () =>
              resolvePromise({
                status: r.statusCode ?? 0,
                body: JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>,
              }),
            )
          },
        )
        req.on("error", reject)
        req.write(payload)
        req.end()
      })
      expect(mRes.status).toBe(200)
      const nfsPort = Number(mRes.body.nfsPort)
      const sock = createConnection({ host: "127.0.0.1", port: nfsPort })
      await new Promise<void>((r) => sock.once("connect", r))
      const recvBufs: Buffer[] = []
      let recvLen = 0
      const readExactly = async (n: number): Promise<Buffer> => {
        while (recvLen < n) {
          await new Promise<void>((r) => sock.once("data", (d: Buffer) => {
            recvBufs.push(d)
            recvLen += d.length
            r()
          }))
        }
        const merged = Buffer.concat(recvBufs)
        recvBufs.length = 0
        if (merged.length > n) {
          recvBufs.push(merged.subarray(n))
          recvLen = merged.length - n
        } else {
          recvLen = 0
        }
        return merged.subarray(0, n)
      }
      const xdrOpaque = (b: Buffer): Buffer => {
        const pad = (4 - (b.length % 4)) % 4
        const out = Buffer.alloc(4 + b.length + pad)
        out.writeUInt32BE(b.length, 0)
        b.copy(out, 4)
        return out
      }
      const callRpc = async (xid: number, prog: number, vers: number, proc: number, args: Buffer): Promise<Buffer> => {
        const hdr = Buffer.alloc(40)
        ;[xid, 0, 2, prog, vers, proc, 0, 0, 0, 0].forEach((v, idx) => hdr.writeUInt32BE(v, idx * 4))
        const payload = Buffer.concat([hdr, args])
        const rm = Buffer.alloc(4)
        rm.writeUInt32BE((0x80000000 | payload.length) >>> 0, 0)
        sock.write(Buffer.concat([rm, payload]))
        const rh = await readExactly(4)
        const rlen = rh.readUInt32BE(0) & 0x7fffffff
        return readExactly(rlen)
      }
      const mntRes = await callRpc(1, 100005, 3, 1, xdrOpaque(Buffer.from("/base")))
      const rootFh = mntRes.subarray(32, 32 + mntRes.readUInt32BE(28))
      const dirRes = await callRpc(2, 100003, 3, 3, Buffer.concat([xdrOpaque(rootFh), xdrOpaque(Buffer.from("dir"))]))
      const dirFh = dirRes.subarray(32, 32 + dirRes.readUInt32BE(28))
      const fRes = await callRpc(3, 100003, 3, 3, Buffer.concat([xdrOpaque(dirFh), xdrOpaque(Buffer.from("streamed.txt"))]))
      const fFh = fRes.subarray(32, 32 + fRes.readUInt32BE(28))
      const tailArgs = Buffer.alloc(12)
      tailArgs.writeBigUInt64BE(0n, 0)
      tailArgs.writeUInt32BE(512, 8)
      const rdRes = await callRpc(4, 100003, 3, 6, Buffer.concat([xdrOpaque(fFh), tailArgs]))
      expect(rdRes.readUInt32BE(24)).toBe(0)
      const hasAttr = rdRes.readUInt32BE(28)
      const off = 32 + (hasAttr ? 84 : 0)
      const rlen = rdRes.readUInt32BE(off + 8)
      expect(rdRes.subarray(off + 12, off + 12 + rlen).toString("utf8")).toBe("rust-stream-verified\n".repeat(10))
      sock.destroy()
    } finally {
      srv.close()
      try {
        const dp = Number(readFileSync(pidFile, "utf8").trim())
        if (dp > 1) process.kill(dp, "SIGKILL")
      } catch {}
    }
  })

  test("blob-cache.py _OriginConnPool reuses one origin connection across cold sparse GETs and recovers after origin closes idle socket", async () => {
    if (!hasPython) return
    const work = mkTmpDir("sbx-origin-pool-")
    const blob = Buffer.alloc(1536 * 1024)
    for (let i = 0; i < blob.length; i += 4) {
      blob.writeUInt32LE((i * 2654435761) >>> 0, i)
    }
    const key = "snapshots/pool-test.nydus"
    let acceptedConnections = 0
    let rangeGets = 0
    const sockets = new Set<{ destroy: () => void }>()

    const srv = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
      req.on("end", () => {
        const rangeHdr = typeof req.headers.range === "string" ? req.headers.range : ""
        const span = parseHttpRange(rangeHdr, blob.length)
        if (!span) {
          res.writeHead(416, { "Content-Range": `bytes */${blob.length}`, "Content-Length": "0" })
          res.end()
          return
        }
        const [start, end] = span
        const slice = blob.subarray(start, end + 1)
        rangeGets += 1
        res.writeHead(206, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(slice.length),
          "Content-Range": `bytes ${start}-${end}/${blob.length}`,
          "Accept-Ranges": "bytes",
        })
        res.end(slice)
      })
    })
    srv.keepAliveTimeout = 60_000
    srv.on("connection", (sock) => {
      acceptedConnections += 1
      sockets.add(sock)
      sock.once("close", () => sockets.delete(sock))
    })
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
    cleanups.push(() => new Promise<void>((r) => srv.close(() => r())))
    const originPort = (srv.address() as { port: number }).port

    const bcDir = join(work, "bc")
    mkdirSync(bcDir, { recursive: true })
    const secret = "origin-pool-secret"
    const bc = await startBlobCache(bcDir, { cache_dir: bcDir, hmac_key: secret, max_bytes: 32 * 1024 * 1024 }, "pool")
    const exp = Math.floor(Date.now() / 1000) + 300
    const originUrl = `http://127.0.0.1:${originPort}/${key}`
    const getSig = signCache(secret, "GET", key, exp)
    const warmSig = signCache(secret, "WARM", key, exp, originUrl)
    const reqPath = `/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`

    // Three sequential cold sparse Range GETs across separate 256 KiB windows reuse 1 TCP socket.
    for (const [start, end] of [
      [0, 4095],
      [524288, 528383],
      [1048576, 1052671],
    ] as const) {
      const resp = await rawHttp({
        port: bc.port,
        path: reqPath,
        headers: { Range: `bytes=${start}-${end}` },
      })
      expect(resp.status).toBe(206)
      expect(resp.headers["x-sbx-cache-source"]).toBe("origin")
      expect(Buffer.compare(resp.body, blob.subarray(start, end + 1))).toBe(0)
    }
    expect(rangeGets).toBe(3)
    expect(acceptedConnections).toBe(1)

    const statsRes = await rawHttp({
      port: bc.port,
      path: `/stats?exp=${exp}&sig=${signCache(secret, "STATS", "_stats", exp)}`,
    })
    expect(statsRes.status).toBe(200)
    const stats = JSON.parse(statsRes.body.toString("utf8")) as Record<string, number>
    expect(stats.originConnReuses).toBeGreaterThanOrEqual(2)
    expect(stats.originConnIdle).toBeGreaterThanOrEqual(1)

    // Destroy idle origin sockets and verify next cold GET transparently reconnects.
    for (const sock of [...sockets]) sock.destroy()
    await Bun.sleep(40)
    const recResp = await rawHttp({
      port: bc.port,
      path: reqPath,
      headers: { Range: "bytes=262144-266239" },
    })
    expect(recResp.status).toBe(206)
    expect(Buffer.compare(recResp.body, blob.subarray(262144, 266240))).toBe(0)
    expect(acceptedConnections).toBe(2)
  })

  test("launch.sh _sbx_upload_part_nydus uses direct Rust upload without layer.py on happy path and falls back to --sync-s3 on exit 75", async () => {
    const nfsBin = [process.env.SBX_NFS_BIN, "/tmp/sbx-nfs-build/sbx-nfs", "/usr/local/bin/sbx-nfs"].find(
      (p) => typeof p === "string" && p.length > 0 && existsSync(p),
    )
    if (!nfsBin || !hasPython) return

    const work = mkTmpDir("sbx-direct-launch-")
    const s3 = await startRangeFakeS3("sbx-direct-bkt")
    const cacheKey = "direct-cache-sec"
    const adminKey = "direct-admin-sec"
    const bcDir = join(work, "bc")
    mkdirSync(bcDir, { recursive: true })
    const bc = await startBlobCache(bcDir, { cache_dir: bcDir, hmac_key: cacheKey, max_bytes: 16 * 1024 * 1024 }, "bc1")

    const sdReady = join(work, "sd-ready.json")
    const sdCfg = join(work, "sd-cfg.json")
    writeFileSync(
      sdCfg,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        admin_port: 0,
        hmac_key: adminKey,
        s3_endpoint: s3.url,
        unsigned_payload: true,
        allow_any_peer_ip: true,
        cache_url: bc.base,
        cache_key: cacheKey,
        async_s3_writeback: true,
        ready_file: sdReady,
        region: "us-west-2",
      }),
    )
    const sdProc = trackChild(
      spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfg], {
        env: {
          ...process.env,
          AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
          AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          AWS_REGION: "us-west-2",
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const ports = await waitReadyJson<{ port: number; adminPort: number }>(sdReady, sdProc)
    const tok = "b".repeat(64)
    const regBody = JSON.stringify({
      sessionId: "pod1-b1",
      podName: "pod1",
      podUid: "uid-direct-1",
      podIp: "127.0.0.1",
      boot: "b1",
      sandbox: "sb-direct",
      image: "img:1",
      arch: "amd64",
      bucket: "sbx-direct-bkt",
      region: "us-west-2",
      token: tok,
      exitId: "pod1-b1-exit",
      ttlSeconds: 300,
    })
    const regRes = await rawHttp({
      port: ports.adminPort,
      method: "PUT",
      path: "/admin/sessions/pod1-b1",
      headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/pod1-b1", regBody), "Content-Type": "application/json" },
      body: regBody,
    })
    expect(regRes.status).toBe(200)

    const srcDir = join(work, "src")
    mkdirSync(join(srcDir, "etc/ssl/certs"), { recursive: true })
    mkdirSync(join(srcDir, "work"), { recursive: true })
    writeFileSync(join(srcDir, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
    const certBuf = Buffer.alloc(200 * 1024)
    for (let i = 0; i < certBuf.length; i += 4) certBuf.writeUInt32LE((i * 1103515245) >>> 0, i)
    writeFileSync(join(srcDir, "etc/ssl/certs/ca-certificates.crt"), certBuf)
    const workBuf = Buffer.alloc(100 * 1024)
    for (let i = 0; i < workBuf.length; i += 4) workBuf.writeUInt32LE((i * 1664525 + 1013904223) >>> 0, i)
    writeFileSync(join(srcDir, "work/data.bin"), workBuf)

    const diskDir = join(work, "disk")
    const snapDir = join(work, "snap")
    mkdirSync(diskDir, { recursive: true })
    mkdirSync(snapDir, { recursive: true })
    writeFileSync(join(snapDir, "token"), `${tok}\n`)

    // 1. Happy path: sentinel layer.py proves launch.sh does not invoke Python/layer.py on direct PUT success
    const sentinelLayerPy = join(work, "sentinel_layer.py")
    writeFileSync(sentinelLayerPy, 'import sys\nsys.stderr.write("SENTINEL_LAYER_CALLED\\n")\nsys.exit(99)\n')
    const localKeysFile = join(work, "local-keys.txt")
    const tocMetaFile = join(work, "toc-meta.json")
    const directRes = await runCmd(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
DISK="${diskDir}"
RUN_DIR="${work}"
NITRO_DIR="${work}"
SNAPSHOT_DIR="${snapDir}"
SBX_NFS_BIN="${nfsBin}"
_sbx_upload_part_nydus "${NYDUS_PY}" "${sentinelLayerPy}" "http://127.0.0.1:${ports.port}" "pod1-b1-direct-1" "${srcDir}" "${localKeysFile}" "${tocMetaFile}" "1" "1"`,
      ],
    )
    if (directRes.status !== 0) {
      throw new Error(`direct _sbx_upload_part_nydus failed (${directRes.status}):\n${directRes.stderr}`)
    }
    expect(directRes.stderr).toContain("sbx-timing: phase=nydus_pack mode=rust_direct")
    expect(directRes.stderr).not.toContain("SENTINEL_LAYER_CALLED")
    const meta1 = JSON.parse(readFileSync(tocMetaFile, "utf8")) as {
      format?: string
      sizeBytes?: number
      bootHotBytes?: number
    }
    expect(meta1.format).toBe("nydus")
    expect((meta1.bootHotBytes ?? 0) > 200_000).toBe(true)
    expect(readFileSync(localKeysFile, "utf8").trim()).toBe("snapshots/pod1-b1-direct-1.nydus")

    const exp = Math.floor(Date.now() / 1000) + 300
    const key1 = "snapshots/pod1-b1-direct-1.nydus"
    const head1 = await rawHttp({
      port: bc.port,
      method: "HEAD",
      path: `/blobs/${key1}?exp=${exp}&sig=${signCache(cacheKey, "GET", key1, exp)}`,
    })
    expect(head1.status).toBe(200)
    expect((meta1.sizeBytes ?? 0) > 0).toBe(true)
    expect(Number(head1.headers["content-length"])).toBe(meta1.sizeBytes!)

    // 2. Exit 75 path: tiny blob-cache max_bytes rejects direct PUT with 413 -> launch.sh retries --sync-s3 via layer.py
    const bcSmallDir = join(work, "bc_small")
    mkdirSync(bcSmallDir, { recursive: true })
    const bcSmall = await startBlobCache(bcSmallDir, { cache_dir: bcSmallDir, hmac_key: cacheKey, max_bytes: 16 * 1024 }, "bc_small")
    const sd2Ready = join(work, "sd2-ready.json")
    const sd2Cfg = join(work, "sd2-cfg.json")
    writeFileSync(
      sd2Cfg,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        admin_port: 0,
        hmac_key: adminKey,
        s3_endpoint: s3.url,
        unsigned_payload: true,
        allow_any_peer_ip: true,
        cache_url: bcSmall.base,
        cache_key: cacheKey,
        async_s3_writeback: true,
        ready_file: sd2Ready,
        region: "us-west-2",
      }),
    )
    const sd2Proc = trackChild(
      spawn("python3", [SNAPSHOT_DAEMON_PY, sd2Cfg], {
        env: {
          ...process.env,
          AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
          AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          AWS_REGION: "us-west-2",
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const ports2 = await waitReadyJson<{ port: number; adminPort: number }>(sd2Ready, sd2Proc)
    const reg2Res = await rawHttp({
      port: ports2.adminPort,
      method: "PUT",
      path: "/admin/sessions/pod1-b1",
      headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/pod1-b1", regBody), "Content-Type": "application/json" },
      body: regBody,
    })
    expect(reg2Res.status).toBe(200)

    const localKeys75 = join(work, "local-keys-75.txt")
    const tocMeta75 = join(work, "toc-meta-75.json")
    const retryRes = await runCmd(
      "bash",
      [
        "-c",
        `SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
DISK="${diskDir}"
RUN_DIR="${work}"
NITRO_DIR="${work}"
SNAPSHOT_DIR="${snapDir}"
SBX_NFS_BIN="${nfsBin}"
_sbx_upload_part_nydus "${NYDUS_PY}" "${LAYER_PY}" "http://127.0.0.1:${ports2.port}" "pod1-b1-direct-75" "${srcDir}" "${localKeys75}" "${tocMeta75}" "1" "1"`,
      ],
    )
    if (retryRes.status !== 0) {
      throw new Error(`413 sync-s3 fallback _sbx_upload_part_nydus failed (${retryRes.status}):\n${retryRes.stderr}`)
    }
    expect(retryRes.stderr).toContain("rejected large nydus object (code=75); retrying sync S3")
    const meta75 = JSON.parse(readFileSync(tocMeta75, "utf8")) as { sizeBytes?: number }
    const key75 = "snapshots/pod1-b1-direct-75.nydus"
    expect(s3.objects.has(key75)).toBe(true)
    expect((meta75.sizeBytes ?? 0) > 0).toBe(true)
    expect(s3.objects.get(key75)!.length).toBe(meta75.sizeBytes!)
  })

  test("launch.sh _sbx_ensure_nydus_proxy and nydus/sbx-nfs daemons close inherited disk-lock FD 8", async () => {
    const hasFlock = spawnSync("flock", ["--version"]).status === 0
    if (!isLinux || !hasPython || !hasFlock) return

    const mainRsSrc = readFileSync(join(GUEST_DIR, "nfs", "src", "main.rs"), "utf8")
    expect(mainRsSrc).toContain("fn close_inherited_fds(")
    expect(mainRsSrc).toContain("close_inherited_fds(wfd);")

    const work = mkTmpDir("sbx-fd8-lock-")
    const run1 = join(work, "run1")
    const run2 = join(work, "run2")
    const run3 = join(work, "run3")
    mkdirSync(run1, { recursive: true })
    mkdirSync(run2, { recursive: true })
    mkdirSync(run3, { recursive: true })

    // 1. launch.sh _sbx_ensure_nydus_proxy (python daemon path) while FD 8 holds sbx-disk.lock
    const resPy = await runCmd(
      "bash",
      [
        "-c",
        `set -euo pipefail
SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
RUN_DIR="${run1}"
RUNTIME_DIR="${GUEST_DIR}"
LAZY_NYDUS_ROOT="${run1}/lazy"
NYDUS_CTRL_SOCK="${run1}/nydus-ctrl.sock"
NYDUS_LAYERS_FILE="${run1}/nydus-layers.json"
NYDUS_PROXY_PORT_FILE="${run1}/nydus-proxy.port"
NYDUS_PROXY_PID_FILE="${run1}/nydus-proxy.pid"
NYDUSD_SHARED_PID_FILE="${run1}/nydusd-shared.pid"
SBX_PROC_FILESYSTEMS="${work}/no-fuse"
printf 'nodev\\toverlay\\n' > "$SBX_PROC_FILESYSTEMS"
SBX_DISABLE_NFS=1
SBX_DISABLE_FUSE=1
echo '{"layers":{}}' > "$NYDUS_LAYERS_FILE"
_sbx_lock_acquire 5
port=$(_sbx_ensure_nydus_proxy "${NYDUS_PY}")
[ -n "$port" ]
_sbx_lock_release
pid=$(cat "$NYDUS_PROXY_PID_FILE")
kill -0 "$pid"
flock -n "${run1}/sbx-disk.lock" true
echo "PY_PID=$pid"`,
      ],
      { timeoutMs: 15_000 },
    )
    const pyPidMatch = resPy.stdout.match(/PY_PID=(\d+)/)
    if (pyPidMatch?.[1]) trackPid(Number(pyPidMatch[1]))
    expect(resPy.status).toBe(0)
    expect(pyPidMatch?.[1]).toBeTruthy()

    // 2. launch.sh _sbx_ensure_nydus_proxy (fake sbx-nfs binary that intentionally keeps inherited FDs open)
    const procFsNfs = join(work, "proc-nfs")
    writeFileSync(procFsNfs, "nodev\toverlay\nnodev\tnfs\n")
    const fakeNfs = join(work, "sbx-nfs-mock")
    writeFileSync(
      fakeNfs,
      `#!/usr/bin/env python3
import os, sys, time
pid_file = port_file = sock = ""
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--pid-file" and i + 1 < len(args): pid_file = args[i + 1]
    elif a == "--port-file" and i + 1 < len(args): port_file = args[i + 1]
    elif a == "--control-sock" and i + 1 < len(args): sock = args[i + 1]
r_fd, w_fd = os.pipe()
os.set_inheritable(w_fd, True)
child = os.fork()
if child > 0:
    os.close(w_fd)
    while os.read(r_fd, 64):
        pass
    os.close(r_fd)
    os._exit(0)
os.close(r_fd)
os.setsid()
dn = os.open("/dev/null", os.O_RDWR)
os.dup2(dn, 0); os.dup2(dn, 1); os.dup2(dn, 2)
if dn > 2: os.close(dn)
open(pid_file, "w").write(f"{os.getpid()}\\n")
open(port_file, "w").write("12345\\n")
open(sock, "w").write("")
os.write(w_fd, b"OK\\n")
os.close(w_fd)
time.sleep(30)
`,
      { mode: 0o755 },
    )
    const resNfs = await runCmd(
      "bash",
      [
        "-c",
        `set -euo pipefail
SBX_LAUNCH_LIB_ONLY=1 source "${LAUNCH_SH}"
RUN_DIR="${run2}"
RUNTIME_DIR="${GUEST_DIR}"
LAZY_NYDUS_ROOT="${run2}/lazy"
NYDUS_CTRL_SOCK="${run2}/nydus-ctrl.sock"
NYDUS_LAYERS_FILE="${run2}/nydus-layers.json"
NYDUS_PROXY_PORT_FILE="${run2}/nydus-proxy.port"
NYDUS_PROXY_PID_FILE="${run2}/nydus-proxy.pid"
NYDUSD_SHARED_PID_FILE="${run2}/nydusd-shared.pid"
SBX_PROC_FILESYSTEMS="${procFsNfs}"
SBX_NFS_BIN="${fakeNfs}"
SBX_DISABLE_NFS=0
SBX_LAZY_BACKEND=nfs
echo '{"layers":{}}' > "$NYDUS_LAYERS_FILE"
_sbx_lock_acquire 5
port=$(_sbx_ensure_nydus_proxy "${NYDUS_PY}")
[ "$port" = "12345" ]
_sbx_lock_release
pid=$(cat "$NYDUS_PROXY_PID_FILE")
kill -0 "$pid"
flock -n "${run2}/sbx-disk.lock" true
echo "NFS_PID=$pid"`,
      ],
      { timeoutMs: 15_000 },
    )
    const nfsPidMatch = resNfs.stdout.match(/NFS_PID=(\d+)/)
    if (nfsPidMatch?.[1]) trackPid(Number(nfsPidMatch[1]))
    if (resNfs.status !== 0) {
      throw new Error(`resNfs failed (${resNfs.status}): stdout=${resNfs.stdout} stderr=${resNfs.stderr}`)
    }
    expect(nfsPidMatch?.[1]).toBeTruthy()

    // 3. Direct invocation of nydus.py daemon --daemon WITHOUT 8>&- while FD 8 holds sbx-disk.lock
    const directLayers = join(run3, "layers.json")
    const directPort = join(run3, "port")
    const directPid = join(run3, "pid")
    const directSock = join(run3, "ctrl.sock")
    writeFileSync(directLayers, '{"layers":{}}')
    const resDirect = await runCmd(
      "bash",
      [
        "-c",
        `set -euo pipefail
exec 8>"${run3}/sbx-disk.lock"
flock -w 5 8
SBX_DISABLE_FUSE=1 python3 "${NYDUS_PY}" daemon --control-sock "${directSock}" --config-file "${directLayers}" --port-file "${directPort}" --pid-file "${directPid}" --daemon
exec 8>&-
pid=$(cat "${directPid}")
kill -0 "$pid"
flock -n "${run3}/sbx-disk.lock" true
echo "DIRECT_PID=$pid"`,
      ],
      { timeoutMs: 15_000 },
    )
    const dirPidMatch = resDirect.stdout.match(/DIRECT_PID=(\d+)/)
    if (dirPidMatch?.[1]) trackPid(Number(dirPidMatch[1]))
    expect(resDirect.status).toBe(0)
    expect(dirPidMatch?.[1]).toBeTruthy()
  })
})
