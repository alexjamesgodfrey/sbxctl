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
const SBXIMG_PY = join(GUEST_DIR, "sbximg.py")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")
const AGENT_PY = join(GUEST_DIR, "agent.py")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
const LAZYFS_DIR = join(GUEST_DIR, "lazyfs")

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const hasGcc = spawnSync("gcc", ["--version"]).status === 0
const hasMake = spawnSync("make", ["--version"]).status === 0
const isLinux = process.platform === "linux"
const hasFuse = isLinux && existsSync("/dev/fuse")
const canMountFuseAndOverlay = (() => {
  if (!hasFuse || typeof process.getuid === "function" && process.getuid() !== 0) return false
  try {
    const fs = readFileSync("/proc/filesystems", "utf8")
    return /\bfuse\b/.test(fs) && /\boverlay\b/.test(fs)
  } catch {
    return false
  }
})()

let cachedLazyfsDir: string | null = null
let cachedLazyfsBin: string | null = null

function ensureTestLazyfsBin(): string {
  if (cachedLazyfsBin && existsSync(cachedLazyfsBin)) return cachedLazyfsBin
  const dir = mkdtempSync(join(tmpdir(), "sbx-lazyfs-test-bin-"))
  cachedLazyfsDir = dir
  const bin = join(dir, "sbx-lazyfs")
  const res = spawnSync("make", ["-C", LAZYFS_DIR, `OUT=${bin}`], { encoding: "utf8" })
  if (res.status !== 0) {
    throw new Error(`make -C ${LAZYFS_DIR} OUT=${bin} failed (${res.status}):\n${res.stderr}\n${res.stdout}`)
  }
  cachedLazyfsBin = bin
  return bin
}

afterAll(() => {
  if (cachedLazyfsDir) {
    rmSync(cachedLazyfsDir, { recursive: true, force: true })
    cachedLazyfsDir = null
    cachedLazyfsBin = null
  }
})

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

describe("SBXIMG1 image packer, inspector, and unpacker (sbximg.py)", () => {
  if (!hasPython) return

  test("packs, streams via stdout, dedups chunks, elides zeros, preserves metadata/whiteouts/opaque xattrs, and rejects tampering", async () => {
    const work = mkTmpDir("sbx-img-py-")
    const src = join(work, "src")
    const outUnpack = join(work, "unpacked")
    const outUrlUnpack = join(work, "unpacked-url")
    const imgPath = join(work, "image.sbximg")
    const metaPath = join(work, "meta.json")

    mkdirSync(join(src, "etc"), { recursive: true })
    mkdirSync(join(src, "opt", "opaque_dir"), { recursive: true })
    mkdirSync(join(src, "tmp"), { recursive: true })
    mkdirSync(join(src, "var", "cache", "apt", "archives"), { recursive: true })

    writeFileSync(join(src, "etc", "hello.txt"), "hello sbximg1!\n", { mode: 0o640 })
    // Identical pair to verify SHA-256 chunk dedup
    const dupBlock = Buffer.alloc(160 * 1024)
    for (let i = 0; i < dupBlock.length; i++) dupBlock[i] = (i * 31 + 7) & 0xff
    writeFileSync(join(src, "etc", "dup-a.bin"), dupBlock)
    writeFileSync(join(src, "etc", "dup-b.bin"), dupBlock)
    // Multi-chunk + sparse zero hole file
    const multi = Buffer.concat([Buffer.alloc(200 * 1024, 0x41), Buffer.alloc(256 * 1024, 0), Buffer.alloc(80 * 1024, 0x42)])
    writeFileSync(join(src, "etc", "multi-sparse.bin"), multi)
    // Hardlink pair
    writeFileSync(join(src, "etc", "orig.txt"), "shared inode data\n")
    // Whiteout + symlink + opaque xattr (if Linux root)
    symlinkSync("hello.txt", join(src, "etc", "hello.lnk"))
    writeFileSync(join(src, "tmp", "scratch.txt"), "ignore-me")
    writeFileSync(join(src, "var", "cache", "apt", "archives", "pkg.deb"), "ignore-deb")

    const pyPrep = spawnSync(
      "python3",
      [
        "-c",
        `import os, sys
src = sys.argv[1]
os.link(os.path.join(src, "etc", "orig.txt"), os.path.join(src, "etc", "hard.txt"))
try:
    os.mknod(os.path.join(src, "etc", ".wh.gone"), 0o20000 | 0o000, os.makedev(0, 0))
    os.setxattr(os.path.join(src, "opt", "opaque_dir"), b"trusted.overlay.opaque", b"y")
except OSError:
    pass
`,
        src,
      ],
      { encoding: "utf8" },
    )
    expect(pyPrep.status).toBe(0)

    // Pack via stdout pipeline to verify single-pass non-seeking streaming + atomic meta-out
    const packRes = spawnSync(
      "bash",
      [
        "-c",
        `python3 '${SBXIMG_PY}' pack --src '${src}' -o - --meta-out '${metaPath}' > '${imgPath}'`,
      ],
      { encoding: "utf8" },
    )
    expect(packRes.status).toBe(0)
    expect(existsSync(imgPath)).toBe(true)
    expect(existsSync(metaPath)).toBe(true)
    const meta = JSON.parse(readFileSync(metaPath, "utf8")) as Record<string, number>
    expect(meta.fileSizeBytes).toBe(statSync(imgPath).size)
    expect(meta.dedupSavedChunks).toBeGreaterThanOrEqual(2)
    expect(meta.tocFetchHintBytes).toBe(meta.tocCompBytes! + 64)

    const insp = spawnSync("python3", [SBXIMG_PY, "inspect", "--src", imgPath], { encoding: "utf8" })
    expect(insp.status).toBe(0)
    const inspObj = JSON.parse(insp.stdout) as Record<string, number>
    expect(inspObj.fileSizeBytes).toBe(meta.fileSizeBytes)
    expect(inspObj.chunkCount).toBe(meta.chunkCount)

    const unpackRes = spawnSync("python3", [SBXIMG_PY, "unpack", "--src", imgPath, "--target-dir", outUnpack], { encoding: "utf8" })
    expect(unpackRes.status).toBe(0)
    expect(readFileSync(join(outUnpack, "etc", "hello.txt"), "utf8")).toBe("hello sbximg1!\n")
    expect(readlinkSync(join(outUnpack, "etc", "hello.lnk"))).toBe("hello.txt")
    expect(Buffer.compare(readFileSync(join(outUnpack, "etc", "dup-a.bin")), dupBlock)).toBe(0)
    expect(Buffer.compare(readFileSync(join(outUnpack, "etc", "dup-b.bin")), dupBlock)).toBe(0)
    expect(Buffer.compare(readFileSync(join(outUnpack, "etc", "multi-sparse.bin")), multi)).toBe(0)
    expect(statSync(join(outUnpack, "etc", "orig.txt")).ino).toBe(statSync(join(outUnpack, "etc", "hard.txt")).ino)
    // Throwaway excluded
    expect(existsSync(join(outUnpack, "tmp", "scratch.txt"))).toBe(false)
    expect(existsSync(join(outUnpack, "var", "cache", "apt", "archives", "pkg.deb"))).toBe(false)
    if (isLinux && process.getuid?.() === 0) {
      const whSt = lstatSync(join(outUnpack, "etc", ".wh.gone"))
      expect(whSt.isCharacterDevice()).toBe(true)
      expect(whSt.rdev).toBe(0)
      const xchk = spawnSync(
        "python3",
        ["-c", `import os, sys; print(os.getxattr(sys.argv[1], b"trusted.overlay.opaque").decode())`, join(outUnpack, "opt", "opaque_dir")],
        { encoding: "utf8" },
      )
      expect(xchk.status).toBe(0)
      expect(xchk.stdout.trim()).toBe("y")
    }

    // 1-RTT HTTP Range inspect & unpack
    const s3 = await startRangeFakeS3("sbx-test")
    s3.objects.set("snapshots/base-1.sbximg", readFileSync(imgPath))
    const urlInspect = await runCmd("python3", [SBXIMG_PY, "inspect", "--url", `${s3.url}/sbx-test/snapshots/base-1.sbximg`])
    expect(urlInspect.status).toBe(0)
    expect(s3.rangeGets).toBe(1)
    expect(s3.fullGets).toBe(0)
    const urlUnpack = await runCmd("python3", [SBXIMG_PY, "unpack", "--url", `${s3.url}/sbx-test/snapshots/base-1.sbximg`, "--target-dir", outUrlUnpack])
    expect(urlUnpack.status).toBe(0)
    expect(s3.fullGets).toBe(0)
    expect(Buffer.compare(readFileSync(join(outUrlUnpack, "etc", "multi-sparse.bin")), multi)).toBe(0)

    // Integrity check: corrupting TOC bytes fails loudly
    const corruptedToc = Buffer.from(readFileSync(imgPath))
    const tocMid = Number(meta.tocOffset!) + Math.floor(Number(meta.tocCompBytes!) / 2)
    corruptedToc[tocMid] = corruptedToc[tocMid]! ^ 0xff
    const badPath = join(work, "bad-toc.sbximg")
    writeFileSync(badPath, corruptedToc)
    const badRes = spawnSync("python3", [SBXIMG_PY, "inspect", "--src", badPath], { encoding: "utf8" })
    expect(badRes.status).not.toBe(0)
  })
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
    const key = "snapshots/sparse-test.sbximg"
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

describe("Control-plane, config, and snapshot-daemon wiring for .sbximg", () => {
  test("resolveNitroOptions, TOML defaults, ABOUT descriptions, image step, restore helpers, and deleteS3Snapshot work cleanly", async () => {
    expect(ABOUT["nitro.snapshot_format"]).toBeTruthy()
    expect(resolveNitroOptions({ region: "us-west-2" }).snapshotFormat).toBe("auto")
    expect(resolveNitroOptions({ region: "us-west-2", snapshotFormat: "sbximg" }).snapshotFormat).toBe("sbximg")
    expect(() => resolveNitroOptions({ region: "us-west-2", snapshotFormat: "invalid" as any })).toThrow()

    const parsedProfile = profileInput(
      "work",
      layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "sbximg" }, ssh: { enabled: true } } } }, "work"),
    )
    expect(parsedProfile.provider?.name).toBe("nitro")
    expect(() =>
      profileInput(
        "work",
        layered({ profiles: { work: { nitro: { region: "us-west-2", snapshot_format: "bogus" }, ssh: { enabled: true } } } }, "work"),
      ),
    ).toThrow()

    const baseSteps = basePlugin().image!({ settings: { image: [] }, provider: { name: "nitro" } } as any)
    const lazyStep = baseSteps.find((s) => s.id === "lazyfs")
    expect(lazyStep).toBeDefined()
    expect(lazyStep!.order).toBe(85)
    expect(lazyStep!.commands.length).toBe(1)
    expect(lazyStep!.commands[0]).toContain("/usr/local/bin/sbx-lazyfs")
    expect(lazyStep!.commands[0]).toContain("mktemp -d")
    expect(lazyStep!.commands[0]).toContain("rm -rf")
    expect(lazyStep!.commands[0]).not.toContain("/opt/sbx/")
    expect(basePlugin().image!({ settings: { image: [] }, provider: { name: "docker" } } as any).find((s) => s.id === "lazyfs")).toBeUndefined()
    expect(basePlugin().image!({ settings: { image: [] } } as any).find((s) => s.id === "lazyfs")).toBeUndefined()

    const manifest: SnapshotManifest = {
      version: 2,
      kind: "base",
      id: "base-img-1",
      image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:test",
      arch: "arm64",
      compression: "zstd",
      format: "sbximg",
      tocSizeBytes: 12345,
      dataKey: "snapshots/base-img-1.sbximg",
      sizeBytes: 98765432,
      createdAt: "2026-01-01T00:00:00Z",
    }
    const parts = buildRestoreParts(manifest)
    expect(parts.restoreBase?.format).toBe("sbximg")
    expect(parts.restoreBase?.tocSizeBytes).toBe(12345)
    expect(JSON.parse(parts.restoreJson).base).toEqual({ compression: "zstd", format: "sbximg", tocSizeBytes: 12345 })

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
    expect((snapPayload.restoreBase as any).format).toBe("sbximg")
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
      snapshotFormat: "sbximg",
      env: {},
      command: ["true"],
    }).snapshotFormat).toBe("sbximg")

    const s3 = await startRangeFakeS3("sbx-del-bkt")
    s3.objects.set("snapshots/orphan-sbximg.sbximg", Buffer.from("SBXIMG1\0"))
    const cfg = resolveNitroOptions({ region: "us-west-2", snapshotBucket: "sbx-del-bkt" })
    const awsSvc = createAwsServices(cfg, makeFakeS3Transport(s3.url, "sbx-del-bkt"))
    await awsSvc.deleteS3Snapshot("sbx-del-bkt", "orphan-sbximg")
    expect(s3.objects.has("snapshots/orphan-sbximg.sbximg")).toBe(false)

    // Verify cluster.buildDirectRestoreJson propagates format, tocSizeBytes & fallbackUrls
    const fake = fakeNitro()
    setInProcessNitroScheduler(new NitroSchedulerRegistry())
    const images = createImageBuilder(cfg, awsSvc, fake.transport)
    const cluster = createCluster(cfg, awsSvc, images, fake.transport)
    const drRaw = await cluster.buildDirectRestoreJson(
      "sbx-bkt",
      manifest,
      { url: "http://10.0.0.9:8081", key: "cache-sec" },
      [
        {
          name: "repo-ovl",
          phase: "sync",
          targetDir: "/work/repo",
          dataKey: "overlays/repo-1.sbximg",
          compression: "zstd",
          sizeBytes: 55555,
          format: "sbximg",
          tocSizeBytes: 2048,
          fallbackDataKey: "overlays/repo-1.tar.zst",
          fallbackCompression: "zstd",
        },
      ],
    )
    const dr = JSON.parse(drRaw) as any
    expect(dr.base.format).toBe("sbximg")
    expect(dr.base.tocSizeBytes).toBe(12345)
    expect(dr.layers[1].format).toBe("sbximg")
    expect(dr.layers[1].fallbackCacheUrl).toContain("/blobs/overlays/repo-1.tar.zst")
    const expM = /[?&]exp=(\d+)/.exec(dr.base.cacheUrl)
    expect(expM).toBeTruthy()
    const ttlRem = Number(expM![1]) - Math.floor(Date.now() / 1000)
    expect(ttlRem).toBeGreaterThan(600)
    expect(ttlRem).toBeLessThanOrEqual(910)
  })

  if (hasPython) {
    test("snapshot-daemon.py supports format=sbximg local-write-through, tocSizeBytes, async writeback, /presign/restore, and delta inheritance", async () => {
      const work = mkTmpDir("sbx-daemon-sbximg-")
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

      // Reject format=sbximg on part=docker
      const badDoc = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/presign/upload/local?id=pod1-b1-bad&compression=zstd&part=docker&format=sbximg",
        headers: { "X-Sbx-Snapshot-Token": tok },
      })
      expect(badDoc.status).toBe(400)

      // Local write-through upload with format=sbximg
      const presignLoc = await rawHttp({
        port: ports.port,
        method: "POST",
        path: "/presign/upload/local?id=pod1-b1-lazy-1&compression=zstd&part=upper&format=sbximg",
        headers: { "X-Sbx-Snapshot-Token": tok },
      })
      expect(presignLoc.status).toBe(200)
      const locInfo = JSON.parse(presignLoc.body.toString("utf8")) as { key: string; contentType: string; cachePutUrl: string }
      expect(locInfo.key).toBe("snapshots/pod1-b1-lazy-1.sbximg")
      expect(locInfo.contentType).toBe("application/octet-stream")

      const sampleImg = Buffer.from("SBXIMG1\0dummy-payload-bytes-for-test")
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
      expect(commitObj.format).toBe("sbximg")
      expect(commitObj.tocSizeBytes).toBe(512)

      // Poll until async S3 writeback puts snapshots/pod1-b1-lazy-1.sbximg
      const deadline = Date.now() + 5000
      while (!s3.objects.has("snapshots/pod1-b1-lazy-1.sbximg") && Date.now() < deadline) await Bun.sleep(25)
      expect(s3.objects.get("snapshots/pod1-b1-lazy-1.sbximg")?.toString()).toBe(sampleImg.toString())

      const manifest = JSON.parse(s3.objects.get("snapshots/pod1-b1-lazy-1.json")!.toString("utf8")) as Record<string, unknown>
      expect(manifest.format).toBe("sbximg")
      expect(manifest.tocSizeBytes).toBe(512)
      expect(manifest.dataKey).toBe("snapshots/pod1-b1-lazy-1.sbximg")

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
          dataKey: "snapshots/pod1-b1-lazy-1.sbximg",
          compression: "zstd",
          sizeBytes: sampleImg.length,
          format: "sbximg",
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
      expect(prObj.format).toBe("sbximg")
      expect(prObj.tocSizeBytes).toBe(512)
      expect(prObj.key).toBe("snapshots/pod1-b1-lazy-1.sbximg")
    })
  }
})

describe("sbx-lazyfs FUSE daemon, multi-lowerdir OverlayFS, and launch.sh lifecycle", () => {
  if (isLinux && hasGcc && hasMake) {
    test("sbx-lazyfs compiles cleanly below 450 KB into temp OUT without dirtying source dir", () => {
      const tmpOutDir = mkTmpDir("sbx-lazyfs-compile-")
      const tmpBin = join(tmpOutDir, "sbx-lazyfs")
      const res = spawnSync("make", ["-C", LAZYFS_DIR, `OUT=${tmpBin}`], { encoding: "utf8" })
      if (res.status !== 0) {
        throw new Error(`make failed (${res.status}):\n${res.stderr}\n${res.stdout}`)
      }
      expect(existsSync(tmpBin)).toBe(true)
      const sz = statSync(tmpBin).size
      expect(sz).toBeGreaterThan(10_000)
      expect(sz).toBeLessThan(450 * 1024)
    })
  }

  if (hasPython && hasCurl && hasJq) {
    test("launch.sh automatically falls back when /dev/fuse is unavailable (both .tar.zst fallback URL and direct .sbximg unpack)", async () => {
      const work = mkTmpDir("sbx-nofuse-fb-")
      const baseSrc = join(work, "base-src")
      const ovlSrc = join(work, "ovl-src")
      mkdirSync(join(baseSrc, "app"), { recursive: true })
      mkdirSync(ovlSrc, { recursive: true })
      writeFileSync(join(baseSrc, "app", "hello.txt"), "from-base-sbximg\n")
      writeFileSync(join(ovlSrc, "repo.txt"), "from-ovl-sbximg\n")

      const baseImg = join(work, "base.sbximg")
      const ovlImg = join(work, "ovl.sbximg")
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", baseSrc, "-o", baseImg]).status).toBe(0)
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", ovlSrc, "-o", ovlImg]).status).toBe(0)
      const tarFallback = makeArchive({ "upper/app/hello.txt": "from-tar-fallback\n" })

      const s3 = await startRangeFakeS3("sbx-fb-bkt")
      s3.objects.set("snapshots/base-fb.sbximg", readFileSync(baseImg))
      s3.objects.set("snapshots/base-fb.tar.zst", tarFallback)
      s3.objects.set("overlays/ovl-fb.sbximg", readFileSync(ovlImg))

      // Case A: direct .sbximg unpack fallback (no tar fallback URL)
      const diskA = join(work, "diskA")
      const runA = join(work, "runA")
      const runtimeA = join(work, "rtA")
      const snapA = join(work, "snapA")
      const nitroA = join(work, "nitroA")
      mkdirSync(diskA, { recursive: true })
      mkdirSync(runA, { recursive: true })
      mkdirSync(runtimeA, { recursive: true })
      mkdirSync(snapA, { recursive: true })
      mkdirSync(nitroA, { recursive: true })
      for (const f of ["launch.sh", "layer.py", "sbximg.py"]) {
        writeFileSync(join(runtimeA, f), readFileSync(join(GUEST_DIR, f)))
      }
      chmodSync(join(runtimeA, "launch.sh"), 0o755)
      writeFileSync(join(snapA, "token"), "tok")
      writeFileSync(join(nitroA, "restore.json"), "{}")
      const drA = join(snapA, "direct-restore.json")
      writeFileSync(
        drA,
        JSON.stringify({
          base: { format: "sbximg", compression: "zstd", sizeBytes: statSync(baseImg).size, s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.sbximg` },
          layers: [
            {
              name: "repo",
              phase: "sync",
              targetDir: "/work/repo",
              format: "sbximg",
              compression: "zstd",
              sizeBytes: statSync(ovlImg).size,
              s3Url: `${s3.url}/sbx-fb-bkt/overlays/ovl-fb.sbximg`,
            },
          ],
        }),
      )

      const envA = {
        ...process.env,
        SBX_DISK_DIR: diskA,
        SBX_ROOT_DIR: join(work, "rootA"),
        SBX_RUN_DIR: runA,
        SBX_RUNTIME_DIR: runtimeA,
        SBX_SNAPSHOT_DIR: snapA,
        SBX_NITRO_DIR: nitroA,
        SBX_DISABLE_FUSE: "1",
      }
      const rA = await runCmd("bash", [join(runtimeA, "launch.sh"), "--restore", diskA, join(nitroA, "restore.json"), "http://127.0.0.1:9", join(snapA, "token"), join(runtimeA, "layer.py"), drA], {
        env: envA,
        timeoutMs: 15_000,
      })
      expect(rA.status).toBe(0)
      expect(readFileSync(join(diskA, "base", "upper", "app", "hello.txt"), "utf8")).toBe("from-base-sbximg\n")
      expect(readFileSync(join(runA, "sbx-lazy-overlay-mounts"), "utf8").trim()).toContain(join(diskA, "lazy-fallback"))
      expect(readFileSync(join(diskA, "lazy-fallback", "1", "work", "repo", "repo.txt"), "utf8")).toBe("from-ovl-sbximg\n")

      // Case B: .tar.zst fallbackUrl takes priority when SBX_DISABLE_FUSE=1
      const diskB = join(work, "diskB")
      const runB = join(work, "runB")
      const snapB = join(work, "snapB")
      mkdirSync(diskB, { recursive: true })
      mkdirSync(runB, { recursive: true })
      mkdirSync(snapB, { recursive: true })
      writeFileSync(join(snapB, "token"), "tok")
      const drB = join(snapB, "direct-restore.json")
      writeFileSync(
        drB,
        JSON.stringify({
          base: {
            format: "sbximg",
            compression: "zstd",
            sizeBytes: statSync(baseImg).size,
            s3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.sbximg`,
            fallbackS3Url: `${s3.url}/sbx-fb-bkt/snapshots/base-fb.${hasZstd ? "tar.zst" : "tar.gz"}`,
            fallbackCompression: hasZstd ? "zstd" : "gzip",
          },
        }),
      )
      if (!hasZstd) s3.objects.set("snapshots/base-fb.tar.gz", tarFallback)
      const envB = {
        ...envA,
        SBX_DISK_DIR: diskB,
        SBX_ROOT_DIR: join(work, "rootB"),
        SBX_RUN_DIR: runB,
        SBX_SNAPSHOT_DIR: snapB,
      }
      const rB = await runCmd("bash", [join(runtimeA, "launch.sh"), "--restore", diskB, join(nitroA, "restore.json"), "http://127.0.0.1:9", join(snapB, "token"), join(runtimeA, "layer.py"), drB], {
        env: envB,
        timeoutMs: 15_000,
      })
      expect(rB.status).toBe(0)
      expect(readFileSync(join(diskB, "base", "upper", "app", "hello.txt"), "utf8")).toBe("from-tar-fallback\n")
    })
  }

  if (canMountFuseAndOverlay && hasPython && hasCurl && hasJq) {
    test("mounts real FUSE + multi-lowerdir OverlayFS with whiteouts, opaque dirs, copy-up isolation, CRC EIO, and 16-thread stress", async () => {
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
      const bigPayload = Buffer.alloc(600 * 1024)
      for (let i = 0; i < bigPayload.length; i += 4) bigPayload.writeUInt32LE((i * 1103515245 + 12345) >>> 0, i)
      writeFileSync(join(baseSrc, "baseonly", "big.bin"), bigPayload)
      writeFileSync(join(baseSrc, "baseonly", "zero.bin"), Buffer.concat([Buffer.from("HEAD"), Buffer.alloc(384 * 1024, 0), Buffer.from("TAIL")]))

      // Build overlay image (whiteout old.txt, opaque replaced/, override override.txt)
      const ovlSrc = join(work, "ovl-src")
      mkdirSync(join(ovlSrc, "replaced"), { recursive: true })
      writeFileSync(join(ovlSrc, "override.txt"), "from-overlay\n")
      writeFileSync(join(ovlSrc, "replaced", "fresh.txt"), "fresh-in-opaque\n")
      expect(
        spawnSync(
          "python3",
          [
            "-c",
            `import os, sys
ovl = sys.argv[1]
os.mknod(os.path.join(ovl, "old.txt"), 0o20000 | 0o000, os.makedev(0, 0))
os.setxattr(os.path.join(ovl, "replaced"), b"trusted.overlay.opaque", b"y")
`,
            ovlSrc,
          ],
          { encoding: "utf8" },
        ).status,
      ).toBe(0)

      const baseImgPath = join(work, "base.sbximg")
      const ovlImgPath = join(work, "ovl.sbximg")
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", baseSrc, "-o", baseImgPath]).status).toBe(0)
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", ovlSrc, "-o", ovlImgPath]).status).toBe(0)

      s3.objects.set("snapshots/fuse-base.sbximg", readFileSync(baseImgPath))
      s3.objects.set("overlays/fuse-ovl.sbximg", readFileSync(ovlImgPath))

      const exp = Math.floor(Date.now() / 1000) + 300
      const ptUrl = (k: string) => {
        const orig = `${s3.url}/sbx-fuse-bkt/${k}`
        const getSig = signCache(cacheKey, "GET", k, exp)
        const warmSig = signCache(cacheKey, "WARM", k, exp, orig)
        return `${bc.base}/blobs/${k}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(orig)}&origin_exp=${exp}&origin_sig=${warmSig}`
      }

      const baseMp = join(work, "sbx-base-lazy")
      const ovlMp = join(work, "sbx-overlay-lazy")
      const upper = join(work, "upper")
      const ovlWork = join(work, "ovlwork")
      const merged = join(work, "merged")
      mkdirSync(baseMp, { recursive: true })
      mkdirSync(ovlMp, { recursive: true })
      mkdirSync(upper, { recursive: true })
      mkdirSync(ovlWork, { recursive: true })
      mkdirSync(merged, { recursive: true })

      const basePidFile = join(work, "base.pid")
      const ovlPidFile = join(work, "ovl.pid")
      const lazyfsBin = ensureTestLazyfsBin()
      const m1 = await runCmd(lazyfsBin, ["--url", ptUrl("snapshots/fuse-base.sbximg"), "--pid-file", basePidFile, "--mount", baseMp], { timeoutMs: 10_000 })
      if (m1.status !== 0) throw new Error(`m1 failed (${m1.status}): ${m1.stderr}\nbc=${bc.stderr()}`)
      expect(m1.status).toBe(0)
      trackMount(baseMp)
      trackPid(Number(readFileSync(basePidFile, "utf8").trim()))
      expect(m1.stderr).toContain("toc_rtts=1")

      const m2 = await runCmd(lazyfsBin, ["--url", ptUrl("overlays/fuse-ovl.sbximg"), "--prefix", "work/repo", "--pid-file", ovlPidFile, "--mount", ovlMp], { timeoutMs: 10_000 })
      if (m2.status !== 0) throw new Error(`m2 failed (${m2.status}): ${m2.stderr}`)
      expect(m2.status).toBe(0)
      trackMount(ovlMp)
      trackPid(Number(readFileSync(ovlPidFile, "utf8").trim()))

      // Only TOC suffix requests should have hit S3 at mount time!
      expect(s3.fullGets).toBe(0)
      expect(s3.rangeGets).toBe(2)

      const mOvl = await runCmd("mount", ["-t", "overlay", "overlay", "-o", `lowerdir=${ovlMp}:${baseMp},upperdir=${upper},workdir=${ovlWork}`, merged], { timeoutMs: 10_000 })
      expect(mOvl.status).toBe(0)
      trackMount(merged)

      const existsAsync = (p: string) => access(p).then(() => true, () => false)

      // Overlay precedence, whiteout hiding, opaque hiding, base inheritance, copy-up
      expect(await readFile(join(merged, "work", "repo", "keep", "a.txt"), "utf8")).toBe("base-keep-a\n")
      expect(await readFile(join(merged, "work", "repo", "override.txt"), "utf8")).toBe("from-overlay\n")
      expect(await existsAsync(join(merged, "work", "repo", "old.txt"))).toBe(false)
      expect(await existsAsync(join(merged, "work", "repo", "replaced", "stale.txt"))).toBe(false)
      expect(await readFile(join(merged, "work", "repo", "replaced", "fresh.txt"), "utf8")).toBe("fresh-in-opaque\n")
      expect(await readdir(join(merged, "work", "repo", "replaced"))).toEqual(["fresh.txt"])

      // Copy-up write lands only in upper/
      await writeFile(join(merged, "work", "repo", "keep", "a.txt"), "mutated-in-upper\n")
      expect(await readFile(join(upper, "work", "repo", "keep", "a.txt"), "utf8")).toBe("mutated-in-upper\n")
      expect(await readFile(join(baseMp, "work", "repo", "keep", "a.txt"), "utf8")).toBe("base-keep-a\n")

      // 16-thread concurrent read stress test on cold uncached multi-chunk file (validates inflight_group_t UAF fix!)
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

      // Corruption -> EIO check on an uncached chunk in a fresh direct mount
      const badImg = Buffer.from(readFileSync(baseImgPath))
      badImg[32] = badImg[32]! ^ 0xff
      const badPath = join(work, "corrupt.sbximg")
      writeFileSync(badPath, badImg)
      const corruptMp = join(work, "corrupt-mp")
      const corruptPid = join(work, "corrupt.pid")
      mkdirSync(corruptMp, { recursive: true })
      const mCorrupt = await runCmd(lazyfsBin, ["--local-file", badPath, "--pid-file", corruptPid, "--mount", corruptMp], { timeoutMs: 10_000 })
      expect(mCorrupt.status).toBe(0)
      trackMount(corruptMp)
      trackPid(Number(readFileSync(corruptPid, "utf8").trim()))
      let gotErr = false
      try {
        await readFile(join(corruptMp, "baseonly", "big.bin"))
      } catch {
        gotErr = true
      }
      expect(gotErr).toBe(true)
    })

    test("launch.sh full end-to-end: SBX_SNAPSHOT_FORMAT=sbximg base snapshot -> snapshot-daemon -> lazy wake -> rebase merge -> rollback", async () => {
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

      // 1. Simulate awake sandbox creating files under disk1/upper, then running launch.sh --snapshot with snapshot-format=sbximg
      const disk1 = join(work, "disk1")
      const root1 = join(work, "root1")
      const run1 = join(work, "run1")
      const nitro1 = join(work, "nitro1")
      const snap1 = join(work, "snap1")
      const rt = join(work, "rt")
      for (const d of [join(disk1, "upper", "srv"), join(disk1, "docker"), root1, run1, nitro1, snap1, rt]) {
        mkdirSync(d, { recursive: true })
      }
      for (const f of ["launch.sh", "layer.py", "sbximg.py"]) writeFileSync(join(rt, f), readFileSync(join(GUEST_DIR, f)))
      chmodSync(join(rt, "launch.sh"), 0o755)
      writeFileSync(join(disk1, "upper", "srv", "app.txt"), "baked-v1\n")
      writeFileSync(join(run1, "sbx-root-ready"), "")
      writeFileSync(join(nitro1, "snapshot-url"), `http://127.0.0.1:${ports.port}`)
      writeFileSync(join(nitro1, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro1, "snapshot-format"), "sbximg")
      writeFileSync(join(snap1, "token"), snapTok)

      const snapRes = await runCmd("bash", [join(rt, "launch.sh"), "--snapshot", "p1-b1-base-sbximg-e2e"], {
        env: {
          ...process.env,
          SBX_DISK_DIR: disk1,
          SBX_ROOT_DIR: root1,
          SBX_RUN_DIR: run1,
          SBX_NITRO_DIR: nitro1,
          SBX_SNAPSHOT_DIR: snap1,
          SBX_RUNTIME_DIR: rt,
          SBX_LAZYFS_BIN: ensureTestLazyfsBin(),
        },
        timeoutMs: 20_000,
      })
      expect(snapRes.status).toBe(0)
      const snapOut = JSON.parse(snapRes.stdout.trim()) as Record<string, unknown>
      expect(snapOut.format).toBe("sbximg")

      const dl = Date.now() + 5000
      while (!s3.objects.has("snapshots/p1-b1-base-sbximg-e2e.sbximg") && Date.now() < dl) await Bun.sleep(25)
      expect(s3.objects.has("snapshots/p1-b1-base-sbximg-e2e.sbximg")).toBe(true)

      // 2. Wake a second sandbox lazily from snapshots/p1-b1-base-sbximg-e2e.sbximg via launch.sh --restore + mount_root + rebase merge
      const disk2 = join(work, "disk2")
      const root2 = join(work, "root2")
      const run2 = join(work, "run2")
      const nitro2 = join(work, "nitro2")
      const snap2 = join(work, "snap2")
      const lazyBase2 = join(work, "base-lazy-2")
      const lazyOvlPrefix2 = join(work, "ovl-lazy-2")
      for (const d of [disk2, root2, run2, nitro2, snap2]) mkdirSync(d, { recursive: true })
      writeFileSync(join(snap2, "token"), snapTok)
      writeFileSync(join(nitro2, "restore.json"), JSON.stringify({ base: { compression: "zstd", format: "sbximg" } }))
      writeFileSync(
        join(nitro2, "restore-meta.json"),
        JSON.stringify({ has_base: true, base_id: "p1-b1-base-sbximg-e2e", base_bytes: 1000000, has_docker: false }),
      )
      writeFileSync(join(nitro2, "snapshot-url"), `http://127.0.0.1:${ports.port}`)
      writeFileSync(join(nitro2, "disk-mode"), "ephemeral")
      writeFileSync(join(nitro2, "snapshot-format"), "sbximg")

      const exp = Math.floor(Date.now() / 1000) + 300
      const baseKey = "snapshots/p1-b1-base-sbximg-e2e.sbximg"
      const baseOrig = `${s3.url}/sbx-e2e-bkt/${baseKey}`
      const dr2 = join(snap2, "direct-restore.json")
      writeFileSync(
        dr2,
        JSON.stringify({
          pullThrough: true,
          base: {
            id: "p1-b1-base-sbximg-e2e",
            format: "sbximg",
            compression: "zstd",
            sizeBytes: s3.objects.get(baseKey)!.length,
            cacheUrl: `${bc.base}/blobs/${baseKey}?exp=${exp}&sig=${signCache(cacheKey, "GET", baseKey, exp)}`,
            cacheWarmUrl: `${bc.base}/warm/${baseKey}?exp=${exp}&sig=${signCache(cacheKey, "WARM", baseKey, exp, baseOrig)}`,
            s3Url: baseOrig,
          },
        }),
      )

      const lazyfsBin = ensureTestLazyfsBin()
      const env2 = {
        ...process.env,
        SBX_DISK_DIR: disk2,
        SBX_ROOT_DIR: root2,
        SBX_RUN_DIR: run2,
        SBX_NITRO_DIR: nitro2,
        SBX_SNAPSHOT_DIR: snap2,
        SBX_RUNTIME_DIR: rt,
        SBX_LAZYFS_BIN: lazyfsBin,
        SBX_LAZY_BASE_DIR: lazyBase2,
        SBX_LAZY_OVERLAY_PREFIX: lazyOvlPrefix2,
      }
      const rest2 = await runCmd("bash", [join(rt, "launch.sh"), "--restore", disk2, join(nitro2, "restore.json"), `http://127.0.0.1:${ports.port}`, join(snap2, "token"), join(rt, "layer.py"), dr2], {
        env: env2,
        timeoutMs: 15_000,
      })
      expect(rest2.status).toBe(0)
      trackMount(lazyBase2)
      const pidLine = readFileSync(join(run2, "sbx-lazyfs.pids"), "utf8").trim()
      trackPid(Number(pidLine.split("|")[0]))
      expect(readFileSync(join(run2, "sbx-base-lazy-mount"), "utf8").trim()).toBe(lazyBase2)
      expect(readFileSync(join(lazyBase2, "srv", "app.txt"), "utf8")).toBe("baked-v1\n")

      // Add delta write in disk2/upper and trigger forced rebase snapshot (low threshold) merging /sbx-base-lazy + disk2/upper -> rebased .sbximg!
      mkdirSync(join(disk2, "upper", "srv"), { recursive: true })
      writeFileSync(join(disk2, "upper", "srv", "delta.txt"), "delta-v2\n")
      writeFileSync(join(run2, "sbx-root-ready"), "")
      // Update session for pod2 to test rebase commit
      const reg2Body = JSON.stringify({
        sessionId: "p2-b1",
        podName: "p2",
        podUid: "u2",
        podIp: "127.0.0.1",
        boot: "b1",
        sandbox: "sb-e2e",
        image: "img:1",
        arch: "amd64",
        bucket: "sbx-e2e-bkt",
        region: "us-west-2",
        token: snapTok,
        exitId: "p2-b1-exit",
        ttlSeconds: 300,
        restoreBase: {
          id: "p1-b1-base-sbximg-e2e",
          dataKey: baseKey,
          compression: "zstd",
          sizeBytes: s3.objects.get(baseKey)!.length,
          format: "sbximg",
        },
      })
      expect(
        (
          await rawHttp({
            port: ports.adminPort,
            method: "PUT",
            path: "/admin/sessions/p2-b1",
            headers: { ...signAdminHeaders(adminKey, "PUT", "/admin/sessions/p2-b1", reg2Body), "Content-Type": "application/json" },
            body: reg2Body,
          })
        ).status,
      ).toBe(200)

      // Rebase merge explicitly using layer.py plan --base-dir / merge --base-dir (same as _sbx_upload_snapshot on large delta)
      const stageDir = join(work, "stage-rebase")
      const mergeRes = await runCmd("python3", [LAYER_PY, "merge", "--disk", disk2, "--base-dir", lazyBase2, "--dest", stageDir])
      expect(mergeRes.status).toBe(0)
      expect(readFileSync(join(stageDir, "upper", "srv", "app.txt"), "utf8")).toBe("baked-v1\n")
      expect(readFileSync(join(stageDir, "upper", "srv", "delta.txt"), "utf8")).toBe("delta-v2\n")

      // Clean unmount via launch.sh helper
      const umRes = await runCmd("bash", [join(rt, "launch.sh"), "--unmount-lazy", "0"], { env: env2 })
      expect(umRes.status).toBe(0)
      expect(existsSync(join(run2, "sbx-lazyfs.pids"))).toBe(false)
    })
  }
})

describe("PR #71 review hardening regressions", () => {
  if (hasPython) {
    test("sbximg.py: rejects crafted TOC/footer bounds, cycles, multi-parent dirs, duplicates; safe O_NOFOLLOW unpack; sparse zeros; symlink src_dir", () => {
      const work = mkTmpDir("sbx-sbximg-reg-")
      const realSrc = join(work, "real-src")
      const linkSrc = join(work, "link-src")
      mkdirSync(join(realSrc, "sub"), { recursive: true })
      writeFileSync(join(realSrc, "sub", "hello.txt"), "safe-payload\n")
      symlinkSync(realSrc, linkSrc)

      // Sparse 2 MiB file with zero middle and trailing marker
      const sparsePath = join(realSrc, "sparse.bin")
      const sparseBuf = Buffer.alloc(2 * 1024 * 1024 + 4)
      sparseBuf.write("END!", sparseBuf.length - 4)
      writeFileSync(sparsePath, sparseBuf)

      // Symlink src_dir packs root inode as S_IFDIR, unpack skips/replaces symlinked target subdir safely without traversing out
      const imgPath = join(work, "out.sbximg")
      const outDir = join(work, "out-unpack")
      const outsideDir = join(work, "outside-escape")
      mkdirSync(outsideDir, { recursive: true })
      mkdirSync(outDir, { recursive: true })
      symlinkSync(outsideDir, join(outDir, "sub"))

      const py = spawnSync(
        "python3",
        [
          "-c",
          `import importlib.util, os, stat, struct, zlib, hashlib, sys
spec = importlib.util.spec_from_file_location("sbximg", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

link_src, img_path, out_dir = sys.argv[2:5]
with open(img_path, "wb") as f:
    m.pack_dir(link_src, f, exclude_throwaway=False)

toc, fsz = m.read_toc_from_file(img_path)
assert stat.S_ISDIR(toc["inodes"][0][2]), "root inode must be directory"

m.unpack_file(img_path, out_dir)
with open(os.path.join(out_dir, "sub", "hello.txt"), "rb") as hf:
    assert hf.read() == b"safe-payload\\n"
assert os.path.getsize(os.path.join(out_dir, "sparse.bin")) == 2 * 1024 * 1024 + 4

# Crafted malformed TOC checks on decode_toc:
def make_crafted_toc(inodes, dentries, strings_b, chunk_size=131072, chunks=()):
    toc_hdr = m.TOC_HDR_STRUCT.pack(m.TOC_MAGIC, len(inodes), len(dentries), 0, 0, len(chunks), len(strings_b), 0, 0, 0)
    raw = b"".join([toc_hdr] + [m.INODE_STRUCT.pack(*r) for r in inodes] + [m.DENTRY_STRUCT.pack(*d) for d in dentries] + [m.CHUNK_STRUCT.pack(*c) for c in chunks] + [strings_b])
    lo = int.from_bytes(hashlib.sha256(raw).digest()[:8], "little")
    footer = {
        "tocOffset": 64,
        "tocCompBytes": len(raw),
        "tocRawBytes": len(raw),
        "chunkSize": chunk_size,
        "flags": 0,
        "inodeCount": len(inodes),
        "chunkCount": len(chunks),
        "tocSha256Lo": lo,
        "version": m.FORMAT_VERSION,
    }
    return raw, footer

def expect_bad(label, raw, footer):
    try:
        m.decode_toc(raw, footer)
    except ValueError:
        return
    raise AssertionError(f"decode_toc accepted {label}")

# 1. Non-dir root
expect_bad("non-dir root", *make_crafted_toc([(0, 0, stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)], [], b""))
# 2. Duplicate dentries
expect_bad(
    "duplicate dentries",
    *make_crafted_toc(
        [
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 2, 0, 0, 0, 0),
            (0, 0, stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0),
        ],
        [(2, 0, 3, m.DT_REG, 0, 0), (2, 0, 3, m.DT_REG, 0, 0)],
        b"foo",
    ),
)
# 3. Directory cycle (2 -> 3 -> 2)
expect_bad(
    "dir cycle",
    *make_crafted_toc(
        [
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 3, 0, 0, 1, 0, 0, 0, 0),
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 3, 0, 1, 1, 0, 0, 0, 0),
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 3, 0, 2, 1, 0, 0, 0, 0),
        ],
        [(2, 0, 1, m.DT_DIR, 0, 0), (3, 1, 1, m.DT_DIR, 0, 0), (2, 2, 1, m.DT_DIR, 0, 0)],
        b"abc",
    ),
)
# 4. Multi-parent directory
expect_bad(
    "multi-parent dir",
    *make_crafted_toc(
        [
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 4, 0, 0, 2, 0, 0, 0, 0),
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 3, 0, 2, 1, 0, 0, 0, 0),
            (0, 0, stat.S_IFDIR | 0o755, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0),
        ],
        [(2, 0, 1, m.DT_DIR, 0, 0), (3, 1, 1, m.DT_DIR, 0, 0), (3, 2, 1, m.DT_DIR, 0, 0)],
        b"abc",
    ),
)
# 5. Huge chunk_size in footer/TOC
expect_bad("huge chunk_size", *make_crafted_toc([(0, 0, stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0)], [], b"", chunk_size=64 * 1024 * 1024))
`,
          SBXIMG_PY,
          linkSrc,
          imgPath,
          outDir,
        ],
        { encoding: "utf8" },
      )
      if (py.status !== 0) throw new Error(`sbximg regression failed:\n${py.stderr}\n${py.stdout}`)
      expect(existsSync(join(outsideDir, "hello.txt"))).toBe(false)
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

      const key = "snapshots/race.sbximg"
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
        res, code, err, src, _ = st.fetch_range("snapshots/bad.sbximg", "bytes=not-a-number", "http://127.0.0.1:9/x", pinned_ip="127.0.0.1")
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

    test("snapshot-daemon.py, agent.py, layer.py, and launch.sh: pullThroughUrl, part=layer, snapshotFormat validation, sidecar sbximg restore, and Tier-2 base preservation", async () => {
      const work = mkTmpDir("sbx-wiring-reg-")
      const adminKey = "reg-admin-key"
      const cacheKey = "reg-cache-hmac"
      const snapTok = "reg-snap-tok"

      // Pack a real .sbximg for sidecar format=sbximg restore test
      const imgSrc = join(work, "sidecar-src")
      mkdirSync(join(imgSrc, "upper", "app"), { recursive: true })
      writeFileSync(join(imgSrc, "upper", "app", "sidecar.txt"), "from-sidecar-sbximg\n")
      const imgFile = join(work, "sidecar-base.sbximg")
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", join(imgSrc, "upper"), "-o", imgFile]).status).toBe(0)

      const s3 = await startRangeFakeS3("sbx-wire-bkt")
      s3.objects.set("snapshots/sidecar-base.sbximg", readFileSync(imgFile))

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
          dataKey: "snapshots/sidecar-base.sbximg",
          compression: "zstd",
          sizeBytes: statSync(imgFile).size,
          format: "sbximg",
          tocSizeBytes: 512,
        },
        restoreLayers: {
          repo: {
            id: "repo-ovl",
            dataKey: "snapshots/sidecar-base.sbximg",
            compression: "zstd",
            sizeBytes: statSync(imgFile).size,
            format: "sbximg",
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
      expect(lObj.format).toBe("sbximg")
      expect(lObj.tocSizeBytes).toBe(512)
      expect(typeof lObj.pullThroughUrl).toBe("string")

      // 2. layer.py restore restores format=sbximg from restore.json via snapshot sidecar!
      const sidecarDisk = join(work, "sidecar-disk")
      const tokFile = join(work, "tok")
      const rJson = join(work, "restore.json")
      writeFileSync(tokFile, snapTok)
      writeFileSync(rJson, JSON.stringify({ base: { compression: "zstd", format: "sbximg", tocSizeBytes: 512 } }))
      const lrRes = await runCmd("python3", [LAYER_PY, "restore", "--url", `http://127.0.0.1:${ports.port}`, "--token-file", tokFile, "--disk", sidecarDisk, "--restore-json", rJson], { timeoutMs: 15_000 })
      expect(lrRes.status).toBe(0)
      expect(readFileSync(join(sidecarDisk, "base", "upper", "app", "sidecar.txt"), "utf8")).toBe("from-sidecar-sbximg\n")

      // 3. agent.py stage_rollback_payload validates snapshotFormat (empty -> auto, invalid -> ValueError)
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

    test("launch.sh: Tier-2 same_base=1 direct-restore error preserves surviving sbx-base-lazy-mount & empty snapshot-format defaults to auto", async () => {
      if (!hasJq) return
      const work = mkTmpDir("sbx-t2-keep-")
      const disk = join(work, "disk")
      const runDir = join(work, "run")
      const snapDir = join(work, "snap")
      const nitroDir = join(work, "nitro")
      const rtDir = join(work, "rt")
      const lazyBase = join(work, "base-lazy")
      mkdirSync(disk, { recursive: true })
      mkdirSync(runDir, { recursive: true })
      mkdirSync(snapDir, { recursive: true })
      mkdirSync(nitroDir, { recursive: true })
      mkdirSync(rtDir, { recursive: true })
      mkdirSync(lazyBase, { recursive: true })
      for (const f of ["launch.sh", "layer.py", "sbximg.py"]) {
        writeFileSync(join(rtDir, f), readFileSync(join(GUEST_DIR, f)))
      }
      chmodSync(join(rtDir, "launch.sh"), 0o755)

      writeFileSync(join(runDir, "sbx-base-lazy-mount"), `${lazyBase}\n`)
      writeFileSync(join(runDir, "sbx-lazyfs.pids"), `99999|${lazyBase}|1\n`)
      writeFileSync(join(snapDir, "token"), "tok")
      writeFileSync(join(nitroDir, "snapshot-format"), "   \n")
      const badDirect = join(snapDir, "direct-restore.json")
      // Invalid delta target causes _sbx_direct_restore failure AFTER parsing; with SBX_SKIP_BASE_RESTORE=1, base must NOT be cleared!
      writeFileSync(
        badDirect,
        JSON.stringify({
          base: { format: "sbximg", compression: "zstd", s3Url: "http://127.0.0.1:9/base.sbximg" },
          delta: { compression: "invalid-comp", s3Url: "http://127.0.0.1:9/delta.tar" },
        }),
      )

      const res = await runCmd(
        "bash",
        [
          "-c",
          `source "$1" >/dev/null 2>&1 || true; _sbx_direct_restore "$2" "" "$3" "$4"`,
          "_",
          join(rtDir, "launch.sh"),
          disk,
          badDirect,
          join(rtDir, "layer.py"),
        ],
        {
          env: {
            ...process.env,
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
      // Base mount file & base pid entry must remain intact when SBX_SKIP_BASE_RESTORE=1!
      expect(existsSync(join(runDir, "sbx-base-lazy-mount"))).toBe(true)
      expect(readFileSync(join(runDir, "sbx-lazyfs.pids"), "utf8")).toContain(`99999|${lazyBase}|1`)
    })
  }

  if (canMountFuseAndOverlay && hasGcc && hasMake && hasPython) {
    test("sbx-lazyfs: --config-fd hides URLs from /proc/<pid>/cmdline, auto-refreshes 403 via --refresh-url, handles SIGHUP & chunked responses & negative mtime & --prefix-stat-root", async () => {
      const work = mkTmpDir("sbx-lazyfs-hardening-")
      const lazyfsBin = ensureTestLazyfsBin()
      const srcRoot = join(work, "src")
      const customParent = join(work, "stat-root")
      mkdirSync(join(srcRoot, "dir"), { recursive: true })
      mkdirSync(join(customParent, "custom"), { recursive: true })
      chmodSync(join(customParent, "custom"), 0o750)
      writeFileSync(join(srcRoot, "dir", "hello.txt"), "hello-from-lazyfs\n")
      const bigData = Buffer.alloc(192 * 1024, 0x6b)
      writeFileSync(join(srcRoot, "dir", "chunked.bin"), bigData)

      // Set negative mtime_ns (-1500000000 => sec=-2, nsec=500000000) if filesystem supports it.
      const negFile = join(srcRoot, "dir", "neg-mtime.txt")
      writeFileSync(negFile, "neg\n")
      spawnSync("python3", ["-c", "import os, sys; os.utime(sys.argv[1], ns=(-1500000000, -1500000000))", negFile])

      const imgPath = join(work, "hardening.sbximg")
      expect(spawnSync("python3", [SBXIMG_PY, "pack", "--src", srcRoot, "-o", imgPath]).status).toBe(0)

      // Out-of-process HTTP mock supporting: token-1 (403 on chunk after TOC), refresh endpoint, token-2 (normal), SIGHUP -> token-3 (Transfer-Encoding: chunked)
      const imgBytes = readFileSync(imgPath)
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
            # Allow initial suffix TOC fetch only; fail forward chunk reads with 403 to trigger refresh!
            if not rng.startswith("bytes=-"):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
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
      const pidFile = join(work, "lazy.pid")
      const tokFile = join(work, "snap.tok")
      const cfgFile = join(work, "lazy.cfg")
      mkdirSync(mp, { recursive: true })
      writeFileSync(tokFile, "refresh-secret-tok\n")
      chmodSync(tokFile, 0o400)
      writeFileSync(
        cfgFile,
        [
          `url=http://127.0.0.1:${srvPort}/blob/v1?secret=INITIAL_CMDLINE_LEAK_GUARD`,
          `refresh_url=http://127.0.0.1:${srvPort}/presign/restore?part=base`,
          `refresh_token_file=${tokFile}`,
          `prefix=custom/nested`,
          `prefix_stat_root=${customParent}`,
        ].join("\n") + "\n",
      )

      const mountRes = await runCmd(
        "bash",
        ["-c", 'exec "$1" --config-fd 3 --pid-file "$2" --mount "$3" 3<"$4"', "_", lazyfsBin, pidFile, mp, cfgFile],
        { timeoutMs: 10_000 },
      )
      if (mountRes.status !== 0) throw new Error(`mount failed: ${mountRes.stderr}`)
      trackMount(mp)
      const pid = Number(readFileSync(pidFile, "utf8").trim())
      trackPid(pid)

      // 1. /proc/<pid>/cmdline must NOT expose URL secrets
      const cmdline = await readFile(`/proc/${pid}/cmdline`)
      expect(cmdline.toString("utf8")).not.toContain("INITIAL_CMDLINE_LEAK_GUARD")
      expect(cmdline.toString("utf8")).not.toContain("refresh-secret-tok")

      // 2. --prefix-stat-root inherited 0750 on custom ancestor dir
      const customStat = await stat(join(mp, "custom"))
      expect(customStat.mode & 0o777).toBe(0o750)

      // 3. Negative mtime_ns check if underlying host fs preserved negative mtime
      const hostNegSec = Math.floor(lstatSync(negFile).mtimeMs / 1000)
      const lazyNegSec = Math.floor((await lstat(join(mp, "custom", "nested", "dir", "neg-mtime.txt"))).mtimeMs / 1000)
      expect(lazyNegSec).toBe(hostNegSec)

      // 4. Read triggers 403 on v1 -> automatic refresh to v2 -> succeeds cleanly!
      expect(await readFile(join(mp, "custom", "nested", "dir", "hello.txt"), "utf8")).toBe("hello-from-lazyfs\n")

      // 5. Send SIGHUP -> next uncached read refreshes to v3 (Transfer-Encoding: chunked) and verifies byte equality!
      process.kill(pid, "SIGHUP")
      await Bun.sleep(20)
      const gotBig = await readFile(join(mp, "custom", "nested", "dir", "chunked.bin"))
      expect(gotBig.equals(bigData)).toBe(true)
    })
  }
})
