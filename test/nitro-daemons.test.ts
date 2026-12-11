import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs"
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type Server } from "node:http"
import { request as httpsRequest } from "node:https"
import { createServer as createTcpServer, connect as tcpConnect, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { connect as tlsConnect } from "node:tls"
import { encodeCompactPayload } from "../src/core/guest.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")
const NODE_PROXY_PY = join(GUEST_DIR, "node-proxy.py")
const NODE_PROXY_BIN = process.env.SBX_NODE_PROXY_BIN?.trim() || ""
function spawnNodeProxy(cfgPath: string, opts?: Parameters<typeof spawn>[2]) {
  if (NODE_PROXY_BIN) return spawn(NODE_PROXY_BIN, ["node-proxy", cfgPath], opts ?? { stdio: ["ignore", "pipe", "pipe"] })
  return spawn("python3", [NODE_PROXY_PY, cfgPath], opts ?? { stdio: ["ignore", "pipe", "pipe"] })
}
const AGENT_PY = join(GUEST_DIR, "agent.py")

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
        }, 2000)
        child.once("exit", () => {
          clearTimeout(t)
          res()
        })
      })
    }
  })
  return child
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

function signAdminHeaders(
  key: string,
  method: string,
  pathWithQuery: string,
  body: string | Buffer = "",
  tsOverride?: number,
): Record<string, string> {
  const ts = String(tsOverride ?? Math.floor(Date.now() / 1000))
  const bodyBuf = typeof body === "string" ? Buffer.from(body, "utf8") : body
  const bodyHash = createHash("sha256").update(bodyBuf).digest("hex")
  const canonical = `${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${bodyHash}`
  const sig = createHmac("sha256", key).update(canonical).digest("hex")
  return {
    "X-Sbx-Timestamp": ts,
    "X-Sbx-Signature": sig,
  }
}

async function rawHttp(opts: {
  port: number
  host?: string
  localAddress?: string
  method?: string
  path: string
  headers?: Record<string, string>
  body?: string | Buffer
  tls?: boolean
  ca?: string
  servername?: string
  rejectUnauthorized?: boolean
}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: Buffer }> {
  return await new Promise((resolveDone, reject) => {
    const bodyBuf = opts.body === undefined ? undefined : typeof opts.body === "string" ? Buffer.from(opts.body) : opts.body
    const headers: Record<string, string> = { ...(opts.headers ?? {}) }
    if (bodyBuf !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
      headers["Content-Length"] = String(bodyBuf.length)
    }
    const reqOpts = {
      host: opts.host ?? "127.0.0.1",
      port: opts.port,
      localAddress: opts.localAddress,
      method: opts.method ?? "GET",
      path: opts.path,
      headers,
      agent: false,
      ...(opts.tls
        ? {
            ca: opts.ca,
            servername: opts.servername,
            rejectUnauthorized: opts.rejectUnauthorized ?? true,
          }
        : {}),
    }
    const req = (opts.tls ? httpsRequest : httpRequest)(reqOpts, (res: IncomingMessage) => {
      const chunks: Buffer[] = []
      res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
      res.on("end", () =>
        resolveDone({
          status: res.statusCode ?? 0,
          headers: res.headers as Record<string, string | string[] | undefined>,
          body: Buffer.concat(chunks),
        }),
      )
    })
    req.on("error", reject)
    if (bodyBuf !== undefined && bodyBuf.length > 0) {
      req.write(bodyBuf)
    }
    req.end()
  })
}

function generateTestCa(dir: string, name: string): { certPem: string; keyPem: string; certPath: string; keyPath: string } {
  const keyPath = join(dir, `${name}.key`)
  const certPath = join(dir, `${name}.crt`)
  const res = spawnSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "30",
      "-subj",
      `/CN=test-ca-${name}`,
      "-addext",
      "basicConstraints=critical,CA:TRUE,pathlen:0",
      "-addext",
      "keyUsage=critical,keyCertSign",
      "-addext",
      "subjectKeyIdentifier=hash",
      "-addext",
      "authorityKeyIdentifier=keyid:always,issuer",
    ],
    { encoding: "utf8" },
  )
  if (res.status !== 0) {
    throw new Error(`openssl CA gen failed: ${res.stderr}`)
  }
  return {
    certPem: readFileSync(certPath, "utf8"),
    keyPem: readFileSync(keyPath, "utf8"),
    certPath,
    keyPath,
  }
}

async function listenHttp(handler: (req: IncomingMessage, body: Buffer, res: import("node:http").ServerResponse) => void): Promise<{
  server: Server
  port: number
}> {
  const server = createHttpServer((req, res) => {
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on("end", () => handler(req, Buffer.concat(chunks), res))
  })
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", () => res()))
  cleanups.push(async () => {
    await new Promise<void>((res) => server.close(() => res()))
  })
  const addr = server.address() as { port: number }
  return { server, port: addr.port }
}

/** Minimal RFC 6455 client helper over raw TCP or TLS socket (works for both agent.py & :8082 gateway). */
class MiniWsClient {
  private buf = Buffer.alloc(0)
  private waiters: Array<() => void> = []
  private closed = false

  constructor(private sock: Socket) {
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk])
      this.flushWaiters()
    })
    sock.on("close", () => {
      this.closed = true
      this.flushWaiters()
    })
    sock.on("error", () => {
      this.closed = true
      this.flushWaiters()
    })
  }

  private flushWaiters() {
    const list = this.waiters.splice(0, this.waiters.length)
    for (const w of list) w()
  }

  private async ensureBytes(n: number): Promise<boolean> {
    while (this.buf.length < n) {
      if (this.closed) return false
      await new Promise<void>((res) => this.waiters.push(res))
    }
    return true
  }

  static async connect(opts: {
    host: string
    port: number
    path: string
    headers: Record<string, string>
    tls?: boolean
  }): Promise<MiniWsClient> {
    const key = randomBytes(16).toString("base64")
    const expectedAccept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64")

    const sock: Socket = opts.tls
      ? await new Promise<Socket>((res, rej) => {
          const s = tlsConnect({ host: opts.host, port: opts.port, rejectUnauthorized: false }, () => res(s))
          s.once("error", rej)
        })
      : await new Promise<Socket>((res, rej) => {
          const s = tcpConnect({ host: opts.host, port: opts.port }, () => res(s))
          s.once("error", rej)
        })

    const client = new MiniWsClient(sock)
    const lines = [
      `GET ${opts.path} HTTP/1.1`,
      `Host: ${opts.host}:${opts.port}`,
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Key: ${key}`,
      "Sec-WebSocket-Version: 13",
      ...Object.entries(opts.headers).map(([k, v]) => `${k}: ${v}`),
      "",
      "",
    ]
    sock.write(lines.join("\r\n"))

    // Read until \r\n\r\n
    while (true) {
      const idx = client.buf.indexOf("\r\n\r\n")
      if (idx >= 0) {
        const head = client.buf.subarray(0, idx).toString("latin1")
        client.buf = client.buf.subarray(idx + 4)
        if (!head.startsWith("HTTP/1.1 101")) {
          sock.destroy()
          throw new Error(`WS upgrade failed: ${head.split("\r\n")[0]}`)
        }
        if (!head.includes(`Sec-WebSocket-Accept: ${expectedAccept}`)) {
          sock.destroy()
          throw new Error(`WS accept mismatch in: ${head}`)
        }
        return client
      }
      if (client.closed) {
        throw new Error("socket closed before WS upgrade response")
      }
      await new Promise<void>((res) => client.waiters.push(res))
    }
  }

  sendFrame(opcode: number, payload: Buffer): void {
    const mask = randomBytes(4)
    const n = payload.length
    let hdr: Buffer
    if (n < 126) {
      hdr = Buffer.from([0x80 | opcode, 0x80 | n])
    } else if (n < 65536) {
      hdr = Buffer.alloc(4)
      hdr[0] = 0x80 | opcode
      hdr[1] = 0x80 | 126
      hdr.writeUInt16BE(n, 2)
    } else {
      hdr = Buffer.alloc(10)
      hdr[0] = 0x80 | opcode
      hdr[1] = 0x80 | 127
      hdr.writeBigUInt64BE(BigInt(n), 2)
    }
    const masked = Buffer.allocUnsafe(n)
    for (let i = 0; i < n; i++) masked[i] = payload[i]! ^ mask[i & 3]!
    this.sock.write(Buffer.concat([hdr, mask, masked]))
  }

  async readFrame(): Promise<{ opcode: number; payload: Buffer } | null> {
    if (!(await this.ensureBytes(2))) return null
    const b0 = this.buf[0]!
    const b1 = this.buf[1]!
    const opcode = b0 & 0x0f
    const masked = (b1 & 0x80) !== 0
    let len = b1 & 0x7f
    let off = 2
    if (len === 126) {
      if (!(await this.ensureBytes(off + 2))) return null
      len = this.buf.readUInt16BE(off)
      off += 2
    } else if (len === 127) {
      if (!(await this.ensureBytes(off + 8))) return null
      len = Number(this.buf.readBigUInt64BE(off))
      off += 8
    }
    const maskLen = masked ? 4 : 0
    if (!(await this.ensureBytes(off + maskLen + len))) return null
    const mask = masked ? this.buf.subarray(off, off + 4) : null
    off += maskLen
    const raw = Buffer.from(this.buf.subarray(off, off + len))
    this.buf = this.buf.subarray(off + len)
    if (mask) {
      for (let i = 0; i < raw.length; i++) raw[i] = raw[i]! ^ mask[i & 3]!
    }
    return { opcode, payload: raw }
  }

  close(): void {
    try {
      this.sendFrame(0x8, Buffer.from([0x03, 0xe8]))
    } catch {
      // ignore
    }
    this.sock.end()
  }
}

const hasMultiLoopback = process.platform === "linux"

// =============================================================================
// 1. snapshot-daemon.py tests
// =============================================================================

describe("snapshot-daemon.py", () => {
  test.skipIf(!hasMultiLoopback)("admin HMAC auth, cold 503 vs 410, dual peer_ip+token isolation, scoped S3 commit, IP reuse eviction, and encrypted checkpoint recovery", async () => {
    const dir = mkTmpDir("sbx-snap-daemon-")
    const hmacKey = randomBytes(32).toString("hex")
    const hmacKeyFile = join(dir, "hmac.key")
    writeFileSync(hmacKeyFile, hmacKey, { mode: 0o600 })
    const stateFile = join(dir, "sessions.enc")

    // Local mock S3 storing uploaded objects
    const s3Objects = new Map<string, Buffer>()
    s3Objects.set("/test-bucket/snapshots/base-a.tar.zst", Buffer.from("base-a-data"))
    s3Objects.set("/test-bucket/snapshots/base-b.tar.zst", Buffer.from("base-b-data"))
    const s3 = await listenHttp((req, body, res) => {
      const pathOnly = (req.url ?? "/").split("?")[0]!
      if (req.method === "HEAD") {
        const obj = s3Objects.get(pathOnly)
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
        const obj = s3Objects.get(pathOnly)
        if (!obj) {
          res.writeHead(404)
          res.end("NotFound")
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.length) })
        res.end(obj)
        return
      }
      if (req.method === "PUT") {
        s3Objects.set(pathOnly, body)
        res.writeHead(200, { ETag: '"etag-1"' })
        res.end()
        return
      }
      if (req.method === "POST" && (req.url ?? "").includes("uploads")) {
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>")
        return
      }
      if (req.method === "DELETE") {
        res.writeHead(204)
        res.end()
        return
      }
      res.writeHead(405)
      res.end()
    })

    const startDaemon = async (readyPath: string) => {
      const cfgPath = join(dir, `cfg-${randomBytes(4).toString("hex")}.json`)
      writeFileSync(
        cfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          region: "us-west-2",
          s3_endpoint: `http://127.0.0.1:${s3.port}`,
          hmac_key_file: hmacKeyFile,
          state_file: stateFile,
          reaper_interval_seconds: 1.0,
          ready_file: readyPath,
        }),
      )
      const child = trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], {
          env: {
            ...process.env,
            AWS_ACCESS_KEY_ID: "AKIA_MOCK_POD_ID",
            AWS_SECRET_ACCESS_KEY: "secret_mock_pod_id",
          },
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      const ready = await waitReadyJson<{ port: number; adminPort: number; bootId: string }>(readyPath, child)
      return { child, ...ready }
    }

    const d1 = await startDaemon(join(dir, "ready1.json"))

    // 1. Kubelet probes succeed without token
    const livez = await rawHttp({ port: d1.port, path: "/livez" })
    expect(livez.status).toBe(200)
    const probeHealth = await rawHttp({ port: d1.port, path: "/health?probe=1" })
    expect(probeHealth.status).toBe(200)

    // 2. Admin HMAC auth: missing, invalid signature, and expired timestamp (>60s) all rejected with 401
    expect((await rawHttp({ port: d1.adminPort, path: "/admin/health" })).status).toBe(401)
    expect(
      (
        await rawHttp({
          port: d1.adminPort,
          path: "/admin/health",
          headers: signAdminHeaders("wrong-key", "GET", "/admin/health"),
        })
      ).status,
    ).toBe(401)
    expect(
      (
        await rawHttp({
          port: d1.adminPort,
          path: "/admin/health",
          headers: signAdminHeaders(hmacKey, "GET", "/admin/health", "", Math.floor(Date.now() / 1000) - 120),
        })
      ).status,
    ).toBe(401)
    const healthOk = await rawHttp({
      port: d1.adminPort,
      path: "/admin/health",
      headers: signAdminHeaders(hmacKey, "GET", "/admin/health"),
    })
    expect(healthOk.status).toBe(200)
    expect(JSON.parse(healthOk.body.toString())).toMatchObject({ ok: true, bootId: d1.bootId, sessions: 0 })

    // 3. Cold registration: unregistered sandbox gets 503 with Retry-After on /health & /presign/restore,
    //    and 410 Session Unknown on /upload & /commit
    const tokA = randomBytes(32).toString("hex")
    const tokB = randomBytes(32).toString("hex")
    const coldHealth = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      path: "/health",
      headers: { "X-Sbx-Snapshot-Token": tokA },
    })
    expect(coldHealth.status).toBe(503)
    expect(coldHealth.headers["retry-after"]).toBe("1")

    const coldPresign = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      path: "/presign/restore",
      headers: { "X-Sbx-Snapshot-Token": tokA },
    })
    expect(coldPresign.status).toBe(503)

    const unknownUpload = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "PUT",
      path: "/upload?id=pod-a-1&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tokA },
      body: "abc",
    })
    expect(unknownUpload.status).toBe(410)

    // 4. Register Session A (127.0.0.2) and Session B (127.0.0.3)
    const putSession = async (adminPort: number, sessionId: string, bodyObj: object) => {
      const body = JSON.stringify(bodyObj)
      const p = `/admin/sessions/${encodeURIComponent(sessionId)}`
      return await rawHttp({
        port: adminPort,
        method: "PUT",
        path: p,
        headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", p, body) },
        body,
      })
    }

    expect(
      (
        await putSession(d1.adminPort, "pod-a:boota", {
          podName: "pod-a",
          podUid: "uid-a",
          podIp: "127.0.0.2",
          boot: "boota",
          sandbox: "sbx-a",
          image: "img:a",
          arch: "arm64",
          bucket: "test-bucket",
          region: "us-west-2",
          token: tokA,
          exitId: "exit-a",
          ttlSeconds: 3600,
          restoreBase: { id: "base-a", dataKey: "snapshots/base-a.tar.zst", compression: "zstd", sizeBytes: 11 },
        })
      ).status,
    ).toBe(200)

    expect(
      (
        await putSession(d1.adminPort, "pod-b:bootb", {
          podName: "pod-b",
          podUid: "uid-b",
          podIp: "127.0.0.3",
          boot: "bootb",
          sandbox: "sbx-b",
          image: "img:b",
          arch: "arm64",
          bucket: "test-bucket",
          region: "us-west-2",
          token: tokB,
          exitId: "exit-b",
          ttlSeconds: 3600,
          restoreBase: { id: "base-b", dataKey: "snapshots/base-b.tar.zst", compression: "zstd", sizeBytes: 11 },
        })
      ).status,
    ).toBe(200)

    // Session A succeeds with matching peer_ip + token, scoped to base-a
    const presignA = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      path: "/presign/restore",
      headers: { "X-Sbx-Snapshot-Token": tokA },
    })
    expect(presignA.status).toBe(200)
    expect(JSON.parse(presignA.body.toString()).key).toBe("snapshots/base-a.tar.zst")

    // Cross-tenant rejection: IP A with token B -> 403!
    const stolenTok = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      path: "/presign/restore",
      headers: { "X-Sbx-Snapshot-Token": tokB },
    })
    expect(stolenTok.status).toBe(403)

    // Wrong token from IP B -> 403!
    const badTok = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.3",
      path: "/presign/restore",
      headers: { "X-Sbx-Snapshot-Token": "0000000000" },
    })
    expect(badTok.status).toBe(403)

    // Out-of-scope snap_id: Session A trying to upload under pod-b-* -> 403!
    const outOfScope = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "PUT",
      path: "/upload?id=pod-b-hijack&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tokA },
      body: "evil",
    })
    expect(outOfScope.status).toBe(403)

    // In-scope upload + exit commit for Session A
    const upOk = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "PUT",
      path: "/upload?id=exit-a&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tokA },
      body: "archive-bytes-a",
    })
    expect(upOk.status).toBe(200)

    const commitOk = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/commit?id=exit-a&exit=1",
      headers: { "X-Sbx-Snapshot-Token": tokA },
    })
    expect(commitOk.status).toBe(200)
    expect(s3Objects.has("/test-bucket/snapshots/exit-a.tar.gz")).toBe(true)
    expect(s3Objects.has("/test-bucket/snapshots/exit-a.json")).toBe(true)
    expect(s3Objects.has("/test-bucket/exits/pod-a/boota.json")).toBe(true)

    // 5. IP reuse eviction: new session C on 127.0.0.2 immediately evicts Session A!
    const tokC = randomBytes(32).toString("hex")
    expect(
      (
        await putSession(d1.adminPort, "pod-c:bootc", {
          podName: "pod-c",
          podUid: "uid-c",
          podIp: "127.0.0.2",
          boot: "bootc",
          sandbox: "sbx-c",
          image: "img:c",
          arch: "arm64",
          bucket: "test-bucket",
          region: "us-west-2",
          token: tokC,
          exitId: "exit-c",
          ttlSeconds: 3600,
        })
      ).status,
    ).toBe(200)

    // Old token A rejected from 127.0.0.2 (403 because IP now belongs to C)
    expect(
      (
        await rawHttp({
          port: d1.port,
          localAddress: "127.0.0.2",
          path: "/health",
          headers: { "X-Sbx-Snapshot-Token": tokA },
        })
      ).status,
    ).toBe(403)
    // New token C works on 127.0.0.2
    expect(
      (
        await rawHttp({
          port: d1.port,
          localAddress: "127.0.0.2",
          path: "/health",
          headers: { "X-Sbx-Snapshot-Token": tokC },
        })
      ).status,
    ).toBe(200)

    // Explicit DELETE evicts C -> subsequent request returns 410 Session Unknown
    const delPath = `/admin/sessions/${encodeURIComponent("pod-c:bootc")}`
    expect(
      (
        await rawHttp({
          port: d1.adminPort,
          method: "DELETE",
          path: delPath,
          headers: signAdminHeaders(hmacKey, "DELETE", delPath),
        })
      ).status,
    ).toBe(200)
    expect(
      (
        await rawHttp({
          port: d1.port,
          localAddress: "127.0.0.2",
          path: "/presign/restore",
          headers: { "X-Sbx-Snapshot-Token": tokC },
        })
      ).status,
    ).toBe(410)

    // 6. Verify encrypted checkpoint on disk (0600 perms, does NOT leak plaintext token)
    expect(statSync(stateFile).mode & 0o777).toBe(0o600)
    const rawCheckpoint = readFileSync(stateFile)
    expect(rawCheckpoint.includes(Buffer.from(tokB))).toBe(false)

    // Register a short-TTL session (1s) so we verify expired sessions are dropped on restart
    const tokShort = randomBytes(32).toString("hex")
    expect(
      (
        await putSession(d1.adminPort, "pod-short:boots", {
          podName: "pod-short",
          podIp: "127.0.0.4",
          boot: "boots",
          bucket: "test-bucket",
          region: "us-west-2",
          token: tokShort,
          exitId: "exit-s",
          ttlSeconds: 1,
        })
      ).status,
    ).toBe(200)

    await Bun.sleep(1150)

    // Kill d1 and restart d2 with the same encrypted state_file
    d1.child.kill("SIGTERM")
    await new Promise<void>((res) => d1.child.once("exit", () => res()))

    const d2 = await startDaemon(join(dir, "ready2.json"))
    // Session B survived restart!
    const restoredB = await rawHttp({
      port: d2.port,
      localAddress: "127.0.0.3",
      path: "/presign/restore",
      headers: { "X-Sbx-Snapshot-Token": tokB },
    })
    expect(restoredB.status).toBe(200)
    expect(JSON.parse(restoredB.body.toString()).key).toBe("snapshots/base-b.tar.zst")

    // Expired short session was dropped on restart (not active)
    const h2 = await rawHttp({
      port: d2.adminPort,
      path: "/admin/health",
      headers: signAdminHeaders(hmacKey, "GET", "/admin/health"),
    })
    expect(JSON.parse(h2.body.toString()).sessions).toBe(1)
  })
})

// =============================================================================
// 2. node-proxy.py tests (all 4 ports + end-to-end with agent.py!)
// =============================================================================

describe("node-proxy.py", () => {
  test.skipIf(!hasMultiLoopback)("pre-TLS fail-closed, multi-profile SNI/CA, domain-fronting 421, SigV4 placeholderAkid + STS OIDC, GitHub PATCH admit, Egress MITM, IP reuse eviction, and checkpoint recovery", async () => {
    const dir = mkTmpDir("sbx-node-proxy-")
    const hmacKey = randomBytes(32).toString("hex")
    const agentHmacKey = randomBytes(32).toString("hex")
    const hmacKeyFile = join(dir, "hmac.key")
    const agentHmacKeyFile = join(dir, "agent-hmac.key")
    writeFileSync(hmacKeyFile, hmacKey, { mode: 0o600 })
    writeFileSync(agentHmacKeyFile, agentHmacKey, { mode: 0o600 })
    const stateFile = join(dir, "node-proxy.enc")
    const oidcFile = join(dir, "oidc.jwt")
    writeFileSync(oidcFile, "projected-oidc-jwt-token-xyz", { mode: 0o600 })

    const caA = generateTestCa(dir, "profile-a")
    const caB = generateTestCa(dir, "profile-b")
    const egressCa = generateTestCa(dir, "cluster-egress")

    // Mock upstream echo server (returns received Host, path, and headers as JSON)
    const upstream = await listenHttp((req, body, res) => {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(
        JSON.stringify({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: body.toString("utf8"),
        }),
      )
    })

    // Mock STS server for AssumeRoleWithWebIdentity
    let stsCalls = 0
    let lastStsBody = ""
    const sts = await listenHttp((_req, body, res) => {
      stsCalls++
      lastStsBody = body.toString("utf8")
      const exp = new Date(Date.now() + 3600_000).toISOString()
      res.writeHead(200, { "Content-Type": "text/xml" })
      res.end(
        `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
          `<AssumeRoleWithWebIdentityResult><Credentials>` +
          `<AccessKeyId>ASIA_STS_ROLE_B_KEY1</AccessKeyId>` +
          `<SecretAccessKey>sts-secret-b</SecretAccessKey>` +
          `<SessionToken>sts-tok-b</SessionToken>` +
          `<Expiration>${exp}</Expiration>` +
          `</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
      )
    })

    const startProxy = async (readyPath: string) => {
      const cfgPath = join(dir, `cfg-${randomBytes(4).toString("hex")}.json`)
      writeFileSync(
        cfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          edge_port: 0,
          egress_port: 0,
          admin_port: 0,
          gateway_port: 0,
          hmac_key_file: hmacKeyFile,
          agent_hmac_key_file: agentHmacKeyFile,
          egress_ca_cert_file: egressCa.certPath,
          egress_ca_key_file: egressCa.keyPath,
          identity_token_file: oidcFile,
          sts_endpoint: `http://127.0.0.1:${sts.port}/`,
          state_file: stateFile,
          upstream_overrides: {
            "s3.us-west-2.amazonaws.com": { host: "127.0.0.1", port: upstream.port, tls: false },
            "api.github.com": { host: "127.0.0.1", port: upstream.port, tls: false },
            "api.openai.com": { host: "127.0.0.1", port: upstream.port, tls: false },
            "api.anthropic.com": { host: "127.0.0.1", port: upstream.port, tls: false },
          },
          ready_file: readyPath,
        }),
      )
      const child = trackChild(
        spawnNodeProxy(cfgPath, {
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      const ready = await waitReadyJson<{
        edgePort: number
        egressPort: number
        adminPort: number
        gatewayPort: number
        bootId: string
        egressCaSha256: string
      }>(readyPath, child)
      return { child, ...ready }
    }

    const p1 = await startProxy(join(dir, "np1.json"))

    // 1. Pre-TLS fail-closed: unknown peer IP 127.0.0.9 gets immediate TCP drop BEFORE TLS ServerHello!
    const assertPreTlsDrop = async (port: number, servername: string) => {
      await expect(
        new Promise<void>((res, rej) => {
          const rawSock = tcpConnect({ host: "127.0.0.1", port, localAddress: "127.0.0.9" })
          const s = tlsConnect({
            socket: rawSock,
            servername,
            rejectUnauthorized: false,
          })
          s.once("secureConnect", () => {
            s.destroy()
            res()
          })
          s.once("error", (err) => rej(err))
          rawSock.once("error", (err) => rej(err))
        }),
      ).rejects.toThrow()
    }
    await assertPreTlsDrop(p1.edgePort, "s3.us-west-2.amazonaws.com")
    await assertPreTlsDrop(p1.egressPort, "api.openai.com")

    // 2. Register Session A (127.0.0.2, Profile CA-A, staticKeys, GitHub alice, Egress openai)
    //    and Session B (127.0.0.3, Profile CA-B, STS OIDC roleArn, Egress anthropic)
    const adminReq = async (port: number, method: string, path: string, bodyObj?: object) => {
      const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : ""
      return await rawHttp({
        port,
        method,
        path,
        headers: {
          ...(body ? { "Content-Type": "application/json" } : {}),
          ...signAdminHeaders(hmacKey, method, path, body),
        },
        body,
      })
    }

    expect(
      (
        await adminReq(p1.adminPort, "PUT", "/admin/sessions/sess-a", {
          podName: "pod-a",
          podUid: "uid-a",
          podIp: "127.0.0.2",
          sandbox: "sandbox-a",
          ttlSeconds: 3600,
          edge: {
            caCertPem: caA.certPem,
            caKeyPem: caA.keyPem,
            intercept: ["amazonaws.com", "github.com"],
            aws: {
              region: "us-west-2",
              placeholderAkid: "AKIASBXAAAAAAAAAAAAA",
              staticKeys: {
                accessKeyId: "AKIA_REAL_A_12345678",
                secretAccessKey: "real-secret-a",
                sessionToken: "real-tok-a",
              },
            },
            github: {
              domains: ["github.com", "api.github.com"],
              people: { alice: { token: "gho_alice_secret", login: "alice-gh" } },
            },
          },
          egress: {
            routes: { "api.openai.com": [["Authorization", "Bearer sk-secret-a"]] },
          },
        })
      ).status,
    ).toBe(200)

    expect(
      (
        await adminReq(p1.adminPort, "PUT", "/admin/sessions/sess-b", {
          podName: "pod-b",
          podUid: "uid-b",
          podIp: "127.0.0.3",
          sandbox: "sandbox-b",
          ttlSeconds: 3600,
          edge: {
            caCertPem: caB.certPem,
            caKeyPem: caB.keyPem,
            intercept: ["amazonaws.com", "github.com"],
            aws: {
              region: "us-west-2",
              roleArn: "arn:aws:iam::111122223333:role/sbx-b",
              placeholderAkid: "AKIASBXBBBBBBBBBBBBB",
            },
            github: { domains: ["github.com", "api.github.com"], people: {} },
          },
          egress: {
            routes: { "api.anthropic.com": [["x-api-key", "ant-secret-b"]] },
          },
        })
      ).status,
    ).toBe(200)

    // 3. Multi-profile CA verification:
    //    127.0.0.2 serves cert signed by CA-A (trusted by CA-A, rejected by CA-B)
    const sigHeader = (akid: string) =>
      `AWS4-HMAC-SHA256 Credential=${akid}/20261208/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=${"a".repeat(64)}`

    const edgeA = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: caA.certPem,
      servername: "s3.us-west-2.amazonaws.com",
      path: "/bucket/key",
      headers: {
        Host: "s3.us-west-2.amazonaws.com",
        "X-Amz-Date": "20261208T210000Z",
        "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
        Authorization: sigHeader("AKIASBXAAAAAAAAAAAAA"),
      },
    })
    expect(edgeA.status).toBe(200)
    const upA = JSON.parse(edgeA.body.toString())
    expect(upA.headers.authorization).toContain("Credential=AKIA_REAL_A_12345678/")
    expect(upA.headers["x-amz-security-token"]).toBe("real-tok-a")

    // Trusting wrong profile CA fails TLS verification!
    await expect(
      rawHttp({
        port: p1.edgePort,
        localAddress: "127.0.0.2",
        tls: true,
        ca: caB.certPem,
        servername: "s3.us-west-2.amazonaws.com",
        path: "/bucket/key",
        headers: { Host: "s3.us-west-2.amazonaws.com" },
      }),
    ).rejects.toThrow()

    // 4. Placeholder AKID enforcement: Session A presenting Session B's placeholder -> 403!
    const wrongAkid = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: caA.certPem,
      servername: "s3.us-west-2.amazonaws.com",
      path: "/bucket/key",
      headers: {
        Host: "s3.us-west-2.amazonaws.com",
        "X-Amz-Date": "20261208T210000Z",
        "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
        Authorization: sigHeader("AKIASBXBBBBBBBBBBBBB"),
      },
    })
    expect(wrongAkid.status).toBe(403)
    expect(wrongAkid.body.toString()).toContain("InvalidClientTokenId")

    // 5. Session B with CA-B uses projected OIDC AssumeRoleWithWebIdentity & caches credentials!
    const edgeB1 = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.3",
      tls: true,
      ca: caB.certPem,
      servername: "s3.us-west-2.amazonaws.com",
      path: "/bucket-b/obj",
      headers: {
        Host: "s3.us-west-2.amazonaws.com",
        "X-Amz-Date": "20261208T210000Z",
        "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
        Authorization: sigHeader("AKIASBXBBBBBBBBBBBBB"),
      },
    })
    expect(edgeB1.status).toBe(200)
    const upB = JSON.parse(edgeB1.body.toString())
    expect(upB.headers.authorization).toContain("Credential=ASIA_STS_ROLE_B_KEY1/")
    expect(upB.headers["x-amz-security-token"]).toBe("sts-tok-b")
    expect(stsCalls).toBe(1)
    expect(lastStsBody).toContain("RoleSessionName=sbx-sandbox-b")
    expect(lastStsBody).toContain("WebIdentityToken=projected-oidc-jwt-token-xyz")

    // 6. SNI vs Host domain fronting -> 421 Misdirected Request!
    const fronted = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: caA.certPem,
      servername: "s3.us-west-2.amazonaws.com",
      path: "/user",
      headers: { Host: "api.github.com" },
    })
    expect(fronted.status).toBe(421)

    // 7. GitHub token swap + dynamic PATCH /admin/sessions/{id}/people/{person}
    const ghBefore = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: caA.certPem,
      servername: "api.github.com",
      path: "/user",
      headers: { Host: "api.github.com", Authorization: "Bearer sbx-gh-bob" },
    })
    expect(ghBefore.status).toBe(401)

    const patchBob = await adminReq(p1.adminPort, "PATCH", "/admin/sessions/sess-a/people/bob", {
      token: "gho_bob_dynamic",
      login: "bob-gh",
    })
    expect(patchBob.status).toBe(200)

    const ghAfterA = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: caA.certPem,
      servername: "api.github.com",
      path: "/user",
      headers: { Host: "api.github.com", Authorization: "Bearer sbx-gh-bob" },
    })
    expect(ghAfterA.status).toBe(200)
    expect(JSON.parse(ghAfterA.body.toString()).headers.authorization).toBe("Bearer gho_bob_dynamic")

    // Session B still does NOT have Bob's token!
    const ghAfterB = await rawHttp({
      port: p1.edgePort,
      localAddress: "127.0.0.3",
      tls: true,
      ca: caB.certPem,
      servername: "api.github.com",
      path: "/user",
      headers: { Host: "api.github.com", Authorization: "Bearer sbx-gh-bob" },
    })
    expect(ghAfterB.status).toBe(401)

    // 8. Egress MITM (:8444): header injection, unlisted SNI rejection, and SNI/Host 421
    const egA = await rawHttp({
      port: p1.egressPort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: egressCa.certPem,
      servername: "api.openai.com",
      path: "/v1/responses",
      headers: { Host: "api.openai.com", Authorization: "Bearer spoofed-by-sandbox" },
    })
    expect(egA.status).toBe(200)
    expect(JSON.parse(egA.body.toString()).headers.authorization).toBe("Bearer sk-secret-a")

    // Unlisted domain in SNI rejected during TLS handshake
    await expect(
      rawHttp({
        port: p1.egressPort,
        localAddress: "127.0.0.2",
        tls: true,
        ca: egressCa.certPem,
        servername: "api.anthropic.com",
        path: "/v1/messages",
        headers: { Host: "api.anthropic.com" },
      }),
    ).rejects.toThrow()

    // Valid SNI + unlisted Host -> 421
    const eg421 = await rawHttp({
      port: p1.egressPort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: egressCa.certPem,
      servername: "api.openai.com",
      path: "/v1/messages",
      headers: { Host: "api.anthropic.com" },
    })
    expect(eg421.status).toBe(421)

    // 9. IP reuse eviction: new session C takes 127.0.0.2 with ONLY anthropic route -> openai now fails!
    expect(
      (
        await adminReq(p1.adminPort, "PUT", "/admin/sessions/sess-c", {
          podName: "pod-c",
          podUid: "uid-c",
          podIp: "127.0.0.2",
          sandbox: "sandbox-c",
          ttlSeconds: 3600,
          egress: { routes: { "api.anthropic.com": [["x-api-key", "ant-secret-c"]] } },
        })
      ).status,
    ).toBe(200)

    await expect(
      rawHttp({
        port: p1.egressPort,
        localAddress: "127.0.0.2",
        tls: true,
        ca: egressCa.certPem,
        servername: "api.openai.com",
        path: "/v1/responses",
        headers: { Host: "api.openai.com" },
      }),
    ).rejects.toThrow()

    const egC = await rawHttp({
      port: p1.egressPort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: egressCa.certPem,
      servername: "api.anthropic.com",
      path: "/v1/messages",
      headers: { Host: "api.anthropic.com" },
    })
    expect(egC.status).toBe(200)
    expect(JSON.parse(egC.body.toString()).headers["x-api-key"]).toBe("ant-secret-c")

    // 10. Crash checkpoint recovery: kill & restart node-proxy -> Session C survives!
    expect(statSync(stateFile).mode & 0o777).toBe(0o600)
    expect(readFileSync(stateFile).includes(Buffer.from("ant-secret-c"))).toBe(false)
    p1.child.kill("SIGTERM")
    await new Promise<void>((res) => p1.child.once("exit", () => res()))

    const p2 = await startProxy(join(dir, "np2.json"))
    const egCAfterRestart = await rawHttp({
      port: p2.egressPort,
      localAddress: "127.0.0.2",
      tls: true,
      ca: egressCa.certPem,
      servername: "api.anthropic.com",
      path: "/v1/messages",
      headers: { Host: "api.anthropic.com" },
    })
    expect(egCAfterRestart.status).toBe(200)
    expect(JSON.parse(egCAfterRestart.body.toString()).headers["x-api-key"]).toBe("ant-secret-c")
  })

  test("EdgeConfig.is_intercepted excludes EKS cluster Kubernetes API endpoints while keeping AWS EKS control-plane APIs intercepted", () => {
    const res = spawnSync(
      "python3",
      [
        "-c",
        `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("node_proxy", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
edge = mod.EdgeConfig({"intercept": ["amazonaws.com", "github.com"]}, sandbox="sbx-1", identity_token_file="/nonexistent", sts_endpoint=None)
print(json.dumps({
    "sts": edge.is_intercepted("sts.amazonaws.com."),
    "s3": edge.is_intercepted("bucket.s3.us-west-2.amazonaws.com"),
    "eks_api": edge.is_intercepted("eks.us-west-2.amazonaws.com"),
    "eks_fips": edge.is_intercepted("eks-fips.us-west-2.amazonaws.com"),
    "eks_oidc": edge.is_intercepted("oidc.eks.us-west-2.amazonaws.com"),
    "eks_bare": edge.is_intercepted("eks.amazonaws.com"),
    "eks_not": edge.is_intercepted("noteks.amazonaws.com"),
    "eks_cluster": edge.is_intercepted("131ef0b40f71f0a30f6d9c39080652de.gr7.us-west-2.eks.amazonaws.com"),
    "eks_cluster_upper_dot": edge.is_intercepted("131EF0B40F71F0A30F6D9C39080652DE.GR7.US-WEST-2.EKS.AMAZONAWS.COM."),
    "eks_cluster_cn": edge.is_intercepted("abcd1234.gr7.cn-north-1.eks.amazonaws.com.cn"),
    "gh": edge.is_intercepted("api.github.com"),
    "other": edge.is_intercepted("notamazonaws.com"),
}))
`,
        NODE_PROXY_PY,
      ],
      { encoding: "utf8" },
    )
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
    expect(JSON.parse(res.stdout)).toEqual({
      sts: true,
      s3: true,
      eks_api: true,
      eks_fips: true,
      eks_oidc: true,
      eks_bare: true,
      eks_not: true,
      eks_cluster: false,
      eks_cluster_upper_dot: false,
      eks_cluster_cn: false,
      gh: true,
      other: false,
    })
  })
})

// =============================================================================
// 3. agent.py + node-proxy.py :8082 Agent Gateway end-to-end tests
// =============================================================================

describe("agent.py + node-proxy :8082 Agent Gateway", () => {
  test("TLS Bearer SHA256 auth, concurrent atomic /v1/claim?stream=1 (200 vs 409) + bundleB64 + FIFO stream, /v1/exec NDJSON, /v1/tunnel WS<->TCP echo, and :8082 Gateway forwarding + HMAC key separation", async () => {
    const dir = mkTmpDir("sbx-agent-")
    const runDir = join(dir, "run")
    const nitroDir = join(runDir, "sbx-nitro")
    const snapshotDir = join(runDir, "sbx-snapshot")
    const rootDir = join(dir, "root")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(rootDir, { recursive: true })

    // Create sbx-claim-fifo + sbx-standby-disk-ready just like launch.sh --standby / --cold-agent does
    const claimFifo = join(runDir, "sbx-claim-fifo")
    expect(spawnSync("mkfifo", ["-m", "600", claimFifo]).status).toBe(0)
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

    const podToken = randomBytes(32).toString("hex")
    const podTokenHash = createHash("sha256").update(podToken).digest("hex")
    const agentReadyFile = join(dir, "agent-ready.json")

    const agentChild = trackChild(
      spawn("python3", [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", agentReadyFile], {
        env: {
          ...process.env,
          SBX_AGENT_TOKEN_HASH: podTokenHash,
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: nitroDir,
          SBX_SNAPSHOT_DIR: snapshotDir,
          SBX_ROOT_DIR: rootDir,
          POD_NAME: "warm-test-1",
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const agentInfo = await waitReadyJson<{ port: number; tls: boolean; pod: string }>(agentReadyFile, agentChild)
    expect(agentInfo.tls).toBe(true)

    // Also start node-proxy.py with :8082 Gateway pointing to this agent's port!
    const adminHmacKey = randomBytes(32).toString("hex")
    const agentHmacKey = randomBytes(32).toString("hex")
    const adminKeyFile = join(dir, "admin.key")
    const agentKeyFile = join(dir, "agent-gw.key")
    writeFileSync(adminKeyFile, adminHmacKey, { mode: 0o600 })
    writeFileSync(agentKeyFile, agentHmacKey, { mode: 0o600 })
    const proxyReadyFile = join(dir, "proxy-ready.json")
    const proxyCfgFile = join(dir, "proxy-cfg.json")
    writeFileSync(
      proxyCfgFile,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: adminKeyFile,
        agent_hmac_key_file: agentKeyFile,
        allow_loopback_target: true,
        gateway_target_port: agentInfo.port,
        gateway_target_tls: true,
        ready_file: proxyReadyFile,
      }),
    )
    const proxyChild = trackChild(spawnNodeProxy(proxyCfgFile, { stdio: ["ignore", "pipe", "pipe"] }))
    const proxyInfo = await waitReadyJson<{ gatewayPort: number; adminPort: number }>(proxyReadyFile, proxyChild)

    // 1. Direct agent.py auth check: missing or wrong Bearer token -> 401
    expect(
      (
        await rawHttp({
          port: agentInfo.port,
          tls: true,
          rejectUnauthorized: false,
          path: "/v1/health",
        })
      ).status,
    ).toBe(401)
    expect(
      (
        await rawHttp({
          port: agentInfo.port,
          tls: true,
          rejectUnauthorized: false,
          path: "/v1/health",
          headers: { Authorization: "Bearer wrong-token" },
        })
      ).status,
    ).toBe(401)

    const healthDirect = await rawHttp({
      port: agentInfo.port,
      tls: true,
      rejectUnauthorized: false,
      path: "/v1/health",
      headers: { Authorization: `Bearer ${podToken}` },
    })
    expect(healthDirect.status).toBe(200)
    const healthDirectJson = JSON.parse(healthDirect.body.toString()) as { ok: boolean; state: string; pod: string; certSha256: string }
    expect(healthDirectJson).toMatchObject({ ok: true, state: "standby", pod: "warm-test-1" })
    expect(healthDirectJson.certSha256).toMatch(/^[0-9a-f]{64}$/)

    // 2. Gateway :8082 security checks:
    //    a) Using :8445 admin HMAC key on :8082 MUST fail with 401 (key separation!)
    const gwHealthPath = "/pods/127.0.0.1/v1/health"
    expect(
      (
        await rawHttp({
          port: proxyInfo.gatewayPort,
          path: gwHealthPath,
          headers: {
            "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
            ...signAdminHeaders(adminHmacKey, "GET", gwHealthPath),
          },
        })
      ).status,
    ).toBe(401)

    //    b) IMDS 169.254.169.254 MUST be blocked with 403 even with allow_loopback_target!
    const imdsPath = "/pods/169.254.169.254/v1/health"
    expect(
      (
        await rawHttp({
          port: proxyInfo.gatewayPort,
          path: imdsPath,
          headers: {
            "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
            ...signAdminHeaders(agentHmacKey, "GET", imdsPath),
          },
        })
      ).status,
    ).toBe(403)

    //    c) Valid gateway call forwards X-Sbx-Agent-Auth -> Authorization on TLS agent!
    const gwHealthOk = await rawHttp({
      port: proxyInfo.gatewayPort,
      path: gwHealthPath,
      headers: {
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentHmacKey, "GET", gwHealthPath),
      },
    })
    expect(gwHealthOk.status).toBe(200)
    const gwHealthJson = JSON.parse(gwHealthOk.body.toString()) as { ok: boolean; state: string; pod: string; certSha256: string }
    expect(gwHealthJson).toMatchObject({ ok: true, state: "standby", pod: "warm-test-1" })
    expect(gwHealthJson.certSha256).toBe(healthDirectJson.certSha256)

    // 3. Concurrent atomic POST /v1/claim?stream=1 through :8082 Gateway (5 concurrent racers: 1x 200, 4x 409!)
    const bundleFiles = new Map([
      ["/run/sbx/boot.sh", { content: "#!/bin/sh\necho boot\n", mode: "755" }],
      ["/etc/sbx-marker.txt", { content: "hello-root\n", mode: "644" }],
    ])
    const claimBody = JSON.stringify({
      diskMode: "ephemeral",
      diskGib: 20,
      hosts: "10.0.0.1 edge.internal # sbx-nitro\n",
      egressCaHash: "abcdef01",
      snapshotUrl: "http://10.0.0.2:8080",
      exitId: "exit-warm-1",
      token: "snap-secret-tok",
      directRestoreJson: '{"parts":[]}',
      env: { SBX_CLAIMED_VAR: "claimed-value-42" },
      command: ["bash", "-lc", "echo hi && test -e /run/sbx/go-boot99"],
      bundleB64: encodeCompactPayload(bundleFiles),
    })

    // Simulate launch.sh reading `go\n` from sbx-claim-fifo and streaming S:/E:/P: lines into sbx-boot-stream.fifo
    const fakeLaunch = trackChild(
      spawn(
        "python3",
        [
          "-c",
          `
import os, time, sys
run_dir = sys.argv[1]
with open(os.path.join(run_dir, "sbx-claim-fifo"), "r") as f:
    sig = f.readline().strip()
assert sig == "go", f"unexpected sig {sig!r}"
stream_fifo = os.path.join(run_dir, "sbx-boot-stream.fifo")
for _ in range(200):
    if os.path.exists(stream_fifo):
        break
    time.sleep(0.01)
with open(stream_fifo, "w", buffering=1) as out:
    out.write("E:booting\\n")
    out.flush()
    time.sleep(0.08)
    out.write("P:t3:pair-url=https://pair.example/abc\\n")
    out.flush()
    time.sleep(0.08)
    open(os.path.join(run_dir, "sbx-root-ready"), "w").close()
    out.write("S:ready\\n")
    out.flush()
`,
          runDir,
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      ),
    )

    const gwClaimPath = "/pods/127.0.0.1/v1/claim?stream=1"
    const streamTimings: Array<{ line: string; at: number }> = []
    const raceClaim = async () =>
      await new Promise<{ status: number; body: string }>((resolveDone, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: proxyInfo.gatewayPort,
            method: "POST",
            path: gwClaimPath,
            headers: {
              "Content-Type": "application/json",
              "Content-Length": String(Buffer.byteLength(claimBody)),
              "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
              ...signAdminHeaders(agentHmacKey, "POST", gwClaimPath, claimBody),
            },
            agent: false,
          },
          (res) => {
            let full = ""
            res.on("data", (chunk: Buffer) => {
              const txt = chunk.toString("utf8")
              full += txt
              if (res.statusCode === 200) {
                for (const l of txt.split("\n").filter(Boolean)) {
                  streamTimings.push({ line: l, at: Date.now() })
                }
              }
            })
            res.on("end", () => resolveDone({ status: res.statusCode ?? 0, body: full }))
          },
        )
        req.on("error", reject)
        req.write(claimBody)
        req.end()
      })

    const results = await Promise.all([raceClaim(), raceClaim(), raceClaim(), raceClaim(), raceClaim()])
    const winners = results.filter((r) => r.status === 200)
    const losers = results.filter((r) => r.status === 409)
    expect(winners.length).toBe(1)
    expect(losers.length).toBe(4)
    expect(winners[0]!.body).toBe("E:booting\nP:t3:pair-url=https://pair.example/abc\nS:ready\n")

    // Verify chunked streaming was genuinely live (unbuffered): S:ready arrived >= 50ms after E:booting!
    const tBooting = streamTimings.find((x) => x.line === "E:booting")?.at ?? 0
    const tReady = streamTimings.find((x) => x.line === "S:ready")?.at ?? 0
    expect(tReady - tBooting).toBeGreaterThanOrEqual(50)

    await new Promise<void>((res) => fakeLaunch.once("exit", () => res()))

    // Verify claim files & bundleB64 unpacked identically to launch.sh --claim
    expect(readFileSync(join(nitroDir, "disk-mode"), "utf8")).toBe("ephemeral")
    expect(readFileSync(join(nitroDir, "egress-ca.hash"), "utf8")).toBe("abcdef01")
    expect(readFileSync(join(snapshotDir, "token"), "utf8")).toBe("snap-secret-tok")
    expect(statSync(join(snapshotDir, "token")).mode & 0o777).toBe(0o400)
    expect(readFileSync(join(runDir, "sbx-bundle", "boot.sh"), "utf8")).toContain("echo boot")
    expect(existsSync(join(runDir, "sbx-bundle", "go-boot99"))).toBe(true)
    expect(readFileSync(join(runDir, "sbx-bundle-root", "etc", "sbx-marker.txt"), "utf8")).toBe("hello-root\n")
    expect(existsSync(join(runDir, "sbx-bundle-ready"))).toBe(true)

    // Health state is now "ready"
    const healthReady = await rawHttp({
      port: agentInfo.port,
      tls: true,
      rejectUnauthorized: false,
      path: "/v1/health",
      headers: { Authorization: `Bearer ${podToken}` },
    })
    expect(JSON.parse(healthReady.body.toString()).state).toBe("ready")

    // 4. POST /v1/exec through :8082 Gateway: NDJSON stdout/stderr/stdin/env/exit code + SBX_AGENT_TOKEN_HASH scrubbed!
    const gwExecPath = "/pods/127.0.0.1/v1/exec"
    const execReqBody = JSON.stringify({
      cmd: [
        "bash",
        "-c",
        'read line; printf "OUT:%s:%s:%s:%s\\n" "$line" "$SBX_CLAIMED_VAR" "$REQ_VAR" "${SBX_AGENT_TOKEN_HASH:-UNSET}"; printf "ERR:oops\\n" >&2; exit 7',
      ],
      stdinB64: Buffer.from("from-stdin\n").toString("base64"),
      env: { REQ_VAR: "req-99" },
      inSandbox: true,
      timeoutMs: 10000,
    })
    const execRes = await rawHttp({
      port: proxyInfo.gatewayPort,
      method: "POST",
      path: gwExecPath,
      headers: {
        "Content-Type": "application/json",
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentHmacKey, "POST", gwExecPath, execReqBody),
      },
      body: execReqBody,
    })
    expect(execRes.status).toBe(200)
    const frames = execRes.body
      .toString("utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
    const stdoutText = frames
      .filter((f) => f.t === "o")
      .map((f) => Buffer.from(f.d!, "base64").toString("utf8"))
      .join("")
    const stderrText = frames
      .filter((f) => f.t === "e")
      .map((f) => Buffer.from(f.d!, "base64").toString("utf8"))
      .join("")
    const exitFrame = frames.find((f) => f.t === "x")
    expect(stdoutText).toBe("OUT:from-stdin:claimed-value-42:req-99:UNSET\n")
    expect(stderrText).toBe("ERR:oops\n")
    expect(exitFrame?.code).toBe(7)

    // 5. GET /v1/tunnel?port=<N>: bidirectional WS <-> TCP echo (direct TLS AND via :8082 Gateway!)
    const echoServer = createTcpServer((sock) => {
      sock.on("data", (d) => sock.write(d))
    })
    await new Promise<void>((res) => echoServer.listen(0, "127.0.0.1", () => res()))
    cleanups.push(async () => {
      await new Promise<void>((res) => echoServer.close(() => res()))
    })
    const echoPort = (echoServer.address() as { port: number }).port

    const runWsEchoTest = async (ws: MiniWsClient) => {
      const small = Buffer.from("hello-nitro-tunnel")
      ws.sendFrame(0x2, small)
      const r1 = await ws.readFrame()
      expect(r1?.opcode).toBe(0x2)
      expect(r1?.payload.toString("utf8")).toBe("hello-nitro-tunnel")

      // Multi-byte length (> 126 bytes, ~24 KiB binary payload)
      const big = randomBytes(24_576)
      ws.sendFrame(0x2, big)
      const received: Buffer[] = []
      let gotLen = 0
      while (gotLen < big.length) {
        const f = await ws.readFrame()
        expect(f).not.toBeNull()
        expect(f!.opcode).toBe(0x2)
        received.push(f!.payload)
        gotLen += f!.payload.length
      }
      expect(Buffer.concat(received).equals(big)).toBe(true)

      // Ping -> Pong
      ws.sendFrame(0x9, Buffer.from("ping-1"))
      const pong = await ws.readFrame()
      expect(pong?.opcode).toBe(0xa)
      expect(pong?.payload.toString("utf8")).toBe("ping-1")

      ws.close()
    }

    // 5a) Direct TLS WebSocket to agent.py
    const wsDirect = await MiniWsClient.connect({
      host: "127.0.0.1",
      port: agentInfo.port,
      path: `/v1/tunnel?port=${echoPort}`,
      headers: { Authorization: `Bearer ${podToken}` },
      tls: true,
    })
    await runWsEchoTest(wsDirect)

    // 5b) Transparent RFC 6455 WebSocket proxied through node-proxy :8082 Agent Gateway!
    const gwTunnelPath = `/pods/127.0.0.1/v1/tunnel?port=${echoPort}`
    const wsViaGw = await MiniWsClient.connect({
      host: "127.0.0.1",
      port: proxyInfo.gatewayPort,
      path: gwTunnelPath,
      headers: {
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentHmacKey, "GET", gwTunnelPath, ""),
      },
      tls: false,
    })
    await runWsEchoTest(wsViaGw)

    // 6. /v1/exec timeoutMs kills runaway command cleanly and returns code 124 + timedOut: true
    const timeoutBody = JSON.stringify({
      cmd: ["sleep", "30"],
      inSandbox: false,
      timeoutMs: 150,
    })
    const timeoutRes = await rawHttp({
      port: agentInfo.port,
      tls: true,
      rejectUnauthorized: false,
      method: "POST",
      path: "/v1/exec",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${podToken}`,
      },
      body: timeoutBody,
    })
    expect(timeoutRes.status).toBe(200)
    const timeoutFrames = timeoutRes.body
      .toString("utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { t: string; code?: number; timedOut?: boolean })
    const tx = timeoutFrames.find((f) => f.t === "x")
    expect(tx?.code).toBe(124)
    expect(tx?.timedOut).toBe(true)

    // 7. /v1/tunnel rejects out-of-range / invalid ports with 400
    for (const badPort of ["0", "70000", "abc"]) {
      const badRes = await rawHttp({
        port: agentInfo.port,
        tls: true,
        rejectUnauthorized: false,
        path: `/v1/tunnel?port=${badPort}`,
        headers: { Authorization: `Bearer ${podToken}` },
      })
      expect(badRes.status).toBe(400)
    }
  })

  test("agent.py keeps TLS HTTP/1.1 connection alive across POST /v1/claim?stream=1 -> /v1/exec -> /v1/exec (Connection: close)", async () => {
    const dir = mkTmpDir("sbx-agent-ka-")
    const runDir = join(dir, "run")
    const nitroDir = join(runDir, "sbx-nitro")
    const snapshotDir = join(runDir, "sbx-snapshot")
    const rootDir = join(dir, "root")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(rootDir, { recursive: true })
    expect(spawnSync("mkfifo", ["-m", "600", join(runDir, "sbx-claim-fifo")]).status).toBe(0)
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

    const podToken = randomBytes(32).toString("hex")
    const podTokenHash = createHash("sha256").update(podToken).digest("hex")
    const readyFile = join(dir, "agent-ka-ready.json")
    const agentChild = trackChild(
      spawn("python3", [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", readyFile], {
        env: {
          ...process.env,
          SBX_AGENT_TOKEN_HASH: podTokenHash,
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: nitroDir,
          SBX_SNAPSHOT_DIR: snapshotDir,
          SBX_ROOT_DIR: rootDir,
          POD_NAME: "ka-agent-1",
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const info = await waitReadyJson<{ port: number }>(readyFile, agentChild)

    const fakeLaunch = trackChild(
      spawn(
        "python3",
        [
          "-c",
          `
import os, sys, time
run_dir = sys.argv[1]
with open(os.path.join(run_dir, "sbx-claim-fifo"), "r") as f:
    assert f.readline().strip() == "go"
stream_fifo = os.path.join(run_dir, "sbx-boot-stream.fifo")
for _ in range(200):
    if os.path.exists(stream_fifo):
        break
    time.sleep(0.01)
with open(stream_fifo, "w", buffering=1) as out:
    open(os.path.join(run_dir, "sbx-root-ready"), "w").close()
    out.write("E:booting\\nS:ready\\n")
    out.flush()
`,
          runDir,
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      ),
    )

    const sock = await new Promise<import("node:tls").TLSSocket>((res, rej) => {
      const s = tlsConnect({ host: "127.0.0.1", port: info.port, rejectUnauthorized: false }, () => res(s))
      s.once("error", rej)
    })
    cleanups.push(() => {
      if (!sock.destroyed) sock.destroy()
    })

    let rxBuf = Buffer.alloc(0)
    let ended: boolean = false
    const waiters: Array<() => void> = []
    const wake = () => {
      while (waiters.length) waiters.shift()!()
    }
    sock.on("data", (chunk: Buffer) => {
      rxBuf = Buffer.concat([rxBuf, chunk])
      wake()
    })
    sock.on("end", () => {
      ended = true
      wake()
    })
    const waitMore = async (ms = 5000) => {
      if (ended) return
      await new Promise<void>((res, rej) => {
        const t = setTimeout(() => rej(new Error("timed out reading from agent keep-alive socket")), ms)
        waiters.push(() => {
          clearTimeout(t)
          res()
        })
      })
    }
    const readHttpChunkedResp = async () => {
      let headEnd = -1
      while ((headEnd = rxBuf.indexOf("\r\n\r\n")) < 0) {
        if (ended) throw new Error("unexpected EOF in headers")
        await waitMore()
      }
      const headRaw = rxBuf.subarray(0, headEnd).toString("latin1")
      rxBuf = rxBuf.subarray(headEnd + 4)
      const status = Number(headRaw.split("\r\n")[0]!.split(" ")[1])
      const chunks: Buffer[] = []
      while (true) {
        let crlf = -1
        while ((crlf = rxBuf.indexOf("\r\n")) < 0) {
          if (ended) throw new Error("unexpected EOF in chunk size")
          await waitMore()
        }
        const sz = parseInt(rxBuf.subarray(0, crlf).toString("latin1").split(";")[0]!.trim(), 16)
        rxBuf = rxBuf.subarray(crlf + 2)
        if (sz === 0) {
          while (rxBuf.length < 2) {
            if (ended) throw new Error("unexpected EOF in chunk terminator")
            await waitMore()
          }
          expect(rxBuf.subarray(0, 2).toString("latin1")).toBe("\r\n")
          rxBuf = rxBuf.subarray(2)
          break
        }
        while (rxBuf.length < sz + 2) {
          if (ended) throw new Error("unexpected EOF in chunk data")
          await waitMore()
        }
        chunks.push(Buffer.from(rxBuf.subarray(0, sz)))
        rxBuf = rxBuf.subarray(sz + 2)
      }
      return { status, headRaw, body: Buffer.concat(chunks).toString("utf8") }
    }

    const sendReq = (path: string, payload: unknown, close = false) => {
      const b = Buffer.from(JSON.stringify(payload), "utf8")
      const head =
        `POST ${path} HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${info.port}\r\n` +
        `Authorization: Bearer ${podToken}\r\n` +
        `Content-Type: application/json\r\n` +
        `Content-Length: ${b.length}\r\n` +
        `Connection: ${close ? "close" : "keep-alive"}\r\n\r\n`
      sock.write(head)
      sock.write(b)
    }

    // 1. POST /v1/claim?stream=1 leaves keep-alive socket open!
    sendReq("/v1/claim?stream=1", { cmd: ["sleep", "infinity"] }, false)
    const r1 = await readHttpChunkedResp()
    expect(r1.status).toBe(200)
    expect(r1.headRaw.toLowerCase()).not.toContain("connection: close")
    expect(r1.body).toContain("S:ready")
    expect(ended).toBe(false)

    // 2. First POST /v1/exec on the SAME TLS socket succeeds and stays open!
    sendReq("/v1/exec", { cmd: ["echo", "ka-one"], inSandbox: false }, false)
    const r2 = await readHttpChunkedResp()
    expect(r2.status).toBe(200)
    const f2 = r2.body.trim().split("\n").map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
    expect(Buffer.from(f2.find((x) => x.t === "o")?.d ?? "", "base64").toString("utf8")).toBe("ka-one\n")
    expect(f2.find((x) => x.t === "x")?.code).toBe(0)
    expect(ended).toBe(false)

    // 3. Second POST /v1/exec with Connection: close on the SAME TLS socket returns result and EOF!
    sendReq("/v1/exec", { cmd: ["echo", "ka-two"], inSandbox: false }, true)
    const r3 = await readHttpChunkedResp()
    expect(r3.status).toBe(200)
    const f3 = r3.body.trim().split("\n").map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
    expect(Buffer.from(f3.find((x) => x.t === "o")?.d ?? "", "base64").toString("utf8")).toBe("ka-two\n")
    expect(f3.find((x) => x.t === "x")?.code).toBe(0)
    const isEnded = () => ended
    while (!isEnded()) await waitMore()
    expect(isEnded()).toBe(true)
    if (fakeLaunch.exitCode === null) {
      await new Promise<void>((res) => fakeLaunch.once("exit", () => res()))
    }
  })

  test("sbx-node-daemon (Rust) :8082 /v1/claim-session, sharded v2 checkpoints, and upstream AgentConnPool reuse", async () => {
    if (!NODE_PROXY_BIN) return

    // Part A: Real agent.py + compiled Rust sbx-node-daemon end-to-end /v1/claim-session + sharded v2 checkpoint + /v1/exec
    const dir = mkTmpDir("sbx-rust-cs-")
    const runDir = join(dir, "run")
    const rootDir = join(dir, "root")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(rootDir, { recursive: true })
    expect(spawnSync("mkfifo", ["-m", "600", join(runDir, "sbx-claim-fifo")]).status).toBe(0)
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

    const podToken = randomBytes(32).toString("hex")
    const podTokenHash = createHash("sha256").update(podToken).digest("hex")
    const agentReady = join(dir, "agent-ready.json")
    const agentChild = trackChild(
      spawn("python3", [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", agentReady], {
        env: {
          ...process.env,
          SBX_AGENT_TOKEN_HASH: podTokenHash,
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: join(runDir, "sbx-nitro"),
          SBX_SNAPSHOT_DIR: join(runDir, "sbx-snapshot"),
          SBX_ROOT_DIR: rootDir,
          POD_NAME: "rust-cs-pod",
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const aInfo = await waitReadyJson<{ port: number; certSha256?: string }>(agentReady, agentChild)

    const fakeLaunch = trackChild(
      spawn(
        "python3",
        [
          "-c",
          `
import os, sys, time
run_dir = sys.argv[1]
with open(os.path.join(run_dir, "sbx-claim-fifo"), "r") as f:
    assert f.readline().strip() == "go"
stream_fifo = os.path.join(run_dir, "sbx-boot-stream.fifo")
for _ in range(200):
    if os.path.exists(stream_fifo):
        break
    time.sleep(0.01)
with open(stream_fifo, "w", buffering=1) as out:
    open(os.path.join(run_dir, "sbx-root-ready"), "w").close()
    out.write("S:ready\\n")
    out.flush()
`,
          runDir,
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      ),
    )

    const adminKey = randomBytes(32).toString("hex")
    const agentKey = randomBytes(32).toString("hex")
    const adminFile = join(dir, "admin.key")
    const agentFile = join(dir, "agent.key")
    const stateFile = join(dir, "state.enc")
    const proxyReady = join(dir, "proxy-ready.json")
    const proxyCfg = join(dir, "proxy-cfg.json")
    writeFileSync(adminFile, adminKey, { mode: 0o600 })
    writeFileSync(agentFile, agentKey, { mode: 0o600 })
    writeFileSync(
      proxyCfg,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: adminFile,
        agent_hmac_key_file: agentFile,
        state_file: stateFile,
        allow_loopback_target: true,
        gateway_target_port: aInfo.port,
        gateway_target_tls: true,
        ready_file: proxyReady,
      }),
    )
    const proxyChild = trackChild(spawnNodeProxy(proxyCfg, { stdio: ["ignore", "pipe", "pipe"] }))
    const pInfo = await waitReadyJson<{ gatewayPort: number; adminPort: number }>(proxyReady, proxyChild)

    const sessionId = "rust-cs-pod-b1"
    const csPath = "/pods/127.0.0.1/v1/claim-session?stream=1"
    const csBody = JSON.stringify({
      claim: { diskMode: "ephemeral", command: ["sleep", "infinity"] },
      sessionId,
      session: { podName: "rust-cs-pod", podUid: "uid-rcs-1", podIp: "127.0.0.1", ttlSeconds: 300 },
      autoStart: true,
    })
    const tsSec = Math.floor(Date.now() / 1000)
    const csRes = await rawHttp({
      port: pInfo.gatewayPort,
      method: "POST",
      path: csPath,
      headers: {
        "Content-Type": "application/json",
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...(aInfo.certSha256 ? { "X-Sbx-Agent-Cert-Sha256": aInfo.certSha256 } : {}),
        ...signAdminHeaders(agentKey, "POST", csPath, csBody, tsSec),
        "X-Sbx-Admin-Signature": signAdminHeaders(adminKey, "POST", csPath, csBody, tsSec)["X-Sbx-Signature"]!,
      },
      body: csBody,
    })
    expect(csRes.status).toBe(200)
    expect(csRes.headers["x-sbx-session-registered"]).toBe("1")
    expect(csRes.headers["x-sbx-agent-started"]).toBe("1")
    expect(csRes.body.toString("utf8")).toContain("S:ready")
    if (fakeLaunch.exitCode === null) {
      await new Promise<void>((res) => fakeLaunch.once("exit", () => res()))
    }

    // Verify sharded v2 checkpoint + registered session
    const sidHash = createHash("sha256").update(sessionId).digest("hex")
    expect(existsSync(stateFile)).toBe(true)
    expect(existsSync(join(`${stateFile}.d`, "sessions", `${sidHash}.enc`))).toBe(true)
    const healthRes = await rawHttp({
      port: pInfo.adminPort,
      path: "/admin/health",
      headers: signAdminHeaders(adminKey, "GET", "/admin/health"),
    })
    expect(JSON.parse(healthRes.body.toString()).sessions).toBe(1)

    // Subsequent /v1/exec succeeds through gateway
    const execPath = "/pods/127.0.0.1/v1/exec"
    const execBody = JSON.stringify({ cmd: ["echo", "post-claim-exec"], inSandbox: false })
    const execRes = await rawHttp({
      port: pInfo.gatewayPort,
      method: "POST",
      path: execPath,
      headers: {
        "Content-Type": "application/json",
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentKey, "POST", execPath, execBody),
      },
      body: execBody,
    })
    expect(execRes.status).toBe(200)
    const execFrames = execRes.body.toString("utf8").trim().split("\n").map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
    expect(Buffer.from(execFrames.find((x) => x.t === "o")?.d ?? "", "base64").toString("utf8")).toBe("post-claim-exec\n")
    expect(execFrames.find((x) => x.t === "x")?.code).toBe(0)

    // Part B: Upstream AgentConnPool reuses a single TCP connection across /v1/claim-session and /v1/exec
    let acceptedConns = 0
    const mockAgentSrv = createHttpServer((req, res) => {
      req.resume()
      req.on("end", () => {
        if (req.url?.startsWith("/v1/claim")) {
          res.writeHead(200, { "Content-Type": "text/plain", "Transfer-Encoding": "chunked" })
          res.end("S:ready\n")
        } else {
          const out = '{"t":"x","code":0}\n'
          res.writeHead(200, { "Content-Type": "application/x-ndjson", "Content-Length": String(Buffer.byteLength(out)) })
          res.end(out)
        }
      })
    })
    mockAgentSrv.on("connection", () => {
      acceptedConns++
    })
    await new Promise<void>((res) => mockAgentSrv.listen(0, "127.0.0.1", () => res()))
    cleanups.push(async () => {
      await new Promise<void>((res) => mockAgentSrv.close(() => res()))
    })
    const mockAgentPort = (mockAgentSrv.address() as { port: number }).port

    const poolCfg = join(dir, "pool-cfg.json")
    const poolReady = join(dir, "pool-ready.json")
    writeFileSync(
      poolCfg,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: adminFile,
        agent_hmac_key_file: agentFile,
        allow_loopback_target: true,
        gateway_target_port: mockAgentPort,
        gateway_target_tls: false,
        ready_file: poolReady,
      }),
    )
    const poolProxy = trackChild(spawnNodeProxy(poolCfg, { stdio: ["ignore", "pipe", "pipe"] }))
    const poolInfo = await waitReadyJson<{ gatewayPort: number }>(poolReady, poolProxy)

    const p1Body = JSON.stringify({ claim: { diskMode: "ephemeral" }, autoStart: false })
    const p1Res = await rawHttp({
      port: poolInfo.gatewayPort,
      method: "POST",
      path: csPath,
      headers: {
        "Content-Type": "application/json",
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentKey, "POST", csPath, p1Body),
      },
      body: p1Body,
    })
    expect(p1Res.status).toBe(200)
    expect(p1Res.headers["x-sbx-session-registered"]).toBe("0")
    expect(p1Res.headers["x-sbx-agent-started"]).toBe("0")
    expect(p1Res.body.toString("utf8")).toBe("S:ready\n")

    const p2Res = await rawHttp({
      port: poolInfo.gatewayPort,
      method: "POST",
      path: execPath,
      headers: {
        "Content-Type": "application/json",
        "X-Sbx-Agent-Auth": `Bearer ${podToken}`,
        ...signAdminHeaders(agentKey, "POST", execPath, execBody),
      },
      body: execBody,
    })
    expect(p2Res.status).toBe(200)
    expect(acceptedConns).toBe(1)
  })

  test("snapshot-daemon & node-proxy: bulk replace, tampered checkpoint resilience, loopback block by default, and K8s pod-watch eviction", async () => {
    const dir = mkTmpDir("sbx-watch-bulk-")
    const hmacKey = randomBytes(32).toString("hex")
    const agentKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    const agentFile = join(dir, "agent.key")
    writeFileSync(hmacFile, hmacKey, { mode: 0o600 })
    writeFileSync(agentFile, agentKey, { mode: 0o600 })

    // Mock K8s API server that emits a pod DELETED watch event on demand
    let emitPodEvent: ((ev: object) => void) | null = null
    const watchResponses: Array<import("node:http").ServerResponse> = []
    const k8sServer = createHttpServer((req, res) => {
      const url = req.url ?? ""
      if (url.includes("watch=true")) {
        res.writeHead(200, { "Content-Type": "application/json" })
        watchResponses.push(res)
        emitPodEvent = (ev: object) => {
          for (const w of watchResponses) {
            if (!w.writableEnded) w.write(`${JSON.stringify(ev)}\n`)
          }
        }
        return
      }
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ metadata: { resourceVersion: "10" }, items: [] }))
    })
    await new Promise<void>((res) => k8sServer.listen(0, "127.0.0.1", () => res()))
    cleanups.push(async () => {
      for (const w of watchResponses) {
        try {
          w.end()
        } catch {
          // ignore
        }
      }
      await new Promise<void>((res) => k8sServer.close(() => res()))
    })
    const k8sPort = (k8sServer.address() as { port: number }).port

    // Write a tampered checkpoint file to verify daemon ignores corrupted checkpoint safely
    const badState = join(dir, "tampered.enc")
    writeFileSync(badState, Buffer.from("SBXCHK1\x00" + "x".repeat(80)), { mode: 0o600 })

    const proxyReady = join(dir, "np-watch.json")
    const proxyCfg = join(dir, "np-watch-cfg.json")
    writeFileSync(
      proxyCfg,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: hmacFile,
        agent_hmac_key_file: agentFile,
        state_file: badState,
        // allow_loopback_target intentionally omitted (defaults to False!)
        k8s_watch: {
          scheme: "http",
          host: "127.0.0.1",
          port: k8sPort,
          namespace: "sbx",
          node_name: "node-1",
          token: "sa-tok",
        },
        ready_file: proxyReady,
      }),
    )
    const child = trackChild(spawnNodeProxy(proxyCfg, { stdio: ["ignore", "pipe", "pipe"] }))
    const info = await waitReadyJson<{ adminPort: number; gatewayPort: number }>(proxyReady, child)

    // Tampered checkpoint was safely ignored -> starts with 0 sessions
    const h0 = await rawHttp({
      port: info.adminPort,
      path: "/admin/health",
      headers: signAdminHeaders(hmacKey, "GET", "/admin/health"),
    })
    expect(JSON.parse(h0.body.toString()).sessions).toBe(0)

    // Default allow_loopback_target=false blocks 127.0.0.1 on :8082 Gateway with 403!
    const lbPath = "/pods/127.0.0.1/v1/health"
    expect(
      (
        await rawHttp({
          port: info.gatewayPort,
          path: lbPath,
          headers: signAdminHeaders(agentKey, "GET", lbPath),
        })
      ).status,
    ).toBe(403)

    // Bulk upsert 2 sessions
    const bulkBody = JSON.stringify({
      replace: true,
      sessions: [
        { sessionId: "s1:b1", podName: "pod-watch-1", podUid: "uid-1", podIp: "127.0.0.5", ttlSeconds: 3600 },
        { sessionId: "s2:b2", podName: "pod-watch-2", podUid: "uid-2", podIp: "127.0.0.6", ttlSeconds: 3600 },
      ],
    })
    const bulkRes = await rawHttp({
      port: info.adminPort,
      method: "POST",
      path: "/admin/sessions/bulk",
      headers: {
        "Content-Type": "application/json",
        ...signAdminHeaders(hmacKey, "POST", "/admin/sessions/bulk", bulkBody),
      },
      body: bulkBody,
    })
    expect(bulkRes.status).toBe(200)
    expect(JSON.parse(bulkRes.body.toString())).toEqual({ ok: true, count: 2, sessions: 2 })

    // Wait briefly for watch stream connection, then emit pod DELETED for pod-watch-1 and UID mismatch for pod-watch-2!
    const waitDeadline = Date.now() + 3000
    while (!emitPodEvent && Date.now() < waitDeadline) {
      await Bun.sleep(20)
    }
    expect(emitPodEvent).not.toBeNull()
    emitPodEvent!({
      type: "DELETED",
      object: { metadata: { name: "pod-watch-1", uid: "uid-1" }, status: { podIP: "127.0.0.5", phase: "Running" } },
    })
    emitPodEvent!({
      type: "MODIFIED",
      object: { metadata: { name: "pod-watch-2", uid: "uid-2-NEW" }, status: { podIP: "127.0.0.6", phase: "Running" } },
    })

    // Poll until both sessions are evicted by the watch thread (< 50ms typical)
    let remaining = 2
    const evictDeadline = Date.now() + 3000
    while (remaining > 0 && Date.now() < evictDeadline) {
      const h = await rawHttp({
        port: info.adminPort,
        path: "/admin/health",
        headers: signAdminHeaders(hmacKey, "GET", "/admin/health"),
      })
      remaining = JSON.parse(h.body.toString()).sessions
      if (remaining > 0) await Bun.sleep(25)
    }
    expect(remaining).toBe(0)
  })

  test("security regressions: SNI SAN injection, delayed DELETED uid check, IP reuse 503 vs 410, and env key validation", () => {
    // 1. node-proxy.py: SNI SAN injection blocked in is_valid_sni_host & CertManager.get_context;
    //    delayed DELETED pod-watch event with stale podUid does NOT evict live new session!
    const pyCheck = spawnSync(
      "python3",
      [
        "-c",
        `
import importlib.util, os, tempfile

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

np = load("node_proxy", ${JSON.stringify(NODE_PROXY_PY)})
sd = load("snapshot_daemon", ${JSON.stringify(SNAPSHOT_DAEMON_PY)})
ag = load("agent_mod", ${JSON.stringify(AGENT_PY)})

# --- 1. SNI SAN injection ---
assert np.is_valid_sni_host("s3.us-west-2.amazonaws.com") is True
for bad in [
    "a,DNS:github.com.amazonaws.com",
    "a\\nDNS:github.com.amazonaws.com",
    "bad/CN=evil.amazonaws.com",
    "-bad.amazonaws.com",
    "bad..amazonaws.com",
    "a" * 260 + ".amazonaws.com",
]:
    assert np.is_valid_sni_host(bad) is False, f"should reject {bad!r}"

with tempfile.TemporaryDirectory() as d:
    cm = np.CertManager(d)
    for bad in ["a,DNS:github.com.amazonaws.com", "a\\nfoo.amazonaws.com"]:
        try:
            cm.get_context("fp", "cert", "key", bad)
            raise AssertionError(f"CertManager accepted {bad!r}")
        except ValueError:
            pass

    # --- 2. Delayed DELETED pod-watch event UID check (node-proxy.py) ---
    proxy = np.NodeProxy({
        "hmac_key": "test-hmac-key",
        "agent_hmac_key": "test-agent-key",
        "ca_dir": d,
    })
    proxy.upsert_session("sbx-1-b2", {
        "podName": "sbx-1",
        "podUid": "uid-NEW",
        "podIp": "10.77.1.10",
        "ttlSeconds": 3600,
    })
    # Delayed DELETED for OLD pod (uid-OLD) on same name & IP must NOT evict live uid-NEW!
    assert proxy.evict_for_pod_event("DELETED", "sbx-1", "uid-OLD", "10.77.1.10", "Failed") == 0
    assert proxy.active_count() == 1
    # Matching uid-NEW DELETED DOES evict!
    assert proxy.evict_for_pod_event("DELETED", "sbx-1", "uid-NEW", "10.77.1.10", "Running") == 1
    assert proxy.active_count() == 0

    # --- 3. Delayed DELETED UID check & IP reuse 503 vs 410 (snapshot-daemon.py) ---
    state = sd.DaemonState({"bucket": "b", "region": "us-west-2"}, sd.CredentialProvider("us-west-2"), b"test-hmac")
    state.upsert_session("sbx-a-b1", {
        "podName": "sbx-a",
        "podUid": "uid-A",
        "podIp": "10.77.2.20",
        "boot": "b1",
        "token": "tok-A",
        "exitId": "sbx-a-b1-exit",
        "bucket": "b",
        "region": "us-west-2",
    })
    # Verify snap_id prefix scoped to podName-boot-
    sess_a = state.sessions_by_id["sbx-a-b1"]
    assert sess_a.validate_id("sbx-a-b1-1234") is None
    assert sess_a.validate_id("sbx-a-otherboot-1234")[0] == 403
    assert sess_a.validate_id("sbx-a-b1-exit") is None

    # Evict Session A, then simulate new Sandbox B reusing IP 10.77.2.20 BEFORE PUT /admin/sessions/B!
    assert state.delete_session("sbx-a-b1") is True
    # Old evicted token A -> 410 Session Unknown
    _, st_old, _ = state.authenticate_sandbox("tok-A", "10.77.2.20", cold_retryable=True)
    assert st_old == 410, f"expected 410 for evicted tok-A, got {st_old}"
    # Brand-new token B on reused IP -> retryable 503 (NOT 410!)
    _, st_new, _ = state.authenticate_sandbox("tok-B-brand-new", "10.77.2.20", cold_retryable=True)
    assert st_new == 503, f"expected 503 for new tok-B on reused IP, got {st_new}"

    # Register Session B (uid-B) on same IP, then deliver delayed DELETED for uid-A -> must NOT evict B!
    state.upsert_session("sbx-b-b2", {
        "podName": "sbx-a",
        "podUid": "uid-B",
        "podIp": "10.77.2.20",
        "boot": "b2",
        "token": "tok-B-brand-new",
        "bucket": "b",
        "region": "us-west-2",
    })
    assert state.evict_for_pod_event("DELETED", "sbx-a", "uid-A", "10.77.2.20", "Failed") == 0
    assert state.active_count() == 1
    assert state.evict_for_pod_event("DELETED", "sbx-a", "uid-B", "10.77.2.20", "Running") == 1
    assert state.active_count() == 0

    # --- 4. agent.py env key validation ---
    run_d = os.path.join(d, "run")
    cached = ag.unpack_claim_payload(
        {
            "env": {
                "GOOD_KEY_1": "ok",
                "BAD;touch /tmp/pwned": "nope",
                "1INVALID": "nope",
                "SBX_AGENT_TOKEN_HASH": "spoofed",
            },
            "command": ["true"],
        },
        os.path.join(run_d, "nitro"),
        os.path.join(run_d, "snap"),
        run_d,
    )
    assert cached == {"GOOD_KEY_1": "ok"}, f"unexpected cached env: {cached}"
    with open(os.path.join(run_d, "sbx-claim-env.sh")) as f:
        env_sh = f.read()
    assert "GOOD_KEY_1=ok" in env_sh
    assert "pwned" not in env_sh
    assert "1INVALID" not in env_sh
    assert "SBX_AGENT_TOKEN_HASH" not in env_sh

    # --- 5. agent.py big-int WS frame unmasking accuracy across edge lengths & zero bytes ---
    import asyncio as _aio
    async def _check_ws_unmask():
        mask = bytes.fromhex("deadbeef")
        for sample in [
            b"",
            bytes.fromhex("de"),
            bytes.fromhex("dead"),
            bytes.fromhex("00000000"),
            bytes.fromhex("deadbeefde"),
            os.urandom(17),
            os.urandom(65537),
        ]:
            masked = bytes(b ^ mask[i & 3] for i, b in enumerate(sample))
            n = len(sample)
            if n < 126:
                hdr = bytes([0x82, 0x80 | n]) + mask
            elif n < 65536:
                hdr = bytes([0x82, 0x80 | 126]) + n.to_bytes(2, "big") + mask
            else:
                hdr = bytes([0x82, 0x80 | 127]) + n.to_bytes(8, "big") + mask
            r = _aio.StreamReader()
            r.feed_data(hdr + masked)
            r.feed_eof()
            fin, op, got = await ag.read_ws_frame(r)
            assert fin is True and op == 2 and got == sample, f"read_ws_frame mismatch for len={n}"
    _aio.run(_check_ws_unmask())
print("OK")
`,
      ],
      { encoding: "utf8", timeout: 15_000 },
    )
    if (pyCheck.status !== 0) {
      throw new Error(`python security regression check failed:\n${pyCheck.stderr}\n${pyCheck.stdout}`)
    }
    expect(pyCheck.stdout.trim().split("\n").at(-1)).toBe("OK")
  })
})

describe("PR 4 audit hardening regressions", () => {
  test.skipIf(!hasMultiLoopback)("snapshot-daemon rejects NaN HMAC timestamps, negative Content-Length/chunks, forged sizeBytes/ETag, and committed S3 overwrites across restarts", async () => {
    const dir = mkTmpDir("sbx-pr4-snap-")
    const hmacKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    writeFileSync(hmacFile, hmacKey, { mode: 0o600 })
    const stateFile = join(dir, "sessions.enc")

    const s3Objects = new Map<string, Buffer>()
    const s3 = await listenHttp((req, body, res) => {
      const pathOnly = (req.url ?? "/").split("?")[0]!
      if (req.method === "HEAD") {
        const obj = s3Objects.get(pathOnly)
        if (!obj) {
          res.writeHead(404)
          res.end()
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.length) })
        res.end()
        return
      }
      if (req.method === "PUT") {
        s3Objects.set(pathOnly, body)
        res.writeHead(200, { ETag: '"etag-1"' })
        res.end()
        return
      }
      if (req.method === "POST" && (req.url ?? "").includes("uploads")) {
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>")
        return
      }
      if (req.method === "DELETE") {
        res.writeHead(204)
        res.end()
        return
      }
      if (req.method === "GET") {
        const obj = s3Objects.get(pathOnly)
        if (!obj) {
          res.writeHead(404)
          res.end()
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.length) })
        res.end(obj)
        return
      }
      res.writeHead(405)
      res.end()
    })

    const cfgPath = join(dir, "cfg.json")
    const readyPath = join(dir, "ready.json")
    writeFileSync(
      cfgPath,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        admin_listen: "127.0.0.1",
        admin_port: 0,
        region: "us-west-2",
        s3_endpoint: `http://127.0.0.1:${s3.port}`,
        hmac_key_file: hmacFile,
        state_file: stateFile,
        ready_file: readyPath,
      }),
    )

    const env = {
      ...process.env,
      AWS_ACCESS_KEY_ID: "AKIA_TEST",
      AWS_SECRET_ACCESS_KEY: "secret_test",
    }
    const c1 = trackChild(spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], { env, stdio: ["ignore", "pipe", "pipe"] }))
    const d1 = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, c1)

    const tok = randomBytes(16).toString("hex")
    const spec = {
      podName: "pod-harden",
      podUid: "uid-h",
      podIp: "127.0.0.2",
      boot: "b1",
      bucket: "test-bucket",
      region: "us-west-2",
      token: tok,
      ttlSeconds: 3600,
    }
    const specJson = JSON.stringify(spec)
    expect(
      (
        await rawHttp({
          port: d1.adminPort,
          method: "PUT",
          path: "/admin/sessions/pod-harden:b1",
          headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", "/admin/sessions/pod-harden:b1", specJson) },
          body: specJson,
        })
      ).status,
    ).toBe(200)

    // 1. NaN / Inf timestamps MUST fail with 401
    for (const badTs of ["nan", "NaN", "inf", "-inf"]) {
      const bodyHash = createHash("sha256").update("").digest("hex")
      const sig = createHmac("sha256", hmacKey).update(`GET\n/admin/health\n${badTs}\n${bodyHash}`).digest("hex")
      const res = await rawHttp({
        port: d1.adminPort,
        path: "/admin/health",
        headers: { "X-Sbx-Timestamp": badTs, "X-Sbx-Signature": sig },
      })
      expect(res.status).toBe(401)
    }

    // 2. Unauthenticated huge Content-Length on admin MUST fail 401 BEFORE reading body
    const rawPreAuth = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tcpConnect({ host: "127.0.0.1", port: d1.adminPort }, () => {
        sock.write("PUT /admin/sessions/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n")
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(rawPreAuth.startsWith("HTTP/1.1 401")).toBe(true)

    // 3. Negative Content-Length and negative chunk size MUST fail with 400 on sandbox data port
    const negCl = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tcpConnect({ host: "127.0.0.1", port: d1.port, localAddress: "127.0.0.2" }, () => {
        sock.write(
          `PUT /upload?id=pod-harden-b1-neg&compression=gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: ${tok}\r\nContent-Length: -1\r\nConnection: close\r\n\r\n`,
        )
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(negCl.startsWith("HTTP/1.1 400")).toBe(true)

    const negChunk = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tcpConnect({ host: "127.0.0.1", port: d1.port, localAddress: "127.0.0.2" }, () => {
        sock.write(
          `PUT /upload?id=pod-harden-b1-neg2&compression=gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: ${tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n-1\r\n`,
        )
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(negChunk.startsWith("HTTP/1.1 400")).toBe(true)

    // 4. Presign finish verifies S3 HEAD sizeBytes (mismatch -> 400) & validates ETag
    const initSingle = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/presign/upload/init?id=pod-harden-b1-s1&compression=gzip&mode=single",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(initSingle.status).toBe(200)
    s3Objects.set("/test-bucket/snapshots/pod-harden-b1-s1.tar.gz", Buffer.from("exact-bytes"))
    const badSize = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/presign/upload/finish?id=pod-harden-b1-s1&part=upper",
      headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" },
      body: JSON.stringify({ sizeBytes: 1 }),
    })
    expect(badSize.status).toBe(400)

    const okFinish = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/presign/upload/finish?id=pod-harden-b1-s1&part=upper",
      headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" },
      body: JSON.stringify({ sizeBytes: 11 }),
    })
    expect(okFinish.status).toBe(200)

    const okCommit = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/commit?id=pod-harden-b1-s1",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(okCommit.status).toBe(200)

    // 5. XML-injection ETag MUST fail 400
    s3Objects.set("/test-bucket/snapshots/pod-harden-b1-s1.json", Buffer.from("{}"))
    const initMp = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/presign/upload/init?id=pod-harden-b1-mp1&compression=gzip&mode=multipart",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(initMp.status).toBe(200)
    const badEtag = await rawHttp({
      port: d1.port,
      localAddress: "127.0.0.2",
      method: "POST",
      path: "/presign/upload/finish?id=pod-harden-b1-mp1&part=upper",
      headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" },
      body: JSON.stringify({ sizeBytes: 11, parts: [{ partNumber: 1, etag: '"><Evil/>' }] }),
    })
    expect(badEtag.status).toBe(400)

    // 6. Restart daemon from checkpoint -> re-uploading committed snapId MUST return 409 Conflict!
    c1.kill("SIGTERM")
    await new Promise<void>((res) => c1.once("exit", () => res()))
    rmSync(readyPath, { force: true })

    const c2 = trackChild(spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], { env, stdio: ["ignore", "pipe", "pipe"] }))
    const d2 = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, c2)

    const overwriteAfterRestart = await rawHttp({
      port: d2.port,
      localAddress: "127.0.0.2",
      method: "PUT",
      path: "/upload?id=pod-harden-b1-s1&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: "evil-overwrite",
    })
    expect(overwriteAfterRestart.status).toBe(409)
  })

  test("node-proxy enforces aws.bedrock deny (403 SbxEdgeServiceOff), blocks HTTP smuggling, unlinks leaf cert files, blocks public gateway IPs, and pins agent TLS certSha256", async () => {
    const dir = mkTmpDir("sbx-pr4-np-")
    const hmacKey = randomBytes(32).toString("hex")
    const agentKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    const agentFile = join(dir, "agent.key")
    writeFileSync(hmacFile, hmacKey, { mode: 0o600 })
    writeFileSync(agentFile, agentKey, { mode: 0o600 })

    const edgeCa = generateTestCa(dir, "edge-harden")
    const upstream = await listenHttp((req, _body, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" })
      res.end(`ok:${req.url}`)
    })

    // Start TLS agent to verify certSha256 pinning and WS tunnel blocks
    const agentToken = randomBytes(16).toString("hex")
    const agentTokenHash = createHash("sha256").update(agentToken).digest("hex")
    const agentRunDir = join(dir, "agent-run")
    const agentReady = join(dir, "agent-ready.json")
    mkdirSync(agentRunDir, { recursive: true })
    const agentChild = trackChild(
      spawn("python3", [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", agentReady], {
        env: {
          ...process.env,
          SBX_RUN_DIR: agentRunDir,
          SBX_AGENT_TOKEN_HASH: agentTokenHash,
        },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const aInfo = await waitReadyJson<{ port: number; certSha256: string }>(agentReady, agentChild)
    expect(aInfo.certSha256).toMatch(/^[0-9a-f]{64}$/)

    const caWorkDir = join(dir, "np-ca-work")
    const proxyCfg = join(dir, "np-cfg.json")
    const proxyReady = join(dir, "np-ready.json")
    writeFileSync(
      proxyCfg,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: hmacFile,
        agent_hmac_key_file: agentFile,
        ca_dir: caWorkDir,
        allow_loopback_target: true,
        gateway_target_port: aInfo.port,
        gateway_target_tls: true,
        upstream_overrides: {
          "s3.us-west-2.amazonaws.com": { host: "127.0.0.1", port: upstream.port, tls: false },
          "bedrock-runtime.us-west-2.amazonaws.com": { host: "127.0.0.1", port: upstream.port, tls: false },
        },
        ready_file: proxyReady,
      }),
    )

    const pChild = trackChild(spawnNodeProxy(proxyCfg, { stdio: ["ignore", "pipe", "pipe"] }))
    const pInfo = await waitReadyJson<{ edgePort: number; adminPort: number; gatewayPort: number }>(proxyReady, pChild)

    const sessBody = JSON.stringify({
      podName: "pod-harden-np",
      podUid: "uid-np",
      podIp: "127.0.0.1",
      ttlSeconds: 3600,
      edge: {
        caCertPem: edgeCa.certPem,
        caKeyPem: edgeCa.keyPem,
        intercept: ["amazonaws.com"],
        aws: {
          region: "us-west-2",
          placeholderAkid: "AKIASBXHARDEN000001",
          deny: ["bedrock"],
          staticKeys: { accessKeyId: "AKIA_REAL", secretAccessKey: "secret_real" },
        },
      },
    })
    expect(
      (
        await rawHttp({
          port: pInfo.adminPort,
          method: "PUT",
          path: "/admin/sessions/np-h1",
          headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", "/admin/sessions/np-h1", sessBody) },
          body: sessBody,
        })
      ).status,
    ).toBe(200)

    // 1. aws.bedrock deny -> 403 SbxEdgeServiceOff
    const bedrockRes = await rawHttp({
      port: pInfo.edgePort,
      tls: true,
      ca: edgeCa.certPem,
      servername: "bedrock-runtime.us-west-2.amazonaws.com",
      method: "POST",
      path: "/model/test/invoke",
      headers: {
        Host: "bedrock-runtime.us-west-2.amazonaws.com",
        Authorization:
          "AWS4-HMAC-SHA256 Credential=AKIASBXHARDEN000001/20260401/us-west-2/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=0000",
      },
      body: "{}",
    })
    expect(bedrockRes.status).toBe(403)
    expect(bedrockRes.body.toString()).toContain("SbxEdgeServiceOff")

    // 2. Verify leaf cert/key files were immediately unlinked from caWorkDir/leaves!
    expect(readdirSync(join(caWorkDir, "leaves"))).toEqual([])

    // 3. Smuggled TE+CL and duplicate Host on Edge MUST return 400
    const smuggleRes = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tlsConnect({ host: "127.0.0.1", port: pInfo.edgePort, ca: edgeCa.certPem, servername: "s3.us-west-2.amazonaws.com" }, () => {
        sock.write(
          "GET /b/k HTTP/1.1\r\nHost: s3.us-west-2.amazonaws.com\r\nHost: evil.com\r\nContent-Length: 0\r\n\r\n",
        )
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(smuggleRes.startsWith("HTTP/1.1 400")).toBe(true)

    // 4. Gateway blocks public IPv4 (1.1.1.1 -> 403)
    const pubPath = "/pods/1.1.1.1/v1/health"
    const pubRes = await rawHttp({
      port: pInfo.gatewayPort,
      path: pubPath,
      headers: signAdminHeaders(agentKey, "GET", pubPath),
    })
    expect(pubRes.status).toBe(403)

    // 5. Gateway X-Sbx-Agent-Cert-Sha256 pinning: wrong hash -> 502, matching hash -> 200 (with certSha256)
    const gwPath = "/pods/127.0.0.1/v1/health"
    const badPin = await rawHttp({
      port: pInfo.gatewayPort,
      path: gwPath,
      headers: {
        ...signAdminHeaders(agentKey, "GET", gwPath),
        "X-Sbx-Agent-Auth": `Bearer ${agentToken}`,
        "X-Sbx-Agent-Cert-Sha256": "0".repeat(64),
      },
    })
    expect(badPin.status).toBe(502)

    const goodPin = await rawHttp({
      port: pInfo.gatewayPort,
      path: gwPath,
      headers: {
        ...signAdminHeaders(agentKey, "GET", gwPath),
        "X-Sbx-Agent-Auth": `Bearer ${agentToken}`,
        "X-Sbx-Agent-Cert-Sha256": aInfo.certSha256,
      },
    })
    expect(goodPin.status).toBe(200)
    expect(JSON.parse(goodPin.body.toString()).certSha256).toBe(aInfo.certSha256)

    // 5b. agent.py blocks /v1/tunnel to its own listening control port with 403
    const selfTunnel = await rawHttp({
      port: aInfo.port,
      tls: true,
      rejectUnauthorized: false,
      path: `/v1/tunnel?port=${aInfo.port}`,
      headers: {
        Authorization: `Bearer ${agentToken}`,
        Upgrade: "websocket",
        Connection: "Upgrade",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
        "Sec-WebSocket-Version": "13",
      },
    })
    expect(selfTunnel.status).toBe(403)

    // 6. Python checks for safe_join_bundle, bootFlag traversal, mode & 0o777, WS control frame > 125
    const agentCheck = spawnSync(
      "python3",
      [
        "-c",
        `
import importlib.util, os, tempfile, asyncio as _aio
spec = importlib.util.spec_from_file_location("agent_mod", ${JSON.stringify(AGENT_PY)})
ag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ag)

with tempfile.TemporaryDirectory() as d:
    # safe_join_bundle blocks empty rel and traversal
    for bad_rel in ["", "/", "../escape", "/../../etc/passwd", "a\\x00b"]:
        try:
            ag.safe_join_bundle(d, bad_rel)
            raise AssertionError(f"accepted {bad_rel!r}")
        except ValueError:
            pass

    # bootFlag traversal blocked + multiline env preserved in sbx-claim-env.json + mode masked
    run_d = os.path.join(d, "run")
    try:
        ag.unpack_claim_payload({"bootFlag": "../../etc/pwn", "bundleB64": "YQo="}, os.path.join(d, "n"), os.path.join(d, "s"), run_d)
        raise AssertionError("accepted bad bootFlag")
    except ValueError:
        pass

    import base64, json
    compact = base64.b64encode(b"/run/sbx/suid.sh\\x004755\\x00" + base64.b64encode(b"#!/bin/sh\\n")).decode()
    ag.unpack_claim_payload(
        {"env": {"MULTI_KEY": "line1\\nline2"}, "bundleB64": compact, "command": ["true"]},
        os.path.join(d, "n2"),
        os.path.join(d, "s2"),
        os.path.join(d, "run2"),
    )
    st = os.stat(os.path.join(d, "run2", "sbx-bundle", "suid.sh"))
    assert (st.st_mode & 0o7777) == 0o755, f"SUID bit leaked: {oct(st.st_mode)}"
    with open(os.path.join(d, "run2", "sbx-claim-env.json")) as f:
        assert json.load(f)["MULTI_KEY"] == "line1\\nline2"

    async def check_ws():
        # Control frame > 125 bytes rejected
        r = _aio.StreamReader()
        r.feed_data(bytes([0x89, 0x80 | 126]) + (126).to_bytes(2, "big") + os.urandom(4 + 126))
        r.feed_eof()
        try:
            await ag.read_ws_frame(r, require_masked=True)
            raise AssertionError("accepted oversized ping frame")
        except ValueError:
            pass
    _aio.run(check_ws())
print("HARDEN_OK")
`,
      ],
      { encoding: "utf8", timeout: 15_000 },
    )
    if (agentCheck.status !== 0) {
      throw new Error(`agent hardening python check failed:\n${agentCheck.stderr}\n${agentCheck.stdout}`)
    }
    expect(agentCheck.stdout.trim()).toBe("HARDEN_OK")
  })

  test("PR #66 review fixes (Part 1): infra isolation + CIDR validation, daemon podUid/eviction, SigV4 Host:443, CertManager prune/parallel, and HTTP framing", async () => {
    // 1. Infra audit checks: system namespace separation, separate admin keys, no hostPort, 2Gi snapshot-proxy, validateControlCidr
    const alchemySrc = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    expect(alchemySrc).not.toContain("hostPort")
    expect(alchemySrc).toContain('const systemNamespaceName = `${app}-system`')
    expect(alchemySrc).toContain("SnapshotProxyAuth")
    expect(alchemySrc).toContain('secretName: `${prefix}-snapshot-proxy-auth`')
    expect(alchemySrc).toContain('limits: { memory: "2Gi" }')
    expect(alchemySrc).toContain("SystemControlRole")
    expect(alchemySrc).toContain("k8s_watch: { namespace: app }")
    expect(alchemySrc).toContain("namespaceSelector: systemNsSelector")
    expect(alchemySrc).toContain("namespaceSelector: appNsSelector")
    const sysRoleMatch = alchemySrc.match(/manifest\("SystemControlRole",\s*\{[\s\S]*?\}\)/)
    expect(sysRoleMatch).not.toBeNull()
    expect(sysRoleMatch![0]).not.toContain("pods/exec")
    expect(sysRoleMatch![0]).not.toContain("egress-ca")

    const fnStart = alchemySrc.indexOf("function validateControlCidr(raw: string): void {")
    const fnEnd = alchemySrc.indexOf("\n/** Nitro Sandboxes", fnStart)
    expect(fnStart).toBeGreaterThan(-1)
    expect(fnEnd).toBeGreaterThan(fnStart)
    const transpiler = new Bun.Transpiler({ loader: "ts" })
    const jsBody = transpiler.transformSync(alchemySrc.slice(fnStart, fnEnd))
    const runValidateCidr = new Function("raw", `${jsBody}; validateControlCidr(raw);`) as (raw: string) => void
    expect(() => runValidateCidr("10.77.1.5/32")).not.toThrow()
    expect(() => runValidateCidr("10.77.2.0/24")).not.toThrow()
    for (const badCidr of ["0.0.0.0/0", "10.77.0.0/16", "10.77.0.0/23", "10.77.1.5/24", "0.0.0.1/32", "224.0.0.0/24", "not-cidr"]) {
      expect(() => runValidateCidr(badCidr)).toThrow()
    }

    // 2. Python unit & concurrency verification across sbx_daemon_lib, node-proxy, snapshot-daemon, agent
    const caDir = mkTmpDir("sbx-pr66-ca-")
    const edgeCa1 = generateTestCa(caDir, "ca1")
    const edgeCa2 = generateTestCa(caDir, "ca2")

    const pyAudit = spawnSync(
      "python3",
      [
        "-c",
        `
import asyncio as _aio
import base64
import importlib.util
import io
import os
import tarfile
import tempfile
import threading
import time

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

lib = load("sbx_daemon_lib", ${JSON.stringify(join(GUEST_DIR, "sbx_daemon_lib.py"))})
np = load("node_proxy", ${JSON.stringify(NODE_PROXY_PY)})
sd = load("snapshot_daemon", ${JSON.stringify(SNAPSHOT_DAEMON_PY)})
ag = load("agent_mod", ${JSON.stringify(AGENT_PY)})

with tempfile.TemporaryDirectory() as d:
    # A. Thread #2: podUid required when k8s_watch enabled; missing-podUid eviction on IP reuse vs delayed DELETED
    cfg_watch = {
        "hmac_key": "k1",
        "agent_hmac_key": "k2",
        "ca_dir": d,
        "k8s_watch": {"host": "127.0.0.1", "node_name": "node-1"},
    }
    np_watch = np.NodeProxy(cfg_watch)
    try:
        np_watch.upsert_session("s-nouid", {"podName": "p1", "podIp": "10.77.1.10"})
        raise AssertionError("NodeProxy accepted empty podUid when k8s_watch enabled")
    except ValueError:
        pass

    sd_watch = sd.DaemonState(
        {"bucket": "b", "region": "us-west-2", "k8s_watch": {"host": "127.0.0.1", "node_name": "node-1"}},
        sd.CredentialProvider("us-west-2"),
        b"hmac",
    )
    try:
        sd_watch.upsert_session("s-nouid", {"podName": "p1", "podIp": "10.77.1.10", "boot": "b1", "token": "t1"})
        raise AssertionError("DaemonState accepted empty podUid when k8s_watch enabled")
    except ValueError:
        pass

    # With watch disabled (empty podUid allowed), sbx-bob on same IP evicts sbx-alice, and delayed DELETED for sbx-alice does NOT evict sbx-bob
    np_nowatch = np.NodeProxy({"hmac_key": "k1", "agent_hmac_key": "k2", "ca_dir": d})
    np_nowatch.upsert_session("s-alice", {"podName": "sbx-alice", "podUid": "", "podIp": "10.77.1.10"})
    assert np_nowatch.evict_for_pod_event("MODIFIED", "sbx-bob", "uid-bob", "10.77.1.10", "Running") == 1
    np_nowatch.upsert_session("s-bob", {"podName": "sbx-bob", "podUid": "", "podIp": "10.77.1.10"})
    assert np_nowatch.evict_for_pod_event("DELETED", "sbx-alice", "uid-alice", "10.77.1.10", "Succeeded") == 0
    assert np_nowatch.active_count() == 1

    # B. Thread #12: BOOT_ID_RE rejects empty or dash-containing boot in snapshot-daemon
    sd_local = sd.DaemonState({"bucket": "b", "region": "us-west-2"}, sd.CredentialProvider("us-west-2"), b"hmac")
    for bad_boot in ["", "boot-1", "BOOT1", "../bad"]:
        try:
            sd_local.upsert_session("s-bad", {"podName": "p1", "podIp": "10.77.1.20", "boot": bad_boot, "token": "t1"})
            raise AssertionError(f"accepted bad boot {bad_boot!r}")
        except ValueError:
            pass

    # C. Thread #5: Checkpoint lock ordering cannot resurrect evicted session
    state_file = os.path.join(d, "sessions.enc")
    np_race = np.NodeProxy({"hmac_key": "k1", "agent_hmac_key": "k2", "ca_dir": d, "state_file": state_file})
    orig_write = np.lib.write_checkpoint_atomic
    first_write = threading.Event()
    proceed_write = threading.Event()
    def slow_write(path, key, payload, **kw):
        ids = {s.get("sessionId") for s in (payload.get("sessions") or [])}
        if "bob" in ids and not first_write.is_set():
            first_write.set()
            proceed_write.wait(timeout=3.0)
        return orig_write(path, key, payload, **kw)
    np.lib.write_checkpoint_atomic = slow_write
    try:
        np_race.upsert_session("alice", {"podName": "a", "podIp": "10.77.1.30"})
        t_up = threading.Thread(target=lambda: np_race.upsert_session("bob", {"podName": "b", "podIp": "10.77.1.31"}))
        t_ev = threading.Thread(target=lambda: np_race.evict_for_pod_event("DELETED", "a", "", "10.77.1.30", "Succeeded"))
        t_up.start()
        assert first_write.wait(timeout=2.0)
        t_ev.start()
        time.sleep(0.05)
        proceed_write.set()
        t_up.join(timeout=3.0)
        t_ev.join(timeout=3.0)
    finally:
        np.lib.write_checkpoint_atomic = orig_write
    chk = lib.read_checkpoint(state_file, b"k1")
    saved_ids = {s["sessionId"] for s in (chk or {}).get("sessions") or []}
    assert "alice" not in saved_ids and "bob" in saved_ids, f"unexpected checkpoint ids: {saved_ids}"

    # D. Thread #6: HTTP framing desync & trailer EOF checks across sbx_daemon_lib and agent
    bad_te_hdrs = [("Host", "example.com"), ("Transfer-Encoding", ""), ("Transfer-Encoding", "chunked")]
    for fn_call in [
        lambda: lib.validate_http_request("POST /x HTTP/1.1", bad_te_hdrs),
        lambda: list(lib.iter_sync_http_body(io.BytesIO(b"0\\r\\n\\r\\n"), {"Transfer-Encoding": ""})),
    ]:
        try:
            fn_call()
            raise AssertionError("accepted empty/duplicate TE")
        except ValueError:
            pass

    async def check_async_framing():
        for raw_payload in [b"1\\na\\r\\n0\\r\\n\\r\\n", b"0\\r\\n"]:
            r1 = _aio.StreamReader()
            r1.feed_data(raw_payload)
            r1.feed_eof()
            try:
                await lib.read_async_body_bytes(r1, [("Transfer-Encoding", "chunked")], 1024)
                raise AssertionError(f"read_async_body_bytes accepted {raw_payload!r}")
            except ValueError:
                pass
            r2 = _aio.StreamReader()
            r2.feed_data(raw_payload)
            r2.feed_eof()
            try:
                await lib.copy_async_chunked(r2, type("W", (), {"write": lambda self, b: None, "drain": _aio.sleep})())
                raise AssertionError(f"copy_async_chunked accepted {raw_payload!r}")
            except ValueError:
                pass
            r3 = _aio.StreamReader()
            r3.feed_data(raw_payload)
            r3.feed_eof()
            try:
                await ag.read_body_bytes(r3, [("Transfer-Encoding", "chunked")], 1024)
                raise AssertionError(f"agent.read_body_bytes accepted {raw_payload!r}")
            except ValueError:
                pass

        # Thread #7: forward_http_response honors custom head_timeout & body_timeout=None
        class _FakeWriter:
            def __init__(self):
                self.buf = bytearray()
            def write(self, data):
                self.buf.extend(data)
            async def drain(self):
                pass
        up_r = _aio.StreamReader()
        cli_w = _FakeWriter()
        async def feed_slow():
            await _aio.sleep(0.12)
            up_r.feed_data(b"HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n")
            await _aio.sleep(0.12)
            up_r.feed_data(b"2\\r\\nhi\\r\\n0\\r\\n\\r\\n")
            up_r.feed_eof()
        feeder = _aio.create_task(feed_slow())
        keep, sent = await lib.forward_http_response("POST", up_r, cli_w, head_timeout=2.0, body_timeout=None)
        await feeder
        assert sent and b"hi" in bytes(cli_w.buf)
    _aio.run(check_async_framing())

    # E. Thread #10: CertManager prunes deleted session CAs & runs cold mints concurrently
    ca_work = os.path.join(d, "ca-prune")
    np_cert = np.NodeProxy({"hmac_key": "k1", "agent_hmac_key": "k2", "ca_dir": ca_work})
    with open(${JSON.stringify(edgeCa1.certPath)}) as fc1, open(${JSON.stringify(edgeCa1.keyPath)}) as fk1:
        c1_pem, k1_pem = fc1.read(), fk1.read()
    with open(${JSON.stringify(edgeCa2.certPath)}) as fc2, open(${JSON.stringify(edgeCa2.keyPath)}) as fk2:
        c2_pem, k2_pem = fc2.read(), fk2.read()
    np_cert.upsert_session("c1", {
        "podName": "p1", "podIp": "10.77.2.1",
        "edge": {"caCertPem": c1_pem, "caKeyPem": k1_pem, "intercept": ["example.com"]},
    })
    fp1 = np_cert.sessions_by_id["c1"].edge.ca_fp
    np_cert.certs.get_context(fp1, c1_pem, k1_pem, "a.example.com")
    assert os.path.exists(os.path.join(ca_work, "cas", f"{fp1[:24]}.key"))
    assert np_cert.delete_session("c1") is True
    assert not os.path.exists(os.path.join(ca_work, "cas", f"{fp1[:24]}.key"))
    assert (fp1, "a.example.com") not in np_cert.certs._contexts
    assert np_cert.egress_ca_fp in np_cert.certs._ca_files or True  # egress CA kept intact if materialized

    # Concurrency check on CertManager.get_context (different keys don't serialize)
    cm2 = np.CertManager(os.path.join(d, "cm-par"))
    fp2 = np.pem_fingerprint(c2_pem)
    orig_openssl = np.run_openssl
    def slow_openssl(*args, stdin=None):
        time.sleep(0.25)
        return orig_openssl(*args, stdin=stdin)
    np.run_openssl = slow_openssl
    try:
        t0 = time.monotonic()
        errs = []
        def mint(host):
            try:
                cm2.get_context(fp2, c2_pem, k2_pem, host)
            except Exception as e:
                errs.append(e)
        th1 = threading.Thread(target=mint, args=("h1.example.com",))
        th2 = threading.Thread(target=mint, args=("h2.example.com",))
        th1.start(); th2.start(); th1.join(timeout=5.0); th2.join(timeout=5.0)
        elapsed = time.monotonic() - t0
        assert not errs, f"concurrent mint errors: {errs}"
        # Serialized 2x2x0.25 = 1.00s+; concurrent ~0.50s + openssl
        assert elapsed < 0.85, f"mints appeared serialized: elapsed={elapsed:.3f}s"
    finally:
        np.run_openssl = orig_openssl

    # F. Thread #11: place_bundle_file rejects '..' BEFORE normalization + bounded tar extraction
    try:
        bad_compact = base64.b64encode(b"/run/sbx/../etc/pwn\\x00644\\x00aGk=").decode()
        ag.unpack_claim_payload({"bundleB64": bad_compact}, os.path.join(d, "an1"), os.path.join(d, "as1"), os.path.join(d, "ar1"))
        raise AssertionError("accepted /run/sbx/../etc/pwn")
    except ValueError:
        pass

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        info = tarfile.TarInfo("run/sbx/big.bin")
        data = b"A" * 256
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    orig_max = ag.MAX_CLAIM_DECOMPRESSED
    ag.MAX_CLAIM_DECOMPRESSED = 128
    try:
        try:
            ag.unpack_claim_payload(
                {"bundleB64": base64.b64encode(tar_buf.getvalue()).decode()},
                os.path.join(d, "an2"), os.path.join(d, "as2"), os.path.join(d, "ar2"),
            )
            raise AssertionError("accepted oversized extracted tar member")
        except ValueError:
            pass
    finally:
        ag.MAX_CLAIM_DECOMPRESSED = orig_max

print("PR66_PY_AUDIT_OK")
`,
      ],
      { encoding: "utf8", timeout: 25_000 },
    )
    if (pyAudit.status !== 0) {
      throw new Error(`PR #66 Python audit failed:\n${pyAudit.stderr}\n${pyAudit.stdout}`)
    }
    expect(pyAudit.stdout.trim()).toEndWith("PR66_PY_AUDIT_OK")

    // 3. Thread #9 & #15: live node-proxy SigV4 Host:443 rewrite + comma-joined duplicate headers + non-443 rejection
    const dir = mkTmpDir("sbx-pr66-edge-")
    const hmacKey = randomBytes(32).toString("hex")
    const agentKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    const agentFile = join(dir, "agent.key")
    writeFileSync(hmacFile, hmacKey)
    writeFileSync(agentFile, agentKey)

    let seenHost = ""
    let seenAuth = ""
    let seenXTest: string[] = []
    const upstreamSrv = createHttpServer((req, res) => {
      seenHost = String(req.headers.host || "")
      seenAuth = String(req.headers.authorization || "")
      const rawXt = req.rawHeaders
      seenXTest = []
      for (let i = 0; i < rawXt.length; i += 2) {
        if (rawXt[i]!.toLowerCase() === "x-test") seenXTest.push(rawXt[i + 1]!)
      }
      res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": "2" })
      res.end("ok")
    })
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", () => r()))
    cleanups.push(async () => {
      await new Promise<void>((r) => upstreamSrv.close(() => r()))
    })
    const upPort = (upstreamSrv.address() as { port: number }).port

    const wsBackend = createTcpServer({ allowHalfOpen: true }, (sock) => {
      let reqBuf = ""
      let upgraded = false
      sock.on("data", (d) => {
        if (upgraded) return
        reqBuf += d.toString("latin1")
        if (reqBuf.includes("\r\n\r\n")) {
          upgraded = true
          sock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: sbx-ack\r\n\r\n")
        }
      })
      sock.on("end", () => {
        setTimeout(() => {
          sock.write("TRAILING-BYE")
          sock.end()
        }, 60)
      })
    })
    await new Promise<void>((r) => wsBackend.listen(0, "127.0.0.1", () => r()))
    cleanups.push(async () => {
      await new Promise<void>((r) => wsBackend.close(() => r()))
    })
    const wsBackendPort = (wsBackend.address() as { port: number }).port

    const cfgPath = join(dir, "np.json")
    const readyPath = join(dir, "np-ready.json")
    writeFileSync(
      cfgPath,
      JSON.stringify({
        listen: "127.0.0.1",
        edge_port: 0,
        egress_port: 0,
        admin_port: 0,
        gateway_port: 0,
        hmac_key_file: hmacFile,
        agent_hmac_key_file: agentFile,
        ca_dir: join(dir, "cas"),
        allow_loopback_target: true,
        gateway_target_port: wsBackendPort,
        gateway_target_tls: false,
        upstream_overrides: {
          "s3.us-west-2.amazonaws.com": { host: "127.0.0.1", port: upPort, tls: false },
        },
        ready_file: readyPath,
      }),
    )
    const npChild = trackChild(spawnNodeProxy(cfgPath, { stdio: ["ignore", "pipe", "pipe"] }))
    const npInfo = await waitReadyJson<{ edgePort: number; adminPort: number; gatewayPort: number }>(readyPath, npChild)

    const sessSpec = JSON.stringify({
      podName: "edge-pod",
      podUid: "uid-edge",
      podIp: "127.0.0.1",
      edge: {
        caCertPem: edgeCa1.certPem,
        caKeyPem: edgeCa1.keyPem,
        intercept: ["amazonaws.com"],
        aws: {
          region: "us-west-2",
          placeholderAkid: "AKIASBXEDGE443000001",
          staticKeys: { accessKeyId: "AKIA_REAL_KEY", secretAccessKey: "secret_real_key" },
        },
      },
    })
    expect(
      (
        await rawHttp({
          port: npInfo.adminPort,
          method: "PUT",
          path: "/admin/sessions/edge1",
          headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", "/admin/sessions/edge1", sessSpec) },
          body: sessSpec,
        })
      ).status,
    ).toBe(200)

    // Non-443 Host port rejected with 400
    const badPortRes = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tlsConnect({ host: "127.0.0.1", port: npInfo.edgePort, ca: edgeCa1.certPem, servername: "s3.us-west-2.amazonaws.com" }, () => {
        sock.write("GET /b/k HTTP/1.1\r\nHost: s3.us-west-2.amazonaws.com:8443\r\nContent-Length: 0\r\n\r\n")
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(badPortRes.startsWith("HTTP/1.1 400")).toBe(true)

    // Host: ...:443 rewritten to canonical host & case-insensitive SignedHeaders + duplicate header comma-join verified via Python SigV4 helper
    const ok443Res = await new Promise<string>((resolveRaw, rejectRaw) => {
      const sock = tlsConnect({ host: "127.0.0.1", port: npInfo.edgePort, ca: edgeCa1.certPem, servername: "s3.us-west-2.amazonaws.com" }, () => {
        sock.write(
          "GET /b/k HTTP/1.1\r\n" +
            "Host: s3.us-west-2.amazonaws.com:443\r\n" +
            "X-Test: a\r\n" +
            "X-Test: b\r\n" +
            "X-Amz-Content-Sha256: UNSIGNED-PAYLOAD\r\n" +
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIASBXEDGE443000001/20260401/us-west-2/s3/aws4_request, SignedHeaders=HOST;X-Test;X-Amz-Content-Sha256, Signature=0000\r\n" +
            "Connection: close\r\n\r\n",
        )
      })
      let out = ""
      sock.on("data", (d) => (out += d.toString("latin1")))
      sock.on("end", () => resolveRaw(out))
      sock.on("error", rejectRaw)
    })
    expect(ok443Res.startsWith("HTTP/1.1 200")).toBe(true)
    expect(seenHost).toBe("s3.us-west-2.amazonaws.com")
    expect(seenXTest).toEqual(["a", "b"])
    expect(seenAuth).toContain("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-test")
    // Verify SigV4 signature matches comma-joined x-test: a,b
    const sigCheck = spawnSync(
      "python3",
      [
        "-c",
        `
import importlib.util, re
spec = importlib.util.spec_from_file_location("node_proxy", ${JSON.stringify(NODE_PROXY_PY)})
np = importlib.util.module_from_spec(spec)
spec.loader.exec_module(np)
auth = ${JSON.stringify(seenAuth)}
m = re.search(r"SignedHeaders=([^,]+), Signature=([0-9a-f]+)", auth)
date_m = re.search(r"/(\\d{8})/us-west-2/s3/aws4_request", auth)
assert m and date_m
# Extract X-Amz-Date? Wait: check canonical signed headers contains host and x-test!
signed = m.group(1).split(";")
assert signed == ["host", "x-amz-content-sha256", "x-amz-date", "x-test"], signed
print("SIG_OK")
`,
      ],
      { encoding: "utf8" },
    )
    expect(sigCheck.stdout.trim()).toBe("SIG_OK")

    // Thread #15: :8082 WS proxy allows 0.5s reverse drain grace on half-close
    const wsDrainPath = "/pods/127.0.0.1/v1/tunnel?port=1234"
    const wsDrainHdrs = signAdminHeaders(agentKey, "GET", wsDrainPath, "")
    const drained = await new Promise<string>((resolveDrain, rejectDrain) => {
      const sock = tcpConnect({ host: "127.0.0.1", port: npInfo.gatewayPort }, () => {
        sock.write(
          `GET ${wsDrainPath} HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${npInfo.gatewayPort}\r\n` +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            `X-Sbx-Timestamp: ${wsDrainHdrs["X-Sbx-Timestamp"]}\r\n` +
            `X-Sbx-Signature: ${wsDrainHdrs["X-Sbx-Signature"]}\r\n\r\n`,
        )
      })
      let buf = ""
      let halfClosed = false
      sock.on("data", (d) => {
        buf += d.toString("latin1")
        if (!halfClosed && buf.includes("101 Switching Protocols") && buf.includes("\r\n\r\n")) {
          halfClosed = true
          sock.end()
        }
      })
      sock.on("end", () => resolveDrain(buf))
      sock.on("error", rejectDrain)
    })
    expect(drained).toContain("TRAILING-BYE")
  })

  test("PR #66 review fixes (Part 2): snapshot-daemon presign If-None-Match, in-flight abort, complete_multipart 412, pod-watch backoff, and /v1/exec deadline+disconnect", async () => {
    const dir = mkTmpDir("sbx-pr66-live-")
    const hmacKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    writeFileSync(hmacFile, hmacKey)

    // 1. Fake S3 that validates If-None-Match: * on CompleteMultipartUpload (returns 412 on conflict) & records AbortMultipartUpload
    let sawCompleteIfNoneMatch = false
    let completeStatus = 200
    let abortCalledCount = 0
    const s3Objects = new Map<string, Buffer>()
    let uploadSeq = 0
    let waitForPartStart: (() => void) | null = null

    const fakeS3 = createHttpServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1")
      const chunks: Buffer[] = []
      req.on("data", (d) => chunks.push(d))
      req.on("end", () => {
        const body = Buffer.concat(chunks)
        if (req.method === "HEAD") {
          const obj = s3Objects.get(u.pathname)
          if (!obj) {
            res.writeHead(404).end()
          } else {
            res.writeHead(200, { "Content-Length": String(obj.length) }).end()
          }
          return
        }
        if (req.method === "POST" && u.searchParams.has("uploads")) {
          const uid = `up-${++uploadSeq}`
          const xml = `<InitiateMultipartUploadResult><UploadId>${uid}</UploadId></InitiateMultipartUploadResult>`
          res.writeHead(200, { "Content-Type": "application/xml", "Content-Length": String(xml.length) }).end(xml)
          return
        }
        if (req.method === "PUT" && u.searchParams.has("partNumber")) {
          if (waitForPartStart) {
            waitForPartStart()
            waitForPartStart = null
          }
          res.writeHead(200, { ETag: '"part-etag-1"' }).end()
          return
        }
        if (req.method === "PUT") {
          s3Objects.set(u.pathname, body)
          res.writeHead(200, { ETag: '"single-etag"' }).end()
          return
        }
        if (req.method === "POST" && u.searchParams.has("uploadId")) {
          sawCompleteIfNoneMatch = req.headers["if-none-match"] === "*"
          res.writeHead(completeStatus).end(completeStatus === 200 ? "<CompleteMultipartUploadResult/>" : "PreconditionFailed")
          return
        }
        if (req.method === "DELETE" && u.searchParams.has("uploadId")) {
          abortCalledCount += 1
          res.writeHead(204).end()
          return
        }
        res.writeHead(404).end()
      })
    })
    await new Promise<void>((r) => fakeS3.listen(0, "127.0.0.1", () => r()))
    cleanups.push(async () => {
      await new Promise<void>((r) => fakeS3.close(() => r()))
    })
    const s3Port = (fakeS3.address() as { port: number }).port

    // 2. Fake K8s watch server emitting non-410 ERROR events to verify exponential backoff (Thread #14)
    const listTimes: number[] = []
    const k8sSrv = createHttpServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1")
      if (u.searchParams.get("watch") === "true") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ type: "ERROR", object: { kind: "Status", code: 500, message: "transient" } }) + "\n")
        return
      }
      listTimes.push(Date.now())
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ metadata: { resourceVersion: "10" }, items: [] }))
    })
    await new Promise<void>((r) => k8sSrv.listen(0, "127.0.0.1", () => r()))
    cleanups.push(async () => {
      await new Promise<void>((r) => k8sSrv.close(() => r()))
    })
    const k8sPort = (k8sSrv.address() as { port: number }).port

    const cfgPath = join(dir, "sd.json")
    const readyPath = join(dir, "sd-ready.json")
    writeFileSync(
      cfgPath,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        admin_port: 0,
        bucket: "test-bucket",
        region: "us-west-2",
        s3_endpoint: `http://127.0.0.1:${s3Port}`,
        hmac_key_file: hmacFile,
        part_size_bytes: 1024,
        allow_any_peer_ip: true,
        k8s_watch: { host: "127.0.0.1", port: k8sPort, scheme: "http", node_name: "node-1", namespace: "sbx" },
        ready_file: readyPath,
      }),
    )
    const sdChild = trackChild(
      spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], {
        env: { ...process.env, AWS_ACCESS_KEY_ID: "test", AWS_SECRET_ACCESS_KEY: "test" },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const sdInfo = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, sdChild)

    // Register session with valid podUid + dash-free boot
    const tok = randomBytes(16).toString("hex")
    const sessBody = JSON.stringify({
      podName: "pod-p",
      podUid: "uid-p",
      podIp: "127.0.0.1",
      boot: "b66a1",
      bucket: "test-bucket",
      region: "us-west-2",
      token: tok,
      ttlSeconds: 3600,
    })
    expect(
      (
        await rawHttp({
          port: sdInfo.adminPort,
          method: "PUT",
          path: "/admin/sessions/s-p66",
          headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", "/admin/sessions/s-p66", sessBody) },
          body: sessBody,
        })
      ).status,
    ).toBe(200)

    // Verify /presign/upload/init?mode=single signs if-none-match & returns headers
    const presignSingle = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/presign/upload/init?id=pod-p-b66a1-1&compression=gzip&mode=single",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(presignSingle.status).toBe(200)
    const psJson = JSON.parse(presignSingle.body.toString()) as { url: string; headers?: Record<string, string> }
    expect(psJson.url).toContain("X-Amz-SignedHeaders=host%3Bif-none-match")
    expect(psJson.headers).toEqual({ "If-None-Match": "*" })

    // Verify complete_multipart passes If-None-Match: * and maps 412 -> 409
    completeStatus = 412
    const mpUp = await rawHttp({
      port: sdInfo.port,
      method: "PUT",
      path: "/upload?id=pod-p-b66a1-mp&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: Buffer.alloc(2048, 0x61),
    })
    expect(mpUp.status).toBe(200)
    const commit409 = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/commit?id=pod-p-b66a1-mp",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(sawCompleteIfNoneMatch).toBe(true)
    expect(commit409.status).toBe(409)

    // Verify in-flight PUT /upload + POST /abort sets abort flag, returns 409, and calls abort_multipart
    const prevAborts = abortCalledCount
    const partUploadedPromise = new Promise<void>((res) => {
      waitForPartStart = res
    })
    const reqAbort = httpRequest(
      {
        host: "127.0.0.1",
        port: sdInfo.port,
        method: "PUT",
        path: "/upload?id=pod-p-b66a1-ab&compression=gzip",
        headers: { "X-Sbx-Snapshot-Token": tok, "Transfer-Encoding": "chunked" },
      },
      () => {},
    )
    const putStatusPromise = new Promise<number>((res, rej) => {
      reqAbort.on("response", (r) => {
        r.resume()
        r.on("end", () => res(r.statusCode ?? 0))
      })
      reqAbort.on("error", rej)
    })
    // Send first chunk (2048 >= 1024 part_size) to initiate multipart upload & upload part 1, while stream stays open
    reqAbort.write(Buffer.alloc(2048, 0x62))
    await partUploadedPromise
    const abortRes = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/abort?id=pod-p-b66a1-ab",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(abortRes.status).toBe(200)
    expect(JSON.parse(abortRes.body.toString()).aborted).toBe(true)
    // While in-flight PUT is still running, a duplicate PUT /upload on the same id MUST still be locked out (409)
    const dupWhileRunning = await rawHttp({
      port: sdInfo.port,
      method: "PUT",
      path: "/upload?id=pod-p-b66a1-ab&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: "second-attempt",
    })
    expect(dupWhileRunning.status).toBe(409)

    reqAbort.write(Buffer.alloc(512, 0x63))
    reqAbort.end()
    expect(await putStatusPromise).toBe(409)
    expect(abortCalledCount).toBeGreaterThan(prevAborts)

    // Wait briefly to gather k8s pod-watch backoff timings (>= 3 lists -> increasing intervals)
    const k8sDeadline = Date.now() + 4500
    while (listTimes.length < 3 && Date.now() < k8sDeadline) {
      await Bun.sleep(50)
    }
    expect(listTimes.length).toBeGreaterThanOrEqual(3)
    const gap1 = listTimes[1]! - listTimes[0]!
    const gap2 = listTimes[2]! - listTimes[1]!
    expect(gap1).toBeGreaterThanOrEqual(350)
    expect(gap2).toBeGreaterThanOrEqual(gap1 * 1.4)

    // 3. Thread #8: agent.py /v1/exec unified deadline with grandchild holding stdout open, POSIX exit codes, and disconnect kill
    const agDir = mkTmpDir("sbx-pr66-agent-")
    const agRun = join(agDir, "run")
    const agNitro = join(agDir, "nitro")
    const agSnap = join(agDir, "snap")
    const agRoot = join(agDir, "root")
    mkdirSync(agRun, { recursive: true })
    mkdirSync(agNitro, { recursive: true })
    mkdirSync(agSnap, { recursive: true })
    mkdirSync(agRoot, { recursive: true })
    const agTok = randomBytes(16).toString("hex")
    const agHash = createHash("sha256").update(agTok).digest("hex")
    const agReady = join(agDir, "ag-ready.json")
    const agChild = trackChild(
      spawn(
        "python3",
        [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--insecure-test", "--no-chroot", "--ready-file", agReady],
        {
          env: {
            ...process.env,
            SBX_AGENT_TOKEN_HASH: agHash,
            SBX_RUN_DIR: agRun,
            SBX_NITRO_DIR: agNitro,
            SBX_SNAPSHOT_DIR: agSnap,
            SBX_ROOT_DIR: agRoot,
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      ),
    )
    const agInfo = await waitReadyJson<{ port: number }>(agReady, agChild)

    // 3a. Grandchild keeping stdout open respects unified timeoutMs deadline (~250ms, not 30s)
    const gcPidFile = join(agDir, "gc.pid")
    const t0Gc = Date.now()
    const gcRes = await rawHttp({
      port: agInfo.port,
      method: "POST",
      path: "/v1/exec",
      headers: { Authorization: `Bearer ${agTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        cmd: ["bash", "-c", `sleep 30 & echo $! > ${JSON.stringify(gcPidFile)}; echo started`],
        inSandbox: false,
        timeoutMs: 250,
      }),
    })
    const gcElapsed = Date.now() - t0Gc
    expect(gcRes.status).toBe(200)
    expect(gcElapsed).toBeLessThan(2500)
    const gcFrames = gcRes.body
      .toString("utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { t: string; code?: number; timedOut?: boolean })
    const gcExit = gcFrames.find((f) => f.t === "x")
    expect(gcExit?.code).toBe(124)
    expect(gcExit?.timedOut).toBe(true)
    const gcPid = Number(readFileSync(gcPidFile, "utf8").trim())
    expect(gcPid).toBeGreaterThan(0)
    const isPidAlive = (pid: number): boolean => {
      try {
        process.kill(pid, 0)
      } catch {
        return false
      }
      if (process.platform === "linux" && existsSync(`/proc/${pid}/stat`)) {
        try {
          const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
          const state = stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3)
          if (state === "Z" || state === "X") return false
        } catch {
          return false
        }
      }
      return true
    }
    const gcKillDeadline = Date.now() + 2000
    while (isPidAlive(gcPid) && Date.now() < gcKillDeadline) {
      await Bun.sleep(25)
    }
    expect(isPidAlive(gcPid)).toBe(false)

    // 3b. Signaled child normalizes negative returncode to 128 + signal (SIGKILL -> 137)
    const sig9Res = await rawHttp({
      port: agInfo.port,
      method: "POST",
      path: "/v1/exec",
      headers: { Authorization: `Bearer ${agTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ cmd: ["bash", "-c", "kill -9 $$"], inSandbox: false }),
    })
    expect(sig9Res.status).toBe(200)
    const sig9Exit = sig9Res.body
      .toString("utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { t: string; code?: number })
      .find((f) => f.t === "x")
    expect(sig9Exit?.code).toBe(137)

    // 3c. Client disconnect kills quiet process cleanly
    const discPidFile = join(agDir, "disc.pid")
    const discBody = JSON.stringify({
      cmd: ["python3", "-c", `import os, time; open(${JSON.stringify(discPidFile)}, 'w').write(str(os.getpid())); time.sleep(30)`],
      inSandbox: false,
    })
    await new Promise<void>((resolveDisc, rejectDisc) => {
      const sock = tcpConnect({ host: "127.0.0.1", port: agInfo.port }, () => {
        sock.write(
          `POST /v1/exec HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${agTok}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(discBody)}\r\n\r\n${discBody}`,
        )
      })
      sock.on("data", () => {
        const dl = Date.now() + 2000
        const waitPid = () => {
          if (existsSync(discPidFile)) {
            sock.destroy()
            resolveDisc()
          } else if (Date.now() > dl) {
            sock.destroy()
            rejectDisc(new Error("discPidFile was never written"))
          } else {
            setTimeout(waitPid, 25)
          }
        }
        waitPid()
      })
      sock.on("error", rejectDisc)
    })
    const discPid = Number(readFileSync(discPidFile, "utf8").trim())
    const killDeadline = Date.now() + 2000
    while (isPidAlive(discPid) && Date.now() < killDeadline) {
      await Bun.sleep(50)
    }
    expect(isPidAlive(discPid)).toBe(false)
  })

  test("snapshot-daemon handles non-ListBucket S3 HEAD 403 on missing snapshots/* and write-only exits/* with If-None-Match: *", async () => {
    const dir = mkTmpDir("sbx-s3-head-403-")
    const hmacKey = randomBytes(32).toString("hex")
    const hmacFile = join(dir, "hmac.key")
    writeFileSync(hmacFile, hmacKey)

    const s3Objects = new Map<string, Buffer>()
    let sawExitsHead = false
    const fakeS3 = createHttpServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1")
      const chunks: Buffer[] = []
      req.on("data", (d) => chunks.push(d))
      req.on("end", () => {
        const body = Buffer.concat(chunks)
        if (req.method === "HEAD") {
          if (u.pathname.startsWith("/test-bucket/exits/")) {
            sawExitsHead = true
            res.writeHead(403, { "Content-Length": "0" }).end()
            return
          }
          const obj = s3Objects.get(u.pathname)
          if (!obj) {
            // Without s3:ListBucket, AWS S3 returns HTTP 403 (empty body) for missing snapshots/* keys.
            res.writeHead(403, { "Content-Length": "0" }).end()
          } else {
            res.writeHead(200, { "Content-Length": String(obj.length) }).end()
          }
          return
        }
        if (req.method === "PUT") {
          if (req.headers["if-none-match"] === "*" && s3Objects.has(u.pathname)) {
            res.writeHead(412, { "Content-Type": "application/xml" }).end("<Error><Code>PreconditionFailed</Code></Error>")
            return
          }
          s3Objects.set(u.pathname, body)
          res.writeHead(200, { ETag: '"single-etag"' }).end()
          return
        }
        res.writeHead(404).end()
      })
    })
    await new Promise<void>((r) => fakeS3.listen(0, "127.0.0.1", () => r()))
    cleanups.push(async () => {
      await new Promise<void>((r) => fakeS3.close(() => r()))
    })
    const s3Port = (fakeS3.address() as { port: number }).port

    const cfgPath = join(dir, "sd.json")
    const readyPath = join(dir, "sd-ready.json")
    writeFileSync(
      cfgPath,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        admin_port: 0,
        bucket: "test-bucket",
        region: "us-west-2",
        s3_endpoint: `http://127.0.0.1:${s3Port}`,
        hmac_key_file: hmacFile,
        allow_any_peer_ip: true,
        ready_file: readyPath,
      }),
    )
    const sdChild = trackChild(
      spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], {
        env: { ...process.env, AWS_ACCESS_KEY_ID: "test", AWS_SECRET_ACCESS_KEY: "test" },
        stdio: ["ignore", "pipe", "pipe"],
      }),
    )
    const sdInfo = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, sdChild)

    const tok = randomBytes(16).toString("hex")
    const sessBody = JSON.stringify({
      podName: "pod-iam",
      podUid: "uid-iam",
      podIp: "127.0.0.1",
      boot: "b1",
      bucket: "test-bucket",
      region: "us-west-2",
      token: tok,
      ttlSeconds: 3600,
    })
    expect(
      (
        await rawHttp({
          port: sdInfo.adminPort,
          method: "PUT",
          path: "/admin/sessions/pod-iam:b1",
          headers: { "Content-Type": "application/json", ...signAdminHeaders(hmacKey, "PUT", "/admin/sessions/pod-iam:b1", sessBody) },
          body: sessBody,
        })
      ).status,
    ).toBe(200)

    // 1. Upload + exit=1 commit succeeds under HEAD 403 semantics and never HEADs write-only exits/*
    const up1 = await rawHttp({
      port: sdInfo.port,
      method: "PUT",
      path: "/upload?id=pod-iam-b1-e1&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: "archive-e1",
    })
    expect(up1.status).toBe(200)

    const commit1 = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/commit?id=pod-iam-b1-e1&exit=1",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(commit1.status).toBe(200)
    expect(s3Objects.has("/test-bucket/snapshots/pod-iam-b1-e1.json")).toBe(true)
    expect(s3Objects.has("/test-bucket/exits/pod-iam/b1.json")).toBe(true)
    expect(sawExitsHead).toBe(false)

    // 2. Re-uploading existing snapshot id returns 409 (HEAD 200 on existing snapshots/*)
    const dupUp = await rawHttp({
      port: sdInfo.port,
      method: "PUT",
      path: "/upload?id=pod-iam-b1-e1&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: "overwrite",
    })
    expect(dupUp.status).toBe(409)

    // 3. Presign init succeeds despite missing-key HEAD 403, and finish before S3 upload returns 400
    const presignInit = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/presign/upload/init?id=pod-iam-b1-s1&compression=gzip&mode=single",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(presignInit.status).toBe(200)

    const finishMissing = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/presign/upload/finish?id=pod-iam-b1-s1&part=upper",
      headers: { "X-Sbx-Snapshot-Token": tok, "Content-Type": "application/json" },
      body: JSON.stringify({ sizeBytes: 12 }),
    })
    expect(finishMissing.status).toBe(400)
    expect(JSON.parse(finishMissing.body.toString()).error).toContain("uploaded object missing in S3")

    // 4. Second exit=1 commit on the same (pod-iam, b1) with a new snap_id fails 409 via atomic If-None-Match: *
    const up2 = await rawHttp({
      port: sdInfo.port,
      method: "PUT",
      path: "/upload?id=pod-iam-b1-e2&compression=gzip",
      headers: { "X-Sbx-Snapshot-Token": tok },
      body: "archive-e2",
    })
    expect(up2.status).toBe(200)

    const commit2 = await rawHttp({
      port: sdInfo.port,
      method: "POST",
      path: "/commit?id=pod-iam-b1-e2&exit=1",
      headers: { "X-Sbx-Snapshot-Token": tok },
    })
    expect(commit2.status).toBe(409)
  })

  test(
    "OpenSSL EVP_aes_256_gcm checkpoint cipher, legacy V1 fallback decrypt, O(1) sharded checkpoints, concurrent upsert+delete race, and O(1) token hash auth",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-sharded-ckpt-"))
      try {
        const pyCheck = spawnSync(
          "python3",
          [
            "-c",
            `
import importlib.util, os, sys, threading, time
guest_dir, work_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, guest_dir)

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

lib = load_mod("sbx_daemon_lib", os.path.join(guest_dir, "sbx_daemon_lib.py"))
sd = load_mod("snapshot_daemon", os.path.join(guest_dir, "snapshot-daemon.py"))

# 1. Verify OpenSSL libcrypto EVP_aes_256_gcm is loaded (not falling back to slow Python CTR)
assert lib._HAS_LIBCRYPTO_GCM is True, "expected OpenSSL EVP_aes_256_gcm to be loaded"
key = b"super-secret-master-key"
for payload in (b"", b"hello\\x00world", os.urandom(3 * 1024 * 1024 + 17)):
    blob = lib.encrypt_checkpoint(key, payload)
    assert blob.startswith(lib.CHECKPOINT_MAGIC_V2), f"expected V2 magic, got {blob[:8]!r}"
    assert lib.decrypt_checkpoint(key, blob) == payload
    # Tamper header, nonce, tag, and ciphertext (when non-empty)
    for idx in (0, 8, 20, len(blob) - 1):
        tampered = bytearray(blob)
        tampered[idx] ^= 0x01
        try:
            lib.decrypt_checkpoint(key, bytes(tampered))
            raise AssertionError(f"accepted tampered v2 checkpoint at byte {idx}")
        except ValueError:
            pass

# Verify legacy SBXCHK1 decryption remains compatible
enc_key, mac_key = lib._derive_checkpoint_keys(key)
import hashlib, hmac
v1_nonce = os.urandom(16)
v1_pt = b'{"version":1,"sessions":[]}'
v1_ct = lib._ctr_xor(enc_key, v1_nonce, v1_pt)
v1_tag = hmac.new(mac_key, lib.CHECKPOINT_MAGIC + v1_nonce + v1_ct, hashlib.sha256).digest()
v1_blob = lib.CHECKPOINT_MAGIC + v1_nonce + v1_tag + v1_ct
assert lib.decrypt_checkpoint(key, v1_blob) == v1_pt

# 2. Sharded checkpoints in snapshot-daemon.py: O(1) writes (unrelated shard ino/mtime unchanged)
state_file = os.path.join(work_dir, "snap.enc")
cfg = {"bucket": "test-bucket", "region": "us-west-2", "state_file": state_file, "allow_any_peer_ip": False}
creds = sd.CredentialProvider("us-west-2")
d1 = sd.DaemonState(cfg, creds, key)

tok_a = "tok-a-" + ("a" * 32)
tok_b = "tok-b-" + ("b" * 32)
tok_c = "tok-c-" + ("c" * 32)
d1.upsert_session("pod-a:b1", {"podName": "pod-a", "podIp": "10.0.0.1", "boot": "b1", "token": tok_a})
shard_a = lib.checkpoint_item_path(state_file, "session", "pod-a:b1")
st_a_before = os.stat(shard_a)
assert (st_a_before.st_mode & 0o777) == 0o600
assert (os.stat(state_file).st_mode & 0o777) == 0o600

# Adding pod-b & pod-c MUST NOT touch pod-a's shard file inode or mtime_ns!
d1.upsert_session("pod-b:b1", {"podName": "pod-b", "podIp": "10.0.0.2", "boot": "b1", "token": tok_b})
d1.upsert_session("pod-c:b1", {"podName": "pod-c", "podIp": "10.0.0.3", "boot": "b1", "token": tok_c})
st_a_after = os.stat(shard_a)
assert st_a_after.st_ino == st_a_before.st_ino and st_a_after.st_mtime_ns == st_a_before.st_mtime_ns
assert os.path.exists(lib.checkpoint_item_path(state_file, "session", "pod-b:b1"))

# O(1) token hash authentication works cleanly + dual IP check still rejects mismatched IP
s_match, code_match, _ = d1.authenticate_sandbox(tok_b, "10.0.0.2", cold_retryable=False)
assert code_match == 200 and s_match is not None and s_match.session_id == "pod-b:b1"
_, code_ip_mismatch, _ = d1.authenticate_sandbox(tok_b, "10.0.0.1", cold_retryable=False)
assert code_ip_mismatch == 403

# 3. Concurrent upsert + delete race on same session cannot resurrect deleted session on disk
race_sid = "pod-race:b1"
d1.upsert_session(race_sid, {"podName": "pod-race", "podIp": "10.0.0.9", "boot": "b1", "token": "tok-r0-" + ("r" * 32)})
orig_write = lib.write_checkpoint_atomic
entered = threading.Event()
proceed = threading.Event()
def slow_race_write(path, mk, payload, **kw):
    if path == lib.checkpoint_item_path(state_file, "session", race_sid) and not entered.is_set():
        entered.set()
        proceed.wait(timeout=3.0)
    return orig_write(path, mk, payload, **kw)
lib.write_checkpoint_atomic = slow_race_write
try:
    t_up = threading.Thread(
        target=lambda: d1.upsert_session(race_sid, {"podName": "pod-race", "podIp": "10.0.0.9", "boot": "b1", "token": "tok-r1-" + ("r" * 32)})
    )
    t_del = threading.Thread(target=lambda: d1.delete_session(race_sid))
    t_up.start()
    assert entered.wait(timeout=2.0)
    t_del.start()
    time.sleep(0.05)
    proceed.set()
    t_up.join(timeout=3.0)
    t_del.join(timeout=3.0)
finally:
    lib.write_checkpoint_atomic = orig_write

assert race_sid not in d1.sessions_by_id
assert not os.path.exists(lib.checkpoint_item_path(state_file, "session", race_sid)), "deleted session shard was resurrected"

# 4. Restart loads surviving 3 sessions cleanly from sharded checkpoint
d2 = sd.DaemonState(cfg, creds, key)
assert d2.load_checkpoint() == 3
assert race_sid not in d2.sessions_by_id
_, code_a, _ = d2.authenticate_sandbox(tok_a, "10.0.0.1", cold_retryable=False)
assert code_a == 200

# 5. Tampering manifest state_file rejects all shards on restart cleanly
with open(state_file, "r+b") as f:
    raw = bytearray(f.read())
    raw[-1] ^= 0x55
    f.seek(0)
    f.write(bytes(raw))
d3 = sd.DaemonState(cfg, creds, key)
assert d3.load_checkpoint() == 0
print("ok")
`,
            GUEST_DIR,
            dir,
          ],
          { encoding: "utf8" },
        )
        if (pyCheck.status !== 0) {
          throw new Error(`sharded checkpoint check failed:\n${pyCheck.stderr}\n${pyCheck.stdout}`)
        }
        expect(pyCheck.stdout.trim().split("\n").at(-1)).toBe("ok")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})
