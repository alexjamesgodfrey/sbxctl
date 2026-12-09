import { describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { createConnection } from "node:net"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { spawn, spawnSync } from "node:child_process"
import { Effect } from "effect"
import { makeEngine } from "../src/core/engine.ts"
import { encodeCompactPayload } from "../src/core/guest.ts"
import { STATE_DIR } from "../src/core/host.ts"
import type { CoreSettings, ImageSpec, SandboxPlugin } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
import { createAwsServices, generateEphemeralCa, x509SubjectHash } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder, imageHash } from "../src/providers/nitro/images.ts"
import { nitroWith, resolveNitroOptions, s3SnapshotId } from "../src/providers/nitro/index.ts"
import { defaultNitroTransport, type NitroTransport } from "../src/providers/nitro/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasOpenssl = spawnSync("openssl", ["version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const COMP = hasZstd ? "zstd" : "gzip"

function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-arch-"))
  try {
    for (const [rel, data] of Object.entries(files)) {
      const dst = join(dir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, data)
    }
    const entries = Object.keys(files).map((f) => f.split("/")[0]).filter((v, i, a) => a.indexOf(v) === i)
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

async function waitReadyFile(path: string, timeoutMs = 5000): Promise<number> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim()
      const port = Number(raw)
      if (Number.isInteger(port) && port > 0) return port
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready file ${path}`)
}

function signCache(secret: string, op: "GET" | "PUT" | "WARM", key: string, exp: number, origin = ""): string {
  const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
  return createHmac("sha256", secret).update(`${op}\n${key}\n${originHash}\n${exp}`).digest("hex")
}

async function runCmd(
  bin: string,
  args: string[],
  opts: { env?: Record<string, string>; stdin?: string | Buffer } = {},
): Promise<{ status: number; stdout: string; stderr: string }> {
  return await new Promise((resolveDone, reject) => {
    const child = spawn(bin, args, {
      env: opts.env ?? (process.env as Record<string, string>),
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

function makeRangeServer(
  blobs: Map<string, Buffer>,
  opts: {
    delayMs?: number
    onRequest?: (req: { path: string; range?: string }) => void
    holdChunk0UntilChunk1?: boolean
  } = {},
) {
  let requests = 0
  const rangeHeaders: string[] = []
  let releaseChunk0: (() => void) | null = null
  const chunk0Waiter = new Promise<void>((r) => {
    releaseChunk0 = r
  })
  let sawChunk0 = false
  let sawChunkAfter0 = false
  let sawChunk1WhileChunk0Held = false

  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1")
    const path = url.pathname
    const range = req.headers.range ? String(req.headers.range) : undefined
    requests += 1
    if (range) rangeHeaders.push(range)
    opts.onRequest?.({ path, range })

    const data = blobs.get(path)
    if (!data) {
      res.writeHead(404)
      res.end("not found")
      return
    }

    const respond = () => {
      if (range) {
        const m = /^bytes=(\d+)-(\d*)$/.exec(range)
        if (m) {
          const start = Number(m[1])
          const end = m[2] ? Math.min(Number(m[2]), data.length - 1) : data.length - 1
          const slice = data.subarray(start, end + 1)
          res.writeHead(206, {
            "Content-Range": `bytes ${start}-${end}/${data.length}`,
            "Content-Length": String(slice.length),
          })
          res.end(slice)
          return
        }
      }
      res.writeHead(200, { "Content-Length": String(data.length) })
      res.end(data)
    }

    if (opts.holdChunk0UntilChunk1 && range) {
      const m = /^bytes=(\d+)-(\d*)$/.exec(range)
      if (m) {
        const start = Number(m[1])
        if (start === 0) {
          sawChunk0 = true
          if (sawChunkAfter0) {
            sawChunk1WhileChunk0Held = true
            respond()
            return
          }
          const failsafe = setTimeout(() => releaseChunk0?.(), 2500)
          chunk0Waiter.then(() => {
            clearTimeout(failsafe)
            respond()
          })
          return
        }
        if (start > 0) {
          sawChunkAfter0 = true
          if (sawChunk0) {
            sawChunk1WhileChunk0Held = true
            releaseChunk0?.()
          }
        }
      }
    }

    if (opts.delayMs && opts.delayMs > 0) {
      setTimeout(respond, opts.delayMs)
    } else {
      respond()
    }
  })

  return {
    async start(): Promise<number> {
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      return (srv.address() as { port: number }).port
    },
    async close(): Promise<void> {
      await new Promise<void>((r) => srv.close(() => r()))
    },
    get requests() {
      return requests
    },
    get rangeHeaders() {
      return rangeHeaders
    },
    get sawChunk1WhileChunk0Held() {
      return sawChunk1WhileChunk0Held
    },
  }
}

describe("Track 4: blob-cache.py sendfile, singleflight pull-through, and SSRF protection", () => {
  test.skipIf(!hasPython)(
    "serves cached blobs via os.sendfile, deduplicates concurrent pull-through misses via singleflight, and supports ranged pull-through",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-bc-sf-"))
      const secret = "test-pull-through-secret"
      const blobSmall = randomBytes(48 * 1024)
      const blobLarge = randomBytes(40 * 1024)
      const origin = makeRangeServer(
        new Map([
          ["/small.tar.zst", blobSmall],
          ["/large.tar.zst", blobLarge],
        ]),
        { delayMs: 120 },
      )
      const originPort = await origin.start()
      const cacheCfg = join(dir, "cfg.json")
      const ready = join(dir, "ready")
      writeFileSync(
        cacheCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          cache_dir: join(dir, "cache"),
          max_bytes: 8 * 1024 * 1024,
          hmac_key: secret,
          ready_file: ready,
          allow_insecure_origin: true,
          allow_private_origin: true,
          range_threshold_bytes: 16 * 1024,
          range_chunk_bytes: 8 * 1024,
          range_workers: 4,
        }),
      )

      const proc = spawn("python3", [BLOB_CACHE_PY, cacheCfg], { stdio: ["ignore", "pipe", "pipe"] })
      let out = ""
      let err = ""
      proc.stdout.on("data", (d) => (out += String(d)))
      proc.stderr.on("data", (d) => (err += String(d)))

      try {
        const port = await waitReadyFile(ready)
        const base = `http://127.0.0.1:${port}`
        const exp = Math.floor(Date.now() / 1000) + 300

        // 1. PUT + GET + 206 Range via os.sendfile()
        const putKey = "snapshots/sf-hit.tar.zst"
        const putSig = signCache(secret, "PUT", putKey, exp)
        expect(
          (await fetch(`${base}/blobs/${putKey}?exp=${exp}&sig=${putSig}`, { method: "PUT", body: blobSmall })).status,
        ).toBe(200)
        const getSig = signCache(secret, "GET", putKey, exp)
        const fullResp = await fetch(`${base}/blobs/${putKey}?exp=${exp}&sig=${getSig}`)
        expect(fullResp.status).toBe(200)
        expect(Buffer.from(await fullResp.arrayBuffer()).equals(blobSmall)).toBe(true)

        const partResp = await fetch(`${base}/blobs/${putKey}?exp=${exp}&sig=${getSig}`, {
          headers: { Range: "bytes=1024-2047" },
        })
        expect(partResp.status).toBe(206)
        expect(Buffer.from(await partResp.arrayBuffer()).equals(blobSmall.subarray(1024, 2048))).toBe(true)
        expect(out).toContain("sendfile=1")

        // 2. Pull-through singleflight dedup: 2 concurrent misses for same key -> single origin fetch!
        const sfKey = "overlays/sf-dedup.tar.zst"
        const originUrl = `http://127.0.0.1:${originPort}/large.tar.zst`
        const getBaseSig = signCache(secret, "GET", sfKey, exp)
        const warmSig = signCache(secret, "WARM", sfKey, exp, originUrl)
        const ptUrl =
          `${base}/blobs/${sfKey}?exp=${exp}&sig=${getBaseSig}` +
          `&origin=${encodeURIComponent(originUrl)}&origin_exp=${exp}&origin_sig=${warmSig}`

        const reqsBefore = origin.requests
        const [rA, rB] = await Promise.all([fetch(ptUrl), fetch(ptUrl)])
        expect(rA.status).toBe(200)
        expect(rB.status).toBe(200)
        const [bufA, bufB] = await Promise.all([rA.arrayBuffer(), rB.arrayBuffer()])
        expect(Buffer.from(bufA).equals(blobLarge)).toBe(true)
        expect(Buffer.from(bufB).equals(blobLarge)).toBe(true)

        // 40 KiB with 8 KiB chunk = 5 range requests from ONE leader fetch (not 10 from 2 fetches!).
        const reqsAfterTwoMisses = origin.requests - reqsBefore
        expect(reqsAfterTwoMisses).toBe(5)

        // 3. Third request is an immediate cache hit with zero upstream fetches!
        const rC = await fetch(ptUrl)
        expect(rC.status).toBe(200)
        expect(Buffer.from(await rC.arrayBuffer()).equals(blobLarge)).toBe(true)
        expect(origin.requests - reqsBefore).toBe(reqsAfterTwoMisses)

        // 4. Direct GET-with-origin-hash signature (Mode 1) also works on cache hit.
        const mode1Sig = signCache(secret, "GET", sfKey, exp, originUrl)
        const rD = await fetch(`${base}/blobs/${sfKey}?exp=${exp}&sig=${mode1Sig}&origin=${encodeURIComponent(originUrl)}`)
        expect(rD.status).toBe(200)
        expect(Buffer.from(await rD.arrayBuffer()).equals(blobLarge)).toBe(true)

        expect(err).toBe("")
      } finally {
        proc.kill("SIGTERM")
        await new Promise((r) => proc.once("exit", r))
        await origin.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)("rejects non-HTTPS, IMDS/private/localhost SSRF origins and unsigned origins", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-bc-ssrf-"))
    const secret = "test-ssrf-secret"
    const cfg = join(dir, "cfg.json")
    const ready = join(dir, "ready")
    // Default strict SSRF settings (allow_insecure_origin=false, allow_private_origin=false)
    writeFileSync(
      cfg,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        cache_dir: join(dir, "cache"),
        max_bytes: 1024 * 1024,
        hmac_key: secret,
        ready_file: ready,
      }),
    )

    const proc = spawn("python3", [BLOB_CACHE_PY, cfg], { stdio: ["ignore", "pipe", "pipe"] })
    let err = ""
    proc.stderr.on("data", (d) => (err += String(d)))

    try {
      const port = await waitReadyFile(ready)
      const base = `http://127.0.0.1:${port}`
      const exp = Math.floor(Date.now() / 1000) + 300
      const key = "snapshots/ssrf-test.tar.zst"

      // Unsigned origin (only bare GET sig, no origin_sig) -> 403
      const bareGetSig = signCache(secret, "GET", key, exp)
      const unsignedResp = await fetch(
        `${base}/blobs/${key}?exp=${exp}&sig=${bareGetSig}&origin=${encodeURIComponent("https://s3.us-west-2.amazonaws.com/b/k")}`,
      )
      expect(unsignedResp.status).toBe(403)

      // Validly signed dangerous origins -> all rejected with 400!
      const badOrigins = [
        "http://s3.us-west-2.amazonaws.com/bucket/key",
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "https://127.0.0.1:8080/secret",
        "https://10.0.0.5/internal",
        "https://192.168.1.1/admin",
        "https://localhost/internal",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@s3.us-west-2.amazonaws.com/bucket/key",
      ]
      for (const bad of badOrigins) {
        const sig = signCache(secret, "GET", key, exp, bad)
        const resp = await fetch(`${base}/blobs/${key}?exp=${exp}&sig=${sig}&origin=${encodeURIComponent(bad)}`)
        expect(resp.status).toBe(400)
      }
      expect(err).toBe("")
    } finally {
      proc.kill("SIGTERM")
      await new Promise((r) => proc.once("exit", r))
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("Track 4: layer.py concurrent chunk-0 ranged restore and direct manifest mode", () => {
  test.skipIf(!hasPython)(
    "launches chunk 0 concurrently with chunks 1..N and restores direct-restore.json without any snapshot sidecar",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-layer-dir-"))
      const payload = randomBytes(64 * 1024)
      const baseArchive = makeArchive({ "upper/big.bin": payload })
      const overlayArchive = makeArchive({ "tool.txt": "hello-async-overlay" })
      expect(baseArchive.length).toBeGreaterThan(24 * 1024)

      const srv = makeRangeServer(
        new Map([
          ["/base.tar", baseArchive],
          ["/overlay.tar", overlayArchive],
        ]),
        { holdChunk0UntilChunk1: true },
      )
      const port = await srv.start()

      try {
        // 1. Direct URL restore proves chunk 0 and chunk 1 execute concurrently!
        const target1 = join(dir, "direct-url-out")
        const r1 = await runCmd("python3", [
          LAYER_PY,
          "restore-url",
          "--url",
          `http://127.0.0.1:${port}/base.tar`,
          "--compression",
          COMP,
          "--target-dir",
          target1,
          "--size-bytes",
          String(baseArchive.length),
          "--range-threshold-bytes",
          "4096",
          "--range-chunk-bytes",
          "8192",
          "--range-workers",
          "8",
        ])
        expect(r1.status).toBe(0)
        expect(r1.stderr).toContain("mode=direct_range")
        expect(srv.sawChunk1WhileChunk0Held).toBe(true)
        expect(readFileSync(join(target1, "upper", "big.bin")).equals(payload)).toBe(true)

        // 2. Direct manifest restore (sync + async phases, zero snapshot sidecar!)
        const disk = join(dir, "disk")
        const root = join(dir, "root")
        mkdirSync(disk, { recursive: true })
        mkdirSync(root, { recursive: true })
        const manifestPath = join(dir, "direct-restore.json")
        writeFileSync(
          manifestPath,
          JSON.stringify({
            base: {
              s3Url: `http://127.0.0.1:${port}/base.tar`,
              compression: COMP,
              sizeBytes: baseArchive.length,
            },
            layers: [
              {
                name: "tools-overlay",
                phase: "async",
                targetDir: "/opt/tools",
                s3Url: `http://127.0.0.1:${port}/overlay.tar`,
                compression: COMP,
                sizeBytes: overlayArchive.length,
              },
            ],
          }),
        )

        const rSync = await runCmd("python3", [
          LAYER_PY,
          "restore-direct",
          "--disk",
          disk,
          "--root",
          root,
          "--direct-json",
          manifestPath,
          "--phase",
          "sync",
          "--range-threshold-bytes",
          "4096",
          "--range-chunk-bytes",
          "8192",
        ])
        expect(rSync.status).toBe(0)
        expect(readFileSync(join(disk, "base", "upper", "big.bin")).equals(payload)).toBe(true)
        expect(existsSync(join(root, "opt", "tools", "tool.txt"))).toBe(false)

        const rAsync = await runCmd("python3", [
          LAYER_PY,
          "restore-direct",
          "--disk",
          disk,
          "--root",
          root,
          "--direct-json",
          manifestPath,
          "--phase",
          "async",
        ])
        expect(rAsync.status).toBe(0)
        expect(readFileSync(join(root, "opt", "tools", "tool.txt"), "utf8")).toBe("hello-async-overlay")

        // 3. Path traversal in targetDir is rejected cleanly.
        const badManifest = join(dir, "bad-traversal.json")
        writeFileSync(
          badManifest,
          JSON.stringify({
            layers: [
              {
                name: "escape",
                phase: "async",
                targetDir: "/../../etc/evil",
                s3Url: `http://127.0.0.1:${port}/overlay.tar`,
                compression: COMP,
                sizeBytes: overlayArchive.length,
              },
            ],
          }),
        )
        const rEsc = await runCmd("python3", [
          LAYER_PY,
          "restore-direct",
          "--disk",
          disk,
          "--root",
          root,
          "--direct-json",
          badManifest,
          "--phase",
          "async",
        ])
        expect(rEsc.status).not.toBe(0)
      } finally {
        await srv.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Track 4: launch.sh single-python --claim, fast --sync-ca, direct S3 fallback, pull-through, & async overlays", () => {
  test.skipIf(!hasPython)(
    "--claim unpacks bundleB64 (compact & tar.gz), touches boot go-* flag, writes egressCaHash, and rejects double claim",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-claim-t4-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      mkdirSync(runDir, { recursive: true })
      mkdirSync(nitroDir, { recursive: true })
      mkdirSync(snapDir, { recursive: true })

      try {
        // Prepare FIFO and disk-ready marker as --standby does
        expect(spawnSync("mkfifo", [join(runDir, "sbx-claim-fifo")]).status).toBe(0)
        writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

        const compactPayloadB64 = encodeCompactPayload(
          new Map([
            ["/run/sbx/boot.sh", { content: "#!/bin/sh\necho booted\n", mode: "755" }],
            ["/run/sbx/env.sh", { content: "export FOO=bar\n", mode: "600" }],
            ["/etc/sbx-note", { content: "from-bundle\n", mode: "644" }],
          ]),
        )
        const claimJson = JSON.stringify({
          diskMode: "ephemeral",
          diskGib: 40,
          token: "secret-tok",
          egressCaCrt: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
          egressCaHash: "deadbeef",
          env: { MY_VAR: "hello world" },
          command: ["sh", "-c", "until [ -e /run/sbx/go-b00t99 ]; do sleep 0.01; done; exec /run/sbx/boot.sh"],
          bundleB64: compactPayloadB64,
        })

        const reader = spawn("cat", [join(runDir, "sbx-claim-fifo")], { stdio: ["ignore", "pipe", "pipe"] })
        const env = {
          ...(process.env as Record<string, string>),
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: nitroDir,
          SBX_SNAPSHOT_DIR: snapDir,
        }
        const [claimRes, fifoOut] = await Promise.all([
          runCmd("bash", [LAUNCH_SH, "--claim"], { env, stdin: claimJson }),
          new Response(reader.stdout).text(),
        ])

        expect(claimRes.status).toBe(0)
        expect(claimRes.stderr).toBe("")
        expect(fifoOut).toBe("go\n")
        expect(readFileSync(join(nitroDir, "egress-ca.hash"), "utf8")).toBe("deadbeef")
        expect(readFileSync(join(snapDir, "token"), "utf8")).toBe("secret-tok")
        expect(statSync(join(snapDir, "token")).mode & 0o777).toBe(0o400)
        expect(existsSync(join(runDir, "sbx-bundle-ready"))).toBe(true)
        expect(readFileSync(join(runDir, "sbx-bundle", "boot.sh"), "utf8")).toBe("#!/bin/sh\necho booted\n")
        expect(statSync(join(runDir, "sbx-bundle", "boot.sh")).mode & 0o777).toBe(0o755)
        expect(statSync(join(runDir, "sbx-bundle", "env.sh")).mode & 0o777).toBe(0o600)
        expect(existsSync(join(runDir, "sbx-bundle", "go-b00t99"))).toBe(true)
        expect(readFileSync(join(runDir, "sbx-bundle-root", "etc", "sbx-note"), "utf8")).toBe("from-bundle\n")

        // Second claim must fail atomically with exit 2
        const dupRes = await runCmd("bash", [LAUNCH_SH, "--claim"], { env, stdin: claimJson })
        expect(dupRes.status).toBe(2)

        // Also test gzipped tar bundleB64 on a fresh claim dir
        const dir2 = mkdtempSync(join(tmpdir(), "sbx-claim-tar-"))
        try {
          const run2 = join(dir2, "run")
          const nitro2 = join(dir2, "nitro")
          const snap2 = join(dir2, "snap")
          mkdirSync(run2, { recursive: true })
          mkdirSync(nitro2, { recursive: true })
          mkdirSync(snap2, { recursive: true })
          spawnSync("mkfifo", [join(run2, "sbx-claim-fifo")])
          writeFileSync(join(run2, "sbx-standby-disk-ready"), "")

          const tarSrc = join(dir2, "tar-src")
          mkdirSync(join(tarSrc, "run", "sbx"), { recursive: true })
          writeFileSync(join(tarSrc, "run", "sbx", "hello.sh"), "#!/bin/sh\necho hi\n")
          chmodSync(join(tarSrc, "run", "sbx", "hello.sh"), 0o755)
          const tarGz = spawnSync("tar", ["-czf", "-", "-C", tarSrc, "run"]).stdout
          const rdr2 = spawn("cat", [join(run2, "sbx-claim-fifo")], { stdio: ["ignore", "pipe", "pipe"] })
          const res2 = await runCmd("bash", [LAUNCH_SH, "--claim"], {
            env: {
              ...(process.env as Record<string, string>),
              SBX_RUN_DIR: run2,
              SBX_NITRO_DIR: nitro2,
              SBX_SNAPSHOT_DIR: snap2,
            },
            stdin: JSON.stringify({
              command: ["/run/sbx/hello.sh"],
              bootFlag: "/run/sbx/go-explicit",
              bundleB64: Buffer.from(tarGz).toString("base64"),
            }),
          })
          await new Response(rdr2.stdout).text()
          expect(res2.status).toBe(0)
          expect(readFileSync(join(run2, "sbx-bundle", "hello.sh"), "utf8")).toBe("#!/bin/sh\necho hi\n")
          expect(existsSync(join(run2, "sbx-bundle", "go-explicit"))).toBe(true)
        } finally {
          rmSync(dir2, { recursive: true, force: true })
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasOpenssl)(
    "--sync-ca installs with precomputed hash without openssl/python3 and skips unchanged cert",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-syncca-t4-"))
      try {
        const root = join(dir, "root")
        const certsDir = join(root, "etc", "ssl", "certs")
        mkdirSync(certsDir, { recursive: true })
        writeFileSync(join(certsDir, "ca-certificates.crt"), "")

        const caKey = join(dir, "ca.key")
        const caCrt = join(dir, "ca.crt")
        const leafKey = join(dir, "leaf.key")
        const leafCsr = join(dir, "leaf.csr")
        const leafCrt = join(dir, "leaf.crt")
        expect(
          spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", caKey, "-out", caCrt, "-days", "1", "-subj", "/CN=sbx-t4-ca"]).status,
        ).toBe(0)
        expect(
          spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", leafKey, "-out", leafCsr, "-subj", "/CN=leaf.local"]).status,
        ).toBe(0)
        expect(
          spawnSync("openssl", ["x509", "-req", "-in", leafCsr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial", "-out", leafCrt, "-days", "1"]).status,
        ).toBe(0)
        const hash = spawnSync("openssl", ["x509", "-noout", "-subject_hash", "-in", caCrt], { encoding: "utf8" }).stdout.trim()
        expect(hash).toMatch(/^[0-9a-f]{8}$/)

        // Build a minimal bin dir WITHOUT python3 and WITHOUT openssl to prove pure-bash fast path!
        const minBin = join(dir, "min-bin")
        mkdirSync(minBin, { recursive: true })
        for (const tool of ["bash", "cat", "chmod", "cmp", "cp", "ln", "mkdir", "mv", "rm", "grep", "ls"]) {
          const which = spawnSync("which", [tool], { encoding: "utf8" }).stdout.trim()
          if (which) {
            spawnSync("ln", ["-s", which, join(minBin, tool)])
          }
        }
        const minimalEnv = { PATH: minBin }

        // First install using precomputed hash (zero python3 / openssl!)
        const r1 = await runCmd("bash", [LAUNCH_SH, "--sync-ca", root, caCrt, hash], { env: minimalEnv })
        expect(r1.status).toBe(0)
        expect(
          spawnSync("openssl", ["verify", "-CAfile", join(certsDir, "ca-certificates.crt"), leafCrt]).status,
        ).toBe(0)
        expect(spawnSync("openssl", ["verify", "-CApath", certsDir, leafCrt]).status).toBe(0)

        // Second call with identical CA hits the cmp -s no-op fast path (still zero python3 / openssl!)
        const mtimeBefore = statSync(join(certsDir, "ca-certificates.crt")).mtimeMs
        const r2 = await runCmd("bash", [LAUNCH_SH, "--sync-ca", root, caCrt], { env: minimalEnv })
        expect(r2.status).toBe(0)
        expect(statSync(join(certsDir, "ca-certificates.crt")).mtimeMs).toBe(mtimeBefore)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq)(
    "--restore avoids cache health probe, never wipes sibling parts on 404 cliff, falls back directly to layer.py restore-url, supports pullThrough, and runs --restore-async",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-restore-t4-"))
      const bigBaseData = randomBytes(48 * 1024)
      const baseArchive = makeArchive({ "upper/base-file.bin": bigBaseData })
      const deltaArchive = makeArchive({ "upper/delta-file.txt": "keep-me-intact" })
      const asyncOverlay1 = makeArchive({ "bin/tool1": "tool-one" })
      const asyncOverlay2 = makeArchive({ "lib/dep2": "dep-two" })

      let cacheHealthCalls = 0
      let snapCalls = 0
      const cacheSrv = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1")
        if (url.pathname === "/health") {
          cacheHealthCalls += 1
          res.writeHead(200)
          res.end("ok\n")
          return
        }
        if (url.pathname === "/blobs/snapshots/delta.tar") {
          res.writeHead(200, { "Content-Length": String(deltaArchive.length) })
          res.end(deltaArchive)
          return
        }
        // base misses cache (404)
        res.writeHead(404)
        res.end("miss")
      })
      const snapSrv = createServer((_req, res) => {
        snapCalls += 1
        res.writeHead(500)
        res.end("sidecar should never be called")
      })
      const s3Srv = makeRangeServer(
        new Map([
          ["/base.tar", baseArchive],
          ["/delta.tar", deltaArchive],
          ["/ov1.tar", asyncOverlay1],
          ["/ov2.tar", asyncOverlay2],
        ]),
      )

      await new Promise<void>((r) => cacheSrv.listen(0, "127.0.0.1", r))
      await new Promise<void>((r) => snapSrv.listen(0, "127.0.0.1", r))
      const cachePort = (cacheSrv.address() as { port: number }).port
      const snapPort = (snapSrv.address() as { port: number }).port
      const s3Port = await s3Srv.start()

      try {
        // 1. Non-standby restore where base (> threshold) misses cache 404 while delta hits cache 200:
        //    - ZERO /health probes on cache
        //    - ZERO calls to snapshot sidecar
        //    - base restores via layer.py restore-url (mode=presigned_range)
        //    - delta stays intact (never wiped!)
        const disk1 = join(dir, "disk1")
        const run1 = join(dir, "run1")
        mkdirSync(disk1, { recursive: true })
        mkdirSync(run1, { recursive: true })
        const restoreJson = join(dir, "restore.json")
        const tokenFile = join(dir, "token")
        const directJson1 = join(dir, "direct1.json")
        writeFileSync(restoreJson, JSON.stringify({ base: { compression: COMP }, delta: { compression: COMP } }))
        writeFileSync(tokenFile, "unused-tok")
        writeFileSync(
          directJson1,
          JSON.stringify({
            base: {
              cacheUrl: `http://127.0.0.1:${cachePort}/blobs/snapshots/base.tar`,
              s3Url: `http://127.0.0.1:${s3Port}/base.tar`,
              compression: COMP,
              sizeBytes: baseArchive.length,
            },
            delta: {
              cacheUrl: `http://127.0.0.1:${cachePort}/blobs/snapshots/delta.tar`,
              s3Url: `http://127.0.0.1:${s3Port}/delta.tar`,
              compression: COMP,
              sizeBytes: deltaArchive.length,
            },
            layers: [
              {
                name: "ov1",
                phase: "async",
                targetDir: "/opt/ov1",
                s3Url: `http://127.0.0.1:${s3Port}/ov1.tar`,
                compression: COMP,
                sizeBytes: asyncOverlay1.length,
              },
              {
                name: "ov2",
                phase: "async",
                targetDir: "/workspace/ov2",
                s3Url: `http://127.0.0.1:${s3Port}/ov2.tar`,
                compression: COMP,
                sizeBytes: asyncOverlay2.length,
              },
            ],
          }),
        )

        const env1 = {
          ...(process.env as Record<string, string>),
          SBX_RUN_DIR: run1,
          SBX_RANGE_THRESHOLD_BYTES: "4096",
          SBX_RANGE_CHUNK_BYTES: "8192",
        }
        const r1 = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore", disk1, restoreJson, `http://127.0.0.1:${snapPort}`, tokenFile, LAYER_PY, directJson1],
          { env: env1 },
        )
        expect(r1.status).toBe(0)
        expect(cacheHealthCalls).toBe(0)
        expect(snapCalls).toBe(0)
        expect(r1.stderr).toContain("part=base mode=direct_range")
        expect(r1.stderr).toContain("part=delta mode=cache")
        expect(readFileSync(join(disk1, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
        expect(readFileSync(join(disk1, "upper", "delta-file.txt"), "utf8")).toBe("keep-me-intact")

        // 2. Async overlays via launch.sh --restore-async: writes overlay-async + overlay-ready
        const root1 = join(dir, "root1")
        const status1 = join(root1, "run", "sbx-nitro")
        mkdirSync(root1, { recursive: true })
        const rAsync = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore-async", root1, directJson1, LAYER_PY, status1],
          { env: { ...env1, SBX_ASYNC_WAIT: "1" } },
        )
        expect(rAsync.status).toBe(0)
        expect(existsSync(join(status1, "overlay-async"))).toBe(true)
        expect(existsSync(join(status1, "overlay-ready"))).toBe(true)
        expect(existsSync(join(status1, "overlay-failed"))).toBe(false)
        expect(readFileSync(join(root1, "opt", "ov1", "bin", "tool1"), "utf8")).toBe("tool-one")
        expect(readFileSync(join(root1, "workspace", "ov2", "lib", "dep2"), "utf8")).toBe("dep-two")

        // 3. Async overlay failure writes overlay-failed (and not overlay-ready)
        const statusFail = join(dir, "status-fail")
        const badAsyncJson = join(dir, "bad-async.json")
        writeFileSync(
          badAsyncJson,
          JSON.stringify({
            layers: [
              {
                name: "missing-ov",
                phase: "async",
                targetDir: "/opt/missing",
                s3Url: `http://127.0.0.1:${s3Port}/does-not-exist.tar`,
                compression: COMP,
                sizeBytes: 128,
              },
            ],
          }),
        )
        const rFail = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore-async", root1, badAsyncJson, LAYER_PY, statusFail],
          { env: { ...env1, SBX_ASYNC_WAIT: "1" } },
        )
        expect(rFail.status).not.toBe(0)
        expect(existsSync(join(statusFail, "overlay-async"))).toBe(true)
        expect(existsSync(join(statusFail, "overlay-failed"))).toBe(true)
        expect(existsSync(join(statusFail, "overlay-ready"))).toBe(false)

        // 4. End-to-end launch.sh pullThrough: true against real blob-cache.py
        const secret = "launch-pt-secret"
        const bcCfg = join(dir, "bc-cfg.json")
        const bcReady = join(dir, "bc-ready")
        writeFileSync(
          bcCfg,
          JSON.stringify({
            listen: "127.0.0.1",
            port: 0,
            cache_dir: join(dir, "bc-cache"),
            max_bytes: 8 * 1024 * 1024,
            hmac_key: secret,
            ready_file: bcReady,
            allow_insecure_origin: true,
            allow_private_origin: true,
          }),
        )
        const bcProc = spawn("python3", [BLOB_CACHE_PY, bcCfg], { stdio: ["ignore", "pipe", "pipe"] })
        try {
          const bcPort = await waitReadyFile(bcReady)
          const exp = Math.floor(Date.now() / 1000) + 300
          const bKey = "snapshots/pt-base.tar"
          const s3Url = `http://127.0.0.1:${s3Port}/base.tar`
          const getSig = signCache(secret, "GET", bKey, exp)
          const warmSig = signCache(secret, "WARM", bKey, exp, s3Url)

          const directPt = join(dir, "direct-pt.json")
          writeFileSync(
            directPt,
            JSON.stringify({
              pullThrough: true,
              base: {
                cacheUrl: `http://127.0.0.1:${bcPort}/blobs/${bKey}?exp=${exp}&sig=${getSig}`,
                s3Url,
                cacheWarmUrl: `http://127.0.0.1:${bcPort}/warm/${bKey}?exp=${exp}&sig=${warmSig}`,
                compression: COMP,
                sizeBytes: baseArchive.length,
              },
            }),
          )

          const s3Before = s3Srv.requests
          const diskPt1 = join(dir, "disk-pt1")
          const rPt1 = await runCmd(
            "bash",
            [LAUNCH_SH, "--restore", diskPt1, restoreJson, "", tokenFile, LAYER_PY, directPt],
            { env: env1 },
          )
          expect(rPt1.status).toBe(0)
          expect(rPt1.stderr).toContain("part=base mode=pull_through")
          expect(readFileSync(join(diskPt1, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
          const s3AfterFirst = s3Srv.requests
          expect(s3AfterFirst).toBeGreaterThan(s3Before)

          // Second restore hits blob-cache with ZERO new S3 fetches!
          const diskPt2 = join(dir, "disk-pt2")
          const rPt2 = await runCmd(
            "bash",
            [LAUNCH_SH, "--restore", diskPt2, restoreJson, "", tokenFile, LAYER_PY, directPt],
            { env: env1 },
          )
          expect(rPt2.status).toBe(0)
          expect(rPt2.stderr).toContain("part=base mode=pull_through")
          expect(readFileSync(join(diskPt2, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
          expect(s3Srv.requests).toBe(s3AfterFirst)

          // Unreachable blob-cache with pullThrough: true falls back immediately to direct S3!
          const deadPort = await new Promise<number>((resolvePort) => {
            const tmp = createServer()
            tmp.listen(0, "127.0.0.1", () => {
              const p = (tmp.address() as { port: number }).port
              tmp.close(() => resolvePort(p))
            })
          })
          const directDeadCache = join(dir, "direct-dead-cache.json")
          writeFileSync(
            directDeadCache,
            JSON.stringify({
              pullThrough: true,
              base: {
                cacheUrl: `http://127.0.0.1:${deadPort}/blobs/${bKey}?exp=${exp}&sig=${getSig}`,
                s3Url,
                cacheWarmUrl: `http://127.0.0.1:${deadPort}/warm/${bKey}?exp=${exp}&sig=${warmSig}`,
                compression: COMP,
                sizeBytes: baseArchive.length,
              },
            }),
          )
          const diskDead = join(dir, "disk-dead")
          const rDead = await runCmd(
            "bash",
            [LAUNCH_SH, "--restore", diskDead, restoreJson, "", tokenFile, LAYER_PY, directDeadCache],
            { env: env1 },
          )
          expect(rDead.status).toBe(0)
          expect(rDead.stderr).toContain("part=base mode=direct_range")
          expect(readFileSync(join(diskDead, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
        } finally {
          bcProc.kill("SIGTERM")
          await new Promise((r) => bcProc.once("exit", r))
        }
      } finally {
        await new Promise<void>((r) => cacheSrv.close(() => r()))
        await new Promise<void>((r) => snapSrv.close(() => r()))
        await s3Srv.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Cross-track integration: Seam C (engine -> Nitro warm-standby -> launch.sh --claim) & Seam D (cluster.ts direct-restore.json -> launch.sh -> blob-cache.py HMAC)", () => {
  const TEST_IMAGE: ImageSpec = { base: "debian:bookworm-slim", steps: [{ id: "base", order: 0, commands: ["RUN echo ok"] }] }
  const TEST_SETTINGS: CoreSettings = {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 1,
    idleMinutes: 30,
    keepSnapshots: 2,
    git: { name: "Test", email: "test@example.com" },
    welcome: { enabled: false, prompt: "" },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  }

  test.skipIf(!hasPython || !hasOpenssl)(
    "Seam C: engine.up() -> Nitro warm-standby getCompactBundle -> launch.sh --claim unpacks bundle & go-* flag and skips uploadCompact",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-seam-c-"))
      const runDir = join(dir, "run")
      const nitroDir = join(runDir, "sbx-nitro")
      const snapDir = join(runDir, "sbx-snapshot")
      mkdirSync(nitroDir, { recursive: true })
      mkdirSync(snapDir, { recursive: true })
      const fifoPath = join(runDir, "sbx-claim-fifo")
      expect(spawnSync("mkfifo", [fifoPath]).status).toBe(0)
      writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

      const ca = generateEphemeralCa("seam-c-ca")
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

      const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
      const imgHash = createHash("sha256").update(img).digest("hex").slice(0, 16)
      const launchSh = readFileSync(LAUNCH_SH, "utf8")
      const layerPy = readFileSync(LAYER_PY, "utf8")
      const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)

      const objects = new Map<string, Record<string, any>>()
      objects.set("nodes//node-c", {
        kind: "Node",
        metadata: { name: "node-c", labels: { "kubernetes.io/arch": "arm64" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "16", memory: "64Gi", pods: "110" }, images: [{ names: [img] }] },
      })
      objects.set("pods/sbx/standby-c1", {
        kind: "Pod",
        metadata: {
          name: "standby-c1",
          namespace: "sbx",
          resourceVersion: "11",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": standbyCfgHash,
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { nodeName: "node-c" },
        status: { phase: "Running", podIP: "10.88.0.10", containerStatuses: [{ state: { running: {} } }] },
      })

      let rv = 20
      let svcSeq = 1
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
          if (httpReq.method === "GET" && !name) {
            const prefix = isNamespaced ? `${plural}/sbx/` : `${plural}//`
            return Response.json({
              kind: "List",
              metadata: { resourceVersion: String(rv) },
              items: [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o),
            })
          }
          if (httpReq.method === "GET" && name) {
            const found = objects.get(`${plural}/sbx/${name}`)
            return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
          }
          if (httpReq.method === "POST") {
            const obj = JSON.parse(await httpReq.text()) as Record<string, any>
            obj.metadata.resourceVersion = String(++rv)
            if (plural === "services") obj.spec.clusterIP = `172.20.99.${++svcSeq}`
            if (plural === "pods") {
              obj.status = { phase: "Running", podIP: `10.88.0.${++svcSeq + 10}`, containerStatuses: [{ state: { running: {} } }] }
              obj.spec.nodeName ??= "node-c"
            }
            objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
            return Response.json(obj, 201)
          }
          if (httpReq.method === "PATCH") {
            const cur = objects.get(`${plural}/sbx/${name}`)
            if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
            const body = JSON.parse(await httpReq.text()) as any
            if (Array.isArray(body)) {
              for (const op of body) {
                if ((op.op === "replace" || op.op === "add") && op.path.startsWith("/metadata/labels/")) {
                  cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
                }
              }
            }
            cur.metadata.resourceVersion = String(++rv)
            return Response.json(cur)
          }
          return Response.json({ status: "Success" })
        },
      })

      const clusterName = `seam-c-${Date.now()}`
      const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
      const execCommands: string[] = []
      const fifoReader = runCmd("bash", ["-c", `cat "${fifoPath}"`])

      const transport: NitroTransport = {
        ...defaultNitroTransport,
        sleep: async () => {},
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIASEAMC", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          return { code: 0, stdout: "", stderr: "" }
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
                  cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } },
                }),
              body: null,
            }
          }
          if (url.startsWith("https://secretsmanager.")) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify({ token: "tok-val" }) }), body: null }
          }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
        execWs: async (wsUrl, opts) => {
          const parsed = new URL(wsUrl)
          const commands = parsed.searchParams.getAll("command")
          if (commands.includes("--claim")) {
            // Execute the REAL launch.sh --claim against the exact payload constructed by cluster.ts + engine.ts!
            const res = await runCmd("bash", [LAUNCH_SH, "--claim"], {
              stdin: opts?.stdin ?? "",
              env: { ...process.env, SBX_RUN_DIR: runDir, SBX_NITRO_DIR: nitroDir, SBX_SNAPSHOT_DIR: snapDir },
            })
            return { code: res.status ?? 1, stdout: res.stdout, stderr: res.stderr }
          }
          const shellCmd = commands[commands.length - 1] ?? ""
          execCommands.push(shellCmd)
          if (shellCmd.includes("cat /run/sbx/state")) {
            opts?.onStdout?.("E:ssh:ready\nS:ready\n")
            return { code: 0, stdout: "E:ssh:ready\nS:ready\n", stderr: "" }
          }
          return { code: 0, stdout: "", stderr: "" }
        },
      }

      try {
        const imageBuilder = {
          ensure: async () => img,
          build: async () => img,
        }
        const providerDef = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport, imageBuilder })
        const samplePlugin: SandboxPlugin = {
          id: "sample",
          kind: "tool",
          sandbox: () => ({
            egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer ${token}" }, secret: "egress-tok" }],
          }),
          guest: () => ({
            files: [{ path: "/run/sbx/custom.txt", content: "from-engine-compact-bundle\n", mode: "644" }],
            steps: [{ kind: "boot", order: 55, name: "sample", script: "#!/bin/sh\necho hi\n" }],
          }),
        }
        const store = new Store(":memory:")
        const profile = {
          name: "nitro-c",
          base: "nitro-c",
          dir,
          source: dir,
          provider: providerDef,
          providers: [providerDef],
          plugins: [samplePlugin],
          settings: TEST_SETTINGS,
          shared: false,
        }
        const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(providerDef.layer)))
        const events: string[] = []
        await Effect.runPromise(engine.up("warm-e2e", { open: false, onBootEvent: (ev) => void events.push(ev) }))

        const fifoRes = await fifoReader
        expect(fifoRes.stdout).toBe("go\n")

        // 1. launch.sh --claim unpacked engine.ts's compact bundle cleanly (no double-base64 mismatch!).
        expect(existsSync(join(runDir, "sbx-bundle-ready"))).toBe(true)
        expect(existsSync(join(runDir, "sbx-bundle", "boot.sh"))).toBe(true)
        expect(existsSync(join(runDir, "sbx-bundle", "env"))).toBe(true)
        expect(readFileSync(join(runDir, "sbx-bundle", "custom.txt"), "utf8")).toBe("from-engine-compact-bundle\n")
        expect(readFileSync(join(runDir, "sbx-bundle", "boot.d", "55-sample.sh"), "utf8")).toBe("#!/bin/sh\necho hi\n")
        // 2. launch.sh --claim extracted the exact /run/sbx/go-<bootId> flag from engine.ts waitThenBoot(bootId).
        const claimCmd = JSON.parse(readFileSync(join(runDir, "sbx-claim-command.json"), "utf8")) as string[]
        const flagMatch = /\/run\/sbx\/(go-[0-9a-f]+)/.exec(claimCmd.join(" "))
        expect(flagMatch).not.toBeNull()
        expect(existsSync(join(runDir, "sbx-bundle", flagMatch![1]!))).toBe(true)
        // 3. egress-ca.hash matches x509SubjectHash of the egress CA commonName.
        expect(readFileSync(join(nitroDir, "egress-ca.hash"), "utf8")).toBe(x509SubjectHash("sbx-warm-e2e egress"))
        // 4. engine.ts skipped uploadCompact/uploadScript (zero `bash -s` execs!) and went straight to waitReady!
        expect(execCommands.some((c) => c.includes("bash -s"))).toBe(false)
        expect(execCommands.some((c) => c.includes("cat /run/sbx/state"))).toBe(true)
        expect(events).toEqual(["created", "ssh:ready"])
      } finally {
        server.stop(true)
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq || !hasOpenssl)(
    "Seam D: cluster.ts direct-restore.json -> launch.sh --restore pull-through passes blob-cache.py Mode 2 HMAC and extracts base/delta/docker to exact overlay dirs",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-seam-d-"))
      const baseBlob = makeArchive({ "upper/base.txt": "from-base-layer\n" })
      const deltaBlob = makeArchive({ "upper/delta.txt": "from-delta-layer\n" })
      const dockerBlob = makeArchive({ "docker/containers.json": '{"ok":true}\n' })

      const s3Origin = makeRangeServer(
        new Map([
          ["/snapshots/base-d1.tar.zst", baseBlob],
          ["/snapshots/delta-d1.tar.zst", deltaBlob],
          ["/snapshots/docker-d1.tar.zst", dockerBlob],
        ]),
      )
      const s3Port = await s3Origin.start()

      const hmacKey = "seam-d-real-hmac-key"
      const cacheDir = join(dir, "cache")
      const bcCfg = join(dir, "bc.json")
      const bcReady = join(dir, "bc.ready")
      writeFileSync(
        bcCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          cache_dir: cacheDir,
          max_bytes: 128 * 1024 * 1024,
          hmac_key: hmacKey,
          ready_file: bcReady,
          allow_insecure_origin: true,
          allow_private_origin: true,
        }),
      )
      const bcProc = spawn("python3", [BLOB_CACHE_PY, bcCfg], { stdio: ["ignore", "pipe", "pipe"] })
      let bcLogs = ""
      bcProc.stdout?.on("data", (c) => {
        bcLogs += String(c)
      })
      bcProc.stderr?.on("data", (c) => {
        bcLogs += String(c)
      })

      const ca = generateEphemeralCa("seam-d-ca")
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

      const objects = new Map<string, Record<string, any>>()
      const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
      objects.set("nodes//node-d", {
        kind: "Node",
        metadata: { name: "node-d", labels: { "kubernetes.io/arch": "arm64" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "16", memory: "64Gi", pods: "110" }, images: [{ names: [img] }] },
      })
      objects.set("secrets/sbx/sbx-blob-cache-auth", {
        kind: "Secret",
        metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" },
        data: { token: Buffer.from(hmacKey).toString("base64") },
      })
      objects.set("services/sbx/sbx-blob-cache", {
        kind: "Service",
        metadata: { name: "sbx-blob-cache", namespace: "sbx" },
        spec: { clusterIP: "172.20.88.2" },
      })

      let rv = 10
      let svcSeq = 1
      const k8sServer = Bun.serve({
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
          if (httpReq.method === "GET" && !name) {
            const prefix = isNamespaced ? `${plural}/sbx/` : `${plural}//`
            return Response.json({
              kind: "List",
              metadata: { resourceVersion: String(rv) },
              items: [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o),
            })
          }
          if (httpReq.method === "GET" && name) {
            const found = objects.get(`${plural}/sbx/${name}`)
            return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
          }
          if (httpReq.method === "POST") {
            const obj = JSON.parse(await httpReq.text()) as Record<string, any>
            obj.metadata.resourceVersion = String(++rv)
            if (plural === "services") obj.spec.clusterIP = `172.20.88.${++svcSeq + 10}`
            if (plural === "pods") {
              obj.status = { phase: "Running", podIP: `10.89.0.${++svcSeq + 10}`, containerStatuses: [{ state: { running: {} } }] }
              obj.spec.nodeName ??= "node-d"
            }
            objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
            return Response.json(obj, 201)
          }
          return Response.json({ status: "Success" })
        },
      })

      const clusterName = `seam-d-${Date.now()}`
      const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
      const snapId = `snap-d-${Date.now()}`
      const manifest = {
        version: 2,
        kind: "delta",
        id: snapId,
        image: img,
        arch: "arm64",
        compression: COMP,
        dataKey: "snapshots/delta-d1.tar.zst",
        sizeBytes: deltaBlob.length,
        base: { id: "base-d1", dataKey: "snapshots/base-d1.tar.zst", compression: COMP, sizeBytes: baseBlob.length },
        dockerKey: "snapshots/docker-d1.tar.zst",
        dockerCompression: COMP,
        dockerSizeBytes: dockerBlob.length,
        sandbox: "sbx-seam-d",
        createdAt: new Date().toISOString(),
      }
      const transport: NitroTransport = {
        ...defaultNitroTransport,
        sleep: async () => {},
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIASEAMD", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          return { code: 0, stdout: "", stderr: "" }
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
                  cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${k8sServer.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } },
                }),
              body: null,
            }
          }
          if (url.includes(".s3.") && url.includes(`snapshots/${snapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }

      try {
        const bcPort = await waitReadyFile(bcReady)
        const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
        const rawAws = createAwsServices(cfg, transport)
        // Point presignS3Get at our local S3 origin (preserving cluster.ts's exact signBlobCacheUrl HMAC!).
        const aws = {
          ...rawAws,
          presignS3Get: async (_bucket: string, key: string) => `http://127.0.0.1:${s3Port}/${key}?X-Amz-Signature=deadbeef&X-Amz-Expires=300`,
        }
        const images = createImageBuilder(cfg, aws, transport)
        const cluster = createCluster(cfg, aws, images, transport)

        await cluster.create(
          {
            name: "sbx-seam-d",
            image: { snapshot: s3SnapshotId(snapId) },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 0,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
          },
          () => {},
        )

        const rawDirectJson = objects.get("secrets/sbx/sbx-seam-d-snapshot-token")!.stringData["direct-restore.json"] as string
        // Redirect only the clusterIP:8081 address to the local blob-cache.py port; keep all HMAC query params & s3Urls untouched!
        const directJson = rawDirectJson.replaceAll("http://172.20.88.2:8081", `http://127.0.0.1:${bcPort}`)
        const directPath = join(dir, "direct-restore.json")
        const restorePath = join(dir, "restore.json")
        const tokenPath = join(dir, "token")
        writeFileSync(directPath, directJson)
        writeFileSync(restorePath, JSON.stringify({ base: { compression: COMP }, delta: { compression: COMP }, docker: { compression: COMP } }))
        writeFileSync(tokenPath, "tok")

        // 1. First restore: launch.sh sends pull-through requests -> blob-cache.py verifies cluster.ts Mode 2 HMAC -> fetches S3 once!
        const disk1 = join(dir, "disk-1")
        const r1 = await runCmd("bash", [LAUNCH_SH, "--restore", disk1, restorePath, "", tokenPath, LAYER_PY, directPath])
        expect(r1.status).toBe(0)
        expect(r1.stderr).toContain("part=base mode=pull_through")
        expect(r1.stderr).toContain("part=delta mode=pull_through")
        expect(r1.stderr).toContain("part=docker mode=pull_through")
        expect(bcLogs).not.toContain("forbidden")
        expect(readFileSync(join(disk1, "base", "upper", "base.txt"), "utf8")).toBe("from-base-layer\n")
        expect(readFileSync(join(disk1, "upper", "delta.txt"), "utf8")).toBe("from-delta-layer\n")
        expect(readFileSync(join(disk1, "docker", "containers.json"), "utf8")).toBe('{"ok":true}\n')
        expect(existsSync(join(disk1, "delta"))).toBe(false)
        expect(existsSync(join(disk1, "docker", "docker"))).toBe(false)
        const s3AfterFirst = s3Origin.requests
        expect(s3AfterFirst).toBeGreaterThanOrEqual(3)

        // 2. Second restore: hits warm blob-cache.py with ZERO additional S3 fetches!
        const disk2 = join(dir, "disk-2")
        const r2 = await runCmd("bash", [LAUNCH_SH, "--restore", disk2, restorePath, "", tokenPath, LAYER_PY, directPath])
        expect(r2.status).toBe(0)
        expect(readFileSync(join(disk2, "base", "upper", "base.txt"), "utf8")).toBe("from-base-layer\n")
        expect(readFileSync(join(disk2, "upper", "delta.txt"), "utf8")).toBe("from-delta-layer\n")
        expect(readFileSync(join(disk2, "docker", "containers.json"), "utf8")).toBe('{"ok":true}\n')
        expect(s3Origin.requests).toBe(s3AfterFirst)
      } finally {
        bcProc.kill("SIGTERM")
        await new Promise((r) => bcProc.once("exit", r))
        k8sServer.stop(true)
        await s3Origin.close()
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "Regression Bug 1 + hardening: failed async overlay never wipes live $ROOT, and blob-cache.py blocks CGNAT & private /warm/ URLs",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-reg-b1-"))
      const root = join(dir, "live-root")
      const disk = join(dir, "disk")
      mkdirSync(join(root, "workspace"), { recursive: true })
      mkdirSync(join(root, "etc"), { recursive: true })
      mkdirSync(disk, { recursive: true })
      writeFileSync(join(root, "workspace", "keep-me.txt"), "precious-data\n")
      writeFileSync(join(root, "etc", "passwd"), "root:x:0:0::/root:/bin/bash\n")

      const failSrv = createServer((_req, res) => {
        res.statusCode = 500
        res.end("upstream error")
      })
      const failPort = await new Promise<number>((res) =>
        failSrv.listen(0, "127.0.0.1", () => res((failSrv.address() as { port: number }).port)),
      )

      const hmacKey = "reg-hardening-key"
      const bcCfg = join(dir, "bc.json")
      const bcReady = join(dir, "bc.ready")
      writeFileSync(
        bcCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          cache_dir: join(dir, "cache"),
          max_bytes: 32 * 1024 * 1024,
          hmac_key: hmacKey,
          ready_file: bcReady,
        }),
      )
      const bcProc = spawn("python3", [BLOB_CACHE_PY, bcCfg], { stdio: ["ignore", "pipe", "pipe"] })

      try {
        // 1. Failing async overlay with s3Url must fail cleanly WITHOUT deleting anything under live $ROOT.
        const asyncFailS3 = join(dir, "async-fail-s3.json")
        writeFileSync(
          asyncFailS3,
          JSON.stringify({
            layers: [
              {
                name: "broken-overlay",
                phase: "async",
                targetDir: "/workspace",
                s3Url: `http://127.0.0.1:${failPort}/missing.tar.zst`,
                compression: COMP,
                sizeBytes: 1024,
              },
            ],
          }),
        )
        const r1 = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--root", root, "--direct-json", asyncFailS3, "--phase", "async"])
        expect(r1.status).not.toBe(0)
        expect(r1.stderr).not.toContain("FileNotFoundError")
        expect(readFileSync(join(root, "workspace", "keep-me.txt"), "utf8")).toBe("precious-data\n")
        expect(readFileSync(join(root, "etc", "passwd"), "utf8")).toBe("root:x:0:0::/root:/bin/bash\n")

        // 2. Failing async overlay with cacheUrl only must NOT raise FileNotFoundError on _clean_owned_dir("").
        const asyncFailCacheOnly = join(dir, "async-fail-cache.json")
        writeFileSync(
          asyncFailCacheOnly,
          JSON.stringify({
            layers: [
              {
                name: "broken-cache-only",
                phase: "async",
                targetDir: "/",
                cacheUrl: `http://127.0.0.1:${failPort}/blobs/overlays/x.tar.zst`,
                compression: COMP,
                sizeBytes: 1024,
              },
            ],
          }),
        )
        const r2 = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--root", root, "--direct-json", asyncFailCacheOnly, "--phase", "async"])
        expect(r2.status).not.toBe(0)
        expect(r2.stderr).not.toContain("FileNotFoundError")
        expect(readFileSync(join(root, "workspace", "keep-me.txt"), "utf8")).toBe("precious-data\n")
        expect(readFileSync(join(root, "etc", "passwd"), "utf8")).toBe("root:x:0:0::/root:/bin/bash\n")

        // 3. Hardening: blob-cache.py rejects CGNAT 100.64.0.1 (not ip.is_global) and private /warm/ URLs even with valid HMAC.
        const bcPort = await waitReadyFile(bcReady)
        const exp = Math.floor(Date.now() / 1000) + 300
        const sign = (op: string, key: string, origin = "") => {
          const oh = origin ? createHash("sha256").update(origin).digest("hex") : ""
          return createHmac("sha256", hmacKey).update(`${op}\n${key}\n${oh}\n${exp}`).digest("hex")
        }
        const cgnatOrigin = "https://100.64.0.1/secret.tar.zst"
        const getSig = sign("GET", "snapshots/cgnat.tar.zst", cgnatOrigin)
        const cgnatRes = await fetch(
          `http://127.0.0.1:${bcPort}/blobs/snapshots/cgnat.tar.zst?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(cgnatOrigin)}`,
        )
        expect(cgnatRes.status).toBe(400)

        const warmOrigin = "https://169.254.169.254/latest/meta-data"
        const warmSig = sign("WARM", "snapshots/imds.tar.zst", warmOrigin)
        const warmRes = await fetch(`http://127.0.0.1:${bcPort}/warm/snapshots/imds.tar.zst?exp=${exp}&sig=${warmSig}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ url: warmOrigin }),
        })
        expect(warmRes.status).toBe(400)
      } finally {
        bcProc.kill("SIGTERM")
        await new Promise((r) => bcProc.once("exit", r))
        await new Promise<void>((r) => failSrv.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("PR 3 audit hardening regressions", () => {
  async function sendRawHttp(port: number, raw: string): Promise<{ status: number; body: string }> {
    return await new Promise((resolve, reject) => {
      const sock = createConnection({ host: "127.0.0.1", port })
      let out = ""
      sock.setTimeout(5000)
      sock.on("connect", () => sock.write(raw))
      sock.on("data", (d) => (out += d.toString("utf8")))
      sock.on("end", () => {
        const m = /^HTTP\/\d\.\d\s+(\d+)/.exec(out)
        const sep = out.indexOf("\r\n\r\n")
        resolve({ status: m ? Number(m[1]) : 0, body: sep >= 0 ? out.slice(sep + 4) : "" })
      })
      sock.on("timeout", () => {
        sock.destroy()
        reject(new Error("raw http timeout"))
      })
      sock.on("error", reject)
    })
  }

  test.skipIf(!hasPython)(
    "blob-cache.py enforces \\Z key regex, rejects negative framing, handles RFC 9110 Range, checks DNS on /warm, and cancels failed ranges",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-pr3-bc-"))
      const secret = "pr3-bc-secret"
      const payload = Buffer.from("0123456789abcdef")

      // 1. Strict SSRF server
      const strictReady = join(dir, "strict.ready")
      const strictCfg = join(dir, "strict.json")
      writeFileSync(
        strictCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          cache_dir: join(dir, "strict-cache"),
          max_bytes: 1024 * 1024,
          hmac_key: secret,
          ready_file: strictReady,
        }),
      )
      const strictProc = spawn("python3", [BLOB_CACHE_PY, strictCfg], { stdio: ["ignore", "pipe", "pipe"] })

      // 2. Pull-through cancellation server (chunk 0 returns 206, chunk 1 returns 500)
      const cancelSrv = createServer((req, res) => {
        const range = String(req.headers.range || "")
        if (range === "bytes=0-8191") {
          const chunk0 = Buffer.alloc(8192, 0x61)
          res.writeHead(206, {
            "Content-Range": "bytes 0-8191/32768",
            "Content-Length": "8192",
          })
          res.end(chunk0)
          return
        }
        res.writeHead(500)
        res.end("boom")
      })
      await new Promise<void>((r) => cancelSrv.listen(0, "127.0.0.1", r))
      const cancelSrvPort = (cancelSrv.address() as { port: number }).port

      const ptReady = join(dir, "pt.ready")
      const ptCfg = join(dir, "pt.json")
      writeFileSync(
        ptCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          cache_dir: join(dir, "pt-cache"),
          max_bytes: 1024 * 1024,
          hmac_key: secret,
          ready_file: ptReady,
          allow_insecure_origin: true,
          allow_private_origin: true,
          range_chunk_bytes: 8192,
          range_workers: 4,
        }),
      )
      const ptProc = spawn("python3", [BLOB_CACHE_PY, ptCfg], { stdio: ["ignore", "pipe", "pipe"] })

      try {
        const sPort = await waitReadyFile(strictReady)
        const sBase = `http://127.0.0.1:${sPort}`
        const exp = Math.floor(Date.now() / 1000) + 300
        const key = "snapshots/good.tar.zst"
        const putSig = signCache(secret, "PUT", key, exp)
        expect((await fetch(`${sBase}/blobs/${key}?exp=${exp}&sig=${putSig}`, { method: "PUT", body: payload })).status).toBe(200)

        // Trailing newline key rejected by \Z
        const nlKey = `${key}\n`
        const nlSig = signCache(secret, "GET", nlKey, exp)
        expect((await fetch(`${sBase}/blobs/${key}%0a?exp=${exp}&sig=${nlSig}`)).status).toBe(400)

        // Negative Content-Length and negative chunked size rejected cleanly with 400
        const negKey = "snapshots/neg.tar.zst"
        const negPutSig = signCache(secret, "PUT", negKey, exp)
        const negClRes = await sendRawHttp(
          sPort,
          `PUT /blobs/${negKey}?exp=${exp}&sig=${negPutSig} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\nConnection: close\r\n\r\n`,
        )
        expect(negClRes.status).toBe(400)

        const negChunkRes = await sendRawHttp(
          sPort,
          `PUT /blobs/${negKey}?exp=${exp}&sig=${negPutSig} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n-1\r\n`,
        )
        expect(negChunkRes.status).toBe(400)

        // RFC 9110 Range handling: invalid / multi-range -> 200 OK full body; unsatisfiable -> 416
        const getSig = signCache(secret, "GET", key, exp)
        for (const badRange of ["bytes=0-1,2-3", "bytes=abc-def", "bytes=10-5"]) {
          const r = await fetch(`${sBase}/blobs/${key}?exp=${exp}&sig=${getSig}`, { headers: { Range: badRange } })
          expect(r.status).toBe(200)
          expect(Buffer.from(await r.arrayBuffer()).equals(payload)).toBe(true)
        }
        const r416 = await fetch(`${sBase}/blobs/${key}?exp=${exp}&sig=${getSig}`, { headers: { Range: "bytes=99999-" } })
        expect(r416.status).toBe(416)

        // POST /warm rejects localhost/private DNS
        for (const warmOrigin of ["https://localhost/blob.tar.zst", "https://127.0.0.1/blob.tar.zst"]) {
          const wKey = "snapshots/warm-priv.tar.zst"
          const wSig = signCache(secret, "WARM", wKey, exp, warmOrigin)
          const wr = await fetch(`${sBase}/warm/${wKey}?exp=${exp}&sig=${wSig}`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ url: warmOrigin }),
          })
          expect(wr.status).toBe(400)
        }

        // Pull-through range failure cancels promptly with 502
        const ptPort = await waitReadyFile(ptReady)
        const failKey = "overlays/fail-range.tar.zst"
        const failOrigin = `http://127.0.0.1:${cancelSrvPort}/fail.tar.zst`
        const fSig = signCache(secret, "GET", failKey, exp, failOrigin)
        const failRes = await fetch(
          `http://127.0.0.1:${ptPort}/blobs/${failKey}?exp=${exp}&sig=${fSig}&origin=${encodeURIComponent(failOrigin)}`,
        )
        expect(failRes.status).toBe(502)
      } finally {
        strictProc.kill("SIGTERM")
        ptProc.kill("SIGTERM")
        await Promise.all([
          new Promise((r) => strictProc.once("exit", r)),
          new Promise((r) => ptProc.once("exit", r)),
          new Promise<void>((r) => cancelSrv.close(() => r())),
        ])
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "layer.py blocks symlink escape in targetDir, aborts on ignored Range 200 and corrupt archives, and preserves hardlinks & dir modes in merge",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-pr3-layer-"))
      const disk = join(dir, "disk")
      const root = join(dir, "root")
      const outside = join(dir, "outside")
      mkdirSync(disk, { recursive: true })
      mkdirSync(root, { recursive: true })
      mkdirSync(outside, { recursive: true })

      // Server serving ignored Range 200 on start>0, small corrupt archive, and large corrupt archive
      let mode: "ignore_range" | "corrupt" | "corrupt_large" = "ignore_range"
      let corruptLargeHits = 0
      const corruptLargeBody = Buffer.alloc(1024 * 1024, 0x58)
      const srv = createServer((req, res) => {
        const range = String(req.headers.range || "")
        if (mode === "ignore_range") {
          if (range === "bytes=0-4095") {
            res.writeHead(206, { "Content-Range": "bytes 0-4095/16384", "Content-Length": "4096" })
            res.end(Buffer.alloc(4096, 0x41))
            return
          }
          // Server ignores Range on chunk > 0 and returns 200
          res.writeHead(200, { "Content-Length": "16384" })
          res.end(Buffer.alloc(16384, 0x42))
          return
        }
        if (mode === "corrupt_large") {
          corruptLargeHits += 1
          res.writeHead(200, { "Content-Length": String(corruptLargeBody.length) })
          res.end(corruptLargeBody)
          return
        }
        // Corrupt zstd/gzip bytes
        const corruptBody = Buffer.from("definitely-not-a-valid-compressed-tar-archive-0123456789abcdef")
        res.writeHead(200, { "Content-Length": String(corruptBody.length) })
        res.end(corruptBody)
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      const srvPort = (srv.address() as { port: number }).port

      try {
        // 1. Symlink escape in root/opt -> outside
        symlinkSync(outside, join(root, "opt"))
        const symManifest = join(dir, "sym-manifest.json")
        writeFileSync(
          symManifest,
          JSON.stringify({
            layers: [
              {
                name: "sym-escape",
                phase: "async",
                targetDir: "/opt/evil",
                s3Url: `http://127.0.0.1:${srvPort}/x.tar`,
                compression: COMP,
                sizeBytes: 64,
              },
            ],
          }),
        )
        const rSym = await runCmd("python3", [
          LAYER_PY,
          "restore-direct",
          "--disk",
          disk,
          "--root",
          root,
          "--direct-json",
          symManifest,
          "--phase",
          "async",
        ])
        expect(rSym.status).not.toBe(0)
        expect(rSym.stderr).toContain("escapes root")
        expect(existsSync(join(outside, "evil"))).toBe(false)

        // 2. Ignored Range 200 aborts ranged restore promptly
        mode = "ignore_range"
        const rIgnored = await runCmd("python3", [
          LAYER_PY,
          "restore-url",
          "--url",
          `http://127.0.0.1:${srvPort}/ignored.tar`,
          "--compression",
          COMP,
          "--target-dir",
          join(dir, "ignored-out"),
          "--size-bytes",
          "16384",
          "--range-threshold-bytes",
          "1024",
          "--range-chunk-bytes",
          "4096",
          "--range-workers",
          "2",
        ])
        expect(rIgnored.status).not.toBe(0)
        expect(rIgnored.stderr).toContain("Range ignored")

        // 3. Corrupt stream surfaces decompress error cleanly without hanging
        mode = "corrupt"
        const rCorrupt = await runCmd("python3", [
          LAYER_PY,
          "restore-url",
          "--url",
          `http://127.0.0.1:${srvPort}/corrupt.tar`,
          "--compression",
          COMP,
          "--target-dir",
          join(dir, "corrupt-out"),
          "--size-bytes",
          "62",
        ])
        expect(rCorrupt.status).not.toBe(0)
        expect(rCorrupt.stderr).toContain("decompress")

        // 3b. Large corrupt stream hits BrokenPipeError and surfaces decompress error with zero HTTP retries
        mode = "corrupt_large"
        corruptLargeHits = 0
        const rCorruptLarge = await runCmd("python3", [
          LAYER_PY,
          "restore-url",
          "--url",
          `http://127.0.0.1:${srvPort}/corrupt-large.tar`,
          "--compression",
          COMP,
          "--target-dir",
          join(dir, "corrupt-large-out"),
          "--size-bytes",
          String(corruptLargeBody.length),
          "--range-threshold-bytes",
          String(corruptLargeBody.length * 2),
        ])
        expect(rCorruptLarge.status).not.toBe(0)
        expect(rCorruptLarge.stderr).toContain("decompress")
        expect(corruptLargeHits).toBe(1)

        // 3c. targetDir="/" on base layer leaves owned_dir empty so failure never wipes upper/ or docker/
        const rootBaseDisk = join(dir, "root-base-disk")
        mkdirSync(join(rootBaseDisk, "upper"), { recursive: true })
        mkdirSync(join(rootBaseDisk, "docker"), { recursive: true })
        writeFileSync(join(rootBaseDisk, "upper", "keep-u.txt"), "u\n")
        writeFileSync(join(rootBaseDisk, "docker", "keep-d.txt"), "d\n")
        const rootBaseManifest = join(dir, "root-base-manifest.json")
        writeFileSync(
          rootBaseManifest,
          JSON.stringify({
            layers: [
              {
                name: "base",
                phase: "sync",
                targetDir: "/",
                s3Url: `http://127.0.0.1:${srvPort}/corrupt.tar`,
                compression: COMP,
                sizeBytes: 62,
              },
            ],
          }),
        )
        const rRootBase = await runCmd("python3", [
          LAYER_PY,
          "restore-direct",
          "--disk",
          rootBaseDisk,
          "--direct-json",
          rootBaseManifest,
          "--phase",
          "sync",
        ])
        expect(rRootBase.status).not.toBe(0)
        expect(readFileSync(join(rootBaseDisk, "upper", "keep-u.txt"), "utf8")).toBe("u\n")
        expect(readFileSync(join(rootBaseDisk, "docker", "keep-d.txt"), "utf8")).toBe("d\n")

        // 4. merge preserves intra-layer hardlinks and handles read-only 0o555 dirs bottom-up
        const mDisk = join(dir, "merge-disk")
        const mDest = join(dir, "merge-dest")
        mkdirSync(join(mDisk, "base", "upper", "ro"), { recursive: true })
        mkdirSync(join(mDisk, "upper", "ro"), { recursive: true })
        writeFileSync(join(mDisk, "base", "upper", "ro", "hl-a"), "shared-inode\n")
        linkSync(join(mDisk, "base", "upper", "ro", "hl-a"), join(mDisk, "base", "upper", "ro", "hl-b"))
        writeFileSync(join(mDisk, "upper", "ro", "from-delta.txt"), "added\n")
        chmodSync(join(mDisk, "base", "upper", "ro"), 0o555)
        chmodSync(join(mDisk, "upper", "ro"), 0o555)

        const rMerge = await runCmd("python3", [LAYER_PY, "merge", "--disk", mDisk, "--dest", mDest])
        expect(rMerge.status).toBe(0)
        expect(readFileSync(join(mDest, "upper", "ro", "from-delta.txt"), "utf8")).toBe("added\n")
        expect(statSync(join(mDest, "upper", "ro", "hl-a")).ino).toBe(statSync(join(mDest, "upper", "ro", "hl-b")).ino)
        expect(statSync(join(mDest, "upper", "ro")).mode & 0o777).toBe(0o555)
      } finally {
        for (const p of [
          join(dir, "merge-disk", "base", "upper", "ro"),
          join(dir, "merge-disk", "upper", "ro"),
          join(dir, "merge-dest", "upper", "ro"),
        ]) {
          try {
            chmodSync(p, 0o755)
          } catch {}
        }
        await new Promise<void>((r) => srv.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || !hasOpenssl)(
    "launch.sh --sync-ca blocks symlink escapes, --restore-async fails closed on invalid layers, and --claim sanitizes env/modes and releases lock on failure",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-pr3-launch-"))
      try {
        // 1. --sync-ca symlink escape protection
        const outsideDir = join(dir, "outside")
        mkdirSync(outsideDir, { recursive: true })
        const outsideTarget = join(outsideDir, "host-ca.crt")
        writeFileSync(outsideTarget, "UNTOUCHED\n")

        const caKey = join(dir, "ca.key")
        const caCrt = join(dir, "ca.crt")
        expect(
          spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", caKey, "-out", caCrt, "-days", "1", "-subj", "/CN=sbx-sym-ca"]).status,
        ).toBe(0)
        const hash = spawnSync("openssl", ["x509", "-noout", "-subject_hash", "-in", caCrt], { encoding: "utf8" }).stdout.trim()

        const symRoot = join(dir, "sym-root")
        mkdirSync(join(symRoot, "etc", "ssl", "certs"), { recursive: true })
        symlinkSync(outsideTarget, join(symRoot, "etc", "ssl", "certs", "ca-certificates.crt"))
        const symRes = await runCmd("bash", [LAUNCH_SH, "--sync-ca", symRoot, caCrt, hash])
        expect(symRes.status).not.toBe(0)
        expect(readFileSync(outsideTarget, "utf8")).toBe("UNTOUCHED\n")

        const symRoot2 = join(dir, "sym-root-2")
        mkdirSync(join(symRoot2, "etc", "ssl", "certs"), { recursive: true })
        mkdirSync(join(symRoot2, "usr", "local", "share"), { recursive: true })
        writeFileSync(join(symRoot2, "etc", "ssl", "certs", "ca-certificates.crt"), "")
        symlinkSync(outsideDir, join(symRoot2, "usr", "local", "share", "ca-certificates"))
        const symRes2 = await runCmd("bash", [LAUNCH_SH, "--sync-ca", symRoot2, caCrt, hash])
        expect(symRes2.status).not.toBe(0)
        expect(existsSync(join(outsideDir, "sbx-nitro-egress.crt"))).toBe(false)

        // 2. --restore-async fails closed on invalid async entry (never writes overlay-ready)
        const aRoot = join(dir, "async-root")
        const aStatus = join(dir, "async-status")
        mkdirSync(aRoot, { recursive: true })
        const badAsyncManifest = join(dir, "bad-async-manifest.json")
        writeFileSync(
          badAsyncManifest,
          JSON.stringify({
            layers: [
              {
                name: "bad-comp",
                phase: "async",
                targetDir: "/opt/bad",
                s3Url: "https://example.com/bad.tar.lz4",
                compression: "lz4",
                sizeBytes: 128,
              },
            ],
          }),
        )
        const rAsyncBad = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore-async", aRoot, badAsyncManifest, LAYER_PY, aStatus],
          { env: { ...(process.env as Record<string, string>), SBX_ASYNC_WAIT: "1" } },
        )
        expect(rAsyncBad.status).not.toBe(0)
        expect(existsSync(join(aStatus, "overlay-failed"))).toBe(true)
        expect(existsSync(join(aStatus, "overlay-ready"))).toBe(false)

        // 3. --claim cleans up sbx-claimed on invalid JSON, filters invalid env names, and strips SUID bits
        const runDir = join(dir, "claim-run")
        const nitroDir = join(dir, "claim-nitro")
        const snapDir = join(dir, "claim-snap")
        mkdirSync(runDir, { recursive: true })
        mkdirSync(nitroDir, { recursive: true })
        mkdirSync(snapDir, { recursive: true })
        expect(spawnSync("mkfifo", [join(runDir, "sbx-claim-fifo")]).status).toBe(0)
        writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

        const env = {
          ...(process.env as Record<string, string>),
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: nitroDir,
          SBX_SNAPSHOT_DIR: snapDir,
        }
        const badClaim = await runCmd("bash", [LAUNCH_SH, "--claim"], { env, stdin: "{not-json" })
        expect(badClaim.status).toBe(1)
        expect(existsSync(join(runDir, "sbx-claimed"))).toBe(false)

        const suidBundle = encodeCompactPayload(
          new Map([["/run/sbx/tool.sh", { content: "#!/bin/sh\necho ok\n", mode: "4755" }]]),
        )
        const reader = spawn("cat", [join(runDir, "sbx-claim-fifo")], { stdio: ["ignore", "pipe", "pipe"] })
        const [goodClaim] = await Promise.all([
          runCmd("bash", [LAUNCH_SH, "--claim"], {
            env,
            stdin: JSON.stringify({
              env: { GOOD_VAR: "ok", "BAD VAR;id": "evil", "1DIGIT": "bad" },
              command: ["/run/sbx/tool.sh"],
              bundleB64: suidBundle,
            }),
          }),
          new Response(reader.stdout).text(),
        ])
        expect(goodClaim.status).toBe(0)
        const envSh = readFileSync(join(runDir, "sbx-claim-env.sh"), "utf8")
        expect(envSh).toContain("export GOOD_VAR=ok")
        expect(envSh).not.toContain("BAD VAR")
        expect(envSh).not.toContain("1DIGIT")
        expect(statSync(join(runDir, "sbx-bundle", "tool.sh")).mode & 0o7777).toBe(0o755)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "PR #65 review fixes: blob-cache selectors/reservation/framing/ports, layer.py Range/normalize/merge-root, and launch.sh RO status/targetDir/CA/claim cleanup",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-pr65-"))
      try {
        // 1. blob-cache.py source & HTTP framing/port validation checks
        const bcSrc = readFileSync(BLOB_CACHE_PY, "utf8")
        expect(bcSrc).toContain("selectors.DefaultSelector")
        expect(bcSrc).not.toContain("select.select(")

        const secret = "pr65-bc-secret"
        const bcCfg = join(dir, "bc-cfg.json")
        const bcReady = join(dir, "bc-ready")
        writeFileSync(
          bcCfg,
          JSON.stringify({
            listen: "127.0.0.1",
            port: 0,
            cache_dir: join(dir, "bc-cache"),
            max_bytes: 1024 * 1024,
            hmac_key: secret,
            ready_file: bcReady,
            allow_insecure_origin: true,
            allow_private_origin: true,
          }),
        )
        const bcProc = spawn("python3", [BLOB_CACHE_PY, bcCfg], { stdio: ["ignore", "pipe", "pipe"] })
        try {
          const bcPort = await waitReadyFile(bcReady)
          const exp = Math.floor(Date.now() / 1000) + 120
          const badPortUrl = "http://127.0.0.1:99999/blob.tar.zst"
          const getSig = signCache(secret, "GET", "overlays/badport", exp, badPortUrl)
          const rBadGet = await fetch(
            `http://127.0.0.1:${bcPort}/blobs/overlays/badport?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(badPortUrl)}`,
          )
          expect(rBadGet.status).toBe(400)

          const warmSig = signCache(secret, "WARM", "overlays/badport", exp, badPortUrl)
          const rBadWarm = await fetch(
            `http://127.0.0.1:${bcPort}/warm/overlays/badport?exp=${exp}&sig=${warmSig}`,
            { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: badPortUrl }) },
          )
          expect(rBadWarm.status).toBe(400)

          // Raw TCP framing checks: conflicting TE+CL, duplicate CL, bare-LF chunked, early 404 close
          const rawSend = (req: string): Promise<string> =>
            new Promise((resolveRaw, rejectRaw) => {
              const sock = createConnection({ host: "127.0.0.1", port: bcPort }, () => sock.write(req))
              let buf = ""
              sock.setTimeout(3000)
              sock.on("data", (d) => (buf += String(d)))
              sock.on("end", () => resolveRaw(buf))
              sock.on("timeout", () => {
                sock.destroy()
                rejectRaw(new Error(`socket timeout; partial=${buf}`))
              })
              sock.on("error", rejectRaw)
            })

          const putKey = "overlays/framing1"
          const putSig = signCache(secret, "PUT", putKey, exp)
          const putPath = `/blobs/${putKey}?exp=${exp}&sig=${putSig}`
          const conflictRes = await rawSend(
            `PUT ${putPath} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n`,
          )
          expect(conflictRes).toMatch(/^HTTP\/1\.[01] 400 /)

          const dupClRes = await rawSend(
            `PUT ${putPath} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello`,
          )
          expect(dupClRes).toMatch(/^HTTP\/1\.[01] 400 /)

          const bareLfRes = await rawSend(
            `PUT ${putPath} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n`,
          )
          expect(bareLfRes).toMatch(/^HTTP\/1\.[01] 400 /)

          const earlyPost404 = await rawSend(
            `POST /notfound HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody`,
          )
          expect(earlyPost404).toMatch(/^HTTP\/1\.[01] 404 /)
          expect(earlyPost404.toLowerCase()).toContain("connection: close")
        } finally {
          bcProc.kill("SIGTERM")
        }

        // 2. blob-cache.py unit test for pre-write LRU reservation, ENOSPC eviction, _warm_inflight isolation, and 206 missing Content-Range
        const bcUnit = await runCmd("python3", [
          "-c",
          `
import http.server, importlib.util, os, sys, tempfile, threading
spec = importlib.util.spec_from_file_location("bc", ${JSON.stringify(BLOB_CACHE_PY)})
bc = importlib.util.module_from_spec(spec)
sys.modules["bc"] = bc
spec.loader.exec_module(bc)

with tempfile.TemporaryDirectory() as d:
    store = bc.BlobStore(d, max_bytes=200, hmac_key=b"k", allow_insecure_origin=True, allow_private_origin=True)
    t1 = store.new_temp_path()
    open(t1, "wb").write(b"a" * 120)
    store.commit_temp("overlays/b1", t1, 120)
    assert store.has("overlays/b1")
    r = store.reserve_space(150)
    assert r == 150
    assert not store.has("overlays/b1"), "expected b1 evicted BEFORE writing b2"
    assert store._reserved_bytes == 150
    store.release_space(r)
    assert store._reserved_bytes == 0

    t2 = store.new_temp_path()
    open(t2, "wb").write(b"b" * 100)
    store.commit_temp("overlays/b2", t2, 100)
    assert store.evict_for_enospc(10)
    assert not store.has("overlays/b2")

    # _warm_inflight is distinct from _inflight
    flight = bc._InflightFetch("overlays/w1")
    with store._lock:
        store._warm_inflight["overlays/w1"] = flight
    assert "overlays/w1" not in store._inflight

    # Missing Content-Range on 206 must fail closed with _OriginHttpError(502)
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(206)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"abcd")
        def log_message(self, *a): pass
    srv = bc.ReusableThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        import urllib.parse
        p = urllib.parse.urlsplit(f"http://127.0.0.1:{srv.server_address[1]}/x")
        ev = threading.Event()
        fd = os.open(os.path.join(d, "out.bin"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            try:
                bc._fetch_and_pwrite_origin_range(p, "127.0.0.1", 0, 3, 10, fd, 5.0, ev)
                raise AssertionError("expected _OriginHttpError for missing Content-Range")
            except bc._OriginHttpError as e:
                assert e.status == 502
        finally:
            os.close(fd)
    finally:
        srv.shutdown()
print("BC_OK")
`,
        ])
        expect(bcUnit.status).toBe(0)
        expect(bcUnit.stdout.trim()).toBe("BC_OK")

        // 3. layer.py: Range Content-Range checks, multi-chunk 200 OK fallback to stream, malformed async fail-closed, merge-root symlink protection
        const archBytes = makeArchive({ "hello.txt": "layer-pr65-ok\n" })
        const layerUnit = await runCmd("python3", [
          "-c",
          `
import base64, http.server, importlib.util, os, socketserver, sys, tempfile, threading
spec = importlib.util.spec_from_file_location("ly", ${JSON.stringify(LAYER_PY)})
ly = importlib.util.module_from_spec(spec)
sys.modules["ly"] = ly
spec.loader.exec_module(ly)
arch = base64.b64decode(${JSON.stringify(archBytes.toString("base64"))})

# Check malformed async layer fails closed
for bad in [
    {"layers": [{"name": "x", "phase": "async", "compression": "zstd"}]},
    {"layers": [{"name": "", "phase": "async", "s3Url": "http://x"}]},
    {"layers": ["not-a-dict"]},
    {"layers": [{"name": "dup", "phase": "async", "s3Url": "http://x"}, {"name": "dup", "phase": "async", "s3Url": "http://y"}]},
]:
    try:
        ly._normalize_direct_layers(bad, "/tmp", "/tmp")
        raise AssertionError(f"expected ValueError for {bad}")
    except ValueError:
        pass

mode = "missing_cr"
class RH(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if mode == "missing_cr":
            self.send_response(206)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"abcd")
        elif mode == "bad_total":
            self.send_response(206)
            self.send_header("Content-Range", "bytes 0-3/999")
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"abcd")
        elif mode == "oversized":
            self.send_response(206)
            self.send_header("Content-Range", "bytes 0-3/10")
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"abcdef")
        elif mode == "ignore_range_200":
            self.send_response(200)
            self.send_header("Content-Length", str(len(arch)))
            self.end_headers()
            self.wfile.write(arch)
    def log_message(self, *a): pass

class LocalHTTPServer(http.server.HTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

srv = LocalHTTPServer(("127.0.0.1", 0), RH)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{srv.server_address[1]}/blob"
try:
    for bad_mode in ("missing_cr", "bad_total", "oversized"):
        mode = bad_mode
        try:
            ly._fetch_url_range(url, 0, 3, connect_timeout=2.0, read_timeout=2.0, total_size=10)
            raise AssertionError(f"expected failure for {bad_mode}")
        except RuntimeError:
            pass
    mode = "ignore_range_200"
    with tempfile.TemporaryDirectory() as out_dir:
        ly.restore_direct_url(
            url,
            ${JSON.stringify(COMP)},
            out_dir,
            part="base",
            size_bytes=len(arch),
            range_threshold=1,
            range_chunk=max(1, len(arch) // 2),
        )
        assert open(os.path.join(out_dir, "hello.txt")).read() == "layer-pr65-ok\\n"
finally:
    srv.shutdown()
print("LY_OK")
`,
        ])
        expect(layerUnit.status).toBe(0)
        expect(layerUnit.stdout.trim()).toBe("LY_OK")

        // merge-root blocks directory symlink escape & replaces file symlink safely without touching outside files
        const mrOutside = join(dir, "mr-outside")
        const mrRoot = join(dir, "mr-root")
        const mrStage = join(dir, "mr-stage")
        mkdirSync(mrOutside, { recursive: true })
        mkdirSync(mrRoot, { recursive: true })
        mkdirSync(join(mrStage, "bin"), { recursive: true })
        writeFileSync(join(mrStage, "bin", "tool"), "staged-content\n")
        const outsideVictim = join(mrOutside, "victim.txt")
        writeFileSync(outsideVictim, "UNTOUCHED\n")
        symlinkSync(mrOutside, join(mrRoot, "opt"))
        const mrFail = await runCmd("python3", [LAYER_PY, "merge-root", "--stage", mrStage, "--root", mrRoot, "--target", "/opt/ov"])
        expect(mrFail.status).not.toBe(0)
        expect(existsSync(join(mrOutside, "ov", "bin", "tool"))).toBe(false)

        const mrSafeRoot = join(dir, "mr-safe-root")
        const mrStageFile = join(dir, "mr-stage-file")
        mkdirSync(join(mrSafeRoot, "opt"), { recursive: true })
        mkdirSync(mrStageFile, { recursive: true })
        writeFileSync(join(mrStageFile, "victim.txt"), "REPLACED\n")
        symlinkSync(outsideVictim, join(mrSafeRoot, "opt", "victim.txt"))
        const mrOk = await runCmd("python3", [LAYER_PY, "merge-root", "--stage", mrStageFile, "--root", mrSafeRoot, "--target", "/opt"])
        expect(mrOk.status).toBe(0)
        expect(readFileSync(outsideVictim, "utf8")).toBe("UNTOUCHED\n")
        expect(readFileSync(join(mrSafeRoot, "opt", "victim.txt"), "utf8")).toBe("REPLACED\n")

        // 4. launch.sh source + behavior regressions
        const launchSrc = readFileSync(LAUNCH_SH, "utf8")
        expect(launchSrc).toContain('mount -o remount,ro,bind "$ROOT/run/sbx-nitro"')
        expect(launchSrc).not.toContain('mount --bind "$NITRO_DIR" "$ROOT/run/sbx-nitro"')
        expect(launchSrc).toContain('speed_time="${SBX_PULL_THROUGH_SPEED_TIME:-180}"')
        expect(launchSrc).toContain('rm -rf "$DISK/upper" "$DISK/work"')
        expect(launchSrc).toContain("sbx-claim-command.json")

        // 4a. --restore-async fails closed (and never touches outside dir) when target parent inside root becomes a symlink
        const asyncRoot = join(dir, "async-sym-root")
        const asyncStatus = join(dir, "async-sym-status")
        const asyncOutside = join(dir, "async-sym-outside")
        mkdirSync(asyncRoot, { recursive: true })
        mkdirSync(asyncOutside, { recursive: true })
        symlinkSync(asyncOutside, join(asyncRoot, "opt"))
        const asyncSrv = makeRangeServer(new Map([["/ov.tar", archBytes]]))
        const asyncPort = await asyncSrv.start()
        try {
          const asyncJson = join(dir, "async-sym.json")
          writeFileSync(
            asyncJson,
            JSON.stringify({
              layers: [{ name: "ov", phase: "async", targetDir: "/opt/ov", s3Url: `http://127.0.0.1:${asyncPort}/ov.tar`, compression: COMP, sizeBytes: archBytes.length }],
            }),
          )
          const rSym = await runCmd("bash", [LAUNCH_SH, "--restore-async", asyncRoot, asyncJson, LAYER_PY, asyncStatus], {
            env: { ...(process.env as Record<string, string>), SBX_ASYNC_WAIT: "1", SBX_DISK_DIR: join(dir, "async-disk"), SBX_RUN_DIR: join(dir, "async-run") },
          })
          expect(rSym.status).not.toBe(0)
          expect(existsSync(join(asyncStatus, "overlay-failed"))).toBe(true)
          expect(existsSync(join(asyncStatus, "overlay-ready"))).toBe(false)
          expect(existsSync(join(asyncOutside, "ov"))).toBe(false)
        } finally {
          await asyncSrv.close()
        }

        // 4b. sync base layer with targetDir="/" extracts directly to $disk and cache failure preserves sibling files on $disk
        const baseDisk = join(dir, "base-root-disk")
        mkdirSync(join(baseDisk, "upper"), { recursive: true })
        writeFileSync(join(baseDisk, "keep.txt"), "keep-me\n")
        const rootArch = makeArchive({ "base/upper/inroot.txt": "base-in-root\n" })
        const rootSrv = makeRangeServer(new Map([["/rootbase.tar", rootArch]]))
        const rootPort = await rootSrv.start()
        try {
          const rRestJson = join(dir, "base-restore-spec.json")
          writeFileSync(rRestJson, JSON.stringify({ base: { compression: COMP } }))
          const rJson = join(dir, "base-root.json")
          writeFileSync(
            rJson,
            JSON.stringify({
              layers: [
                {
                  name: "base",
                  phase: "sync",
                  targetDir: "/",
                  cacheUrl: `http://127.0.0.1:${rootPort}/missing-cache.tar`,
                  s3Url: `http://127.0.0.1:${rootPort}/rootbase.tar`,
                  compression: COMP,
                  sizeBytes: rootArch.length,
                },
              ],
            }),
          )
          const tok = join(dir, "tok")
          writeFileSync(tok, "tok")
          const rSync = await runCmd("bash", [LAUNCH_SH, "--restore", baseDisk, rRestJson, "", tok, LAYER_PY, rJson], {
            env: { ...(process.env as Record<string, string>), SBX_DISK_DIR: baseDisk },
          })
          expect(rSync.status).toBe(0)
          expect(readFileSync(join(baseDisk, "keep.txt"), "utf8")).toBe("keep-me\n")
          expect(readFileSync(join(baseDisk, "base", "upper", "inroot.txt"), "utf8")).toBe("base-in-root\n")
        } finally {
          await rootSrv.close()
        }

        // 4c. sync_egress_ca without python3 returns 2 on symlink ancestor & _sbx_safe_target_dir does not glob *
        const noPyBin = join(dir, "no-py-bin")
        mkdirSync(noPyBin, { recursive: true })
        for (const cmdName of ["bash", "mkdir", "rm", "cp", "cmp", "grep", "cat", "ln", "chmod", "mv", "pwd"]) {
          const found = spawnSync("which", [cmdName], { encoding: "utf8" }).stdout.trim()
          if (found) symlinkSync(found, join(noPyBin, cmdName))
        }
        const caSymRoot = join(dir, "ca-sym-root")
        const caOutside = join(dir, "ca-outside")
        mkdirSync(join(caSymRoot, "etc", "ssl", "certs"), { recursive: true })
        mkdirSync(join(caSymRoot, "usr", "local"), { recursive: true })
        mkdirSync(caOutside, { recursive: true })
        writeFileSync(join(caSymRoot, "etc", "ssl", "certs", "ca-certificates.crt"), "")
        symlinkSync(caOutside, join(caSymRoot, "usr", "local", "share"))
        const caPem = join(dir, "ca.pem")
        writeFileSync(caPem, "dummy-ca\n")
        const rCa = await runCmd("bash", [LAUNCH_SH, "--sync-ca", caSymRoot, caPem, "01234567"], {
          env: { PATH: noPyBin },
        })
        expect(rCa.status).toBe(2)

        const globBase = join(dir, "glob-base")
        mkdirSync(globBase, { recursive: true })
        writeFileSync(join(globBase, "match1"), "x")
        const safeTargetFn = launchSrc.slice(launchSrc.indexOf("_sbx_safe_target_dir()"), launchSrc.indexOf("_sbx_clean_dir_safe()"))
        const rNoGlob = await runCmd(
          "bash",
          ["-c", `cd ${JSON.stringify(globBase)}\n${safeTargetFn}\n_sbx_safe_target_dir ${JSON.stringify(globBase)} '*'`],
          { env: { PATH: noPyBin } },
        )
        expect(rNoGlob.status).toBe(0)
        expect(rNoGlob.stdout.trim()).toEndWith("/glob-base/*")

        // 4d. --claim with bad bundleB64 leaves zero partial secrets or claim files behind
        const cRun = join(dir, "c-run")
        const cNitro = join(dir, "c-nitro")
        const cSnap = join(dir, "c-snap")
        mkdirSync(cRun, { recursive: true })
        mkdirSync(cNitro, { recursive: true })
        mkdirSync(cSnap, { recursive: true })
        const rBadClaim = await runCmd("bash", [LAUNCH_SH, "--claim"], {
          env: { ...(process.env as Record<string, string>), SBX_RUN_DIR: cRun, SBX_NITRO_DIR: cNitro, SBX_SNAPSHOT_DIR: cSnap },
          stdin: JSON.stringify({ snapshotUrl: "http://secret-snap", token: "secret-tok", bundleB64: "not-valid-base64!!!" }),
        })
        expect(rBadClaim.status).not.toBe(0)
        expect(existsSync(join(cNitro, "snapshot-url"))).toBe(false)
        expect(existsSync(join(cSnap, "token"))).toBe(false)
        expect(existsSync(join(cRun, "sbx-claim-env.sh"))).toBe(false)
        expect(existsSync(join(cRun, "sbx-claimed"))).toBe(false)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "layer.py drains >64 KiB tar stderr without deadlock, preserves tail errors, and excludes security.selinux across layer.py and launch.sh",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-selinux-drain-"))
      try {
        const launchSrc = readFileSync(LAUNCH_SH, "utf8")
        expect(launchSrc).toContain("_SBX_TAR_XATTRS=(--xattrs --xattrs-include='*' --xattrs-exclude='security.selinux')")

        // Fake tar emitting ~150 KiB of stderr (> 64 KiB pipe capacity) to test draining & tail preservation cross-platform.
        const fakeBin = join(dir, "fake-bin")
        mkdirSync(fakeBin, { recursive: true })
        const fakeTar = join(fakeBin, "tar")
        writeFileSync(
          fakeTar,
          `#!/usr/bin/env python3
import os, sys
if "--version" in sys.argv[1:]:
    print("tar (GNU tar) 1.34")
    sys.exit(0)
while sys.stdin.buffer.read(65536):
    pass
line = b"tar: setxattrat: Cannot set 'security.selinux' extended attribute for file 'x': Operation not permitted\\n"
for _ in range(1600):
    sys.stderr.buffer.write(line)
rc = int(os.environ.get("FAKE_TAR_RC", "0"))
if rc != 0:
    sys.stderr.buffer.write(b"tar: FATAL_END_MARKER: Error is not recoverable: exiting now\\n")
sys.stderr.buffer.flush()
sys.exit(rc)
`,
        )
        chmodSync(fakeTar, 0o755)

        const smallArchiveB64 = makeArchive({ "a.txt": "ok\n" }).toString("base64")
        const outFakeOk = join(dir, "out-fake-ok")
        const outFakeErr = join(dir, "out-fake-err")
        const pyTest = `
import base64, importlib.util, io, os, threading

spec = importlib.util.spec_from_file_location("sbx_layer", ${JSON.stringify(LAYER_PY)})
layer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layer)

# 1. _tar_xattr_args includes --xattrs-exclude=security.selinux on Linux and GNU tar
layer._TAR_XATTR_ARGS = None
assert layer._tar_xattr_args() == ["--xattrs", "--xattrs-include=*", "--xattrs-exclude=security.selinux"], layer._TAR_XATTR_ARGS

# 2. _drain_stream keeps exact bytes <= limit, and preserves head + tail when > limit (including small-limit first-chunk overflow)
small_buf = bytearray()
layer._drain_stream(io.BytesIO(b"hello world"), small_buf, limit=64)
assert bytes(small_buf) == b"hello world"

r_fd, w_fd = os.pipe()
big_payload = (b"HEAD_PREFIX:" + b"W" * 131072 + b":FINAL_FATAL_TAIL_ERROR\\n")
def writer():
    with os.fdopen(w_fd, "wb") as wf:
        for i in range(0, len(big_payload), 4096):
            wf.write(big_payload[i:i+4096])
t = threading.Thread(target=writer)
t.start()
big_buf = bytearray()
with os.fdopen(r_fd, "rb") as rf:
    layer._drain_stream(rf, big_buf, limit=1024)
t.join(timeout=5)
assert not t.is_alive()
assert len(big_buf) == 1024, len(big_buf)
assert big_buf.startswith(b"HEAD_PREFIX:")
assert b"...[stderr truncated]..." in big_buf
assert big_buf.endswith(b":FINAL_FATAL_TAIL_ERROR\\n"), bytes(big_buf[-64:])

# 3. _copy_xattrs skips security.selinux while copying other xattrs
copied = {}
orig_list, orig_get, orig_set = os.listxattr, os.getxattr, os.setxattr
try:
    os.listxattr = lambda p, follow_symlinks=False: ["security.selinux", "trusted.overlay.opaque", "user.keep"]
    os.getxattr = lambda p, k, follow_symlinks=False: b"val-" + k.encode()
    os.setxattr = lambda p, k, v, follow_symlinks=False: copied.__setitem__(k, v)
    layer._copy_xattrs("/src", "/dst")
finally:
    os.listxattr, os.getxattr, os.setxattr = orig_list, orig_get, orig_set
assert "security.selinux" not in copied
assert copied == {"trusted.overlay.opaque": b"val-trusted.overlay.opaque", "user.keep": b"val-user.keep"}

# 4. _start_extract_pipeline + _finish_extract_pipeline with >150 KiB stderr from fake tar (exit 0)
archive_bytes = base64.b64decode(${JSON.stringify(smallArchiveB64)})
pipe = layer._start_extract_pipeline(${JSON.stringify(COMP)}, ${JSON.stringify(outFakeOk)})
pipe.decomp.stdin.write(archive_bytes)
layer._finish_extract_pipeline("ok-many-warnings", pipe)

# 5. Same >150 KiB stderr with non-zero exit preserves the trailing fatal line in RuntimeError
os.environ["FAKE_TAR_RC"] = "2"
pipe_err = layer._start_extract_pipeline(${JSON.stringify(COMP)}, ${JSON.stringify(outFakeErr)})
pipe_err.decomp.stdin.write(archive_bytes)
try:
    layer._finish_extract_pipeline("err-after-warnings", pipe_err)
    raise AssertionError("expected RuntimeError")
except RuntimeError as e:
    msg = str(e)
    assert "exit 2" in msg, msg
    assert "FATAL_END_MARKER" in msg, msg
`
        const fakeRes = await runCmd("python3", ["-c", pyTest], {
          env: { ...(process.env as Record<string, string>), PATH: `${fakeBin}:${process.env.PATH ?? ""}` },
        })
        expect(fakeRes.stderr).toBe("")
        expect(fakeRes.status).toBe(0)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || process.platform !== "linux")(
    "real GNU tar restore-url and launch.sh _sbx_tar_extract / archive creation exclude security.selinux and survive >64 KiB xattr warnings",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-real-selinux-"))
      const heavyTarPath = join(dir, "heavy.tar.comp")
      const selinuxOnlyTarPath = join(dir, "selinux.tar")
      const metaOut = join(dir, "xattr-support.json")

      const genPy = `
import io, json, os, subprocess, sys, tarfile

# Probe user.* xattr support on tmpdir
probe = sys.argv[4]
user_xattr_ok = False
try:
    with open(probe, "wb") as f:
        f.write(b"p")
    os.setxattr(probe, "user.probe", b"1")
    user_xattr_ok = os.getxattr(probe, "user.probe") == b"1"
except OSError:
    user_xattr_ok = False
with open(sys.argv[3], "w") as f:
    json.dump({"user_xattr_ok": user_xattr_ok}, f)

# Build heavy PAX archive (~900 files with com.apple.quarantine -> >64 KiB GNU tar stderr on Linux, plus security.selinux)
raw_heavy = io.BytesIO()
with tarfile.open(fileobj=raw_heavy, mode="w", format=tarfile.PAX_FORMAT) as tf:
    payload = b"ok\\n"
    for i in range(900):
        ti = tarfile.TarInfo(f"f{i:04d}")
        ti.size = len(payload)
        ti.mode = 0o644
        hdrs = {
            "SCHILY.xattr.com.apple.quarantine": "0083;1234;Safari;",
            "SCHILY.xattr.security.selinux": "system_u:object_r:container_file_t:s0:c1,c2",
        }
        if i == 0:
            hdrs["SCHILY.xattr.user.keep"] = "yes"
        ti.pax_headers = hdrs
        tf.addfile(ti, io.BytesIO(payload))

comp_cmd = ["zstd", "-T0", "-1", "-c"] if ${JSON.stringify(COMP)} == "zstd" else ["gzip", "-1", "-c"]
comp_res = subprocess.run(comp_cmd, input=raw_heavy.getvalue(), capture_output=True, check=True)
with open(sys.argv[1], "wb") as f:
    f.write(comp_res.stdout)

# Build selinux-only PAX archive to verify launch.sh _sbx_tar_extract emits zero warnings
with tarfile.open(sys.argv[2], mode="w", format=tarfile.PAX_FORMAT) as tf:
    for i in range(10):
        ti = tarfile.TarInfo(f"s{i:02d}")
        ti.size = 3
        ti.mode = 0o644
        hdrs = {"SCHILY.xattr.security.selinux": "system_u:object_r:container_file_t:s0:c1,c2"}
        if i == 0:
            hdrs["SCHILY.xattr.user.keep"] = "yes"
        ti.pax_headers = hdrs
        tf.addfile(ti, io.BytesIO(b"hi\\n"))
`
      const genRes = await runCmd("python3", ["-c", genPy, heavyTarPath, selinuxOnlyTarPath, metaOut, join(dir, "probe")])
      expect(genRes.status).toBe(0)
      const { user_xattr_ok: userXattrOk } = JSON.parse(readFileSync(metaOut, "utf8")) as { user_xattr_ok: boolean }

      const heavyBytes = readFileSync(heavyTarPath)
      const srv = makeRangeServer(new Map([["/heavy.tar", heavyBytes]]))
      const port = await srv.start()
      try {
        // 1. layer.py restore-url succeeds despite >64 KiB of EOPNOTSUPP warnings, and skips security.selinux
        const outLayer = join(dir, "out-layer")
        const rLayer = await runCmd("python3", [
          LAYER_PY,
          "restore-url",
          "--url",
          `http://127.0.0.1:${port}/heavy.tar`,
          "--compression",
          COMP,
          "--target-dir",
          outLayer,
          "--size-bytes",
          String(heavyBytes.length),
          "--range-threshold-bytes",
          "1024",
          "--range-chunk-bytes",
          "4096",
        ])
        expect(rLayer.status).toBe(0)
        expect(readFileSync(join(outLayer, "f0000"), "utf8")).toBe("ok\n")
        expect(readFileSync(join(outLayer, "f0899"), "utf8")).toBe("ok\n")

        const checkXattrs = await runCmd("python3", [
          "-c",
          `import os, sys
x = os.listxattr(sys.argv[1], follow_symlinks=False)
assert "security.selinux" not in x, x
if ${userXattrOk ? "True" : "False"}:
    assert os.getxattr(sys.argv[1], "user.keep", follow_symlinks=False) == b"yes", x
`,
          join(outLayer, "f0000"),
        ])
        expect(checkXattrs.status).toBe(0)

        // 2. launch.sh _sbx_tar_extract excludes security.selinux cleanly (zero stderr warnings)
        const launchSrc = readFileSync(LAUNCH_SH, "utf8")
        const tarSnippet = launchSrc.slice(launchSrc.indexOf("_SBX_TAR_XATTRS="), launchSrc.indexOf("_sbx_find_bin()"))
        const outLaunch = join(dir, "out-launch")
        mkdirSync(outLaunch, { recursive: true })
        const rLaunchExtract = await runCmd(
          "bash",
          ["-c", `${tarSnippet}\n_sbx_tar_extract ${JSON.stringify(outLaunch)}`],
          { stdin: readFileSync(selinuxOnlyTarPath) },
        )
        expect(rLaunchExtract.stderr).toBe("")
        expect(rLaunchExtract.status).toBe(0)
        expect(readFileSync(join(outLaunch, "s00"), "utf8")).toBe("hi\n")

        const checkLaunchXattrs = await runCmd("python3", [
          "-c",
          `import os, sys
x = os.listxattr(sys.argv[1], follow_symlinks=False)
assert "security.selinux" not in x, x
if ${userXattrOk ? "True" : "False"}:
    assert os.getxattr(sys.argv[1], "user.keep", follow_symlinks=False) == b"yes", x
`,
          join(outLaunch, "s00"),
        ])
        expect(checkLaunchXattrs.status).toBe(0)

        // 3. launch.sh tar creation flags omit security.selinux when present on source file
        const srcDir = join(dir, "src-create")
        mkdirSync(srcDir, { recursive: true })
        const rCreate = await runCmd("python3", [
          "-c",
          `import io, os, subprocess, sys, tarfile
src = os.path.join(sys.argv[1], "f")
with open(src, "wb") as fp:
    fp.write(b"snap\\n")
if ${userXattrOk ? "True" : "False"}:
    os.setxattr(src, "user.keep", b"yes")
try:
    os.setxattr(src, "security.selinux", b"system_u:object_r:container_file_t:s0\\x00")
except OSError:
    sys.exit(0)
tar_cmd = sys.argv[2] + '\\ntar "\${_SBX_TAR_XATTRS[@]}" --numeric-owner -cf - -C "$1" f'
out = subprocess.run(["bash", "-c", tar_cmd, "bash", sys.argv[1]], capture_output=True, check=True)
with tarfile.open(fileobj=io.BytesIO(out.stdout), mode="r:") as tf:
    pax = tf.getmembers()[0].pax_headers
    assert "SCHILY.xattr.security.selinux" not in pax, pax
    if ${userXattrOk ? "True" : "False"}:
        assert pax.get("SCHILY.xattr.user.keep") == "yes", pax
`,
          srcDir,
          tarSnippet,
        ])
        expect(rCreate.stderr).toBe("")
        expect(rCreate.status).toBe(0)
      } finally {
        await srv.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Item 2B: unpackedBytes metadata, disk fit preflight, and ENOSPC fail-fast", () => {
  test.skipIf(!hasPython)(
    "layer.py plan --shell and merge --bytes-file measure deduplicated unpacked bytes (excluding throwaway paths)",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-unpacked-plan-"))
      try {
        const disk = join(dir, "disk")
        const upper = join(disk, "upper")
        const dockerDir = join(disk, "docker")
        const baseUpper = join(disk, "base", "upper")
        const dest = join(dir, "merged")
        mkdirSync(join(upper, "work"), { recursive: true })
        mkdirSync(join(upper, "tmp"), { recursive: true })
        mkdirSync(dockerDir, { recursive: true })
        mkdirSync(baseUpper, { recursive: true })

        const aPath = join(upper, "work", "a.bin")
        const linkPath = join(upper, "work", "a-hardlink.bin")
        writeFileSync(aPath, Buffer.alloc(1200, 0x61))
        linkSync(aPath, linkPath)
        writeFileSync(join(upper, "tmp", "scratch.bin"), Buffer.alloc(9000, 0x74))
        writeFileSync(join(dockerDir, "layer.tar"), Buffer.alloc(750, 0x64))
        writeFileSync(join(baseUpper, "base.txt"), Buffer.alloc(500, 0x62))

        const planRes = await runCmd("python3", [
          LAYER_PY,
          "plan",
          "--disk",
          disk,
          "--upper-dir",
          upper,
          "--docker-dir",
          dockerDir,
          "--shell",
        ])
        expect(planRes.status).toBe(0)
        // Hardlinked file counted once (1200 bytes), tmp/ excluded (0 bytes), docker counted (750 bytes).
        expect(planRes.stdout).toContain("SBX_UPPER_BYTES=1200\n")
        expect(planRes.stdout).toContain("SBX_DOCKER_BYTES=750\n")

        const bytesOut = join(dir, "merged.bytes")
        const mergeRes = await runCmd("python3", [
          LAYER_PY,
          "merge",
          "--disk",
          disk,
          "--upper-dir",
          upper,
          "--dest",
          dest,
          "--bytes-file",
          bytesOut,
        ])
        expect(mergeRes.status).toBe(0)
        // Merged upper holds base.txt (500) + a.bin (1200).
        expect(readFileSync(bytesOut, "utf8").trim()).toBe("1700")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "snapshot-daemon.py /commit stores unpackedBytes/base.unpackedBytes/dockerUnpackedBytes in S3 manifest and returns unpackedBytes on /presign/restore",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-daemon-unpacked-"))
      const bucket = "unpacked-bucket"
      const hmacKey = randomBytes(32).toString("hex")
      const hmacFile = join(dir, "hmac.key")
      writeFileSync(hmacFile, hmacKey, { mode: 0o600 })
      const s3Objects = new Map<string, Buffer>()
      const ext = COMP === "zstd" ? "zst" : "gz"
      const baseBlob = makeArchive({ "base.txt": "hello\n" })
      const deltaBlob = makeArchive({ "delta.txt": "world\n" })
      const dockerBlob = makeArchive({ "docker.bin": "dkr\n" })
      s3Objects.set(`/${bucket}/snapshots/base-1.tar.${ext}`, baseBlob)
      s3Objects.set(`/${bucket}/snapshots/base-1.docker.tar.${ext}`, dockerBlob)

      const s3Server = createServer((req, res) => {
        const pathOnly = (req.url ?? "/").split("?")[0]!
        const chunks: Buffer[] = []
        req.on("data", (c) => chunks.push(Buffer.from(c)))
        req.on("end", () => {
          const body = Buffer.concat(chunks)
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
          res.writeHead(405)
          res.end()
        })
      })
      await new Promise<void>((r) => s3Server.listen(0, "127.0.0.1", r))
      const s3Port = (s3Server.address() as { port: number }).port

      const cfgPath = join(dir, "daemon.json")
      const readyPath = join(dir, "ready.json")
      writeFileSync(
        cfgPath,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          region: "us-west-2",
          s3_endpoint: `http://127.0.0.1:${s3Port}`,
          hmac_key_file: hmacFile,
          state_file: join(dir, "state.enc"),
          ready_file: readyPath,
        }),
      )

      const daemon = spawn("python3", [SNAPSHOT_DAEMON_PY, cfgPath], {
        env: {
          ...(process.env as Record<string, string>),
          AWS_ACCESS_KEY_ID: "AKIA_TEST",
          AWS_SECRET_ACCESS_KEY: "secret_test",
        },
        stdio: ["ignore", "pipe", "pipe"],
      })

      try {
        const deadline = Date.now() + 8000
        let readyJson: { port: number; adminPort: number } | null = null
        while (Date.now() < deadline) {
          if (existsSync(readyPath)) {
            const raw = readFileSync(readyPath, "utf8").trim()
            if (raw) {
              readyJson = JSON.parse(raw)
              break
            }
          }
          await Bun.sleep(20)
        }
        if (!readyJson) throw new Error("snapshot-daemon did not become ready")

        const sbxToken = randomBytes(16).toString("hex")
        const sessBody = JSON.stringify({
          podName: "sbx-unpacked",
          podIp: "127.0.0.1",
          boot: "b1234567",
          token: sbxToken,
          bucket,
          region: "us-west-2",
          image: "img:1",
          arch: "arm64",
          restoreBase: {
            id: "base-1",
            dataKey: `snapshots/base-1.tar.${ext}`,
            compression: COMP,
            sizeBytes: baseBlob.length,
            unpackedBytes: 5_000_000,
          },
          restoreDelta: {
            id: "delta-prev",
            dataKey: `snapshots/base-1.tar.${ext}`,
            compression: COMP,
            sizeBytes: deltaBlob.length,
            unpackedBytes: 250_000,
          },
          restoreDocker: {
            key: `snapshots/base-1.docker.tar.${ext}`,
            compression: COMP,
            sizeBytes: dockerBlob.length,
            unpackedBytes: 900_000,
            owner: "base-1",
            digest: "sha256:old",
          },
        })
        const ts = String(Math.floor(Date.now() / 1000))
        const bodyHash = createHash("sha256").update(sessBody).digest("hex")
        const sig = createHmac("sha256", hmacKey).update(`PUT\n/admin/sessions/sbx-unpacked\n${ts}\n${bodyHash}`).digest("hex")
        const putRes = await fetch(`http://127.0.0.1:${readyJson.adminPort}/admin/sessions/sbx-unpacked`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-Sbx-Timestamp": ts, "X-Sbx-Signature": sig },
          body: sessBody,
        })
        expect(putRes.status).toBe(200)

        const basePresign = (await (
          await fetch(`http://127.0.0.1:${readyJson.port}/presign/restore?part=base`, {
            headers: { "X-Sbx-Snapshot-Token": sbxToken },
          })
        ).json()) as Record<string, any>
        expect(basePresign.unpackedBytes).toBe(5_000_000)

        const deltaPresign = (await (
          await fetch(`http://127.0.0.1:${readyJson.port}/presign/restore?part=delta`, {
            headers: { "X-Sbx-Snapshot-Token": sbxToken },
          })
        ).json()) as Record<string, any>
        expect(deltaPresign.unpackedBytes).toBe(250_000)

        const dockerPresign = (await (
          await fetch(`http://127.0.0.1:${readyJson.port}/presign/restore?part=docker`, {
            headers: { "X-Sbx-Snapshot-Token": sbxToken },
          })
        ).json()) as Record<string, any>
        expect(dockerPresign.unpackedBytes).toBe(900_000)

        const snapId = "sbx-unpacked-b1234567-s1"
        const upUpper = await fetch(`http://127.0.0.1:${readyJson.port}/upload?id=${snapId}&part=upper&compression=${COMP}`, {
          method: "PUT",
          headers: { "X-Sbx-Snapshot-Token": sbxToken },
          body: deltaBlob,
        })
        expect(upUpper.status).toBe(200)

        const upDocker = await fetch(`http://127.0.0.1:${readyJson.port}/upload?id=${snapId}&part=docker&compression=${COMP}`, {
          method: "PUT",
          headers: { "X-Sbx-Snapshot-Token": sbxToken },
          body: dockerBlob,
        })
        expect(upDocker.status).toBe(200)

        const commitRes = await fetch(
          `http://127.0.0.1:${readyJson.port}/commit?id=${snapId}&kind=delta&docker=new&docker_digest=sha256:newdkr&unpacked_bytes=123456&docker_unpacked_bytes=78910`,
          { method: "POST", headers: { "X-Sbx-Snapshot-Token": sbxToken }, body: "{}" },
        )
        expect(commitRes.status).toBe(200)
        const manifestRaw = s3Objects.get(`/${bucket}/snapshots/${snapId}.json`)
        expect(manifestRaw).toBeDefined()
        const manifest = JSON.parse(manifestRaw!.toString("utf8")) as Record<string, any>
        expect(manifest.unpackedBytes).toBe(123456)
        expect(manifest.dockerUnpackedBytes).toBe(78910)
        expect(manifest.base.unpackedBytes).toBe(5_000_000)
      } finally {
        daemon.kill("SIGKILL")
        await new Promise<void>((r) => daemon.once("exit", () => r()))
        await new Promise<void>((r) => s3Server.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "layer.py check-fit, restore-direct, and launch.sh --restore fail immediately with exit 28 and 0 downloads when snapshot exceeds disk, and detect ENOSPC despite decompress SIGPIPE",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-disk-fit-"))
      const blob = makeArchive({ "upper/file.txt": "hello\n" })
      const srv = makeRangeServer(new Map([["/snap.tar", blob]]))
      const port = await srv.start()
      try {
        const disk = join(dir, "disk")
        mkdirSync(disk, { recursive: true })
        const hugeBytes = 100 * 1024 * 1024 * 1024 * 1024 // 100 TiB

        const tooBigDirect = join(dir, "too-big-direct.json")
        writeFileSync(
          tooBigDirect,
          JSON.stringify({
            base: {
              s3Url: `http://127.0.0.1:${port}/snap.tar`,
              compression: COMP,
              sizeBytes: blob.length,
              unpackedBytes: hugeBytes,
            },
          }),
        )
        const restoreJson = join(dir, "restore.json")
        writeFileSync(restoreJson, JSON.stringify({ base: { compression: COMP, unpackedBytes: hugeBytes } }))
        const tokenFile = join(dir, "token")
        writeFileSync(tokenFile, "tok")

        // 1. check-fit refuses oversized direct manifest and restore.json with exit 28
        const fitDirect = await runCmd("python3", [LAYER_PY, "check-fit", "--disk", disk, "--direct-json", tooBigDirect, "--phase", "sync"])
        expect(fitDirect.status).toBe(28)
        expect(fitDirect.stderr).toContain("raise [nitro] disk_gib")

        const fitRestore = await runCmd("python3", [LAYER_PY, "check-fit", "--disk", disk, "--restore-json", restoreJson])
        expect(fitRestore.status).toBe(28)

        // 2. layer.py restore-direct refuses before making any HTTP GET
        const rDirectFail = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--direct-json", tooBigDirect, "--phase", "sync"])
        expect(rDirectFail.status).toBe(28)
        expect(srv.requests).toBe(0)

        // 3. launch.sh --restore fails fast with exit 28 and 0 downloads when SBX_RESTORE_RETURN_ON_ERR=1
        const rLaunchFail = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore", disk, restoreJson, "", tokenFile, LAYER_PY, tooBigDirect],
          { env: { ...(process.env as Record<string, string>), SBX_RUN_DIR: join(dir, "run"), SBX_RESTORE_RETURN_ON_ERR: "1" } },
        )
        expect(rLaunchFail.status).toBe(28)
        expect(srv.requests).toBe(0)

        // 4. Succeeds cleanly when unpackedBytes fits
        const fitsDirect = join(dir, "fits-direct.json")
        writeFileSync(
          fitsDirect,
          JSON.stringify({
            base: {
              s3Url: `http://127.0.0.1:${port}/snap.tar`,
              compression: COMP,
              sizeBytes: blob.length,
              unpackedBytes: 1024,
            },
          }),
        )
        const rFitOk = await runCmd("python3", [LAYER_PY, "check-fit", "--disk", disk, "--direct-json", fitsDirect])
        expect(rFitOk.status).toBe(0)
        const rRestoreOk = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--direct-json", fitsDirect, "--phase", "sync"])
        expect(rRestoreOk.status).toBe(0)
        expect(srv.requests).toBe(1)
        expect(readFileSync(join(disk, "base", "upper", "file.txt"), "utf8")).toBe("hello\n")

        // 5. Python unit checks: _disk_available_bytes across distinct st_dev & SIGPIPE not masking ENOSPC DiskFullError, nor falling back cache -> S3
        const pyUnit = `
import importlib.util, os, subprocess, sys

spec = importlib.util.spec_from_file_location("sbx_layer_u", ${JSON.stringify(LAYER_PY)})
layer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layer)

class FakeStat:
    def __init__(self, st_dev):
        self.st_dev = st_dev
        self.st_mode = 0o040755
class FakeVfs:
    def __init__(self, f_bavail, f_frsize=4096):
        self.f_bavail = f_bavail
        self.f_frsize = f_frsize

orig_stat, orig_statvfs = os.stat, os.statvfs
try:
    os.stat = lambda p, *a, **k: FakeStat(1 if "backing" in str(p) else 2)
    os.statvfs = lambda p: FakeVfs(100) if "backing" in str(p) else FakeVfs(10_000)
    avail = layer._disk_available_bytes(${JSON.stringify(disk)}, "/tmp/backing")
    assert avail == 100 * 4096, avail
finally:
    os.stat, os.statvfs = orig_stat, orig_statvfs

class FakeProc:
    def __init__(self, rc, stdin=None):
        self._rc = rc
        self.stdin = stdin
        self.stderr = None
    def wait(self):
        return self._rc

pipe = layer._ExtractPipeline(FakeProc(141, stdin=None), FakeProc(2))
pipe.tar_err.extend(b"tar: big.bin: Cannot write: No space left on device\\n")
try:
    layer._finish_extract_pipeline("test-enospc", pipe)
    raise AssertionError("expected DiskFullError")
except layer.DiskFullError as e:
    assert "ran out of disk space" in str(e), str(e)

# Cache ENOSPC must raise DiskFullError directly without calling S3 fallback
s3_called = False
def fail_s3(*a, **k):
    global s3_called
    s3_called = True
def cache_enospc(*a, **k):
    raise layer.DiskFullError("full during cache restore")
orig_stream, orig_direct = layer._stream_url_to_tar, layer.restore_direct_url
try:
    layer._stream_url_to_tar = cache_enospc
    layer.restore_direct_url = fail_s3
    owned = ${JSON.stringify(join(dir, "owned-clean"))}
    os.makedirs(owned, exist_ok=True)
    open(os.path.join(owned, "partial"), "wb").write(b"x")
    try:
        layer._restore_direct_layer({
            "name": "base",
            "phase": "sync",
            "target_dir": owned,
            "owned_dir": owned,
            "cache_url": "http://127.0.0.1:1/cache",
            "s3_url": "http://127.0.0.1:1/s3",
            "cache_warm_url": "",
            "pull_through": False,
            "compression": "zstd",
            "size_bytes": 100,
        }, range_threshold=1024, range_chunk=1024, range_workers=1, read_timeout=5.0)
        raise AssertionError("expected DiskFullError")
    except layer.DiskFullError:
        assert not s3_called, "should not fall back to S3 on DiskFullError"
        assert os.listdir(owned) == [], os.listdir(owned)
finally:
    layer._stream_url_to_tar, layer.restore_direct_url = orig_stream, orig_direct
`
        const pyRes = await runCmd("python3", ["-c", pyUnit])
        expect(pyRes.stderr).toBe("")
        expect(pyRes.status).toBe(0)
      } finally {
        await srv.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})
