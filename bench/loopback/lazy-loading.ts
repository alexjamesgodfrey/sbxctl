import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { mkdir, readdir, readFile, stat, writeFile } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { cpus, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parseArgs } from "node:util"
import { BenchScope, getEnvInfo, getGitInfo, hasCurl, hasPython, hasZstd, runCmd, waitReadyJson, waitReadyPort } from "../lib/proc.ts"
import { formatReportTable, summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, BenchmarkReport, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const NYDUS_PY = join(GUEST_DIR, "nydus.py")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")

const NYDUS_VERSION = "v2.4.6"
const NYDUS_SHA256: Record<string, string> = {
  x64: "0647336102a9fb50490100a0bd1a6fd1ea31e063108333f3109d1881b64b08a4",
  arm64: "c23f0e87aebda171f62feecb4ed94d908dcf731be52ed5b961b667318b617164",
}
const MiB = 1024 * 1024

let cachedBenchNydusBins: { nydusd: string; nydusImage: string } | null = null

function findNydusPair(dir: string): { nydusd: string; nydusImage: string } | null {
  const nd = join(dir, "nydusd")
  const ni = join(dir, "nydus-image")
  return existsSync(nd) && existsSync(ni) ? { nydusd: nd, nydusImage: ni } : null
}

function ensureBenchNydusBins(): { nydusd: string; nydusImage: string } {
  if (cachedBenchNydusBins && existsSync(cachedBenchNydusBins.nydusd) && existsSync(cachedBenchNydusBins.nydusImage)) {
    return cachedBenchNydusBins
  }
  const envNd = process.env.SBX_NYDUSD_BIN?.trim()
  const envNi = process.env.SBX_NYDUS_IMAGE_BIN?.trim()
  if (envNd && envNi && existsSync(envNd) && existsSync(envNi)) {
    cachedBenchNydusBins = { nydusd: envNd, nydusImage: envNi }
    return cachedBenchNydusBins
  }
  const cacheDir = join(tmpdir(), `sbx-nydus-${NYDUS_VERSION}-${process.arch}`)
  for (const candDir of [
    `/tmp/nydus-${NYDUS_VERSION}/nydus-static`,
    "/usr/local/bin",
    "/usr/bin",
    join(cacheDir, "nydus-static"),
  ]) {
    const hit = findNydusPair(candDir)
    if (hit) {
      cachedBenchNydusBins = hit
      return hit
    }
  }
  const arch = process.arch === "arm64" ? "arm64" : process.arch === "x64" ? "amd64" : ""
  const sha = NYDUS_SHA256[process.arch]
  if (!arch || !sha) throw new Error(`unsupported arch for Nydus ${NYDUS_VERSION}: ${process.arch}`)
  mkdirSync(cacheDir, { recursive: true })
  const tgz = join(cacheDir, `nydus-${NYDUS_VERSION}.tgz`)
  const url = `https://github.com/dragonflyoss/nydus/releases/download/${NYDUS_VERSION}/nydus-static-${NYDUS_VERSION}-linux-${arch}.tgz`
  const dl = spawnSync("curl", ["-fsSL", url, "-o", tgz], { encoding: "utf8", timeout: 120_000 })
  if (dl.status !== 0) throw new Error(`failed downloading Nydus ${NYDUS_VERSION}: ${dl.stderr}`)
  const actual = createHash("sha256").update(readFileSync(tgz)).digest("hex")
  if (actual !== sha) {
    rmSync(tgz, { force: true })
    throw new Error(`Nydus ${NYDUS_VERSION} checksum mismatch: ${actual} !== ${sha}`)
  }
  const untar = spawnSync("tar", ["-xzf", tgz, "-C", cacheDir], { encoding: "utf8" })
  if (untar.status !== 0) throw new Error(`tar extract Nydus failed: ${untar.stderr}`)
  const extracted = findNydusPair(join(cacheDir, "nydus-static"))
  if (!extracted) throw new Error("extracted Nydus archive missing nydusd / nydus-image")
  cachedBenchNydusBins = extracted
  return extracted
}

const canMountFuseAndOverlay = (() => {
  if (process.platform !== "linux" || !existsSync("/dev/fuse")) return false
  if (typeof process.getuid === "function" && process.getuid() !== 0) return false
  try {
    const fs = readFileSync("/proc/filesystems", "utf8")
    return /\bfuse\b/.test(fs) && /\boverlay\b/.test(fs)
  } catch {
    return false
  }
})()

const signCache = (secret: string, op: string, key: string, exp: number, origin = ""): string => {
  const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
  return createHmac("sha256", secret).update(`${op}\n${key}\n${originHash}\n${exp}`).digest("hex")
}

interface S3Stats {
  readonly rangeGets: number
  readonly fullGets: number
  readonly bytesServed: number
}

interface S3ServerHandle {
  readonly s3Url: string
  readonly peerRelayBase: string
  readonly peerProxyPort: number
  readonly setDelays: (opts: { rttMs?: number; bwMBps?: number; peerRttMs?: number }) => Promise<void>
  readonly setPeerTargetPort: (port: number) => Promise<void>
  readonly resetStats: () => Promise<void>
  readonly getStats: () => Promise<S3Stats>
}

/**
 * Out-of-process Range S3 + Intra-AZ Peer relay server written in Python so simulated RTT and
 * bandwidth throttling never compete with Bun's event loop under 50-way concurrent FUSE load.
 */
async function startS3AndPeerRelayProcess(
  scope: BenchScope,
  workDir: string,
  bucket: string,
  objects: Record<string, string>,
  opts: { rttMs: number; bwMBps: number; peerRttMs: number },
): Promise<S3ServerHandle> {
  const scriptPath = join(workDir, "bench_s3_relay.py")
  const cfgPath = join(workDir, "bench_s3_cfg.json")
  const readyPath = join(workDir, "bench_s3_ready.json")

  writeFileSync(
    scriptPath,
    `import http.client, http.server, json, os, socket, sys, threading, time, urllib.parse
from socketserver import ThreadingMixIn

class FastHTTPServer(ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512

def make_s3_handler(state):
    class S3Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        def log_message(self, *args): pass
        def _send_json(self, code, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln) if ln > 0 else b"{}"
            if self.path == "/__bench/reset":
                with state["lock"]:
                    state["rangeGets"] = 0
                    state["fullGets"] = 0
                    state["bytesServed"] = 0
                self._send_json(200, {"ok": True})
                return
            if self.path == "/__bench/config":
                upd = json.loads(raw.decode("utf-8"))
                with state["lock"]:
                    for k in ("rtt_ms", "bw_mbps", "peer_rtt_ms", "peer_target_port"):
                        if k in upd and upd[k] is not None:
                            state[k] = float(upd[k]) if k != "peer_target_port" else int(upd[k])
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"error": "not found"})
        def _serve_file(self, is_head):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/__bench/stats":
                with state["lock"]:
                    snap = {
                        "rangeGets": state["rangeGets"],
                        "fullGets": state["fullGets"],
                        "bytesServed": state["bytesServed"],
                    }
                self._send_json(200, snap)
                return
            prefix = f"/{state['bucket']}/"
            key = urllib.parse.unquote(parsed.path[len(prefix):] if parsed.path.startswith(prefix) else parsed.path.lstrip("/"))
            fpath = state["objects"].get(key)
            if not fpath or not os.path.isfile(fpath):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            total = os.path.getsize(fpath)
            etag = f'"bench-{total}"'
            with state["lock"]:
                rtt_s = state["rtt_ms"] / 1000.0
                bw_bps = state["bw_mbps"] * 1024.0 * 1024.0
            if rtt_s > 0:
                time.sleep(rtt_s)
            rng = self.headers.get("Range")
            start, end = 0, max(0, total - 1)
            is_range = False
            if rng and rng.lower().startswith("bytes="):
                spec = rng[6:].strip()
                a, b = spec.split("-", 1)
                if a == "":
                    suf = int(b)
                    start = max(0, total - suf)
                    end = max(start, total - 1)
                else:
                    start = int(a)
                    end = min(total - 1, int(b)) if b else total - 1
                if total == 0 or start > end or start >= total:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{total}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                is_range = True
            length = (end - start + 1) if total > 0 else 0
            if not is_head:
                with state["lock"]:
                    if is_range:
                        state["rangeGets"] += 1
                    else:
                        state["fullGets"] += 1
            self.send_response(206 if is_range else 200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            if is_range:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if is_head or length == 0:
                return
            fd = os.open(fpath, os.O_RDONLY)
            t_xfer = time.monotonic()
            sent = 0
            chunk_sz = 262144
            try:
                while sent < length:
                    to_read = min(chunk_sz, length - sent)
                    buf = os.pread(fd, to_read, start + sent)
                    if not buf:
                        break
                    self.wfile.write(buf)
                    sent += len(buf)
                    if bw_bps > 0:
                        target_t = sent / bw_bps
                        elapsed = time.monotonic() - t_xfer
                        if target_t > elapsed:
                            time.sleep(target_t - elapsed)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            finally:
                os.close(fd)
                with state["lock"]:
                    state["bytesServed"] += sent
        def do_HEAD(self): self._serve_file(True)
        def do_GET(self): self._serve_file(False)
    return S3Handler

def make_peer_handler(state):
    class PeerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        def log_message(self, *args): pass
        def _proxy(self, method):
            with state["lock"]:
                target_port = state["peer_target_port"]
                rtt_s = state["peer_rtt_ms"] / 1000.0
            if target_port <= 0:
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if rtt_s > 0:
                time.sleep(rtt_s)
            fwd_headers = {}
            for k in ("Range", "Host"):
                v = self.headers.get(k)
                if v:
                    fwd_headers[k] = v
            conn = http.client.HTTPConnection("127.0.0.1", target_port, timeout=30)
            try:
                conn.request(method, self.path, headers=fwd_headers)
                resp = conn.getresponse()
                self.send_response(resp.status)
                for hk, hv in resp.getheaders():
                    lk = hk.lower()
                    if lk in ("transfer-encoding", "connection", "keep-alive"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                if method != "HEAD":
                    while True:
                        blk = resp.read(262144)
                        if not blk:
                            break
                        self.wfile.write(blk)
                    self.wfile.flush()
            finally:
                conn.close()
        def do_GET(self): self._proxy("GET")
        def do_HEAD(self): self._proxy("HEAD")
    return PeerHandler

def main():
    cfg = json.load(open(sys.argv[1]))
    state = {
        "bucket": cfg["bucket"],
        "objects": cfg["objects"],
        "rtt_ms": float(cfg["rtt_ms"]),
        "bw_mbps": float(cfg["bw_mbps"]),
        "peer_rtt_ms": float(cfg["peer_rtt_ms"]),
        "peer_target_port": 0,
        "rangeGets": 0,
        "fullGets": 0,
        "bytesServed": 0,
        "lock": threading.Lock(),
    }
    s3_srv = FastHTTPServer(("127.0.0.1", 0), make_s3_handler(state))
    peer_srv = FastHTTPServer(("127.0.0.1", 0), make_peer_handler(state))
    t_peer = threading.Thread(target=peer_srv.serve_forever, daemon=True)
    t_peer.start()
    tmp = cfg["ready_file"] + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"s3Port": s3_srv.server_address[1], "peerPort": peer_srv.server_address[1]}, f)
    os.replace(tmp, cfg["ready_file"])
    s3_srv.serve_forever()

if __name__ == "__main__":
    main()
`,
  )

  writeFileSync(
    cfgPath,
    JSON.stringify({
      bucket,
      objects,
      rtt_ms: opts.rttMs,
      bw_mbps: opts.bwMBps,
      peer_rtt_ms: opts.peerRttMs,
      ready_file: readyPath,
    }),
  )

  const proc = scope.trackChild(spawn("python3", [scriptPath, cfgPath], { stdio: ["ignore", "pipe", "pipe"] }))
  const ports = await waitReadyJson<{ s3Port: number; peerPort: number }>(readyPath, proc)
  const s3Url = `http://127.0.0.1:${ports.s3Port}`

  const postCfg = async (payload: Record<string, unknown>) => {
    const r = await fetch(`${s3Url}/__bench/config`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
    if (!r.ok) throw new Error(`s3 config failed: ${r.status}`)
  }

  return {
    s3Url,
    peerRelayBase: `http://127.0.0.1:${ports.peerPort}`,
    peerProxyPort: ports.peerPort,
    setDelays: ({ rttMs, bwMBps, peerRttMs }) =>
      postCfg({
        ...(rttMs !== undefined ? { rtt_ms: rttMs } : {}),
        ...(bwMBps !== undefined ? { bw_mbps: bwMBps } : {}),
        ...(peerRttMs !== undefined ? { peer_rtt_ms: peerRttMs } : {}),
      }),
    setPeerTargetPort: (port) => postCfg({ peer_target_port: port }),
    resetStats: async () => {
      const r = await fetch(`${s3Url}/__bench/reset`, { method: "POST" })
      if (!r.ok) throw new Error(`s3 reset failed: ${r.status}`)
    },
    getStats: async (): Promise<S3Stats> => {
      const r = await fetch(`${s3Url}/__bench/stats`)
      if (!r.ok) throw new Error(`s3 stats failed: ${r.status}`)
      return (await r.json()) as S3Stats
    },
  }
}

async function startBlobCacheDaemon(scope: BenchScope, dir: string, name: string, cfg: Record<string, unknown>) {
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
  const proc = scope.trackChild(spawn("python3", [BLOB_CACHE_PY, cfgPath], { stdio: ["ignore", "pipe", "pipe"] }))
  const port = await waitReadyPort(readyPath, proc)
  return { port, base: `http://127.0.0.1:${port}`, proc }
}

/**
 * Generate a realistic synthetic image tree on disk in Python (fast C I/O):
 * - ~32% compressible text/JSON/code files across nested directories
 * - ~46% incompressible binary/shared-lib blobs
 * - ~12% natural chunk duplicates (repeated dependencies / assets)
 * - ~10% sparse zero regions
 */
async function generateFixtureTree(
  dir: string,
  opts: { targetMiB: number; isOverlay?: boolean },
): Promise<{ readonly totalBytes: number; readonly sampleFiles: string[]; readonly importFiles: string[]; readonly fileCount: number }> {
  const res = await runCmd(
    "python3",
    [
      "-c",
      `import hashlib, json, os, sys
root, target_mib, is_ovl = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
os.makedirs(root, exist_ok=True)
target = target_mib * 1024 * 1024
dup_chunk = hashlib.shake_128(f"shared-dup:{is_ovl}".encode()).digest(131072)
text_unit = (("def handler(ctx): return {'ok': True, 'env': 'sbx', 'items': list(range(32))}\\n") * 1800)[:131072].encode()

written = 0
files = []
import_files = []
dirs = 48 if target_mib >= 400 else 12
for d in range(dirs):
    os.makedirs(os.path.join(root, "srv", f"pkg-{d:02d}", "lib"), exist_ok=True)

small_count = 1200 if target_mib >= 400 else 80
for i in range(small_count):
    rel = f"srv/pkg-{i % dirs:02d}/src_{i:04d}.ts"
    p = os.path.join(root, rel)
    payload = (f"// module {i}\\n" + "export const data = " + json.dumps({"idx": i, "items": list(range(60))}) + "\\n").encode()
    with open(p, "wb") as f:
        f.write(payload)
    written += len(payload)
    if i < 16:
        files.append(rel)

if not is_ovl:
    imp_dir = os.path.join(root, "srv", "imports")
    os.makedirs(imp_dir, exist_ok=True)
    for i in range(500):
        rel = f"srv/imports/mod_{i:03d}.js"
        payload = (f"export const MOD_ID = {i};\\n" + f"export const fn_{i} = (x) => x + {i};\\n" * 16).encode()
        with open(os.path.join(root, rel), "wb") as f:
            f.write(payload)
        written += len(payload)
        import_files.append(rel)

# Add a few 128 KiB shared-library assets across dirs for agent multi-chunk reads
for i in range(4):
    rel = f"srv/pkg-{(i * 7) % dirs:02d}/lib/native_{i}.so"
    p = os.path.join(root, rel)
    payload = hashlib.shake_128(f"so:{is_ovl}:{i}".encode()).digest(131072)
    with open(p, "wb") as f:
        f.write(payload)
    written += len(payload)
    files.append(rel)

if is_ovl:
    os.makedirs(os.path.join(root, "replaced"), exist_ok=True)
    with open(os.path.join(root, "replaced", "fresh.txt"), "wb") as f:
        f.write(b"fresh-overlay-file\\n")
    os.setxattr(os.path.join(root, "replaced"), b"trusted.overlay.opaque", b"y")
    os.mknod(os.path.join(root, "old-marker.txt"), 0o20000 | 0o000, os.makedev(0, 0))
    if not files:
        files.append("replaced/fresh.txt")
else:
    with open(os.path.join(root, "old-marker.txt"), "wb") as f:
        f.write(b"base-before-whiteout\\n")

idx = 0
while written < target:
    rem = target - written
    bs = min(4 * 1024 * 1024, rem) if target_mib >= 100 else min(1024 * 1024, rem)
    rel = f"srv/pkg-{idx % dirs:02d}/lib/blob_{idx:04d}.bin"
    full = os.path.join(root, rel)
    kind = idx % 10
    with open(full, "wb") as f:
        if kind < 3:
            reps, tail = divmod(bs, len(text_unit))
            for _ in range(reps): f.write(text_unit)
            if tail: f.write(text_unit[:tail])
        elif kind < 8:
            chunk_n, tail = divmod(bs, 262144)
            for r in range(chunk_n):
                if idx % 9 == 0 and r == 0:
                    f.write(dup_chunk + hashlib.shake_128(f"u:{is_ovl}:{idx}:{r}".encode()).digest(131072))
                else:
                    f.write(hashlib.shake_128(f"bin:{is_ovl}:{idx}:{r}".encode()).digest(262144))
            if tail:
                f.write(hashlib.shake_128(f"tail:{is_ovl}:{idx}".encode()).digest(tail))
        elif kind == 8:
            reps, tail = divmod(bs, len(dup_chunk))
            for _ in range(reps): f.write(dup_chunk)
            if tail: f.write(dup_chunk[:tail])
        else:
            f.write(b"HDR0")
            if bs > 8:
                f.write(b"\\0" * (bs - 8))
            f.write(b"END0")
    written += bs
    idx += 1

print(json.dumps({"totalBytes": written, "sampleFiles": files[:20], "importFiles": import_files, "fileCount": small_count + len(import_files) + 4 + idx}))
`,
      dir,
      String(opts.targetMiB),
      opts.isOverlay ? "1" : "0",
    ],
    { timeoutMs: 120_000 },
  )
  if (res.status !== 0) throw new Error(`fixture generation failed: ${res.stderr}`)
  return JSON.parse(res.stdout.trim())
}

interface PackStats {
  readonly nydusBytes: number
  readonly tarZstBytes: number
  readonly nydusMs: number
  readonly tarZstMs: number
  readonly tocSizeBytes: number
  readonly bootCompressedBytes: number
  readonly bootUncompressedBytes: number
  readonly blobDataBytes: number
}

async function packBothFormats(
  srcDir: string,
  outNydus: string,
  outTarZst: string,
  nydusImage: string,
  prefix = "",
): Promise<PackStats> {
  const metaPath = `${outNydus}.meta.json`
  const tNy = performance.now()
  const packArgs = [NYDUS_PY, "pack", "--src", srcDir, "-o", outNydus, "--nydus-image", nydusImage, "--meta-out", metaPath]
  if (prefix) packArgs.push("--prefix", prefix)
  const rNy = await runCmd("python3", packArgs, { timeoutMs: 180_000 })
  const nydusMs = performance.now() - tNy
  if (rNy.status !== 0) throw new Error(`nydus pack failed: ${rNy.stderr}`)
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as {
    sizeBytes: number
    tocSizeBytes: number
    bootCompressedBytes: number
    bootUncompressedBytes: number
    blobDataBytes: number
  }

  const tTar = performance.now()
  const compCmd = hasZstd ? `tar -cf - -C '${srcDir}' . | zstd -T4 -1 -q -o '${outTarZst}'` : `tar -czf '${outTarZst}' -C '${srcDir}' .`
  const rTar = await runCmd("bash", ["-c", compCmd], { timeoutMs: 180_000 })
  const tarZstMs = performance.now() - tTar
  if (rTar.status !== 0) throw new Error(`tar.zst pack failed: ${rTar.stderr}`)

  return {
    nydusBytes: statSync(outNydus).size,
    tarZstBytes: statSync(outTarZst).size,
    nydusMs: Math.round(nydusMs * 100) / 100,
    tarZstMs: Math.round(tarZstMs * 100) / 100,
    tocSizeBytes: meta.tocSizeBytes,
    bootCompressedBytes: meta.bootCompressedBytes,
    bootUncompressedBytes: meta.bootUncompressedBytes,
    blobDataBytes: meta.blobDataBytes,
  }
}

interface MountedSandbox {
  readonly baseMp: string
  readonly ovlMp: string
  readonly merged: string
  readonly upper: string
  readonly work: string
  readonly cacheRoot: string
  readonly pids: number[]
  readonly pidFiles: ReadonlyArray<string>
  readonly tocRtts: number
  readonly ctrlSock?: string
  readonly sharedNydusRoot?: string
  readonly ownsDaemon?: boolean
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

async function terminatePid(pid: number): Promise<void> {
  if (!Number.isInteger(pid) || pid <= 1 || !isPidAlive(pid)) return
  try {
    process.kill(pid, "SIGTERM")
  } catch {
    return
  }
  const dl = Date.now() + 1500
  while (Date.now() < dl && isPidAlive(pid)) {
    await Bun.sleep(20)
  }
  if (isPidAlive(pid)) {
    try {
      process.kill(pid, "SIGKILL")
    } catch {
      // exited
    }
  }
}

async function unmountPathsAndPids(mounts: ReadonlyArray<string>, pidFiles: ReadonlyArray<string>): Promise<void> {
  for (const mp of mounts) {
    if (!existsSync("/proc/mounts") || !readFileSync("/proc/mounts", "utf8").includes(` ${mp} `)) continue
    await runCmd("umount", [mp], { timeoutMs: 5000 }).catch(() => {})
    if (existsSync("/proc/mounts") && readFileSync("/proc/mounts", "utf8").includes(` ${mp} `)) {
      await runCmd("umount", ["-l", mp], { timeoutMs: 5000 }).catch(() => {})
    }
  }
  for (const pf of pidFiles) {
    if (!existsSync(pf)) continue
    const pid = Number(readFileSync(pf, "utf8").trim())
    rmSync(pf, { force: true })
    await terminatePid(pid)
  }
}

async function unixPostJson(socketPath: string, path: string, body: unknown, timeoutMs = 30_000): Promise<Record<string, unknown>> {
  const rawBody = Buffer.from(JSON.stringify(body), "utf8")
  return await new Promise((resolvePromise, reject) => {
    const req = httpRequest(
      {
        socketPath,
        path,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(rawBody.byteLength),
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8")
          let obj: Record<string, unknown> = {}
          try {
            obj = JSON.parse(text) as Record<string, unknown>
          } catch {
            // handled below
          }
          if (res.statusCode !== 200 || obj.ok === false) {
            reject(new Error(`unix POST ${path} (${socketPath}) failed (${res.statusCode}): ${String(obj.error ?? text)}`))
            return
          }
          resolvePromise(obj)
        })
      },
    )
    req.on("timeout", () => req.destroy(new Error(`unix POST ${path} timed out after ${timeoutMs}ms`)))
    req.on("error", reject)
    req.write(rawBody)
    req.end()
  })
}

interface StandbyNydusDaemon {
  readonly ctrlSock: string
  readonly portFile: string
  readonly pidFile: string
  readonly cfgFile: string
  readonly nydusRoot: string
  readonly nydusdPidFile: string
}

async function startStandbyNydusDaemon(scope: BenchScope, dir: string, nydusdBin: string): Promise<StandbyNydusDaemon> {
  await mkdir(dir, { recursive: true })
  const ctrlSock = join(dir, "nydus-ctrl.sock")
  const portFile = join(dir, "nydus-proxy.port")
  const pidFile = join(dir, "nydus-proxy.pid")
  const cfgFile = join(dir, "nydus-layers.json")
  const nydusRoot = join(dir, "nydus-root")
  const nydusdPidFile = join(dir, "nydusd.pid")
  await Promise.all([writeFile(cfgFile, "{}\n"), mkdir(nydusRoot, { recursive: true })])

  scope.onCleanup(async () => {
    await unixPostJson(ctrlSock, "/shutdown", {}).catch(() => {})
    await unmountPathsAndPids([nydusRoot], [nydusdPidFile, pidFile])
    rmSync(ctrlSock, { force: true })
  })

  const res = await runCmd(
    "python3",
    [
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
      nydusdBin,
      "--nydus-root",
      nydusRoot,
      "--nydusd-pid-file",
      nydusdPidFile,
      "--fuse-threads",
      "2",
      "--daemon",
    ],
    { timeoutMs: 15_000 },
  )
  if (res.status !== 0) throw new Error(`standby nydus daemon failed: ${res.stderr}`)
  return { ctrlSock, portFile, pidFile, cfgFile, nydusRoot, nydusdPidFile }
}

async function mountLazySandbox(opts: {
  scope: BenchScope
  nydusdBin: string
  sandboxDir: string
  baseUrl: string
  ovlUrl: string
  baseTocHintBytes?: number
  ovlTocHintBytes?: number
  includeRootLowerdir?: boolean
  standby?: StandbyNydusDaemon
}): Promise<{ sandbox: MountedSandbox; mountMs: number }> {
  const nydusRoot = opts.standby?.nydusRoot ?? join(opts.sandboxDir, "nydus-root")
  const baseMp = join(nydusRoot, "base")
  const ovlMp = join(nydusRoot, "overlay")
  const upper = join(opts.sandboxDir, "upper")
  const ovlWork = join(opts.sandboxDir, "work")
  const merged = join(opts.sandboxDir, "merged")
  const cacheRoot = join(opts.sandboxDir, "nydus-cache")
  const baseCache = join(cacheRoot, "base")
  const ovlCache = join(cacheRoot, "overlay")
  const readyFile = join(opts.sandboxDir, "READY")
  const basePidFile = join(opts.sandboxDir, "base.pid")
  const ovlPidFile = join(opts.sandboxDir, "ovl.pid")
  const ownsDaemon = !opts.standby
  const ctrlSock = opts.standby?.ctrlSock ?? join(opts.sandboxDir, "nydus-ctrl.sock")
  const proxyCfgFile = opts.standby?.cfgFile ?? join(opts.sandboxDir, "nydus-layers.json")
  const proxyPortFile = opts.standby?.portFile ?? join(opts.sandboxDir, "nydus-proxy.port")
  const proxyPidFile = opts.standby?.pidFile ?? join(opts.sandboxDir, "nydus-proxy.pid")
  const nydusdPidFile = opts.standby?.nydusdPidFile ?? join(opts.sandboxDir, "nydusd.pid")
  const mountReqFile = join(opts.sandboxDir, "nydus-mount-req.json")
  const mountRespFile = join(opts.sandboxDir, "nydus-mount-resp.json")
  await Promise.all([
    ...(ownsDaemon ? [mkdir(nydusRoot, { recursive: true })] : []),
    mkdir(upper, { recursive: true }),
    mkdir(ovlWork, { recursive: true }),
    mkdir(merged, { recursive: true }),
    mkdir(baseCache, { recursive: true }),
    mkdir(ovlCache, { recursive: true }),
  ])

  const cleanupPidFiles = ownsDaemon ? [nydusdPidFile, proxyPidFile] : []
  // Register cleanup BEFORE starting daemons/mounts so partial failures or SIGINT never leak mounts or processes.
  opts.scope.onCleanup(async () => {
    await unmountPathsAndPids([merged], [])
    await unixPostJson(ctrlSock, "/unmount-part", { keep_base: false }).catch(() => {})
    if (ownsDaemon) {
      await unixPostJson(ctrlSock, "/shutdown", {}).catch(() => {})
      await unmountPathsAndPids([nydusRoot], cleanupPidFiles)
      rmSync(ctrlSock, { force: true })
    }
  })

  const mountPayload = {
    keep_existing: false,
    layers: [
      {
        part: "base",
        url: opts.baseUrl,
        toc_hint: opts.baseTocHintBytes ?? 0,
        mount: baseMp,
        cache_dir: baseCache,
        pid_file: basePidFile,
        nydusd: opts.nydusdBin,
        threads: 2,
        mode: "auto",
      },
      {
        part: "overlay",
        url: opts.ovlUrl,
        toc_hint: opts.ovlTocHintBytes ?? 0,
        mount: ovlMp,
        cache_dir: ovlCache,
        pid_file: ovlPidFile,
        nydusd: opts.nydusdBin,
        threads: 2,
        mode: "auto",
      },
    ],
  }

  let tocRtts = 1
  let t0: number
  if (opts.standby) {
    t0 = performance.now()
    const mountResp = await unixPostJson(opts.standby.ctrlSock, "/mount-stack", mountPayload)
    tocRtts = typeof mountResp.tocRtts === "number" ? mountResp.tocRtts : 1
  } else {
    await Promise.all([writeFile(proxyCfgFile, "{}\n"), writeFile(mountReqFile, JSON.stringify(mountPayload))])
    t0 = performance.now()
    const dRes = await runCmd(
      "python3",
      [
        NYDUS_PY,
        "daemon",
        "--control-sock",
        ctrlSock,
        "--config-file",
        proxyCfgFile,
        "--port-file",
        proxyPortFile,
        "--pid-file",
        proxyPidFile,
        "--nydusd",
        opts.nydusdBin,
        "--nydus-root",
        nydusRoot,
        "--nydusd-pid-file",
        nydusdPidFile,
        "--fuse-threads",
        "2",
        "--mount-request",
        mountReqFile,
        "--mount-response",
        mountRespFile,
        "--daemon",
      ],
      { timeoutMs: 25_000 },
    )
    if (dRes.status !== 0) throw new Error(`nydus daemon mount failed: ${dRes.stderr}`)
    if (existsSync(mountRespFile)) {
      const mountResp = JSON.parse(readFileSync(mountRespFile, "utf8")) as { tocRtts?: number }
      tocRtts = mountResp.tocRtts ?? 1
    }
  }

  const lowerdir = opts.includeRootLowerdir ? `${ovlMp}:${baseMp}:/` : `${ovlMp}:${baseMp}`
  const mOverlay = await runCmd(
    "mount",
    ["-t", "overlay", "overlay", "-o", `lowerdir=${lowerdir},upperdir=${upper},workdir=${ovlWork}`, merged],
    { timeoutMs: 15_000 },
  )
  if (mOverlay.status !== 0) throw new Error(`mount overlay failed: ${mOverlay.stderr}`)
  await writeFile(readyFile, "ok\n")
  const mountMs = performance.now() - t0

  const pids: number[] = []
  for (const pf of cleanupPidFiles) {
    if (existsSync(pf)) {
      const pid = Number(readFileSync(pf, "utf8").trim())
      if (Number.isInteger(pid) && pid > 1) pids.push(pid)
    }
  }

  return {
    sandbox: {
      baseMp,
      ovlMp,
      merged,
      upper,
      work: ovlWork,
      cacheRoot,
      pids,
      pidFiles: cleanupPidFiles,
      tocRtts,
      ctrlSock,
      sharedNydusRoot: nydusRoot,
      ownsDaemon,
    },
    mountMs,
  }
}

async function unmountLazySandbox(sbx: MountedSandbox): Promise<void> {
  // Always unmount overlayfs before FUSE lowerdirs, then unmount RAFS sub-mounts / daemons.
  await unmountPathsAndPids([sbx.merged], [])
  if (sbx.ctrlSock && sbx.sharedNydusRoot) {
    await unixPostJson(sbx.ctrlSock, "/unmount-part", { keep_base: false }).catch(() => {})
    if (sbx.ownsDaemon) {
      await unixPostJson(sbx.ctrlSock, "/shutdown", {}).catch(() => {})
      await unmountPathsAndPids([sbx.sharedNydusRoot], sbx.pidFiles)
      for (const pid of sbx.pids) {
        await terminatePid(pid)
      }
      rmSync(sbx.ctrlSock, { force: true })
    }
    return
  }
  await unmountPathsAndPids([sbx.ovlMp, sbx.baseMp], sbx.pidFiles)
  for (const pid of sbx.pids) {
    await terminatePid(pid)
  }
}

function measureAllocatedBytesSync(dir: string): number {
  if (!existsSync(dir)) return 0
  let total = 0
  const walk = (cur: string) => {
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, ent.name)
      try {
        const st = lstatSync(full)
        total += st.blocks * 512
        if (ent.isDirectory()) walk(full)
      } catch {
        // ignore transient files
      }
    }
  }
  walk(dir)
  return total
}

async function measureDirBytes(dir: string): Promise<number> {
  return measureAllocatedBytesSync(dir)
}

async function mountEagerTarSandbox(opts: {
  scope: BenchScope
  sandboxDir: string
  baseTarUrl: string
  ovlTarUrl: string
  keepMounted?: boolean
}): Promise<{ mountMs: number; upperDir: string; mergedDir: string; diskBytes: number }> {
  const baseUpper = join(opts.sandboxDir, "base", "upper")
  const ovlTarget = join(baseUpper, "srv")
  const upper = join(opts.sandboxDir, "upper")
  const work = join(opts.sandboxDir, "work")
  const merged = join(opts.sandboxDir, "merged")
  await Promise.all([
    mkdir(baseUpper, { recursive: true }),
    mkdir(ovlTarget, { recursive: true }),
    mkdir(upper, { recursive: true }),
    mkdir(work, { recursive: true }),
    mkdir(merged, { recursive: true }),
  ])
  opts.scope.onCleanup(() => unmountPathsAndPids([merged], []))
  const decomp = hasZstd ? "zstd -d -T0 -c" : "gzip -d -c"
  const t0 = performance.now()
  const cmd = `(curl -fsSL '${opts.baseTarUrl}' | ${decomp} | tar -xf - -C '${baseUpper}') && (curl -fsSL '${opts.ovlTarUrl}' | ${decomp} | tar -xf - -C '${ovlTarget}')`
  const r1 = await runCmd("bash", ["-c", cmd], { timeoutMs: 120_000 })
  if (r1.status !== 0) throw new Error(`eager unpack failed: ${r1.stderr}`)
  const m = await runCmd("mount", ["-t", "overlay", "overlay", "-o", `lowerdir=${baseUpper},upperdir=${upper},workdir=${work}`, merged], { timeoutMs: 10_000 })
  if (m.status !== 0) throw new Error(`eager mount overlay failed: ${m.stderr}`)
  await writeFile(join(opts.sandboxDir, "READY"), "ok\n")
  const mountMs = performance.now() - t0
  const diskBytes = await measureDirBytes(baseUpper)
  if (!opts.keepMounted) {
    await unmountPathsAndPids([merged], [])
  }
  return { mountMs, upperDir: upper, mergedDir: merged, diskBytes }
}

export interface LazyLoadingBenchSummary {
  readonly full: boolean
  readonly binaryBytes: number
  readonly report: BenchmarkReport
}

export async function runLazyLoadingSuiteInternal(
  ctx: LoopbackRunContext & { readonly full?: boolean },
): Promise<BenchmarkCaseResult[]> {
  const results: BenchmarkCaseResult[] = []
  const isFull = ctx.full === true
  const baseMiB = isFull ? 500 : 64
  const ovlMiB = isFull ? 100 : 16
  const largeBaseMiB = 2048
  const largeOvlMiB = 500
  const burstN = isFull ? 50 : ctx.concurrency > 0 ? ctx.concurrency : ctx.quick ? 20 : 50

  if (process.platform !== "linux") {
    results.push({
      id: "lazy.platform-skipped",
      suite: "lazy-loading",
      mode: "loopback",
      description: `Lazy-loading loopback suite requires Linux (platform=${process.platform})`,
      wallMs: 0,
      passed: true,
      metrics: { skipped: true, platform: process.platform },
    })
    return results
  }

  if (!hasPython || !hasCurl) {
    results.push({
      id: "lazy.suite-prereqs",
      suite: "lazy-loading",
      mode: "loopback",
      description: "Prerequisites check (python3, curl)",
      wallMs: 0,
      passed: false,
      error: "python3 and curl are required for lazy-loading benchmarks",
    })
    return results
  }

  const scope = new BenchScope()
  try {
    const work = scope.mkTmpDir("sbx-bench-lazy-")
    const fixDir = join(work, "fixtures")
    const s3Dir = join(work, "s3srv")
    mkdirSync(fixDir, { recursive: true })
    mkdirSync(s3Dir, { recursive: true })

    // 1. Nydus static binary verification (zero runtime C compilation)
    let nydusdBin = ""
    let nydusImage = ""
    {
      const t0 = performance.now()
      try {
        const bins = ensureBenchNydusBins()
        nydusdBin = bins.nydusd
        nydusImage = bins.nydusImage
        const ndVer = spawnSync(nydusdBin, ["--version"], { encoding: "utf8" })
        const niVer = spawnSync(nydusImage, ["--version"], { encoding: "utf8" })
        const nydusdBytes = statSync(nydusdBin).size
        const nydusImageBytes = statSync(nydusImage).size
        const passed = ndVer.status === 0 && niVer.status === 0 && nydusdBytes > 0 && nydusImageBytes > 0
        results.push({
          id: "lazy.nydus-bins",
          suite: "lazy-loading",
          mode: "loopback",
          description: `Static Nydus ${NYDUS_VERSION} binaries (nydusd + nydus-image, zero runtime compile)`,
          wallMs: Math.round((performance.now() - t0) * 100) / 100,
          metrics: {
            nydusdMiB: Math.round((nydusdBytes / MiB) * 100) / 100,
            nydusImageMiB: Math.round((nydusImageBytes / MiB) * 100) / 100,
            runtimeCompileMs: 0,
          },
          passed,
        })
        if (!passed) return results
      } catch (err) {
        results.push({
          id: "lazy.nydus-bins",
          suite: "lazy-loading",
          mode: "loopback",
          description: `Static Nydus ${NYDUS_VERSION} binaries`,
          wallMs: Math.round((performance.now() - t0) * 100) / 100,
          passed: false,
          error: err instanceof Error ? err.message : String(err),
        })
        return results
      }
    }

    // Generate primary fixture (64 MiB + 16 MiB in quick; 500 MiB + 100 MiB in full)
    ctx.log(`generating ${baseMiB} MiB base + ${ovlMiB} MiB overlay fixtures...`)
    const baseTreeDir = join(fixDir, "base-tree")
    const ovlTreeDir = join(fixDir, "ovl-tree")
    const baseFix = await generateFixtureTree(baseTreeDir, { targetMiB: baseMiB, isOverlay: false })
    const ovlFix = await generateFixtureTree(ovlTreeDir, { targetMiB: ovlMiB, isOverlay: true })

    const baseNydus = join(fixDir, "base.nydus")
    const baseTar = join(fixDir, "base.tar.zst")
    const ovlNydus = join(fixDir, "ovl.nydus")
    const ovlTar = join(fixDir, "ovl.tar.zst")
    const basePack = await packBothFormats(baseTreeDir, baseNydus, baseTar, nydusImage)
    const ovlPack = await packBothFormats(ovlTreeDir, ovlNydus, ovlTar, nydusImage, "srv")

    let largeBasePack: PackStats | undefined
    let largeOvlPack: PackStats | undefined
    const largeBaseNydus = join(fixDir, "base2g.nydus")
    const largeBaseTar = join(fixDir, "base2g.tar.zst")
    const largeOvlNydus = join(fixDir, "ovl500m.nydus")
    const largeOvlTar = join(fixDir, "ovl500m.tar.zst")
    let largeBaseSampleFiles: string[] = []
    let largeBaseTotalBytes = 0
    let largeOvlTotalBytes = 0
    if (isFull) {
      ctx.log(`generating ${largeBaseMiB} MiB base + ${largeOvlMiB} MiB overlay fixtures...`)
      const lBaseTree = join(fixDir, "base2g-tree")
      const lOvlTree = join(fixDir, "ovl500m-tree")
      const lb = await generateFixtureTree(lBaseTree, { targetMiB: largeBaseMiB, isOverlay: false })
      const lo = await generateFixtureTree(lOvlTree, { targetMiB: largeOvlMiB, isOverlay: true })
      largeBaseSampleFiles = lb.sampleFiles
      largeBaseTotalBytes = lb.totalBytes
      largeOvlTotalBytes = lo.totalBytes
      largeBasePack = await packBothFormats(lBaseTree, largeBaseNydus, largeBaseTar, nydusImage)
      largeOvlPack = await packBothFormats(lOvlTree, largeOvlNydus, largeOvlTar, nydusImage, "srv")
      // Free uncompressed 2.5 GB source directories immediately after packing so page cache favors benchmarks.
      rmSync(lBaseTree, { recursive: true, force: true })
      rmSync(lOvlTree, { recursive: true, force: true })
    }
    rmSync(baseTreeDir, { recursive: true, force: true })
    rmSync(ovlTreeDir, { recursive: true, force: true })

    const sizeDeltaPct = Math.round(((basePack.nydusBytes - basePack.tarZstBytes) / basePack.tarZstBytes) * 1000) / 10
    results.push({
      id: "lazy.pack-and-dedup",
      suite: "lazy-loading",
      mode: "loopback",
      description: `Pack comparison Nydus RAFS v6 (--prefix srv) vs .tar.zst (${baseMiB}MB/${ovlMiB}MB${isFull ? ` & ${largeBaseMiB}MB/${largeOvlMiB}MB` : ""})`,
      wallMs: Math.round((basePack.nydusMs + ovlPack.nydusMs) * 100) / 100,
      throughput: {
        value: Math.round(((baseMiB + ovlMiB) / ((basePack.nydusMs + ovlPack.nydusMs) / 1000)) * 10) / 10,
        unit: "MiB/s",
      },
      metrics: {
        baseNydusMiB: Math.round((basePack.nydusBytes / MiB) * 100) / 100,
        baseTarZstMiB: Math.round((basePack.tarZstBytes / MiB) * 100) / 100,
        baseDeltaPct: sizeDeltaPct,
        baseTocKiB: Math.round((basePack.tocSizeBytes / 1024) * 10) / 10,
        baseBootKiB: Math.round((basePack.bootUncompressedBytes / 1024) * 10) / 10,
        ovlNydusMiB: Math.round((ovlPack.nydusBytes / MiB) * 100) / 100,
        ovlTarZstMiB: Math.round((ovlPack.tarZstBytes / MiB) * 100) / 100,
        ...(largeBasePack && largeOvlPack
          ? {
              base2gNydusMiB: Math.round((largeBasePack.nydusBytes / MiB) * 100) / 100,
              base2gTarZstMiB: Math.round((largeBasePack.tarZstBytes / MiB) * 100) / 100,
              base2gTocKiB: Math.round((largeBasePack.tocSizeBytes / 1024) * 10) / 10,
              base2gBootKiB: Math.round((largeBasePack.bootUncompressedBytes / 1024) * 10) / 10,
              ovl500mNydusMiB: Math.round((largeOvlPack.nydusBytes / MiB) * 100) / 100,
            }
          : {}),
      },
      passed: basePack.nydusBytes > 0 && basePack.tocSizeBytes > 0,
    })

    if (!canMountFuseAndOverlay) {
      results.push({
        id: "lazy.fuse-skipped",
        suite: "lazy-loading",
        mode: "loopback",
        description: "Linux /dev/fuse + overlayfs unavailable on host",
        wallMs: 0,
        passed: true,
        metrics: { skipped: true },
      })
      return results
    }

    const s3Objects: Record<string, string> = {
      "snapshots/base.nydus": baseNydus,
      "snapshots/base.tar.zst": baseTar,
      "overlays/ovl.nydus": ovlNydus,
      "overlays/ovl.tar.zst": ovlTar,
      ...(isFull
        ? {
            "snapshots/base2g.nydus": largeBaseNydus,
            "snapshots/base2g.tar.zst": largeBaseTar,
            "overlays/ovl500m.nydus": largeOvlNydus,
            "overlays/ovl500m.tar.zst": largeOvlTar,
          }
        : {}),
    }

    const bucket = "sbx-lazy-bench"
    const s3 = await startS3AndPeerRelayProcess(scope, s3Dir, bucket, s3Objects, {
      rttMs: 25,
      bwMBps: 250,
      peerRttMs: 1,
    })

    const secret = "lazy-bench-shared-hmac"
    const exp = Math.floor(Date.now() / 1000) + 1800
    const bcWarm = await startBlobCacheDaemon(scope, work, "bc-warm", {
      cache_dir: join(work, "cache-warm"),
      hmac_key: secret,
      max_bytes: 16 * 1024 * 1024 * 1024,
    })
    await s3.setPeerTargetPort(bcWarm.port)

    const mkUrl = (bcBase: string, key: string, mode: "local" | "peer" | "origin") => {
      const orig = `${s3.s3Url}/${bucket}/${key}`
      const getSig = signCache(secret, "GET", key, exp)
      if (mode === "local") return `${bcBase}/blobs/${key}?exp=${exp}&sig=${getSig}`
      const warmSig = signCache(secret, "WARM", key, exp, orig)
      const base = `${bcBase}/blobs/${key}?exp=${exp}&sig=${getSig}&origin=${encodeURIComponent(orig)}&origin_exp=${exp}&origin_sig=${warmSig}`
      if (mode === "origin") return base
      const peerUrl = `${s3.peerRelayBase}/blobs/${key}?exp=${exp}&sig=${getSig}`
      const peerSig = signCache(secret, "PEER", key, exp, peerUrl)
      return `${base}&peer=${encodeURIComponent(peerUrl)}&peer_exp=${exp}&peer_sig=${peerSig}`
    }

    // Seed bcWarm completely before timed warm/peer runs (without RTT/BW delay so setup is instant).
    await s3.setDelays({ rttMs: 0, bwMBps: 0 })
    for (const k of Object.keys(s3Objects)) {
      const warmSig = signCache(secret, "WARM:pin", k, exp, `${s3.s3Url}/${bucket}/${k}`)
      const wr = await fetch(`${bcWarm.base}/warm/${k}?exp=${exp}&sig=${warmSig}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: `${s3.s3Url}/${bucket}/${k}`, pin: true }),
      })
      if (!wr.ok) throw new Error(`warm failed for ${k}: ${wr.status}`)
    }
    const waitSeedDeadline = Date.now() + 90_000
    for (const k of Object.keys(s3Objects)) {
      while (Date.now() < waitSeedDeadline) {
        const hd = await fetch(`${mkUrl(bcWarm.base, k, "local")}`, { method: "HEAD" })
        if (hd.status === 200) break
        await Bun.sleep(25)
      }
    }
    await s3.setDelays({ rttMs: 25, bwMBps: 250, peerRttMs: 1 })

    // 3-6 (Lazy): Run all lazy benchmarks BEFORE eager tar unpack+rmSync so synchronous multi-GiB tree
    // creation/deletion does not pollute ext4 journal flush timings during lazy mounts.
    const warmSamples: number[] = []
    const peerSamples: number[] = []
    const coldSamples: number[] = []
    let lazyDiskBytes = 0
    let coldPreReadyBytes = 0
    let maxTocRtts = 1

    const baseHint = Math.max(16384, basePack.tocSizeBytes + 4096)
    const ovlHint = Math.max(16384, ovlPack.tocSizeBytes + 4096)

    const iters = isFull ? 3 : 3
    for (let i = 0; i < iters; i++) {
      const wDir = join(work, `m-warm-${i}`)
      const standbyW = await startStandbyNydusDaemon(scope, wDir, nydusdBin)
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: wDir,
        baseUrl: mkUrl(bcWarm.base, "snapshots/base.nydus", "local"),
        ovlUrl: mkUrl(bcWarm.base, "overlays/ovl.nydus", "local"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
        standby: standbyW,
      })
      warmSamples.push(mountMs)
      lazyDiskBytes = (await measureDirBytes(sandbox.upper)) + (await measureDirBytes(sandbox.cacheRoot))
      await unmountLazySandbox(sandbox)
    }

    for (let i = 0; i < iters; i++) {
      // Fresh cold peer target directory per iteration so iteration truly pulls from Peer A across 1ms RTT.
      const peerBcDir = join(work, `cache-peer-iter-${i}`)
      const bcP = await startBlobCacheDaemon(scope, work, `bc-peer-${i}`, {
        cache_dir: peerBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
        peer_port: s3.peerProxyPort,
      })
      await s3.resetStats()
      const pDir = join(work, `m-peer-${i}`)
      const standbyP = await startStandbyNydusDaemon(scope, pDir, nydusdBin)
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: pDir,
        baseUrl: mkUrl(bcP.base, "snapshots/base.nydus", "peer"),
        ovlUrl: mkUrl(bcP.base, "overlays/ovl.nydus", "peer"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
        standby: standbyP,
      })
      const st = await s3.getStats()
      if (st.fullGets !== 0 || st.rangeGets !== 0) {
        throw new Error(`expected 0 S3 hits on intra-AZ peer mount, got ${JSON.stringify(st)}`)
      }
      peerSamples.push(mountMs)
      maxTocRtts = Math.max(maxTocRtts, sandbox.tocRtts)
      await unmountLazySandbox(sandbox)
    }

    for (let i = 0; i < iters; i++) {
      const coldBcDir = join(work, `cache-cold-iter-${i}`)
      const bcC = await startBlobCacheDaemon(scope, work, `bc-cold-${i}`, {
        cache_dir: coldBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const cDir = join(work, `m-cold-${i}`)
      const standbyC = await startStandbyNydusDaemon(scope, cDir, nydusdBin)
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: cDir,
        baseUrl: mkUrl(bcC.base, "snapshots/base.nydus", "origin"),
        ovlUrl: mkUrl(bcC.base, "overlays/ovl.nydus", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
        standby: standbyC,
      })
      const st = await s3.getStats()
      coldPreReadyBytes = st.bytesServed
      coldSamples.push(mountMs)
      maxTocRtts = Math.max(maxTocRtts, sandbox.tocRtts)
      await unmountLazySandbox(sandbox)
    }

    // Also measure 1 cold-pod single-process claim (no pre-warmed standby daemon)
    let coldPodS3Ms = 0
    {
      const coldPodBcDir = join(work, "cache-cold-pod")
      const bcCp = await startBlobCacheDaemon(scope, work, "bc-cold-pod", {
        cache_dir: coldPodBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const cpDir = join(work, "m-cold-pod")
      const cp = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: cpDir,
        baseUrl: mkUrl(bcCp.base, "snapshots/base.nydus", "origin"),
        ovlUrl: mkUrl(bcCp.base, "overlays/ovl.nydus", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
      })
      coldPodS3Ms = Math.round(cp.mountMs * 10) / 10
      maxTocRtts = Math.max(maxTocRtts, cp.sandbox.tocRtts)
      await unmountLazySandbox(cp.sandbox)
    }

    const warmStats = summarizeLatencies(warmSamples)
    const peerStats = summarizeLatencies(peerSamples)
    const coldStats = summarizeLatencies(coldSamples)

    let largeWarmMs = 0
    let largePeerMs = 0
    let largeColdS3Ms = 0
    let largeEagerMs = 0
    const largeBaseHint = largeBasePack ? Math.max(16384, largeBasePack.tocSizeBytes + 4096) : undefined
    const largeOvlHint = largeOvlPack ? Math.max(16384, largeOvlPack.tocSizeBytes + 4096) : undefined
    if (isFull) {
      const w2Dir = join(work, "m2g-warm")
      const standbyW2 = await startStandbyNydusDaemon(scope, w2Dir, nydusdBin)
      const w2 = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: w2Dir,
        baseUrl: mkUrl(bcWarm.base, "snapshots/base2g.nydus", "local"),
        ovlUrl: mkUrl(bcWarm.base, "overlays/ovl500m.nydus", "local"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
        standby: standbyW2,
      })
      largeWarmMs = w2.mountMs
      await unmountLazySandbox(w2.sandbox)

      const bc2gPeer = await startBlobCacheDaemon(scope, work, "bc-peer-2g", {
        cache_dir: join(work, "cache-peer-2g"),
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
        peer_port: s3.peerProxyPort,
      })
      await s3.resetStats()
      const p2Dir = join(work, "m2g-peer")
      const standbyP2 = await startStandbyNydusDaemon(scope, p2Dir, nydusdBin)
      const p2 = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: p2Dir,
        baseUrl: mkUrl(bc2gPeer.base, "snapshots/base2g.nydus", "peer"),
        ovlUrl: mkUrl(bc2gPeer.base, "overlays/ovl500m.nydus", "peer"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
        standby: standbyP2,
      })
      const st2p = await s3.getStats()
      if (st2p.fullGets !== 0 || st2p.rangeGets !== 0) {
        throw new Error(`expected 0 S3 hits on 2G peer mount, got ${JSON.stringify(st2p)}`)
      }
      largePeerMs = p2.mountMs
      await unmountLazySandbox(p2.sandbox)

      const bc2gCold = await startBlobCacheDaemon(scope, work, "bc-cold-2g", {
        cache_dir: join(work, "cache-cold-2g"),
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const c2Dir = join(work, "m2g-cold")
      const standbyC2 = await startStandbyNydusDaemon(scope, c2Dir, nydusdBin)
      const c2 = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: c2Dir,
        baseUrl: mkUrl(bc2gCold.base, "snapshots/base2g.nydus", "origin"),
        ovlUrl: mkUrl(bc2gCold.base, "overlays/ovl500m.nydus", "origin"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
        standby: standbyC2,
      })
      largeColdS3Ms = c2.mountMs
      await unmountLazySandbox(c2.sandbox)
    }

    // 4. First-touch coding-agent workload on cold mount (walk tree + read 20 scattered files + copy-up write)
    let agentTopEntriesLen = 0
    let agentMountMs = 0
    let agentWorkMs = 0
    let agentTotalReadBytes = 0
    let agentSt = { bytesServed: 0, rangeGets: 0, fullGets: 0 }
    let agentFetchedPct = 0
    let largeWorkMs = 0
    let largeFetchedPct = 0
    let largeS3MiB = 0
    {
      const bcAgent = await startBlobCacheDaemon(scope, work, "bc-agent", {
        cache_dir: join(work, "cache-agent"),
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const aDir = join(work, "m-agent-cold")
      const standbyAgent = await startStandbyNydusDaemon(scope, aDir, nydusdBin)
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: aDir,
        baseUrl: mkUrl(bcAgent.base, "snapshots/base.nydus", "origin"),
        ovlUrl: mkUrl(bcAgent.base, "overlays/ovl.nydus", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
        standby: standbyAgent,
      })
      agentMountMs = mountMs
      const tWalk = performance.now()
      const topEntries = await readdir(join(sandbox.merged, "srv"))
      agentTopEntriesLen = topEntries.length
      let totalReadBytes = 0
      for (const sf of baseFix.sampleFiles.slice(0, 20)) {
        const data = await readFile(join(sandbox.merged, sf))
        totalReadBytes += data.length
      }
      agentTotalReadBytes = totalReadBytes
      // Verify whiteout & opaque dir semantics still hold under live merged OverlayFS
      const fresh = await readFile(join(sandbox.merged, "srv", "replaced", "fresh.txt"), "utf8")
      if (fresh !== "fresh-overlay-file\n") throw new Error("unexpected overlay opaque dir content")
      await writeFile(join(sandbox.merged, baseFix.sampleFiles[0]!), "// agent edit copy-up\n")
      agentWorkMs = performance.now() - tWalk
      agentSt = await s3.getStats()
      const totalImageBytes = baseFix.totalBytes + ovlFix.totalBytes
      agentFetchedPct = Math.round((agentSt.bytesServed / totalImageBytes) * 10000) / 100
      await unmountLazySandbox(sandbox)

      if (isFull && largeBaseSampleFiles.length > 0) {
        const bcAgent2g = await startBlobCacheDaemon(scope, work, "bc-agent-2g", {
          cache_dir: join(work, "cache-agent-2g"),
          hmac_key: secret,
          max_bytes: 16 * 1024 * 1024 * 1024,
        })
        await s3.resetStats()
        const a2Dir = join(work, "m-agent-cold-2g")
        const standbyAgent2g = await startStandbyNydusDaemon(scope, a2Dir, nydusdBin)
        const m2g = await mountLazySandbox({
          scope,
          nydusdBin,
          sandboxDir: a2Dir,
          baseUrl: mkUrl(bcAgent2g.base, "snapshots/base2g.nydus", "origin"),
          ovlUrl: mkUrl(bcAgent2g.base, "overlays/ovl500m.nydus", "origin"),
          baseTocHintBytes: largeBaseHint,
          ovlTocHintBytes: largeOvlHint,
          standby: standbyAgent2g,
        })
        const t2w = performance.now()
        await readdir(join(m2g.sandbox.merged, "srv"))
        for (const sf of largeBaseSampleFiles.slice(0, 20)) {
          await readFile(join(m2g.sandbox.merged, sf))
        }
        await writeFile(join(m2g.sandbox.merged, largeBaseSampleFiles[0]!), "// agent edit 2g\n")
        largeWorkMs = Math.round((performance.now() - t2w) * 100) / 100
        const st2 = await s3.getStats()
        const total2gBytes = largeBaseTotalBytes + largeOvlTotalBytes
        largeFetchedPct = Math.round((st2.bytesServed / total2gBytes) * 10000) / 100
        largeS3MiB = Math.round((st2.bytesServed / MiB) * 100) / 100
        await unmountLazySandbox(m2g.sandbox)
      }
    }

    // 5. Import-heavy 500-file workload (cold mount + stat/read 500 modules vs warm repeat vs eager)
    const runImportPass = async (rootDir: string, paths: ReadonlyArray<string>): Promise<number> => {
      const t0 = performance.now()
      const BATCH = 32
      for (let i = 0; i < paths.length; i += BATCH) {
        const slice = paths.slice(i, i + BATCH)
        await Promise.all(
          slice.map(async (rel) => {
            const p = join(rootDir, rel)
            await stat(p)
            await readFile(p)
          }),
        )
      }
      return performance.now() - t0
    }

    let impMountMs = 0
    let coldImportMs = 0
    let warmImportMs = 0
    let stCold = { bytesServed: 0, rangeGets: 0, fullGets: 0 }
    let stWarm = { bytesServed: 0, rangeGets: 0, fullGets: 0 }
    let coldAllocDiskKiB = 0
    {
      const impBcDir = join(work, "cache-import")
      const bcImp = await startBlobCacheDaemon(scope, work, "bc-import", {
        cache_dir: impBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const impDir = join(work, "m-import-cold")
      const standbyImp = await startStandbyNydusDaemon(scope, impDir, nydusdBin)
      const { sandbox: impSbx, mountMs: impM } = await mountLazySandbox({
        scope,
        nydusdBin,
        sandboxDir: impDir,
        baseUrl: mkUrl(bcImp.base, "snapshots/base.nydus", "origin"),
        ovlUrl: mkUrl(bcImp.base, "overlays/ovl.nydus", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
        standby: standbyImp,
      })
      impMountMs = impM
      coldImportMs = await runImportPass(impSbx.merged, baseFix.importFiles)
      stCold = await s3.getStats()
      coldAllocDiskKiB = Math.round(((await measureDirBytes(impSbx.cacheRoot)) / 1024) * 10) / 10

      await s3.resetStats()
      warmImportMs = await runImportPass(impSbx.merged, baseFix.importFiles)
      stWarm = await s3.getStats()
      await unmountLazySandbox(impSbx)
    }

    // 6. N-way (50 in --full) concurrent cold burst sharing 1 cold blob-cache + 25ms S3
    let burstWallMs = 0
    let burstLat = summarizeLatencies([], burstN)
    let burstSt = { bytesServed: 0, rangeGets: 0, fullGets: 0 }
    let avgPerSandboxKiB = 0
    {
      const burstBcDir = join(work, "cache-burst")
      const bcBurst = await startBlobCacheDaemon(scope, work, "bc-burst", {
        cache_dir: burstBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const baseBurstUrl = mkUrl(bcBurst.base, "snapshots/base.nydus", "origin")
      const ovlBurstUrl = mkUrl(bcBurst.base, "overlays/ovl.nydus", "origin")

      // Pre-start standby daemons before timing the claim burst (matches standby Nitro pod warm pool).
      const standbys = await Promise.all(
        Array.from({ length: burstN }, (_, idx) => startStandbyNydusDaemon(scope, join(work, `burst-${idx}`), nydusdBin)),
      )

      const tBurst = performance.now()
      const mounted: MountedSandbox[] = []
      const latSamples: number[] = []
      let totalPerSbxDiskBytes = 0
      const sampleCount = Math.min(5, burstN)
      try {
        const resList = await Promise.all(
          Array.from({ length: burstN }, (_, idx) =>
            mountLazySandbox({
              scope,
              nydusdBin,
              sandboxDir: join(work, `burst-${idx}`),
              baseUrl: baseBurstUrl,
              ovlUrl: ovlBurstUrl,
              baseTocHintBytes: baseHint,
              ovlTocHintBytes: ovlHint,
              standby: standbys[idx],
            }),
          ),
        )
        burstWallMs = Math.round((performance.now() - tBurst) * 100) / 100
        for (const r of resList) {
          mounted.push(r.sandbox)
          latSamples.push(r.mountMs)
        }
        for (let i = 0; i < sampleCount; i++) {
          const s = mounted[i]!
          totalPerSbxDiskBytes += (await measureDirBytes(s.upper)) + (await measureDirBytes(s.cacheRoot))
        }
      } finally {
        await Promise.all(mounted.map((s) => unmountLazySandbox(s)))
      }
      burstSt = await s3.getStats()
      burstLat = summarizeLatencies(latSamples, burstN)
      avgPerSandboxKiB = Math.round(((totalPerSbxDiskBytes / Math.max(1, sampleCount)) / 1024) * 10) / 10
    }

    // Eager baselines run last so tar unpack + recursive deletion do not contend with lazy mount/read timings.
    const eagerSamples: number[] = []
    let eagerDiskBytes = 0
    const eagerIters = 2
    for (let i = 0; i < eagerIters; i++) {
      const sDir = join(work, `eager-${i}`)
      const eg = await mountEagerTarSandbox({
        scope,
        sandboxDir: sDir,
        baseTarUrl: `${s3.s3Url}/${bucket}/snapshots/base.tar.zst`,
        ovlTarUrl: `${s3.s3Url}/${bucket}/overlays/ovl.tar.zst`,
      })
      eagerSamples.push(eg.mountMs)
      eagerDiskBytes = eg.diskBytes
      rmSync(sDir, { recursive: true, force: true })
    }
    const eagerMed = summarizeLatencies(eagerSamples).p50Ms

    const eagerImpDir = join(work, "imp-eager")
    const eagerImp = await mountEagerTarSandbox({
      scope,
      sandboxDir: eagerImpDir,
      baseTarUrl: `${s3.s3Url}/${bucket}/snapshots/base.tar.zst`,
      ovlTarUrl: `${s3.s3Url}/${bucket}/overlays/ovl.tar.zst`,
      keepMounted: true,
    })
    const eagerImportReadMs = await runImportPass(eagerImp.mergedDir, baseFix.importFiles)
    const eagerMountPlusImportMs = Math.round((eagerImp.mountMs + eagerImportReadMs) * 100) / 100
    await unmountPathsAndPids([eagerImp.mergedDir], [])
    rmSync(eagerImpDir, { recursive: true, force: true })

    if (isFull) {
      const eg2Dir = join(work, "eager-2g")
      const eg2 = await mountEagerTarSandbox({
        scope,
        sandboxDir: eg2Dir,
        baseTarUrl: `${s3.s3Url}/${bucket}/snapshots/base2g.tar.zst`,
        ovlTarUrl: `${s3.s3Url}/${bucket}/overlays/ovl500m.tar.zst`,
      })
      largeEagerMs = eg2.mountMs
      rmSync(eg2Dir, { recursive: true, force: true })
    }

    results.push(
      {
        id: "lazy.mount-to-ready",
        suite: "lazy-loading",
        mode: "loopback",
        description: "Mount-to-$READY (Eager .tar.zst vs Lazy Warm NVMe / 1ms Peer / 25ms Cold S3)",
        wallMs: coldStats.p50Ms,
        latency: warmStats,
        metrics: {
          eagerMs: eagerMed,
          warmP50Ms: warmStats.p50Ms,
          peerP50Ms: peerStats.p50Ms,
          coldS3P50Ms: coldStats.p50Ms,
          coldPodS3Ms,
          speedupWarmX: Math.round((eagerMed / Math.max(0.1, warmStats.p50Ms)) * 10) / 10,
          speedupColdX: Math.round((eagerMed / Math.max(0.1, coldStats.p50Ms)) * 10) / 10,
          tocRtts: maxTocRtts,
          preReadyS3KiB: Math.round((coldPreReadyBytes / 1024) * 10) / 10,
          eagerDiskMiB: Math.round((eagerDiskBytes / MiB) * 10) / 10,
          lazyDiskKiB: Math.round((lazyDiskBytes / 1024) * 10) / 10,
          ...(isFull
            ? {
                large2gEagerMs: Math.round(largeEagerMs * 10) / 10,
                large2gWarmMs: Math.round(largeWarmMs * 10) / 10,
                large2gPeerMs: Math.round(largePeerMs * 10) / 10,
                large2gColdS3Ms: Math.round(largeColdS3Ms * 10) / 10,
              }
            : {}),
        },
        passed: maxTocRtts === 1 && warmStats.p50Ms < eagerMed && coldStats.p50Ms < eagerMed,
      },
      {
        id: "lazy.agent-first-touch",
        suite: "lazy-loading",
        mode: "loopback",
        description: `Cold mount + tree walk (${agentTopEntriesLen} dirs) + 20 reads + copy-up edit`,
        wallMs: Math.round((agentMountMs + agentWorkMs) * 100) / 100,
        metrics: {
          mountMs: Math.round(agentMountMs * 10) / 10,
          workloadMs: Math.round(agentWorkMs * 10) / 10,
          filesRead: 20,
          readKiB: Math.round((agentTotalReadBytes / 1024) * 10) / 10,
          s3BytesMiB: Math.round((agentSt.bytesServed / MiB) * 100) / 100,
          s3RangeGets: agentSt.rangeGets,
          fetchedPct: agentFetchedPct,
          ...(isFull
            ? {
                large2gWorkloadMs: largeWorkMs,
                large2gS3MiB: largeS3MiB,
                large2gFetchedPct: largeFetchedPct,
              }
            : {}),
        },
        passed: agentSt.fullGets === 0 && agentFetchedPct < 10,
      },
      {
        id: "lazy.import-workload",
        suite: "lazy-loading",
        mode: "loopback",
        description: `Import-heavy ${baseFix.importFiles.length}-file stat+read workload (cold Nydus FUSE -> warm repeat vs eager)`,
        wallMs: Math.round((impMountMs + coldImportMs) * 100) / 100,
        metrics: {
          fileCount: baseFix.importFiles.length,
          coldMountMs: Math.round(impMountMs * 10) / 10,
          coldImportMs: Math.round(coldImportMs * 10) / 10,
          coldMountPlusImportMs: Math.round((impMountMs + coldImportMs) * 10) / 10,
          warmImportMs: Math.round(warmImportMs * 10) / 10,
          eagerImportMs: Math.round(eagerImportReadMs * 10) / 10,
          eagerMountPlusImportMs,
          coldS3MiB: Math.round((stCold.bytesServed / MiB) * 100) / 100,
          coldRangeGets: stCold.rangeGets,
          warmS3Gets: stWarm.rangeGets + stWarm.fullGets,
          coldAllocDiskKiB,
        },
        passed: baseFix.importFiles.length === 500 && stCold.fullGets === 0 && stWarm.rangeGets === 0 && stWarm.fullGets === 0,
      },
      {
        id: "lazy.burst-50",
        suite: "lazy-loading",
        mode: "loopback",
        description: `${burstN}-way concurrent cold mounts sharing 1 cold blob-cache + 25ms S3 (singleflight)`,
        wallMs: burstWallMs,
        latency: burstLat,
        throughput: {
          value: Math.round((burstN / (burstWallMs / 1000)) * 10) / 10,
          unit: "sandboxes/s",
        },
        metrics: {
          sandboxes: burstN,
          s3RangeGets: burstSt.rangeGets,
          s3FullGets: burstSt.fullGets,
          s3BytesMiB: Math.round((burstSt.bytesServed / MiB) * 100) / 100,
          perSandboxDiskKiB: avgPerSandboxKiB,
          eagerDiskSavedGiB: Math.round(((burstN * eagerDiskBytes) / (1024 * MiB)) * 100) / 100,
        },
        passed: burstLat.ok === burstN && burstSt.fullGets === 0 && burstSt.rangeGets <= 4,
      },
    )
    return results
  } finally {
    await scope.dispose()
  }
}

export const lazyLoadingSuite: LoopbackSuite = {
  name: "lazy-loading",
  description: "Nydus RAFS v6 pack/dedup, sparse blob-cache Range proxy, nydusd FUSE mount-to-$READY, first-touch, 500-file import workload, and 50-burst",
  cases: ["lazy.nydus-bins", "lazy.pack-and-dedup", "lazy.mount-to-ready", "lazy.agent-first-touch", "lazy.import-workload", "lazy.burst-50"],
  run: (ctx) => runLazyLoadingSuiteInternal(ctx),
}

if (import.meta.main) {
  const parsed = parseArgs({
    args: process.argv.slice(2),
    options: {
      full: { type: "boolean" },
      quick: { type: "boolean" },
      json: { type: "boolean" },
      concurrency: { type: "string" },
      "vpc-rtt-ms": { type: "string" },
    },
    strict: true,
  })
  const full = parsed.values.full === true
  const quick = parsed.values.quick === true || !full
  const concurrency = parsed.values.concurrency ? Number(parsed.values.concurrency) : full ? 50 : 20
  const vpcRttMs = parsed.values["vpc-rtt-ms"] ? Number(parsed.values["vpc-rtt-ms"]) : 25
  const log = (msg: string) => process.stderr.write(`${msg}\n`)

  const t0 = performance.now()
  const cases = await runLazyLoadingSuiteInternal({ full, quick, concurrency, vpcRttMs, log })
  const report: BenchmarkReport = {
    schemaVersion: 1,
    mode: "loopback",
    timestamp: new Date().toISOString(),
    git: getGitInfo(REPO_ROOT),
    env: getEnvInfo(),
    options: { suites: ["lazy-loading"], full, quick, concurrency, vpcRttMs, cpus: cpus().length },
    wallMs: Math.round((performance.now() - t0) * 100) / 100,
    cases,
  }
  if (parsed.values.json === true) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    console.log(formatReportTable(report))
    for (const c of cases) {
      console.log(`\n[${c.id}] ${JSON.stringify(c.metrics ?? {}, null, 2)}`)
    }
  }
  process.exit(cases.every((c) => c.passed) ? 0 : 1)
}
