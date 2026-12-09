import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises"
import { cpus } from "node:os"
import { join, resolve } from "node:path"
import { parseArgs } from "node:util"
import { BenchScope, getEnvInfo, getGitInfo, hasCurl, hasPython, hasZstd, runCmd, waitReadyJson, waitReadyPort } from "../lib/proc.ts"
import { formatReportTable, summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, BenchmarkReport, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const SBXIMG_PY = join(GUEST_DIR, "sbximg.py")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const LAZYFS_DIR = join(GUEST_DIR, "lazyfs")

const LAZYFS_MAX_BYTES = 450 * 1024 // 460800 bytes (< 450 KB target)
const MiB = 1024 * 1024
const hasGcc = spawnSync("gcc", ["--version"]).status === 0
const hasMake = spawnSync("make", ["--version"]).status === 0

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
): Promise<{ readonly totalBytes: number; readonly sampleFiles: string[]; readonly fileCount: number }> {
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
            # Compressible text/JSON (~30%)
            reps, tail = divmod(bs, len(text_unit))
            for _ in range(reps): f.write(text_unit)
            if tail: f.write(text_unit[:tail])
        elif kind < 8:
            # Genuine incompressible unique binary data (~48%), with occasional shared 128 KiB lib chunk
            chunk_n, tail = divmod(bs, 262144)
            for r in range(chunk_n):
                if idx % 9 == 0 and r == 0:
                    f.write(dup_chunk + hashlib.shake_128(f"u:{is_ovl}:{idx}:{r}".encode()).digest(131072))
                else:
                    f.write(hashlib.shake_128(f"bin:{is_ovl}:{idx}:{r}".encode()).digest(262144))
            if tail:
                f.write(hashlib.shake_128(f"tail:{is_ovl}:{idx}".encode()).digest(tail))
        elif kind == 8:
            # Repeated shared 128 KiB asset across distantly placed files (~10%)
            reps, tail = divmod(bs, len(dup_chunk))
            for _ in range(reps): f.write(dup_chunk)
            if tail: f.write(dup_chunk[:tail])
        else:
            # Sparse zero-heavy asset (~10%)
            f.write(b"HDR0")
            if bs > 8:
                f.write(b"\\0" * (bs - 8))
            f.write(b"END0")
    written += bs
    idx += 1

print(json.dumps({"totalBytes": written, "sampleFiles": files[:20], "fileCount": small_count + 4 + idx}))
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
  readonly sbximgBytes: number
  readonly tarZstBytes: number
  readonly sbximgMs: number
  readonly tarZstMs: number
  readonly dedupSavedChunks: number
  readonly tocCompBytes: number
  readonly chunkCount: number
  readonly inodeCount: number
}

async function packBothFormats(srcDir: string, outSbximg: string, outTarZst: string): Promise<PackStats> {
  const metaPath = `${outSbximg}.meta.json`
  const tSbx = performance.now()
  const rSbx = await runCmd(
    "python3",
    [SBXIMG_PY, "pack", "--src", srcDir, "-o", outSbximg, "--level", "1", "--workers", "4", "--meta-out", metaPath],
    { timeoutMs: 180_000 },
  )
  const sbximgMs = performance.now() - tSbx
  if (rSbx.status !== 0) throw new Error(`sbximg pack failed: ${rSbx.stderr}`)
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as {
    fileSizeBytes: number
    dedupSavedChunks: number
    tocCompBytes: number
    chunkCount: number
    inodeCount: number
  }

  const tTar = performance.now()
  const compCmd = hasZstd ? `tar -cf - -C '${srcDir}' . | zstd -T4 -1 -q -o '${outTarZst}'` : `tar -czf '${outTarZst}' -C '${srcDir}' .`
  const rTar = await runCmd("bash", ["-c", compCmd], { timeoutMs: 180_000 })
  const tarZstMs = performance.now() - tTar
  if (rTar.status !== 0) throw new Error(`tar.zst pack failed: ${rTar.stderr}`)

  return {
    sbximgBytes: statSync(outSbximg).size,
    tarZstBytes: statSync(outTarZst).size,
    sbximgMs: Math.round(sbximgMs * 100) / 100,
    tarZstMs: Math.round(tarZstMs * 100) / 100,
    dedupSavedChunks: meta.dedupSavedChunks,
    tocCompBytes: meta.tocCompBytes,
    chunkCount: meta.chunkCount,
    inodeCount: meta.inodeCount,
  }
}

interface MountedSandbox {
  readonly baseMp: string
  readonly ovlMp: string
  readonly merged: string
  readonly upper: string
  readonly work: string
  readonly pids: number[]
  readonly pidFiles: ReadonlyArray<string>
  readonly tocRtts: number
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

async function mountLazySandbox(opts: {
  scope: BenchScope
  lazyfsBin: string
  sandboxDir: string
  baseUrl: string
  ovlUrl: string
  baseTocHintBytes?: number
  ovlTocHintBytes?: number
  ovlPrefix?: string
  includeRootLowerdir?: boolean
}): Promise<{ sandbox: MountedSandbox; mountMs: number }> {
  const baseMp = join(opts.sandboxDir, "sbx-base-lazy")
  const ovlMp = join(opts.sandboxDir, "sbx-overlay-lazy")
  const upper = join(opts.sandboxDir, "upper")
  const ovlWork = join(opts.sandboxDir, "work")
  const merged = join(opts.sandboxDir, "merged")
  const readyFile = join(opts.sandboxDir, "READY")
  const basePidFile = join(opts.sandboxDir, "base.pid")
  const ovlPidFile = join(opts.sandboxDir, "ovl.pid")
  await Promise.all([
    mkdir(baseMp, { recursive: true }),
    mkdir(ovlMp, { recursive: true }),
    mkdir(upper, { recursive: true }),
    mkdir(ovlWork, { recursive: true }),
    mkdir(merged, { recursive: true }),
  ])

  // Register cleanup BEFORE starting daemons/mounts so partial failures or SIGINT never leak mounts or processes.
  opts.scope.onCleanup(() => unmountPathsAndPids([merged, ovlMp, baseMp], [ovlPidFile, basePidFile]))

  const baseHintArgs = opts.baseTocHintBytes ? ["--toc-hint", String(opts.baseTocHintBytes)] : []
  const ovlHintArgs = opts.ovlTocHintBytes ? ["--toc-hint", String(opts.ovlTocHintBytes)] : []
  const t0 = performance.now()
  const [mBase, mOvlFuse] = await Promise.all([
    runCmd(opts.lazyfsBin, ["--url", opts.baseUrl, ...baseHintArgs, "--pid-file", basePidFile, "--mount", baseMp], { timeoutMs: 25_000 }),
    runCmd(
      opts.lazyfsBin,
      ["--url", opts.ovlUrl, "--prefix", opts.ovlPrefix ?? "srv", ...ovlHintArgs, "--pid-file", ovlPidFile, "--mount", ovlMp],
      { timeoutMs: 25_000 },
    ),
  ])
  if (mBase.status !== 0) throw new Error(`sbx-lazyfs base mount failed: ${mBase.stderr}`)
  if (mOvlFuse.status !== 0) throw new Error(`sbx-lazyfs overlay mount failed: ${mOvlFuse.stderr}`)

  // Note: OverlayFS forbids using `/` directly as lowest lowerdir if a parent fs matches st_dev rules
  // in some container setups, so we include `/` only if requested and verify cleanly.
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
  for (const pf of [basePidFile, ovlPidFile]) {
    if (existsSync(pf)) {
      const pid = Number(readFileSync(pf, "utf8").trim())
      if (Number.isInteger(pid) && pid > 1) pids.push(pid)
    }
  }
  const rttM1 = /toc_rtts=(\d+)/.exec(mBase.stderr)
  const rttM2 = /toc_rtts=(\d+)/.exec(mOvlFuse.stderr)
  const tocRtts = Math.max(rttM1 ? Number(rttM1[1]) : 1, rttM2 ? Number(rttM2[1]) : 1)

  return {
    sandbox: { baseMp, ovlMp, merged, upper, work: ovlWork, pids, pidFiles: [ovlPidFile, basePidFile], tocRtts },
    mountMs,
  }
}

async function unmountLazySandbox(sbx: MountedSandbox): Promise<void> {
  // Always unmount overlayfs before FUSE lowerdirs, then terminate daemons cleanly.
  await unmountPathsAndPids([sbx.merged, sbx.ovlMp, sbx.baseMp], sbx.pidFiles)
  for (const pid of sbx.pids) {
    await terminatePid(pid)
  }
}

async function measureDirBytes(dir: string): Promise<number> {
  const res = await runCmd("du", ["-sb", dir], { timeoutMs: 10_000 })
  if (res.status !== 0) return 0
  return Number(res.stdout.trim().split(/\s+/)[0] || "0")
}

async function mountEagerTarSandbox(opts: {
  scope: BenchScope
  sandboxDir: string
  baseTarUrl: string
  ovlTarUrl: string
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
  await unmountPathsAndPids([merged], [])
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

  if (process.platform !== "linux" || !hasGcc || !hasMake) {
    results.push({
      id: "lazy.platform-skipped",
      suite: "lazy-loading",
      mode: "loopback",
      description: `Lazy-loading loopback suite requires Linux with gcc & make (platform=${process.platform})`,
      wallMs: 0,
      passed: true,
      metrics: { skipped: true, platform: process.platform, hasGcc, hasMake },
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
    const lazyfsBin = join(work, "sbx-lazyfs")
    const fixDir = join(work, "fixtures")
    const s3Dir = join(work, "s3srv")
    mkdirSync(fixDir, { recursive: true })
    mkdirSync(s3Dir, { recursive: true })

    // 1. Binary footprint check (compiled into temp dir, leaving working tree clean)
    {
      const t0 = performance.now()
      const build = await runCmd("make", ["-C", LAZYFS_DIR, `OUT=${lazyfsBin}`], { timeoutMs: 30_000 })
      const bytes = existsSync(lazyfsBin) ? statSync(lazyfsBin).size : 0
      const passed = build.status === 0 && bytes > 0 && bytes <= LAZYFS_MAX_BYTES
      results.push({
        id: "lazy.binary-size",
        suite: "lazy-loading",
        mode: "loopback",
        description: "Stripped sbx-lazyfs C11 FUSE binary footprint (< 450 KB)",
        wallMs: Math.round((performance.now() - t0) * 100) / 100,
        metrics: {
          binaryBytes: bytes,
          binaryKiB: Math.round((bytes / 1024) * 10) / 10,
          limitKiB: 450,
        },
        passed,
        ...(!passed ? { error: `sbx-lazyfs build/size check failed (${bytes} bytes): ${build.stderr}` } : {}),
      })
      if (!passed) return results
    }

    // Generate primary fixture (64 MiB + 16 MiB in quick; 500 MiB + 100 MiB in full)
    ctx.log(`generating ${baseMiB} MiB base + ${ovlMiB} MiB overlay fixtures...`)
    const baseTreeDir = join(fixDir, "base-tree")
    const ovlTreeDir = join(fixDir, "ovl-tree")
    const baseFix = await generateFixtureTree(baseTreeDir, { targetMiB: baseMiB, isOverlay: false })
    const ovlFix = await generateFixtureTree(ovlTreeDir, { targetMiB: ovlMiB, isOverlay: true })

    const baseSbximg = join(fixDir, "base.sbximg")
    const baseTar = join(fixDir, "base.tar.zst")
    const ovlSbximg = join(fixDir, "ovl.sbximg")
    const ovlTar = join(fixDir, "ovl.tar.zst")
    const basePack = await packBothFormats(baseTreeDir, baseSbximg, baseTar)
    const ovlPack = await packBothFormats(ovlTreeDir, ovlSbximg, ovlTar)

    let largeBasePack: PackStats | undefined
    let largeOvlPack: PackStats | undefined
    const largeBaseSbximg = join(fixDir, "base2g.sbximg")
    const largeBaseTar = join(fixDir, "base2g.tar.zst")
    const largeOvlSbximg = join(fixDir, "ovl500m.sbximg")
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
      largeBasePack = await packBothFormats(lBaseTree, largeBaseSbximg, largeBaseTar)
      largeOvlPack = await packBothFormats(lOvlTree, largeOvlSbximg, largeOvlTar)
      // Free uncompressed 2.5 GB source directories immediately after packing so page cache favors benchmarks.
      rmSync(lBaseTree, { recursive: true, force: true })
      rmSync(lOvlTree, { recursive: true, force: true })
    }
    rmSync(baseTreeDir, { recursive: true, force: true })
    rmSync(ovlTreeDir, { recursive: true, force: true })

    const sizeDeltaPct = Math.round(((basePack.sbximgBytes - basePack.tarZstBytes) / basePack.tarZstBytes) * 1000) / 10
    results.push({
      id: "lazy.pack-and-dedup",
      suite: "lazy-loading",
      mode: "loopback",
      description: `Pack comparison .sbximg vs .tar.zst (${baseMiB}MB/${ovlMiB}MB${isFull ? ` & ${largeBaseMiB}MB/${largeOvlMiB}MB` : ""})`,
      wallMs: Math.round((basePack.sbximgMs + ovlPack.sbximgMs) * 100) / 100,
      throughput: {
        value: Math.round(((baseMiB + ovlMiB) / ((basePack.sbximgMs + ovlPack.sbximgMs) / 1000)) * 10) / 10,
        unit: "MiB/s",
      },
      metrics: {
        baseSbximgMiB: Math.round((basePack.sbximgBytes / MiB) * 100) / 100,
        baseTarZstMiB: Math.round((basePack.tarZstBytes / MiB) * 100) / 100,
        baseDeltaPct: sizeDeltaPct,
        baseDedupSaved: basePack.dedupSavedChunks,
        baseTocKiB: Math.round((basePack.tocCompBytes / 1024) * 10) / 10,
        ovlSbximgMiB: Math.round((ovlPack.sbximgBytes / MiB) * 100) / 100,
        ovlTarZstMiB: Math.round((ovlPack.tarZstBytes / MiB) * 100) / 100,
        ...(largeBasePack && largeOvlPack
          ? {
              base2gSbximgMiB: Math.round((largeBasePack.sbximgBytes / MiB) * 100) / 100,
              base2gTarZstMiB: Math.round((largeBasePack.tarZstBytes / MiB) * 100) / 100,
              base2gDedupSaved: largeBasePack.dedupSavedChunks,
              base2gTocKiB: Math.round((largeBasePack.tocCompBytes / 1024) * 10) / 10,
              ovl500mSbximgMiB: Math.round((largeOvlPack.sbximgBytes / MiB) * 100) / 100,
            }
          : {}),
      },
      passed: basePack.sbximgBytes > 0 && basePack.tocCompBytes > 0,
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
      "snapshots/base.sbximg": baseSbximg,
      "snapshots/base.tar.zst": baseTar,
      "overlays/ovl.sbximg": ovlSbximg,
      "overlays/ovl.tar.zst": ovlTar,
      ...(isFull
        ? {
            "snapshots/base2g.sbximg": largeBaseSbximg,
            "snapshots/base2g.tar.zst": largeBaseTar,
            "overlays/ovl500m.sbximg": largeOvlSbximg,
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

    // 3. Mount-to-$READY comparison (Eager .tar.zst vs Lazy Warm / 1ms Peer / 25ms Cold S3)
    const eagerSamples: number[] = []
    let eagerDiskBytes = 0
    const eagerIters = isFull ? 2 : 2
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

    const warmSamples: number[] = []
    const peerSamples: number[] = []
    const coldSamples: number[] = []
    let lazyDiskBytes = 0
    let coldPreReadyBytes = 0
    let maxTocRtts = 1

    const baseHint = Math.max(16384, basePack.tocCompBytes + 4096)
    const ovlHint = Math.max(16384, ovlPack.tocCompBytes + 4096)

    const iters = isFull ? 3 : 3
    for (let i = 0; i < iters; i++) {
      const wDir = join(work, `m-warm-${i}`)
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: wDir,
        baseUrl: mkUrl(bcWarm.base, "snapshots/base.sbximg", "local"),
        ovlUrl: mkUrl(bcWarm.base, "overlays/ovl.sbximg", "local"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
      })
      warmSamples.push(mountMs)
      lazyDiskBytes = await measureDirBytes(sandbox.upper)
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
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: pDir,
        baseUrl: mkUrl(bcP.base, "snapshots/base.sbximg", "peer"),
        ovlUrl: mkUrl(bcP.base, "overlays/ovl.sbximg", "peer"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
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
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: cDir,
        baseUrl: mkUrl(bcC.base, "snapshots/base.sbximg", "origin"),
        ovlUrl: mkUrl(bcC.base, "overlays/ovl.sbximg", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
      })
      const st = await s3.getStats()
      coldPreReadyBytes = st.bytesServed
      coldSamples.push(mountMs)
      maxTocRtts = Math.max(maxTocRtts, sandbox.tocRtts)
      await unmountLazySandbox(sandbox)
    }

    const eagerMed = summarizeLatencies(eagerSamples).p50Ms
    const warmStats = summarizeLatencies(warmSamples)
    const peerStats = summarizeLatencies(peerSamples)
    const coldStats = summarizeLatencies(coldSamples)

    let largeWarmMs = 0
    let largePeerMs = 0
    let largeColdS3Ms = 0
    let largeEagerMs = 0
    const largeBaseHint = largeBasePack ? Math.max(16384, largeBasePack.tocCompBytes + 4096) : undefined
    const largeOvlHint = largeOvlPack ? Math.max(16384, largeOvlPack.tocCompBytes + 4096) : undefined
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

      const w2Dir = join(work, "m2g-warm")
      const w2 = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: w2Dir,
        baseUrl: mkUrl(bcWarm.base, "snapshots/base2g.sbximg", "local"),
        ovlUrl: mkUrl(bcWarm.base, "overlays/ovl500m.sbximg", "local"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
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
      const p2 = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: p2Dir,
        baseUrl: mkUrl(bc2gPeer.base, "snapshots/base2g.sbximg", "peer"),
        ovlUrl: mkUrl(bc2gPeer.base, "overlays/ovl500m.sbximg", "peer"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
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
      const c2 = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: c2Dir,
        baseUrl: mkUrl(bc2gCold.base, "snapshots/base2g.sbximg", "origin"),
        ovlUrl: mkUrl(bc2gCold.base, "overlays/ovl500m.sbximg", "origin"),
        baseTocHintBytes: largeBaseHint,
        ovlTocHintBytes: largeOvlHint,
      })
      largeColdS3Ms = c2.mountMs
      await unmountLazySandbox(c2.sandbox)
    }

    results.push({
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
    })

    // 4. First-touch coding-agent workload on cold mount (walk tree + read 20 scattered files + copy-up write)
    {
      const bcAgent = await startBlobCacheDaemon(scope, work, "bc-agent", {
        cache_dir: join(work, "cache-agent"),
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const aDir = join(work, "m-agent-cold")
      const { sandbox, mountMs } = await mountLazySandbox({
        scope,
        lazyfsBin,
        sandboxDir: aDir,
        baseUrl: mkUrl(bcAgent.base, "snapshots/base.sbximg", "origin"),
        ovlUrl: mkUrl(bcAgent.base, "overlays/ovl.sbximg", "origin"),
        baseTocHintBytes: baseHint,
        ovlTocHintBytes: ovlHint,
      })
      const tWalk = performance.now()
      const topEntries = await readdir(join(sandbox.merged, "srv"))
      let totalReadBytes = 0
      for (const sf of baseFix.sampleFiles.slice(0, 20)) {
        const data = await readFile(join(sandbox.merged, sf))
        totalReadBytes += data.length
      }
      // Verify whiteout & opaque dir semantics still hold under live merged OverlayFS
      const fresh = await readFile(join(sandbox.merged, "srv", "replaced", "fresh.txt"), "utf8")
      if (fresh !== "fresh-overlay-file\n") throw new Error("unexpected overlay opaque dir content")
      await writeFile(join(sandbox.merged, baseFix.sampleFiles[0]!), "// agent edit copy-up\n")
      const workMs = performance.now() - tWalk
      const st = await s3.getStats()
      const totalImageBytes = baseFix.totalBytes + ovlFix.totalBytes
      const fetchedPct = Math.round((st.bytesServed / totalImageBytes) * 10000) / 100
      await unmountLazySandbox(sandbox)

      let largeWorkMs = 0
      let largeFetchedPct = 0
      let largeS3MiB = 0
      if (isFull && largeBaseSampleFiles.length > 0) {
        const bcAgent2g = await startBlobCacheDaemon(scope, work, "bc-agent-2g", {
          cache_dir: join(work, "cache-agent-2g"),
          hmac_key: secret,
          max_bytes: 16 * 1024 * 1024 * 1024,
        })
        await s3.resetStats()
        const a2Dir = join(work, "m-agent-cold-2g")
        const m2g = await mountLazySandbox({
          scope,
          lazyfsBin,
          sandboxDir: a2Dir,
          baseUrl: mkUrl(bcAgent2g.base, "snapshots/base2g.sbximg", "origin"),
          ovlUrl: mkUrl(bcAgent2g.base, "overlays/ovl500m.sbximg", "origin"),
          baseTocHintBytes: largeBaseHint,
          ovlTocHintBytes: largeOvlHint,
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

      results.push({
        id: "lazy.agent-first-touch",
        suite: "lazy-loading",
        mode: "loopback",
        description: `Cold mount + tree walk (${topEntries.length} dirs) + 20 reads + copy-up edit`,
        wallMs: Math.round((mountMs + workMs) * 100) / 100,
        metrics: {
          mountMs: Math.round(mountMs * 10) / 10,
          workloadMs: Math.round(workMs * 10) / 10,
          filesRead: 20,
          readKiB: Math.round((totalReadBytes / 1024) * 10) / 10,
          s3BytesMiB: Math.round((st.bytesServed / MiB) * 100) / 100,
          s3RangeGets: st.rangeGets,
          fetchedPct,
          ...(isFull
            ? {
                large2gWorkloadMs: largeWorkMs,
                large2gS3MiB: largeS3MiB,
                large2gFetchedPct: largeFetchedPct,
              }
            : {}),
        },
        passed: st.fullGets === 0 && fetchedPct < 10,
      })
    }

    // 5. N-way (50 in --full) concurrent cold burst sharing 1 cold blob-cache + 25ms S3
    {
      const burstBcDir = join(work, "cache-burst")
      const bcBurst = await startBlobCacheDaemon(scope, work, "bc-burst", {
        cache_dir: burstBcDir,
        hmac_key: secret,
        max_bytes: 16 * 1024 * 1024 * 1024,
      })
      await s3.resetStats()
      const baseBurstUrl = mkUrl(bcBurst.base, "snapshots/base.sbximg", "origin")
      const ovlBurstUrl = mkUrl(bcBurst.base, "overlays/ovl.sbximg", "origin")

      const tBurst = performance.now()
      const mounted: MountedSandbox[] = []
      const latSamples: number[] = []
      let burstWallMs = 0
      try {
        const resList = await Promise.all(
          Array.from({ length: burstN }, (_, idx) =>
            mountLazySandbox({
              scope,
              lazyfsBin,
              sandboxDir: join(work, `burst-${idx}`),
              baseUrl: baseBurstUrl,
              ovlUrl: ovlBurstUrl,
              baseTocHintBytes: baseHint,
              ovlTocHintBytes: ovlHint,
            }),
          ),
        )
        burstWallMs = Math.round((performance.now() - tBurst) * 100) / 100
        for (const r of resList) {
          mounted.push(r.sandbox)
          latSamples.push(r.mountMs)
        }
      } finally {
        await Promise.all(mounted.map((s) => unmountLazySandbox(s)))
      }
      const st = await s3.getStats()
      const lat = summarizeLatencies(latSamples, burstN)

      let totalUpperBytes = 0
      for (let i = 0; i < Math.min(5, burstN); i++) {
        totalUpperBytes += await measureDirBytes(join(work, `burst-${i}`, "upper"))
      }
      const avgPerSandboxKiB = Math.round(((totalUpperBytes / Math.min(5, burstN)) / 1024) * 10) / 10

      results.push({
        id: "lazy.burst-50",
        suite: "lazy-loading",
        mode: "loopback",
        description: `${burstN}-way concurrent cold mounts sharing 1 cold blob-cache + 25ms S3 (singleflight)`,
        wallMs: burstWallMs,
        latency: lat,
        throughput: {
          value: Math.round((burstN / (burstWallMs / 1000)) * 10) / 10,
          unit: "sandboxes/s",
        },
        metrics: {
          sandboxes: burstN,
          s3RangeGets: st.rangeGets,
          s3FullGets: st.fullGets,
          s3BytesMiB: Math.round((st.bytesServed / MiB) * 100) / 100,
          perSandboxDiskKiB: avgPerSandboxKiB,
          eagerDiskSavedGiB: Math.round(((burstN * eagerDiskBytes) / (1024 * MiB)) * 100) / 100,
        },
        passed: lat.ok === burstN && st.fullGets === 0 && st.rangeGets <= 4,
      })
    }
    return results
  } finally {
    await scope.dispose()
  }
}

export const lazyLoadingSuite: LoopbackSuite = {
  name: "lazy-loading",
  description: "SBXIMG1 pack/dedup, sparse blob-cache Range proxy, sbx-lazyfs FUSE mount-to-$READY, first-touch, and 50-burst",
  cases: ["lazy.binary-size", "lazy.pack-and-dedup", "lazy.mount-to-ready", "lazy.agent-first-touch", "lazy.burst-50"],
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
