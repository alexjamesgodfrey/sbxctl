/**
 * Shared test helpers, daemon launchers, fake S3/Range servers, and process cleanup scopes for
 * Nitro guest runtime, daemon, cache, rollback, and RAFS/NFS tests.
 */
import { expect } from "bun:test"
import { createHash, createHmac, X509Certificate } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http"
import { createServer as createHttpsServer, request as httpsRequest, type Server as HttpsServer } from "node:https"
import { createConnection, createServer as createNetServer, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { generateSelfSignedCa } from "../../src/providers/nitro/x509.ts"
import { ensureNodeDaemonBin, ensureSbxNfsBin } from "./daemon-bin.ts"
import { getLocalhostTlsPair, type TestScope } from "./nitro-cluster.ts"
export { createTestScope, isPidAlive, stopProc, waitUntil, type CleanupFn, type TestScope } from "./nitro-cluster.ts"

export const REPO_ROOT = resolve(import.meta.dir, "..", "..")
export const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
export const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
export const LAUNCH_LIB_FILES = ["launch.sh", "launch-disk.sh", "launch-restore.sh"] as const
export const AGENT_PY = join(GUEST_DIR, "agent.py")

export const DAEMON_BIN = ensureNodeDaemonBin()
export const NFS_BIN = ensureSbxNfsBin()
export const hasPython = spawnSync("python3", ["--version"], { stdio: "ignore" }).status === 0
export const hasCurl = spawnSync("curl", ["--version"], { stdio: "ignore" }).status === 0
export const hasJq = spawnSync("jq", ["--version"], { stdio: "ignore" }).status === 0
export const hasZstd = spawnSync("zstd", ["--version"], { stdio: "ignore" }).status === 0
export const hasOpenssl = spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0
export const hasMultiLoopback = process.platform === "linux"
export const COMP = hasZstd ? "zstd" : "gzip"
export const EXT = hasZstd ? "zst" : "gz"

export function signCache(secret: string, op: string, key: string, exp: number, origin = ""): string {
  const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
  return createHmac("sha256", secret).update(`${op}\n${key}\n${originHash}\n${exp}`).digest("hex")
}

export function signAdminHeaders(key: string, method: string, pathWithQuery: string, body: string | Buffer = "", tsOverride?: number): Record<string, string> {
  const ts = String(tsOverride ?? Math.floor(Date.now() / 1000))
  const bodyHash = createHash("sha256").update(typeof body === "string" ? Buffer.from(body, "utf8") : body).digest("hex")
  const sig = createHmac("sha256", key).update(`${method.toUpperCase()}\n${pathWithQuery}\n${ts}\n${bodyHash}`).digest("hex")
  return { "X-Sbx-Timestamp": ts, "X-Sbx-Signature": sig }
}

export async function waitForFile(path: string, timeoutMs = 8000): Promise<void> {
  for (const deadline = Date.now() + timeoutMs; Date.now() < deadline; ) {
    if (existsSync(path)) return
    await Bun.sleep(15)
  }
  throw new Error(`timeout waiting for file ${path}`)
}

async function waitReadyParsed<T>(path: string, parse: (raw: string) => T | null, child?: ChildProcess, timeoutMs = 8000): Promise<T> {
  let stderr = ""
  child?.stderr?.on("data", (d) => (stderr += String(d)))
  for (const deadline = Date.now() + timeoutMs; Date.now() < deadline; ) {
    if (child && child.exitCode !== null) throw new Error(`process exited early (code=${child.exitCode}): ${stderr}`)
    if (existsSync(path)) {
      try {
        const val = parse(readFileSync(path, "utf8").trim())
        if (val !== null) return val
      } catch {}
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready file ${path}; stderr=${stderr}`)
}

export const waitReadyPort = (path: string, child?: ChildProcess, timeoutMs = 8000): Promise<number> =>
  waitReadyParsed(path, (raw) => {
    const port = Number(raw)
    return Number.isInteger(port) && port > 0 ? port : null
  }, child, timeoutMs)

export const waitReadyJson = <T>(path: string, child?: ChildProcess, timeoutMs = 8000): Promise<T> =>
  waitReadyParsed(path, (raw) => (raw ? (JSON.parse(raw) as T) : null), child, timeoutMs)

export function freePort(): Promise<number> {
  return new Promise((res, rej) => {
    const srv = createNetServer()
    srv.once("error", rej)
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port
      srv.close(() => res(port))
    })
  })
}

export function adminReq(adminPort: number, key: string, method: string, path: string, bodyObj?: object | string) {
  const body = bodyObj === undefined ? "" : typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj)
  return rawHttp({
    port: adminPort,
    method,
    path,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...signAdminHeaders(key, method, path, body) },
    body,
  })
}

export function makeCleanMinimalBin(dir: string, tools: ReadonlyArray<string>): { env: { PATH: string } } {
  const minBin = join(dir, "min-bin")
  mkdirSync(minBin, { recursive: true })
  for (const tool of tools) {
    const which = spawnSync("which", [tool], { encoding: "utf8" }).stdout.trim()
    if (which) symlinkSync(which, join(minBin, tool))
  }
  return { env: { PATH: minBin } }
}

export async function runPyModule(
  script: string,
  opts: { env?: Record<string, string>; args?: ReadonlyArray<string>; stdin?: string | Buffer; timeoutMs?: number } = {},
) {
  const pyPath = process.env.PYTHONPATH ? `${GUEST_DIR}:${process.env.PYTHONPATH}` : GUEST_DIR
  return await runCmd("python3", ["-c", script, ...(opts.args ?? [])], {
    ...opts,
    env: { ...(process.env as Record<string, string>), PYTHONPATH: pyPath, ...(opts.env ?? {}) },
  })
}

export async function runLaunchLib(
  scope: TestScope,
  script: string,
  opts: { rtDir?: string; env?: Record<string, string>; stdin?: string | Buffer; timeoutMs?: number } = {},
) {
  const rtDir = opts.rtDir ?? scope.mkTmpDir("sbx-launch-lib-")
  if (!opts.rtDir) stageGuestRuntime(rtDir, ["launch.sh"])
  const env = opts.env
    ? { ...(NFS_BIN && !("SBX_NFS_BIN" in opts.env) ? { SBX_NFS_BIN: NFS_BIN } : {}), ...opts.env }
    : { ...(process.env as Record<string, string>), ...(NFS_BIN ? { SBX_NFS_BIN: NFS_BIN } : {}) }
  return await runCmd("bash", ["-c", `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(join(rtDir, "launch.sh"))}\n${script}`], {
    env,
    stdin: opts.stdin,
    timeoutMs: opts.timeoutMs,
  })
}

export async function waitForStdout(getOut: () => string, needle: string, timeoutMs = 2000): Promise<string> {
  for (const deadline = Date.now() + timeoutMs; !getOut().includes(needle) && Date.now() < deadline; ) await Bun.sleep(10)
  return getOut()
}

export async function runCmd(
  bin: string,
  args: ReadonlyArray<string>,
  opts: { env?: Record<string, string>; stdin?: string | Buffer; timeoutMs?: number } = {},
): Promise<{ status: number; stdout: string; stderr: string }> {
  return await new Promise((resolveDone, reject) => {
    const child = spawn(bin, [...args], { env: opts.env ?? (process.env as Record<string, string>), stdio: ["pipe", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    const timer = opts.timeoutMs ? setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`command timed out after ${opts.timeoutMs}ms: ${bin} ${args.join(" ")}`)) }, opts.timeoutMs) : undefined
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", (err) => { if (timer) clearTimeout(timer); reject(err) })
    child.on("close", (code) => { if (timer) clearTimeout(timer); resolveDone({ status: code ?? 1, stdout, stderr }) })
    child.stdin.end(opts.stdin)
  })
}

export async function rawHttp(opts: {
  port?: number
  socketPath?: string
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
    if (bodyBuf !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(bodyBuf.length)
    const target = opts.socketPath
      ? { socketPath: opts.socketPath, method: opts.method ?? "GET", path: opts.path, headers, agent: false }
      : {
          host: opts.host ?? "127.0.0.1",
          port: opts.port!,
          ...(opts.localAddress ? { localAddress: opts.localAddress } : {}),
          method: opts.method ?? "GET",
          path: opts.path,
          headers,
          agent: false,
          ...(opts.tls ? { ca: opts.ca, servername: opts.servername, rejectUnauthorized: opts.rejectUnauthorized ?? true } : {}),
        }
    const req = (opts.tls ? httpsRequest : httpRequest)(target, (res: IncomingMessage) => {
      const chunks: Buffer[] = []
      res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
      res.on("end", () => resolveDone({ status: res.statusCode ?? 0, headers: res.headers as Record<string, string | string[] | undefined>, body: Buffer.concat(chunks) }))
    })
    req.on("error", reject)
    if (bodyBuf !== undefined && bodyBuf.length > 0) req.write(bodyBuf)
    req.end()
  })
}

export function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-arch-"))
  try {
    for (const [rel, data] of Object.entries(files)) {
      const dst = join(dir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, data)
    }
    const entries = [...new Set(Object.keys(files).map((f) => f.split("/")[0]!))].map((e) => `'${e}'`).join(" ")
    const r = spawnSync("bash", ["-c", `${hasZstd ? `tar -cf - -C '${dir}' ${entries} | zstd -T0 -1 -c` : `tar -czf - -C '${dir}' ${entries}`}`], { maxBuffer: 64 * 1024 * 1024 })
    if (r.status !== 0) throw new Error(`tar failed: ${String(r.stderr)}`)
    return Buffer.from(r.stdout)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

export function readLaunchBundleText(): string {
  return LAUNCH_LIB_FILES.map((f) => readFileSync(join(GUEST_DIR, f), "utf8")).join("\n")
}

export interface LaunchShimOpts {
  withXfs?: boolean
  withExt4?: boolean
  failOverlayOnce?: boolean
  failDockerSnap?: boolean
  busyMount?: boolean
  rejectVolatile?: boolean
  withSync?: boolean
  withZstd?: boolean
  withFlock?: boolean
  noOpChmod?: boolean
  simpleChroot?: boolean
  logFile?: string
}

export function makeLaunchShimBin(dir: string, opts: LaunchShimOpts = {}): string {
  const shimDir = join(dir, "shim-bin")
  mkdirSync(shimDir, { recursive: true })
  const log = opts.logFile ? `printf '%s\\n' "$0 $*" >> ${JSON.stringify(opts.logFile)}` : ":"
  const writeBin = (name: string, body: string) => {
    const p = join(shimDir, name)
    writeFileSync(p, body)
    chmodSync(p, 0o755)
  }
  writeBin(
    "mount",
    `#!/usr/bin/env bash\n${log}\n${opts.failOverlayOnce ? `if echo "$*" | grep -q -- "-t overlay" && [ ! -e ${JSON.stringify(join(shimDir, ".ovl-once"))} ]; then : > ${JSON.stringify(join(shimDir, ".ovl-once"))}; exit 1; fi` : ""}\n${opts.rejectVolatile ? 'case "$*" in *",volatile"*) exit 1 ;; esac' : ""}\nexit 0\n`,
  )
  writeBin("umount", `#!/usr/bin/env bash\n${log}\nexit 0\n`)
  if (opts.busyMount !== undefined) writeBin("mountpoint", `#!/usr/bin/env bash\nexit ${opts.busyMount ? 0 : 1}\n`)
  if (opts.noOpChmod) writeBin("chmod", "#!/usr/bin/env bash\nexit 0\n")
  if (spawnSync("which", ["timeout"]).status !== 0) {
    writeBin("timeout", `#!/usr/bin/env bash\nwhile [[ "\${1:-}" == -* ]]; do opt="$1"; shift; case "$opt" in -k|-s|--kill-after|--signal) [ $# -gt 0 ] && shift ;; esac; done\n[ $# -gt 0 ] && shift\nexec "$@"\n`)
  }
  writeBin(
    "chroot",
    opts.simpleChroot
      ? '#!/usr/bin/env bash\nshift\nexec "$@"\n'
      : `#!/usr/bin/env bash\nset -u\nroot="$1"; shift\n[ -n "\${SBX_TEST_CHROOT_LOG:-}" ] && printf '%s\\n' "$*" >> "$SBX_TEST_CHROOT_LOG"\nargs=()\nfor a in "$@"; do case "$a" in /run/sbx/*) args+=("\${root}\${a}") ;; *) args+=("$a") ;; esac; done\nexec "\${args[@]}"\n`,
  )
  writeBin(
    "nsenter",
    opts.simpleChroot
      ? '#!/usr/bin/env bash\nwhile [ "$#" -gt 0 ]; do case "$1" in --) shift; break ;; *) shift ;; esac; done\nexec "$@"\n'
      : `#!/usr/bin/env bash\nset -u\nroot="\${SBX_ROOT_DIR:-/sbx-root}"\nwhile [ "$#" -gt 0 ]; do case "$1" in --) shift; break ;; *) shift ;; esac; done\n[ -n "\${SBX_TEST_CHROOT_LOG:-}" ] && printf '%s\\n' "$*" >> "$SBX_TEST_CHROOT_LOG"\nargs=()\nfor a in "$@"; do case "$a" in /run/sbx/*) args+=("\${root}\${a}") ;; *) args+=("$a") ;; esac; done\nexec "\${args[@]}"\n`,
  )
  if (opts.withXfs) {
    writeBin("mkfs.xfs", `#!/usr/bin/env bash\n${log}\nexit 0\n`)
    const realCp = String(spawnSync("which", ["cp"]).stdout).trim()
    writeBin(
      "cp",
      `#!/usr/bin/env bash\nset -u\nhas_reflink=0; args=()\nfor a in "$@"; do if [ "$a" = "--reflink=always" ]; then has_reflink=1; else args+=("$a"); fi; done\nif [ "$has_reflink" = "1" ]; then\n  ${log}\n  ${opts.failDockerSnap ? 'dst="${args[${#args[@]}-1]:-}"; case "$dst" in */docker|*/docker.tmp) exit 1 ;; esac' : ""}\nfi\nexec ${JSON.stringify(realCp)} "\${args[@]}"\n`,
    )
  }
  if (opts.withExt4 !== false) writeBin("mkfs.ext4", `#!/usr/bin/env bash\n${log}\nexit 0\n`)
  if (opts.withSync) writeBin("sync", `#!/usr/bin/env bash\nprintf 'sync_called\\n' >> ${JSON.stringify(opts.logFile!)}\nexit 0\n`)
  if (opts.withZstd && hasZstd) {
    const realZstd = String(spawnSync("which", ["zstd"]).stdout).trim()
    writeBin("zstd", `#!/usr/bin/env bash\nprintf 'zstd %s\\n' "$*" >> ${JSON.stringify(opts.logFile!)}\nexec ${JSON.stringify(realZstd)} "$@"\n`)
  }
  if (opts.withFlock && spawnSync("which", ["flock"]).status !== 0) {
    writeBin(
      "flock",
      `#!/usr/bin/env python3\nimport fcntl, os, subprocess, sys\nargs, nb, cleaned, i = sys.argv[1:], "-n" in sys.argv[1:], [], 0\nwhile i < len(args):\n    if args[i] == "-w": i += 2; continue\n    if args[i] in ("-n", "-x", "-s"): i += 1; continue\n    cleaned.append(args[i]); i += 1\nop = fcntl.LOCK_EX | (fcntl.LOCK_NB if nb else 0)\nif len(cleaned) == 1 and cleaned[0].isdigit(): fcntl.flock(int(cleaned[0]), op)\nelif len(cleaned) >= 2:\n    fd = os.open(cleaned[0], os.O_CREAT | os.O_RDWR, 0o644)\n    try: fcntl.flock(fd, op)\n    except BlockingIOError: sys.exit(1)\n    rc = subprocess.call(cleaned[1:]); os.close(fd); sys.exit(rc)\n`,
    )
  }
  return shimDir
}

export function makeLaunchSandbox(
  dir: string,
  sub: string,
  opts: {
    diskSubdirs?: string[]
    shims?: LaunchShimOpts
    stageRuntime?: boolean
    agentMode?: "real" | "mock"
    agentRecord?: string
    chrootLog?: string
    extraEnv?: Record<string, string>
  } = {},
) {
  const base = join(dir, sub)
  const [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, backingDir] = [
    join(base, "run"),
    join(base, "nitro"),
    join(base, "snap"),
    join(base, "disk"),
    join(base, "root"),
    join(base, "runtime"),
    join(base, "backing"),
  ] as const
  for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, backingDir]) mkdirSync(d, { recursive: true })
  for (const rel of opts.diskSubdirs ?? ["upper", "docker"]) mkdirSync(join(diskDir, rel), { recursive: true })
  if (opts.stageRuntime !== false) {
    stageGuestRuntime(runtimeDir, opts.agentMode === "mock" ? ["launch.sh"] : ["launch.sh", "agent.py"])
    if (opts.agentMode === "mock") {
      writeFileSync(
        join(runtimeDir, "agent.py"),
        `import json, os, signal, sys, time\nif len(sys.argv) > 1 and sys.argv[1] in ("--unpack-claim", "--stream-claim", "--spawn-guest", "--install-bundle", "--stop-guest-pids", "--extract-base-id", "--rollback-meta"):\n    os.execv(sys.executable, [sys.executable, ${JSON.stringify(AGENT_PY)}, *sys.argv[1:]])\nwith open(${JSON.stringify(opts.agentRecord!)}, "w") as f:\n    json.dump({"pid": os.getpid(), "token_hash": os.environ.get("SBX_AGENT_TOKEN_HASH", ""), "run_dir": os.environ.get("SBX_RUN_DIR", ""), "nitro_dir": os.environ.get("SBX_NITRO_DIR", ""), "root_dir": os.environ.get("SBX_ROOT_DIR", "")}, f)\nrunning = True\ndef stop(_s, _f):\n    global running; running = False\nsignal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)\nwhile running: time.sleep(0.05)\n`,
      )
      chmodSync(join(runtimeDir, "agent.py"), 0o644)
    } else {
      chmodSync(join(runtimeDir, "agent.py"), 0o755)
    }
  }
  const shimDir = makeLaunchShimBin(base, opts.shims)
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
    SBX_RUN_DIR: runDir,
    SBX_NITRO_DIR: nitroDir,
    SBX_SNAPSHOT_DIR: snapDir,
    SBX_DISK_DIR: diskDir,
    SBX_ROOT_DIR: rootDir,
    SBX_RUNTIME_DIR: opts.stageRuntime === false ? GUEST_DIR : runtimeDir,
    SBX_DISK_BACKING_DIR: backingDir,
    ...(NFS_BIN ? { SBX_NFS_BIN: NFS_BIN } : {}),
    ...(opts.chrootLog ? { SBX_TEST_CHROOT_LOG: opts.chrootLog } : {}),
    ...(opts.extraEnv ?? {}),
  }
  return { base, dir: base, runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, backingDir, shimDir, env }
}

export async function startAgentFixture(
  scope: TestScope,
  dir: string,
  extraEnv: Record<string, string> = {},
  token = "super-secret-rollback-token",
  opts: { tls?: boolean; withFifos?: boolean; pythonCmd?: ReadonlyArray<string>; noChroot?: boolean } = {},
) {
  const [runDir, nitroDir, snapDir, rootDir] = [join(dir, "run"), join(dir, "nitro"), join(dir, "snap"), join(dir, "root")] as const
  for (const d of [runDir, nitroDir, snapDir, rootDir]) mkdirSync(d, { recursive: true })
  if (opts.withFifos) {
    spawnSync("mkfifo", ["-m", "600", join(runDir, "sbx-claim-fifo")])
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")
  }
  const readyJson = join(dir, "agent-ready.json")
  const cmd = opts.pythonCmd ?? ["python3"]
  const args = [...cmd.slice(1), AGENT_PY, "--listen", "127.0.0.1", "--port", "0", ...(opts.tls ? [] : ["--insecure-test"]), ...(opts.noChroot === false ? [] : ["--no-chroot"]), "--ready-file", readyJson]
  const proc = scope.trackChild(
    spawn(cmd[0]!, args, {
      env: {
        ...(process.env as Record<string, string>),
        SBX_AGENT_TOKEN_HASH: createHash("sha256").update(token).digest("hex"),
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_ROOT_DIR: rootDir,
        ...extraEnv,
      },
      stdio: ["ignore", "pipe", "pipe"],
    }),
  )
  const { port } = await waitReadyJson<{ port: number; tls: boolean }>(readyJson, proc)
  return { runDir, nitroDir, snapDir, rootDir, token, port, base: `http${opts.tls ? "s" : ""}://127.0.0.1:${port}`, proc }
}

export function stageGuestRuntime(rtDir: string, files: ReadonlyArray<string> = ["launch.sh"]): void {
  mkdirSync(rtDir, { recursive: true })
  const expanded = new Set<string>(files)
  if (expanded.has("launch.sh")) {
    for (const f of LAUNCH_LIB_FILES) expanded.add(f)
  }
  for (const f of expanded) {
    const dst = join(rtDir, f)
    writeFileSync(dst, readFileSync(join(GUEST_DIR, f)))
    if (f.endsWith(".sh")) chmodSync(dst, 0o755)
  }
}

export function parseHttpRange(header: string, total: number): [number, number] | null {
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
  return Number.isFinite(start) && Number.isFinite(end) && start <= end && start < total ? [start, end] : null
}

function sendRangedBytes(res: ServerResponse, data: Buffer, rangeHdr: string | null, extraHeaders: Record<string, string> = {}): { ranged: boolean; sentBytes: number } {
  if (rangeHdr) {
    const span = parseHttpRange(rangeHdr, data.length)
    if (!span) {
      res.writeHead(416, { "Content-Range": `bytes */${data.length}` }).end()
      return { ranged: false, sentBytes: 0 }
    }
    const slice = data.subarray(span[0], span[1] + 1)
    res.writeHead(206, { ...extraHeaders, "Content-Length": String(slice.length), "Content-Range": `bytes ${span[0]}-${span[1]}/${data.length}`, "Accept-Ranges": "bytes" }).end(slice)
    return { ranged: true, sentBytes: slice.length }
  }
  res.writeHead(200, { ...extraHeaders, "Content-Length": String(data.length), "Accept-Ranges": "bytes" }).end(data)
  return { ranged: false, sentBytes: data.length }
}

export interface RangeFakeS3Opts {
  delayMs?: number
  holdChunk0UntilChunk1?: boolean
  completeStatus?: number
  onRequest?: (req: { method: string; key: string; range?: string }) => void
  onHead?: (key: string) => number | void
  onPartPut?: (info: { key: string; partNumber: number; size: number }) => void
  onAbort?: (key: string, uploadId: string) => void
}

export interface RangeFakeS3State {
  objects: Map<string, Buffer>
  contentTypes: Map<string, string>
  rangeGets: number
  fullGets: number
  bytesServed: number
  blobPutDelayMs: number
  blobPutCount: number
  getCount: number
  completeStatus: number
  lastCompleteHeaders: Record<string, string | string[] | undefined>
  port: number
  acceptedConns: number
  requests: Array<{ method: string; key: string; range: string | null }>
  rangeHeaders: string[]
  sawChunk1WhileChunk0Held: boolean
  url: string
  closeIdleSockets: () => void
}

export async function startRangeFakeS3(scope: TestScope, bucket: string, opts: RangeFakeS3Opts = {}): Promise<RangeFakeS3State> {
  const objects = new Map<string, Buffer>()
  const contentTypes = new Map<string, string>()
  const multiparts = new Map<string, { key: string; contentType: string; parts: Map<number, Buffer> }>()
  let mpSeq = 0
  let releaseChunk0: (() => void) | null = null
  const chunk0Waiter = new Promise<void>((r) => { releaseChunk0 = r })
  let sawChunk0 = false
  let sawChunkAfter0 = false
  const allSockets = new Set<Socket>()
  const activeSockets = new Set<Socket>()
  const md5 = (b: Buffer) => `"${createHash("md5").update(b).digest("hex")}"`
  const state: RangeFakeS3State = {
    objects,
    contentTypes,
    rangeGets: 0,
    fullGets: 0,
    bytesServed: 0,
    blobPutDelayMs: opts.delayMs ?? 0,
    blobPutCount: 0,
    getCount: 0,
    completeStatus: opts.completeStatus ?? 200,
    lastCompleteHeaders: {},
    port: 0,
    acceptedConns: 0,
    requests: [],
    rangeHeaders: [],
    sawChunk1WhileChunk0Held: false,
    url: "",
    closeIdleSockets: () => {
      for (const s of allSockets) if (!activeSockets.has(s)) { try { s.destroy() } catch {} }
    },
  }

  const srv = scope.trackServer(
    createHttpServer((req, res) => {
      const sock = req.socket as Socket
      activeSockets.add(sock)
      const doneSock = () => { activeSockets.delete(sock) }
      res.once("finish", doneSock)
      res.once("close", doneSock)

      const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
      const prefix = `/${bucket}/`
      const key = parsed.pathname.startsWith(prefix) ? decodeURIComponent(parsed.pathname.slice(prefix.length)) : parsed.pathname.slice(1)
      const rangeHdr = typeof req.headers.range === "string" ? req.headers.range : null
      opts.onRequest?.({ method: req.method ?? "GET", key, range: rangeHdr ?? undefined })
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
      req.on("end", async () => {
        const body = Buffer.concat(chunks)
        const uploadId = parsed.searchParams.get("uploadId")
        if (req.method === "HEAD") {
          const customStatus = opts.onHead?.(key)
          if (customStatus !== undefined) return void res.writeHead(customStatus, { "Content-Length": "0" }).end()
          const obj = objects.get(key)
          return void (obj ? res.writeHead(200, { "Content-Length": String(obj.length), ETag: md5(obj), "Accept-Ranges": "bytes" }).end() : res.writeHead(404).end())
        }
        if (req.method === "GET") {
          state.requests.push({ method: "GET", key, range: rangeHdr })
          if (rangeHdr) state.rangeHeaders.push(rangeHdr)
          state.getCount += 1
          const obj = objects.get(key)
          if (!obj) return void res.writeHead(404).end("not found")
          const send = () => {
            const sent = sendRangedBytes(res, obj, rangeHdr, { "Content-Type": contentTypes.get(key) ?? "application/octet-stream", ETag: md5(obj) })
            state.bytesServed += sent.sentBytes
            if (sent.ranged) state.rangeGets += 1
            else if (sent.sentBytes > 0) state.fullGets += 1
          }
          if (opts.holdChunk0UntilChunk1 && rangeHdr) {
            const m = /^bytes=(\d+)-(\d*)$/.exec(rangeHdr)
            if (m) {
              if (Number(m[1]) === 0) {
                sawChunk0 = true
                if (sawChunkAfter0) { state.sawChunk1WhileChunk0Held = true; return send() }
                const failsafe = setTimeout(() => releaseChunk0?.(), 2500)
                chunk0Waiter.then(() => { clearTimeout(failsafe); send() })
                return
              }
              sawChunkAfter0 = true
              if (sawChunk0) { state.sawChunk1WhileChunk0Held = true; releaseChunk0?.() }
            }
          }
          if (opts.delayMs && opts.delayMs > 0) setTimeout(send, opts.delayMs)
          else send()
          return
        }
        if (req.method === "POST" && parsed.searchParams.has("uploads")) {
          const uid = `mp-${++mpSeq}`
          multiparts.set(uid, { key, contentType: String(req.headers["content-type"] ?? "application/octet-stream"), parts: new Map() })
          return void res.writeHead(200, { "Content-Type": "application/xml" }).end(`<InitiateMultipartUploadResult><UploadId>${uid}</UploadId></InitiateMultipartUploadResult>`)
        }
        if (req.method === "PUT" && uploadId) {
          const mp = multiparts.get(uploadId)
          if (!mp) return void res.writeHead(404).end("no upload")
          if (state.blobPutDelayMs > 0) await Bun.sleep(state.blobPutDelayMs)
          const partNumber = Number(parsed.searchParams.get("partNumber") ?? "1")
          opts.onPartPut?.({ key: mp.key, partNumber, size: body.length })
          mp.parts.set(partNumber, body)
          return void res.writeHead(200, { ETag: md5(body) }).end()
        }
        if (req.method === "POST" && uploadId) {
          state.lastCompleteHeaders = req.headers as Record<string, string | string[] | undefined>
          const mp = multiparts.get(uploadId)
          if (!mp) return void res.writeHead(404).end("no upload")
          if (state.completeStatus >= 400) return void res.writeHead(state.completeStatus).end("PreconditionFailed")
          objects.set(mp.key, Buffer.concat([...mp.parts.entries()].sort((a, b) => a[0] - b[0]).map(([, b]) => b)))
          contentTypes.set(mp.key, mp.contentType)
          multiparts.delete(uploadId)
          state.blobPutCount += 1
          return void res.writeHead(200, { "Content-Type": "application/xml" }).end("<CompleteMultipartUploadResult/>")
        }
        if (req.method === "PUT") {
          const isBlob = key.startsWith("snapshots/") && !key.endsWith(".json")
          if (isBlob && state.blobPutDelayMs > 0) await Bun.sleep(state.blobPutDelayMs)
          if (req.headers["if-none-match"] === "*" && objects.has(key)) return void res.writeHead(412).end("<Error><Code>PreconditionFailed</Code></Error>")
          objects.set(key, body)
          if (req.headers["content-type"]) contentTypes.set(key, String(req.headers["content-type"]))
          if (isBlob) state.blobPutCount += 1
          return void res.writeHead(200, { ETag: md5(body) }).end()
        }
        if (req.method === "DELETE") {
          if (uploadId) {
            const mp = multiparts.get(uploadId)
            if (mp) opts.onAbort?.(mp.key, uploadId)
            multiparts.delete(uploadId)
          } else objects.delete(key)
          return void res.writeHead(204).end()
        }
        res.writeHead(405).end()
      })
    }),
  )
  srv.on("connection", (s: Socket) => {
    state.acceptedConns += 1
    allSockets.add(s)
    s.once("close", () => { allSockets.delete(s); activeSockets.delete(s) })
  })
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()))
  state.port = (srv.address() as { port: number }).port
  state.url = `http://127.0.0.1:${state.port}`
  return state
}

function spawnConfiguredDaemon(scope: TestScope, bin: string, args: string[], cfgPath: string, cfgObj: Record<string, unknown>, readyPath: string, env?: Record<string, string>) {
  if (existsSync(readyPath)) rmSync(readyPath)
  writeFileSync(cfgPath, JSON.stringify(cfgObj))
  const child = scope.trackChild(spawn(bin, args, { ...(env ? { env } : {}), stdio: ["ignore", "pipe", "pipe"] }))
  let out = ""
  let err = ""
  child.stdout?.on("data", (d) => (out += String(d)))
  child.stderr?.on("data", (d) => (err += String(d)))
  return { child, stdout: () => out, stderr: () => err }
}

export interface StartedRustBlobCache {
  port: number
  base: string
  proc: ChildProcess
  stdout: () => string
  stderr: () => string
  url: (op: string, key: string, expOffsetSec?: number, origin?: string) => string
  pullThroughUrl: (key: string, origin: string, expOffsetSec?: number, peer?: string) => string
  put: (key: string, body: Buffer | string, pin?: string, expOffsetSec?: number) => Promise<Response>
  head: (key: string, expOffsetSec?: number) => Promise<Response>
  pin: (key: string, kind?: string, expOffsetSec?: number) => Promise<Response>
  stats: (expOffsetSec?: number) => Promise<Record<string, number>>
}

export async function startRustBlobCache(
  scope: TestScope,
  dir: string,
  cfg: Record<string, unknown>,
  name = "bc",
): Promise<StartedRustBlobCache> {
  if (!DAEMON_BIN) throw new Error("sbx-node-daemon binary unavailable")
  const [cfgPath, readyPath] = [join(dir, `${name}-cfg.json`), join(dir, `${name}-ready`)]
  const { child, stdout, stderr } = spawnConfiguredDaemon(scope, DAEMON_BIN, ["blob-cache", cfgPath], cfgPath, {
    // The cache keeps (1 - max_fs_fraction) of its filesystem free, 25% by default: right on a
    // node's own NVMe, but here it is on the developer's or the runner's disk, and a disk more
    // than 75% full had it evict every entry at once. Tests let it use nearly all: 95% was not
    // enough on the Mac that makes the releases.
    max_fs_fraction: 0.999,
    listen: "127.0.0.1", port: 0, ready_file: readyPath, allow_insecure_origin: true, allow_private_origin: true, allow_loopback_peer: true, drain_timeout_seconds: 0, ...cfg,
  }, readyPath)
  const port = await waitReadyPort(readyPath, child)
  const base = `http://127.0.0.1:${port}`
  const secret = String(cfg.hmac_key ?? (cfg.hmac_key_file ? readFileSync(String(cfg.hmac_key_file), "utf8").trim() : ""))
  const expAt = (off = 600) => Math.floor(Date.now() / 1000) + off
  const url = (op: string, key: string, expOffsetSec = 600, origin = "") => {
    const exp = expAt(expOffsetSec)
    return `${base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, op, key, exp, origin)}`
  }
  return {
    port,
    base,
    proc: child,
    stdout,
    stderr,
    url,
    pullThroughUrl: (key, origin, expOffsetSec = 600, peer) => {
      const exp = expAt(expOffsetSec)
      const peerQ = peer ? `&peer=${encodeURIComponent(peer)}&peer_exp=${exp}&peer_sig=${signCache(secret, "PEER", key, exp, peer)}` : ""
      return `${base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, "GET", key, exp)}&origin=${encodeURIComponent(origin)}&origin_exp=${exp}&origin_sig=${signCache(secret, "WARM", key, exp, origin)}${peerQ}`
    },
    put: (key, body, pin, expOffsetSec = 600) => {
      const exp = expAt(expOffsetSec)
      const op = pin ? `PUT:${pin}` : "PUT"
      const pinQ = pin ? `&pin=${encodeURIComponent(pin)}` : ""
      return fetch(`${base}/blobs/${key}?exp=${exp}&sig=${signCache(secret, op, key, exp)}${pinQ}`, { method: "PUT", body: typeof body === "string" ? body : new Uint8Array(body) })
    },
    head: (key, expOffsetSec = 600) => fetch(url("GET", key, expOffsetSec), { method: "HEAD" }),
    pin: (key, kind = "user", expOffsetSec = 600) => {
      const exp = expAt(expOffsetSec)
      return fetch(`${base}/pin/${key}?exp=${exp}&sig=${signCache(secret, `PIN:${kind}`, key, exp)}&kind=${encodeURIComponent(kind)}`, { method: "POST" })
    },
    stats: async (expOffsetSec = 600) => {
      const exp = expAt(expOffsetSec)
      const r = await fetch(`${base}/stats?exp=${exp}&sig=${signCache(secret, "STATS", "_stats", exp)}`)
      expect(r.status).toBe(200)
      return (await r.json()) as Record<string, number>
    },
  }
}

export async function startNodeProxy<T extends { adminPort: number }>(
  scope: TestScope,
  dir: string,
  cfg: Record<string, unknown>,
  name = "np",
): Promise<T & { child: ChildProcess }> {
  if (!DAEMON_BIN) throw new Error("sbx-node-daemon binary unavailable")
  const [cfgPath, readyPath] = [join(dir, `${name}-cfg.json`), join(dir, `${name}-ready.json`)]
  const { child } = spawnConfiguredDaemon(scope, DAEMON_BIN, ["node-proxy", cfgPath], cfgPath, {
    listen: "127.0.0.1", edge_port: 0, egress_port: 0, admin_port: 0, gateway_port: 0, ready_file: readyPath, ...cfg,
  }, readyPath)
  const ready = await waitReadyJson<T>(readyPath, child)
  return { ...ready, child }
}

export async function startSnapshotDaemon(
  scope: TestScope,
  dir: string,
  cfg: Record<string, unknown>,
  name = "sd",
): Promise<{ port: number; adminPort: number; proc: ChildProcess; readyPath: string; stderr: () => string }> {
  if (!DAEMON_BIN) throw new Error("sbx-node-daemon binary unavailable")
  const [cfgPath, readyPath] = [join(dir, `${name}-cfg.json`), join(dir, `${name}-ready.json`)]
  const { child, stderr } = spawnConfiguredDaemon(
    scope, DAEMON_BIN, ["snapshot-proxy", cfgPath], cfgPath,
    { listen: "127.0.0.1", port: 0, admin_port: 0, allow_any_peer_ip: true, unsigned_payload: true, ready_file: readyPath, region: "us-west-2", ...cfg },
    readyPath,
    { ...process.env, AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE", AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", AWS_REGION: "us-west-2" },
  )
  const ports = await waitReadyJson<{ port: number; adminPort: number }>(readyPath, child)
  return { ...ports, proc: child, readyPath, stderr }
}

export async function registerSnapshotSession(adminPort: number, adminKey: string, session: Record<string, unknown>): Promise<void> {
  const body = JSON.stringify(session)
  const path = `/admin/sessions/${encodeURIComponent(String(session.sessionId))}`
  const res = await rawHttp({ port: adminPort, method: "PUT", path, headers: { ...signAdminHeaders(adminKey, "PUT", path, body), "Content-Type": "application/json" }, body })
  expect(res.status).toBe(200)
}

export async function createNfsRpcClient(scope: TestScope, port: number) {
  const sock = createConnection({ host: "127.0.0.1", port })
  await new Promise<void>((res, rej) => { sock.once("connect", res); sock.once("error", rej) })
  scope.add(() => { sock.destroy() })

  const recvBufs: Buffer[] = []
  let recvLen = 0
  const readExactly = async (n: number): Promise<Buffer> => {
    while (recvLen < n) await new Promise<void>((r) => sock.once("data", (d: Buffer) => { recvBufs.push(d); recvLen += d.length; r() }))
    const merged = Buffer.concat(recvBufs)
    recvBufs.length = 0
    if (merged.length > n) { recvBufs.push(merged.subarray(n)); recvLen = merged.length - n } else recvLen = 0
    return merged.subarray(0, n)
  }
  const xdrOpaque = (b: Buffer): Buffer => {
    const out = Buffer.alloc(4 + b.length + ((4 - (b.length % 4)) % 4))
    out.writeUInt32BE(b.length, 0)
    b.copy(out, 4)
    return out
  }
  let nextXid = 1
  const callRpc = async (prog: number, vers: number, proc: number, args: Buffer): Promise<Buffer> => {
    const hdr = Buffer.alloc(40)
    ;[nextXid++, 0, 2, prog, vers, proc, 0, 0, 0, 0].forEach((v, idx) => hdr.writeUInt32BE(v, idx * 4))
    const payload = Buffer.concat([hdr, args])
    const rm = Buffer.alloc(4)
    rm.writeUInt32BE((0x80000000 | payload.length) >>> 0, 0)
    sock.write(Buffer.concat([rm, payload]))
    const rh = await readExactly(4)
    return readExactly(rh.readUInt32BE(0) & 0x7fffffff)
  }
  const rpcOpaque = async (prog: number, proc: number, args: Buffer) => {
    const res = await callRpc(prog, 3, proc, args)
    expect(res.readUInt32BE(24)).toBe(0)
    return res.subarray(32, 32 + res.readUInt32BE(28))
  }
  return {
    mount: (exportPath: string) => rpcOpaque(100005, 1, xdrOpaque(Buffer.from(exportPath))),
    lookup: (dirFh: Buffer, name: string) => rpcOpaque(100003, 3, Buffer.concat([xdrOpaque(dirFh), xdrOpaque(Buffer.from(name))])),
    read: async (fh: Buffer, offset: bigint, count: number) => {
      const tailArgs = Buffer.alloc(12)
      tailArgs.writeBigUInt64BE(offset, 0)
      tailArgs.writeUInt32BE(count, 8)
      const res = await callRpc(100003, 3, 6, Buffer.concat([xdrOpaque(fh), tailArgs]))
      expect(res.readUInt32BE(24)).toBe(0)
      const off = 32 + (res.readUInt32BE(28) ? 84 : 0)
      return { eof: res.readUInt32BE(off + 4), data: res.subarray(off + 12, off + 12 + res.readUInt32BE(off + 8)) }
    },
    close: () => sock.destroy(),
  }
}

export async function listenHttp(scope: TestScope, handler: (req: IncomingMessage, body: Buffer, res: ServerResponse) => void): Promise<{ server: HttpServer; port: number }> {
  const server = scope.trackServer(createHttpServer((req, res) => {
    const chunks: Buffer[] = []
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on("end", () => handler(req, Buffer.concat(chunks), res))
  }))
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", () => res()))
  return { server, port: (server.address() as { port: number }).port }
}

export function generateTestCa(dir: string, name: string): { certPem: string; keyPem: string; certPath: string; keyPath: string } {
  const { caCert: certPem, caKey: keyPem } = generateSelfSignedCa(`test-ca-${name}`, { validityDays: 30 })
  const [certPath, keyPath] = [join(dir, `${name}.crt`), join(dir, `${name}.key`)]
  writeFileSync(certPath, certPem)
  writeFileSync(keyPath, keyPem, { mode: 0o600 })
  return { certPem, keyPem, certPath, keyPath }
}

export async function startStubAgent(scope: TestScope, _dir: string, bearerToken: string) {
  const { cert: certPem, key: keyPem } = getLocalhostTlsPair()
  const certSha256 = createHash("sha256").update(new X509Certificate(certPem).raw).digest("hex")
  const state = { port: 0, certSha256, acceptedConns: 0, startCalls: 0, claimConflict: false }
  const srv = scope.trackServer(
    createHttpsServer({ cert: certPem, key: keyPem }, (req, res) => {
      req.on("data", () => {})
      req.on("end", () => {
        if (req.headers.authorization !== `Bearer ${bearerToken}`) return void res.writeHead(401, { "Content-Type": "application/json" }).end('{"error":"unauthorized"}')
        if (req.url === "/v1/health") {
          const body = JSON.stringify({ ok: true, certSha256 })
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(body)) }).end(body)
        } else if (req.url?.startsWith("/v1/claim")) {
          if (state.claimConflict) res.writeHead(409, { "Content-Type": "application/json" }).end('{"error":"already claimed"}')
          else res.writeHead(200, { "Content-Type": "text/plain", "Transfer-Encoding": "chunked" }).end("S:ready\n")
        } else if (req.url === "/v1/start" && req.method === "POST") {
          state.startCalls += 1
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "11" }).end('{"ok":true}')
        } else if (req.url === "/v1/exec" && req.method === "POST") {
          const out = `${JSON.stringify({ t: "o", d: Buffer.from("post-claim-exec\n").toString("base64") })}\n${JSON.stringify({ t: "x", code: 0 })}\n`
          res.writeHead(200, { "Content-Type": "application/x-ndjson", "Content-Length": String(Buffer.byteLength(out)) }).end(out)
        } else res.writeHead(404).end()
      })
    }),
  )
  srv.on("connection", () => { state.acceptedConns += 1 })
  srv.on("upgrade", (req, socket) => {
    if (req.headers.authorization !== `Bearer ${bearerToken}` || !req.url?.startsWith("/v1/tunnel")) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
      return void socket.destroy()
    }
    const accept = createHash("sha1").update(`${String(req.headers["sec-websocket-key"] ?? "")}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64")
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
    let wsBuf = Buffer.alloc(0)
    socket.on("data", (d: Buffer) => {
      wsBuf = Buffer.concat([wsBuf, d])
      while (wsBuf.length >= 6) {
        const op = wsBuf[0]! & 0x0f
        const len = wsBuf[1]! & 0x7f
        const hasMask = (wsBuf[1]! & 0x80) !== 0
        const need = 2 + (hasMask ? 4 : 0) + len
        if (len >= 126 || wsBuf.length < need) break
        const mask = hasMask ? wsBuf.subarray(2, 6) : null
        const payload = Buffer.from(wsBuf.subarray(2 + (mask ? 4 : 0), need))
        wsBuf = wsBuf.subarray(need)
        if (mask) for (let i = 0; i < payload.length; i++) payload[i] = payload[i]! ^ mask[i & 3]!
        if (op === 0x8) { socket.end(); break }
        socket.write(Buffer.concat([Buffer.from([0x80 | op, payload.length]), payload]))
      }
    })
  })
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()))
  state.port = (srv.address() as { port: number }).port
  return state
}
