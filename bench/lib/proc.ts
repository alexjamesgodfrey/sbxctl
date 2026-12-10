import { createHash, createHmac } from "node:crypto"
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { cpus, tmpdir } from "node:os"
import { dirname, join } from "node:path"
import type { BenchmarkReport } from "./types.ts"

export const hasPython = spawnSync("python3", ["--version"]).status === 0
export const hasZstd = spawnSync("zstd", ["--version"]).status === 0
export const hasIonice = spawnSync("ionice", ["-c3", "true"]).status === 0
export const hasCurl = spawnSync("curl", ["--version"]).status === 0
export const hasJq = spawnSync("jq", ["--version"]).status === 0

/** Manages temporary directories, spawned child processes, and cleanup hooks across a benchmark run. */
export class BenchScope {
  private readonly cleanups: Array<() => Promise<void> | void> = []
  private readonly onSigInt: () => void
  private readonly onSigTerm: () => void
  private disposePromise: Promise<void> | null = null

  constructor() {
    const handleSignal = () => {
      void this.dispose().finally(() => process.exit(130))
    }
    this.onSigInt = handleSignal
    this.onSigTerm = handleSignal
    process.once("SIGINT", this.onSigInt)
    process.once("SIGTERM", this.onSigTerm)
  }

  onCleanup(fn: () => Promise<void> | void): void {
    this.cleanups.push(fn)
  }

  mkTmpDir(prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    this.onCleanup(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  trackChild(child: ChildProcess): ChildProcess {
    // Always drain piped stdio so a noisy daemon never stalls on a full 64 KiB OS pipe buffer.
    child.stdout?.on("data", () => {})
    child.stderr?.on("data", () => {})
    this.onCleanup(async () => {
      await stopChild(child)
    })
    return child
  }

  async dispose(): Promise<void> {
    if (this.disposePromise) return this.disposePromise
    process.off("SIGINT", this.onSigInt)
    process.off("SIGTERM", this.onSigTerm)
    this.disposePromise = (async () => {
      while (this.cleanups.length > 0) {
        const fn = this.cleanups.pop()!
        try {
          await fn()
        } catch {
          // best-effort cleanup
        }
      }
    })()
    return this.disposePromise
  }
}

const signalChildOrGroup = (child: ChildProcess, sig: NodeJS.Signals): void => {
  if (child.pid) {
    try {
      process.kill(-child.pid, sig)
      return
    } catch {
      // Child was not spawned detached or group already exited; fall back to direct child signal.
    }
  }
  child.kill(sig)
}

export async function stopChild(child: ChildProcess, graceMs = 3000): Promise<number | null> {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode
  return await new Promise<number | null>((resolve) => {
    let settled = false
    let killWaitTimer: ReturnType<typeof setTimeout> | undefined
    const finish = (code: number | null) => {
      if (settled) return
      settled = true
      clearTimeout(graceTimer)
      if (killWaitTimer) clearTimeout(killWaitTimer)
      resolve(code)
    }
    const onExit = (code: number | null) => finish(code)
    child.once("exit", onExit)

    const graceTimer = setTimeout(() => {
      try {
        signalChildOrGroup(child, "SIGKILL")
      } catch {
        // already exited
      }
      if (child.exitCode !== null || child.signalCode !== null) {
        child.off("exit", onExit)
        finish(child.exitCode)
        return
      }
      killWaitTimer = setTimeout(() => {
        child.off("exit", onExit)
        finish(child.exitCode)
      }, 1000)
    }, graceMs)

    try {
      signalChildOrGroup(child, "SIGTERM")
    } catch {
      child.off("exit", onExit)
      finish(child.exitCode)
    }
  })
}

export async function waitForFile(path: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) return
    await Bun.sleep(15)
  }
  throw new Error(`timeout waiting for file ${path}`)
}

export async function waitReadyPort(path: string, child: ChildProcess, timeoutMs = 10_000): Promise<number> {
  let stderr = ""
  child.stderr?.on("data", (d) => (stderr += String(d)))
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`daemon exited early (code=${child.exitCode}): ${stderr}`)
    }
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim()
      const port = Number(raw)
      if (Number.isInteger(port) && port > 0) return port
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready port file ${path}; stderr=${stderr}`)
}

export async function waitReadyJson<T>(path: string, child: ChildProcess, timeoutMs = 10_000): Promise<T> {
  let stderr = ""
  child.stderr?.on("data", (d) => (stderr += String(d)))
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`daemon exited early (code=${child.exitCode}): ${stderr}`)
    }
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim()
      if (raw) {
        try {
          return JSON.parse(raw) as T
        } catch {
          // file may still be mid-write on older daemons
        }
      }
    }
    await Bun.sleep(20)
  }
  throw new Error(`timeout waiting for ready json ${path}; stderr=${stderr}`)
}

export function signCache(secret: string, op: string, key: string, exp: number, origin = ""): string {
  const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
  return createHmac("sha256", secret).update(`${op}\n${key}\n${originHash}\n${exp}`).digest("hex")
}

export function signAdminHeaders(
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

export async function pickFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = createServer()
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port
      srv.close(() => resolve(port))
    })
  })
}

export function makeArchive(files: Readonly<Record<string, Buffer | string>>, useZstd = hasZstd): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-bench-arch-"))
  try {
    for (const [rel, data] of Object.entries(files)) {
      const dst = join(dir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, data)
    }
    const entries = Object.keys(files)
      .map((f) => f.split("/")[0]!)
      .filter((v, i, a) => a.indexOf(v) === i)
    const quoted = entries.map((e) => JSON.stringify(e)).join(" ")
    const cmd = useZstd
      ? `tar -cf - -C ${JSON.stringify(dir)} ${quoted} | zstd -T0 -1 -c`
      : `tar -czf - -C ${JSON.stringify(dir)} ${quoted}`
    const res = spawnSync("bash", ["-c", cmd], { maxBuffer: 128 * 1024 * 1024 })
    if (res.status !== 0) throw new Error(`tar archive creation failed: ${String(res.stderr)}`)
    return Buffer.from(res.stdout)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Build non-privileged mount/chroot/btrfs shims matching `launch.sh` expectations for loopback testing. */
export function makeRollbackShimBin(dir: string, opts: { readonly withBtrfs?: boolean } = {}): string {
  const shimDir = join(dir, "shim-bin")
  mkdirSync(shimDir, { recursive: true })
  writeFileSync(join(shimDir, "mount"), "#!/usr/bin/env bash\nexit 0\n")
  chmodSync(join(shimDir, "mount"), 0o755)
  writeFileSync(join(shimDir, "umount"), "#!/usr/bin/env bash\nexit 0\n")
  chmodSync(join(shimDir, "umount"), 0o755)
  writeFileSync(
    join(shimDir, "chroot"),
    `#!/usr/bin/env bash
set -u
root="$1"
shift
args=()
for a in "$@"; do
  case "$a" in
    /run/sbx/*) args+=("\${root}\${a}") ;;
    *) args+=("$a") ;;
  esac
done
exec "\${args[@]}"
`,
  )
  chmodSync(join(shimDir, "chroot"), 0o755)

  if (opts.withBtrfs) {
    writeFileSync(join(shimDir, "mkfs.btrfs"), "#!/usr/bin/env bash\nexit 0\n")
    chmodSync(join(shimDir, "mkfs.btrfs"), 0o755)
    writeFileSync(
      join(shimDir, "btrfs"),
      `#!/usr/bin/env bash
set -u
if [ "\${1:-}" = "subvolume" ]; then
  sub="\${2:-}"
  shift 2
  case "$sub" in
    create)
      mkdir -p "$1"
      exit 0
      ;;
    snapshot)
      if [ "\${1:-}" = "-r" ]; then
        shift
      fi
      src="$1"
      dst="$2"
      mkdir -p "$(dirname "$dst")"
      cp -a "$src" "$dst"
      exit 0
      ;;
    delete)
      rm -rf "$1"
      exit 0
      ;;
  esac
fi
exit 0
`,
    )
    chmodSync(join(shimDir, "btrfs"), 0o755)
  }
  writeFileSync(join(shimDir, "mkfs.ext4"), "#!/usr/bin/env bash\nexit 0\n")
  chmodSync(join(shimDir, "mkfs.ext4"), 0o755)
  writeFileSync(
    join(shimDir, "truncate"),
    `#!/usr/bin/env bash
target=""
for a in "$@"; do
  target="$a"
done
if [ -n "$target" ]; then
  mkdir -p "$(dirname "$target")" 2>/dev/null || true
  : > "$target"
fi
`,
  )
  chmodSync(join(shimDir, "truncate"), 0o755)
  return shimDir
}

/** Sample current and kernel high-water-mark RSS (MiB) for a process. */
export function sampleProcessRssMiB(pid: number): { readonly currentMiB: number; readonly peakMiB: number } {
  const statusPath = `/proc/${pid}/status`
  if (existsSync(statusPath)) {
    try {
      const txt = readFileSync(statusPath, "utf8")
      const rssMatch = /^VmRSS:\s+(\d+)\s+kB$/m.exec(txt)
      const hwmMatch = /^VmHWM:\s+(\d+)\s+kB$/m.exec(txt)
      const curKiB = rssMatch ? Number(rssMatch[1]) : 0
      const peakKiB = hwmMatch ? Math.max(curKiB, Number(hwmMatch[1])) : curKiB
      return {
        currentMiB: curKiB / 1024,
        peakMiB: peakKiB / 1024,
      }
    } catch {
      return { currentMiB: 0, peakMiB: 0 }
    }
  }
  const ps = spawnSync("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8" })
  const kb = Number(ps.stdout?.trim() || "0") || 0
  return { currentMiB: kb / 1024, peakMiB: kb / 1024 }
}

/** Batched non-blocking RSS sampler across multiple PIDs (reads /proc or runs a single async ps). */
export async function sampleProcessesRssMiB(
  pids: ReadonlyArray<number>,
): Promise<Map<number, { readonly currentMiB: number; readonly peakMiB: number }>> {
  const uniquePids = [...new Set(pids.filter((p) => Number.isInteger(p) && p > 0))]
  const out = new Map<number, { readonly currentMiB: number; readonly peakMiB: number }>()
  if (uniquePids.length === 0) return out
  if (existsSync("/proc")) {
    for (const pid of uniquePids) {
      out.set(pid, sampleProcessRssMiB(pid))
    }
    return out
  }
  const res = await runCmd("ps", ["-o", "pid=,rss=", "-p", uniquePids.join(",")], { timeoutMs: 2000 }).catch(() => null)
  if (res && res.status === 0) {
    for (const line of res.stdout.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/)
      if (parts.length < 2) continue
      const pid = Number(parts[0])
      const kb = Number(parts[1])
      if (Number.isInteger(pid) && Number.isFinite(kb)) {
        const mib = kb / 1024
        out.set(pid, { currentMiB: mib, peakMiB: mib })
      }
    }
  }
  return out
}

export async function runCmd(
  bin: string,
  args: ReadonlyArray<string>,
  opts: { readonly env?: Record<string, string>; readonly stdin?: string | Buffer; readonly timeoutMs?: number } = {},
): Promise<{ readonly status: number; readonly stdout: string; readonly stderr: string; readonly durationMs: number }> {
  const t0 = performance.now()
  return await new Promise((resolveDone, reject) => {
    const child = spawn(bin, [...args], {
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
      resolveDone({ status: code ?? 1, stdout, stderr, durationMs: performance.now() - t0 })
    })
    if (opts.stdin !== undefined) child.stdin.end(opts.stdin)
    else child.stdin.end()
  })
}

export function getGitInfo(repoRoot: string): BenchmarkReport["git"] {
  const rev = spawnSync("git", ["-C", repoRoot, "rev-parse", "--short", "HEAD"], { encoding: "utf8" })
  const branch = spawnSync("git", ["-C", repoRoot, "rev-parse", "--abbrev-ref", "HEAD"], { encoding: "utf8" })
  const dirty = spawnSync("git", ["-C", repoRoot, "status", "--porcelain"], { encoding: "utf8" })
  return {
    commit: rev.status === 0 ? rev.stdout.trim() : "unknown",
    branch: branch.status === 0 ? branch.stdout.trim() : "unknown",
    dirty: dirty.status === 0 ? dirty.stdout.trim().length > 0 : false,
  }
}

export function getEnvInfo(extra: { readonly profile?: string; readonly provider?: string } = {}): BenchmarkReport["env"] {
  const py = spawnSync("python3", ["--version"], { encoding: "utf8" })
  const pyVer = py.status === 0 ? `${py.stdout}${py.stderr}`.trim().replace(/^Python\s+/i, "") : null
  return {
    platform: process.platform,
    arch: process.arch,
    cpus: cpus().length,
    bunVersion: Bun.version,
    pythonVersion: pyVer,
    hasZstd,
    ...extra,
  }
}
