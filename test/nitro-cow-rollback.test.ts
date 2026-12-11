import { describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { createServer, request as httpRequest } from "node:http"
import { request as httpsRequest } from "node:https"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { encodeCompactPayload } from "../src/core/guest.ts"
import { base as basePlugin } from "../src/plugins/base/index.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const AGENT_PY = join(GUEST_DIR, "agent.py")

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const COMP = hasZstd ? "zstd" : "gzip"

function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-cow-arch-"))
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

async function waitForFile(path: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) return
    await Bun.sleep(15)
  }
  throw new Error(`timeout waiting for file: ${path}`)
}

async function waitForReadyJson(path: string, timeoutMs = 8000): Promise<{ port: number; tls: boolean }> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) {
      try {
        const parsed = JSON.parse(readFileSync(path, "utf8")) as { port: number; tls: boolean }
        if (parsed.port > 0) return parsed
      } catch {
        // retry
      }
    }
    await Bun.sleep(15)
  }
  throw new Error(`timeout waiting for ready json: ${path}`)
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
    if (opts.stdin !== undefined) {
      child.stdin.end(opts.stdin)
    } else {
      child.stdin.end()
    }
  })
}

async function agentRequest(opts: {
  port: number
  tls?: boolean
  method: string
  path: string
  token?: string
  body?: string
  onChunk?: (text: string) => void
}): Promise<{ status: number; body: string }> {
  return await new Promise((resolveDone, reject) => {
    const reqFn = opts.tls ? httpsRequest : httpRequest
    const headers: Record<string, string> = {}
    if (opts.token !== undefined) headers.Authorization = `Bearer ${opts.token}`
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json"
      headers["Content-Length"] = String(Buffer.byteLength(opts.body))
    }
    const req = reqFn(
      {
        host: "127.0.0.1",
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers,
        ...(opts.tls ? { rejectUnauthorized: false } : {}),
      },
      (res) => {
        let out = ""
        res.on("data", (chunk) => {
          const text = String(chunk)
          out += text
          opts.onChunk?.(text)
        })
        res.on("end", () => resolveDone({ status: res.statusCode ?? 0, body: out }))
      },
    )
    req.on("error", reject)
    if (opts.body !== undefined) req.write(opts.body)
    req.end()
  })
}

function makeShimBin(
  dir: string,
  opts: {
    withBtrfs?: boolean
    withXfs?: boolean
    withExt4?: boolean
    failOverlayOnBtrfs?: boolean
    logFile?: string
  } = {},
): string {
  const shimDir = join(dir, "shim-bin")
  mkdirSync(shimDir, { recursive: true })
  const logStmt = opts.logFile ? `printf '%s\\n' "$0 $*" >> ${JSON.stringify(opts.logFile)}` : ":"

  // mount shim: simulates overlay smoke-test failure on btrfs when requested
  writeFileSync(
    join(shimDir, "mount"),
    `#!/usr/bin/env bash
${logStmt}
if [ "${opts.failOverlayOnBtrfs ? "1" : "0"}" = "1" ]; then
  case "$*" in
    *"-t overlay"*"active/upper"*) exit 1 ;;
  esac
fi
exit 0
`,
  )
  chmodSync(join(shimDir, "mount"), 0o755)

  writeFileSync(join(shimDir, "umount"), `#!/usr/bin/env bash\n${logStmt}\nexit 0\n`)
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
    writeFileSync(join(shimDir, "mkfs.btrfs"), `#!/usr/bin/env bash\n${logStmt}\nexit 0\n`)
    chmodSync(join(shimDir, "mkfs.btrfs"), 0o755)

    // Functional btrfs subvolume shim backed by directories so CoW snapshot & Tier-1 swap run end-to-end!
    writeFileSync(
      join(shimDir, "btrfs"),
      `#!/usr/bin/env bash
set -u
${logStmt}
if [ "\${1:-}" = "subvolume" ]; then
  sub="\${2:-}"
  shift 2
  case "$sub" in
    create)
      mkdir -p "$1"
      exit 0
      ;;
    snapshot)
      ro=0
      if [ "\${1:-}" = "-r" ]; then
        ro=1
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

  if (opts.withXfs) {
    writeFileSync(join(shimDir, "mkfs.xfs"), `#!/usr/bin/env bash\n${logStmt}\nexit 0\n`)
    chmodSync(join(shimDir, "mkfs.xfs"), 0o755)
  }

  if (opts.withExt4 !== false) {
    writeFileSync(join(shimDir, "mkfs.ext4"), `#!/usr/bin/env bash\n${logStmt}\nexit 0\n`)
    chmodSync(join(shimDir, "mkfs.ext4"), 0o755)
  }

  return shimDir
}

describe("Track 2: Base image btrfs-progs and xfsprogs", () => {
  test("base plugin includes btrfs-progs and xfsprogs in Debian apt-get install layer", () => {
    const layers = basePlugin().image!({
      settings: {
        cpu: 2,
        memoryMiB: 4096,
        timeoutHours: 24,
        idleMinutes: 30,
        keepSnapshots: 2,
        git: { name: "Test", email: "t@example.com" },
        welcome: { enabled: true, prompt: "hi" },
        repos: [],
        repoPanes: {},
        image: [],
        ports: [],
        preview: {},
      },
      profile: { name: "test", dir: "/tmp" },
    } as never)
    const baseLayer = layers.find((l) => l.id === "base")
    expect(baseLayer).toBeDefined()
    const cmds = baseLayer!.commands.join("\n")
    expect(cmds).toContain("zstd")
    expect(cmds).toContain("btrfs-progs")
    expect(cmds).toContain("xfsprogs")
  })
})

describe("Track 2: Non-freezing live snapshot (sbx-skip-exit fix, CoW probe, throttling, retention)", () => {
  test.skipIf(!hasPython)(
    "live --snapshot (stop_first=0) does NOT create sbx-skip-exit or call global sync and caps zstd to -T2; --stop-first --snapshot DOES create sbx-skip-exit and uses zstd -T0",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-cow-live-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const shimLog = join(dir, "shims.log")
      const shimDir = makeShimBin(dir, { logFile: shimLog })

      // Add shims for sync and zstd (wrapper around real zstd if present) to inspect exact flags!
      writeFileSync(
        join(shimDir, "sync"),
        `#!/usr/bin/env bash
printf 'sync_called\\n' >> ${JSON.stringify(shimLog)}
exit 0
`,
      )
      chmodSync(join(shimDir, "sync"), 0o755)
      if (hasZstd) {
        const realZstd = String(spawnSync("which", ["zstd"]).stdout).trim()
        writeFileSync(
          join(shimDir, "zstd"),
          `#!/usr/bin/env bash
printf 'zstd %s\\n' "$*" >> ${JSON.stringify(shimLog)}
exec ${JSON.stringify(realZstd)} "$@"
`,
        )
        chmodSync(join(shimDir, "zstd"), 0o755)
      }

      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, join(diskDir, "upper"), join(diskDir, "docker")]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
      writeFileSync(join(runDir, "sbx-root-ready"), "")
      writeFileSync(join(runDir, "sbx-disk-fs"), "ext4\n")
      writeFileSync(join(diskDir, "upper", "hello.txt"), "live-data\n")
      writeFileSync(join(nitroDir, "disk-mode"), "ebs")
      writeFileSync(join(snapDir, "token"), "tok-live-1")

      const uploadedBlobs = new Map<string, Buffer>()
      const committed: string[] = []
      const snapSrv = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1")
        if (url.pathname === "/health") {
          res.writeHead(200)
          res.end("ok\n")
          return
        }
        if (url.pathname === "/presign/upload/local" || url.pathname === "/presign/upload/init") {
          res.writeHead(404, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ error: "not found" }))
          return
        }
        if (url.pathname === "/upload") {
          const id = url.searchParams.get("id") ?? ""
          const part = url.searchParams.get("part") ?? "upper"
          const chunks: Buffer[] = []
          req.on("data", (c) => chunks.push(Buffer.from(c)))
          req.on("end", () => {
            uploadedBlobs.set(`${id}:${part}`, Buffer.concat(chunks))
            res.writeHead(200, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ ok: true }))
          })
          return
        }
        if (url.pathname === "/commit") {
          committed.push(url.searchParams.get("id") ?? "")
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ ok: true, id: url.searchParams.get("id") }))
          return
        }
        res.writeHead(404)
        res.end("not found")
      })
      await new Promise<void>((r) => snapSrv.listen(0, "127.0.0.1", r))
      const port = (snapSrv.address() as { port: number }).port
      writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${port}`)

      const env: Record<string, string> = {
        ...(process.env as Record<string, string>),
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
      }

      try {
        // 1. Live snapshot (stop_first=0): MUST NOT create sbx-skip-exit, MUST NOT call sync!
        const liveRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--snapshot", "snap-live-1"], {
          env,
          timeoutMs: 10_000,
        })
        expect(liveRes.status).toBe(0)
        expect(existsSync(join(runDir, "sbx-skip-exit"))).toBe(false)
        expect(committed).toContain("snap-live-1")

        const logAfterLive = existsSync(shimLog) ? readFileSync(shimLog, "utf8") : ""
        expect(logAfterLive).not.toContain("sync_called")
        if (hasZstd) {
          expect(logAfterLive).toContain("zstd -T2 -1 -c")
          expect(logAfterLive).not.toContain("zstd -T0 -1 -c")
        }

        // Verify uploaded tar archive root is `upper/...`
        const blob = uploadedBlobs.get("snap-live-1:upper")!
        expect(blob.length).toBeGreaterThan(0)
        const listCmd = hasZstd ? "zstd -d -c | tar -tf -" : "gzip -d -c | tar -tf -"
        const tarList = await runCmd("bash", ["-c", listCmd], { stdin: blob })
        expect(tarList.status).toBe(0)
        expect(tarList.stdout).toContain("upper/hello.txt")

        // 2. Stop-first snapshot (stop_first=1, e.g. `sbx sleep`): MUST create sbx-skip-exit!
        writeFileSync(shimLog, "")
        const sleepRes = await runCmd(
          "bash",
          [join(runtimeDir, "launch.sh"), "--stop-first", "--snapshot", "snap-sleep-1"],
          { env, timeoutMs: 10_000 },
        )
        expect(sleepRes.status).toBe(0)
        expect(existsSync(join(runDir, "sbx-skip-exit"))).toBe(true)
        const logAfterSleep = readFileSync(shimLog, "utf8")
        expect(logAfterSleep).toContain("sync_called")
        if (hasZstd) {
          expect(logAfterSleep).toContain("zstd -T0 -1 -c")
        }
      } finally {
        await new Promise<void>((r) => snapSrv.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "_sbx_init_disk probes btrfs -> xfs -> ext4 with overlay smoke-test fallback, keeps archive root upper/, and enforces Tier-1 retention cap & 20% free disk guard",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-cow-probe-"))

      async function runInitDisk(opts: {
        withBtrfs: boolean
        withXfs: boolean
        failOverlayOnBtrfs?: boolean
        procFilesystems: string
        loopDevDir?: string
      }) {
        const sub = mkdtempSync(join(dir, "case-"))
        const runDir = join(sub, "run")
        const diskDir = join(sub, "disk")
        const rootDir = join(sub, "root")
        const backingDir = join(sub, "backing")
        const procFs = join(sub, "proc-filesystems")
        const logFile = join(sub, "ops.log")
        for (const d of [runDir, diskDir, rootDir, backingDir]) mkdirSync(d, { recursive: true })
        writeFileSync(procFs, opts.procFilesystems)
        const shimDir = makeShimBin(sub, {
          withBtrfs: opts.withBtrfs,
          withXfs: opts.withXfs,
          failOverlayOnBtrfs: opts.failOverlayOnBtrfs,
          logFile,
        })
        // Restrict PATH so real host mkfs.btrfs / mkfs.xfs cannot interfere with probe cases
        const cleanBin = join(sub, "clean-bin")
        mkdirSync(cleanBin, { recursive: true })
        for (const tool of ["bash", "env", "mkdir", "rm", "rmdir", "truncate", "grep", "cat", "printf", "find", "ls", "cp", "awk", "df", "tar", "gzip", "python3"]) {
          const p = String(spawnSync("which", [tool]).stdout).trim()
          if (p) symlinkSync(p, join(cleanBin, tool))
        }
        const env: Record<string, string> = {
          ...(process.env as Record<string, string>),
          PATH: `${shimDir}:${cleanBin}`,
          SBX_RUN_DIR: runDir,
          SBX_DISK_DIR: diskDir,
          SBX_ROOT_DIR: rootDir,
          SBX_DISK_BACKING_DIR: backingDir,
          SBX_PROC_FILESYSTEMS: procFs,
          ...(opts.loopDevDir ? { SBX_LOOP_DEV_DIR: opts.loopDevDir } : {}),
        }
        const res = await runCmd(
          "bash",
          [
            "-c",
            `
            eval "$(awk '/^DISK=/{p=1} /^_sbx_upload_snapshot\\(\\)/{p=0} p' ${JSON.stringify(LAUNCH_SH)})"
            _sbx_init_disk 1
            echo "FS=$DISK_FS UPPER=$UPPER_DIR WORK=$WORK_DIR DOCKER=$DOCKER_DIR"
            `,
          ],
          { env, timeoutMs: 8000 },
        )
        return { res, runDir, diskDir, log: existsSync(logFile) ? readFileSync(logFile, "utf8") : "" }
      }

      try {
        // Case 1: btrfs available + kernel supports btrfs + overlay smoke-test passes -> btrfs!
        const c1 = await runInitDisk({
          withBtrfs: true,
          withXfs: true,
          procFilesystems: "nodev\toverlay\n\tbtrfs\n\txfs\n\text4\n",
        })
        expect(c1.res.status).toBe(0)
        expect(readFileSync(join(c1.runDir, "sbx-disk-fs"), "utf8").trim()).toBe("btrfs")
        expect(c1.res.stdout).toContain(`FS=btrfs UPPER=${c1.diskDir}/active/upper WORK=${c1.diskDir}/active/work DOCKER=${c1.diskDir}/docker`)
        expect(existsSync(join(c1.diskDir, "active", "upper"))).toBe(true)
        expect(existsSync(join(c1.diskDir, "active", "work"))).toBe(true)
        expect(existsSync(join(c1.diskDir, "docker"))).toBe(true)
        expect(c1.log).toContain("mkfs.btrfs -q -f -K -O no-holes,free-space-tree")

        // Case 2: btrfs overlay smoke-test FAILS -> cleanly falls through to xfs!
        const c2 = await runInitDisk({
          withBtrfs: true,
          withXfs: true,
          failOverlayOnBtrfs: true,
          procFilesystems: "nodev\toverlay\n\tbtrfs\n\txfs\n\text4\n",
        })
        expect(c2.res.status).toBe(0)
        expect(readFileSync(join(c2.runDir, "sbx-disk-fs"), "utf8").trim()).toBe("xfs")
        expect(c2.res.stdout).toContain(`FS=xfs UPPER=${c2.diskDir}/upper WORK=${c2.diskDir}/work`)
        expect(c2.log).toContain("mkfs.xfs -q -f -K -m reflink=1,crc=1")

        // Case 3: neither mkfs.btrfs nor mkfs.xfs present -> cleanly falls back to ext4!
        const c3 = await runInitDisk({
          withBtrfs: false,
          withXfs: false,
          procFilesystems: "nodev\toverlay\n\text4\n",
        })
        expect(c3.res.status).toBe(0)
        expect(readFileSync(join(c3.runDir, "sbx-disk-fs"), "utf8").trim()).toBe("ext4")
        expect(c3.res.stdout).toContain(`FS=ext4 UPPER=${c3.diskDir}/upper`)

        // Case 3b: no /dev/loop-control or /dev/loop0 -> short-circuits straight to bind without running mkfs.*!
        const noLoopDir = join(dir, "no-loop-dev")
        mkdirSync(noLoopDir, { recursive: true })
        const c3b = await runInitDisk({
          withBtrfs: true,
          withXfs: true,
          procFilesystems: "nodev\toverlay\n\tbtrfs\n\txfs\n\text4\n",
          loopDevDir: noLoopDir,
        })
        expect(c3b.res.status).toBe(0)
        expect(readFileSync(join(c3b.runDir, "sbx-disk-fs"), "utf8").trim()).toBe("bind")
        expect(c3b.res.stdout).toContain(`FS=bind UPPER=${c3b.diskDir}/upper`)
        expect(c3b.log).not.toContain("mkfs.btrfs")
        expect(c3b.log).not.toContain("mkfs.xfs")
        expect(c3b.log).not.toContain("mkfs.ext4")

        // Case 4: btrfs live snapshots retain at most 3, archive root stays `upper/`, and <20% free prunes!
        const snapSub = mkdtempSync(join(dir, "btrfs-snap-"))
        const sRun = join(snapSub, "run")
        const sNitro = join(snapSub, "nitro")
        const sSnap = join(snapSub, "snap")
        const sDisk = join(snapSub, "disk")
        const sRoot = join(snapSub, "root")
        const sRuntime = join(snapSub, "runtime")
        const sShim = makeShimBin(snapSub, { withBtrfs: true })
        for (const d of [sRun, sNitro, sSnap, sDisk, sRoot, sRuntime, join(sDisk, "active", "upper"), join(sDisk, "active", "work"), join(sDisk, "docker")]) {
          mkdirSync(d, { recursive: true })
        }
        writeFileSync(join(sRuntime, "launch.sh"), readFileSync(LAUNCH_SH))
        chmodSync(join(sRuntime, "launch.sh"), 0o755)
        writeFileSync(join(sRuntime, "layer.py"), readFileSync(LAYER_PY))
        writeFileSync(join(sRun, "sbx-root-ready"), "")
        writeFileSync(join(sRun, "sbx-disk-fs"), "btrfs\n")
        writeFileSync(join(sDisk, ".base-id"), "base-42\n")
        writeFileSync(join(sSnap, "token"), "tok-btrfs")
        writeFileSync(join(sNitro, "disk-mode"), "ephemeral")

        const uploads = new Map<string, Buffer>()
        const srv = createServer((req, res) => {
          const url = new URL(req.url ?? "/", "http://127.0.0.1")
          if (url.pathname === "/health") {
            res.writeHead(200); res.end("ok\n"); return
          }
          if (url.pathname.startsWith("/presign/")) {
            res.writeHead(404, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ error: "not found" }))
            return
          }
          if (url.pathname === "/upload") {
            const id = url.searchParams.get("id") ?? ""
            const chunks: Buffer[] = []
            req.on("data", (c) => chunks.push(Buffer.from(c)))
            req.on("end", () => {
              uploads.set(id, Buffer.concat(chunks))
              res.writeHead(200); res.end("{}")
            })
            return
          }
          if (url.pathname === "/commit") {
            res.writeHead(200); res.end(JSON.stringify({ ok: true })); return
          }
          res.writeHead(404); res.end("not found")
        })
        await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
        const port = (srv.address() as { port: number }).port
        writeFileSync(join(sNitro, "snapshot-url"), `http://127.0.0.1:${port}`)

        const sEnv: Record<string, string> = {
          ...(process.env as Record<string, string>),
          PATH: `${sShim}:${process.env.PATH ?? "/usr/bin:/bin"}`,
          SBX_RUN_DIR: sRun,
          SBX_NITRO_DIR: sNitro,
          SBX_SNAPSHOT_DIR: sSnap,
          SBX_DISK_DIR: sDisk,
          SBX_ROOT_DIR: sRoot,
          SBX_RUNTIME_DIR: sRuntime,
          SBX_TEST_DISK_FREE_PCT: "65",
        }
        try {
          for (const id of ["s1", "s2", "s3", "s4"]) {
            writeFileSync(join(sDisk, "active", "upper", "state.txt"), `val-${id}\n`)
            const r = await runCmd("bash", [join(sRuntime, "launch.sh"), "--snapshot", id], { env: sEnv, timeoutMs: 10_000 })
            expect(r.status).toBe(0)
            await Bun.sleep(25)
          }
          // Retention cap = 3 -> s1 pruned, s2/s3/s4 retained!
          expect(existsSync(join(sDisk, ".snapshots", "s1"))).toBe(false)
          expect(existsSync(join(sDisk, ".snapshots", "s2"))).toBe(true)
          expect(existsSync(join(sDisk, ".snapshots", "s3"))).toBe(true)
          expect(existsSync(join(sDisk, ".snapshots", "s4"))).toBe(true)
          const meta4 = JSON.parse(readFileSync(join(sDisk, ".snapshots", "s4", "meta.json"), "utf8")) as {
            snapId: string
            diskBaseId: string
            fs: string
          }
          expect(meta4).toMatchObject({ snapId: "s4", diskBaseId: "base-42", fs: "btrfs" })

          // Archive root on btrfs MUST still be `upper/...` (not `active/upper/...`)!
          const listCmd = hasZstd ? "zstd -d -c | tar -tf -" : "gzip -d -c | tar -tf -"
          const listed = await runCmd("bash", ["-c", listCmd], { stdin: uploads.get("s4")! })
          expect(listed.status).toBe(0)
          expect(listed.stdout).toContain("upper/state.txt")
          expect(listed.stdout).not.toContain("active/upper")

          // Disk pressure (<20% free) prunes local CoW snapshots!
          const lowRes = await runCmd("bash", [join(sRuntime, "launch.sh"), "--snapshot", "s5"], {
            env: { ...sEnv, SBX_TEST_DISK_FREE_PCT: "12" },
            timeoutMs: 10_000,
          })
          expect(lowRes.status).toBe(0)
          expect(existsSync(join(sDisk, ".snapshots", "s5"))).toBe(false)
          expect(existsSync(join(sDisk, ".snapshots", "s4"))).toBe(false)
        } finally {
          await new Promise<void>((r) => srv.close(() => r()))
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Track 2: layer.py merge FICLONE reflink & fallback", () => {
  test.skipIf(!hasPython)(
    "attempts FICLONE ioctl (0x40049409) for regular files and falls back cleanly on EOPNOTSUPP/EXDEV",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-ficlone-"))
      try {
        const script = `
import errno, importlib.util, os, shutil, sys

spec = importlib.util.spec_from_file_location("layer", sys.argv[1])
layer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layer)

root = sys.argv[2]

# 1. Mock FICLONE succeeding: verify ioctl(dst_fd, 0x40049409, src_fd) is called and shutil.copy2 is skipped!
d1 = os.path.join(root, "case1")
os.makedirs(os.path.join(d1, "base", "upper"), exist_ok=True)
os.makedirs(os.path.join(d1, "active", "upper"), exist_ok=True)
with open(os.path.join(d1, "base", "upper", "a.txt"), "w") as f:
    f.write("from-base\\n")
os.chmod(os.path.join(d1, "base", "upper", "a.txt"), 0o640)
with open(os.path.join(d1, "active", "upper", "b.txt"), "w") as f:
    f.write("from-active\\n")

ioctl_calls = []
copy2_calls = []
orig_ioctl = layer.fcntl.ioctl
orig_copy2 = shutil.copy2
orig_link = os.link

def fake_ficlone_ok(dst_fd, req, src_fd):
    ioctl_calls.append(req)
    assert req == 0x40049409
    data = os.pread(src_fd, 1024 * 1024, 0)
    os.write(dst_fd, data)
    return 0

def spy_copy2(*a, **kw):
    copy2_calls.append(a)
    return orig_copy2(*a, **kw)

layer.fcntl.ioctl = fake_ficlone_ok
shutil.copy2 = spy_copy2
try:
    stage1 = os.path.join(root, "stage1")
    out1 = layer.merge_layers(d1, stage1)
    assert len(ioctl_calls) == 2, f"expected 2 FICLONE calls, got {len(ioctl_calls)}"
    assert len(copy2_calls) == 0, f"expected 0 copy2 calls on FICLONE hit, got {len(copy2_calls)}"
    assert open(os.path.join(out1, "a.txt")).read() == "from-base\\n"
    assert open(os.path.join(out1, "b.txt")).read() == "from-active\\n"
    assert (os.stat(os.path.join(out1, "a.txt")).st_mode & 0o777) == 0o640
finally:
    layer.fcntl.ioctl = orig_ioctl
    shutil.copy2 = orig_copy2

# 2. Mock FICLONE raising EOPNOTSUPP and os.link raising EXDEV -> must fall back cleanly to shutil.copy2!
ioctl_calls.clear()
copy2_calls.clear()
def fake_ficlone_eopnotsupp(dst_fd, req, src_fd):
    ioctl_calls.append(req)
    raise OSError(errno.EOPNOTSUPP, "not supported")

def fake_link_exdev(src, dst, **kw):
    raise OSError(errno.EXDEV, "cross-device link")

layer.fcntl.ioctl = fake_ficlone_eopnotsupp
os.link = fake_link_exdev
shutil.copy2 = spy_copy2
try:
    stage2 = os.path.join(root, "stage2")
    out2 = layer.merge_layers(d1, stage2, upper_dir=os.path.join(d1, "active", "upper"))
    assert len(ioctl_calls) == 1, f"expected 1 cached FICLONE probe on EOPNOTSUPP, got {len(ioctl_calls)}"
    assert len(copy2_calls) == 2
    assert open(os.path.join(out2, "a.txt")).read() == "from-base\\n"
    assert open(os.path.join(out2, "b.txt")).read() == "from-active\\n"
finally:
    layer.fcntl.ioctl = orig_ioctl
    os.link = orig_link
    shutil.copy2 = orig_copy2

# 3. Real unmocked merge on host filesystem succeeds cleanly regardless of FS reflink support!
stage3 = os.path.join(root, "stage3")
out3 = layer.merge_layers(d1, stage3)
assert open(os.path.join(out3, "a.txt")).read() == "from-base\\n"
assert open(os.path.join(out3, "b.txt")).read() == "from-active\\n"
print("FICLONE_OK")
`
        const res = await runCmd("python3", ["-c", script, LAYER_PY, dir], { timeoutMs: 8000 })
        expect(res.status).toBe(0)
        expect(res.stdout.trim()).toBe("FICLONE_OK")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Track 2: agent.py POST /v1/rollback?stream=1 & end-to-end PID 1 rollback supervision", () => {
  test.skipIf(!hasPython)(
    "agent.py POST /v1/rollback?stream=1 enforces auth, returns 400 on invalid bundleB64/env without touching live sandbox, returns 409 on concurrent rollback, and streams S:/E:/P: lines",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-agent-rb-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const rootDir = join(dir, "root")
      const readyJson = join(dir, "agent-ready.json")
      for (const d of [runDir, nitroDir, snapDir, rootDir]) mkdirSync(d, { recursive: true })

      // Seed existing live sandbox files to prove 400 validation errors NEVER touch them!
      const liveEnvPath = join(runDir, "sbx-claim-env.sh")
      writeFileSync(liveEnvPath, "export LIVE_MARKER='untouched'\n")
      writeFileSync(join(runDir, "sbx-root-ready"), "")

      const token = "super-secret-rollback-token"
      const tokenHash = createHash("sha256").update(token).digest("hex")
      const agentProc = spawn(
        "python3",
        [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--insecure-test", "--no-chroot", "--ready-file", readyJson],
        {
          env: {
            ...(process.env as Record<string, string>),
            SBX_AGENT_TOKEN_HASH: tokenHash,
            SBX_RUN_DIR: runDir,
            SBX_NITRO_DIR: nitroDir,
            SBX_SNAPSHOT_DIR: snapDir,
            SBX_ROOT_DIR: rootDir,
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      )

      try {
        const { port } = await waitForReadyJson(readyJson)

        // 1. Wrong auth -> 401
        const unauth = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: "wrong-token",
          body: "{}",
        })
        expect(unauth.status).toBe(401)

        // 2. Invalid JSON -> 400, live sandbox untouched
        const badJson = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: "{not-json",
        })
        expect(badJson.status).toBe(400)
        expect(readFileSync(liveEnvPath, "utf8")).toBe("export LIVE_MARKER='untouched'\n")
        expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)

        // 3. Invalid env key (shell injection) & forbidden SBX_AGENT_TOKEN_HASH -> 400, live sandbox untouched
        for (const badEnv of [{ "EVIL;rm": "1" }, { SBX_AGENT_TOKEN_HASH: "abc" }]) {
          const r = await agentRequest({
            port,
            method: "POST",
            path: "/v1/rollback?stream=1",
            token,
            body: JSON.stringify({
              snapshotId: "nitro:s3:snap-bad",
              snapKeyId: "snap-bad",
              env: badEnv,
              command: ["bash", "/run/sbx/boot.sh"],
            }),
          })
          expect(r.status).toBe(400)
          expect(readFileSync(liveEnvPath, "utf8")).toBe("export LIVE_MARKER='untouched'\n")
          expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)
        }

        // 4. Invalid bundleB64 (invalid base64 & path traversal) -> 400, live sandbox untouched
        const badB64 = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: JSON.stringify({
            snapshotId: "nitro:s3:snap-bad-b64",
            snapKeyId: "snap-bad-b64",
            bundleB64: "!!!not-base64!!!",
            env: { OK_VAR: "1" },
            command: ["bash", "/run/sbx/boot.sh"],
          }),
        })
        expect(badB64.status).toBe(400)
        expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)
        expect(existsSync(join(runDir, "sbx-rollback-stage"))).toBe(false)

        const traversalBundle = encodeCompactPayload(new Map([["/run/sbx/../../escape.sh", { content: "x", mode: "644" }]]))
        const badTrav = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: JSON.stringify({
            snapshotId: "nitro:s3:snap-trav",
            snapKeyId: "snap-trav",
            bundleB64: traversalBundle,
          }),
        })
        expect(badTrav.status).toBe(400)
        expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)

        // 5. Valid rollback streams S:/E:/P: lines AND rejects a concurrent rollback with 409 Conflict!
        const validBundle = encodeCompactPayload(
          new Map([["/run/sbx/boot.sh", { content: "#!/usr/bin/env bash\necho ok\n", mode: "755" }]]),
        )
        const payload = JSON.stringify({
          snapshotId: "nitro:s3:snap-ok-1",
          snapKeyId: "snap-ok-1",
          directRestoreJson: { base: { compression: COMP, s3Url: "https://example.invalid/snapshots/base-1.tar.zst" } },
          bundleB64: validBundle,
          env: { ROLLBACK_GEN: "2" },
          command: ["bash", "/run/sbx/boot.sh"],
          boot: "boot-rb-2",
          snapshotToken: "new-snap-tok",
          exitId: "sbx-api-rb-exit",
        })

        const streamedLines: string[] = []
        const rb1Promise = agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: payload,
          onChunk: (txt) => streamedLines.push(txt),
        })

        // Wait until sbx-rollback-req & sbx-boot-stream.fifo exist (rollback 1 is in flight!)
        await waitForFile(join(runDir, "sbx-rollback-req"))
        await waitForFile(join(runDir, "sbx-boot-stream.fifo"))

        // Verify staged files were unpacked cleanly (and directRestoreJson dict was serialized)
        expect(existsSync(join(runDir, "sbx-rollback-stage", "sbx-bundle", "boot.sh"))).toBe(true)
        expect(readFileSync(join(runDir, "sbx-rollback-stage", "token"), "utf8")).toBe("new-snap-tok")
        expect(readFileSync(join(runDir, "sbx-rollback-stage", "exit-id"), "utf8")).toBe("sbx-api-rb-exit")
        const stagedMeta = JSON.parse(readFileSync(join(runDir, "sbx-rollback-stage", "rollback-meta.json"), "utf8")) as {
          snapKeyId: string
          targetBaseId: string
        }
        expect(stagedMeta.snapKeyId).toBe("snap-ok-1")
        expect(stagedMeta.targetBaseId).toBe("base-1")

        // Concurrent rollback MUST get 409 Conflict immediately!
        const concurrent = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: payload,
        })
        expect(concurrent.status).toBe(409)

        // Simulate PID 1 writing S:/E:/P:/S:ready to sbx-boot-stream.fifo
        const fifoPath = join(runDir, "sbx-boot-stream.fifo")
        const writerRes = await runCmd(
          "python3",
          [
            "-c",
            `import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY)
os.write(fd, b"S:booting\\nE:rollback:tier1\\nP:t3:ready:1\\nS:ready\\n")
os.close(fd)
`,
            fifoPath,
          ],
          { timeoutMs: 5000 },
        )
        expect(writerRes.status).toBe(0)

        const rb1 = await rb1Promise
        expect(rb1.status).toBe(200)
        expect(rb1.body.trim().split("\n")).toEqual([
          "S:booting",
          "E:rollback:tier1",
          "P:t3:ready:1",
          "S:ready",
        ])

        // After rb1 completes, rollback_lock is released so a subsequent rollback (with string directRestoreJson) succeeds!
        rmSync(join(runDir, "sbx-rollback-req"), { force: true })
        const rb2Promise = agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: JSON.stringify({
            snapshotId: "nitro:s3:snap-ok-2",
            snapKeyId: "snap-ok-2",
            directRestoreJson: JSON.stringify({ base: { compression: COMP, s3Url: "https://example.invalid/snapshots/base-2.tar.zst" } }),
            bundleB64: validBundle,
            env: { ROLLBACK_GEN: "3" },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: "boot-rb-3",
            snapshotToken: "tok-3",
            exitId: "exit-3",
          }),
        })
        await waitForFile(join(runDir, "sbx-rollback-req"))
        await waitForFile(join(runDir, "sbx-boot-stream.fifo"))
        await runCmd("python3", ["-c", `import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY); os.write(fd,b"S:ready\\n"); os.close(fd)`, fifoPath])
        const rb2 = await rb2Promise
        expect(rb2.status).toBe(200)
        expect(rb2.body.trim()).toBe("S:ready")
      } finally {
        agentProc.kill("SIGKILL")
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq)(
    "full PID 1 launch.sh + agent.py in-pod rollback: survives Tier-1 CoW swap & Tier-2 same-base delta skip without exiting or uploading exit snapshot, and streams S:failed on error",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-e2e-rb-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const backingDir = join(dir, "backing")
      const procFs = join(dir, "proc-filesystems")
      const bootMarker = join(dir, "boot-history.log")
      const shimDir = makeShimBin(dir, { withBtrfs: true })

      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, backingDir]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(procFs, "nodev\toverlay\n\tbtrfs\n\text4\n")
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
      writeFileSync(join(runtimeDir, "agent.py"), readFileSync(AGENT_PY))

      // Prepare archives for initial base, Tier-2 same-base delta, and snapshot upload server
      const baseBlob = makeArchive({ "upper/base-file.txt": "from-base-v1\n" })
      const deltaBlob = makeArchive({ "upper/delta-file.txt": "from-tier2-delta\n" })
      let baseFetches = 0
      let deltaFetches = 0
      const exitCommits: string[] = []

      const srv = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1")
        if (url.pathname === "/health") {
          res.writeHead(200); res.end("ok\n"); return
        }
        if (url.pathname.startsWith("/presign/")) {
          res.writeHead(404, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ error: "not found" }))
          return
        }
        if (url.pathname === "/upload") {
          req.resume()
          req.on("end", () => {
            res.writeHead(200); res.end("{}")
          })
          return
        }
        if (url.pathname === "/commit") {
          if (url.searchParams.get("exit") === "1") {
            exitCommits.push(url.searchParams.get("id") ?? "")
          }
          res.writeHead(200); res.end(JSON.stringify({ ok: true })); return
        }
        if (url.pathname === "/blobs/base-1.tar.zst") {
          baseFetches += 1
          res.writeHead(200, { "Content-Length": String(baseBlob.length) })
          res.end(baseBlob)
          return
        }
        if (url.pathname === "/blobs/delta-2.tar.zst") {
          deltaFetches += 1
          res.writeHead(200, { "Content-Length": String(deltaBlob.length) })
          res.end(deltaBlob)
          return
        }
        res.writeHead(404)
        res.end("not found")
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      const srvPort = (srv.address() as { port: number }).port

      // Pick a free ephemeral port for agent.py
      const probeSrv = createServer()
      await new Promise<void>((r) => probeSrv.listen(0, "127.0.0.1", r))
      const agentPort = (probeSrv.address() as { port: number }).port
      await new Promise<void>((r) => probeSrv.close(() => r()))

      const agentToken = "e2e-rollback-agent-token"
      const agentTokenHash = createHash("sha256").update(agentToken).digest("hex")

      const env: Record<string, string> = {
        ...(process.env as Record<string, string>),
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
        SBX_DISK_BACKING_DIR: backingDir,
        SBX_PROC_FILESYSTEMS: procFs,
        SBX_AGENT_TOKEN_HASH: agentTokenHash,
        SBX_AGENT_LISTEN: "127.0.0.1",
        SBX_AGENT_PORT: String(agentPort),
        SBX_TEST_DISK_FREE_PCT: "75",
      }

      const pid1 = spawn("bash", [join(runtimeDir, "launch.sh"), "--cold-agent", "1"], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      })
      let pid1Exited = false
      let pid1Err = ""
      pid1.stderr.on("data", (d) => (pid1Err += String(d)))
      const pid1ExitP = new Promise<number | null>((r) =>
        pid1.once("exit", (c) => {
          pid1Exited = true
          r(c)
        }),
      )

      const makeBootScript = (gen: string) => `#!/usr/bin/env bash
set -u
printf 'boot=%s gen_env=%s\\n' ${JSON.stringify(gen)} "\${GEN_ENV:-}" >> ${JSON.stringify(bootMarker)}
printf 'S:booting\\nE:gen:%s\\nS:ready\\n' ${JSON.stringify(gen)} >&"\${SBX_STREAM_FD}"
eval "exec \${SBX_STREAM_FD}>&-"
trap 'exit 0' TERM INT
while true; do sleep 0.1; done
`

      try {
        await waitForFile(join(runDir, "sbx-standby-disk-ready"))
        expect(readFileSync(join(runDir, "sbx-disk-fs"), "utf8").trim()).toBe("btrfs")

        // Wait until real agent.py is listening on TLS!
        const agentDeadline = Date.now() + 8000
        while (Date.now() < agentDeadline) {
          try {
            const h = await agentRequest({ port: agentPort, tls: true, method: "GET", path: "/v1/health", token: agentToken })
            if (h.status === 200) break
          } catch {
            // retry
          }
          await Bun.sleep(30)
        }

        // 1. Claim pod with initial base snapshot `base-1`
        const claimRes = await agentRequest({
          port: agentPort,
          tls: true,
          method: "POST",
          path: "/v1/claim?stream=1",
          token: agentToken,
          body: JSON.stringify({
            diskMode: "ephemeral",
            diskGib: 1,
            snapshotUrl: `http://127.0.0.1:${srvPort}`,
            token: "snap-tok-1",
            exitId: "exit-boot-1",
            directRestoreJson: JSON.stringify({
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst`, sizeBytes: baseBlob.length },
            }),
            restoreJson: JSON.stringify({ base: { compression: COMP } }),
            restoreMetaJson: JSON.stringify({ has_base: true, base_bytes: baseBlob.length, has_docker: false, docker_digest: "" }),
            env: { GEN_ENV: "v1" },
            command: ["bash", "/run/sbx/boot.sh"],
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot1"), mode: "755" }]])),
          }),
        })
        expect(claimRes.status).toBe(200)
        expect(claimRes.body).toContain("S:ready")
        expect(baseFetches).toBe(1)
        expect(readFileSync(join(diskDir, ".base-id"), "utf8").trim()).toBe("base-1")
        expect(readFileSync(join(diskDir, "base", "upper", "base-file.txt"), "utf8")).toBe("from-base-v1\n")

        // 2. Write state, take a LIVE CoW snapshot `snap-cow-1`, then mutate state!
        writeFileSync(join(diskDir, "active", "upper", "work.txt"), "state-at-snap-cow-1\n")
        const snapRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--snapshot", "snap-cow-1"], {
          env,
          timeoutMs: 10_000,
        })
        expect(snapRes.status).toBe(0)
        expect(existsSync(join(diskDir, ".snapshots", "snap-cow-1", "active", "upper", "work.txt"))).toBe(true)

        // Mutate disk after snapshot
        writeFileSync(join(diskDir, "active", "upper", "work.txt"), "corrupted-later-work\n")
        writeFileSync(join(diskDir, "active", "upper", "extra.txt"), "should-disappear\n")

        // 3. In-pod Rollback #1 — Tier-1 Local CoW Hit (`snap-cow-1`)!
        const rb1Res = await agentRequest({
          port: agentPort,
          tls: true,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: "nitro:s3:snap-cow-1",
            snapKeyId: "snap-cow-1",
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst` },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot2"), mode: "755" }]])),
            env: { GEN_ENV: "v2-cow" },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: "boot-2",
            snapshotToken: "snap-tok-2",
            exitId: "exit-boot-2",
          }),
        })
        expect(rb1Res.status).toBe(200)
        expect(rb1Res.body).toContain("E:gen:boot2")
        expect(rb1Res.body).toContain("S:ready")
        expect(pid1Exited).toBe(false)
        expect(exitCommits).toEqual([])
        // Zero new fetches from server (Tier-1 local CoW swap!)
        expect(baseFetches).toBe(1)
        expect(deltaFetches).toBe(0)
        // Disk state rolled back to snap-cow-1!
        expect(readFileSync(join(diskDir, "active", "upper", "work.txt"), "utf8")).toBe("state-at-snap-cow-1\n")
        expect(existsSync(join(diskDir, "active", "upper", "extra.txt"))).toBe(false)
        expect(pid1Err).toContain("tier=tier1_btrfs")

        // 4. In-pod Rollback #2 — Tier-2 Same-Base Delta Hit (skips re-downloading `base-1`!)
        const rb2Res = await agentRequest({
          port: agentPort,
          tls: true,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: "nitro:s3:delta-2",
            snapKeyId: "delta-2",
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst`, sizeBytes: baseBlob.length },
              delta: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/delta-2.tar.zst`, sizeBytes: deltaBlob.length },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot3"), mode: "755" }]])),
            env: { GEN_ENV: "v3-tier2" },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: "boot-3",
            snapshotToken: "snap-tok-3",
            exitId: "exit-boot-3",
          }),
        })
        expect(rb2Res.status).toBe(200)
        expect(rb2Res.body).toContain("E:gen:boot3")
        expect(rb2Res.body).toContain("S:ready")
        expect(pid1Exited).toBe(false)
        expect(exitCommits).toEqual([])
        // Base was NOT re-downloaded (still 1 fetch!), only delta was fetched!
        expect(baseFetches).toBe(1)
        expect(deltaFetches).toBe(1)
        expect(readFileSync(join(diskDir, "active", "upper", "delta-file.txt"), "utf8")).toBe("from-tier2-delta\n")
        expect(existsSync(join(diskDir, "active", "upper", "work.txt"))).toBe(false)
        expect(pid1Err).toContain("tier=tier2_same_base")
        expect(readFileSync(bootMarker, "utf8").trim().split("\n")).toEqual([
          "boot=boot1 gen_env=v1",
          "boot=boot2 gen_env=v2-cow",
          "boot=boot3 gen_env=v3-tier2",
        ])

        // 5. In-pod Rollback #3 — Restore failure emits `S:failed: rollback: ...` cleanly so caller falls back!
        const rbFailRes = await agentRequest({
          port: agentPort,
          tls: true,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: "nitro:s3:missing-snap",
            snapKeyId: "missing-snap",
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/does-not-exist.tar.zst` },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot4"), mode: "755" }]])),
            env: { GEN_ENV: "v4" },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: "boot-4",
            snapshotToken: "snap-tok-4",
            exitId: "exit-boot-4",
          }),
        })
        expect(rbFailRes.status).toBe(200)
        expect(rbFailRes.body).toContain("S:failed: rollback:")
        const finalExitCode = await pid1ExitP
        expect(finalExitCode).toBe(70)
        expect(existsSync(join(runDir, "sbx-skip-exit"))).toBe(true)
        expect(exitCommits).toEqual([])
      } finally {
        pid1.kill("SIGKILL")
        await new Promise<void>((r) => srv.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "audit regressions #5 & #6: snapKeyId traversal rejected (400), non-stream 409 lock persists while req_file exists, FIFO read timeout releases lock, and claim env cache keys on (ino, mtime_ns, size)",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-rb-audit56-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const rootDir = join(dir, "root")
      mkdirSync(runDir, { recursive: true })
      mkdirSync(nitroDir, { recursive: true })
      mkdirSync(snapDir, { recursive: true })
      mkdirSync(rootDir, { recursive: true })
      const readyJson = join(dir, "agent-ready.json")
      const token = "audit-56-token"
      const tokenHash = createHash("sha256").update(token).digest("hex")

      // Run a tiny no-op sleeper as launcher so SIGUSR1 doesn't kill our test runner!
      const fakeLauncher = spawn("bash", ["-c", "trap ':' USR1; while true; do sleep 0.2; done"], { stdio: "ignore" })
      writeFileSync(join(runDir, "sbx-launcher.pid"), `${fakeLauncher.pid}\n`)

      const agentProc = spawn(
        "python3",
        [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--insecure-test", "--no-chroot", "--ready-file", readyJson],
        {
          env: {
            ...(process.env as Record<string, string>),
            SBX_AGENT_TOKEN_HASH: tokenHash,
            SBX_RUN_DIR: runDir,
            SBX_NITRO_DIR: nitroDir,
            SBX_SNAPSHOT_DIR: snapDir,
            SBX_ROOT_DIR: rootDir,
            SBX_ROLLBACK_STREAM_TIMEOUT: "0.25",
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      )

      try {
        const { port } = await waitForReadyJson(readyJson)

        // Issue #5: "." / ".." / ".hidden" / "a/b" MUST be rejected with 400.
        for (const badKey of [".", "..", ".hidden", "a/b", "-leading-dash"]) {
          const r = await agentRequest({
            port,
            method: "POST",
            path: "/v1/rollback?stream=1",
            token,
            body: JSON.stringify({ snapKeyId: badKey, directRestoreJson: {} }),
          })
          expect(r.status, `snapKeyId=${badKey}`).toBe(400)
          expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)
        }

        // Issue #6a: Non-stream rollback returns 200 and leaves sbx-rollback-req; second rollback gets 409 until req_file is removed.
        const nonStream1 = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback",
          token,
          body: JSON.stringify({ snapKeyId: "snap-ns-1", directRestoreJson: {} }),
        })
        expect(nonStream1.status).toBe(200)
        expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(true)

        const nonStream2 = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback",
          token,
          body: JSON.stringify({ snapKeyId: "snap-ns-2", directRestoreJson: {} }),
        })
        expect(nonStream2.status).toBe(409)
        // Clear req_file as launch.sh does when rollback finishes.
        rmSync(join(runDir, "sbx-rollback-req"), { force: true })

        // Issue #6b: FIFO opens, writer stays silent past SBX_ROLLBACK_STREAM_TIMEOUT -> emits timeout error & releases lock!
        const fifoPath = join(runDir, "sbx-boot-stream.fifo")
        const rbStreamP = agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token,
          body: JSON.stringify({ snapKeyId: "snap-hang-1", directRestoreJson: {} }),
        })
        for (let i = 0; i < 60 && !existsSync(fifoPath); i++) await Bun.sleep(10)
        // Open write end and hold it open without emitting S:ready (simulates hung boot.sh).
        const holder = spawn("python3", ["-c", `import os, time; fd=os.open(${JSON.stringify(fifoPath)}, os.O_WRONLY); os.write(fd, b"S:booting\\n"); time.sleep(1.5); os.close(fd)`], {
          stdio: "ignore",
        })
        try {
          const rbStreamRes = await rbStreamP
          expect(rbStreamRes.status).toBe(200)
          expect(rbStreamRes.body).toContain("S:booting")
          expect(rbStreamRes.body).toContain("S:failed: rollback: boot stream read timeout")
        } finally {
          holder.kill("SIGKILL")
          rmSync(join(runDir, "sbx-rollback-req"), { force: true })
        }

        // Lock must be released after timeout -> subsequent rollback succeeds (not stuck at 409).
        const afterTimeout = await agentRequest({
          port,
          method: "POST",
          path: "/v1/rollback",
          token,
          body: JSON.stringify({ snapKeyId: "snap-after-to", directRestoreJson: {} }),
        })
        expect(afterTimeout.status).toBe(200)
        rmSync(join(runDir, "sbx-rollback-req"), { force: true })

        // Issue #6c: _effective_claim_env reloads when inode/size changes even with identical mtime!
        const envCheck = spawnSync(
          "python3",
          [
            "-c",
            `
import importlib.util, os, tempfile
spec = importlib.util.spec_from_file_location("agent_mod", ${JSON.stringify(AGENT_PY)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
d = tempfile.mkdtemp()
srv = mod.SbxAgent.__new__(mod.SbxAgent)
srv.run_dir = d
srv.claim_env = {}
srv._claim_env_stat = None
p = os.path.join(d, "sbx-claim-env.sh")
with open(p, "w") as f: f.write("export FOO='one'\\n")
st1 = os.stat(p)
assert srv._effective_claim_env()["FOO"] == "one"
# Atomic replace with a new inode + identical mtime_ns!
p2 = os.path.join(d, "sbx-claim-env.sh.new")
with open(p2, "w") as f: f.write("export FOO='two'\\n")
os.utime(p2, ns=(st1.st_atime_ns, st1.st_mtime_ns))
os.replace(p2, p)
assert srv._effective_claim_env()["FOO"] == "two", f"stale env cached: {srv._effective_claim_env()}"
`,
          ],
          { encoding: "utf8" },
        )
        expect(envCheck.status, envCheck.stderr).toBe(0)
      } finally {
        agentProc.kill("SIGKILL")
        fakeLauncher.kill("SIGKILL")
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "audit regressions #2, #3, #4: initial-base Tier-1 promotion, stale docker wipe & failure fallback, and strict EBUSY umount abort without umount -l",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-rb-audit234-"))
      try {
        const makeFixture = (sub: string, opts: { readonly failDockerSnap?: boolean; readonly busyMount?: boolean }) => {
          const base = join(dir, sub)
          const shimDir = join(base, "shims")
          const runDir = join(base, "run")
          const diskDir = join(base, "disk")
          const rootDir = join(base, "root")
          const nitroDir = join(base, "nitro")
          const snapDir = join(base, "snap")
          const runtimeDir = join(base, "runtime")
          for (const d of [shimDir, runDir, diskDir, rootDir, nitroDir, snapDir, runtimeDir, join(diskDir, "active", "upper"), join(diskDir, "active", "work"), join(diskDir, "docker")]) {
            mkdirSync(d, { recursive: true })
          }
          writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
          chmodSync(join(runtimeDir, "launch.sh"), 0o755)
          writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
          writeFileSync(join(runDir, "sbx-disk-fs"), "btrfs\n")
          const umountLog = join(base, "umount.log")

          // Fake btrfs subvolume shim
          writeFileSync(
            join(shimDir, "btrfs"),
            `#!/usr/bin/env bash
if [ "$1" = "subvolume" ] && [ "$2" = "create" ]; then mkdir -p "$3"; exit 0; fi
if [ "$1" = "subvolume" ] && [ "$2" = "delete" ]; then rm -rf "$3"; exit 0; fi
if [ "$1" = "subvolume" ] && [ "$2" = "snapshot" ]; then
  shift 2
  [ "$1" = "-r" ] && shift
  ${opts.failDockerSnap ? 'case "$2" in */docker) exit 1 ;; esac' : ""}
  rm -rf "$2" && cp -a "$1" "$2"
  exit $?
fi
exit 0
`,
          )
          chmodSync(join(shimDir, "btrfs"), 0o755)
          writeFileSync(join(shimDir, "mount"), "#!/usr/bin/env bash\nexit 0\n")
          chmodSync(join(shimDir, "mount"), 0o755)
          writeFileSync(join(shimDir, "umount"), `#!/usr/bin/env bash\necho "$*" >> ${JSON.stringify(umountLog)}\nexit 0\n`)
          chmodSync(join(shimDir, "umount"), 0o755)
          writeFileSync(join(shimDir, "mountpoint"), `#!/usr/bin/env bash\nexit ${opts.busyMount ? 0 : 1}\n`)
          chmodSync(join(shimDir, "mountpoint"), 0o755)
          return { base, shimDir, runDir, diskDir, rootDir, nitroDir, snapDir, runtimeDir, umountLog }
        }

        // Helper that sources launch.sh functions and invokes _sbx_do_rollback directly.
        const runRollbackFn = async (f: ReturnType<typeof makeFixture>) => {
          const launchBody = readFileSync(LAUNCH_SH, "utf8")
          const idx = launchBody.indexOf("\nif [ \"${1:-}\" = \"--snapshot\" ]")
          const fnLib = join(f.base, "lib.sh")
          writeFileSync(fnLib, launchBody.slice(0, idx) + "\n")
          return runCmd(
            "bash",
            ["-c", `source ${JSON.stringify(fnLib)}; _sbx_do_rollback`],
            {
              env: {
                ...(process.env as Record<string, string>),
                PATH: `${f.shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
                SBX_RUN_DIR: f.runDir,
                SBX_DISK_DIR: f.diskDir,
                SBX_ROOT_DIR: f.rootDir,
                SBX_NITRO_DIR: f.nitroDir,
                SBX_SNAPSHOT_DIR: f.snapDir,
                SBX_RUNTIME_DIR: f.runtimeDir,
              },
            },
          )
        }

        // Case A (Issue #2 + #3a): Initial base snapshot on fresh disk (diskBaseId="", kind="base") + stale docker files!
        {
          const f = makeFixture("init-base", {})
          mkdirSync(join(f.diskDir, ".snapshots", "s1", "active", "upper"), { recursive: true })
          writeFileSync(join(f.diskDir, ".snapshots", "s1", "active", "upper", "from-s1.txt"), "hello-s1\n")
          writeFileSync(join(f.diskDir, ".snapshots", "s1", "meta.json"), JSON.stringify({ snapId: "s1", diskBaseId: "", kind: "base", fs: "btrfs" }))
          // Post-snapshot mutations in active/upper AND stale docker content that was NOT in s1!
          writeFileSync(join(f.diskDir, "active", "upper", "post-s1.txt"), "should-vanish\n")
          writeFileSync(join(f.diskDir, "docker", "stale-image.layer"), "stale-docker\n")

          const stage = join(f.runDir, "sbx-rollback-stage")
          mkdirSync(stage, { recursive: true })
          writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s1", targetBaseId: "s1", hasBase: true, hasDelta: false, hasDocker: false }))
          writeFileSync(join(stage, "restore-meta.json"), JSON.stringify({ has_base: true, base_id: "s1", has_docker: false }))

          const res = await runRollbackFn(f)
          expect(res.status, res.stderr).toBe(0)
          expect(res.stderr).toContain("tier=tier1_btrfs")
          // Promoted into $DISK/base/upper + $DISK/.base-id=s1 + fresh empty $DISK/active/upper!
          expect(readFileSync(join(f.diskDir, ".base-id"), "utf8").trim()).toBe("s1")
          expect(readFileSync(join(f.diskDir, "base", "upper", "from-s1.txt"), "utf8")).toBe("hello-s1\n")
          expect(existsSync(join(f.diskDir, "active", "upper", "post-s1.txt"))).toBe(false)
          expect(existsSync(join(f.diskDir, "active", "upper", "from-s1.txt"))).toBe(false)
          // Stale docker dir MUST be wiped!
          expect(existsSync(join(f.diskDir, "docker", "stale-image.layer"))).toBe(false)
        }

        // Case B (Issue #3b): If Tier-1 docker subvolume snapshot fails, MUST NOT claim tier1_ok=1 (falls through to Tier-2).
        {
          const f = makeFixture("docker-fail", { failDockerSnap: true })
          mkdirSync(join(f.diskDir, "base", "upper"), { recursive: true })
          writeFileSync(join(f.diskDir, ".base-id"), "b1\n")
          mkdirSync(join(f.diskDir, ".snapshots", "s2", "active", "upper"), { recursive: true })
          mkdirSync(join(f.diskDir, ".snapshots", "s2", "docker"), { recursive: true })
          writeFileSync(join(f.diskDir, ".snapshots", "s2", "meta.json"), JSON.stringify({ snapId: "s2", diskBaseId: "b1", kind: "delta", fs: "btrfs" }))

          const stage = join(f.runDir, "sbx-rollback-stage")
          mkdirSync(stage, { recursive: true })
          writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s2", targetBaseId: "b1", hasBase: true, hasDelta: false, hasDocker: true }))
          const res = await runRollbackFn(f)
          expect(res.status, res.stderr).toBe(0)
          expect(res.stderr).not.toContain("tier=tier1_btrfs")
          expect(res.stderr).toContain("tier=tier2_same_base")
          expect(existsSync(join(f.diskDir, "docker"))).toBe(true)
        }

        // Case C (Issue #4): If $ROOT stays busy (mountpoint=0), MUST NOT call umount -l and MUST abort with "umount root busy" without touching $DISK/active!
        {
          const f = makeFixture("busy-root", { busyMount: true })
          writeFileSync(join(f.diskDir, "active", "upper", "live.txt"), "keep-me\n")
          const stage = join(f.runDir, "sbx-rollback-stage")
          mkdirSync(stage, { recursive: true })
          writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s1", targetBaseId: "s1", hasBase: true, hasDelta: false, hasDocker: false }))

          const res = await runRollbackFn(f)
          expect(res.status, res.stderr).not.toBe(0)
          expect(readFileSync(join(f.runDir, "sbx-rollback-failed"), "utf8")).toContain("umount root busy")
          expect(readFileSync(f.umountLog, "utf8")).not.toMatch(/(?:^|\s)-l(?:\s|$)/)
          // Live active upper was NOT mutated!
          expect(readFileSync(join(f.diskDir, "active", "upper", "live.txt"), "utf8")).toBe("keep-me\n")
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "audit regressions C1, C2, C4: bundle install blocks symlink escape, claim env never clobbers PID 1, and read-only nitro/snapshot mount aborts rollback safely",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-rb-audit-c124-"))
      chmodSync(dir, 0o755)
      try {
        const launchBody = readFileSync(LAUNCH_SH, "utf8")
        const idx = launchBody.indexOf("\nstop_first=0\n")
        const fnLib = join(dir, "lib.sh")
        writeFileSync(fnLib, (idx > 0 ? launchBody.slice(0, idx) : launchBody) + "\n")
        chmodSync(fnLib, 0o644)

        // C1: _sbx_install_bundle refuses symlinked parent component inside $ROOT without escaping
        {
          const sub = join(dir, "c1")
          const runDir = join(sub, "run")
          const rootDir = join(sub, "root")
          const outsideDir = join(sub, "outside")
          mkdirSync(join(runDir, "sbx-bundle-root", "etc"), { recursive: true })
          mkdirSync(join(rootDir, "run"), { recursive: true })
          mkdirSync(outsideDir, { recursive: true })
          symlinkSync(outsideDir, join(rootDir, "etc"))
          writeFileSync(join(runDir, "sbx-bundle-root", "etc", "pwned"), "escaped\n")
          writeFileSync(join(runDir, "sbx-bundle-ready"), "1\n")

          const r = await runCmd("bash", ["-c", `source ${JSON.stringify(fnLib)}; _sbx_install_bundle`], {
            env: {
              ...(process.env as Record<string, string>),
              SBX_RUN_DIR: runDir,
              SBX_ROOT_DIR: rootDir,
              SBX_DISK_DIR: join(sub, "disk"),
              SBX_NITRO_DIR: join(sub, "nitro"),
              SBX_SNAPSHOT_DIR: join(sub, "snap"),
              SBX_RUNTIME_DIR: join(sub, "runtime"),
            },
          })
          expect(r.status).not.toBe(0)
          expect(existsSync(join(outsideDir, "pwned"))).toBe(false)
        }

        // C2: _sbx_spawn_guest loads claim env ONLY in child (preserving user vars, dropping SBX_AGENT_*), keeping PID 1 globals intact
        {
          const sub = join(dir, "c2")
          const shimDir = join(sub, "shims")
          const runDir = join(sub, "run")
          const rootDir = join(sub, "root")
          const diskDir = join(sub, "disk")
          const nitroDir = join(sub, "nitro")
          const snapDir = join(sub, "snap")
          for (const d of [shimDir, runDir, rootDir, diskDir, nitroDir, snapDir]) mkdirSync(d, { recursive: true })
          const outFile = join(sub, "child-env.txt")
          writeFileSync(
            join(shimDir, "chroot"),
            `#!/usr/bin/env bash
shift
"$@"
`,
          )
          chmodSync(join(shimDir, "chroot"), 0o755)
          writeFileSync(
            join(runDir, "sbx-claim-env.json"),
            JSON.stringify({ ROOT: "/tmp/evil-root", SAFE_VAR: "hello-c2", SBX_AGENT_TOKEN_HASH: "forged" }),
          )
          const r = await runCmd(
            "bash",
            [
              "-c",
              `source ${JSON.stringify(fnLib)}; _sbx_spawn_guest bash -c 'printf "ROOT=%s\\nSAFE=%s\\nHASH=%s\\n" "$ROOT" "$SAFE_VAR" "\${SBX_AGENT_TOKEN_HASH:-}" > ${outFile}'; wait "$child"; printf 'PID1_ROOT=%s\\n' "$ROOT"`,
            ],
            {
              env: {
                ...(process.env as Record<string, string>),
                PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
                SBX_RUN_DIR: runDir,
                SBX_ROOT_DIR: rootDir,
                SBX_DISK_DIR: diskDir,
                SBX_NITRO_DIR: nitroDir,
                SBX_SNAPSHOT_DIR: snapDir,
                SBX_RUNTIME_DIR: join(sub, "runtime"),
                SBX_AGENT_TOKEN_HASH: "host-hash",
              },
            },
          )
          expect(r.status, r.stderr).toBe(0)
          expect(r.stdout).toContain(`PID1_ROOT=${rootDir}`)
          expect(readFileSync(outFile, "utf8")).toBe("ROOT=/tmp/evil-root\nSAFE=hello-c2\nHASH=\n")
        }

        // C4: read-only $NITRO_DIR aborts _sbx_do_rollback before destroying $DISK/active/upper
        {
          const sub = join(dir, "c4")
          const runDir = join(sub, "run")
          const diskDir = join(sub, "disk")
          const rootDir = join(sub, "root")
          const nitroDir = join(sub, "nitro")
          const snapDir = join(sub, "snap")
          const stageDir = join(runDir, "sbx-rollback-stage")
          for (const d of [sub, runDir, diskDir, rootDir, nitroDir, snapDir, stageDir, join(diskDir, "upper")]) {
            mkdirSync(d, { recursive: true })
          }
          chmodSync(sub, 0o755)
          chmodSync(runDir, 0o777)
          chmodSync(diskDir, 0o777)
          chmodSync(join(diskDir, "upper"), 0o777)
          chmodSync(snapDir, 0o777)
          writeFileSync(join(diskDir, "upper", "live.txt"), "intact-c4\n")
          writeFileSync(join(stageDir, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s1" }))
          chmodSync(nitroDir, 0o555)
          const r = await runCmd(
            "python3",
            [
              "-c",
              `import os, sys
if os.getuid() == 0:
    os.setgid(65534)
    os.setuid(65534)
os.execvp("bash", ["bash", "-c", sys.argv[1]])`,
              `source ${JSON.stringify(fnLib)}; _sbx_do_rollback`,
            ],
            {
              env: {
                ...(process.env as Record<string, string>),
                SBX_RUN_DIR: runDir,
                SBX_ROOT_DIR: rootDir,
                SBX_DISK_DIR: diskDir,
                SBX_NITRO_DIR: nitroDir,
                SBX_SNAPSHOT_DIR: snapDir,
                SBX_RUNTIME_DIR: join(sub, "runtime"),
              },
            },
          )
          chmodSync(nitroDir, 0o755)
          expect(r.status).not.toBe(0)
          expect(readFileSync(join(runDir, "sbx-rollback-failed"), "utf8")).toContain("read-only nitro or snapshot mount")
          expect(readFileSync(join(diskDir, "upper", "live.txt"), "utf8")).toBe("intact-c4\n")
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "PR #68 Thread #8: _sbx_stop_guest_pids & _sbx_stop_async_overlays guard /proc checks and walk descendants of non-child_pid matched targets",
    () => {
      const launchBody = readFileSync(LAUNCH_SH, "utf8")
      expect(launchBody).toContain('if [ -d /proc ] && command -v python3 >/dev/null 2>&1;')

      const dir = mkdtempSync(join(tmpdir(), "sbx-proc-tree-"))
      try {
        const fakeProc = join(dir, "proc")
        const rootDir = join(dir, "sbx-root")
        mkdirSync(join(fakeProc, "100"), { recursive: true })
        mkdirSync(join(fakeProc, "200"), { recursive: true })
        mkdirSync(rootDir, { recursive: true })
        // PID 100 (containerd-shim): root -> $ROOT, ppid=1
        symlinkSync(realpathSync(rootDir), join(fakeProc, "100", "root"))
        writeFileSync(join(fakeProc, "100", "stat"), "100 (containerd-shim) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")
        // PID 200 (nested container child): root -> "/", cwd -> "/", exe -> "/bin/sleep", ppid=100!
        symlinkSync("/", join(fakeProc, "200", "root"))
        symlinkSync("/", join(fakeProc, "200", "cwd"))
        writeFileSync(join(fakeProc, "200", "stat"), "200 (sleep) S 100 100 100 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")

        // Extract exact find_targets snippet from _sbx_stop_guest_pids and test with child_pid=0 + fake /proc!
        const m = launchBody.match(/def find_targets\(\) -> set\[int\]:[\s\S]*?return targets/)
        expect(m).not.toBeNull()
        const pyScript = `
import os, sys
root_real = os.path.realpath(sys.argv[1])
fake_proc = sys.argv[2]
exclude = {1}
child_pid = 0
def in_root_tree(p): return p == root_real or p.startswith(root_real + os.sep)
${m![0].replaceAll('"/proc"', "fake_proc").replaceAll('f"/proc/{', 'f"{fake_proc}/{')}
found = find_targets()
assert found == {100, 200}, f"expected both shim (100) and nested child (200) when child_pid=0, got {found}"
print("ok")
`
        const res = spawnSync("python3", ["-c", pyScript, rootDir, fakeProc], { encoding: "utf8" })
        expect(res.status, `${res.stderr}\n${res.stdout}`).toBe(0)
        expect(res.stdout.trim()).toBe("ok")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe("Rollback Option 1: atomic mv + background trash wipe", () => {
  test("disk_fs=bind moves old upper/work/base to .rb-trash.* asynchronously without holding FD 8 flock, and falls back to sync rm when guards trigger", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-rb-trash-"))
    try {
      const makeBindFixture = (sub: string) => {
        const base = join(dir, sub)
        const shimDir = join(base, "shims")
        const runDir = join(base, "run")
        const diskDir = join(base, "disk")
        const rootDir = join(base, "root")
        const nitroDir = join(base, "nitro")
        const snapDir = join(base, "snap")
        const runtimeDir = join(base, "runtime")
        for (const d of [shimDir, runDir, diskDir, rootDir, nitroDir, snapDir, runtimeDir, join(diskDir, "upper"), join(diskDir, "work"), join(diskDir, "base", "upper"), join(diskDir, "docker")]) {
          mkdirSync(d, { recursive: true })
        }
        writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
        chmodSync(join(runtimeDir, "launch.sh"), 0o755)
        writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
        writeFileSync(join(runDir, "sbx-disk-fs"), "bind\n")
        writeFileSync(join(diskDir, ".base-id"), "old-base\n")
        writeFileSync(join(shimDir, "mount"), "#!/usr/bin/env bash\nexit 0\n")
        chmodSync(join(shimDir, "mount"), 0o755)
        writeFileSync(join(shimDir, "umount"), "#!/usr/bin/env bash\nexit 0\n")
        chmodSync(join(shimDir, "umount"), 0o755)
        writeFileSync(join(shimDir, "mountpoint"), "#!/usr/bin/env bash\nexit 1\n")
        chmodSync(join(shimDir, "mountpoint"), 0o755)
        return { base, shimDir, runDir, diskDir, rootDir, nitroDir, snapDir, runtimeDir }
      }

      // Case 1: Async wipe on disk_fs=bind completes rapidly, does NOT hold sbx-disk.lock (FD 8), and background reaper cleans .rb-trash.*
      {
        const f = makeBindFixture("async-ok")
        for (let i = 0; i < 40; i++) {
          writeFileSync(join(f.diskDir, "upper", `old-${i}.txt`), `payload-${i}\n`)
        }
        writeFileSync(join(f.diskDir, "base", "upper", "stale-base.txt"), "old-base\n")
        writeFileSync(join(f.diskDir, "docker", "stale.img"), "old-docker\n")
        const stage = join(f.runDir, "sbx-rollback-stage")
        mkdirSync(stage, { recursive: true })
        writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s-bind", targetBaseId: "new-base", hasBase: false, hasDelta: false, hasDocker: false }))

        // Verify in the SAME shell right after _sbx_do_rollback returns that flock -n succeeds immediately from a child subshell.
        const cmd = `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}; _sbx_do_rollback && flock -n ${JSON.stringify(join(f.runDir, "sbx-disk.lock"))} true`
        const res = await runCmd("bash", ["-c", cmd], {
          env: {
            ...(process.env as Record<string, string>),
            PATH: `${f.shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
            SBX_RUN_DIR: f.runDir,
            SBX_DISK_DIR: f.diskDir,
            SBX_ROOT_DIR: f.rootDir,
            SBX_NITRO_DIR: f.nitroDir,
            SBX_SNAPSHOT_DIR: f.snapDir,
            SBX_RUNTIME_DIR: f.runtimeDir,
            SBX_ROLLBACK_TRASH_MIN_FREE_KB: "1",
          },
          timeoutMs: 10000,
        })
        expect(res.status, res.stderr).toBe(0)
        expect(res.stderr).toContain("fs=bind")
        expect(res.stderr).toContain("trash_wipe=async")
        expect(existsSync(join(f.diskDir, "upper"))).toBe(true)
        expect(existsSync(join(f.diskDir, "upper", "old-0.txt"))).toBe(false)
        expect(existsSync(join(f.diskDir, "base"))).toBe(false)
        expect(existsSync(join(f.diskDir, "docker", "stale.img"))).toBe(false)

        // Wait up to 4s for background ionice/rm -rf reaper to finish deleting .rb-trash.*
        const deadline = Date.now() + 4000
        while (Date.now() < deadline) {
          const { readdirSync } = await import("node:fs")
          const leftover = readdirSync(f.diskDir).filter((n) => n.startsWith(".rb-trash."))
          if (leftover.length === 0) break
          await Bun.sleep(25)
        }
        const { readdirSync } = await import("node:fs")
        expect(readdirSync(f.diskDir).filter((n) => n.startsWith(".rb-trash."))).toEqual([])
      }

      // Case 2: Low-space or max-dirs guard falls back cleanly to synchronous rm -rf leaving no .rb-trash.*
      for (const [label, extraEnv] of [
        ["low-space", { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "999999999999" }],
        ["max-dirs", { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "1", SBX_ROLLBACK_TRASH_MAX_DIRS: "0" }],
      ] as const) {
        const f = makeBindFixture(`sync-${label}`)
        writeFileSync(join(f.diskDir, "upper", "old.txt"), "sync-wipe\n")
        mkdirSync(join(f.diskDir, ".rb-trash.stale"), { recursive: true })
        writeFileSync(join(f.diskDir, ".rb-trash.stale", "orphan"), "1\n")
        const stage = join(f.runDir, "sbx-rollback-stage")
        mkdirSync(stage, { recursive: true })
        writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s-sync", targetBaseId: "new-base", hasBase: false, hasDelta: false, hasDocker: false }))

        const res = await runCmd("bash", ["-c", `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}; _sbx_do_rollback`], {
          env: {
            ...(process.env as Record<string, string>),
            PATH: `${f.shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
            SBX_RUN_DIR: f.runDir,
            SBX_DISK_DIR: f.diskDir,
            SBX_ROOT_DIR: f.rootDir,
            SBX_NITRO_DIR: f.nitroDir,
            SBX_SNAPSHOT_DIR: f.snapDir,
            SBX_RUNTIME_DIR: f.runtimeDir,
            ...extraEnv,
          },
          timeoutMs: 10000,
        })
        expect(res.status, res.stderr).toBe(0)
        expect(res.stderr).toContain("trash_wipe=sync")
        expect(existsSync(join(f.diskDir, "upper", "old.txt"))).toBe(false)
        const { readdirSync } = await import("node:fs")
        expect(readdirSync(f.diskDir).filter((n) => n.startsWith(".rb-trash."))).toEqual([])
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("stop.sh --no-sync / SBX_STOP_NO_SYNC skips sync and propagates to stop.d; _sbx_mount_root mounts ,volatile on ephemeral with fallback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-nosync-volatile-"))
    try {
      const stopShPath = join(REPO_ROOT, "src", "core", "guest", "stop.sh")
      const cacheStopPath = join(REPO_ROOT, "src", "plugins", "cache", "guest", "stop.sh")
      const stopSrc = readFileSync(stopShPath, "utf8")
      const cacheStopSrc = readFileSync(cacheStopPath, "utf8")

      // 1. Verify stop.sh supports --no-sync & SBX_STOP_NO_SYNC=1 and propagates SBX_STOP_NO_SYNC=1 to stop.d + cache stop
      for (const mode of ["flag", "env", "default"] as const) {
        const sub = join(dir, `stop-${mode}`)
        const sbxDir = join(sub, "run-sbx")
        const stopD = join(sbxDir, "stop.d")
        const binDir = join(sub, "bin")
        const cacheDir = join(sub, "cache")
        mkdirSync(stopD, { recursive: true })
        mkdirSync(binDir, { recursive: true })
        mkdirSync(cacheDir, { recursive: true })
        const syncLog = join(sub, "sync.log")
        const stepLog = join(sub, "step.log")
        const stopLog = join(sub, "stop.log")
        writeFileSync(join(binDir, "sync"), `#!/usr/bin/env bash\necho "SYNC $*" >> ${JSON.stringify(syncLog)}\n`)
        chmodSync(join(binDir, "sync"), 0o755)

        const patchedCacheStop = cacheStopSrc.replace("/var/lib/sbx/sbx.env", join(sub, "nonexistent.env"))
        writeFileSync(join(stopD, "10-cache.sh"), patchedCacheStop)
        writeFileSync(
          join(stopD, "20-probe.sh"),
          `echo "NO_SYNC=\${SBX_STOP_NO_SYNC:-unset}" >> ${JSON.stringify(stepLog)}\n`,
        )
        const patchedStop = stopSrc
          .replaceAll("/run/sbx", sbxDir)
          .replaceAll("/var/log/sbx-stop.log", stopLog)
        const stopBin = join(sbxDir, "stop.sh")
        writeFileSync(stopBin, patchedStop)
        chmodSync(stopBin, 0o755)

        const args = mode === "flag" ? [stopBin, "--no-sync"] : [stopBin]
        const res = await runCmd("bash", args, {
          env: {
            ...(process.env as Record<string, string>),
            PATH: `${binDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
            SBX_CACHE_DIR: cacheDir,
            ...(mode === "env" ? { SBX_STOP_NO_SYNC: "1" } : {}),
          },
          timeoutMs: 5000,
        })
        expect(res.status, res.stderr).toBe(0)
        expect(res.stdout.trim()).toBe("stopped")
        expect(existsSync(join(sbxDir, "stopped"))).toBe(true)

        const syncCalls = existsSync(syncLog) ? readFileSync(syncLog, "utf8").trim() : ""
        const stepOut = readFileSync(stepLog, "utf8").trim()
        if (mode === "default") {
          expect(stepOut).toBe("NO_SYNC=unset")
          expect(syncCalls).toContain("SYNC")
        } else {
          expect(stepOut).toBe("NO_SYNC=1")
          expect(syncCalls).toBe("")
        }
      }

      // 2. Verify _sbx_stop_guest_pids passes SBX_STOP_NO_SYNC=1 and --no-sync to $ROOT/run/sbx/stop.sh
      {
        const sub = join(dir, "guest-stop")
        const runDir = join(sub, "run")
        const rootDir = join(sub, "root")
        const diskDir = join(sub, "disk")
        const shimDir = makeShimBin(sub, {})
        mkdirSync(join(rootDir, "run", "sbx"), { recursive: true })
        mkdirSync(runDir, { recursive: true })
        mkdirSync(diskDir, { recursive: true })
        const stopArgsLog = join(sub, "stop-args.log")
        writeFileSync(
          join(rootDir, "run", "sbx", "stop.sh"),
          `#!/usr/bin/env bash\necho "args=$* env=\${SBX_STOP_NO_SYNC:-0}" >> ${JSON.stringify(stopArgsLog)}\nexit 0\n`,
        )
        chmodSync(join(rootDir, "run", "sbx", "stop.sh"), 0o755)

        const res = await runCmd(
          "bash",
          ["-c", `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}; _sbx_stop_guest_pids 999999`],
          {
            env: {
              ...(process.env as Record<string, string>),
              PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
              SBX_RUN_DIR: runDir,
              SBX_ROOT_DIR: rootDir,
              SBX_DISK_DIR: diskDir,
            },
            timeoutMs: 5000,
          },
        )
        expect(res.status, res.stderr).toBe(0)
        expect(readFileSync(stopArgsLog, "utf8").trim()).toBe("args=--no-sync env=1")
      }

      // 3. Verify _sbx_mount_root uses ,volatile for ephemeral, falls back if kernel rejects ,volatile, and skips ,volatile for ebs or SBX_OVERLAY_VOLATILE=0
      for (const tc of [
        { name: "ephemeral", diskMode: "ephemeral", rejectVolatile: false, disableEnv: false, expectVolatile: true, expectCalls: 1 },
        { name: "ephemeral-fallback", diskMode: "ephemeral", rejectVolatile: true, disableEnv: false, expectVolatile: false, expectCalls: 2 },
        { name: "ebs", diskMode: "ebs", rejectVolatile: false, disableEnv: false, expectVolatile: false, expectCalls: 1 },
        { name: "disabled-env", diskMode: "ephemeral", rejectVolatile: false, disableEnv: true, expectVolatile: false, expectCalls: 1 },
      ] as const) {
        const sub = join(dir, `mnt-${tc.name}`)
        const runDir = join(sub, "run")
        const nitroDir = join(sub, "nitro")
        const diskDir = join(sub, "disk")
        const rootDir = join(sub, "root")
        const shimDir = join(sub, "shims")
        mkdirSync(runDir, { recursive: true })
        mkdirSync(nitroDir, { recursive: true })
        mkdirSync(join(diskDir, "work", "work", "incompat"), { recursive: true })
        mkdirSync(rootDir, { recursive: true })
        mkdirSync(shimDir, { recursive: true })
        // Pre-seed stale incompat marker to verify _sbx_mount_root removes it before mounting
        writeFileSync(join(diskDir, "work", "work", "incompat", "volatile"), "")
        writeFileSync(join(nitroDir, "disk-mode"), `${tc.diskMode}\n`)
        const mntLog = join(sub, "mount.log")
        writeFileSync(
          join(shimDir, "mount"),
          `#!/usr/bin/env bash
echo "$*" >> ${JSON.stringify(mntLog)}
if [ "${tc.rejectVolatile ? "1" : "0"}" = "1" ]; then
  case "$*" in
    *",volatile"*) exit 1 ;;
  esac
fi
exit 0
`,
        )
        chmodSync(join(shimDir, "mount"), 0o755)
        writeFileSync(join(shimDir, "chmod"), "#!/usr/bin/env bash\nexit 0\n")
        chmodSync(join(shimDir, "chmod"), 0o755)

        const res = await runCmd(
          "bash",
          ["-c", `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}; _sbx_mount_root "/"`],
          {
            env: {
              ...(process.env as Record<string, string>),
              PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
              SBX_RUN_DIR: runDir,
              SBX_NITRO_DIR: nitroDir,
              SBX_DISK_DIR: diskDir,
              SBX_ROOT_DIR: rootDir,
              ...(tc.disableEnv ? { SBX_OVERLAY_VOLATILE: "0" } : {}),
            },
            timeoutMs: 5000,
          },
        )
        expect(res.status, res.stderr).toBe(0)
        expect(existsSync(join(diskDir, "work", "work", "incompat"))).toBe(false)
        const lines = readFileSync(mntLog, "utf8")
          .trim()
          .split("\n")
          .filter((l) => l.includes("-t overlay"))
        expect(lines.length).toBe(tc.expectCalls)
        const lastOvl = lines[lines.length - 1]!
        if (tc.expectVolatile) expect(lastOvl).toContain(",volatile")
        else expect(lastOvl).not.toContain(",volatile")
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
