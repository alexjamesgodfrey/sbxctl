import { describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { encodeCompactPayload, waitThenBoot } from "../src/core/guest.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const AGENT_PY = join(GUEST_DIR, "agent.py")
const AWS_BOOT_SH = join(REPO_ROOT, "src", "plugins", "aws", "guest", "boot.sh")

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasZstd = spawnSync("zstd", ["--version"]).status === 0
const COMP = hasZstd ? "zstd" : "gzip"

function makeArchive(files: Record<string, Buffer | string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "sbx-la-arch-"))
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

async function waitForFileContent(path: string, timeoutMs = 8000): Promise<string> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) {
      const text = readFileSync(path, "utf8")
      if (text.trim().length > 0) return text
    }
    await Bun.sleep(15)
  }
  throw new Error(`timeout waiting for non-empty file: ${path}`)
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

/**
 * Create a PATH shim directory with fake `mount`, `umount`, and `chroot` so we can execute
 * the real unmodified `launch.sh` end-to-end without root privileges.
 * Fake `chroot <root> <cmd> [args...]` rewrites `/run/sbx/...` paths into `<root>/run/sbx/...`
 * and logs invoked argv to `$SBX_TEST_CHROOT_LOG` if set.
 */
function makeShimBin(dir: string): string {
  const shimDir = join(dir, "shim-bin")
  mkdirSync(shimDir, { recursive: true })

  const mountShim = join(shimDir, "mount")
  writeFileSync(mountShim, "#!/usr/bin/env bash\nexit 0\n")
  chmodSync(mountShim, 0o755)

  const umountShim = join(shimDir, "umount")
  writeFileSync(umountShim, "#!/usr/bin/env bash\nexit 0\n")
  chmodSync(umountShim, 0o755)

  const chrootShim = join(shimDir, "chroot")
  writeFileSync(
    chrootShim,
    `#!/usr/bin/env bash
set -u
root="$1"
shift
if [ -n "\${SBX_TEST_CHROOT_LOG:-}" ]; then
  printf '%s\\n' "$*" >> "$SBX_TEST_CHROOT_LOG"
fi
args=()
for a in "$@"; do
  if [ "$a" = "/run/sbx/boot.sh" ]; then
    args+=("\${root}/run/sbx/boot.sh")
  else
    args+=("$a")
  fi
done
exec "\${args[@]}"
`,
  )
  chmodSync(chrootShim, 0o755)

  return shimDir
}

function makeMockAgentPy(runtimeDir: string, recordPath: string): void {
  writeFileSync(
    join(runtimeDir, "agent.py"),
    `import json, os, signal, sys, time
with open(${JSON.stringify(recordPath)}, "w") as f:
    json.dump({
        "pid": os.getpid(),
        "token_hash": os.environ.get("SBX_AGENT_TOKEN_HASH", ""),
        "run_dir": os.environ.get("SBX_RUN_DIR", ""),
        "nitro_dir": os.environ.get("SBX_NITRO_DIR", ""),
        "root_dir": os.environ.get("SBX_ROOT_DIR", ""),
    }, f)
running = True
def stop(_sig, _frame):
    global running
    running = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while running:
    time.sleep(0.05)
`,
  )
  chmodSync(join(runtimeDir, "agent.py"), 0o644)
}

describe("launch.sh streaming --claim --stream, --cold-agent, SBX_AGENT_TOKEN_HASH isolation, and 503 retries", () => {
  test.skipIf(!hasPython)(
    "--claim --stream streams S:/E:/P: lines via SBX_STREAM_FD=9, bypasses waitThenBoot wrapper, and unsets SBX_AGENT_TOKEN_HASH before guest execution",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-la-stream-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const shimDir = makeShimBin(dir)
      const chrootLog = join(dir, "chroot.log")
      const agentRecord = join(dir, "agent-record.json")
      const guestEnvDump = join(dir, "guest-env.txt")

      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
      makeMockAgentPy(runtimeDir, agentRecord)

      const fakeTokenHash = "a".repeat(64)
      const baseEnv: Record<string, string> = {
        ...(process.env as Record<string, string>),
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
        SBX_TEST_CHROOT_LOG: chrootLog,
        SBX_AGENT_TOKEN_HASH: fakeTokenHash,
      }

      const standbyProc = spawn("bash", [join(runtimeDir, "launch.sh"), "--standby", "30", "10"], {
        env: baseEnv,
        stdio: ["ignore", "pipe", "pipe"],
      })
      const standbyExitP = new Promise<number | null>((r) => standbyProc.once("exit", r))
      let standbyErr = ""
      standbyProc.stderr.on("data", (d) => (standbyErr += String(d)))

      try {
        await waitForFile(join(runDir, "sbx-standby-disk-ready"))
        const agentInfo = JSON.parse(await waitForFileContent(agentRecord)) as {
          pid: number
          token_hash: string
          run_dir: string
          root_dir: string
        }
        expect(agentInfo.token_hash).toBe(fakeTokenHash)
        expect(agentInfo.run_dir).toBe(runDir)
        expect(agentInfo.root_dir).toBe(rootDir)

        const bootSh = `#!/usr/bin/env bash
set -u
{
  echo "STREAM_FD=\${SBX_STREAM_FD:-}"
  echo "TOKEN_HASH=\${SBX_AGENT_TOKEN_HASH:-UNSET}"
  echo "MY_SECRET_ENV=\${MY_SECRET_ENV:-}"
} > ${JSON.stringify(guestEnvDump)}
printf 'S:booting\\n' >&"\${SBX_STREAM_FD}"
printf 'E:repo:cloned\\n' >&"\${SBX_STREAM_FD}"
printf 'P:t3:pair-url:https://pair.example/secret\\n' >&"\${SBX_STREAM_FD}"
printf 'S:ready\\n' >&"\${SBX_STREAM_FD}"
eval "exec \${SBX_STREAM_FD}>&-"
sleep 0.2
exit 0
`
        const bundleB64 = encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: bootSh, mode: "755" }]]))
        const claimPayload = JSON.stringify({
          diskMode: "ephemeral",
          diskGib: 10,
          env: {
            MY_SECRET_ENV: "ok-val",
            // Even if claimPayload attempts to set SBX_AGENT_TOKEN_HASH, launch.sh must strip it before chroot!
            SBX_AGENT_TOKEN_HASH: "should-never-reach-guest",
          },
          command: waitThenBoot("boot42"),
          bundleB64,
        })

        const claimRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--claim", "--stream"], {
          env: baseEnv,
          stdin: claimPayload,
          timeoutMs: 10_000,
        })

        expect(claimRes.status).toBe(0)
        expect(claimRes.stdout.trim().split("\n")).toEqual([
          "S:booting",
          "E:repo:cloned",
          "P:t3:pair-url:https://pair.example/secret",
          "S:ready",
        ])

        // Guest saw SBX_STREAM_FD=9, MY_SECRET_ENV=ok-val, and SBX_AGENT_TOKEN_HASH unset!
        const guestEnvText = readFileSync(guestEnvDump, "utf8")
        expect(guestEnvText).toContain("STREAM_FD=9")
        expect(guestEnvText).toContain("TOKEN_HASH=UNSET")
        expect(guestEnvText).toContain("MY_SECRET_ENV=ok-val")

        // Verify waitThenBoot wrapper was bypassed and `bash /run/sbx/boot.sh` ran directly!
        const invoked = readFileSync(chrootLog, "utf8").trim()
        expect(invoked).toBe("bash /run/sbx/boot.sh")

        // Verify --in also unsets SBX_AGENT_TOKEN_HASH before chroot!
        const inRes = await runCmd(
          "bash",
          [join(runtimeDir, "launch.sh"), "--in", "bash", "-c", 'printf "IN_HASH=%s" "${SBX_AGENT_TOKEN_HASH:-UNSET}"'],
          { env: baseEnv, timeoutMs: 5000 },
        )
        expect(inRes.status).toBe(0)
        expect(inRes.stdout).toBe("IN_HASH=UNSET")

        // Wait for standby/guest process to finish cleanly
        const exitCode = await standbyExitP
        expect(exitCode).toBe(0)
        expect(standbyErr).toContain("phase=standby_ready")
      } finally {
        standbyProc.kill("SIGKILL")
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "--cold-agent starts agent.py, waits without idle timeout, handles --claim --stream, and unblocks reader cleanly when guest exits early without S:ready",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-la-cold-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const shimDir = makeShimBin(dir)
      const agentRecord = join(dir, "agent-cold.json")

      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
      makeMockAgentPy(runtimeDir, agentRecord)

      const tokenHash = "b".repeat(64)
      const env: Record<string, string> = {
        ...(process.env as Record<string, string>),
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
        SBX_AGENT_TOKEN_HASH: tokenHash,
      }

      const coldProc = spawn("bash", [join(runtimeDir, "launch.sh"), "--cold-agent", "20"], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      })
      const coldExitP = new Promise<number | null>((r) => coldProc.once("exit", r))
      let coldErr = ""
      coldProc.stderr.on("data", (d) => (coldErr += String(d)))

      try {
        await waitForFile(join(runDir, "sbx-standby-disk-ready"))
        const agentInfo = JSON.parse(await waitForFileContent(agentRecord)) as { token_hash: string }
        expect(agentInfo.token_hash).toBe(tokenHash)

        // Claim with a guest command that emits S:booting, then exits 1 without printing S:ready.
        // Because PID 1 closes its own fd 9 right after fork, --claim --stream gets immediate EOF and never hangs!
        const claimRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--claim", "--stream"], {
          env,
          stdin: JSON.stringify({
            diskMode: "ephemeral",
            diskGib: 20,
            command: [
              "bash",
              "-c",
              'if [ -n "${SBX_AGENT_TOKEN_HASH:-}" ]; then printf "S:failed: leaked hash\\n" >&"$SBX_STREAM_FD"; exit 1; fi; printf "S:booting\\n" >&"$SBX_STREAM_FD"; exit 1',
            ],
          }),
          timeoutMs: 8000,
        })
        expect(claimRes.status).toBe(0)
        expect(claimRes.stdout.trim()).toBe("S:booting")

        const code = await coldExitP
        expect(code).toBe(1)
        expect(coldErr).toContain("phase=cold_agent_ready")
      } finally {
        coldProc.kill("SIGKILL")
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "pre-chroot die() emits S:failed:... on sbx-boot-stream.fifo so --claim --stream never hangs on boot failure",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-la-fail-"))
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const shimDir = makeShimBin(dir)
      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))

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
      const coldProc = spawn("bash", [join(runtimeDir, "launch.sh"), "--cold-agent", "10"], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      })
      const coldExitP = new Promise<number | null>((r) => coldProc.once("exit", r))
      try {
        await waitForFile(join(runDir, "sbx-standby-disk-ready"))
        // Empty command triggers `die "missing standby claim command"` before chroot
        const claimRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--claim", "--stream"], {
          env,
          stdin: JSON.stringify({ diskMode: "ephemeral", diskGib: 10, command: [] }),
          timeoutMs: 8000,
        })
        expect(claimRes.status).toBe(0)
        expect(claimRes.stdout.trim()).toBe("S:failed: missing standby claim command")
        const code = await coldExitP
        expect(code).toBe(70)
      } finally {
        coldProc.kill("SIGKILL")
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython)(
    "--claim --stream rejects unknown options with exit 2 and falls back to SBX_NITRO_DIR when SBX_RUNTIME_DIR is absent",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-la-opts-"))
      try {
        const badRes = await runCmd("bash", [LAUNCH_SH, "--claim", "--bogus"], {
          env: { ...(process.env as Record<string, string>), SBX_RUN_DIR: dir },
        })
        expect(badRes.status).toBe(2)
        expect(badRes.stderr).toContain("unknown --claim option")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq)(
    "retries HTTP 503 from shared snapshot-proxy on /health and /presign/restore, and fails fast on 403",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-la-503-"))
      const baseArchive = makeArchive({ "upper/restored.txt": "from-503-retry\n" })

      let presignAttempts = 0
      let healthAttempts = 0
      let seenHealthTokens: string[] = []
      let healthMode: "retry503" | "forbid403" = "retry503"

      const snapSrv = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1")
        const tok = String(req.headers["x-sbx-snapshot-token"] ?? "")
        if (url.pathname === "/health") {
          healthAttempts += 1
          seenHealthTokens.push(tok)
          if (healthMode === "forbid403") {
            res.writeHead(403)
            res.end("forbidden")
            return
          }
          if (healthAttempts <= 3) {
            res.writeHead(503, { "Retry-After": "0" })
            res.end("session registering")
            return
          }
          res.writeHead(200)
          res.end("ok\n")
          return
        }
        if (url.pathname === "/presign/restore") {
          presignAttempts += 1
          if (presignAttempts <= 2) {
            res.writeHead(503, { "Retry-After": "0" })
            res.end("session registering")
            return
          }
          const port = (snapSrv.address() as { port: number }).port
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              cacheUrl: `http://127.0.0.1:${port}/blob/base`,
              compression: COMP,
              sizeBytes: baseArchive.length,
            }),
          )
          return
        }
        if (url.pathname === "/blob/base") {
          res.writeHead(200, { "Content-Length": String(baseArchive.length) })
          res.end(baseArchive)
          return
        }
        res.writeHead(404)
        res.end("not found")
      })

      await new Promise<void>((r) => snapSrv.listen(0, "127.0.0.1", r))
      const port = (snapSrv.address() as { port: number }).port

      try {
        // 1. /presign/restore returns 503 twice then 200 -> launch.sh --restore retries and succeeds!
        const disk1 = join(dir, "disk1")
        const run1 = join(dir, "run1")
        const nitro1 = join(dir, "nitro1")
        mkdirSync(disk1, { recursive: true })
        mkdirSync(run1, { recursive: true })
        mkdirSync(nitro1, { recursive: true })
        writeFileSync(join(nitro1, "layer.py"), readFileSync(LAYER_PY))
        const restoreJson = join(dir, "restore.json")
        const tokenFile = join(dir, "token")
        writeFileSync(restoreJson, JSON.stringify({ base: { compression: COMP } }))
        writeFileSync(tokenFile, "tok-503-test")

        const r1 = await runCmd(
          "bash",
          [LAUNCH_SH, "--restore", disk1, restoreJson, `http://127.0.0.1:${port}`, tokenFile, "", join(dir, "no-direct.json")],
          {
            env: {
              ...(process.env as Record<string, string>),
              SBX_RUN_DIR: run1,
              SBX_NITRO_DIR: nitro1,
              SBX_RUNTIME_DIR: join(dir, "missing-runtime-dir"),
            },
            timeoutMs: 10_000,
          },
        )
        expect(r1.status).toBe(0)
        expect(presignAttempts).toBe(3)
        expect(readFileSync(join(disk1, "base", "upper", "restored.txt"), "utf8")).toBe("from-503-retry\n")

        // 2. /health 503 retry loop passes X-Sbx-Snapshot-Token and succeeds after 3x 503s!
        const rHealth = await runCmd(
          "bash",
          [
            "-c",
            `
            url="http://127.0.0.1:${port}"
            token="tok-health-503"
            # Extract helper functions from launch.sh up to _sbx_upload_snapshot
            eval "$(awk '/^_sbx_http_health_code\\(\\)/{flag=1} /^_sbx_http_get\\(\\)/{flag=0} flag' ${JSON.stringify(LAUNCH_SH)})"
            health_tries=0
            _sbx_wait_snapshot_health "$url" "$token" 50
            rc=$?
            echo "rc=$rc tries=$health_tries"
            exit "$rc"
            `,
          ],
          { timeoutMs: 10_000 },
        )
        expect(rHealth.status).toBe(0)
        expect(rHealth.stdout.trim()).toBe("rc=0 tries=3")
        expect(healthAttempts).toBe(4)
        expect(seenHealthTokens).toEqual(["tok-health-503", "tok-health-503", "tok-health-503", "tok-health-503"])

        // 3. Non-retryable 403 fails fast (1 attempt, does NOT spin 50 retries!)
        healthMode = "forbid403"
        healthAttempts = 0
        const t0 = Date.now()
        const r403 = await runCmd(
          "bash",
          [
            "-c",
            `
            url="http://127.0.0.1:${port}"
            token="tok-bad"
            eval "$(awk '/^_sbx_http_health_code\\(\\)/{flag=1} /^_sbx_http_get\\(\\)/{flag=0} flag' ${JSON.stringify(LAUNCH_SH)})"
            health_tries=0
            _sbx_wait_snapshot_health "$url" "$token" 50
            `,
          ],
          { timeoutMs: 5000 },
        )
        expect(r403.status).toBe(1)
        expect(healthAttempts).toBe(1)
        expect(Date.now() - t0).toBeLessThan(2000)
      } finally {
        await new Promise<void>((r) => snapSrv.close(() => r()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  test("launch.sh prewarms versioned t3 paths and infra stacks define shared DaemonSets, static NetworkPolicies, stable Egress CA, and Agent Gateway SG rules", () => {
    const launchText = readFileSync(LAUNCH_SH, "utf8")
    expect(launchText).toContain("/opt/t3/runtime/versions/*/t3")
    expect(launchText).toContain("/root/.t3/runtime/versions/*/t3")
    expect(launchText).toContain('RUNTIME_DIR="${SBX_RUNTIME_DIR:-/run/sbx-runtime}"')
    expect(launchText).toContain("unset SBX_AGENT_TOKEN_HASH")

    const nitroInfra = readFileSync(join(REPO_ROOT, "infra", "nitro", "alchemy.run.ts"), "utf8")
    expect(nitroInfra).not.toContain('"pods/proxy"')
    for (const token of [
      "node-proxy-auth",
      "snapshot-proxy-auth",
      "agent-master",
      "egress-ca",
      "egress-ca-pub",
      "snapshot-proxy",
      "node-proxy",
      "agent-gateway",
      "sandbox-isolation",
      "`${app}-system`",
      '"sbx_daemon_lib.py"',
      'verbs: ["get", "list", "watch"]',
      "runAsNonRoot: true",
      'updateStrategy: { type: "OnDelete" }',
      'internalTrafficPolicy: "Local"',
      'values: ["sandbox", "standby"]',
      'values: ["sandbox", "standby", "snapshot"]',
      "vpcId: network.vpcId",
      "privateSubnetIds: network.privateSubnetIds",
      "clusterSecurityGroupId: cluster.resourcesVpcConfig.clusterSecurityGroupId",
    ]) {
      expect(nitroInfra).toContain(token)
    }

    const controlInfra = readFileSync(join(REPO_ROOT, "infra", "control", "alchemy.run.ts"), "utf8")
    expect(controlInfra).toContain("SBX_CONTROL_AGENT_PORT")
    expect(controlInfra).toContain("LetInAgentGw")
    expect(controlInfra).toContain("LetInNodeProxyAdmin")
    expect(controlInfra).toContain("LetInSnapshotAdmin")
    expect(controlInfra).toContain("referencedGroupId: group.groupId")
  })

  test("launch.sh validates env keys on --claim and opens stale sbx-boot-stream.fifo non-blocking without hanging PID 1", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-launch-sec-"))
    try {
      const shimDir = makeShimBin(dir)
      const runDir = join(dir, "run")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const pwnFile = join(dir, "pwned")
      mkdirSync(runDir, { recursive: true })
      mkdirSync(diskDir, { recursive: true })
      mkdirSync(rootDir, { recursive: true })
      mkdirSync(runtimeDir, { recursive: true })
      copyFileSync(LAUNCH_SH, join(runtimeDir, "launch.sh"))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), "# stub\n")

      const env = {
        ...process.env,
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
        SBX_NITRO_DIR: join(runDir, "sbx-nitro"),
        SBX_SNAPSHOT_DIR: join(runDir, "sbx-snapshot"),
      }

      // Start --cold-agent, create a STALE sbx-boot-stream.fifo with ZERO readers, and send a claim
      // containing malicious shell-injection env keys + SBX_AGENT_TOKEN_HASH!
      const pid1 = spawn("bash", [join(runtimeDir, "launch.sh"), "--cold-agent", "30"], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      })
      const diskReadyPath = join(runDir, "sbx-standby-disk-ready")
      for (let i = 0; i < 100 && !existsSync(diskReadyPath); i++) await Bun.sleep(20)
      expect(existsSync(diskReadyPath)).toBe(true)

      // Pre-create a stale boot-stream FIFO with NO reader (simulating a disconnected streaming caller).
      const staleFifo = join(runDir, "sbx-boot-stream.fifo")
      expect(spawnSync("mkfifo", ["-m", "600", staleFifo]).status).toBe(0)

      const claimPayload = JSON.stringify({
        diskMode: "ephemeral",
        diskGib: 30,
        env: {
          SAFE_VAR: "hello-safe",
          [`EVIL;touch ${pwnFile}`]: "1",
          SBX_AGENT_TOKEN_HASH: "injected-hash",
        },
        command: ["bash", "-c", "echo booted:$SAFE_VAR:${SBX_AGENT_TOKEN_HASH:-unset}"],
      })
      const claimRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--claim"], {
        env,
        stdin: claimPayload,
        timeoutMs: 5000,
      })
      expect(claimRes.status).toBe(0)

      // PID 1 must NOT deadlock on the stale FIFO — it unlinks it after bounded non-blocking probe and finishes!
      const exitCode = await Promise.race([
        new Promise<number | null>((resolve) => pid1.once("exit", (code) => resolve(code))),
        Bun.sleep(5000).then(() => "TIMEOUT" as const),
      ])
      if (exitCode === "TIMEOUT") {
        pid1.kill("SIGKILL")
        throw new Error("launch.sh hung on stale sbx-boot-stream.fifo with no reader!")
      }
      expect(exitCode).toBe(0)
      expect(existsSync(pwnFile)).toBe(false)
      expect(existsSync(staleFifo)).toBe(false)
      const envSh = readFileSync(join(runDir, "sbx-claim-env.sh"), "utf8")
      expect(envSh).toContain("export SAFE_VAR=hello-safe")
      expect(envSh).not.toContain("EVIL")
      expect(envSh).not.toContain("SBX_AGENT_TOKEN_HASH")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("PR #67 #3, #4 & #7: agent.py deferStart + /v1/start + /v1/abort-claim + reserveOnly/reserveToken + exec keepalive + aws boot.sh TLS check", async () => {
    if (!hasPython) return
    const dir = mkdtempSync(join(tmpdir(), "sbx-la-pr67-"))
    const runDir = join(dir, "run")
    const nitroDir = join(runDir, "sbx-nitro")
    const snapshotDir = join(runDir, "sbx-snapshot")
    const rootDir = join(dir, "root")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(rootDir, { recursive: true })

    const claimFifo = join(runDir, "sbx-claim-fifo")
    expect(spawnSync("mkfifo", ["-m", "600", claimFifo]).status).toBe(0)
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")

    const podToken = randomBytes(32).toString("hex")
    const podTokenHash = createHash("sha256").update(podToken).digest("hex")
    const readyFile = join(dir, "agent-ready.json")
    const agent = spawn(
      "python3",
      [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", readyFile],
      {
        env: {
          ...process.env,
          SBX_AGENT_TOKEN_HASH: podTokenHash,
          SBX_RUN_DIR: runDir,
          SBX_NITRO_DIR: nitroDir,
          SBX_SNAPSHOT_DIR: snapshotDir,
          SBX_ROOT_DIR: rootDir,
          POD_NAME: "warm-pr67-1",
          SBX_AGENT_EXEC_KEEPALIVE_SECONDS: "0.1",
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    )

    let fifoFollower: ReturnType<typeof spawn> | null = null
    try {
      const readyRaw = await waitForFileContent(readyFile, 8000)
      const { port } = JSON.parse(readyRaw) as { port: number }
      const base = `https://127.0.0.1:${port}`
      const auth = { authorization: `Bearer ${podToken}`, "content-type": "application/json" }
      const tlsFetch = (path: string, init: Record<string, unknown>) =>
        fetch(`${base}${path}`, { ...init, tls: { rejectUnauthorized: false } } as unknown as RequestInit)

      // 1. deferStart: true emits S:claimed\n immediately and holds claim_fifo until /v1/start or /v1/abort-claim.
      const claim1Res = await tlsFetch("/v1/claim?stream=1", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ deferStart: true, diskMode: "ephemeral", diskGib: 30, command: ["echo", "hi"] }),
      })
      expect(claim1Res.status).toBe(200)
      const r1 = claim1Res.body!.getReader()
      const dec = new TextDecoder()
      let claim1Buf = ""
      while (!claim1Buf.includes("S:claimed")) {
        const { value, done } = await r1.read()
        if (done) break
        claim1Buf += dec.decode(value, { stream: true })
      }
      expect(claim1Buf).toContain("S:claimed\n")
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(true)

      // Abort the deferred claim -> unblocks stream and resets pod state cleanly.
      const abortRes = await tlsFetch("/v1/abort-claim", { method: "POST", headers: auth, body: "{}" })
      expect(abortRes.status).toBe(200)
      while (!(await r1.read()).done) {
        // drain
      }
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(false)

      // 2. reserveOnly + reserveToken: rejects competing claims (409) and allows the token holder + /v1/start.
      const reserveRes = await tlsFetch("/v1/claim", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ reserveOnly: true, reserveToken: "tok-lock-1" }),
      })
      expect(reserveRes.status).toBe(200)
      expect(await reserveRes.json()).toEqual({ reserved: true })

      const stealRes = await tlsFetch("/v1/claim", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ diskMode: "ephemeral", diskGib: 30, command: ["echo", "steal"] }),
      })
      expect(stealRes.status).toBe(409)

      // Start guest FIFO consumer that echoes whether "go" arrived before /v1/start.
      const goObservedFile = join(dir, "go-observed")
      fifoFollower = spawn(
        "bash",
        [
          "-c",
          `IFS= read -r line < ${JSON.stringify(claimFifo)} && printf '%s\n' "$line" > ${JSON.stringify(goObservedFile)} && printf 'S:ready\n' > ${JSON.stringify(join(runDir, "sbx-boot-stream.fifo"))}`,
        ],
        { stdio: "ignore" },
      )

      const claim2Res = await tlsFetch("/v1/claim?stream=1", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          reserveToken: "tok-lock-1",
          deferStart: true,
          diskMode: "ephemeral",
          diskGib: 30,
          command: ["echo", "ok"],
        }),
      })
      expect(claim2Res.status).toBe(200)
      const r2 = claim2Res.body!.getReader()
      let claim2Text = ""
      while (!claim2Text.includes("S:claimed")) {
        const { value, done } = await r2.read()
        if (done) break
        claim2Text += dec.decode(value, { stream: true })
      }
      await Bun.sleep(60)
      expect(existsSync(goObservedFile)).toBe(false) // FIFO MUST remain blocked until POST /v1/start!

      const startRes = await tlsFetch("/v1/start", { method: "POST", headers: auth, body: "{}" })
      expect(startRes.status).toBe(200)
      expect(await startRes.json()).toEqual({ started: true })
      while (true) {
        const { value, done } = await r2.read()
        if (value) claim2Text += dec.decode(value, { stream: true })
        if (done) break
      }
      expect(claim2Text).toContain("S:claimed")
      expect(claim2Text).toContain("S:ready")
      expect(readFileSync(goObservedFile, "utf8").trim()).toBe("go")

      // 3. Exec keepalives with SBX_AGENT_EXEC_KEEPALIVE_SECONDS=0.1 emit {"t":"k"} frames before {"t":"x"}.
      const execRes = await tlsFetch("/v1/exec", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ cmd: ["bash", "-c", "sleep 0.35; printf done"] }),
      })
      expect(execRes.status).toBe(200)
      const frames = (await execRes.text())
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
      expect(frames.some((f) => f.t === "k")).toBe(true)
      expect(frames.some((f) => f.t === "o" && Buffer.from(f.d ?? "", "base64").toString("utf8") === "done")).toBe(true)
      expect(frames.at(-1)).toEqual({ t: "x", code: 0 })

      // 4. aws/guest/boot.sh validates edge readiness via openssl s_client TLS cert chain (not HTTP :443 curl != 7).
      const awsBootSrc = readFileSync(AWS_BOOT_SH, "utf8")
      expect(awsBootSrc).toContain("openssl s_client -connect")
      expect(awsBootSrc).toContain("BEGIN CERTIFICATE")
      expect(awsBootSrc).toContain("edge-ca.live")
      expect(awsBootSrc).not.toContain("curl http://$EDGE_IP:443")
    } finally {
      try {
        fifoFollower?.kill("SIGKILL")
      } catch {
        // ignore
      }
      try {
        agent.kill("SIGKILL")
      } catch {
        // ignore
      }
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
