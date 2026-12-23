import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { encodeCompactPayload } from "../src/core/guest.ts"
import { base as basePlugin } from "../src/plugins/base/index.ts"
import { ssh as sshPlugin } from "../src/plugins/ssh/index.ts"
import {
  COMP,
  GUEST_DIR,
  LAUNCH_SH,
  NFS_BIN,
  createTestScope,
  freePort,
  hasCurl,
  hasJq,
  hasPython,
  hasZstd,
  listenHttp,
  makeArchive,
  makeCleanMinimalBin,
  makeLaunchSandbox,
  rawHttp,
  runCmd,
  runLaunchLib,
  runPyModule,
  startAgentFixture,
  waitForFile,
  waitUntil,
  type LaunchShimOpts,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(async () => {
  await scope.dispose()
})
afterAll(() => {
  rmSync(join(GUEST_DIR, "__pycache__"), { recursive: true, force: true })
})

async function agentRequest(opts: { port: number; tls?: boolean; method: string; path: string; token?: string; body?: string }) {
  const headers: Record<string, string> = {}
  if (opts.token !== undefined) headers.Authorization = `Bearer ${opts.token}`
  if (opts.body !== undefined) headers["Content-Type"] = "application/json"
  const res = await rawHttp({ port: opts.port, tls: opts.tls, rejectUnauthorized: false, method: opts.method, path: opts.path, headers, body: opts.body })
  return { status: res.status, body: res.body.toString("utf8") }
}

async function startMockSnapServer(blobs: Record<string, Buffer> = {}) {
  const uploadedBlobs = new Map<string, Buffer>()
  const committed: string[] = []
  const exitCommits: string[] = []
  const blobHits: Record<string, number> = {}
  const srv = await listenHttp(scope, (req, body, res) => {
    const u = new URL(req.url ?? "/", "http://127.0.0.1")
    if (u.pathname === "/health") return void res.writeHead(200).end("ok\n")
    if (u.pathname.startsWith("/presign/")) return void res.writeHead(404, { "Content-Type": "application/json" }).end('{"error":"not found"}')
    if (u.pathname === "/upload") {
      uploadedBlobs.set(`${u.searchParams.get("id") ?? ""}:${u.searchParams.get("part") ?? "upper"}`, body)
      return void res.writeHead(200, { "Content-Type": "application/json" }).end('{"ok":true}')
    }
    if (u.pathname === "/commit") {
      const id = u.searchParams.get("id") ?? ""
      committed.push(id)
      if (u.searchParams.get("exit") === "1") exitCommits.push(id)
      return void res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ ok: true, id }))
    }
    const blob = blobs[u.pathname]
    if (blob) {
      blobHits[u.pathname] = (blobHits[u.pathname] ?? 0) + 1
      return void res.writeHead(200, { "Content-Length": String(blob.length) }).end(blob)
    }
    res.writeHead(404).end("not found")
  })
  return { port: srv.port, url: `http://127.0.0.1:${srv.port}`, uploadedBlobs, committed, exitCommits, blobHits }
}

describe("Track 2: Base image xfsprogs + websockets", () => {
  test("base plugin includes xfsprogs and websockets>=13 in Debian layer; ssh does not duplicate websockets", () => {
    const ctx = {
      settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "Test", email: "t@example.com" }, welcome: { enabled: true, prompt: "hi" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} },
      profile: { name: "test", dir: "/tmp" },
    } as never
    const cmds = basePlugin().image!(ctx).find((l) => l.id === "base")!.commands.join("\n")
    expect(cmds).toContain("zstd")
    expect(cmds).toContain("xfsprogs")
    expect(cmds).toContain("'websockets>=13'")
    expect(sshPlugin().image!(ctx).map((l) => l.commands.join("\n")).join("\n")).not.toContain("websockets")
  })
})

describe("Track 2: Non-freezing live snapshot (sbx-skip-exit fix, CoW probe, throttling, retention)", () => {
  test.skipIf(!hasPython || !NFS_BIN)(
    "live --snapshot (stop_first=0) does NOT create sbx-skip-exit or call global sync and caps zstd to -T2; --stop-first --snapshot DOES create sbx-skip-exit and uses zstd -T0",
    async () => {
      const dir = scope.mkTmpDir("sbx-cow-live-")
      const shimLog = join(dir, "shims.log")
      const sb = makeLaunchSandbox(dir, "live", { shims: { withSync: true, withZstd: true, logFile: shimLog } })
      writeFileSync(join(sb.runDir, "sbx-root-ready"), "")
      writeFileSync(join(sb.runDir, "sbx-disk-fs"), "ext4\n")
      writeFileSync(join(sb.diskDir, "upper", "hello.txt"), "live-data\n")
      writeFileSync(join(sb.nitroDir, "disk-mode"), "ebs")
      writeFileSync(join(sb.snapDir, "token"), "tok-live-1")
      const srv = await startMockSnapServer()
      writeFileSync(join(sb.nitroDir, "snapshot-url"), srv.url)

      expect((await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--snapshot", "snap-live-1"], { env: sb.env, timeoutMs: 10_000 })).status).toBe(0)
      expect(existsSync(join(sb.runDir, "sbx-skip-exit"))).toBe(false)
      expect(srv.committed).toContain("snap-live-1")
      const logAfterLive = existsSync(shimLog) ? readFileSync(shimLog, "utf8") : ""
      expect(logAfterLive).not.toContain("sync_called")
      if (hasZstd) {
        expect(logAfterLive).toContain("zstd -T2 -1 -c")
        expect(logAfterLive).not.toContain("zstd -T0 -1 -c")
      }
      const listCmd = hasZstd ? "zstd -d -c | tar -tf -" : "gzip -d -c | tar -tf -"
      const tarList = await runCmd("bash", ["-c", listCmd], { stdin: srv.uploadedBlobs.get("snap-live-1:upper")! })
      expect(tarList.status).toBe(0)
      expect(tarList.stdout).toContain("upper/hello.txt")

      writeFileSync(shimLog, "")
      expect((await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--stop-first", "--snapshot", "snap-sleep-1"], { env: sb.env, timeoutMs: 10_000 })).status).toBe(0)
      expect(existsSync(join(sb.runDir, "sbx-skip-exit"))).toBe(true)
      const logAfterSleep = readFileSync(shimLog, "utf8")
      expect(logAfterSleep).toContain("sync_called")
      if (hasZstd) expect(logAfterSleep).toContain("zstd -T0 -1 -c")
    },
  )

  test.skipIf(!hasPython || !NFS_BIN)(
    "_sbx_init_disk probes xfs -> ext4 with overlay smoke-test fallback, keeps archive root upper/, and enforces Tier-1 retention cap & 20% free disk guard",
    async () => {
      const dir = scope.mkTmpDir("sbx-cow-probe-")
      const tools = ["bash", "env", "mkdir", "rm", "rmdir", "truncate", "grep", "cat", "printf", "find", "ls", "cp", "awk", "df", "tar", "gzip", "python3"]
      const noLoopDir = join(dir, "no-loop-dev")
      mkdirSync(noLoopDir, { recursive: true })

      for (const tc of [
        { name: "xfs", withXfs: true, failOverlayOnce: false, procFs: "nodev\toverlay\n\txfs\n\text4\n", wantFs: "xfs", logRe: /mkfs\.xfs -q -f -K -m reflink=1,crc=1/, notLogRe: null },
        { name: "ovl-fb", withXfs: true, failOverlayOnce: true, procFs: "nodev\toverlay\n\txfs\n\text4\n", wantFs: "ext4", logRe: /mkfs\.ext4/, notLogRe: null },
        { name: "ext4", withXfs: false, failOverlayOnce: false, procFs: "nodev\toverlay\n\text4\n", wantFs: "ext4", logRe: null, notLogRe: null },
        { name: "noloop", withXfs: true, failOverlayOnce: false, procFs: "nodev\toverlay\n\txfs\n\text4\n", loopDevDir: noLoopDir, wantFs: "bind", logRe: null, notLogRe: /mkfs\.(xfs|ext4)/ },
      ]) {
        const sub = join(dir, `probe-${tc.name}`)
        const logFile = join(sub, "ops.log")
        const sb = makeLaunchSandbox(sub, "s", { stageRuntime: false, shims: { withXfs: tc.withXfs, failOverlayOnce: tc.failOverlayOnce, logFile } })
        const procFs = join(sub, "proc-filesystems")
        writeFileSync(procFs, tc.procFs)
        const { env: cleanEnv } = makeCleanMinimalBin(sub, tools)
        const res = await runLaunchLib(
          scope,
          `_sbx_init_disk 1; echo "FS=$DISK_FS REASON=$_SBX_DISK_FS_REASON UPPER=$UPPER_DIR WORK=$WORK_DIR DOCKER=$DOCKER_DIR"`,
          { rtDir: GUEST_DIR, env: { ...sb.env, PATH: `${sb.shimDir}:${cleanEnv.PATH}`, SBX_PROC_FILESYSTEMS: procFs, ...(tc.loopDevDir ? { SBX_LOOP_DEV_DIR: tc.loopDevDir } : {}) }, timeoutMs: 8000 },
        )
        expect(res.status).toBe(0)
        expect(readFileSync(join(sb.runDir, "sbx-disk-fs"), "utf8").trim()).toBe(tc.wantFs)
        if (tc.name === "xfs") expect(res.stdout).toContain(`FS=xfs REASON=loop_xfs UPPER=${sb.diskDir}/upper WORK=${sb.diskDir}/work DOCKER=${sb.diskDir}/docker`)
        if (tc.name === "ext4") expect(res.stdout).toMatch(/REASON=(no_mkfs_xfs|no_kernel_xfs):loop_ext4/)
        const log = existsSync(logFile) ? readFileSync(logFile, "utf8") : ""
        if (tc.logRe) expect(log).toMatch(tc.logRe)
        if (tc.notLogRe) expect(log).not.toMatch(tc.notLogRe)
      }

      // Native reflink backing fast path (dedicated XFS guard, cleanup on overlay failure, oversized/non-XFS rejection)
      for (const tc of [
        { name: "native-reflink", failOverlayOnce: false, extraEnv: {} as Record<string, string>, wantFs: "xfs", wantReason: "native_reflink", logRe: null, notLogRe: /mkfs\.(xfs|ext4)/, checkCleanBacking: false },
        { name: "native-reflink-ovl-fb", failOverlayOnce: true, extraEnv: {} as Record<string, string>, wantFs: "xfs", wantReason: "native_reflink_ovl_failed:loop_xfs", logRe: /mkfs\.xfs/, notLogRe: null, checkCleanBacking: true },
        { name: "native-reflink-oversized", failOverlayOnce: false, extraEnv: { SBX_TEST_BACKING_SIZE_KB: String(300 * 1024 * 1024) }, wantFs: "xfs", wantReason: "loop_xfs", logRe: /mkfs\.xfs/, notLogRe: null, checkCleanBacking: false },
        { name: "native-reflink-non-xfs", failOverlayOnce: false, extraEnv: { SBX_TEST_BACKING_FS: "btrfs" }, wantFs: "xfs", wantReason: "loop_xfs", logRe: /mkfs\.xfs/, notLogRe: null, checkCleanBacking: false },
      ]) {
        const sub = join(dir, `probe-${tc.name}`)
        const logFile = join(sub, "ops.log")
        const sb = makeLaunchSandbox(sub, "s", { stageRuntime: false, shims: { withXfs: true, failOverlayOnce: tc.failOverlayOnce, logFile } })
        writeFileSync(
          join(sb.shimDir, "cp"),
          `#!/usr/bin/env bash\nfor a in "$@"; do\n  if [ "$a" = "--reflink=always" ]; then exit 0; fi\ndone\nexec /bin/cp "$@"\n`,
          { mode: 0o755 },
        )
        const procFs = join(sub, "proc-filesystems")
        writeFileSync(procFs, "nodev\toverlay\n\txfs\n\text4\n")
        const { env: cleanEnv } = makeCleanMinimalBin(sub, tools)
        const res = await runLaunchLib(
          scope,
          `_sbx_init_disk 1; echo "FS=$DISK_FS REASON=$_SBX_DISK_FS_REASON"`,
          { rtDir: GUEST_DIR, env: { ...sb.env, PATH: `${sb.shimDir}:${cleanEnv.PATH}`, SBX_PROC_FILESYSTEMS: procFs, SBX_TEST_NATIVE_REFLINK: "1", ...tc.extraEnv }, timeoutMs: 8000 },
        )
        expect(res.status).toBe(0)
        expect(readFileSync(join(sb.runDir, "sbx-disk-fs"), "utf8").trim()).toBe(tc.wantFs)
        expect(res.stdout).toContain(`FS=${tc.wantFs} REASON=${tc.wantReason}`)
        if (tc.checkCleanBacking) {
          for (const d of ["upper", "work", "docker"]) {
            expect(existsSync(join(sb.backingDir, d))).toBe(false)
          }
        }
        const log = existsSync(logFile) ? readFileSync(logFile, "utf8") : ""
        if (tc.logRe) expect(log).toMatch(tc.logRe)
        if (tc.notLogRe) expect(log).not.toMatch(tc.notLogRe)
      }

      // Case 4: xfs retention cap (3), archive root stays upper/, and <20% free disk prunes snapshots
      const sb = makeLaunchSandbox(dir, "xfs-snap", { diskSubdirs: ["upper", "work", "docker"], shims: { withXfs: true }, extraEnv: { SBX_TEST_DISK_FREE_PCT: "65" } })
      writeFileSync(join(sb.runDir, "sbx-root-ready"), "")
      writeFileSync(join(sb.runDir, "sbx-disk-fs"), "xfs\n")
      writeFileSync(join(sb.diskDir, ".base-id"), "base-42\n")
      writeFileSync(join(sb.snapDir, "token"), "tok-xfs")
      writeFileSync(join(sb.nitroDir, "disk-mode"), "ephemeral")
      const srv = await startMockSnapServer()
      writeFileSync(join(sb.nitroDir, "snapshot-url"), srv.url)

      for (const id of ["s1", "s2", "s3", "s4"]) {
        writeFileSync(join(sb.diskDir, "upper", "state.txt"), `val-${id}\n`)
        expect((await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--snapshot", id], { env: sb.env, timeoutMs: 10_000 })).status).toBe(0)
        await Bun.sleep(25)
      }
      expect(existsSync(join(sb.diskDir, ".snapshots", "s1"))).toBe(false)
      expect(existsSync(join(sb.diskDir, ".snapshots", "s4"))).toBe(true)
      expect(JSON.parse(readFileSync(join(sb.diskDir, ".snapshots", "s4", "meta.json"), "utf8"))).toMatchObject({ snapId: "s4", diskBaseId: "base-42", fs: "xfs" })
      const listed = await runCmd("bash", ["-c", hasZstd ? "zstd -d -c | tar -tf -" : "gzip -d -c | tar -tf -"], { stdin: srv.uploadedBlobs.get("s4:upper")! })
      expect(listed.status).toBe(0)
      expect(listed.stdout).toContain("upper/state.txt")

      expect((await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--snapshot", "s5"], { env: { ...sb.env, SBX_TEST_DISK_FREE_PCT: "12" }, timeoutMs: 10_000 })).status).toBe(0)
      expect(existsSync(join(sb.diskDir, ".snapshots", "s5"))).toBe(false)
      expect(existsSync(join(sb.diskDir, ".snapshots", "s4"))).toBe(false)
    },
  )
})

describe("Track 2: sbx-nfs merge hardlink & mode preservation", () => {
  test.skipIf(!NFS_BIN)(
    "merges base + upper preserving modes, hardlinks, and exact deduped byte count",
    async () => {
      const dir = scope.mkTmpDir("sbx-merge-rs-")
      const d1 = join(dir, "case1")
      mkdirSync(join(d1, "base", "upper"), { recursive: true })
      mkdirSync(join(d1, "upper"), { recursive: true })
      writeFileSync(join(d1, "base", "upper", "a.txt"), "from-base\n")
      chmodSync(join(d1, "base", "upper", "a.txt"), 0o640)
      writeFileSync(join(d1, "upper", "b.txt"), "from-upper\n")
      const bytesFile = join(dir, "stage1.bytes")
      const res = await runCmd(NFS_BIN!, ["snapshot", "--merge", "--disk", d1, "--dest", join(dir, "stage1"), "--bytes-file", bytesFile], { timeoutMs: 8000 })
      expect(res.status, res.stderr).toBe(0)
      expect(readFileSync(join(dir, "stage1", "upper", "a.txt"), "utf8")).toBe("from-base\n")
      expect(readFileSync(join(dir, "stage1", "upper", "b.txt"), "utf8")).toBe("from-upper\n")
      expect(readFileSync(bytesFile, "utf8").trim()).toBe("21")
      // Base file is hardlinked into stage1 preserving mode.
      expect(statSync(join(dir, "stage1", "upper", "a.txt")).mode & 0o777).toBe(0o640)
      expect(statSync(join(dir, "stage1", "upper", "a.txt")).ino).toBe(statSync(join(d1, "base", "upper", "a.txt")).ino)
    },
  )
})

describe("Track 2: agent.py POST /v1/rollback & end-to-end PID 1 rollback supervision", () => {
  test.skipIf(!hasPython)(
    "agent.py POST /v1/rollback enforces auth, validates inputs/traversal without touching live sandbox, handles stream/non-stream 409 locks & timeout release, and keys claim env cache on (ino, mtime_ns, size)",
    async () => {
      const dir = scope.mkTmpDir("sbx-agent-rb-")
      const { runDir, token, port } = await startAgentFixture(scope, dir, { SBX_ROLLBACK_STREAM_TIMEOUT: "0.25" })
      const fakeLauncher = scope.trackChild(spawn("bash", ["-c", "trap ':' USR1; while true; do sleep 0.2; done"], { stdio: "ignore" }))
      writeFileSync(join(runDir, "sbx-launcher.pid"), `${fakeLauncher.pid}\n`)
      const liveEnvPath = join(runDir, "sbx-claim-env.sh")
      writeFileSync(liveEnvPath, "export LIVE_MARKER='untouched'\n")
      writeFileSync(join(runDir, "sbx-root-ready"), "")

      const travBundle = encodeCompactPayload(new Map([["/run/sbx/../../escape.sh", { content: "x", mode: "644" }]]))
      for (const [tok, body, status] of [
        ["wrong", "{}", 401],
        [token, "{not-json", 400],
        [token, JSON.stringify({ snapshotId: "nitro:s3:b", snapKeyId: "b", env: { "EVIL;rm": "1" } }), 400],
        [token, JSON.stringify({ snapshotId: "nitro:s3:b", snapKeyId: "b", env: { SBX_AGENT_TOKEN_HASH: "abc" } }), 400],
        [token, JSON.stringify({ snapKeyId: "b", bundleB64: "!!!bad!!!" }), 400],
        [token, JSON.stringify({ snapKeyId: "b", bundleB64: travBundle }), 400],
        ...[".", "..", ".hidden", "a/b", "-leading-dash"].map((k) => [token, JSON.stringify({ snapKeyId: k, directRestoreJson: {} }), 400] as const),
      ] as const) {
        expect((await agentRequest({ port, method: "POST", path: "/v1/rollback?stream=1", token: tok, body })).status).toBe(status)
      }
      expect(readFileSync(liveEnvPath, "utf8")).toBe("export LIVE_MARKER='untouched'\n")
      expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)
      expect(existsSync(join(runDir, "sbx-rollback-stage"))).toBe(false)

      const validBundle = encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: "#!/usr/bin/env bash\necho ok\n", mode: "755" }]]))
      const payload = JSON.stringify({
        snapshotId: "nitro:s3:snap-ok-1", snapKeyId: "snap-ok-1",
        directRestoreJson: { base: { compression: COMP, s3Url: "https://example.invalid/snapshots/base-1.tar.zst" } },
        bundleB64: validBundle, env: { ROLLBACK_GEN: "2" }, command: ["bash", "/run/sbx/boot.sh"],
        boot: "boot-rb-2", snapshotToken: "new-snap-tok", exitId: "sbx-api-rb-exit",
      })
      const rb1P = agentRequest({ port, method: "POST", path: "/v1/rollback?stream=1", token, body: payload })
      const fifoPath = join(runDir, "sbx-boot-stream.fifo")
      await waitForFile(join(runDir, "sbx-rollback-req"))
      await waitForFile(fifoPath)
      expect(existsSync(join(runDir, "sbx-rollback-stage", "sbx-bundle", "boot.sh"))).toBe(true)
      expect(readFileSync(join(runDir, "sbx-rollback-stage", "token"), "utf8")).toBe("new-snap-tok")
      expect(readFileSync(join(runDir, "sbx-rollback-stage", "exit-id"), "utf8")).toBe("sbx-api-rb-exit")
      expect(JSON.parse(readFileSync(join(runDir, "sbx-rollback-stage", "rollback-meta.json"), "utf8"))).toMatchObject({ snapKeyId: "snap-ok-1", targetBaseId: "base-1" })
      expect((await agentRequest({ port, method: "POST", path: "/v1/rollback?stream=1", token, body: payload })).status).toBe(409)

      expect((await runCmd("python3", ["-c", `import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY); os.write(fd,b"S:booting\\nE:rollback:tier1\\nP:t3:ready:1\\nS:ready\\n"); os.close(fd)`, fifoPath])).status).toBe(0)
      const rb1 = await rb1P
      expect(rb1.status).toBe(200)
      expect(rb1.body.trim().split("\n")).toEqual(["S:booting", "E:rollback:tier1", "P:t3:ready:1", "S:ready"])
      rmSync(join(runDir, "sbx-rollback-req"), { force: true })

      expect((await agentRequest({ port, method: "POST", path: "/v1/rollback", token, body: JSON.stringify({ snapKeyId: "snap-ns-1", directRestoreJson: {} }) })).status).toBe(200)
      expect((await agentRequest({ port, method: "POST", path: "/v1/rollback", token, body: JSON.stringify({ snapKeyId: "snap-ns-2", directRestoreJson: {} }) })).status).toBe(409)
      rmSync(join(runDir, "sbx-rollback-req"), { force: true })

      const rbHangP = agentRequest({ port, method: "POST", path: "/v1/rollback?stream=1", token, body: JSON.stringify({ snapKeyId: "snap-hang", directRestoreJson: {} }) })
      await waitForFile(fifoPath)
      const holder = scope.trackChild(spawn("python3", ["-c", `import os, time; fd=os.open(${JSON.stringify(fifoPath)}, os.O_WRONLY); os.write(fd, b"S:booting\\n"); time.sleep(1.5); os.close(fd)`], { stdio: "ignore" }))
      const rbHang = await rbHangP
      holder.kill("SIGKILL")
      rmSync(join(runDir, "sbx-rollback-req"), { force: true })
      expect(rbHang.status).toBe(200)
      expect(rbHang.body).toContain("S:failed: rollback: boot stream read timeout")
      expect((await agentRequest({ port, method: "POST", path: "/v1/rollback", token, body: JSON.stringify({ snapKeyId: "snap-after-to", directRestoreJson: {} }) })).status).toBe(200)

      const envCheck = await runPyModule(
        `import agent, os, tempfile
d = tempfile.mkdtemp()
srv = agent.SbxAgent.__new__(agent.SbxAgent); srv.run_dir = d; srv.claim_env = {}; srv._claim_env_stat = None
p = os.path.join(d, "sbx-claim-env.sh"); open(p, "w").write("export FOO='one'\\n"); st1 = os.stat(p)
assert srv._effective_claim_env()["FOO"] == "one"
p2 = os.path.join(d, "sbx-claim-env.sh.new"); open(p2, "w").write("export FOO='two'\\n")
os.utime(p2, ns=(st1.st_atime_ns, st1.st_mtime_ns)); os.replace(p2, p)
assert srv._effective_claim_env()["FOO"] == "two"`,
      )
      expect(envCheck.status, envCheck.stderr).toBe(0)
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq || !NFS_BIN)(
    "full PID 1 launch.sh + agent.py in-pod rollback: survives Tier-1 CoW swap & Tier-2 same-base delta skip without exiting or uploading exit snapshot, and streams S:failed on error",
    async () => {
      const dir = scope.mkTmpDir("sbx-e2e-rb-")
      const bootMarker = join(dir, "boot-history.log")
      const sb = makeLaunchSandbox(dir, "e2e", { shims: { withXfs: true } })
      const procFs = join(dir, "proc-filesystems")
      writeFileSync(procFs, "nodev\toverlay\n\txfs\n\text4\n")
      const baseBlob = makeArchive({ "upper/base-file.txt": "from-base-v1\n" })
      const deltaBlob = makeArchive({ "upper/delta-file.txt": "from-tier2-delta\n" })
      const srv = await startMockSnapServer({ "/blobs/base-1.tar.zst": baseBlob, "/blobs/delta-2.tar.zst": deltaBlob })
      const agentPort = await freePort()
      const agentToken = "e2e-rollback-agent-token"
      const env: Record<string, string> = {
        ...sb.env, SBX_PROC_FILESYSTEMS: procFs, SBX_AGENT_TOKEN_HASH: createHash("sha256").update(agentToken).digest("hex"),
        SBX_AGENT_LISTEN: "127.0.0.1", SBX_AGENT_PORT: String(agentPort), SBX_TEST_DISK_FREE_PCT: "75",
      }
      const pid1 = scope.trackChild(spawn("bash", [join(sb.runtimeDir, "launch.sh"), "--cold-agent", "1"], { env, stdio: ["ignore", "pipe", "pipe"] }))
      let [pid1Exited, pid1Err] = [false, ""]
      pid1.stderr?.on("data", (d) => (pid1Err += String(d)))
      const pid1ExitP = new Promise<number | null>((r) => pid1.once("exit", (c) => { pid1Exited = true; r(c) }))

      const makeBootScript = (gen: string) =>
        `#!/usr/bin/env bash\nset -u\nprintf 'boot=%s gen_env=%s\\n' ${JSON.stringify(gen)} "\${GEN_ENV:-}" >> ${JSON.stringify(bootMarker)}\nprintf 'S:booting\\nE:gen:%s\\nS:ready\\n' ${JSON.stringify(gen)} >&"\${SBX_STREAM_FD}"\neval "exec \${SBX_STREAM_FD}>&-" \ntrap 'exit 0' TERM INT\nwhile true; do sleep 0.1; done\n`
      await waitForFile(join(sb.runDir, "sbx-standby-disk-ready"))
      expect(readFileSync(join(sb.runDir, "sbx-disk-fs"), "utf8").trim()).toBe("xfs")
      await waitUntil(async () => { try { return (await agentRequest({ port: agentPort, tls: true, method: "GET", path: "/v1/health", token: agentToken })).status === 200 } catch { return false } }, 6000, 30)

      const claimRes = await agentRequest({
        port: agentPort, tls: true, method: "POST", path: "/v1/claim?stream=1", token: agentToken,
        body: JSON.stringify({
          diskMode: "ephemeral", diskGib: 1, snapshotUrl: srv.url, token: "snap-tok-1", exitId: "exit-boot-1",
          directRestoreJson: JSON.stringify({ base: { compression: COMP, s3Url: `${srv.url}/blobs/base-1.tar.zst`, sizeBytes: baseBlob.length } }),
          restoreJson: JSON.stringify({ base: { compression: COMP } }),
          restoreMetaJson: JSON.stringify({ has_base: true, base_bytes: baseBlob.length, has_docker: false, docker_digest: "" }),
          env: { GEN_ENV: "v1" }, command: ["bash", "/run/sbx/boot.sh"],
          bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot1"), mode: "755" }]])),
        }),
      })
      expect(claimRes.status).toBe(200)
      expect(claimRes.body).toContain("S:ready")
      expect(srv.blobHits["/blobs/base-1.tar.zst"]).toBe(1)
      expect(readFileSync(join(sb.diskDir, ".base-id"), "utf8").trim()).toBe("base-1")
      expect(readFileSync(join(sb.diskDir, "base", "upper", "base-file.txt"), "utf8")).toBe("from-base-v1\n")

      writeFileSync(join(sb.diskDir, "upper", "work.txt"), "state-at-snap-cow-1\n")
      expect((await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--snapshot", "snap-cow-1"], { env, timeoutMs: 10_000 })).status).toBe(0)
      writeFileSync(join(sb.diskDir, "upper", "work.txt"), "corrupted-later-work\n")
      writeFileSync(join(sb.diskDir, "upper", "extra.txt"), "should-disappear\n")

      const postRollback = (snapKeyId: string, directRestoreJson: object, gen: string, genEnv: string, n: number) =>
        agentRequest({
          port: agentPort, tls: true, method: "POST", path: "/v1/rollback?stream=1", token: agentToken,
          body: JSON.stringify({
            snapshotId: `nitro:s3:${snapKeyId}`, snapKeyId, directRestoreJson,
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript(gen), mode: "755" }]])),
            env: { GEN_ENV: genEnv }, command: ["bash", "/run/sbx/boot.sh"], boot: `boot-${n}`, snapshotToken: `snap-tok-${n}`, exitId: `exit-boot-${n}`,
          }),
        })

      const rb1Res = await postRollback("snap-cow-1", { base: { compression: COMP, s3Url: `${srv.url}/blobs/base-1.tar.zst` } }, "boot2", "v2-cow", 2)
      expect(rb1Res.status).toBe(200); expect(rb1Res.body).toContain("S:ready"); expect(pid1Exited).toBe(false)
      expect(srv.exitCommits).toEqual([]); expect(srv.blobHits["/blobs/base-1.tar.zst"]).toBe(1); expect(srv.blobHits["/blobs/delta-2.tar.zst"] ?? 0).toBe(0)
      expect(readFileSync(join(sb.diskDir, "upper", "work.txt"), "utf8")).toBe("state-at-snap-cow-1\n")
      expect(existsSync(join(sb.diskDir, "upper", "extra.txt"))).toBe(false)
      expect(pid1Err).toContain("tier=tier1_xfs")

      const rb2Res = await postRollback("delta-2", { base: { compression: COMP, s3Url: `${srv.url}/blobs/base-1.tar.zst`, sizeBytes: baseBlob.length }, delta: { compression: COMP, s3Url: `${srv.url}/blobs/delta-2.tar.zst`, sizeBytes: deltaBlob.length } }, "boot3", "v3-tier2", 3)
      expect(rb2Res.status).toBe(200); expect(rb2Res.body).toContain("S:ready"); expect(pid1Exited).toBe(false)
      expect(srv.blobHits["/blobs/base-1.tar.zst"]).toBe(1); expect(srv.blobHits["/blobs/delta-2.tar.zst"]).toBe(1)
      expect(readFileSync(join(sb.diskDir, "upper", "delta-file.txt"), "utf8")).toBe("from-tier2-delta\n")
      expect(pid1Err).toContain("tier=tier2_same_base")
      expect(readFileSync(bootMarker, "utf8").trim().split("\n")).toEqual(["boot=boot1 gen_env=v1", "boot=boot2 gen_env=v2-cow", "boot=boot3 gen_env=v3-tier2"])

      const rbFailRes = await postRollback("missing-snap", { base: { compression: COMP, s3Url: `${srv.url}/blobs/does-not-exist.tar.zst` } }, "boot4", "v4", 4)
      expect(rbFailRes.status).toBe(200); expect(rbFailRes.body).toContain("S:failed: rollback:")
      expect(await pid1ExitP).toBe(70); expect(existsSync(join(sb.runDir, "sbx-skip-exit"))).toBe(true); expect(srv.exitCommits).toEqual([])
    },
  )

  test.skipIf(!hasPython)(
    "audit regressions #2, #3, #4, C1, C2, C4 & #68 find_guest_targets: initial-base promotion, docker fallback, EBUSY umount abort, bundle symlink escape, env isolation, read-only mount",
    async () => {
      const dir = scope.mkTmpDir("sbx-rb-audit-")
      chmodSync(dir, 0o755)

      const runRollbackCase = async (sub: string, opts: {
        diskFs: string; subdirs?: string[]; shims?: LaunchShimOpts
        baseId?: string; meta: object; restoreMeta?: object; snaps?: Array<{ id: string; diskBaseId: string; kind: string; hasDocker?: boolean; file?: string }>
        upperFiles?: Record<string, string>; baseUpperFiles?: Record<string, string>; dockerFiles?: Record<string, string>; staleTrash?: boolean; extraEnv?: Record<string, string>; tailCmd?: string
      }) => {
        const sb = makeLaunchSandbox(dir, sub, { diskSubdirs: opts.subdirs ?? ["upper", "work", "docker"], shims: opts.shims, extraEnv: opts.extraEnv })
        writeFileSync(join(sb.runDir, "sbx-disk-fs"), `${opts.diskFs}\n`)
        if (opts.baseId !== undefined) writeFileSync(join(sb.diskDir, ".base-id"), `${opts.baseId}\n`)
        for (const [k, v] of Object.entries(opts.upperFiles ?? {})) writeFileSync(join(sb.diskDir, "upper", k), v)
        for (const [k, v] of Object.entries(opts.baseUpperFiles ?? {})) writeFileSync(join(sb.diskDir, "base", "upper", k), v)
        for (const [k, v] of Object.entries(opts.dockerFiles ?? {})) writeFileSync(join(sb.diskDir, "docker", k), v)
        if (opts.staleTrash) { mkdirSync(join(sb.diskDir, ".rb-trash.stale"), { recursive: true }); writeFileSync(join(sb.diskDir, ".rb-trash.stale", "orphan"), "1\n") }
        for (const s of opts.snaps ?? []) {
          mkdirSync(join(sb.diskDir, ".snapshots", s.id, "upper"), { recursive: true })
          if (s.hasDocker) mkdirSync(join(sb.diskDir, ".snapshots", s.id, "docker"), { recursive: true })
          if (s.file) writeFileSync(join(sb.diskDir, ".snapshots", s.id, "upper", s.file), "hello-s1\n")
          writeFileSync(join(sb.diskDir, ".snapshots", s.id, "meta.json"), JSON.stringify({ snapId: s.id, diskBaseId: s.diskBaseId, kind: s.kind, fs: opts.diskFs }))
        }
        const stage = join(sb.runDir, "sbx-rollback-stage")
        mkdirSync(stage, { recursive: true })
        writeFileSync(join(stage, "rollback-meta.json"), JSON.stringify(opts.meta))
        if (opts.restoreMeta) writeFileSync(join(stage, "restore-meta.json"), JSON.stringify(opts.restoreMeta))
        const res = await runLaunchLib(scope, `_sbx_do_rollback${opts.tailCmd ? ` && ${opts.tailCmd}` : ""}`, { rtDir: sb.runtimeDir, env: sb.env, timeoutMs: 10_000 })
        return { sb, res }
      }

      // #2 + #3a: Initial-base Tier-1 promotion wipes stale docker
      const c23 = await runRollbackCase("init-base", {
        diskFs: "xfs", shims: { withXfs: true, busyMount: false },
        snaps: [{ id: "s1", diskBaseId: "", kind: "base", file: "from-s1.txt" }],
        upperFiles: { "post-s1.txt": "should-vanish\n" }, dockerFiles: { "stale-image.layer": "stale-docker\n" },
        meta: { snapKeyId: "s1", targetBaseId: "s1", hasBase: true, hasDelta: false, hasDocker: false },
        restoreMeta: { has_base: true, base_id: "s1", has_docker: false },
      })
      expect(c23.res.status, c23.res.stderr).toBe(0); expect(c23.res.stderr).toContain("tier=tier1_xfs")
      expect(readFileSync(join(c23.sb.diskDir, ".base-id"), "utf8").trim()).toBe("s1")
      expect(readFileSync(join(c23.sb.diskDir, "base", "upper", "from-s1.txt"), "utf8")).toBe("hello-s1\n")
      expect(existsSync(join(c23.sb.diskDir, "upper", "post-s1.txt"))).toBe(false)
      expect(existsSync(join(c23.sb.diskDir, "docker", "stale-image.layer"))).toBe(false)

      // #3b: Docker CoW failure falls back to Tier-2
      const c3b = await runRollbackCase("docker-fail", {
        diskFs: "xfs", subdirs: ["upper", "work", "docker", "base/upper"], shims: { withXfs: true, failDockerSnap: true, busyMount: false },
        baseId: "b1", snaps: [{ id: "s2", diskBaseId: "b1", kind: "delta", hasDocker: true }],
        meta: { snapKeyId: "s2", targetBaseId: "b1", hasBase: true, hasDelta: false, hasDocker: true },
      })
      expect(c3b.res.status, c3b.res.stderr).toBe(0); expect(c3b.res.stderr).toContain("tier=tier2_same_base"); expect(c3b.res.stderr).not.toContain("tier=tier1_xfs")

      // #4: Busy $ROOT aborts without umount -l and preserves upper/
      const umountLog = join(dir, "busy-umount.log")
      const c4 = await runRollbackCase("busy-root", {
        diskFs: "xfs", shims: { withXfs: true, busyMount: true, logFile: umountLog },
        upperFiles: { "live.txt": "keep-me\n" }, meta: { snapKeyId: "s1", targetBaseId: "s1", hasBase: true, hasDelta: false, hasDocker: false },
      })
      expect(c4.res.status).not.toBe(0)
      expect(readFileSync(join(c4.sb.runDir, "sbx-rollback-failed"), "utf8")).toContain("umount root busy")
      expect(readFileSync(umountLog, "utf8")).not.toMatch(/(?:^|\s)-l(?:\s|$)/)
      expect(readFileSync(join(c4.sb.diskDir, "upper", "live.txt"), "utf8")).toBe("keep-me\n")

      // C1: _sbx_install_bundle blocks symlink escape
      {
        const sb = makeLaunchSandbox(dir, "c1", { stageRuntime: false })
        const outsideDir = join(sb.base, "outside")
        mkdirSync(join(sb.runDir, "sbx-bundle-root", "etc"), { recursive: true })
        mkdirSync(join(sb.rootDir, "run"), { recursive: true })
        mkdirSync(outsideDir, { recursive: true })
        symlinkSync(outsideDir, join(sb.rootDir, "etc"))
        writeFileSync(join(sb.runDir, "sbx-bundle-root", "etc", "pwned"), "escaped\n")
        writeFileSync(join(sb.runDir, "sbx-bundle-ready"), "1\n")
        expect((await runLaunchLib(scope, "_sbx_install_bundle", { rtDir: GUEST_DIR, env: sb.env })).status).not.toBe(0)
        expect(existsSync(join(outsideDir, "pwned"))).toBe(false)
      }

      // C2: _sbx_spawn_guest isolates claim env without clobbering PID 1 globals
      {
        const sb = makeLaunchSandbox(dir, "c2", { stageRuntime: false, shims: { simpleChroot: true } })
        const outFile = join(sb.base, "child-env.txt")
        writeFileSync(join(sb.runDir, "sbx-claim-env.json"), JSON.stringify({ ROOT: "/tmp/evil-root", SAFE_VAR: "hello-c2", SBX_AGENT_TOKEN_HASH: "forged" }))
        const r = await runLaunchLib(scope, `_sbx_spawn_guest bash -c 'printf "ROOT=%s\\nSAFE=%s\\nHASH=%s\\n" "$ROOT" "$SAFE_VAR" "\${SBX_AGENT_TOKEN_HASH:-}" > ${outFile}'; wait "$child"; printf 'PID1_ROOT=%s\\n' "$ROOT"`, { rtDir: GUEST_DIR, env: { ...sb.env, SBX_AGENT_TOKEN_HASH: "host-hash" } })
        expect(r.status, r.stderr).toBe(0)
        expect(r.stdout).toContain(`PID1_ROOT=${sb.rootDir}`)
        expect(readFileSync(outFile, "utf8")).toBe("ROOT=/tmp/evil-root\nSAFE=hello-c2\nHASH=\n")
      }

      // C4: read-only $NITRO_DIR aborts safely
      {
        const sb = makeLaunchSandbox(dir, "c4", { stageRuntime: false })
        mkdirSync(join(sb.runDir, "sbx-rollback-stage"), { recursive: true })
        for (const p of [sb.base, sb.runDir, sb.diskDir, join(sb.diskDir, "upper"), sb.snapDir]) chmodSync(p, 0o777)
        writeFileSync(join(sb.diskDir, "upper", "live.txt"), "intact-c4\n")
        writeFileSync(join(sb.runDir, "sbx-rollback-stage", "rollback-meta.json"), JSON.stringify({ snapKeyId: "s1" }))
        chmodSync(sb.nitroDir, 0o555)
        const r = await runCmd("python3", ["-c", `import os, sys\nif os.getuid() == 0:\n    os.setgid(65534); os.setuid(65534)\nos.execvp("bash", ["bash", "-c", sys.argv[1]])`, `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}; _sbx_do_rollback`], { env: sb.env })
        chmodSync(sb.nitroDir, 0o755)
        expect(r.status).not.toBe(0)
        expect(readFileSync(join(sb.runDir, "sbx-rollback-failed"), "utf8")).toContain("read-only nitro or snapshot mount")
        expect(readFileSync(join(sb.diskDir, "upper", "live.txt"), "utf8")).toBe("intact-c4\n")
      }

      // PR #68 find_guest_targets walks descendants of non-child_pid targets
      const fakeProc = join(dir, "proc")
      const targetRoot = join(dir, "sbx-root")
      for (const d of [join(fakeProc, "100"), join(fakeProc, "200"), targetRoot]) mkdirSync(d, { recursive: true })
      symlinkSync(realpathSync(targetRoot), join(fakeProc, "100", "root"))
      writeFileSync(join(fakeProc, "100", "stat"), "100 (containerd-shim) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")
      symlinkSync("/", join(fakeProc, "200", "root"))
      symlinkSync("/", join(fakeProc, "200", "cwd"))
      writeFileSync(join(fakeProc, "200", "stat"), "200 (sleep) S 100 100 100 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")
      const ft = await runPyModule(`import agent, os, sys\nassert agent.find_guest_targets(os.path.realpath(sys.argv[1]), {1}, child_pid=0, proc_dir=sys.argv[2]) == {100, 200}`, { args: [targetRoot, fakeProc] })
      expect(ft.status, ft.stderr).toBe(0)

      // Rollback Option 1: async trash wipe (lockless FD 8) + low-space/max-dirs sync fallback
      const asyncUpper: Record<string, string> = {}
      for (let i = 0; i < 40; i++) asyncUpper[`old-${i}.txt`] = `payload-${i}\n`
      const aRes = await runRollbackCase("async-ok", {
        diskFs: "bind", subdirs: ["upper", "work", "base/upper", "docker"], shims: { busyMount: false, withFlock: true },
        extraEnv: { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "1" }, baseId: "old-base", upperFiles: asyncUpper, baseUpperFiles: { "stale-base.txt": "old-base\n" }, dockerFiles: { "stale.img": "old-docker\n" },
        meta: { snapKeyId: "s-bind", targetBaseId: "new-base", hasBase: false, hasDelta: false, hasDocker: false },
        tailCmd: `flock -n ${JSON.stringify(join(dir, "async-ok", "run", "sbx-disk.lock"))} true`,
      })
      expect(aRes.res.status, aRes.res.stderr).toBe(0)
      expect(aRes.res.stderr).toContain("fs=bind")
      expect(aRes.res.stderr).toContain("trash_wipe=async")
      expect(existsSync(join(aRes.sb.diskDir, "upper", "old-0.txt"))).toBe(false)
      expect(existsSync(join(aRes.sb.diskDir, "base"))).toBe(false)
      expect(existsSync(join(aRes.sb.diskDir, "docker", "stale.img"))).toBe(false)
      await waitUntil(() => !readdirSync(aRes.sb.diskDir).some((n) => n.startsWith(".rb-trash.")), 4000, 25)

      for (const [label, extraEnv] of [
        ["low-space", { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "999999999999" }],
        ["max-dirs", { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "1", SBX_ROLLBACK_TRASH_MAX_DIRS: "0" }],
      ] as const) {
        const sr = await runRollbackCase(`sync-${label}`, {
          diskFs: "bind", subdirs: ["upper", "work", "base/upper", "docker"], shims: { busyMount: false }, extraEnv,
          baseId: "old-base", upperFiles: { "old.txt": "sync-wipe\n" }, staleTrash: true,
          meta: { snapKeyId: "s-sync", targetBaseId: "new-base", hasBase: false, hasDelta: false, hasDocker: false },
        })
        expect(sr.res.status, sr.res.stderr).toBe(0); expect(sr.res.stderr).toContain("trash_wipe=sync")
        expect(existsSync(join(sr.sb.diskDir, "upper", "old.txt"))).toBe(false)
        expect(readdirSync(sr.sb.diskDir).filter((n) => n.startsWith(".rb-trash."))).toEqual([])
      }

      // PR #99 Tier-2: force sync wipe when free bytes < req_bytes even if >=1 GiB policy threshold
      if (NFS_BIN) {
        const blob = makeArchive({ "upper/fit.txt": "fit-sync\n" })
        const fitSrv = await listenHttp(scope, (_req, _b, res) => res.writeHead(200, { "Content-Length": String(blob.length) }).end(blob))
        const sbFit = makeLaunchSandbox(dir, "t2-req-sync", {
          diskSubdirs: ["upper", "work", "base/upper", "docker"], shims: { busyMount: false },
          extraEnv: { SBX_ROLLBACK_TRASH_MIN_FREE_KB: "1", SBX_TEST_DISK_FREE_KB: "2048" },
        })
        writeFileSync(join(sbFit.runDir, "sbx-disk-fs"), "bind\n")
        writeFileSync(join(sbFit.diskDir, ".base-id"), "old-base\n")
        writeFileSync(join(sbFit.diskDir, "upper", "old.txt"), "wipe-sync\n")
        const stageFit = join(sbFit.runDir, "sbx-rollback-stage")
        mkdirSync(stageFit, { recursive: true })
        writeFileSync(join(stageFit, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s-fit", targetBaseId: "b-fit", hasBase: true, hasDelta: false, hasDocker: false }))
        writeFileSync(join(stageFit, "direct-restore.json"), JSON.stringify({ base: { compression: COMP, s3Url: `http://127.0.0.1:${fitSrv.port}/base.tar`, sizeBytes: blob.length, unpackedBytes: 5 * 1024 * 1024 } }))
        const fitRes = await runLaunchLib(scope, "_sbx_do_rollback", { rtDir: sbFit.runtimeDir, env: sbFit.env, timeoutMs: 10_000 })
        expect(fitRes.status, fitRes.stderr).toBe(0)
        expect(fitRes.stderr).toContain("trash_wipe=sync")
        expect(readFileSync(join(sbFit.diskDir, "base", "upper", "fit.txt"), "utf8")).toBe("fit-sync\n")
      }

      // PR #99: failed Tier-1 promote_base removes partial $DISK/base + .base-id so Tier-2 does not set same_base=1
      {
        const sbFailCp = makeLaunchSandbox(dir, "promote-fail", { diskSubdirs: ["upper", "work", "docker"], shims: { withXfs: true, busyMount: false } })
        writeFileSync(join(sbFailCp.runDir, "sbx-disk-fs"), "xfs\n")
        writeFileSync(join(sbFailCp.diskDir, ".base-id"), "s-bad\n")
        mkdirSync(join(sbFailCp.diskDir, ".snapshots", "s-bad", "upper"), { recursive: true })
        writeFileSync(join(sbFailCp.diskDir, ".snapshots", "s-bad", "upper", "u.txt"), "u\n")
        writeFileSync(join(sbFailCp.diskDir, ".snapshots", "s-bad", "meta.json"), JSON.stringify({ snapId: "s-bad", diskBaseId: "", kind: "base", fs: "xfs" }))
        const stageP = join(sbFailCp.runDir, "sbx-rollback-stage")
        mkdirSync(stageP, { recursive: true })
        writeFileSync(join(stageP, "rollback-meta.json"), JSON.stringify({ snapKeyId: "s-bad", targetBaseId: "s-bad", hasBase: true, hasDelta: false, hasDocker: false }))
        const failCpBin = join(dir, "fail-cp-bin")
        mkdirSync(failCpBin, { recursive: true })
        writeFileSync(join(failCpBin, "cp"), `#!/usr/bin/env bash\nfor a in "$@"; do last="$a"; done\ncase "$last" in */base/upper) mkdir -p "$last" && : > "$last/partial" && exit 1 ;; esac\nexec cp "$@"\n`, { mode: 0o755 })
        const pRes = await runLaunchLib(scope, "_sbx_do_rollback", { rtDir: sbFailCp.runtimeDir, env: { ...sbFailCp.env, PATH: `${failCpBin}:${sbFailCp.env.PATH ?? ""}` }, timeoutMs: 10_000 })
        expect(pRes.status, pRes.stderr).toBe(0)
        expect(pRes.stderr).toContain("tier=tier2_full")
        expect(existsSync(join(sbFailCp.diskDir, "base", "upper", "partial"))).toBe(false)
      }
    },
  )

  test("stop.sh --no-sync / SBX_STOP_NO_SYNC skips sync and propagates to stop.d; _sbx_mount_root mounts ,volatile on ephemeral with fallback", async () => {
    const dir = scope.mkTmpDir("sbx-nosync-volatile-")
    const stopSrc = readFileSync(join(GUEST_DIR, "..", "..", "..", "core", "guest", "stop.sh"), "utf8")
    const cacheStopSrc = readFileSync(join(GUEST_DIR, "..", "..", "..", "plugins", "cache", "guest", "stop.sh"), "utf8")

    for (const mode of ["flag", "env", "default"] as const) {
      const sub = join(dir, `stop-${mode}`)
      const [sbxDir, binDir, cacheDir] = [join(sub, "run-sbx"), join(sub, "bin"), join(sub, "cache")]
      for (const d of [join(sbxDir, "stop.d"), binDir, cacheDir]) mkdirSync(d, { recursive: true })
      const [syncLog, stepLog, stopBin] = [join(sub, "sync.log"), join(sub, "step.log"), join(sbxDir, "stop.sh")]
      writeFileSync(join(binDir, "sync"), `#!/usr/bin/env bash\necho "SYNC $*" >> ${JSON.stringify(syncLog)}\n`, { mode: 0o755 })
      writeFileSync(join(sbxDir, "stop.d", "10-cache.sh"), cacheStopSrc.replace("/var/lib/sbx/sbx.env", join(sub, "nonexistent.env")))
      writeFileSync(join(sbxDir, "stop.d", "20-probe.sh"), `echo "NO_SYNC=\${SBX_STOP_NO_SYNC:-unset}" >> ${JSON.stringify(stepLog)}\n`)
      writeFileSync(stopBin, stopSrc.replaceAll("/run/sbx", sbxDir).replaceAll("/var/log/sbx-stop.log", join(sub, "stop.log")), { mode: 0o755 })

      const res = await runCmd("bash", mode === "flag" ? [stopBin, "--no-sync"] : [stopBin], {
        env: { ...(process.env as Record<string, string>), PATH: `${binDir}:${process.env.PATH ?? "/usr/bin:/bin"}`, SBX_CACHE_DIR: cacheDir, ...(mode === "env" ? { SBX_STOP_NO_SYNC: "1" } : {}) },
        timeoutMs: 5000,
      })
      expect(res.status, res.stderr).toBe(0); expect(res.stdout.trim().split(/\r?\n/).at(-1)).toBe("stopped")
      const syncCalls = existsSync(syncLog) ? readFileSync(syncLog, "utf8").trim() : ""
      expect(readFileSync(stepLog, "utf8").trim()).toBe(mode === "default" ? "NO_SYNC=unset" : "NO_SYNC=1")
      if (mode === "default") expect(syncCalls).toContain("SYNC")
      else expect(syncCalls).toBe("")
    }

    const gs = makeLaunchSandbox(dir, "guest-stop", { stageRuntime: false })
    mkdirSync(join(gs.rootDir, "run", "sbx"), { recursive: true })
    const stopArgsLog = join(gs.base, "stop-args.log")
    writeFileSync(join(gs.rootDir, "run", "sbx", "stop.sh"), `#!/usr/bin/env bash\necho "args=$* env=\${SBX_STOP_NO_SYNC:-0} rb=\${SBX_STOP_ROLLBACK:-0}" >> ${JSON.stringify(stopArgsLog)}\nexit 0\n`, { mode: 0o755 })
    expect((await runLaunchLib(scope, "_sbx_stop_guest_pids 999999", { rtDir: GUEST_DIR, env: gs.env, timeoutMs: 5000 })).status).toBe(0)
    expect(readFileSync(stopArgsLog, "utf8").trim()).toBe("args=--no-sync env=1 rb=1")

    for (const tc of [
      { name: "ephemeral", diskMode: "ephemeral", rejectVolatile: false, disableEnv: false, expectVolatile: true, expectCalls: 1 },
      { name: "ephemeral-fallback", diskMode: "ephemeral", rejectVolatile: true, disableEnv: false, expectVolatile: false, expectCalls: 2 },
      { name: "ebs", diskMode: "ebs", rejectVolatile: false, disableEnv: false, expectVolatile: false, expectCalls: 1 },
      { name: "disabled-env", diskMode: "ephemeral", rejectVolatile: false, disableEnv: true, expectVolatile: false, expectCalls: 1 },
    ] as const) {
      const mntLog = join(dir, `mnt-${tc.name}.log`)
      const sb = makeLaunchSandbox(dir, `mnt-${tc.name}`, {
        stageRuntime: false, diskSubdirs: ["work/work/incompat"],
        shims: { rejectVolatile: tc.rejectVolatile, noOpChmod: true, logFile: mntLog },
        extraEnv: tc.disableEnv ? { SBX_OVERLAY_VOLATILE: "0" } : undefined,
      })
      writeFileSync(join(sb.diskDir, "work", "work", "incompat", "volatile"), "")
      writeFileSync(join(sb.nitroDir, "disk-mode"), `${tc.diskMode}\n`)
      expect((await runLaunchLib(scope, '_sbx_mount_root "/"', { rtDir: GUEST_DIR, env: sb.env, timeoutMs: 5000 })).status).toBe(0)
      expect(existsSync(join(sb.diskDir, "work", "work", "incompat"))).toBe(false)
      const lines = readFileSync(mntLog, "utf8").trim().split("\n").filter((l) => l.includes("-t overlay"))
      expect(lines.length).toBe(tc.expectCalls)
      const lastOvl = lines[lines.length - 1]!
      if (tc.expectVolatile) expect(lastOvl).toContain(",volatile")
      else expect(lastOvl).not.toContain(",volatile")
    }

    // PR #99: snapshot propagates live zstd failures (invoked once) and launch.sh --in preserves $ROOT across claim env
    if (NFS_BIN) {
      const compBin = join(dir, "comp-fail-bin")
      const compLog = join(dir, "comp-calls.log")
      mkdirSync(compBin, { recursive: true })
      writeFileSync(join(compBin, "zstd"), `#!/usr/bin/env bash\necho "called:$*" >> ${JSON.stringify(compLog)}\necho "called:$*" >&2\nexit 1\n`, { mode: 0o755 })
      const compSrv = await listenHttp(scope, (req, _b, res) => {
        const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname
        if (p === "/health") return void res.writeHead(200).end("ok\n")
        if (p === "/abort") return void res.writeHead(200).end('{"aborted":true}')
        return void res.writeHead(404, { "Content-Type": "application/json" }).end('{"error":"not found"}')
      })
      const compSb = makeLaunchSandbox(dir, "comp-fail-snap", { stageRuntime: false })
      writeFileSync(join(compSb.runDir, "sbx-root-ready"), "")
      writeFileSync(join(compSb.runDir, "sbx-disk-fs"), "ext4\n")
      writeFileSync(join(compSb.diskDir, "upper", "f.txt"), "payload\n")
      writeFileSync(join(compSb.nitroDir, "disk-mode"), "ephemeral")
      writeFileSync(join(compSb.nitroDir, "snapshot-url"), `http://127.0.0.1:${compSrv.port}`)
      writeFileSync(join(compSb.snapDir, "token"), "tok-comp-fail")
      const compRes = await runCmd("bash", [LAUNCH_SH, "--snapshot", "s-comp-fail"], { env: { ...compSb.env, PATH: `${compBin}:${compSb.env.PATH ?? "/usr/bin:/bin"}` }, timeoutMs: 8000 })
      expect(compRes.status).not.toBe(0)
      expect(readFileSync(compLog, "utf8").trim().split("\n")).toHaveLength(1)
    }

    const inSb = makeLaunchSandbox(dir, "in-root-preserve", { stageRuntime: false, shims: { simpleChroot: true } })
    writeFileSync(join(inSb.runDir, "sbx-root-ready"), "")
    writeFileSync(join(inSb.runDir, "sbx-claim-env.sh"), "export ROOT=/tmp/evil-in-root\n")
    const inOut = join(inSb.base, "in-out.txt")
    const inRes = await runCmd("bash", [LAUNCH_SH, "--in", "bash", "-c", `printf 'ok' > ${JSON.stringify(inOut)}`], { env: inSb.env, timeoutMs: 5000 })
    expect(inRes.status, inRes.stderr).toBe(0)
    expect(readFileSync(inOut, "utf8")).toBe("ok")
  })

  test.skipIf(!hasPython || process.platform !== "linux")("agent.py --stop-guest-pids respects SBX_STOP_GRACE_SECS on SIGTERM-ignoring process", async () => {
    const dir = scope.mkTmpDir("sbx-stop-grace-")
    const rootDir = join(dir, "root")
    mkdirSync(rootDir, { recursive: true })
    const py = `
import os, subprocess, sys, time
agent_py, root_dir = sys.argv[1], sys.argv[2]
p = subprocess.Popen(["python3", "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"])
env = dict(os.environ, SBX_STOP_GRACE_SECS="0.2", SBX_RUN_DIR=root_dir)
t0 = time.monotonic()
r = subprocess.run(["python3", agent_py, "--stop-guest-pids", root_dir, str(os.getpid()), "0", str(p.pid)], env=env, capture_output=True, text=True, timeout=5)
dt = (time.monotonic() - t0) * 1000
p.wait(timeout=2)
assert r.returncode == 0, f"rc={r.returncode} err={r.stderr}"
assert dt < 1500, f"expected <1500ms with SBX_STOP_GRACE_SECS=0.2, took {dt:.1f}ms"
`
    const res = await runCmd("python3", ["-c", py, join(GUEST_DIR, "agent.py"), rootDir], { timeoutMs: 8000 })
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
  })

  test.skipIf(!hasPython || process.platform !== "linux")("_sbx_kill_grace ignores unreaped zombie PID and returns immediately", async () => {
    const py = `
import os, subprocess, sys, time
launch_sh = sys.argv[1]
pid = os.fork()
if pid == 0:
    os._exit(0)
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    with open(f"/proc/{pid}/stat") as f:
        if f.read().rsplit(") ", 1)[1].split()[0] == "Z":
            break
    time.sleep(0.01)
env = dict(os.environ, SBX_LAUNCH_LIB_ONLY="1")
t0 = time.monotonic()
r = subprocess.run(["bash", "-c", f'. "{launch_sh}" && _sbx_kill_grace {pid} 40 0.05'], env=env, capture_output=True, text=True, timeout=5)
dt = (time.monotonic() - t0) * 1000
os.waitpid(pid, 0)
assert r.returncode == 0, f"rc={r.returncode} err={r.stderr}"
assert dt < 500, f"_sbx_kill_grace took {dt:.1f}ms on zombie pid {pid}"
`
    const res = await runCmd("python3", ["-c", py, LAUNCH_SH], { timeoutMs: 8000 })
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
  })
})
