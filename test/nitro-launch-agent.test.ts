import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer as createTcpServer, type Socket } from "node:net"
import { join } from "node:path"
import { encodeCompactPayload, waitThenBoot } from "../src/core/guest.ts"
import {
  AGENT_PY,
  COMP,
  GUEST_DIR,
  LAUNCH_SH,
  NFS_BIN,
  createTestScope,
  hasCurl,
  hasJq,
  hasPython,
  listenHttp,
  makeArchive,
  makeLaunchSandbox,
  readLaunchBundleText,
  runCmd,
  runLaunchLib,
  runPyModule,
  startAgentFixture,
  waitForFile,
  waitReadyJson,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(async () => {
  await scope.dispose()
})
afterAll(() => {
  rmSync(join(GUEST_DIR, "__pycache__"), { recursive: true, force: true })
})

describe("launch.sh streaming --claim --stream, --cold-agent, SBX_AGENT_TOKEN_HASH isolation, and 503 retries", () => {
  test.skipIf(!hasPython)(
    "--claim --stream streams S:/E:/P: lines via SBX_STREAM_FD=9, bypasses waitThenBoot wrapper, unsets SBX_AGENT_TOKEN_HASH, and prewarms t3 paths",
    async () => {
      const launchText = readLaunchBundleText()
      expect(launchText).toContain("/opt/t3/runtime/versions/*/t3")
      expect(launchText).toContain("/root/.t3/runtime/versions/*/t3")

      const tokenHash = "a".repeat(64)
      const dirTmp = scope.mkTmpDir("sbx-la-logs-")
      const [chrootLog, agentRecord, guestEnvDump] = [join(dirTmp, "chroot.log"), join(dirTmp, "agent-record.json"), join(dirTmp, "guest-env.txt")]
      const sb = makeLaunchSandbox(dirTmp, "stream", { diskSubdirs: [], agentMode: "mock", agentRecord, chrootLog, extraEnv: { SBX_AGENT_TOKEN_HASH: tokenHash } })

      const standbyProc = scope.trackChild(spawn("bash", [join(sb.runtimeDir, "launch.sh"), "--standby", "30", "10"], { env: sb.env, stdio: ["ignore", "pipe", "pipe"] }))
      const standbyExitP = new Promise<number | null>((r) => standbyProc.once("exit", r))
      let standbyErr = ""
      standbyProc.stderr?.on("data", (d) => (standbyErr += String(d)))

      await waitForFile(join(sb.runDir, "sbx-standby-disk-ready"))
      const agentInfo = await waitReadyJson<{ token_hash: string; run_dir: string; root_dir: string }>(agentRecord, standbyProc)
      expect(agentInfo.token_hash).toBe(tokenHash)
      expect(agentInfo.run_dir).toBe(sb.runDir)
      expect(agentInfo.root_dir).toBe(sb.rootDir)

      const bootSh = `#!/usr/bin/env bash
set -u
{ echo "STREAM_FD=\${SBX_STREAM_FD:-}"; echo "TOKEN_HASH=\${SBX_AGENT_TOKEN_HASH:-UNSET}"; echo "MY_SECRET_ENV=\${MY_SECRET_ENV:-}"; } > ${JSON.stringify(guestEnvDump)}
printf 'S:booting\\nE:repo:cloned\\nP:t3:pair-url:https://pair.example/secret\\nS:ready\\n' >&"\${SBX_STREAM_FD}"
eval "exec \${SBX_STREAM_FD}>&-"
sleep 0.2
`
      const claimRes = await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--claim", "--stream"], {
        env: sb.env,
        stdin: JSON.stringify({
          diskMode: "ephemeral", diskGib: 10,
          env: { MY_SECRET_ENV: "ok-val", SBX_AGENT_TOKEN_HASH: "should-never-reach-guest" },
          command: waitThenBoot("boot42"),
          bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: bootSh, mode: "755" }]])),
        }),
        timeoutMs: 10_000,
      })

      expect(claimRes.status).toBe(0)
      expect(claimRes.stdout.trim().split("\n")).toEqual(["S:booting", "E:repo:cloned", "P:t3:pair-url:https://pair.example/secret", "S:ready"])
      const guestEnvText = readFileSync(guestEnvDump, "utf8")
      expect(guestEnvText).toContain("STREAM_FD=9")
      expect(guestEnvText).toContain("TOKEN_HASH=UNSET")
      expect(guestEnvText).toContain("MY_SECRET_ENV=ok-val")
      expect(readFileSync(chrootLog, "utf8").trim()).toBe("bash /run/sbx/boot.sh")

      const inRes = await runCmd("bash", [join(sb.runtimeDir, "launch.sh"), "--in", "bash", "-c", 'printf "IN_HASH=%s" "${SBX_AGENT_TOKEN_HASH:-UNSET}"'], { env: sb.env, timeoutMs: 5000 })
      expect(inRes.status).toBe(0)
      expect(inRes.stdout).toBe("IN_HASH=UNSET")
      expect(await standbyExitP).toBe(0)
      expect(standbyErr).toContain("phase=standby_ready")
    },
  )

  test.skipIf(!hasPython)(
    "--cold-agent handles early exit, pre-chroot die(), unknown option exit 2, env key validation, and stale sbx-boot-stream.fifo non-blocking open",
    async () => {
      const dir = scope.mkTmpDir("sbx-la-cold-")
      const agentRecord = join(dir, "agent-cold.json")
      const tokenHash = "b".repeat(64)
      const sb1 = makeLaunchSandbox(dir, "cold", { diskSubdirs: [], agentMode: "mock", agentRecord, extraEnv: { SBX_AGENT_TOKEN_HASH: tokenHash } })
      const coldProc = scope.trackChild(spawn("bash", [join(sb1.runtimeDir, "launch.sh"), "--cold-agent", "20"], { env: sb1.env, stdio: ["ignore", "pipe", "pipe"] }))
      const coldExitP = new Promise<number | null>((r) => coldProc.once("exit", r))
      let coldErr = ""
      coldProc.stderr?.on("data", (d) => (coldErr += String(d)))

      await waitForFile(join(sb1.runDir, "sbx-standby-disk-ready"))
      expect((await waitReadyJson<{ token_hash: string }>(agentRecord, coldProc)).token_hash).toBe(tokenHash)

      const claim1 = await runCmd("bash", [join(sb1.runtimeDir, "launch.sh"), "--claim", "--stream"], {
        env: sb1.env,
        stdin: JSON.stringify({
          diskMode: "ephemeral", diskGib: 20,
          command: ["bash", "-c", 'if [ -n "${SBX_AGENT_TOKEN_HASH:-}" ]; then printf "S:failed: leaked hash\\n" >&"$SBX_STREAM_FD"; exit 1; fi; printf "S:booting\\n" >&"$SBX_STREAM_FD"; exit 1'],
        }),
        timeoutMs: 8000,
      })
      expect(claim1.status).toBe(0)
      expect(claim1.stdout.trim()).toBe("S:booting")
      expect(await coldExitP).toBe(1)
      expect(coldErr).toContain("phase=cold_agent_ready")

      const sb2 = makeLaunchSandbox(dir, "fail", { diskSubdirs: [] })
      const failProc = scope.trackChild(spawn("bash", [join(sb2.runtimeDir, "launch.sh"), "--cold-agent", "10"], { env: sb2.env, stdio: ["ignore", "pipe", "pipe"] }))
      const failExitP = new Promise<number | null>((r) => failProc.once("exit", r))
      await waitForFile(join(sb2.runDir, "sbx-standby-disk-ready"))
      const claim2 = await runCmd("bash", [join(sb2.runtimeDir, "launch.sh"), "--claim", "--stream"], {
        env: sb2.env, stdin: JSON.stringify({ diskMode: "ephemeral", diskGib: 10, command: [] }), timeoutMs: 8000,
      })
      expect(claim2.status).toBe(0)
      expect(claim2.stdout.trim()).toBe("S:failed: missing standby claim command")
      expect(await failExitP).toBe(70)

      const badRes = await runCmd("bash", [LAUNCH_SH, "--claim", "--bogus"], { env: { ...(process.env as Record<string, string>), SBX_RUN_DIR: dir } })
      expect(badRes.status).toBe(2)
      expect(badRes.stderr).toContain("unknown --claim option")

      // Env key sanitization + stale sbx-boot-stream.fifo non-blocking open without hanging PID 1
      const sbSec = makeLaunchSandbox(dir, "sec", { diskSubdirs: [] })
      const pwnFile = join(sbSec.dir, "pwned")
      const pid1 = scope.trackChild(spawn("bash", [join(sbSec.runtimeDir, "launch.sh"), "--cold-agent", "30"], { env: sbSec.env, stdio: ["ignore", "pipe", "pipe"] }))
      const pid1ExitP = new Promise<number | null>((r) => pid1.once("exit", r))
      await waitForFile(join(sbSec.runDir, "sbx-standby-disk-ready"))
      const staleFifo = join(sbSec.runDir, "sbx-boot-stream.fifo")
      expect(spawnSync("mkfifo", ["-m", "600", staleFifo]).status).toBe(0)

      const secClaim = await runCmd("bash", [join(sbSec.runtimeDir, "launch.sh"), "--claim"], {
        env: sbSec.env,
        stdin: JSON.stringify({
          diskMode: "ephemeral", diskGib: 30,
          env: { SAFE_VAR: "hello-safe", [`EVIL;touch ${pwnFile}`]: "1", SBX_AGENT_TOKEN_HASH: "injected-hash" },
          command: ["bash", "-c", "echo booted:$SAFE_VAR:${SBX_AGENT_TOKEN_HASH:-unset}"],
        }),
        timeoutMs: 5000,
      })
      expect(secClaim.status).toBe(0)
      const exitCode = await Promise.race([pid1ExitP, Bun.sleep(5000).then(() => "TIMEOUT" as const)])
      if (exitCode === "TIMEOUT") { pid1.kill("SIGKILL"); throw new Error("launch.sh hung on stale sbx-boot-stream.fifo") }
      expect(exitCode).toBe(0)
      expect(existsSync(pwnFile)).toBe(false)
      expect(existsSync(staleFifo)).toBe(false)
      const envSh = readFileSync(join(sbSec.runDir, "sbx-claim-env.sh"), "utf8")
      expect(envSh).toContain("export SAFE_VAR=hello-safe")
      expect(envSh).not.toContain("EVIL")
      expect(envSh).not.toContain("SBX_AGENT_TOKEN_HASH")
    },
  )

  test.skipIf(!hasPython)("a claim says why a boot failed in the same words, from the stream or from the file that is there first", async () => {
    const dir = scope.mkTmpDir("sbx-la-why-")
    const [claim, stream, failed] = ["claim", "stream", "failed"].map((name) => join(dir, name)) as [string, string, string]
    expect(spawnSync("mkfifo", [claim, stream]).status).toBe(0)
    writeFileSync(failed, "sbx: missing standby claim command\n")
    const reader = scope.trackChild(spawn("cat", [claim], { stdio: "ignore" }))
    const said = await runCmd("python3", [join(GUEST_DIR, "agent.py"), "--stream-claim", claim, stream, failed], { env: process.env as Record<string, string>, timeoutMs: 8000 })
    reader.kill()
    expect(said.stdout).toBe("S:failed: missing standby claim command\n")
  })

  test.skipIf(!hasPython || !hasCurl || !hasJq || !NFS_BIN)(
    "retries HTTP 503 from shared snapshot-proxy on /health and /presign/restore, and fails fast on 403",
    async () => {
      const dir = scope.mkTmpDir("sbx-la-503-")
      const baseArchive = makeArchive({ "upper/restored.txt": "from-503-retry\n" })
      let [presignAttempts, healthAttempts] = [0, 0]
      const seenHealthTokens: string[] = []
      let healthMode: "retry503" | "forbid403" = "retry503"

      const snapSrv = await listenHttp(scope, (req, _b, res) => {
        const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname
        if (p === "/health") {
          healthAttempts += 1
          seenHealthTokens.push(String(req.headers["x-sbx-snapshot-token"] ?? ""))
          if (healthMode === "forbid403") return void res.writeHead(403).end("forbidden")
          if (healthAttempts <= 3) return void res.writeHead(503, { "Retry-After": "0" }).end("session registering")
          return void res.writeHead(200).end("ok\n")
        }
        if (p === "/presign/restore") {
          if (++presignAttempts <= 2) return void res.writeHead(503, { "Retry-After": "0" }).end("session registering")
          return void res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ cacheUrl: `http://127.0.0.1:${snapSrv.port}/blob/base`, compression: COMP, sizeBytes: baseArchive.length }))
        }
        if (p === "/blob/base") return void res.writeHead(200, { "Content-Length": String(baseArchive.length) }).end(baseArchive)
        res.writeHead(404).end("not found")
      })

      const [disk1, run1, nitro1] = [join(dir, "disk1"), join(dir, "run1"), join(dir, "nitro1")]
      for (const d of [disk1, run1, nitro1]) mkdirSync(d, { recursive: true })
      const [restoreJson, tokenFile] = [join(dir, "restore.json"), join(dir, "token")]
      writeFileSync(restoreJson, JSON.stringify({ base: { compression: COMP } }))
      writeFileSync(tokenFile, "tok-503-test")

      const r1 = await runCmd("bash", [LAUNCH_SH, "--restore", disk1, restoreJson, `http://127.0.0.1:${snapSrv.port}`, tokenFile, "", join(dir, "no-direct.json")], { env: { ...(process.env as Record<string, string>), SBX_RUN_DIR: run1, SBX_NITRO_DIR: nitro1, SBX_RUNTIME_DIR: join(dir, "missing-runtime-dir"), ...(NFS_BIN ? { SBX_NFS_BIN: NFS_BIN } : {}) }, timeoutMs: 10_000 })
      expect(r1.status).toBe(0)
      expect(presignAttempts).toBe(3)
      expect(readFileSync(join(disk1, "base", "upper", "restored.txt"), "utf8")).toBe("from-503-retry\n")

      const waitScript = (tok: string) =>
        `url="http://127.0.0.1:${snapSrv.port}"; token=${JSON.stringify(tok)}; health_tries=0; _sbx_wait_snapshot_health "$url" "$token" 50; rc=$?; echo "rc=$rc tries=$health_tries"; exit "$rc"`
      const rHealth = await runLaunchLib(scope, waitScript("tok-health-503"), { timeoutMs: 10_000 })
      expect(rHealth.status).toBe(0)
      expect(rHealth.stdout.trim()).toBe("rc=0 tries=3")
      expect(healthAttempts).toBe(4)
      expect(seenHealthTokens).toEqual(["tok-health-503", "tok-health-503", "tok-health-503", "tok-health-503"])

      healthMode = "forbid403"
      healthAttempts = 0
      const t0 = Date.now()
      const r403 = await runLaunchLib(scope, waitScript("tok-bad"), { timeoutMs: 5000 })
      expect(r403.status).toBe(1)
      expect(healthAttempts).toBe(1)
      expect(Date.now() - t0).toBeLessThan(2000)
    },
  )

  test.skipIf(!hasPython)(
    "PR #67 #3, #4 & #7: agent.py deferStart + /v1/start + /v1/abort-claim + reserveOnly/reserveToken + exec keepalive",
    async () => {
      const dir = scope.mkTmpDir("sbx-la-pr67-")
      const { runDir, base, token } = await startAgentFixture(scope, dir, { POD_NAME: "warm-pr67-1", SBX_AGENT_EXEC_KEEPALIVE_SECONDS: "0.1" }, randomBytes(32).toString("hex"), { tls: true, withFifos: true })
      const auth = { authorization: `Bearer ${token}`, "content-type": "application/json" }
      const tlsFetch = (path: string, bodyObj: object) =>
        fetch(`${base}${path}`, { method: "POST", headers: auth, body: JSON.stringify(bodyObj), tls: { rejectUnauthorized: false } } as unknown as RequestInit)
      const dec = new TextDecoder()
      const readUntil = async (reader: { read(): Promise<{ value?: any; done: boolean }> }, needle?: string) => {
        let buf = ""
        while (true) {
          const { value, done } = await reader.read()
          if (value) buf += dec.decode(value, { stream: true })
          if (done || (needle && buf.includes(needle))) return buf
        }
      }

      // 1. deferStart -> abort-claim resets pod state
      const claim1Res = await tlsFetch("/v1/claim?stream=1", { deferStart: true, diskMode: "ephemeral", diskGib: 30, command: ["echo", "hi"] })
      expect(claim1Res.status).toBe(200)
      const r1 = claim1Res.body!.getReader()
      expect(await readUntil(r1, "S:claimed")).toContain("S:claimed\n")
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(true)
      expect((await tlsFetch("/v1/abort-claim", {})).status).toBe(200)
      await readUntil(r1)
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(false)

      // 2. reserveOnly + reserveToken -> blocks competing claims, holds FIFO until /v1/start
      const reserveRes = await tlsFetch("/v1/claim", { reserveOnly: true, reserveToken: "tok-lock-1" })
      expect(reserveRes.status).toBe(200)
      expect(await reserveRes.json()).toEqual({ reserved: true })
      expect((await tlsFetch("/v1/claim", { diskMode: "ephemeral", diskGib: 30, command: ["echo", "steal"] })).status).toBe(409)

      const goObservedFile = join(dir, "go-observed")
      scope.trackChild(spawn("bash", ["-c", `IFS= read -r line < ${JSON.stringify(join(runDir, "sbx-claim-fifo"))} && printf '%s\\n' "$line" > ${JSON.stringify(goObservedFile)} && printf 'S:ready\\n' > ${JSON.stringify(join(runDir, "sbx-boot-stream.fifo"))}`], { stdio: "ignore" }))
      const claim2Res = await tlsFetch("/v1/claim?stream=1", { reserveToken: "tok-lock-1", deferStart: true, diskMode: "ephemeral", diskGib: 30, command: ["echo", "ok"] })
      expect(claim2Res.status).toBe(200)
      const r2 = claim2Res.body!.getReader()
      const preStart = await readUntil(r2, "S:claimed")
      await Bun.sleep(60)
      expect(existsSync(goObservedFile)).toBe(false)

      const startRes = await tlsFetch("/v1/start", {})
      expect(startRes.status).toBe(200)
      expect(await startRes.json()).toEqual({ started: true })
      expect(preStart + (await readUntil(r2))).toContain("S:ready")
      expect(readFileSync(goObservedFile, "utf8").trim()).toBe("go")

      // 3. Exec keepalives
      const execRes = await tlsFetch("/v1/exec", { cmd: ["bash", "-c", "sleep 0.35; printf done"] })
      expect(execRes.status).toBe(200)
      const frames = (await execRes.text()).trim().split("\n").map((l) => JSON.parse(l) as { t: string; d?: string; code?: number })
      expect(frames.some((f) => f.t === "k")).toBe(true)
      expect(frames.some((f) => f.t === "o" && Buffer.from(f.d ?? "", "base64").toString("utf8") === "done")).toBe(true)
      expect(frames.at(-1)).toEqual({ t: "x", code: 0 })
    },
  )

  const pythonWsCmd = (() => {
    if (spawnSync("python3", ["-c", "import websockets"], { stdio: "ignore" }).status === 0) return ["python3"]
    if (spawnSync("uv", ["run", "--no-project", "--with", "websockets>=13", "python3", "-c", "import websockets"], { stdio: "ignore" }).status === 0) {
      return ["uv", "run", "--no-project", "--with", "websockets>=13", "python3"]
    }
    return null
  })()

  test.skipIf(!pythonWsCmd)(
    "GET /v1/tunnel bridges WebSocket <-> loopback TCP via websockets ServerProtocol and rejects unauthorized, self-port, and non-upgrade requests",
    async () => {
      const dir = scope.mkTmpDir("sbx-agent-tunnel-")
      const tcpSockets = new Set<Socket>()
      const echoSrv = createTcpServer((sock) => {
        tcpSockets.add(sock)
        sock.once("close", () => void tcpSockets.delete(sock))
        sock.on("data", (d: Buffer) => sock.write(Buffer.concat([Buffer.from("echo:"), d])))
      })
      await new Promise<void>((res) => echoSrv.listen(0, "127.0.0.1", res))
      scope.add(() => {
        for (const s of tcpSockets) { try { s.destroy() } catch {} }
        echoSrv.close()
      })
      const echoPort = (echoSrv.address() as { port: number }).port

      const { port: agentPort, base, token } = await startAgentFixture(scope, dir, {}, "tunnel-tok-1", { pythonCmd: pythonWsCmd! })

      // 1. Unauthorized without Bearer token
      expect((await fetch(`${base}/v1/tunnel?port=${echoPort}`)).status).toBe(401)

      // 2. Self-port forbidden (403)
      const auth = { Authorization: `Bearer ${token}` }
      expect((await fetch(`${base}/v1/tunnel?port=${agentPort}`, { headers: auth })).status).toBe(403)

      // 3. Plain HTTP without Upgrade: websocket -> 400 or 426 without crashing agent
      const nonUpgrade = await fetch(`${base}/v1/tunnel?port=${echoPort}`, { headers: auth })
      expect([400, 426]).toContain(nonUpgrade.status)

      // 4. Real WebSocket <-> loopback TCP echo (binary + text) & clean close
      const received = await new Promise<string[]>((resolve, reject) => {
        const out: string[] = []
        const ws = new WebSocket(`ws://127.0.0.1:${agentPort}/v1/tunnel?port=${echoPort}`, { headers: auth } as unknown as string[])
        ws.binaryType = "arraybuffer"
        ws.onopen = () => {
          ws.send(Buffer.from("bin-one|"))
          ws.send("txt-two")
        }
        ws.onmessage = (ev) => {
          const text = typeof ev.data === "string" ? ev.data : Buffer.from(ev.data as ArrayBuffer).toString("utf8")
          out.push(text)
          if (out.join("").includes("echo:") && out.join("").includes("txt-two")) {
            ws.close(1000)
          }
        }
        ws.onclose = () => resolve(out)
        ws.onerror = () => reject(new Error("agent /v1/tunnel websocket failed"))
      })
      const joined = received.join("")
      expect(joined).toContain("echo:bin-one|")
      expect(joined).toContain("txt-two")

      // Agent stays healthy after closing tunnel and handling rejections
      expect((await fetch(`${base}/v1/health`, { headers: auth })).status).toBe(200)
    },
  )

  test.skipIf(!hasPython)(
    "PR #99: agent.py resets failed confirm-reserve claims, returns 409 on sbx-disk.lock LOCK_NB, exits /v1/exec on backgrounded pipes, and resolves absolute chroot",
    async () => {
      const dir = scope.mkTmpDir("sbx-agent-pr99-")
      const { runDir, base, token } = await startAgentFixture(scope, dir, { POD_NAME: "warm-pr99-1" }, randomBytes(32).toString("hex"), { tls: true, withFifos: true })
      const auth = { authorization: `Bearer ${token}`, "content-type": "application/json" }
      const tlsFetch = (path: string, bodyObj: object) =>
        fetch(`${base}${path}`, { method: "POST", headers: auth, body: JSON.stringify(bodyObj), tls: { rejectUnauthorized: false } } as unknown as RequestInit)

      // 1. Reserve then fail confirming claim -> resets sbx-claimed so subsequent claim succeeds
      expect((await tlsFetch("/v1/claim", { reserveOnly: true, reserveToken: "tok-pr99" })).status).toBe(200)
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(true)
      expect((await tlsFetch("/v1/claim", { reserveToken: "tok-pr99", snapshotFormat: "invalid-fmt", command: ["true"] })).status).toBe(400)
      expect(existsSync(join(runDir, "sbx-claimed"))).toBe(false)
      scope.trackChild(spawn("bash", ["-c", `IFS= read -r _ < ${JSON.stringify(join(runDir, "sbx-claim-fifo"))}`], { stdio: "ignore" }))
      expect((await tlsFetch("/v1/claim", { diskMode: "ephemeral", diskGib: 10, command: ["true"] })).status).toBe(200)

      // 2. Rollback returns 409 when sbx-disk.lock is held, then 200 after release
      const lockFile = join(runDir, "sbx-disk.lock")
      const lockReady = join(dir, "lock.held")
      const lockStop = join(dir, "lock.release")
      const lockHolder = scope.trackChild(spawn("python3", ["-c", `import fcntl, os, time\nfd = os.open(${JSON.stringify(lockFile)}, os.O_CREAT | os.O_RDWR, 0o600)\nfcntl.flock(fd, fcntl.LOCK_EX)\nopen(${JSON.stringify(lockReady)}, 'w').close()\nwhile not os.path.exists(${JSON.stringify(lockStop)}): time.sleep(0.02)\nfcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)`], { stdio: "ignore" }))
      await waitForFile(lockReady)
      expect((await tlsFetch("/v1/rollback", { snapKeyId: "s-lock", directRestoreJson: {} })).status).toBe(409)
      expect(existsSync(join(runDir, "sbx-rollback-req"))).toBe(false)
      writeFileSync(lockStop, "1")
      await new Promise((res) => lockHolder.once("exit", res))
      expect((await tlsFetch("/v1/rollback", { snapKeyId: "s-lock", directRestoreJson: {} })).status).toBe(200)

      // 3. /v1/exec exits promptly when child spawns backgrounded process holding stdout/stderr open
      const tExec = Date.now()
      const exBg = await tlsFetch("/v1/exec", { cmd: ["sh", "-c", "sleep 5 &"], inSandbox: false })
      expect(exBg.status).toBe(200)
      const bgFrames = (await exBg.text()).trim().split("\n").map((l) => JSON.parse(l) as { t: string; code?: number })
      expect(bgFrames.at(-1)).toEqual({ t: "x", code: 0 })
      expect(Date.now() - tExec).toBeLessThan(2000)

      // 4. _find_chroot_bin resolves absolute path before user env overrides PATH
      const pyBin = await runPyModule(`import agent, os\nc = agent._find_chroot_bin()\nassert c == "chroot" or os.path.isabs(c)`)
      expect(pyBin.status, pyBin.stderr).toBe(0)
    },
  )

  test.skipIf(!hasPython)(
    "PR #117: agent.py --spawn-guest and /v1/exec enter sbx-ns/mnt via nsenter (with chroot fallback), and find_guest_targets matches ns/mnt inodes",
    async () => {
      const dir = scope.mkTmpDir("sbx-agent-ns-")
      const runDir = join(dir, "run")
      const binDir = join(dir, "bin")
      const rootDir = join(dir, "root")
      mkdirSync(join(runDir, "sbx-ns"), { recursive: true })
      mkdirSync(binDir, { recursive: true })
      mkdirSync(rootDir, { recursive: true })
      for (const tool of ["nsenter", "chroot"]) {
        writeFileSync(join(binDir, tool), `#!/bin/sh\nprintf '%s|' ${tool} "$@"\nprintf '%s' "\${CLAIM_VAR:-}"\n`)
        chmodSync(join(binDir, tool), 0o755)
      }
      const nsFile = join(runDir, "sbx-ns", "mnt")
      writeFileSync(nsFile, "")
      writeFileSync(join(runDir, "sbx-claim-env.json"), JSON.stringify({ CLAIM_VAR: "ok" }))
      writeFileSync(join(runDir, "sbx-claim-env.sh"), "export CLAIM_VAR=ok\n")
      const env = { ...(process.env as Record<string, string>), PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_RUN_DIR: runDir }

      // 1. --spawn-guest enters via nsenter when sbx-ns/mnt exists, falls back to chroot when sbx-root-chroot exists
      const spawnNs = await runCmd("python3", [AGENT_PY, "--spawn-guest", "", rootDir, join(runDir, "sbx-claim-env.json"), join(runDir, "sbx-claim-env.sh"), "--", "bash", "-c", "echo hi"], { env })
      expect(spawnNs.status, spawnNs.stderr).toBe(0)
      expect(spawnNs.stdout).toBe(`nsenter|--mount=${nsFile}|--|bash|-c|echo hi|ok`)

      writeFileSync(join(runDir, "sbx-root-chroot"), "")
      const spawnChroot = await runCmd("python3", [AGENT_PY, "--spawn-guest", "", rootDir, join(runDir, "sbx-claim-env.json"), join(runDir, "sbx-claim-env.sh"), "--", "bash", "-c", "echo hi"], { env })
      expect(spawnChroot.status, spawnChroot.stderr).toBe(0)
      expect(spawnChroot.stdout).toBe(`chroot|${rootDir}|bash|-c|echo hi|ok`)

      // 2. /v1/exec (inSandbox=true) uses nsenter when sbx-ns/mnt exists, falls back to chroot when sbx-root-chroot exists
      const agentDir = scope.mkTmpDir("sbx-agent-exec-ns-")
      const { runDir: exRun, rootDir: exRoot, base, token } = await startAgentFixture(scope, agentDir, { PATH: `${binDir}:${process.env.PATH ?? ""}` }, undefined, { noChroot: false })
      writeFileSync(join(exRun, "sbx-root-ready"), "")
      mkdirSync(join(exRun, "sbx-ns"), { recursive: true })
      const exNs = join(exRun, "sbx-ns", "mnt")
      writeFileSync(exNs, "")
      const execCall = async () => {
        const res = await fetch(`${base}/v1/exec`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ cmd: ["id"], inSandbox: true }),
        })
        expect(res.status).toBe(200)
        return (await res.text())
          .trim()
          .split("\n")
          .map((l) => JSON.parse(l) as { t: string; d?: string })
          .filter((f) => f.t === "o")
          .map((f) => Buffer.from(f.d ?? "", "base64").toString("utf8"))
          .join("")
      }
      expect(await execCall()).toBe(`nsenter|--mount=${exNs}|--|id|`)
      writeFileSync(join(exRun, "sbx-root-chroot"), "")
      expect(await execCall()).toBe(`chroot|${exRoot}|id|`)

      // 3. find_guest_targets matches reparented daemon processes sharing the sandbox's ns/mnt inode
      const fakeProc = join(dir, "proc")
      const podNs = join(dir, "pod-ns")
      mkdirSync(join(fakeProc, "self", "ns"), { recursive: true })
      mkdirSync(join(fakeProc, "300", "ns"), { recursive: true })
      mkdirSync(join(fakeProc, "400", "ns"), { recursive: true })
      writeFileSync(podNs, "pod")
      linkSync(podNs, join(fakeProc, "self", "ns", "mnt"))
      linkSync(nsFile, join(fakeProc, "300", "ns", "mnt"))
      linkSync(podNs, join(fakeProc, "400", "ns", "mnt"))
      writeFileSync(join(fakeProc, "300", "stat"), "300 (t3) S 1 300 300 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")
      writeFileSync(join(fakeProc, "400", "stat"), "400 (sbx-nfs) S 1 400 400 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1\n")
      const nsTargets = await runPyModule(
        `import agent, os, sys
assert agent.find_guest_targets(os.path.realpath(sys.argv[1]), {1}, child_pid=0, proc_dir=sys.argv[2], root_ns_path=sys.argv[3]) == {300}`,
        { args: [rootDir, fakeProc, nsFile] },
      )
      expect(nsTargets.status, nsTargets.stderr).toBe(0)
    },
  )
})
