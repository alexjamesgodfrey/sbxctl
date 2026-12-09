import { describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { ActualCleanup, runSbx, startBenchServer, warmupCluster, type ActualRunContext } from "../bench/actual/harness.ts"
import { lifecycleSuite } from "../bench/actual/lifecycle.ts"
import { snapshotRestoreSuite } from "../bench/actual/snapshot-restore.ts"
import { BenchScope, makeRollbackShimBin, sampleProcessesRssMiB, stopChild } from "../bench/lib/proc.ts"
import { compareReports, formatComparisonTable, formatReportTable, summarizeLatencies } from "../bench/lib/stats.ts"
import type { BenchmarkReport } from "../bench/lib/types.ts"
import { startStreamingHashFakeS3, verifyUploadedS3Object } from "../bench/loopback/peak50.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const RUN_TS = join(REPO_ROOT, "bench/run.ts")

const runBench = (args: ReadonlyArray<string>) =>
  spawnSync("bun", [RUN_TS, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  })

describe("bench harness", () => {
  test("summarizeLatencies computes min, mean, p50, p95, p99, max accurately", () => {
    const stats = summarizeLatencies([10, 50, 30, 20, 40], 6)
    expect(stats.count).toBe(6)
    expect(stats.ok).toBe(5)
    expect(stats.failed).toBe(1)
    expect(stats.minMs).toBe(10)
    expect(stats.meanMs).toBe(30)
    expect(stats.p50Ms).toBe(30)
    expect(stats.maxMs).toBe(50)
    expect(stats.p95Ms).toBeGreaterThanOrEqual(45)
    expect(stats.p99Ms).toBeLessThanOrEqual(50)

    const empty = summarizeLatencies([], 3)
    expect(empty.count).toBe(3)
    expect(empty.ok).toBe(0)
    expect(empty.failed).toBe(3)
    expect(empty.p50Ms).toBe(0)
  })

  test("compareReports detects improvements and regressions cleanly", () => {
    const mkReport = (branch: string, commit: string, wallMs: number, p50Ms: number): BenchmarkReport => ({
      schemaVersion: 1,
      mode: "loopback",
      timestamp: "2026-12-09T00:00:00Z",
      git: { branch, commit, dirty: false },
      env: { platform: "linux", arch: "x64", cpus: 4, bunVersion: "1.3.0", pythonVersion: "3.12", hasZstd: true },
      options: {},
      wallMs,
      cases: [
        {
          id: "case.faster",
          suite: "s1",
          mode: "loopback",
          description: "faster case",
          wallMs,
          latency: summarizeLatencies([p50Ms], 1),
          passed: true,
        },
        {
          id: "case.regressed",
          suite: "s1",
          mode: "loopback",
          description: "regressed case",
          wallMs: 100,
          latency: summarizeLatencies([branch === "base" ? 20 : 40], 1),
          passed: true,
        },
      ],
    })

    const base = mkReport("base", "aaaa111", 200, 100)
    const cand = mkReport("cand", "bbbb222", 140, 70)
    const cmp = compareReports(base, cand, 15)
    expect(cmp.rows.find((r) => r.id === "case.faster")?.status).toBe("faster")
    expect(cmp.rows.find((r) => r.id === "case.regressed")?.status).toBe("slower")
    expect(cmp.regressions.map((r) => r.id)).toEqual(["case.regressed"])
    expect(formatReportTable(base)).toContain("case.faster")
    expect(formatComparisonTable(base, cand, cmp.rows)).toContain("SLOWER")
  })

  test("CLI supports --help, --list --json, strict flags, and actual --dry-run", () => {
    const help = runBench(["--help"])
    expect(help.status).toBe(0)
    expect(help.stdout).toContain("loopback")
    expect(help.stdout).toContain("actual")
    expect(help.stdout).toContain("compare")

    const lbList = runBench(["loopback", "--list", "--json"])
    expect(lbList.status).toBe(0)
    const lbJson = JSON.parse(lbList.stdout) as { mode: string; suites: Array<{ name: string }> }
    expect(lbJson.mode).toBe("loopback")
    expect(lbJson.suites.map((s) => s.name)).toEqual(["zero-eks", "storage-cache", "peak50", "cow-rollback", "lazy-loading"])

    const actList = runBench(["actual", "--list", "--json"])
    expect(actList.status).toBe(0)
    const actJson = JSON.parse(actList.stdout) as { mode: string; suites: Array<{ name: string }> }
    expect(actJson.mode).toBe("actual")
    expect(actJson.suites.map((s) => s.name)).toEqual(["lifecycle", "burst", "snapshot-restore"])

    const badFlag = runBench(["loopback", "--nonexistent"])
    expect(badFlag.status).toBe(2)

    const missingProfile = runBench(["actual"])
    expect(missingProfile.status).toBe(1)

    const dryRun = runBench(["actual", "--profile", "dummy", "--dry-run", "--json", "--concurrency", "2", "--iterations", "1", "--exec-count", "2"])
    expect(dryRun.status).toBe(0)
    const dryJson = JSON.parse(dryRun.stdout) as BenchmarkReport
    expect(dryJson.mode).toBe("actual")
    expect(dryJson.cases.every((c) => c.passed)).toBe(true)

    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-cmp-"))
    try {
      const f1 = join(dir, "r1.json")
      const f2 = join(dir, "r2.json")
      writeFileSync(f1, JSON.stringify(dryJson))
      writeFileSync(f2, JSON.stringify(dryJson))
      const cmpRes = runBench(["compare", f1, f2, "--fail-regression", "15", "--json"])
      expect(cmpRes.status).toBe(0)
      const cmpJson = JSON.parse(cmpRes.stdout) as { regressions: unknown[] }
      expect(cmpJson.regressions).toEqual([])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("PR #70 Thread #7: compareReports handles newly-fixed, added failures, and 2ms max-p50 cutoff", () => {
    const mk = (cases: BenchmarkReport["cases"]): BenchmarkReport => ({
      schemaVersion: 1,
      mode: "loopback",
      timestamp: "2026-12-09T00:00:00Z",
      git: { branch: "b", commit: "123", dirty: false },
      env: { platform: "linux", arch: "x64", cpus: 4, bunVersion: "1.3.0", pythonVersion: "3.12", hasZstd: true },
      options: {},
      wallMs: 100,
      cases,
    })

    const base = mk([
      { id: "fixed.case", suite: "s", mode: "loopback", description: "f", wallMs: 0, passed: false, error: "old fail" },
      { id: "broken.case", suite: "s", mode: "loopback", description: "b", wallMs: 50, passed: true },
      {
        id: "fast-to-slow.case",
        suite: "s",
        mode: "loopback",
        description: "p50 jump",
        wallMs: 100,
        latency: summarizeLatencies([1.5], 1),
        passed: true,
      },
    ])
    const cand = mk([
      {
        id: "fixed.case",
        suite: "s",
        mode: "loopback",
        description: "f",
        wallMs: 120,
        latency: summarizeLatencies([25], 1),
        passed: true,
      },
      { id: "broken.case", suite: "s", mode: "loopback", description: "b", wallMs: 0, passed: false, error: "new fail" },
      {
        id: "fast-to-slow.case",
        suite: "s",
        mode: "loopback",
        description: "p50 jump",
        wallMs: 105, // wallDelta only +5%, but p50 jumped 1.5ms -> 20ms (max >= 2ms)!
        latency: summarizeLatencies([20], 1),
        passed: true,
      },
      { id: "added-fail.case", suite: "s", mode: "loopback", description: "af", wallMs: 5, passed: false, error: "boom" },
      { id: "added-pass.case", suite: "s", mode: "loopback", description: "ap", wallMs: 5, passed: true },
    ])

    const cmp = compareReports(base, cand, 15)
    expect(cmp.rows.find((r) => r.id === "fixed.case")?.status).toBe("fixed")
    expect(cmp.regressions.map((r) => r.id).sort()).toEqual(["added-fail.case", "broken.case", "fast-to-slow.case"])
    const table = formatComparisonTable(base, cand, cmp.rows)
    expect(table).toContain("FIXED")
    expect(table).toContain("FAIL")
  })

  test("PR #70 Threads #5, #6, #11: BenchScope re-entrant dispose, stopChild pgid/signalCode, truncate shim, and batched RSS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-proc-"))
    const scope = new BenchScope()
    try {
      // 1. Concurrent dispose() awaits shared promise
      let slowDone = false
      scope.onCleanup(async () => {
        await Bun.sleep(40)
        slowDone = true
      })

      // 2. stopChild signals detached process group & resolves quickly even when process ignores SIGTERM
      const killerChild = spawn("bash", ["-c", "trap '' TERM; sleep 60"], {
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      })
      scope.trackChild(killerChild)

      const d1 = scope.dispose()
      const d2 = scope.dispose()
      await Promise.all([d1, d2])
      expect(slowDone).toBe(true)
      expect(killerChild.exitCode !== null || killerChild.signalCode !== null).toBe(true)

      // 3. stopChild on already-exited child returns immediately
      await stopChild(killerChild, 100)

      // 4. makeRollbackShimBin provides executable `truncate` shim
      const shimDir = makeRollbackShimBin(dir, { withBtrfs: true })
      const imgFile = join(dir, "sub", "disk.img")
      const trRes = spawnSync(join(shimDir, "truncate"), ["-s", "5G", imgFile], { encoding: "utf8" })
      expect(trRes.status).toBe(0)
      expect(existsSync(imgFile)).toBe(true)

      // 5. sampleProcessesRssMiB returns current process RSS
      const rssMap = await sampleProcessesRssMiB([process.pid])
      expect(rssMap.get(process.pid)?.currentMiB).toBeGreaterThan(0)
    } finally {
      await scope.dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("PR #70 Threads #1, #2, #3, #4, #12: ActualCleanup isolates per-sandbox rm, awaits re-entrant dispose, honors signals, and persists markers outside /tmp", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-act-"))
    try {
      // Mock `sbx` CLI executable recording all calls and simulating one failing `rm` and one slow child
      const logFile = join(dir, "calls.log")
      const fakeSbx = join(dir, "sbx")
      writeFileSync(
        fakeSbx,
        `#!/usr/bin/env bash
set -u
echo "$*" >> ${JSON.stringify(logFile)}
if [ "\${3:-}" = "rm" ] && [ "\${4:-}" = "sbx-missing" ]; then
  echo "sbx: sandbox not found" >&2
  exit 1
fi
if [ "\${3:-}" = "rm" ] && [ "\${4:-}" = "sbx-err" ]; then
  echo "sbx: permission denied" >&2
  exit 1
fi
if [ "\${3:-}" = "rm" ]; then
  sleep 0.03
  echo "{}"
  exit 0
fi
if [ "\${3:-}" = "up" ]; then
  sleep 30
  exit 0
fi
echo "{}"
`,
      )
      chmodSync(fakeSbx, 0o755)

      const logs: string[] = []
      const ctx: ActualRunContext = {
        profile: "p",
        sbxCmd: [fakeSbx],
        concurrency: 2,
        iterations: 1,
        execCount: 1,
        warm: false,
        keepOnFail: true,
        dryRun: false,
        runId: "t1",
        log: (m) => logs.push(m),
      }
      const cleanup = new ActualCleanup(ctx)
      cleanup.trackSandbox("sbx-missing")
      cleanup.trackSandbox("sbx-err")
      cleanup.trackSandbox("sbx-ok")
      cleanup.trackReserveKey("rk-1")

      // Non-signal failure with keepOnFail=true preserves sandboxes
      await cleanup.dispose(true)
      expect(logs.some((l) => l.includes("--keep-on-fail set"))).toBe(true)

      // Fresh cleanup with signal trigger overrides keepOnFail, cancels active `up`, removes individual sandboxes despite sbx-missing/sbx-err
      const logs2: string[] = []
      const ctx2: ActualRunContext = { ...ctx, log: (m) => logs2.push(m) }
      const cleanup2 = new ActualCleanup(ctx2)
      cleanup2.trackSandbox("sbx-missing")
      cleanup2.trackSandbox("sbx-err")
      cleanup2.trackSandbox("sbx-ok")
      cleanup2.trackReserveKey("rk-1")

      const slowUp = runSbx(ctx2, ["up", "sbx-in-flight"]).catch((e) => e)
      await Bun.sleep(30)
      const [sigRes1, sigRes2] = await Promise.all([
        cleanup2.dispose(true, { fromSignal: true }).then(() => "done"),
        cleanup2.dispose(true, { fromSignal: true }).then(() => "done"),
      ])
      expect(sigRes1).toBe("done")
      expect(sigRes2).toBe("done")
      await slowUp
      // Rejects new non-cleanup spawns once disposing
      await expect(runSbx(ctx2, ["up", "sbx-late"])).rejects.toThrow("cleanup in progress")

      const calls = readFileSync(logFile, "utf8")
      expect(calls).toContain("-p p rm sbx-ok --force --json")
      expect(calls).toContain("-p p rm sbx-missing --force --json")
      expect(calls).toContain("-p p reserve rm --key rk-1 --json")
      expect(logs2.some((l) => l.includes("remaining after cleanup: sbx-err"))).toBe(true)

      // Threads #1, #2 & #12: persistent markers use $HOME (not /tmp), and lifecycle skips rm on failure with keepOnFail=true
      const lcCalls: string[] = []
      const lcCtx: ActualRunContext = {
        ...ctx,
        dryRun: true,
        sbxCmd: ["sbx"],
        log: (m) => lcCalls.push(m),
      }
      const lcCleanup = new ActualCleanup(lcCtx)
      const lcOut = await lifecycleSuite.run(lcCtx, lcCleanup)
      expect(lcOut.every((c) => c.passed)).toBe(true)
      expect(lcCalls.some((l) => l.includes(".sbx-bench-marker") && !l.includes("/tmp/sbx-bench-marker"))).toBe(true)

      const srCalls: string[] = []
      const srCtx: ActualRunContext = { ...lcCtx, log: (m) => srCalls.push(m) }
      const srOut = await snapshotRestoreSuite.run(srCtx, new ActualCleanup(srCtx))
      expect(srOut.every((c) => c.passed)).toBe(true)
      expect(srCalls.some((l) => l.includes(".sbx-bench-state") && !l.includes("/tmp/sbx-bench-state"))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("PR #70 Thread #13: streaming fake S3 records ordered multipart SHA-256 parts and verifies against slices", async () => {
    const scope = new BenchScope()
    try {
      const s3 = await startStreamingHashFakeS3(scope, "test-bucket")
      const payload = randomBytes(3 * 1024 * 1024 + 77)
      const fullSha = createHash("sha256").update(payload).digest("hex")
      const split = 2 * 1024 * 1024

      const init = await fetch(`${s3.endpoint}/test-bucket/blobs/mp-1.zst?uploads=`, { method: "POST" })
      expect(init.status).toBe(200)
      const xml = await init.text()
      const uploadId = /<UploadId>([^<]+)<\/UploadId>/.exec(xml)![1]!

      const p1 = payload.subarray(0, split)
      const p2 = payload.subarray(split)
      // Upload parts out of order (part 2 then part 1) to verify ordering by partNumber!
      const r2 = await fetch(`${s3.endpoint}/test-bucket/blobs/mp-1.zst?uploadId=${uploadId}&partNumber=2`, {
        method: "PUT",
        body: new Uint8Array(p2),
      })
      const r1 = await fetch(`${s3.endpoint}/test-bucket/blobs/mp-1.zst?uploadId=${uploadId}&partNumber=1`, {
        method: "PUT",
        body: new Uint8Array(p1),
      })
      expect(r1.status).toBe(200)
      expect(r2.status).toBe(200)
      const fin = await fetch(`${s3.endpoint}/test-bucket/blobs/mp-1.zst?uploadId=${uploadId}`, { method: "POST" })
      expect(fin.status).toBe(200)

      const obj = s3.objects.get("blobs/mp-1.zst")
      expect(verifyUploadedS3Object(obj, payload, fullSha)).toBe(true)
      const corrupted = Buffer.from(payload)
      corrupted[0]! ^= 0xff
      expect(verifyUploadedS3Object(obj, corrupted, fullSha)).toBe(false)
    } finally {
      await scope.dispose()
    }
  })

  test("actual harness --serve / --server-url / --warmup CLI validation, /v1/call routing, warmupCluster, and cleanup ordering", async () => {
    const conflictSrv = runBench(["actual", "--profile", "p", "--serve", "--server-url", "http://127.0.0.1:9999"])
    expect(conflictSrv.status).toBe(2)

    const conflictWarm = runBench(["actual", "--profile", "p", "--warmup", "--no-warmup"])
    expect(conflictWarm.status).toBe(2)

    const dryServe = runBench(["actual", "--profile", "p", "--suite", "lifecycle", "--serve", "--dry-run", "--json"])
    expect(dryServe.status).toBe(0)
    const dryReport = JSON.parse(dryServe.stdout) as BenchmarkReport
    expect(dryReport.options.serve).toBe(true)
    expect(dryReport.options.warmup).toBe(true)

    const dryNoWarm = runBench(["actual", "--profile", "p", "--suite", "lifecycle", "--serve", "--no-warmup", "--dry-run", "--json"])
    expect(dryNoWarm.status).toBe(0)
    expect((JSON.parse(dryNoWarm.stdout) as BenchmarkReport).options.warmup).toBe(false)

    // Mock /v1/call server + verify warmupCluster, -p stripping, and dispose cleaning up sandboxes before stopping server
    const events: string[] = []
    const seenBodies: Array<{ profile?: unknown; argv?: unknown }> = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === "/healthz") return new Response("ok\n")
        if (url.pathname === "/v1/call" && req.method === "POST") {
          const body = (await req.json()) as { profile?: unknown; argv?: string[] }
          seenBodies.push(body)
          const argv = body.argv ?? []
          events.push(`call:${argv[0] ?? ""}`)
          if (argv.includes("-p")) {
            return new Response(JSON.stringify({ error: "unexpected -p flag" }), { status: 400 })
          }
          return new Response(JSON.stringify({ exit: 0, stdout: "{}", stderr: "", document: {} }))
        }
        return new Response("not found", { status: 404 })
      },
    })

    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-serve-"))
    try {
      const fakeServeBin = join(dir, "fake-sbx.ts")
      writeFileSync(
        fakeServeBin,
        `#!/usr/bin/env bun
const args = process.argv.slice(2)
const portIdx = args.indexOf("--port")
const port = portIdx >= 0 ? Number(args[portIdx + 1]) : 0
const s = Bun.serve({
  hostname: "127.0.0.1",
  port,
  fetch(req) {
    if (new URL(req.url).pathname === "/healthz") return new Response("ok\\n")
    return new Response("{}", { headers: { "content-type": "application/json" } })
  },
})
process.on("SIGTERM", () => { s.stop(true); process.exit(0) })
`,
      )
      chmodSync(fakeServeBin, 0o755)

      const baseCtx: ActualRunContext = {
        profile: "benchp",
        sbxCmd: ["bun", fakeServeBin],
        serve: true,
        warmup: true,
        concurrency: 2,
        iterations: 1,
        execCount: 1,
        warm: false,
        keepOnFail: false,
        dryRun: false,
        runId: "srvtest",
        log: () => {},
      }
      const started = await startBenchServer(baseCtx, { timeoutMs: 10_000 })
      expect(started.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      await started.stop()

      const httpCtx: ActualRunContext = {
        ...baseCtx,
        serverUrl: `http://127.0.0.1:${srv.port}/`,
      }
      const cleanup = new ActualCleanup(httpCtx)
      cleanup.trackServer(async () => {
        events.push("server-stop")
      })

      const warmMs = await warmupCluster(httpCtx, cleanup)
      expect(warmMs).toBeGreaterThanOrEqual(0)
      expect(seenBodies.map((b) => [b.profile, (b.argv as string[])[0]])).toEqual([
        ["benchp", "up"],
        ["benchp", "run"],
        ["benchp", "rm"],
      ])

      const direct = await runSbx(httpCtx, ["ls", "--json"])
      expect(direct.code).toBe(0)

      cleanup.trackSandbox("sbx-after")
      await cleanup.dispose(false)
      // Verify rm happens BEFORE server-stop!
      const rmIdx = events.lastIndexOf("call:rm")
      const stopIdx = events.lastIndexOf("server-stop")
      expect(rmIdx).toBeGreaterThan(-1)
      expect(stopIdx).toBeGreaterThan(rmIdx)
    } finally {
      srv.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("lifecycle and snapshot-restore support --warm pre-reservation and cleanup ignores consumed reservations", async () => {
    const seen: Array<{ argv: string[] }> = []
    const logs: string[] = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === "/healthz") return new Response("ok\n")
        if (url.pathname === "/v1/call") {
          const body = (await req.json()) as { argv: string[] }
          seen.push({ argv: body.argv })
          const [cmd, sub] = body.argv
          if (cmd === "reserve" && sub === "rm") {
            return Response.json({
              code: 1,
              stdout: "",
              stderr: 'sbx: profile benchp holds no reservation with key "bench-w1-lc" (it holds none)\n',
            })
          }
          if (cmd === "run") {
            const cmdStr = body.argv.slice(body.argv.indexOf("--") + 1).join(" ")
            if (cmdStr.includes("echo ok")) return Response.json({ code: 0, stdout: "ok\n", stderr: "" })
            if (cmdStr.includes("sbx-bench-marker")) return Response.json({ code: 0, stdout: "bench-ok\n", stderr: "" })
            if (cmdStr.includes("sbx-bench-state")) return Response.json({ code: 0, stdout: "initial-state\n", stderr: "" })
            return Response.json({ code: 0, stdout: "", stderr: "" })
          }
          if (cmd === "snapshot") {
            return Response.json({ code: 0, stdout: JSON.stringify({ snapshotId: "nitro:s3:snap-w1" }), stderr: "" })
          }
          return Response.json({ code: 0, stdout: "{}", stderr: "" })
        }
        return new Response("not found", { status: 404 })
      },
    })

    try {
      const lcCtx: ActualRunContext = {
        profile: "benchp",
        sbxCmd: ["sbx"],
        serverUrl: `http://127.0.0.1:${srv.port}`,
        concurrency: 1,
        iterations: 2,
        execCount: 1,
        warm: true,
        keepOnFail: false,
        dryRun: false,
        runId: "w1",
        log: (msg) => {
          logs.push(msg)
        },
      }
      const lcCleanup = new ActualCleanup(lcCtx)
      const lcResults = await lifecycleSuite.run(lcCtx, lcCleanup)
      await lcCleanup.dispose(false)

      expect(lcResults.every((r) => r.passed)).toBe(true)
      expect(lcResults.find((r) => r.id === "actual.cold-tti")?.metrics).toMatchObject({ warm: true })
      expect(lcResults.find((r) => r.id === "actual.sleep-and-wake")?.metrics).toMatchObject({ warm: true })
      expect(seen[0]!.argv).toEqual([
        "reserve",
        "--count",
        "3",
        "--warm",
        "--key",
        "bench-w1-lc",
        "--ttl",
        "30m",
        "--wait",
        "--json",
      ])
      const upCalls = seen.filter((c) => c.argv[0] === "up")
      expect(upCalls).toHaveLength(3)
      for (const c of upCalls) {
        expect(c.argv).toContain("--reserve-key")
        expect(c.argv).toContain("bench-w1-lc")
      }
      expect(logs.some((l) => l.includes("warning:"))).toBe(false)

      seen.length = 0
      logs.length = 0
      const srCtx: ActualRunContext = { ...lcCtx, iterations: 1, runId: "w2" }
      const srCleanup = new ActualCleanup(srCtx)
      const srResults = await snapshotRestoreSuite.run(srCtx, srCleanup)
      await srCleanup.dispose(false)

      expect(srResults.every((r) => r.passed)).toBe(true)
      expect(srResults.find((r) => r.id === "actual.live-snapshot")?.metrics).toMatchObject({
        warm: true,
        snapshotId: "nitro:s3:snap-w1",
      })
      expect(srResults.find((r) => r.id === "actual.fork-from-snapshot")?.metrics).toMatchObject({ warm: true })
      expect(seen[0]!.argv).toEqual([
        "reserve",
        "--count",
        "2",
        "--warm",
        "--key",
        "bench-w2-sr",
        "--ttl",
        "30m",
        "--wait",
        "--json",
      ])
      const srUpCalls = seen.filter((c) => c.argv[0] === "up")
      expect(srUpCalls).toHaveLength(2)
      for (const c of srUpCalls) {
        expect(c.argv).toContain("--reserve-key")
        expect(c.argv).toContain("bench-w2-sr")
      }
      expect(logs.some((l) => l.includes("warning:"))).toBe(false)
    } finally {
      srv.stop(true)
    }
  })
})
