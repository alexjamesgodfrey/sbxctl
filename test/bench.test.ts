import { describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { ActualCleanup, isNotFoundMessage, runSbx, startBenchServer, stopChild, warmupCluster, type ActualRunContext } from "../bench/actual/harness.ts"
import { burstSuite } from "../bench/actual/burst.ts"
import { lifecycleSuite } from "../bench/actual/lifecycle.ts"
import { snapshotRestoreSuite } from "../bench/actual/snapshot-restore.ts"
import { compareReports, formatComparisonTable, formatReportTable, summarizeLatencies } from "../bench/lib/stats.ts"
import type { BenchmarkReport } from "../bench/lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")
const RUN_TS = join(REPO_ROOT, "bench/run.ts")
const runBench = (args: ReadonlyArray<string>) => spawnSync("bun", [RUN_TS, ...args], { cwd: REPO_ROOT, encoding: "utf8" })

const mkReport = (cases: BenchmarkReport["cases"], git = { branch: "b", commit: "123", dirty: false }, wallMs = 100): BenchmarkReport => ({
  schemaVersion: 1,
  mode: "actual",
  timestamp: "2026-12-09T00:00:00Z",
  git,
  env: { platform: "linux", arch: "x64", cpus: 4, bunVersion: "1.3.0", pythonVersion: "3.12", hasZstd: true },
  options: {},
  wallMs,
  cases,
})

const mkCtx = (extra: Partial<ActualRunContext> = {}): ActualRunContext => ({
  profile: "p",
  sbxCmd: ["sbx"],
  concurrency: 2,
  iterations: 1,
  execCount: 1,
  warm: false,
  keepOnFail: false,
  dryRun: false,
  runId: "t1",
  log: () => {},
  ...extra,
})

const makeTrackedCleanup = (extra: Partial<ActualRunContext> = {}) => {
  const logs: string[] = []
  const ctx = mkCtx({ keepOnFail: true, log: (m) => void logs.push(m), ...extra })
  return { ctx, logs, cleanup: new ActualCleanup(ctx) }
}

type MockRunReply =
  | Response
  | { readonly exit?: number; readonly stdout?: string; readonly stderr?: string; readonly error?: string; readonly heartbeats?: number }

const ndjsonResponse = (reply: Exclude<MockRunReply, Response>): Response => {
  const enc = new TextEncoder()
  const lines: string[] = []
  for (let i = 0; i < (reply.heartbeats ?? 1); i++) lines.push("{}\n")
  if (reply.stdout) lines.push(`${JSON.stringify({ out: reply.stdout })}\n`)
  if (reply.stderr) lines.push(`${JSON.stringify({ err: reply.stderr })}\n`)
  if (reply.error !== undefined) lines.push(`${JSON.stringify({ error: reply.error })}\n`)
  if (reply.exit !== undefined || reply.error === undefined) lines.push(`${JSON.stringify({ exit: reply.exit ?? 0 })}\n`)
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const l of lines) controller.enqueue(enc.encode(l))
      controller.close()
    },
  })
  return new Response(body, { status: 200, headers: { "content-type": "application/x-ndjson" } })
}

const startMockBenchServer = (onRun: (body: { profile?: string; argv?: string[] }, req: Request) => MockRunReply) =>
  Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const { pathname } = new URL(req.url)
      if (pathname === "/healthz") return new Response("ok\n")
      if (pathname === "/v1/run" && req.method === "POST") {
        const reply = onRun((await req.json()) as { profile?: string; argv?: string[] }, req)
        return reply instanceof Response ? reply : ndjsonResponse(reply)
      }
      return new Response("not found", { status: 404 })
    },
  })

describe("bench harness", () => {
  test("summarizeLatencies computes min, mean, p50, p95, p99, max accurately", () => {
    const stats = summarizeLatencies([10, 50, 30, 20, 40], 6)
    expect(stats).toMatchObject({ count: 6, ok: 5, failed: 1, minMs: 10, meanMs: 30, p50Ms: 30, maxMs: 50 })
    expect(stats.p95Ms).toBeGreaterThanOrEqual(45)
    expect(stats.p99Ms).toBeLessThanOrEqual(50)
    expect(summarizeLatencies([], 3)).toMatchObject({ count: 3, ok: 0, failed: 3, p50Ms: 0 })
  })

  test("compareReports detects improvements, regressions, fixed, added failures, and 2ms max-p50 cutoff", () => {
    const c = (id: string, passed: boolean, wallMs: number, p50?: number, error?: string) => ({
      id, suite: "s1", mode: "actual" as const, description: id, wallMs, passed, ...(p50 !== undefined ? { latency: summarizeLatencies([p50], 1) } : {}), ...(error ? { error } : {}),
    })
    const base = mkReport([c("case.faster", true, 200, 100), c("case.regressed", true, 100, 20), c("fixed.case", false, 0, undefined, "old fail"), c("broken.case", true, 50), c("fast-to-slow.case", true, 100, 1.5)], { branch: "base", commit: "aaaa111", dirty: false }, 200)
    const cand = mkReport([c("case.faster", true, 140, 70), c("case.regressed", true, 100, 40), c("fixed.case", true, 120, 25), c("broken.case", false, 0, undefined, "new fail"), c("fast-to-slow.case", true, 105, 20), c("added-fail.case", false, 5, undefined, "boom"), c("added-pass.case", true, 5)], { branch: "cand", commit: "bbbb222", dirty: false }, 140)
    const cmp = compareReports(base, cand, 15)
    expect(cmp.rows.find((r) => r.id === "case.faster")?.status).toBe("faster")
    expect(cmp.rows.find((r) => r.id === "case.regressed")?.status).toBe("slower")
    expect(cmp.rows.find((r) => r.id === "fixed.case")?.status).toBe("fixed")
    expect(cmp.regressions.map((r) => r.id).sort()).toEqual(["added-fail.case", "broken.case", "case.regressed", "fast-to-slow.case"])
    expect(formatReportTable(base)).toContain("case.faster")
    const table = formatComparisonTable(base, cand, cmp.rows)
    expect(table).toContain("SLOWER")
    expect(table).toContain("FIXED")
    expect(table).toContain("FAIL")
  })

  test("CLI supports --help, --list --json, strict flags, unknown subcommands, and actual --dry-run", () => {
    const help = runBench(["--help"])
    expect(help.status).toBe(0)
    expect(help.stdout).toContain("actual")
    expect(help.stdout).toContain("compare")

    const actList = runBench(["actual", "--list", "--json"])
    expect(actList.status).toBe(0)
    const actJson = JSON.parse(actList.stdout) as { mode: string; suites: Array<{ name: string }> }
    expect(actJson.mode).toBe("actual")
    expect(actJson.suites.map((s) => s.name)).toEqual(["lifecycle", "burst", "snapshot-restore"])

    expect(runBench(["actual", "--nonexistent"]).status).toBe(2)
    expect(runBench(["loopback"]).status).toBe(2)
    expect(runBench(["actual"]).status).toBe(1)

    const dryRun = runBench(["actual", "--profile", "dummy", "--dry-run", "--json", "--concurrency", "2", "--iterations", "1", "--exec-count", "2"])
    expect(dryRun.status).toBe(0)
    const dryJson = JSON.parse(dryRun.stdout) as BenchmarkReport
    expect(dryJson.mode).toBe("actual")
    expect(dryJson.cases.every((c) => c.passed)).toBe(true)

    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-cmp-"))
    try {
      const [f1, f2] = [join(dir, "r1.json"), join(dir, "r2.json")]
      writeFileSync(f1, JSON.stringify(dryJson))
      writeFileSync(f2, JSON.stringify(dryJson))
      const cmpRes = runBench(["compare", f1, f2, "--fail-regression", "15", "--json"])
      expect(cmpRes.status).toBe(0)
      expect((JSON.parse(cmpRes.stdout) as { regressions: unknown[] }).regressions).toEqual([])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("stopChild signals detached process group & escalates cleanly even when child ignores SIGTERM", async () => {
    const child = spawn("bash", ["-c", "trap '' TERM; sleep 60"], { detached: true, stdio: ["ignore", "pipe", "pipe"] })
    child.stdout?.on("data", () => {})
    child.stderr?.on("data", () => {})
    await stopChild(child, 100)
    expect(child.exitCode !== null || child.signalCode !== null).toBe(true)
    await stopChild(child, 100)
  })

  test("ActualCleanup isolates per-sandbox rm, awaits re-entrant dispose, honors signals, and persists markers outside /tmp", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-act-"))
    try {
      const logFile = join(dir, "calls.log")
      const fakeSbx = join(dir, "sbx")
      writeFileSync(
        fakeSbx,
        `#!/usr/bin/env bash
set -u
echo "$*" >> ${JSON.stringify(logFile)}
[ "\${3:-}" = "rm" ] && [ "\${4:-}" = "sbx-missing" ] && { echo "sbx: no sandbox named sbx-missing" >&2; exit 1; }
[ "\${3:-}" = "rm" ] && [ "\${4:-}" = "sbx-err" ] && { echo "kubectl: command not found" >&2; exit 1; }
[ "\${3:-}" = "rm" ] && { sleep 0.03; echo "{}"; exit 0; }
[ "\${3:-}" = "up" ] && { sleep 30; exit 0; }
echo "{}"
`,
      )
      chmodSync(fakeSbx, 0o755)

      const c1 = makeTrackedCleanup({ sbxCmd: [fakeSbx] })
      for (const s of ["sbx-missing", "sbx-err", "sbx-ok"]) c1.cleanup.trackSandbox(s)
      c1.cleanup.trackReserveKey("rk-1")
      await c1.cleanup.dispose(true)
      expect(c1.logs.some((l) => l.includes("--keep-on-fail set"))).toBe(true)

      const c2 = makeTrackedCleanup({ sbxCmd: [fakeSbx] })
      for (const s of ["sbx-missing", "sbx-err", "sbx-ok"]) c2.cleanup.trackSandbox(s)
      c2.cleanup.trackReserveKey("rk-1")

      const slowUp = runSbx(c2.ctx, ["up", "sbx-in-flight"]).catch((e) => e)
      await Bun.sleep(30)
      expect(await Promise.all([c2.cleanup.dispose(true, { fromSignal: true }).then(() => "done"), c2.cleanup.dispose(true, { fromSignal: true }).then(() => "done")])).toEqual(["done", "done"])
      await slowUp
      await expect(runSbx(c2.ctx, ["up", "sbx-late"])).rejects.toThrow("cleanup in progress")

      const calls = readFileSync(logFile, "utf8")
      expect(calls).toContain("-p p rm sbx-ok --force --json")
      expect(calls).toContain("-p p rm sbx-missing --force --json")
      expect(calls).toContain("-p p reserve rm --key rk-1 --json")
      expect(c2.logs.some((l) => l.includes("remaining after cleanup: sbx-err"))).toBe(true)

      for (const [suite, needle] of [[lifecycleSuite, ".sbx-bench-marker"], [snapshotRestoreSuite, ".sbx-bench-state"]] as const) {
        const c = makeTrackedCleanup({ dryRun: true })
        expect((await suite.run(c.ctx, c.cleanup)).every((x) => x.passed)).toBe(true)
        expect(c.logs.some((l) => l.includes(needle) && !l.includes(`/tmp/${needle.slice(1)}`))).toBe(true)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("actual harness --serve / --server-url / --warmup CLI validation, /v1/run routing, warmupCluster, and cleanup ordering", async () => {
    expect(runBench(["actual", "--profile", "p", "--serve", "--server-url", "http://127.0.0.1:9999"]).status).toBe(2)
    expect(runBench(["actual", "--profile", "p", "--warmup", "--no-warmup"]).status).toBe(2)

    const dryServe = runBench(["actual", "--profile", "p", "--suite", "lifecycle", "--serve", "--dry-run", "--json"])
    expect(dryServe.status).toBe(0)
    expect((JSON.parse(dryServe.stdout) as BenchmarkReport).options).toMatchObject({ serve: true, warmup: true })

    const dryNoWarm = runBench(["actual", "--profile", "p", "--suite", "lifecycle", "--serve", "--no-warmup", "--dry-run", "--json"])
    expect(dryNoWarm.status).toBe(0)
    expect((JSON.parse(dryNoWarm.stdout) as BenchmarkReport).options.warmup).toBe(false)

    const events: string[] = []
    const seenBodies: Array<{ profile?: unknown; argv?: unknown }> = []
    const srv = startMockBenchServer((body) => {
      seenBodies.push(body)
      const argv = body.argv ?? []
      events.push(`call:${argv[0] ?? ""}`)
      if (argv[0] === "ls") {
        // Verify chunked NDJSON with multiple {} heartbeats + out + err frames
        const enc = new TextEncoder()
        const bodyStream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(enc.encode("{}\n{}\n{\"out\":\"{\\\"sandboxes\\\""))
            c.enqueue(enc.encode(":[]}\"}\n{}\n{\"err\":\"warn\"}\n{\"exit\":0}\n"))
            c.close()
          },
        })
        return new Response(bodyStream, { status: 200, headers: { "content-type": "application/x-ndjson" } })
      }
      if (argv[0] === "stream-err") return { error: "control stream failed", stderr: "detail" }
      return argv.includes("-p") ? new Response(JSON.stringify({ error: "unexpected -p flag" }), { status: 400 }) : { exit: 0, stdout: "{}", stderr: "", heartbeats: 2 }
    })

    const dir = mkdtempSync(join(tmpdir(), "sbx-bench-serve-"))
    try {
      const fakeServeBin = join(dir, "fake-sbx.ts")
      writeFileSync(
        fakeServeBin,
        `#!/usr/bin/env bun
const args = process.argv.slice(2); const i = args.indexOf("--port"); const port = i >= 0 ? Number(args[i + 1]) : 0
const s = Bun.serve({ hostname: "127.0.0.1", port, fetch: (r) => new URL(r.url).pathname === "/healthz" ? new Response("ok\\n") : Response.json({}) })
process.on("SIGTERM", () => { s.stop(true); process.exit(0) })
`,
      )
      chmodSync(fakeServeBin, 0o755)

      const baseCtx = mkCtx({ profile: "benchp", sbxCmd: ["bun", fakeServeBin], serve: true, warmup: true, runId: "srvtest" })
      const started = await startBenchServer(baseCtx, { timeoutMs: 10_000 })
      expect(started.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      await started.stop()

      const httpCtx = { ...baseCtx, serverUrl: `http://127.0.0.1:${srv.port}/` }
      const cleanup = new ActualCleanup(httpCtx)
      cleanup.trackServer(async () => { events.push("server-stop") })

      expect(await warmupCluster(httpCtx, cleanup)).toBeGreaterThanOrEqual(0)
      expect(seenBodies.map((b) => [b.profile, (b.argv as string[])[0]])).toEqual([["benchp", "up"], ["benchp", "run"], ["benchp", "rm"]])
      const lsRes = await runSbx(httpCtx, ["ls", "--json"])
      expect(lsRes.code).toBe(0)
      expect(lsRes.stdout).toBe('{"sandboxes":[]}')
      expect(lsRes.stderr).toBe("warn")
      const errRes = await runSbx(httpCtx, ["stream-err"])
      expect(errRes.code).toBe(1)
      expect(errRes.stderr).toContain("control stream failed")

      cleanup.trackSandbox("sbx-after")
      await cleanup.dispose(false)
      const [rmIdx, stopIdx] = [events.lastIndexOf("call:rm"), events.lastIndexOf("server-stop")]
      expect(rmIdx).toBeGreaterThan(-1)
      expect(stopIdx).toBeGreaterThan(rmIdx)
    } finally {
      srv.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("lifecycle and snapshot-restore support --warm pre-reservation and cleanup ignores consumed reservations", async () => {
    const seen: Array<{ argv: string[] }> = []
    const srv = startMockBenchServer((body) => {
      const argv = body.argv ?? []
      seen.push({ argv })
      if (argv[0] === "reserve" && argv[1] === "rm") return { exit: 1, stdout: "", stderr: 'sbx: profile benchp holds no reservation with key "bench-w1-lc" (it holds none)\n' }
      if (argv[0] === "run") {
        const cmdStr = argv.slice(argv.indexOf("--") + 1).join(" ")
        return { exit: 0, stdout: cmdStr.includes("echo ok") ? "ok\n" : cmdStr.includes("sbx-bench-marker") ? "bench-ok\n" : cmdStr.includes("sbx-bench-state") ? "initial-state\n" : "", stderr: "" }
      }
      return { exit: 0, stdout: argv[0] === "snapshot" ? JSON.stringify({ snapshotId: "nitro:s3:snap-w1" }) : "{}", stderr: "" }
    })

    try {
      const lc = makeTrackedCleanup({ profile: "benchp", serverUrl: `http://127.0.0.1:${srv.port}`, concurrency: 1, iterations: 2, warm: true, keepOnFail: false, runId: "w1" })
      const lcResults = await lifecycleSuite.run(lc.ctx, lc.cleanup)
      // Releases warm reservation before suite returns so subsequent suites don't inherit held slots.
      expect(seen.filter((c) => c.argv[0] === "reserve" && c.argv[1] === "rm")).toHaveLength(1)
      await lc.cleanup.dispose(false)
      expect(seen.filter((c) => c.argv[0] === "reserve" && c.argv[1] === "rm")).toHaveLength(1)
      expect(lcResults.every((r) => r.passed)).toBe(true)
      expect(lcResults.find((r) => r.id === "actual.cold-tti")?.metrics).toMatchObject({ warm: true })
      expect(lcResults.find((r) => r.id === "actual.sleep-and-wake")?.metrics).toMatchObject({ warm: true })
      expect(seen[0]!.argv).toEqual(["reserve", "--count", "3", "--warm", "--key", "bench-w1-lc", "--ttl", "30m", "--wait", "--json"])
      const lcUps = seen.filter((c) => c.argv[0] === "up")
      expect(lcUps).toHaveLength(3)
      for (const c of lcUps) expect(c.argv).toEqual(expect.arrayContaining(["--reserve-key", "bench-w1-lc"]))
      expect(lc.logs.some((l) => l.includes("warning:"))).toBe(false)

      seen.length = 0
      const sr = makeTrackedCleanup({ profile: "benchp", serverUrl: `http://127.0.0.1:${srv.port}`, concurrency: 1, iterations: 1, warm: true, keepOnFail: false, runId: "w2" })
      const srResults = await snapshotRestoreSuite.run(sr.ctx, sr.cleanup)
      expect(seen.filter((c) => c.argv[0] === "reserve" && c.argv[1] === "rm")).toHaveLength(1)
      await sr.cleanup.dispose(false)
      expect(seen.filter((c) => c.argv[0] === "reserve" && c.argv[1] === "rm")).toHaveLength(1)
      expect(srResults.every((r) => r.passed)).toBe(true)
      expect(srResults.find((r) => r.id === "actual.live-snapshot")?.metrics).toMatchObject({ warm: true, snapshotId: "nitro:s3:snap-w1" })
      expect(srResults.find((r) => r.id === "actual.fork-from-snapshot")?.metrics).toMatchObject({ warm: true })
      expect(seen[0]!.argv).toEqual(["reserve", "--count", "2", "--warm", "--key", "bench-w2-sr", "--ttl", "30m", "--wait", "--json"])
      const srUps = seen.filter((c) => c.argv[0] === "up")
      expect(srUps).toHaveLength(2)
      for (const c of srUps) expect(c.argv).toEqual(expect.arrayContaining(["--reserve-key", "bench-w2-sr"]))
      expect(sr.logs.some((l) => l.includes("warning:"))).toBe(false)
    } finally {
      srv.stop(true)
    }
  })

  test("PR #102 fixes: strict isNotFoundMessage, removed-passing regression + warnings, suite error capture, and SBX_TOKEN forwarding", async () => {
    expect(isNotFoundMessage("sbx: no sandbox named foo")).toBe(true)
    expect(isNotFoundMessage('sbx: profile p holds no reservation with key "k" (it holds none)')).toBe(true)
    expect(isNotFoundMessage("sbx: no room is held for profile p")).toBe(true)
    expect(isNotFoundMessage("kubectl: command not found")).toBe(false)
    expect(isNotFoundMessage("AWS profile dev not found")).toBe(false)
    expect(isNotFoundMessage("sbx: permission denied")).toBe(false)

    // compareReports flags removed passing cases as regressions and warns on mismatched profile/options
    const c = (id: string, passed: boolean, wallMs: number) => ({ id, suite: "s1", mode: "actual" as const, description: id, wallMs, passed })
    const b = { ...mkReport([c("keep.ok", true, 50), c("gone.pass", true, 40), c("gone.fail", false, 0)]), env: { ...mkReport([]).env, profile: "prof-a" }, options: { warm: false, concurrency: 4 } }
    const cand = { ...mkReport([c("keep.ok", true, 50)]), env: { ...mkReport([]).env, profile: "prof-b" }, options: { warm: true, concurrency: 8 } }
    const cmp = compareReports(b, cand, 15)
    expect(cmp.regressions.map((r) => r.id)).toEqual(["gone.pass"])
    expect(cmp.warnings.some((w) => w.includes("profile mismatch"))).toBe(true)
    expect(cmp.warnings.some((w) => w.includes("option warm mismatch"))).toBe(true)
    expect(cmp.warnings.some((w) => w.includes("option concurrency mismatch"))).toBe(true)

    // Suite run error handling & SBX_TOKEN header
    const seenAuth: Array<string | null> = []
    const prevTok = process.env.SBX_TOKEN
    process.env.SBX_TOKEN = "bench-secret-tok"
    let runCount = 0
    const srv = startMockBenchServer((body, req) => {
      seenAuth.push(req.headers.get("authorization"))
      const argv = body.argv ?? []
      if (argv[0] === "run") {
        runCount++
        if (runCount === 2) queueMicrotask(() => srv.stop(true))
        if (runCount >= 2) return Response.error()
        return { exit: 0, stdout: "", stderr: "" }
      }
      if (argv[0] === "reserve") return { exit: 1, stdout: "", stderr: "reserve capacity exceeded" }
      return { exit: 0, stdout: "{}", stderr: "" }
    })
    try {
      const lc = makeTrackedCleanup({ profile: "p", serverUrl: `http://127.0.0.1:${srv.port}`, iterations: 1, execCount: 1, keepOnFail: false, runId: "err1" })
      const lcRes = await lifecycleSuite.run(lc.ctx, lc.cleanup)
      expect(lcRes.find((r) => r.id === "actual.cold-tti")?.passed).toBe(true)
      expect(lcRes.find((r) => r.id === "actual.exec-sequential")?.passed).toBe(false)
      await lc.cleanup.dispose(true)
      expect(seenAuth.every((h) => h === "Bearer bench-secret-tok")).toBe(true)

      const bsSeen: string[][] = []
      const srv2 = startMockBenchServer((body) => {
        const argv = body.argv ?? []
        bsSeen.push(argv)
        if (argv[0] === "reserve" && argv[1] !== "rm") return { exit: 1, stdout: "", stderr: "reserve capacity exceeded" }
        return { exit: 0, stdout: "{}", stderr: "" }
      })
      try {
        // When keepOnFail=false, suite failure releases reserveKey immediately.
        const bs = makeTrackedCleanup({ profile: "p", serverUrl: `http://127.0.0.1:${srv2.port}`, concurrency: 2, warm: true, keepOnFail: false, runId: "err2" })
        const bsRes = await burstSuite.run(bs.ctx, bs.cleanup)
        expect(bsRes).toHaveLength(1)
        expect(bsRes[0]!.passed).toBe(false)
        expect(bsRes[0]!.error).toContain("reserve capacity exceeded")
        expect(bsSeen.some((a) => a[0] === "reserve" && a[1] === "rm")).toBe(true)
        await bs.cleanup.dispose(true)

        // When keepOnFail=true, suite failure preserves reserveKey for inspection.
        bsSeen.length = 0
        const bsKeep = makeTrackedCleanup({ profile: "p", serverUrl: `http://127.0.0.1:${srv2.port}`, concurrency: 2, warm: true, keepOnFail: true, runId: "err3" })
        const bsKeepRes = await burstSuite.run(bsKeep.ctx, bsKeep.cleanup)
        expect(bsKeepRes[0]!.passed).toBe(false)
        expect(bsSeen.some((a) => a[0] === "reserve" && a[1] === "rm")).toBe(false)
        await bsKeep.cleanup.dispose(true)
      } finally {
        srv2.stop(true)
      }
    } finally {
      if (prevTok === undefined) delete process.env.SBX_TOKEN
      else process.env.SBX_TOKEN = prevTok
      srv.stop(true)
    }
  })
})
