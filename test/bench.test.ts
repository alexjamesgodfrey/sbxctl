import { describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { ActualCleanup, isNotFoundMessage, runSbx, startBenchServer, stopChild, warmupCluster, type ActualRunContext } from "../bench/actual/harness.ts"
import { burstSuite } from "../bench/actual/burst.ts"
import { integrationSuite } from "../bench/actual/integration.ts"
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

const startMockBenchServer = (
  onRun: (body: { profile?: string; argv?: string[] }, req: Request) => MockRunReply,
  onConnect?: (body: Record<string, unknown>, req: Request) => Response | Promise<Response>,
) =>
  Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const { pathname } = new URL(req.url)
      if (pathname === "/healthz") return new Response("ok\n")
      if (pathname === "/v1/run" && req.method === "POST") {
        const reply = onRun((await req.json()) as { profile?: string; argv?: string[] }, req)
        return reply instanceof Response ? reply : ndjsonResponse(reply)
      }
      if (pathname === "/v1/connect" && req.method === "POST" && onConnect) {
        return await onConnect((await req.json()) as Record<string, unknown>, req)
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
    const actJson = JSON.parse(actList.stdout) as { mode: string; suites: Array<{ name: string; default: boolean }> }
    expect(actJson.mode).toBe("actual")
    expect(actJson.suites.map((s) => [s.name, s.default])).toEqual([
      ["lifecycle", true],
      ["burst", true],
      ["snapshot-restore", true],
      ["integration", false],
    ])

    expect(runBench(["actual", "--nonexistent"]).status).toBe(2)
    expect(runBench(["loopback"]).status).toBe(2)
    expect(runBench(["actual"]).status).toBe(1)

    const dryRun = runBench(["actual", "--profile", "dummy", "--dry-run", "--json", "--concurrency", "2", "--iterations", "1", "--exec-count", "2"])
    expect(dryRun.status).toBe(0)
    const dryJson = JSON.parse(dryRun.stdout) as BenchmarkReport
    expect(dryJson.mode).toBe("actual")
    expect(dryJson.options.suites).toEqual(["lifecycle", "burst", "snapshot-restore"])
    expect(dryJson.cases.every((c) => c.passed)).toBe(true)

    const dryInteg = runBench(["actual", "--profile", "dummy", "--suite", "integration", "--dry-run", "--json"])
    expect(dryInteg.status).toBe(0)
    const dryIntegJson = JSON.parse(dryInteg.stdout) as BenchmarkReport
    expect(dryIntegJson.cases).toHaveLength(6)
    expect(dryIntegJson.cases.every((c) => c.passed)).toBe(true)
    expect(dryIntegJson.cases.find((c) => c.id === "actual.integration.preview-profile")?.metrics).toEqual({ skipped: true })

    const dryIntegPrev = runBench([
      "actual", "--profile", "dummy", "--preview-profile", "previews", "--suite", "integration", "--dry-run", "--json",
    ])
    expect(dryIntegPrev.status).toBe(0)
    const dryIntegPrevJson = JSON.parse(dryIntegPrev.stdout) as BenchmarkReport
    expect(dryIntegPrevJson.options.previewProfile).toBe("previews")
    expect(dryIntegPrevJson.cases.find((c) => c.id === "actual.integration.preview-profile")?.metrics).toEqual({ dryRun: true })

    const dryAll = runBench(["actual", "--profile", "dummy", "--suite", "all", "--dry-run", "--json"])
    expect(dryAll.status).toBe(0)
    expect((JSON.parse(dryAll.stdout) as BenchmarkReport).options.suites).toEqual(["lifecycle", "burst", "snapshot-restore", "integration"])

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

  test("compareReports gates integration cases on pass/fail without tripping perf thresholds on wall jitter", () => {
    const base = mkReport([
      { id: "actual.integration.doctor", suite: "integration", mode: "actual", description: "doc", wallMs: 200, passed: true },
      { id: "actual.integration.boot-and-dns", suite: "integration", mode: "actual", description: "boot", wallMs: 1000, passed: true },
      { id: "actual.cold-tti", suite: "lifecycle", mode: "actual", description: "tti", wallMs: 200, latency: summarizeLatencies([100], 1), passed: true },
    ])
    const cand = mkReport([
      { id: "actual.integration.doctor", suite: "integration", mode: "actual", description: "doc", wallMs: 400, passed: true },
      { id: "actual.integration.boot-and-dns", suite: "integration", mode: "actual", description: "boot", wallMs: 500, passed: false, error: "dns timeout" },
      { id: "actual.cold-tti", suite: "lifecycle", mode: "actual", description: "tti", wallMs: 200, latency: summarizeLatencies([150], 1), passed: true },
    ])
    const cmp = compareReports(base, cand, 15)
    expect(cmp.rows.find((r) => r.id === "actual.integration.doctor")?.status).toBe("same")
    expect(cmp.rows.find((r) => r.id === "actual.cold-tti")?.status).toBe("slower")
    expect(cmp.regressions.map((r) => r.id)).toEqual(["actual.integration.boot-and-dns", "actual.cold-tti"])
  })

  test("integrationSuite verifies Nitro + Modal happy paths, catches doctor/IMDS/sleep failures, and cleans up multi-profile", async () => {
    const markers = new Map<string, string>()
    const connectCalls: Array<{ profile?: string; sandbox?: string; port?: number }> = []
    const rmCalls: Array<{ profile?: string; name?: string }> = []
    const doctorCalls: string[] = []
    let activeNonce = ""

    const pingSrv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        if (req.headers.get("authorization") !== "Bearer modal-tok") return new Response("unauthorized", { status: 401 })
        return new Response(`ok:${activeNonce}`, { status: 200 })
      },
    })
    try {
      // 1. Nitro happy path with --preview-profile previews
      const nitroSrv = startMockBenchServer(
        (body) => {
          const argv = body.argv ?? []
          const profile = body.profile ?? ""
          if (argv[0] === "doctor") {
            doctorCalls.push(profile)
            return { stdout: JSON.stringify({ provider: "AWS Nitro", ready: true, findings: [{ level: "ok", label: "shared proxies" }] }) }
          }
          if (argv[0] === "up" || argv[0] === "sleep") return { stdout: "{}" }
          if (argv[0] === "rm") {
            rmCalls.push({ profile, name: argv[1] })
            return { stdout: "{}" }
          }
          if (argv[0] === "run") {
            const name = argv[1]!
            const idxDash = argv.indexOf("--")
            const sub = idxDash >= 0 ? argv.slice(idxDash + 1) : []
            if (sub[0] === "python3" && sub[1] === "-c") {
              const code = sub[2] ?? ""
              if (code.includes("getaddrinfo(\"example.com\"")) {
                return { stdout: JSON.stringify({ dnsMs: 35, httpsStatus: 200, httpsMs: 110, addrCount: 2 }) }
              }
              if (code.includes("imds_role_status")) {
                return { stdout: JSON.stringify({ imdsTokenStatus: 200, imdsRoleStatus: 404, nitroDaemonProbes: true, probedTargets: ["10.0.0.1:8082"], openTargets: [] }) }
              }
              if (code.includes("/tmp/sbx-it-http.port")) {
                activeNonce = sub[3] ?? ""
                return { stdout: JSON.stringify({ port: 18080 }) }
              }
            }
            if (sub[0] === "sh" && sub[1] === "-lc") {
              const cmd = sub[2] ?? ""
              const m = /^printf %s "([^"]+)" >/.exec(cmd)
              if (m) {
                markers.set(`${profile}/${name}`, m[1]!)
                return { stdout: "" }
              }
              if (cmd.startsWith("cat ")) return { stdout: markers.get(`${profile}/${name}`) ?? "" }
              return { stdout: "" }
            }
          }
          return { exit: 1, stderr: `unexpected: ${JSON.stringify(argv)}` }
        },
        (body) => {
          connectCalls.push({ profile: String(body.profile ?? ""), sandbox: String(body.sandbox ?? ""), port: Number(body.port) })
          if (Number(body.port) === 19222) return new Response("forbidden", { status: 403 })
          return Response.json({ carry: "/v1/carry/abc", token: "tok" })
        },
      )
      try {
        const it = makeTrackedCleanup({ profile: "p", previewProfile: "previews", serverUrl: `http://127.0.0.1:${nitroSrv.port}`, runId: "it1", keepOnFail: false })
        const res = await integrationSuite.run(it.ctx, it.cleanup)
        expect(res).toHaveLength(6)
        expect(res.every((c) => c.passed)).toBe(true)
        expect(doctorCalls).toEqual(["p", "previews", "previews"])
        expect(connectCalls.map((c) => [c.profile, c.port])).toEqual([["p", 19222], ["p", 18080], ["previews", 19222], ["previews", 18080]])
        expect(rmCalls).toEqual([{ profile: "p", name: "bench-it1-it-std" }, { profile: "previews", name: "bench-it1-it-prev" }])
        await it.cleanup.dispose(false)
      } finally {
        nitroSrv.stop(true)
      }

      // 2. Modal happy path (uses direct URL tunnel + bearer auth, skips Nitro 19222 / daemon probes)
      connectCalls.length = 0
      const modalSrv = startMockBenchServer(
        (body) => {
          const argv = body.argv ?? []
          if (argv[0] === "doctor") return { stdout: JSON.stringify({ provider: "Modal acme/sbx-ci-integration", ready: true, findings: [{ level: "ok", label: "modal" }] }) }
          if (argv[0] === "up" || argv[0] === "sleep" || argv[0] === "rm") return { stdout: "{}" }
          if (argv[0] === "run") {
            const idxDash = argv.indexOf("--")
            const sub = idxDash >= 0 ? argv.slice(idxDash + 1) : []
            if (sub[0] === "python3" && sub[1] === "-c") {
              const code = sub[2] ?? ""
              if (code.includes("getaddrinfo(\"example.com\"")) return { stdout: JSON.stringify({ dnsMs: 18, httpsStatus: 200, httpsMs: 90, addrCount: 2 }) }
              if (code.includes("imds_role_status")) {
                expect(sub[3]).toBe("modal")
                return { stdout: JSON.stringify({ imdsTokenStatus: null, imdsRoleStatus: null, nitroDaemonProbes: false, probedTargets: [], openTargets: [] }) }
              }
              if (code.includes("/tmp/sbx-it-http.port")) {
                activeNonce = sub[3] ?? ""
                return { stdout: JSON.stringify({ port: 18081 }) }
              }
            }
            if (sub[0] === "sh" && sub[1] === "-lc") {
              const cmd = sub[2] ?? ""
              const m = /^printf %s "([^"]+)" >/.exec(cmd)
              if (m) {
                markers.set("modal-ci", m[1]!)
                return { stdout: "" }
              }
              if (cmd.startsWith("cat ")) return { stdout: markers.get("modal-ci") ?? "" }
              return { stdout: "" }
            }
          }
          return { exit: 1, stderr: `unexpected: ${JSON.stringify(argv)}` }
        },
        (body) => {
          connectCalls.push({ profile: String(body.profile ?? ""), sandbox: String(body.sandbox ?? ""), port: Number(body.port) })
          return Response.json({ url: `http://127.0.0.1:${pingSrv.port}`, token: "modal-tok" })
        },
      )
      try {
        const mIt = makeTrackedCleanup({ profile: "modal-ci", serverUrl: `http://127.0.0.1:${modalSrv.port}`, runId: "m1", keepOnFail: false })
        const res = await integrationSuite.run(mIt.ctx, mIt.cleanup)
        expect(res.every((c) => c.passed)).toBe(true)
        expect(res.find((c) => c.id === "actual.integration.isolation")?.metrics?.nitroDaemonProbes).toBe(false)
        expect(connectCalls).toEqual([{ profile: "modal-ci", sandbox: "bench-m1-it-std", port: 18081 }])
        expect(res.find((c) => c.id === "actual.integration.preview-profile")?.metrics).toEqual({ skipped: true })
        await mIt.cleanup.dispose(false)
      } finally {
        modalSrv.stop(true)
      }

      // 3. Failure detection (doctor Pod Identity fix, IMDS 200 leak, sleep failure + multi-profile cleanup)
      rmCalls.length = 0
      let failDocCalls = 0
      const failSrv = startMockBenchServer(
        (body) => {
          const argv = body.argv ?? []
          if (argv[0] === "doctor") {
            failDocCalls++
            if (failDocCalls === 1) {
              return {
                exit: 1,
                stdout: JSON.stringify({
                  provider: "AWS Nitro",
                  ready: false,
                  findings: [{ level: "fix", label: "snapshot-proxy pod credentials (sbx-snapshot-proxy-abc)" }],
                }),
              }
            }
            return { stdout: JSON.stringify({ provider: "AWS Nitro", ready: true, findings: [{ level: "ok", label: "ok" }] }) }
          }
          if (argv[0] === "up") return { stdout: "{}" }
          if (argv[0] === "sleep") return { exit: 1, stderr: "snapshot commit failed" }
          if (argv[0] === "rm") {
            rmCalls.push({ profile: body.profile, name: argv[1] })
            return { stdout: "{}" }
          }
          if (argv[0] === "run") {
            const idxDash = argv.indexOf("--")
            const sub = idxDash >= 0 ? argv.slice(idxDash + 1) : []
            if (sub[0] === "python3" && sub[1] === "-c") {
              const code = sub[2] ?? ""
              if (code.includes("getaddrinfo(\"example.com\"")) return { stdout: JSON.stringify({ dnsMs: 25, httpsStatus: 200, httpsMs: 80, addrCount: 1 }) }
              if (code.includes("imds_role_status")) {
                return { stdout: JSON.stringify({ imdsTokenStatus: 200, imdsRoleStatus: 200, nitroDaemonProbes: true, probedTargets: [], openTargets: [] }) }
              }
              if (code.includes("/tmp/sbx-it-http.port")) return { stdout: JSON.stringify({ port: 18082 }) }
            }
            return { stdout: "" }
          }
          return { stdout: "{}" }
        },
        (body) => {
          if (Number(body.port) === 19222) return new Response("forbidden", { status: 403 })
          return Response.json({ carry: "/v1/carry/xyz", token: "tok" })
        },
      )
      try {
        const fIt = makeTrackedCleanup({ profile: "p", previewProfile: "previews", serverUrl: `http://127.0.0.1:${failSrv.port}`, runId: "f1", keepOnFail: false })
        const res = await integrationSuite.run(fIt.ctx, fIt.cleanup)
        expect(res.find((c) => c.id === "actual.integration.doctor")?.passed).toBe(false)
        expect(res.find((c) => c.id === "actual.integration.doctor")?.error).toContain("snapshot-proxy pod credentials")
        expect(res.find((c) => c.id === "actual.integration.isolation")?.passed).toBe(false)
        expect(res.find((c) => c.id === "actual.integration.isolation")?.error).toContain("IMDS IAM credentials")
        expect(res.find((c) => c.id === "actual.integration.sleep-wake")?.passed).toBe(false)
        expect(res.find((c) => c.id === "actual.integration.sleep-wake")?.error).toContain("snapshot commit failed")
        expect(res.find((c) => c.id === "actual.integration.preview-profile")?.passed).toBe(false)
        await fIt.cleanup.dispose(true)
        expect(rmCalls).toEqual([
          { profile: "p", name: "bench-f1-it-std" },
          { profile: "previews", name: "bench-f1-it-prev" },
        ])
      } finally {
        failSrv.stop(true)
      }
    } finally {
      pingSrv.stop(true)
    }
  })

  test("CI Modal ephemeral config.toml template passes `sbx config check`", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-modal-ci-cfg-"))
    try {
      const cfgDir = join(dir, "config")
      const stateDir = join(dir, "state")
      const modalToml = join(dir, ".modal.toml")
      spawnSync("mkdir", ["-p", cfgDir, stateDir])
      writeFileSync(modalToml, `[ci]\ntoken_id = "ak-test"\ntoken_secret = "as-test"\nactive = true\n`, { mode: 0o600 })
      writeFileSync(
        join(cfgDir, "config.toml"),
        `[profiles.modal-ci.modal]
profile = "ci"
app = "sbx-ci-integration"

[profiles.modal-ci.ssh]
enabled = true

[profiles.modal-ci.claude]
enabled = false

[profiles.modal-ci.codex]
enabled = false

[profiles.modal-ci.antigravity]
enabled = false

[profiles.modal-ci.t3]
enabled = false

[profiles.modal-ci.rex]
enabled = false

[profiles.modal-ci.editor]
lazyvim = false

[profiles.modal-ci.sleep]
enabled = false
`,
      )
      const res = spawnSync("bun", [join(REPO_ROOT, "src/cli.ts"), "config", "check", "--json"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "", HOME: dir, TMPDIR: dir, SBX_CONFIG_DIR: cfgDir, SBX_STATE_DIR: stateDir },
      })
      expect(res.status).toBe(0)
      expect(JSON.parse(res.stdout)).toMatchObject({ ok: true })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
