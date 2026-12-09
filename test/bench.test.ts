import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { compareReports, formatComparisonTable, formatReportTable, summarizeLatencies } from "../bench/lib/stats.ts"
import type { BenchmarkReport } from "../bench/lib/types.ts"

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
    expect(lbJson.suites.map((s) => s.name)).toEqual(["zero-eks", "storage-cache", "peak50", "cow-rollback"])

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
})
