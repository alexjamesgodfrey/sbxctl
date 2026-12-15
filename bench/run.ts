#!/usr/bin/env bun
import { spawnSync } from "node:child_process"
import { readFileSync, writeFileSync } from "node:fs"
import { cpus } from "node:os"
import { resolve } from "node:path"
import { parseArgs } from "node:util"
import { ActualCleanup, preflightProfile, startBenchServer, warmupCluster, type ActualRunContext } from "./actual/harness.ts"
import { ACTUAL_SUITES } from "./actual/index.ts"
import { compareReports, formatComparisonTable, formatReportTable } from "./lib/stats.ts"
import type { BenchmarkCaseResult, BenchmarkReport } from "./lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "..")

const HELP = `usage: bun bench/run.ts <actual|compare> [OPTIONS]

Subcommands:
  actual     Run live benchmarks or integration checks via \`sbx\` against a configured profile
             --profile PROFILE [--preview-profile PROFILE] [--suite NAMES|all]
             [--sbx CMD] [--repo URL] [--provider P] [--concurrency N]
             [--iterations N] [--exec-count N] [--warm] [--serve]
             [--server-url URL] [--warmup | --no-warmup] [--keep-on-fail]
             [--dry-run] [--json] [--out FILE] [--list]

  compare    Compare two saved JSON benchmark reports
             <baseline.json> <candidate.json> [--json] [--fail-regression PCT]
`

const say = (msg: string) => {
  process.stderr.write(`${msg}\n`)
}

const getGitInfo = (repoRoot: string): BenchmarkReport["git"] => {
  const rev = spawnSync("git", ["-C", repoRoot, "rev-parse", "--short", "HEAD"], { encoding: "utf8" })
  const branch = spawnSync("git", ["-C", repoRoot, "rev-parse", "--abbrev-ref", "HEAD"], { encoding: "utf8" })
  const dirty = spawnSync("git", ["-C", repoRoot, "status", "--porcelain"], { encoding: "utf8" })
  return {
    commit: rev.status === 0 ? rev.stdout.trim() : "unknown",
    branch: branch.status === 0 ? branch.stdout.trim() : "unknown",
    dirty: dirty.status === 0 ? dirty.stdout.trim().length > 0 : false,
  }
}

const getEnvInfo = (extra: { readonly profile?: string; readonly provider?: string } = {}): BenchmarkReport["env"] => {
  const py = spawnSync("python3", ["--version"], { encoding: "utf8" })
  const pyVer = py.status === 0 ? `${py.stdout}${py.stderr}`.trim().replace(/^Python\s+/i, "") : null
  const hasZstd = spawnSync("zstd", ["--version"], { stdio: "ignore" }).status === 0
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

const parsePositiveInt = (raw: string | undefined, flag: string, fallback: number): number => {
  if (raw === undefined) return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} must be a positive integer, got ${JSON.stringify(raw)}`)
  return n
}

const splitSuites = <T extends { readonly name: string; readonly default?: boolean }>(
  raw: string | undefined,
  available: ReadonlyArray<T>,
): T[] => {
  if (!raw) return available.filter((s) => s.default !== false)
  if (raw.trim() === "all") return [...available]
  const names = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
  const valid = new Set(available.map((s) => s.name))
  for (const n of names) {
    if (!valid.has(n)) {
      throw new Error(`unknown suite ${JSON.stringify(n)}; available: ${[...valid].join(", ")}`)
    }
  }
  return available.filter((s) => names.includes(s.name))
}

const splitCmd = (raw: string | undefined): string[] => {
  if (!raw) return ["bun", resolve(REPO_ROOT, "src/cli.ts")]
  const parts = raw.trim().split(/\s+/).filter(Boolean)
  if (!parts.length) throw new Error("--sbx command must not be empty")
  return parts
}

const writeReportIfRequested = (outPath: string | undefined, report: unknown) => {
  if (!outPath) return
  writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8")
  say(`wrote report to ${outPath}`)
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2)
  const sub = argv[0]
  if (!sub || sub === "--help" || sub === "-h") {
    console.log(HELP)
    return 0
  }

  const rest = argv.slice(1)
  if (rest.includes("--help") || rest.includes("-h")) {
    console.log(HELP)
    return 0
  }

  if (sub === "actual") {
    let parsed: ReturnType<typeof parseArgs>
    try {
      parsed = parseArgs({
        args: rest,
        options: {
          profile: { type: "string" },
          "preview-profile": { type: "string" },
          suite: { type: "string" },
          sbx: { type: "string" },
          repo: { type: "string" },
          provider: { type: "string" },
          concurrency: { type: "string" },
          iterations: { type: "string" },
          "exec-count": { type: "string" },
          warm: { type: "boolean" },
          serve: { type: "boolean" },
          "server-url": { type: "string" },
          warmup: { type: "boolean" },
          "no-warmup": { type: "boolean" },
          "keep-on-fail": { type: "boolean" },
          "dry-run": { type: "boolean" },
          json: { type: "boolean" },
          out: { type: "string" },
          list: { type: "boolean" },
        },
        allowPositionals: true,
        strict: true,
      })
    } catch (err) {
      say(`bench: ${err instanceof Error ? err.message : String(err)}`)
      say(HELP)
      return 2
    }
    if (parsed.positionals.length > 0) {
      say(`bench: unexpected positional argument(s): ${parsed.positionals.join(" ")}`)
      return 2
    }

    const v = parsed.values as Record<string, string | boolean | undefined>
    if (v.list === true) {
      const list = ACTUAL_SUITES.map((s) => ({
        name: s.name,
        description: s.description,
        cases: s.cases,
        default: s.default !== false,
      }))
      if (v.json === true) console.log(JSON.stringify({ mode: "actual", suites: list }, null, 2))
      else {
        for (const s of list) {
          const suffix = s.default ? "" : " (opt-in)"
          console.log(`${s.name.padEnd(18)} ${s.description}${suffix}\n  cases: ${s.cases.join(", ")}`)
        }
      }
      return 0
    }

    const profile = v.profile as string | undefined
    if (!profile) {
      say("bench: `actual` requires --profile PROFILE (or run `--list`)")
      return 1
    }

    const serve = v.serve === true
    const serverUrl = typeof v["server-url"] === "string" && v["server-url"].trim() ? v["server-url"].trim() : undefined
    if (serve && serverUrl) {
      say("bench: pass either --serve or --server-url, not both")
      return 2
    }
    if (v.warmup === true && v["no-warmup"] === true) {
      say("bench: pass either --warmup or --no-warmup, not both")
      return 2
    }
    const warmup = v["no-warmup"] === true ? false : v.warmup === true || serve || Boolean(serverUrl)

    const previewProfile =
      typeof v["preview-profile"] === "string" && v["preview-profile"].trim() ? v["preview-profile"].trim() : undefined
    const selected = splitSuites(v.suite as string | undefined, ACTUAL_SUITES)
    const runId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
    const baseCtx: ActualRunContext = {
      profile,
      ...(previewProfile ? { previewProfile } : {}),
      sbxCmd: splitCmd(v.sbx as string | undefined),
      serve,
      ...(serverUrl ? { serverUrl } : {}),
      warmup,
      ...(v.repo ? { repo: v.repo as string } : {}),
      ...(v.provider ? { provider: v.provider as string } : {}),
      concurrency: parsePositiveInt(v.concurrency as string | undefined, "--concurrency", 10),
      iterations: parsePositiveInt(v.iterations as string | undefined, "--iterations", 3),
      execCount: parsePositiveInt(v["exec-count"] as string | undefined, "--exec-count", 10),
      warm: v.warm === true,
      keepOnFail: v["keep-on-fail"] === true,
      dryRun: v["dry-run"] === true,
      runId,
      log: say,
    }

    const ctx: ActualRunContext & { serverUrl?: string } = { ...baseCtx }
    const cleanup = new ActualCleanup(ctx)
    let warmupMs: number | undefined
    const cases: BenchmarkCaseResult[] = []
    let hadFailure = false
    let pre: { readonly provider?: string } = {}
    let t0 = performance.now()
    let wallMs = 0
    try {
      if (serve) {
        const started = await startBenchServer(ctx, { cleanup })
        ctx.serverUrl = started.url
      }
      pre = await preflightProfile(ctx)
      if (ctx.warmup) {
        warmupMs = await warmupCluster(ctx, cleanup)
      }
      t0 = performance.now()
      for (const suite of selected) {
        say(`==> suite ${suite.name}: ${suite.description}`)
        const suiteT0 = performance.now()
        try {
          const out = await suite.run(ctx, cleanup)
          cases.push(...out)
          if (out.some((c) => !c.passed)) hadFailure = true
        } catch (err) {
          hadFailure = true
          cases.push({
            id: `actual.${suite.name}`,
            suite: suite.name,
            mode: "actual",
            description: suite.description,
            wallMs: Math.round((performance.now() - suiteT0) * 100) / 100,
            passed: false,
            error: err instanceof Error ? err.message : String(err),
          })
        }
      }
      wallMs = Math.round((performance.now() - t0) * 100) / 100
    } catch (err) {
      hadFailure = true
      await cleanup.dispose(hadFailure)
      throw err
    }
    await cleanup.dispose(hadFailure)

    const report: BenchmarkReport = {
      schemaVersion: 1,
      mode: "actual",
      timestamp: new Date().toISOString(),
      git: getGitInfo(REPO_ROOT),
      env: getEnvInfo({ profile, ...(pre.provider ? { provider: pre.provider } : {}) }),
      options: {
        suites: selected.map((s) => s.name),
        profile,
        ...(previewProfile ? { previewProfile } : {}),
        concurrency: ctx.concurrency,
        iterations: ctx.iterations,
        execCount: ctx.execCount,
        warm: ctx.warm,
        serve: Boolean(ctx.serve),
        ...(ctx.serverUrl ? { serverUrl: ctx.serverUrl } : {}),
        warmup: Boolean(ctx.warmup),
        ...(warmupMs !== undefined ? { warmupMs } : {}),
        dryRun: ctx.dryRun,
      },
      wallMs,
      cases,
    }
    writeReportIfRequested(v.out as string | undefined, report)
    if (v.json === true) console.log(JSON.stringify(report, null, 2))
    else console.log(formatReportTable(report))
    return cases.every((c) => c.passed) ? 0 : 1
  }

  if (sub === "compare") {
    let parsed: ReturnType<typeof parseArgs>
    try {
      parsed = parseArgs({
        args: rest,
        options: {
          json: { type: "boolean" },
          "fail-regression": { type: "string" },
        },
        allowPositionals: true,
        strict: true,
      })
    } catch (err) {
      say(`bench: ${err instanceof Error ? err.message : String(err)}`)
      say(HELP)
      return 2
    }

    const [basePath, candPath, extra] = parsed.positionals
    if (!basePath || !candPath || extra !== undefined) {
      say("usage: bun bench/run.ts compare <baseline.json> <candidate.json> [--json] [--fail-regression PCT]")
      return 1
    }

    const v = parsed.values as Record<string, string | boolean | undefined>
    const threshold = v["fail-regression"] !== undefined ? Number(v["fail-regression"]) : 15
    if (!Number.isFinite(threshold) || threshold <= 0) {
      say(`bench: --fail-regression must be > 0, got ${JSON.stringify(v["fail-regression"])}`)
      return 1
    }

    const baseline = JSON.parse(readFileSync(basePath, "utf8")) as BenchmarkReport
    const candidate = JSON.parse(readFileSync(candPath, "utf8")) as BenchmarkReport
    const { rows, regressions, warnings } = compareReports(baseline, candidate, threshold)
    for (const w of warnings) say(`bench: warning: ${w}`)
    if (v.json === true) {
      console.log(JSON.stringify({ baseline: baseline.git, candidate: candidate.git, thresholdPct: threshold, ...(warnings.length ? { warnings } : {}), rows, regressions }, null, 2))
    } else {
      console.log(formatComparisonTable(baseline, candidate, rows))
      if (regressions.length > 0) {
        console.log(`\nRegressions (>= +${threshold}% or FAIL): ${regressions.map((r) => r.id).join(", ")}`)
      } else {
        console.log(`\nNo regressions above +${threshold}% detected.`)
      }
    }
    return v["fail-regression"] !== undefined && regressions.length > 0 ? 1 : 0
  }

  say(`bench: unknown subcommand ${JSON.stringify(sub)}`)
  say(HELP)
  return 2
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    say(`bench: ${err instanceof Error ? err.message : String(err)}`)
    process.exit(1)
  })
