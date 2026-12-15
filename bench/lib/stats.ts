import type { BenchmarkReport, ComparisonRow, LatencyStats } from "./types.ts"

const round2 = (n: number): number => Math.round(n * 100) / 100

/** Linear-interpolated percentile over a pre-sorted numeric array (p in [0, 100]). */
export const percentile = (sorted: readonly number[], p: number): number => {
  if (sorted.length === 0) return 0
  if (sorted.length === 1) return sorted[0]!
  const clamped = Math.max(0, Math.min(100, p))
  const idx = (clamped / 100) * (sorted.length - 1)
  const lo = Math.floor(idx)
  const hi = Math.ceil(idx)
  if (lo === hi) return sorted[lo]!
  const frac = idx - lo
  return sorted[lo]! * (1 - frac) + sorted[hi]! * frac
}

/** Summarize latency samples (in milliseconds) into sorted summary statistics. */
export const summarizeLatencies = (samples: readonly number[], totalCount = samples.length): LatencyStats => {
  const ok = samples.length
  const count = Math.max(totalCount, ok)
  const failed = Math.max(0, count - ok)
  if (ok === 0) {
    return {
      count,
      ok: 0,
      failed,
      minMs: 0,
      meanMs: 0,
      p50Ms: 0,
      p95Ms: 0,
      p99Ms: 0,
      maxMs: 0,
      stddevMs: 0,
    }
  }
  const sorted = [...samples].sort((a, b) => a - b)
  const sum = sorted.reduce((acc, v) => acc + v, 0)
  const mean = sum / ok
  const variance = sorted.reduce((acc, v) => acc + (v - mean) ** 2, 0) / ok
  return {
    count,
    ok,
    failed,
    minMs: round2(sorted[0]!),
    meanMs: round2(mean),
    p50Ms: round2(percentile(sorted, 50)),
    p95Ms: round2(percentile(sorted, 95)),
    p99Ms: round2(percentile(sorted, 99)),
    maxMs: round2(sorted[ok - 1]!),
    stddevMs: round2(Math.sqrt(variance)),
  }
}

export const formatMs = (ms: number | undefined): string => {
  if (ms === undefined || !Number.isFinite(ms)) return "-"
  if (ms >= 10_000) return `${(ms / 1000).toFixed(2)}s`
  if (ms >= 100) return `${ms.toFixed(1)}ms`
  return `${ms.toFixed(2)}ms`
}

const pctDelta = (base: number, cand: number): number => {
  if (!Number.isFinite(base) || base === 0) return cand === 0 ? 0 : 100
  return round2(((cand - base) / base) * 100)
}

const summarizeCaseMetrics = (c: BenchmarkReport["cases"][number]): string => {
  const parts: string[] = []
  if (c.memory) parts.push(`rss=${c.memory.peakTotalRssMiB.toFixed(1)}MiB`)
  if (c.metrics) {
    for (const [k, v] of Object.entries(c.metrics)) {
      if (parts.length >= 3) break
      if (typeof v === "number" || typeof v === "boolean" || (typeof v === "string" && v.length <= 24)) {
        parts.push(`${k}=${v}`)
      }
    }
  }
  if (c.error) parts.push(`err=${c.error.slice(0, 48)}`)
  return parts.join(", ") || "-"
}

const padTable = (headers: readonly string[], rows: ReadonlyArray<ReadonlyArray<string>>): string => {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] ?? "").length)))
  const line = (cols: readonly string[]) => `| ${cols.map((c, i) => c.padEnd(widths[i]!)).join(" | ")} |`
  const sep = `| ${widths.map((w) => "-".repeat(w)).join(" | ")} |`
  return [line(headers), sep, ...rows.map(line)].join("\n")
}

export const formatReportTable = (report: BenchmarkReport): string => {
  const headers = ["Case", "Status", "p50", "p95", "Wall", "Throughput", "Notes"]
  const rows = report.cases.map((c) => [
    c.id,
    c.passed ? "PASS" : "FAIL",
    formatMs(c.latency?.p50Ms),
    formatMs(c.latency?.p95Ms),
    formatMs(c.wallMs),
    c.throughput ? `${c.throughput.value} ${c.throughput.unit}` : "-",
    summarizeCaseMetrics(c),
  ])
  const head = [
    `sbxctl ${report.mode} benchmark — ${report.timestamp}`,
    `git: ${report.git.branch} @ ${report.git.commit}${report.git.dirty ? " (dirty)" : ""} | bun ${report.env.bunVersion} | ${report.env.platform}/${report.env.arch} (${report.env.cpus} cpus)`,
    report.env.profile ? `profile: ${report.env.profile}${report.env.provider ? ` (${report.env.provider})` : ""}` : null,
  ]
    .filter(Boolean)
    .join("\n")
  const passed = report.cases.filter((c) => c.passed).length
  const footer = `Summary: ${passed}/${report.cases.length} passed in ${formatMs(report.wallMs)}`
  return `${head}\n\n${padTable(headers, rows)}\n\n${footer}`
}

/** Compare baseline and candidate reports case-by-case, identifying latency/wall/throughput deltas and regressions. */
export const compareReports = (
  baseline: BenchmarkReport,
  candidate: BenchmarkReport,
  regressionThresholdPct = 15,
): { readonly rows: ReadonlyArray<ComparisonRow>; readonly regressions: ReadonlyArray<ComparisonRow>; readonly warnings: ReadonlyArray<string> } => {
  const warnings: string[] = []
  if (baseline.env.profile && candidate.env.profile && baseline.env.profile !== candidate.env.profile) {
    warnings.push(`profile mismatch: baseline=${baseline.env.profile}, candidate=${candidate.env.profile}`)
  }
  for (const key of ["warm", "concurrency", "iterations", "execCount", "serve", "dryRun"] as const) {
    const bv = baseline.options[key]
    const cv = candidate.options[key]
    if (bv !== undefined && cv !== undefined && bv !== cv) {
      warnings.push(`option ${key} mismatch: baseline=${JSON.stringify(bv)}, candidate=${JSON.stringify(cv)}`)
    }
  }
  const baseById = new Map(baseline.cases.map((c) => [c.id, c]))
  const candById = new Map(candidate.cases.map((c) => [c.id, c]))
  const orderedIds: string[] = []
  for (const c of baseline.cases) orderedIds.push(c.id)
  for (const c of candidate.cases) {
    if (!baseById.has(c.id)) orderedIds.push(c.id)
  }

  const rows: ComparisonRow[] = []
  const regressions: ComparisonRow[] = []

  for (const id of orderedIds) {
    const b = baseById.get(id)
    const c = candById.get(id)
    if (!b && c) {
      const row: ComparisonRow = {
        id,
        ...(c.latency ? { candidateP50Ms: c.latency.p50Ms } : {}),
        baselineWallMs: 0,
        candidateWallMs: c.wallMs,
        wallDeltaPct: 0,
        ...(c.throughput ? { candidateThroughput: c.throughput } : {}),
        baselinePassed: true,
        candidatePassed: c.passed,
        status: "added",
      }
      rows.push(row)
      if (!c.passed) regressions.push(row)
      continue
    }
    if (b && !c) {
      const row: ComparisonRow = {
        id,
        ...(b.latency ? { baselineP50Ms: b.latency.p50Ms } : {}),
        baselineWallMs: b.wallMs,
        candidateWallMs: 0,
        wallDeltaPct: 0,
        ...(b.throughput ? { baselineThroughput: b.throughput } : {}),
        baselinePassed: b.passed,
        candidatePassed: false,
        status: "removed",
      }
      rows.push(row)
      if (b.passed) regressions.push(row)
      continue
    }
    const base = b!
    const cand = c!
    const baselineP50Ms = base.latency?.p50Ms
    const candidateP50Ms = cand.latency?.p50Ms
    const bothPassed = base.passed && cand.passed
    const p50DeltaPct =
      bothPassed && baselineP50Ms !== undefined && candidateP50Ms !== undefined
        ? pctDelta(baselineP50Ms, candidateP50Ms)
        : undefined
    const wallDeltaPct = bothPassed ? pctDelta(base.wallMs, cand.wallMs) : 0
    const throughputDeltaPct =
      bothPassed && base.throughput && cand.throughput && base.throughput.unit === cand.throughput.unit
        ? pctDelta(base.throughput.value, cand.throughput.value)
        : undefined

    const functionalOnly = base.suite === "integration" || cand.suite === "integration"
    let status: ComparisonRow["status"]
    if (!base.passed && cand.passed) {
      status = "fixed"
    } else if (!bothPassed || functionalOnly) {
      status = "same"
    } else {
      // Primary comparison metric: p50 when present and max >= 2ms (below 2ms, jitter dominates), else wallMs.
      const primaryDelta =
        p50DeltaPct !== undefined && Math.max(baselineP50Ms ?? 0, candidateP50Ms ?? 0) >= 2 ? p50DeltaPct : wallDeltaPct
      status = primaryDelta <= -5 ? "faster" : primaryDelta >= regressionThresholdPct ? "slower" : "same"
    }

    const row: ComparisonRow = {
      id,
      ...(baselineP50Ms !== undefined ? { baselineP50Ms } : {}),
      ...(candidateP50Ms !== undefined ? { candidateP50Ms } : {}),
      ...(p50DeltaPct !== undefined ? { p50DeltaPct } : {}),
      baselineWallMs: base.wallMs,
      candidateWallMs: cand.wallMs,
      wallDeltaPct,
      ...(base.throughput ? { baselineThroughput: base.throughput } : {}),
      ...(cand.throughput ? { candidateThroughput: cand.throughput } : {}),
      ...(throughputDeltaPct !== undefined ? { throughputDeltaPct } : {}),
      baselinePassed: base.passed,
      candidatePassed: cand.passed,
      status,
    }
    rows.push(row)
    if (!cand.passed && base.passed) {
      regressions.push(row)
    } else if (status === "slower") {
      regressions.push(row)
    }
  }

  return { rows, regressions, warnings }
}

const fmtPct = (pct: number | undefined): string => {
  if (pct === undefined) return "-"
  const sign = pct > 0 ? "+" : ""
  return `${sign}${pct.toFixed(1)}%`
}

export const formatComparisonTable = (
  baseline: BenchmarkReport,
  candidate: BenchmarkReport,
  rows: readonly ComparisonRow[],
): string => {
  const headers = ["Case", "Base p50", "Cand p50", "p50 Delta", "Base Wall", "Cand Wall", "Wall Delta", "Status"]
  const tableRows = rows.map((r) => [
    r.id,
    formatMs(r.baselineP50Ms),
    formatMs(r.candidateP50Ms),
    fmtPct(r.p50DeltaPct),
    r.status === "added" ? "-" : formatMs(r.baselineWallMs),
    r.status === "removed" ? "-" : formatMs(r.candidateWallMs),
    r.status === "added" || r.status === "removed" ? "-" : fmtPct(r.wallDeltaPct),
    !r.candidatePassed && r.status !== "removed" ? "FAIL" : r.status.toUpperCase(),
  ])
  const head = [
    `Baseline:  ${baseline.git.branch} @ ${baseline.git.commit} (${baseline.timestamp})`,
    `Candidate: ${candidate.git.branch} @ ${candidate.git.commit} (${candidate.timestamp})`,
  ].join("\n")
  return `${head}\n\n${padTable(headers, tableRows)}`
}
