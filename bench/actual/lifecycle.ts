import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult } from "../lib/types.ts"
import { runSbx, runSbxJson, runWithWarmReservation, upExtraFlags, type ActualCleanup, type ActualRunContext, type ActualSuite } from "./harness.ts"

export const lifecycleSuite: ActualSuite = {
  name: "lifecycle",
  description: "Live profile cold/warm TTI (up + first run), sequential exec latency, sleep/wake persistence, and rm",
  cases: [
    "actual.cold-tti",
    "actual.exec-sequential",
    "actual.sleep-and-wake",
    "actual.rm",
  ],
  async run(ctx: ActualRunContext, cleanup: ActualCleanup): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const results: BenchmarkCaseResult[] = []
    const createdNames: string[] = []
    const extraUp = upExtraFlags(ctx)
    const reserveKey = `bench-${ctx.runId}-lc`
    let reserveWaitMs: number | undefined

    // 1. Cold TTI (create + first command execution, optionally backed by --warm pre-reserved standby slots)
    const ttiTimes: number[] = []
    const upTimes: number[] = []
    const firstExecTimes: number[] = []
    let ttiError: string | undefined

    return runWithWarmReservation(ctx, cleanup, reserveKey, async () => {
      if (ctx.warm) {
        const warmSlots = ctx.iterations + 1
        ctx.log(`[actual:lifecycle] reserving ${warmSlots} warm standby slots (key=${reserveKey})...`)
        try {
          const res = await runSbxJson(
            ctx,
            ["reserve", "--count", String(warmSlots), "--warm", "--key", reserveKey, "--ttl", "30m", "--wait", "--json"],
            { timeoutMs: 900_000 },
          )
          reserveWaitMs = res.result.durationMs
        } catch (err) {
          ttiError = err instanceof Error ? err.message : String(err)
        }
      }
      const ttiWall0 = performance.now()
      if (!ttiError) {
        for (let i = 0; i < ctx.iterations; i++) {
          const name = `bench-${ctx.runId}-lc-${i}`
          cleanup.trackSandbox(name)
          createdNames.push(name)
          ctx.log(`[actual:lifecycle] ${ctx.warm ? "warm-tti" : "cold-tti"} ${i + 1}/${ctx.iterations}: ${name}`)
          const t0 = performance.now()
          try {
            const upArgs = ["up", name, ...(ctx.warm ? ["--reserve-key", reserveKey] : []), ...extraUp]
            const upRes = await runSbxJson(ctx, upArgs, { timeoutMs: 600_000 })
            upTimes.push(upRes.result.durationMs)
            const exec0 = performance.now()
            const runRes = await runSbx(ctx, ["run", name, "--", "true"], { timeoutMs: 120_000 })
            if (runRes.code !== 0) {
              throw new Error(`first exec failed (exit ${runRes.code}): ${runRes.stderr.trim()}`)
            }
            firstExecTimes.push(performance.now() - exec0)
            ttiTimes.push(performance.now() - t0)
          } catch (err) {
            ttiError = err instanceof Error ? err.message : String(err)
            break
          }
        }
      }
      const ttiWall = performance.now() - ttiWall0
      const upStats = summarizeLatencies(upTimes, ctx.iterations)
      const firstExecStats = summarizeLatencies(firstExecTimes, ctx.iterations)
      results.push({
        id: "actual.cold-tti",
        suite: "lifecycle",
        mode: "actual",
        description: `Sandbox create + first command (${ctx.iterations}x sequential${ctx.warm ? ", warm standby" : ""})`,
        wallMs: Math.round(ttiWall * 100) / 100,
        latency: summarizeLatencies(ttiTimes, ctx.iterations),
        metrics: {
          warm: ctx.warm,
          upP50Ms: upStats.p50Ms,
          firstExecP50Ms: firstExecStats.p50Ms,
          iterations: ctx.iterations,
          ...(reserveWaitMs !== undefined ? { reserveWaitMs: Math.round(reserveWaitMs * 100) / 100 } : {}),
        },
        passed: ttiError === undefined && ttiTimes.length === ctx.iterations,
        ...(ttiError ? { error: ttiError } : {}),
      })

      const targetName = createdNames[createdNames.length - 1]!

      // 2. Sequential exec on awake sandbox
      if (ttiError) {
        results.push({
          id: "actual.exec-sequential",
          suite: "lifecycle",
          mode: "actual",
          description: "Skipped (cold-tti failed)",
          wallMs: 0,
          passed: false,
          error: ttiError,
        })
      } else {
        ctx.log(`[actual:lifecycle] running ${ctx.execCount}x sequential exec on ${targetName}...`)
        const execTimes: number[] = []
        let execErr: string | undefined
        const execWall0 = performance.now()
        for (let i = 0; i < ctx.execCount; i++) {
          try {
            const r = await runSbx(ctx, ["run", targetName, "--", "echo", "ok"], { timeoutMs: 60_000 })
            if (r.code !== 0 || (!ctx.dryRun && r.stdout.trim() !== "ok")) {
              execErr = `exec ${i} failed (exit ${r.code}): ${r.stderr.trim() || r.stdout.trim()}`
              break
            }
            execTimes.push(r.durationMs)
          } catch (err) {
            execErr = `exec ${i} threw: ${err instanceof Error ? err.message : String(err)}`
            break
          }
        }
        const execWall = performance.now() - execWall0
        results.push({
          id: "actual.exec-sequential",
          suite: "lifecycle",
          mode: "actual",
          description: `${ctx.execCount}x sequential \`sbx run <name> -- echo ok\``,
          wallMs: Math.round(execWall * 100) / 100,
          latency: summarizeLatencies(execTimes, ctx.execCount),
          throughput: { value: Math.round(((execTimes.length * 1000) / Math.max(execWall, 0.01)) * 100) / 100, unit: "exec/s" },
          passed: execErr === undefined && execTimes.length === ctx.execCount,
          ...(execErr ? { error: execErr } : {}),
        })
      }

      // 3. Sleep & Wake round-trip + state persistence check
      if (ttiError) {
        results.push({
          id: "actual.sleep-and-wake",
          suite: "lifecycle",
          mode: "actual",
          description: "Skipped (cold-tti failed)",
          wallMs: 0,
          passed: false,
          error: ttiError,
        })
      } else {
        ctx.log(`[actual:lifecycle] benchmarking sleep & wake on ${targetName}...`)
        let swErr: string | undefined
        let sleepMs = 0
        let wakeMs = 0
        const wall0 = performance.now()
        try {
          const writeMarker = await runSbx(
            ctx,
            ["run", targetName, "--", "sh", "-c", 'echo bench-ok > "${HOME:-/root}/.sbx-bench-marker"'],
            { timeoutMs: 60_000 },
          )
          if (writeMarker.code !== 0) throw new Error(`marker write failed: ${writeMarker.stderr.trim()}`)
          const sleepRes = await runSbxJson(ctx, ["sleep", targetName, "--json"], { timeoutMs: 300_000 })
          sleepMs = sleepRes.result.durationMs
          const wakeArgs = ["up", targetName, ...(ctx.warm ? ["--reserve-key", reserveKey] : []), "--no-open", "--json"]
          const wakeRes = await runSbxJson(ctx, wakeArgs, { timeoutMs: 300_000 })
          wakeMs = wakeRes.result.durationMs
          const verify = await runSbx(
            ctx,
            ["run", targetName, "--", "sh", "-c", 'cat "${HOME:-/root}/.sbx-bench-marker"'],
            { timeoutMs: 60_000 },
          )
          if (verify.code !== 0 || (!ctx.dryRun && verify.stdout.trim() !== "bench-ok")) {
            throw new Error(`wake marker mismatch: ${verify.stdout.trim()}`)
          }
        } catch (err) {
          swErr = err instanceof Error ? err.message : String(err)
        }
        const wallMs = performance.now() - wall0
        results.push({
          id: "actual.sleep-and-wake",
          suite: "lifecycle",
          mode: "actual",
          description: `Write marker -> sbx sleep -> sbx up wake${ctx.warm ? " (warm standby)" : ""} -> verify persistence`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: summarizeLatencies(swErr ? [] : [sleepMs + wakeMs], 1),
          metrics: {
            warm: ctx.warm,
            sleepMs: Math.round(sleepMs * 100) / 100,
            wakeMs: Math.round(wakeMs * 100) / 100,
            markerVerified: swErr === undefined,
            ...(reserveWaitMs !== undefined ? { reserveWaitMs: Math.round(reserveWaitMs * 100) / 100 } : {}),
          },
          passed: swErr === undefined,
          ...(swErr ? { error: swErr } : {}),
        })
      }

      // 4. rm all lifecycle sandboxes (skipped when --keep-on-fail is set and a prior step failed)
      const priorFailed = results.some((r) => !r.passed)
      if (priorFailed && ctx.keepOnFail) {
        results.push({
          id: "actual.rm",
          suite: "lifecycle",
          mode: "actual",
          description: `Kept ${createdNames.length} sandbox(es) for inspection (--keep-on-fail)`,
          wallMs: 0,
          metrics: { skipped: true, keptCount: createdNames.length },
          passed: true,
        })
        return results
      }

      const rmTimes: number[] = []
      let rmErr: string | undefined
      const rmWall0 = performance.now()
      for (const name of createdNames) {
        try {
          const res = await runSbxJson(ctx, ["rm", name, "--force", "--json"], { timeoutMs: 120_000 })
          rmTimes.push(res.result.durationMs)
          cleanup.untrackSandbox(name)
        } catch (err) {
          rmErr = err instanceof Error ? err.message : String(err)
        }
      }
      const rmWall = performance.now() - rmWall0
      results.push({
        id: "actual.rm",
        suite: "lifecycle",
        mode: "actual",
        description: `Remove ${createdNames.length} sandbox(es) cleanly`,
        wallMs: Math.round(rmWall * 100) / 100,
        latency: summarizeLatencies(rmTimes, createdNames.length),
        passed: rmErr === undefined && rmTimes.length === createdNames.length,
        ...(rmErr ? { error: rmErr } : {}),
      })

      return results
    })
  },
}
