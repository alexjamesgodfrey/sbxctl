import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult } from "../lib/types.ts"
import { runSbx, runSbxJson, runWithWarmReservation, upExtraFlags, type ActualCleanup, type ActualRunContext, type ActualSuite } from "./harness.ts"

export const snapshotRestoreSuite: ActualSuite = {
  name: "snapshot-restore",
  description: "Live non-freezing snapshot, in-place restore rollback, and fork from snapshot",
  cases: [
    "actual.live-snapshot",
    "actual.restore-in-place",
    "actual.fork-from-snapshot",
  ],
  async run(ctx: ActualRunContext, cleanup: ActualCleanup): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const results: BenchmarkCaseResult[] = []
    const extraUp = upExtraFlags(ctx)
    const reserveKey = `bench-${ctx.runId}-sr`
    const primary = `bench-${ctx.runId}-sr-0`
    const forked = `bench-${ctx.runId}-sr-fork`
    cleanup.trackSandbox(primary)

    let setupErr: string | undefined
    let snapshotId = ctx.dryRun ? "dry-run-snap" : ""
    let snapMs = 0
    let reserveWaitMs: number | undefined

    return runWithWarmReservation(ctx, cleanup, reserveKey, async () => {
      try {
        if (ctx.warm) {
          ctx.log(`[actual:snapshot-restore] reserving 2 warm standby slots (key=${reserveKey})...`)
          const res = await runSbxJson(
            ctx,
            ["reserve", "--count", "2", "--warm", "--key", reserveKey, "--ttl", "30m", "--wait", "--json"],
            { timeoutMs: 900_000 },
          )
          reserveWaitMs = res.result.durationMs
        }
        ctx.log(`[actual:snapshot-restore] creating ${primary}...`)
        const primaryUpArgs = ["up", primary, ...(ctx.warm ? ["--reserve-key", reserveKey] : []), ...extraUp]
        await runSbxJson(ctx, primaryUpArgs, { timeoutMs: 600_000 })
        const seedRes = await runSbx(
          ctx,
          ["run", primary, "--", "sh", "-c", 'echo initial-state > "${HOME:-/root}/.sbx-bench-state"'],
          { timeoutMs: 60_000 },
        )
        if (seedRes.code !== 0) throw new Error(`seed state failed: ${seedRes.stderr.trim()}`)

        ctx.log(`[actual:snapshot-restore] taking live snapshot of ${primary}...`)
        const snap = await runSbxJson<{ snapshotId?: string }>(ctx, ["snapshot", primary, "--json"], { timeoutMs: 300_000 })
        snapMs = snap.result.durationMs
        if (!ctx.dryRun) {
          if (!snap.data.snapshotId) throw new Error("`sbx snapshot --json` omitted snapshotId")
          snapshotId = snap.data.snapshotId
        }
      } catch (err) {
        setupErr = err instanceof Error ? err.message : String(err)
      }

      results.push({
        id: "actual.live-snapshot",
        suite: "snapshot-restore",
        mode: "actual",
        description: `Capture live non-freezing snapshot of ${primary}`,
        wallMs: Math.round(snapMs * 100) / 100,
        latency: summarizeLatencies(setupErr ? [] : [snapMs], 1),
        metrics: {
          warm: ctx.warm,
          ...(snapshotId ? { snapshotId } : {}),
          ...(reserveWaitMs !== undefined ? { reserveWaitMs: Math.round(reserveWaitMs * 100) / 100 } : {}),
        },
        passed: setupErr === undefined && Boolean(snapshotId),
        ...(setupErr ? { error: setupErr } : {}),
      })

      if (setupErr) {
        for (const id of ["actual.restore-in-place", "actual.fork-from-snapshot"]) {
          results.push({
            id,
            suite: "snapshot-restore",
            mode: "actual",
            description: "Skipped (live-snapshot failed)",
            wallMs: 0,
            passed: false,
            error: setupErr,
          })
        }
        return results
      }

      // 2. Restore in-place across iterations
      const rbTimes: number[] = []
      let rbErr: string | undefined
      const rbWall0 = performance.now()
      for (let i = 0; i < ctx.iterations; i++) {
        ctx.log(`[actual:snapshot-restore] restore-in-place ${i + 1}/${ctx.iterations}...`)
        try {
          const mutate = await runSbx(
            ctx,
            [
              "run",
              primary,
              "--",
              "sh",
              "-c",
              'echo mutated > "${HOME:-/root}/.sbx-bench-state" && touch "${HOME:-/root}/.sbx-bench-dirty"',
            ],
            { timeoutMs: 60_000 },
          )
          if (mutate.code !== 0) throw new Error(`mutate failed: ${mutate.stderr.trim()}`)

          const rb = await runSbxJson(ctx, ["restore", primary, snapshotId, "--json"], { timeoutMs: 300_000 })
          rbTimes.push(rb.result.durationMs)

          const verify = await runSbx(
            ctx,
            [
              "run",
              primary,
              "--",
              "sh",
              "-c",
              'cat "${HOME:-/root}/.sbx-bench-state" && test ! -e "${HOME:-/root}/.sbx-bench-dirty"',
            ],
            { timeoutMs: 60_000 },
          )
          if (verify.code !== 0 || (!ctx.dryRun && verify.stdout.trim() !== "initial-state")) {
            throw new Error(`state not restored cleanly: stdout=${verify.stdout.trim()}`)
          }
        } catch (err) {
          rbErr = err instanceof Error ? err.message : String(err)
          break
        }
      }
      const rbWall = performance.now() - rbWall0
      results.push({
        id: "actual.restore-in-place",
        suite: "snapshot-restore",
        mode: "actual",
        description: `Mutate disk state then \`sbx restore <name> <snapshotId>\` (${ctx.iterations}x)`,
        wallMs: Math.round(rbWall * 100) / 100,
        latency: summarizeLatencies(rbTimes, ctx.iterations),
        passed: rbErr === undefined && rbTimes.length === ctx.iterations,
        ...(rbErr ? { error: rbErr } : {}),
      })

      // 3. Fork new sandbox from snapshot
      cleanup.trackSandbox(forked)
      ctx.log(`[actual:snapshot-restore] forking ${forked} from ${snapshotId}...`)
      let forkErr: string | undefined
      let forkMs = 0
      try {
        const forkUpArgs = ["up", forked, "--snapshot", snapshotId, ...(ctx.warm ? ["--reserve-key", reserveKey] : []), ...extraUp]
        const fk = await runSbxJson(ctx, forkUpArgs, { timeoutMs: 600_000 })
        forkMs = fk.result.durationMs
        const check = await runSbx(
          ctx,
          ["run", forked, "--", "sh", "-c", 'cat "${HOME:-/root}/.sbx-bench-state"'],
          { timeoutMs: 60_000 },
        )
        if (check.code !== 0 || (!ctx.dryRun && check.stdout.trim() !== "initial-state")) {
          throw new Error(`forked state mismatch: ${check.stdout.trim()}`)
        }
      } catch (err) {
        forkErr = err instanceof Error ? err.message : String(err)
      }
      results.push({
        id: "actual.fork-from-snapshot",
        suite: "snapshot-restore",
        mode: "actual",
        description: `Fork a new sandbox from captured live snapshot via --snapshot${ctx.warm ? " (warm standby)" : ""}`,
        wallMs: Math.round(forkMs * 100) / 100,
        latency: summarizeLatencies(forkErr ? [] : [forkMs], 1),
        metrics: { warm: ctx.warm },
        passed: forkErr === undefined,
        ...(forkErr ? { error: forkErr } : {}),
      })

      return results
    })
  },
}
