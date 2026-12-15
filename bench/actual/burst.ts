import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult } from "../lib/types.ts"
import { runSbx, runSbxJson, runWithWarmReservation, upExtraFlags, type ActualCleanup, type ActualRunContext, type ActualSuite } from "./harness.ts"

export const burstSuite: ActualSuite = {
  name: "burst",
  description: "Concurrent N-way sandbox burst TTI against a live profile (with optional --warm pre-reservation)",
  cases: ["actual.burst-tti"],
  async run(ctx: ActualRunContext, cleanup: ActualCleanup): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const reserveKey = `bench-${ctx.runId}`
    let reserveWaitMs: number | undefined

    return runWithWarmReservation(ctx, cleanup, reserveKey, async () => {
      if (ctx.warm) {
        ctx.log(`[actual:burst] reserving ${ctx.concurrency} warm standby slots (key=${reserveKey})...`)
        try {
          const res = await runSbxJson(
            ctx,
            ["reserve", "--count", String(ctx.concurrency), "--warm", "--key", reserveKey, "--ttl", "30m", "--wait", "--json"],
            { timeoutMs: 900_000 },
          )
          reserveWaitMs = res.result.durationMs
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          return [
            {
              id: "actual.burst-tti",
              suite: "burst",
              mode: "actual",
              description: `${ctx.concurrency}-way concurrent \`sbx up\` + \`sbx run -- true\` (warm standby)`,
              wallMs: 0,
              metrics: { concurrency: ctx.concurrency, warm: true, ok: 0, failed: ctx.concurrency },
              passed: false,
              error: msg,
            },
          ]
        }
      }

      const extraUp = upExtraFlags(ctx)
      const names = Array.from({ length: ctx.concurrency }, (_, i) => `bench-${ctx.runId}-b-${i}`)
      for (const name of names) cleanup.trackSandbox(name)

      ctx.log(`[actual:burst] launching ${ctx.concurrency} concurrent sandboxes (${ctx.warm ? "warm standby" : "cold/default"})...`)
      const okLatencies: number[] = []
      const errors: string[] = []
      const wall0 = performance.now()
      await Promise.all(
        names.map(async (name) => {
          const t0 = performance.now()
          try {
            const upArgs = ["up", name, ...(ctx.warm ? ["--reserve-key", reserveKey] : []), ...extraUp]
            await runSbxJson(ctx, upArgs, { timeoutMs: 600_000 })
            const runRes = await runSbx(ctx, ["run", name, "--", "true"], { timeoutMs: 120_000 })
            if (runRes.code !== 0) {
              throw new Error(`first exec failed (exit ${runRes.code}): ${runRes.stderr.trim()}`)
            }
            okLatencies.push(performance.now() - t0)
          } catch (err) {
            errors.push(`${name}: ${err instanceof Error ? err.message : String(err)}`)
          }
        }),
      )
      const wallMs = performance.now() - wall0

      const okCount = okLatencies.length
      const failedCount = ctx.concurrency - okCount

      return [
        {
          id: "actual.burst-tti",
          suite: "burst",
          mode: "actual",
          description: `${ctx.concurrency}-way concurrent \`sbx up\` + \`sbx run -- true\`${ctx.warm ? " (warm standby)" : ""}`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: summarizeLatencies(okLatencies, ctx.concurrency),
          throughput: { value: Math.round(((okCount * 1000) / Math.max(wallMs, 0.01)) * 100) / 100, unit: "sbx/s" },
          metrics: {
            concurrency: ctx.concurrency,
            warm: ctx.warm,
            okCount,
            failedCount,
            successRatePct: Math.round(((okCount * 100) / ctx.concurrency) * 100) / 100,
            ...(reserveWaitMs !== undefined ? { reserveWaitMs: Math.round(reserveWaitMs * 100) / 100 } : {}),
          },
          passed: failedCount === 0,
          ...(errors.length ? { error: errors[0] } : {}),
        },
      ]
    })
  },
}
