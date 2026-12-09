import { spawn } from "node:child_process"
import type { BenchmarkCaseResult } from "../lib/types.ts"

export interface ActualRunContext {
  readonly profile: string
  readonly sbxCmd: ReadonlyArray<string>
  readonly repo?: string
  readonly provider?: string
  readonly concurrency: number
  readonly iterations: number
  readonly execCount: number
  readonly warm: boolean
  readonly keepOnFail: boolean
  readonly dryRun: boolean
  readonly runId: string
  readonly log: (msg: string) => void
}

export interface ActualSuite {
  readonly name: string
  readonly description: string
  readonly cases: ReadonlyArray<string>
  readonly run: (ctx: ActualRunContext, cleanup: ActualCleanup) => Promise<ReadonlyArray<BenchmarkCaseResult>>
}

export interface SbxExecResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  readonly durationMs: number
}

/** Tracks created sandboxes and warm reservations for guaranteed teardown on finish or signal. */
export class ActualCleanup {
  private readonly ctx: ActualRunContext
  private readonly sandboxes = new Set<string>()
  private readonly reserveKeys = new Set<string>()
  private readonly onSigInt: () => void
  private readonly onSigTerm: () => void
  private disposed = false

  constructor(ctx: ActualRunContext) {
    this.ctx = ctx
    const handleSignal = () => {
      void this.dispose(true).finally(() => process.exit(130))
    }
    this.onSigInt = handleSignal
    this.onSigTerm = handleSignal
    process.once("SIGINT", this.onSigInt)
    process.once("SIGTERM", this.onSigTerm)
  }

  trackSandbox(name: string): void {
    this.sandboxes.add(name)
  }

  untrackSandbox(name: string): void {
    this.sandboxes.delete(name)
  }

  trackReserveKey(key: string): void {
    this.reserveKeys.add(key)
  }

  async dispose(hadFailure = false): Promise<void> {
    if (this.disposed) return
    this.disposed = true
    process.off("SIGINT", this.onSigInt)
    process.off("SIGTERM", this.onSigTerm)

    if (this.ctx.dryRun) return
    if (hadFailure && this.ctx.keepOnFail) {
      if (this.sandboxes.size || this.reserveKeys.size) {
        this.ctx.log(
          `[actual] --keep-on-fail set; preserving sandboxes=[${[...this.sandboxes].join(", ")}] reserveKeys=[${[...this.reserveKeys].join(", ")}]`,
        )
      }
      return
    }

    if (this.sandboxes.size > 0) {
      const names = [...this.sandboxes]
      this.ctx.log(`[actual] cleaning up ${names.length} sandbox(es)...`)
      try {
        await runSbx(this.ctx, ["rm", ...names, "--force", "--json"], { timeoutMs: 120_000 })
      } catch {
        // best-effort cleanup
      }
    }

    for (const key of this.reserveKeys) {
      this.ctx.log(`[actual] releasing warm reservation key=${key}...`)
      try {
        await runSbx(this.ctx, ["reserve", "rm", "--key", key, "--json"], { timeoutMs: 60_000 })
      } catch {
        // reservation may already be consumed
      }
    }
  }
}

export async function runSbx(
  ctx: ActualRunContext,
  args: ReadonlyArray<string>,
  opts: { readonly includeProfile?: boolean; readonly timeoutMs?: number } = {},
): Promise<SbxExecResult> {
  const [bin, ...prefixArgs] = ctx.sbxCmd
  if (!bin) throw new Error("empty --sbx command")
  const fullArgs = [...prefixArgs, ...(opts.includeProfile === false ? [] : ["-p", ctx.profile]), ...args]
  if (ctx.dryRun) {
    ctx.log(`[dry-run] ${bin} ${fullArgs.join(" ")}`)
    return { code: 0, stdout: "{}", stderr: "", durationMs: 0 }
  }

  const t0 = performance.now()
  return await new Promise<SbxExecResult>((resolveDone, reject) => {
    const child = spawn(bin, fullArgs, {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    let timer: ReturnType<typeof setTimeout> | undefined
    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        child.kill("SIGKILL")
        reject(new Error(`sbx ${args.join(" ")} timed out after ${opts.timeoutMs}ms`))
      }, opts.timeoutMs)
    }
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", (err) => {
      if (timer) clearTimeout(timer)
      reject(err)
    })
    child.on("close", (code) => {
      if (timer) clearTimeout(timer)
      resolveDone({ code: code ?? 1, stdout, stderr, durationMs: performance.now() - t0 })
    })
  })
}

export async function runSbxJson<T = Record<string, unknown>>(
  ctx: ActualRunContext,
  args: ReadonlyArray<string>,
  opts: { readonly includeProfile?: boolean; readonly timeoutMs?: number } = {},
): Promise<{ readonly data: T; readonly result: SbxExecResult }> {
  const result = await runSbx(ctx, args, opts)
  if (result.code !== 0) {
    throw new Error(`sbx ${args.join(" ")} failed (exit ${result.code}): ${result.stderr.trim() || result.stdout.trim()}`)
  }
  const raw = result.stdout.trim()
  if (!raw) return { data: {} as T, result }
  try {
    return { data: JSON.parse(raw) as T, result }
  } catch (err) {
    throw new Error(`failed parsing JSON from \`sbx ${args.join(" ")}\`: ${err instanceof Error ? err.message : String(err)}\nstdout=${raw.slice(0, 400)}`)
  }
}

export async function preflightProfile(ctx: ActualRunContext): Promise<{ readonly provider?: string }> {
  if (ctx.dryRun) return { provider: ctx.provider ?? "dry-run" }
  const { data } = await runSbxJson<{ profile?: string; provider?: string }>(ctx, ["profile", "show", ctx.profile], {
    includeProfile: false,
    timeoutMs: 30_000,
  })
  const desc = typeof data.provider === "string" ? data.provider : undefined
  return desc ? { provider: desc } : {}
}

export function upExtraFlags(ctx: ActualRunContext): string[] {
  const extra: string[] = ["--no-open", "--json"]
  if (ctx.repo) extra.push("--repo", ctx.repo)
  if (ctx.provider) extra.push("--provider", ctx.provider)
  return extra
}
