import { spawn, type ChildProcess } from "node:child_process"
import { stopChild } from "../lib/proc.ts"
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

const cleanupByCtx = new WeakMap<ActualRunContext, ActualCleanup>()
const isNotFoundMessage = (out: string): boolean => /not found|no such|does not exist|unknown sandbox|not\s+a\s+sandbox/i.test(out)

/** Tracks created sandboxes, active child processes, and warm reservations for guaranteed teardown. */
export class ActualCleanup {
  private readonly ctx: ActualRunContext
  private readonly sandboxes = new Set<string>()
  private readonly reserveKeys = new Set<string>()
  private readonly activeChildren = new Set<ChildProcess>()
  private readonly onSigInt: () => void
  private readonly onSigTerm: () => void
  private disposing = false
  private disposePromise: Promise<void> | null = null

  constructor(ctx: ActualRunContext) {
    this.ctx = ctx
    cleanupByCtx.set(ctx, this)
    const handleSignal = () => {
      void this.dispose(true, { fromSignal: true }).finally(() => process.exit(130))
    }
    this.onSigInt = handleSignal
    this.onSigTerm = handleSignal
    process.once("SIGINT", this.onSigInt)
    process.once("SIGTERM", this.onSigTerm)
  }

  get isDisposing(): boolean {
    return this.disposing
  }

  trackChild(child: ChildProcess): void {
    this.activeChildren.add(child)
  }

  untrackChild(child: ChildProcess): void {
    this.activeChildren.delete(child)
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

  async dispose(hadFailure = false, opts: { readonly fromSignal?: boolean } = {}): Promise<void> {
    if (this.disposePromise) return this.disposePromise
    this.disposing = true
    process.off("SIGINT", this.onSigInt)
    process.off("SIGTERM", this.onSigTerm)

    this.disposePromise = (async () => {
      // Stop any in-flight benchmark child commands first so none race past teardown.
      const children = [...this.activeChildren]
      if (children.length > 0) {
        await Promise.all(children.map((c) => stopChild(c, 500).catch(() => null)))
        this.activeChildren.clear()
      }

      if (this.ctx.dryRun) return
      if (!opts.fromSignal && hadFailure && this.ctx.keepOnFail) {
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
        const failedNames: string[] = []
        let nextIdx = 0
        const workers = Math.min(4, names.length)
        await Promise.all(
          Array.from({ length: workers }, async () => {
            while (nextIdx < names.length) {
              const name = names[nextIdx++]!
              try {
                const res = await runSbx(this.ctx, ["rm", name, "--force", "--json"], {
                  timeoutMs: 120_000,
                  allowDuringDispose: true,
                })
                if (res.code === 0 || isNotFoundMessage(`${res.stderr}\n${res.stdout}`)) {
                  this.sandboxes.delete(name)
                } else {
                  failedNames.push(name)
                  this.ctx.log(
                    `[actual] warning: failed to remove sandbox ${name} (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`,
                  )
                }
              } catch (err) {
                failedNames.push(name)
                this.ctx.log(
                  `[actual] warning: failed to remove sandbox ${name}: ${err instanceof Error ? err.message : String(err)}`,
                )
              }
            }
          }),
        )
        if (failedNames.length > 0) {
          this.ctx.log(`[actual] warning: sandboxes still remaining after cleanup: ${failedNames.join(", ")}`)
        }
      }

      if (this.reserveKeys.size > 0) {
        const failedKeys: string[] = []
        for (const key of [...this.reserveKeys]) {
          this.ctx.log(`[actual] releasing warm reservation key=${key}...`)
          try {
            const res = await runSbx(this.ctx, ["reserve", "rm", "--key", key, "--json"], {
              timeoutMs: 60_000,
              allowDuringDispose: true,
            })
            if (res.code === 0 || isNotFoundMessage(`${res.stderr}\n${res.stdout}`)) {
              this.reserveKeys.delete(key)
            } else {
              failedKeys.push(key)
              this.ctx.log(
                `[actual] warning: failed to release reserve key=${key} (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`,
              )
            }
          } catch (err) {
            failedKeys.push(key)
            this.ctx.log(
              `[actual] warning: failed to release reserve key=${key}: ${err instanceof Error ? err.message : String(err)}`,
            )
          }
        }
        if (failedKeys.length > 0) {
          this.ctx.log(`[actual] warning: reserve keys still remaining after cleanup: ${failedKeys.join(", ")}`)
        }
      }
    })()

    return this.disposePromise
  }
}

export async function runSbx(
  ctx: ActualRunContext,
  args: ReadonlyArray<string>,
  opts: { readonly includeProfile?: boolean; readonly timeoutMs?: number; readonly allowDuringDispose?: boolean } = {},
): Promise<SbxExecResult> {
  const cleanup = cleanupByCtx.get(ctx)
  if (cleanup?.isDisposing && !opts.allowDuringDispose) {
    throw new Error(`aborted \`sbx ${args.join(" ")}\`: cleanup in progress`)
  }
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
      detached: true,
    })
    const activeCleanup = cleanup && !opts.allowDuringDispose ? cleanup : null
    activeCleanup?.trackChild(child)
    let stdout = ""
    let stderr = ""
    let timer: ReturnType<typeof setTimeout> | undefined
    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        try {
          if (child.pid) process.kill(-child.pid, "SIGKILL")
          else child.kill("SIGKILL")
        } catch {
          child.kill("SIGKILL")
        }
        reject(new Error(`sbx ${args.join(" ")} timed out after ${opts.timeoutMs}ms`))
      }, opts.timeoutMs)
    }
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", (err) => {
      if (timer) clearTimeout(timer)
      activeCleanup?.untrackChild(child)
      reject(err)
    })
    child.on("close", (code) => {
      if (timer) clearTimeout(timer)
      activeCleanup?.untrackChild(child)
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
