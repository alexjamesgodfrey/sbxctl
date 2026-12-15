import { spawn, type ChildProcess } from "node:child_process"
import { createServer } from "node:net"
import type { BenchmarkCaseResult } from "../lib/types.ts"

const signalChildOrGroup = (child: ChildProcess, sig: NodeJS.Signals): void => {
  if (child.pid) {
    try {
      process.kill(-child.pid, sig)
      return
    } catch {
      // Child was not spawned detached or group already exited; fall back to direct child signal.
    }
  }
  child.kill(sig)
}

/** Gracefully terminate a spawned child process (and its process group when detached), escalating to SIGKILL. */
export async function stopChild(child: ChildProcess, graceMs = 3000): Promise<number | null> {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode
  return await new Promise<number | null>((resolve) => {
    let settled = false
    let killWaitTimer: ReturnType<typeof setTimeout> | undefined
    const finish = (code: number | null) => {
      if (settled) return
      settled = true
      clearTimeout(graceTimer)
      if (killWaitTimer) clearTimeout(killWaitTimer)
      resolve(code)
    }
    const onExit = (code: number | null) => finish(code)
    child.once("exit", onExit)

    const graceTimer = setTimeout(() => {
      try {
        signalChildOrGroup(child, "SIGKILL")
      } catch {
        // already exited
      }
      if (child.exitCode !== null || child.signalCode !== null) {
        child.off("exit", onExit)
        finish(child.exitCode)
        return
      }
      killWaitTimer = setTimeout(() => {
        child.off("exit", onExit)
        finish(child.exitCode)
      }, 1000)
    }, graceMs)

    try {
      signalChildOrGroup(child, "SIGTERM")
    } catch {
      child.off("exit", onExit)
      finish(child.exitCode)
    }
  })
}

async function pickFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = createServer()
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port
      srv.close(() => resolve(port))
    })
  })
}

export interface ActualRunContext {
  readonly profile: string
  readonly previewProfile?: string
  readonly sbxCmd: ReadonlyArray<string>
  readonly serve?: boolean
  readonly serverUrl?: string
  readonly warmup?: boolean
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
  readonly default?: boolean
  readonly run: (ctx: ActualRunContext, cleanup: ActualCleanup) => Promise<ReadonlyArray<BenchmarkCaseResult>>
}

export interface SbxExecResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  readonly durationMs: number
}

const cleanupByCtx = new WeakMap<ActualRunContext, ActualCleanup>()
export const isNotFoundMessage = (out: string): boolean =>
  /(?:^|sbx:\s*)no sandbox named\b|profile\s+\S+\s+holds no reservation\b|\bno room is held\b/im.test(out)

/** Tracks created sandboxes, active child processes, and warm reservations for guaranteed teardown. */
export class ActualCleanup {
  private readonly ctx: ActualRunContext
  private readonly sandboxes = new Map<string, { readonly name: string; readonly profile: string }>()
  private readonly reserveKeys = new Set<string>()
  private readonly activeChildren = new Set<ChildProcess>()
  private readonly activeAborts = new Set<AbortController>()
  private readonly activeCalls = new Set<Promise<unknown>>()
  private serverStop: (() => Promise<void>) | null = null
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

  trackAbort(ac: AbortController): void {
    this.activeAborts.add(ac)
  }

  untrackAbort(ac: AbortController): void {
    this.activeAborts.delete(ac)
  }

  trackCall(p: Promise<unknown>): void {
    const settled = p.then(() => undefined, () => undefined)
    this.activeCalls.add(settled)
    void settled.finally(() => this.activeCalls.delete(settled))
  }

  trackServer(stop: () => Promise<void>): void {
    this.serverStop = stop
  }

  private sandboxKey(name: string, profile: string): string {
    return `${profile}\0${name}`
  }

  private formatSandboxLabel(entry: { readonly name: string; readonly profile: string }): string {
    return entry.profile === this.ctx.profile ? entry.name : `${entry.profile}/${entry.name}`
  }

  trackSandbox(name: string, profile = this.ctx.profile): void {
    this.sandboxes.set(this.sandboxKey(name, profile), { name, profile })
  }

  untrackSandbox(name: string, profile = this.ctx.profile): void {
    this.sandboxes.delete(this.sandboxKey(name, profile))
  }

  async releaseReserveKey(key: string, opts: { readonly allowDuringDispose?: boolean } = {}): Promise<boolean> {
    if (!this.reserveKeys.has(key)) return true
    if (this.ctx.dryRun) {
      this.reserveKeys.delete(key)
      return true
    }
    if (this.disposing && !opts.allowDuringDispose) return false
    this.ctx.log(`[actual] releasing warm reservation key=${key}...`)
    try {
      const res = await runSbx(this.ctx, ["reserve", "rm", "--key", key, "--json"], {
        timeoutMs: 150_000,
        ...(opts.allowDuringDispose ? { allowDuringDispose: true } : {}),
      })
      if (res.code === 0 || isNotFoundMessage(`${res.stderr}\n${res.stdout}`)) {
        this.reserveKeys.delete(key)
        return true
      }
      this.ctx.log(
        `[actual] warning: failed to release reserve key=${key} (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`,
      )
    } catch (err) {
      this.ctx.log(
        `[actual] warning: failed to release reserve key=${key}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    return false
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
      try {
        // Stop any in-flight benchmark child commands / HTTP calls first so none race past teardown.
        const children = [...this.activeChildren]
        if (children.length > 0) {
          await Promise.all(children.map((c) => stopChild(c, 500).catch(() => null)))
          this.activeChildren.clear()
        }
        if (this.activeAborts.size > 0) {
          for (const ac of this.activeAborts) {
            try {
              ac.abort()
            } catch {
              // ignore
            }
          }
          this.activeAborts.clear()
        }
        if (this.activeCalls.size > 0) {
          await Promise.race([Promise.allSettled([...this.activeCalls]), Bun.sleep(2000)])
        }

        if (this.ctx.dryRun) return
        if (!opts.fromSignal && hadFailure && this.ctx.keepOnFail) {
          if (this.sandboxes.size || this.reserveKeys.size) {
            const labels = [...this.sandboxes.values()].map((e) => this.formatSandboxLabel(e))
            this.ctx.log(
              `[actual] --keep-on-fail set; preserving sandboxes=[${labels.join(", ")}] reserveKeys=[${[...this.reserveKeys].join(", ")}]`,
            )
          }
          return
        }

        if (this.sandboxes.size > 0) {
          const entries = [...this.sandboxes.entries()]
          this.ctx.log(`[actual] cleaning up ${entries.length} sandbox(es)...`)
          const failedNames: string[] = []
          let nextIdx = 0
          const workers = Math.min(4, entries.length)
          await Promise.all(
            Array.from({ length: workers }, async () => {
              while (nextIdx < entries.length) {
                const [key, entry] = entries[nextIdx++]!
                const label = this.formatSandboxLabel(entry)
                try {
                  const res = await runSbx(this.ctx, ["rm", entry.name, "--force", "--json"], {
                    timeoutMs: 120_000,
                    allowDuringDispose: true,
                    profile: entry.profile,
                  })
                  if (res.code === 0 || isNotFoundMessage(`${res.stderr}\n${res.stdout}`)) {
                    this.sandboxes.delete(key)
                  } else {
                    failedNames.push(label)
                    this.ctx.log(
                      `[actual] warning: failed to remove sandbox ${label} (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`,
                    )
                  }
                } catch (err) {
                  failedNames.push(label)
                  this.ctx.log(
                    `[actual] warning: failed to remove sandbox ${label}: ${err instanceof Error ? err.message : String(err)}`,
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
            if (!(await this.releaseReserveKey(key, { allowDuringDispose: true }))) {
              failedKeys.push(key)
            }
          }
          if (failedKeys.length > 0) {
            this.ctx.log(`[actual] warning: reserve keys still remaining after cleanup: ${failedKeys.join(", ")}`)
          }
        }
      } finally {
        if (this.serverStop) {
          const stop = this.serverStop
          this.serverStop = null
          try {
            await stop()
          } catch {
            // best-effort server shutdown
          }
        }
      }
    })()

    return this.disposePromise
  }
}

/**
 * Track a warm reservation key for a suite and release it immediately once the suite
 * finishes (unless --keep-on-fail preserves failed suite state), so unused slots do not
 * carry over into subsequent suites.
 */
export async function runWithWarmReservation(
  ctx: ActualRunContext,
  cleanup: ActualCleanup,
  reserveKey: string,
  fn: () => Promise<ReadonlyArray<BenchmarkCaseResult>>,
): Promise<ReadonlyArray<BenchmarkCaseResult>> {
  if (ctx.warm) cleanup.trackReserveKey(reserveKey)
  let results: ReadonlyArray<BenchmarkCaseResult> | undefined
  try {
    results = await fn()
    return results
  } finally {
    if (ctx.warm) {
      const suiteFailed = results === undefined || results.some((r) => !r.passed)
      if (!(ctx.keepOnFail && suiteFailed)) {
        await cleanup.releaseReserveKey(reserveKey)
      }
    }
  }
}

export interface StartedBenchServer {
  readonly url: string
  readonly stop: () => Promise<void>
}

export async function startBenchServer(
  ctx: ActualRunContext,
  opts: { readonly timeoutMs?: number; readonly cleanup?: ActualCleanup } = {},
): Promise<StartedBenchServer> {
  const [bin, ...prefixArgs] = ctx.sbxCmd
  if (!bin) throw new Error("empty --sbx command")
  const port = await pickFreePort()
  const url = `http://127.0.0.1:${port}`
  if (ctx.dryRun) {
    ctx.log(`[dry-run] ${bin} ${[...prefixArgs, "serve", "--host", "127.0.0.1", "--port", String(port)].join(" ")}`)
    return { url, stop: async () => {} }
  }
  const child = spawn(bin, [...prefixArgs, "serve", "--host", "127.0.0.1", "--port", String(port)], {
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  })
  let stderr = ""
  child.stdout?.on("data", () => {})
  child.stderr?.on("data", (d) => {
    stderr = `${stderr}${String(d)}`.slice(-8192)
  })
  const stop = async () => {
    await stopChild(child, 3000)
  }
  opts.cleanup?.trackServer(stop)
  const deadline = Date.now() + (opts.timeoutMs ?? 20_000)
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`sbx serve exited early (code=${child.exitCode}, signal=${child.signalCode}): ${stderr.trim()}`)
    }
    try {
      const res = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1000) })
      if (res.ok) {
        ctx.log(`[actual] sbx serve listening on ${url}`)
        return { url, stop }
      }
    } catch {
      // server still starting
    }
    await Bun.sleep(50)
  }
  await stop()
  throw new Error(`sbx serve did not become ready at ${url} within ${opts.timeoutMs ?? 20_000}ms; stderr=${stderr.trim()}`)
}

export async function warmupCluster(ctx: ActualRunContext, cleanup: ActualCleanup): Promise<number> {
  const t0 = performance.now()
  const warmName = `bench-w-${ctx.runId}`
  ctx.log(`[actual] warming control plane & cluster (${warmName})...`)
  cleanup.trackSandbox(warmName)
  try {
    await runSbxJson(ctx, ["up", warmName, ...upExtraFlags(ctx)], { timeoutMs: 600_000 })
    const execRes = await runSbx(ctx, ["run", warmName, "--", "true"], { timeoutMs: 120_000 })
    if (execRes.code !== 0) {
      throw new Error(`warmup \`sbx run ${warmName} -- true\` exited ${execRes.code}: ${execRes.stderr.trim() || execRes.stdout.trim()}`)
    }
    await runSbxJson(ctx, ["rm", warmName, "--force", "--json"], { timeoutMs: 120_000 })
    cleanup.untrackSandbox(warmName)
  } catch (err) {
    throw new Error(`warmup failed: ${err instanceof Error ? err.message : String(err)}`)
  }
  const warmupMs = Math.round((performance.now() - t0) * 100) / 100
  ctx.log(`[actual] warmup complete in ${warmupMs}ms`)
  return warmupMs
}

export async function runSbx(
  ctx: ActualRunContext,
  args: ReadonlyArray<string>,
  opts: { readonly includeProfile?: boolean; readonly profile?: string; readonly timeoutMs?: number; readonly allowDuringDispose?: boolean } = {},
): Promise<SbxExecResult> {
  const targetProfile = opts.profile ?? ctx.profile
  const cleanup = cleanupByCtx.get(ctx)
  if (cleanup?.isDisposing && !opts.allowDuringDispose) {
    throw new Error(`aborted \`sbx ${args.join(" ")}\`: cleanup in progress`)
  }
  if (ctx.serverUrl) {
    const baseUrl = ctx.serverUrl.replace(/\/+$/, "")
    if (ctx.dryRun) {
      ctx.log(`[dry-run] POST ${baseUrl}/v1/run profile=${targetProfile} argv=${JSON.stringify([...args])}`)
      return { code: 0, stdout: "{}", stderr: "", durationMs: 0 }
    }
    const t0 = performance.now()
    const ac = new AbortController()
    const activeCleanup = cleanup && !opts.allowDuringDispose ? cleanup : null
    activeCleanup?.trackAbort(ac)
    let timer: ReturnType<typeof setTimeout> | undefined
    if (opts.timeoutMs) {
      timer = setTimeout(() => ac.abort(new Error(`timed out after ${opts.timeoutMs}ms`)), opts.timeoutMs)
    }
    const token = process.env.SBX_TOKEN?.trim()
    const execP = (async (): Promise<SbxExecResult> => {
      try {
        // Stream over /v1/run NDJSON rather than /v1/call so long-running commands receive 10s
        // server heartbeats instead of hitting Bun's ~300s fetch/idle headers timeout.
        const res = await fetch(`${baseUrl}/v1/run`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...(token ? { authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({ profile: targetProfile, argv: [...args] }),
          signal: ac.signal,
        })
        if (!res.ok) {
          const text = await res.text()
          const durationMs = performance.now() - t0
          let parsed: { exit?: unknown; stdout?: unknown; stderr?: unknown; error?: unknown } = {}
          try {
            parsed = text ? (JSON.parse(text) as typeof parsed) : {}
          } catch {
            return { code: 1, stdout: "", stderr: text, durationMs }
          }
          return {
            code: typeof parsed.exit === "number" ? parsed.exit : 1,
            stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
            stderr:
              typeof parsed.stderr === "string" && parsed.stderr
                ? parsed.stderr
                : typeof parsed.error === "string"
                  ? parsed.error
                  : text,
            durationMs,
          }
        }

        let stdout = ""
        let stderr = ""
        let streamError: string | undefined
        let exit: number | undefined
        const takeLine = (line: string) => {
          const trimmed = line.trim()
          if (!trimmed) return
          let ev: { out?: unknown; err?: unknown; error?: unknown; exit?: unknown }
          try {
            ev = JSON.parse(trimmed) as typeof ev
          } catch {
            return
          }
          if (typeof ev.out === "string") stdout += ev.out
          if (typeof ev.err === "string") stderr += ev.err
          if (typeof ev.error === "string") streamError = ev.error
          if (typeof ev.exit === "number") exit = ev.exit
        }

        if (res.body) {
          const decoder = new TextDecoder()
          let pending = ""
          for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
            pending += decoder.decode(chunk, { stream: true })
            let at: number
            while ((at = pending.indexOf("\n")) >= 0) {
              takeLine(pending.slice(0, at))
              pending = pending.slice(at + 1)
            }
          }
          for (const line of `${pending}${decoder.decode()}`.split("\n")) takeLine(line)
        } else {
          for (const line of (await res.text()).split("\n")) takeLine(line)
        }

        const durationMs = performance.now() - t0
        if (streamError !== undefined) {
          return {
            code: exit ?? 1,
            stdout,
            stderr: stderr ? `${stderr}\n${streamError}` : streamError,
            durationMs,
          }
        }
        if (exit === undefined) {
          return {
            code: 1,
            stdout,
            stderr: stderr || "stream ended without exit code",
            durationMs,
          }
        }
        return { code: exit, stdout, stderr, durationMs }
      } catch (err) {
        if (ac.signal.aborted && opts.timeoutMs && String(ac.signal.reason ?? "").includes("timed out")) {
          throw new Error(`sbx ${args.join(" ")} timed out after ${opts.timeoutMs}ms`)
        }
        throw err
      } finally {
        if (timer) clearTimeout(timer)
        activeCleanup?.untrackAbort(ac)
      }
    })()
    activeCleanup?.trackCall(execP)
    return await execP
  }
  const [bin, ...prefixArgs] = ctx.sbxCmd
  if (!bin) throw new Error("empty --sbx command")
  const fullArgs = [...prefixArgs, ...(opts.includeProfile === false ? [] : ["-p", targetProfile]), ...args]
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
    let killTimer: ReturnType<typeof setTimeout> | undefined
    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        try {
          signalChildOrGroup(child, "SIGTERM")
        } catch {
          // ignore
        }
        killTimer = setTimeout(() => {
          try {
            signalChildOrGroup(child, "SIGKILL")
          } catch {
            // ignore
          }
        }, 500)
        killTimer.unref?.()
        reject(new Error(`sbx ${args.join(" ")} timed out after ${opts.timeoutMs}ms`))
      }, opts.timeoutMs)
    }
    child.stdout.on("data", (d) => (stdout += String(d)))
    child.stderr.on("data", (d) => (stderr += String(d)))
    child.on("error", (err) => {
      if (timer) clearTimeout(timer)
      if (killTimer) clearTimeout(killTimer)
      activeCleanup?.untrackChild(child)
      reject(err)
    })
    child.on("close", (code) => {
      if (timer) clearTimeout(timer)
      if (killTimer) clearTimeout(killTimer)
      activeCleanup?.untrackChild(child)
      resolveDone({ code: code ?? 1, stdout, stderr, durationMs: performance.now() - t0 })
    })
  })
}

export async function runSbxJson<T = Record<string, unknown>>(
  ctx: ActualRunContext,
  args: ReadonlyArray<string>,
  opts: { readonly includeProfile?: boolean; readonly profile?: string; readonly timeoutMs?: number } = {},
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
