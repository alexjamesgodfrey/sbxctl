/**
 * Per-request execution context for in-process control-plane commands.
 *
 * `sbx serve` handles one-shot `/v1/call` requests in-process instead of spawning a fresh Bun
 * process per call. AsyncLocalStorage isolates each concurrent request's identity env vars,
 * stdin, stdout/stderr capture, resolved configuration root, and warm SQL/state stores.
 */
import { AsyncLocalStorage } from "node:async_hooks"
import { Buffer } from "node:buffer"
import { format } from "node:util"
import type { TelemetryStore } from "../control/telemetry-db.ts"
import type { SessionSearchStore } from "../sessions/sql.ts"
import type { Root } from "./config.ts"
import type { Sandbox, Store } from "./state.ts"

export interface RequestContext {
  readonly env: Readonly<Record<string, string | undefined>>
  readonly stdin?: string
  /** What it printed, where nobody takes it as it comes (`onStdout`, `onStderr`). */
  readonly stdout: string[]
  readonly stderr: string[]
  quiet?: boolean
  readonly root?: Root
  readonly store?: Store
  readonly sessionSearchStore?: (url?: string, stateDir?: string) => SessionSearchStore
  readonly telemetryStore?: (url?: string, retentionHours?: number) => TelemetryStore
  /** Request-scoped in-process lock map (`scopeHeld()` in `shared.ts`). */
  readonly scope?: object
  /** Optional streaming callbacks for `/v1/run` in-process control calls. */
  readonly onStdout?: (chunk: string) => void
  readonly onStderr?: (chunk: string) => void
  readonly onBootEvent?: (event: string) => void
  readonly onCreated?: (sandbox: Sandbox, firstBoot: boolean) => void
  /** Non-persisted per-request context passed to plugins for this request only. */
  readonly requestContext?: Readonly<Record<string, string>>
}

const storage = new AsyncLocalStorage<RequestContext>()

export const currentRequestContext = (): RequestContext | undefined => storage.getStore()

/** Emit a boot timing/status event (`ev:...`) into the active in-process request stream, if any. */
export const emitControlBootEvent = (event: string): void => {
  const sink = storage.getStore()?.onBootEvent
  if (!sink || !event) return
  try {
    sink(event)
  } catch {
    // Sink failures must never abort a sandbox boot.
  }
}

/** Emit an early created/waking sandbox snapshot into the active in-process request stream, if any. */
export const emitControlCreated = (sandbox: Sandbox, firstBoot: boolean): void => {
  const sink = storage.getStore()?.onCreated
  if (!sink) return
  try {
    sink(sandbox, firstBoot)
  } catch {
    // Sink failures must never abort a sandbox boot.
  }
}

/**
 * Run `fn` inside an ALS child frame with `quiet: true` so `console.log` and
 * `process.stdout.write` route to `stderr` across awaits for this request without mutating sibling requests.
 */
export const runWithQuietStdout = <A>(fn: () => A): A | undefined => {
  const ctx = storage.getStore()
  if (!ctx) return undefined
  return storage.run({ ...ctx, quiet: true }, fn)
}

export const currentSandboxRequestContext = (): Readonly<Record<string, string>> | undefined => {
  const ctx = storage.getStore()?.requestContext
  if (ctx) return ctx
  const raw = envOf("SBX_REQUEST_CONTEXT")
  if (!raw) return undefined
  try {
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, string>
  } catch {
    return undefined
  }
  return undefined
}

/** Read an environment variable, preferring the active in-process request's overrides. */
export const envOf = (name: string): string | undefined => {
  const ctx = storage.getStore()
  if (ctx && Object.hasOwn(ctx.env, name)) return ctx.env[name]
  return process.env[name]
}

/** Snapshot of process.env merged with the active in-process request's env overrides. */
export const currentEnv = (): Record<string, string | undefined> => {
  const ctx = storage.getStore()
  if (!ctx) return { ...process.env }
  const merged: Record<string, string | undefined> = { ...process.env, ...ctx.env }
  for (const key of Object.keys(merged)) {
    if (merged[key] === undefined) delete merged[key]
  }
  return merged
}

/** Read stdin text for the active command, using the request body when running in-process. */
export const readStdinText = async (): Promise<string> => {
  const ctx = storage.getStore()
  if (ctx) return ctx.stdin ?? ""
  return Bun.stdin.text()
}

let activeCount = 0
let savedLog: typeof console.log | undefined
let savedError: typeof console.error | undefined
let savedWarn: typeof console.warn | undefined
let savedStdoutWrite: typeof process.stdout.write | undefined
let savedStderrWrite: typeof process.stderr.write | undefined

const chunkToText = (chunk: string | Uint8Array, encoding?: BufferEncoding | ((err?: Error | null) => void)) =>
  typeof chunk === "string"
    ? chunk
    : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString(typeof encoding === "string" ? encoding : "utf8")

/** What is handed over as it comes is not kept too: a command may print more than fits in memory. */
const keep = (kept: string[], handOver: ((text: string) => void) | undefined, text: string) => {
  if (handOver) handOver(text)
  else kept.push(text)
}

const installCapture = () => {
  savedLog = console.log
  savedError = console.error
  savedWarn = console.warn
  savedStdoutWrite = process.stdout.write
  savedStderrWrite = process.stderr.write

  const origLog = savedLog
  const origError = savedError
  const origWarn = savedWarn
  const origStdout = savedStdoutWrite
  const origStderr = savedStderrWrite

  console.log = (...args: unknown[]) => {
    const ctx = storage.getStore()
    if (ctx) {
      const line = `${format(...args)}\n`
      if (ctx.quiet) {
        keep(ctx.stderr, ctx.onStderr, line)
      } else {
        keep(ctx.stdout, ctx.onStdout, line)
      }
      return
    }
    origLog(...args)
  }

  console.error = (...args: unknown[]) => {
    const ctx = storage.getStore()
    if (ctx) {
      const line = `${format(...args)}\n`
      keep(ctx.stderr, ctx.onStderr, line)
      return
    }
    origError(...args)
  }

  console.warn = (...args: unknown[]) => {
    const ctx = storage.getStore()
    if (ctx) {
      const line = `${format(...args)}\n`
      keep(ctx.stderr, ctx.onStderr, line)
      return
    }
    origWarn(...args)
  }

  process.stdout.write = ((...args: [
    chunk: string | Uint8Array,
    encoding?: BufferEncoding | ((err?: Error | null) => void),
    cb?: (err?: Error | null) => void,
  ]) => {
    const ctx = storage.getStore()
    if (ctx) {
      const [chunk, encoding, cb] = args
      const text = chunkToText(chunk, encoding)
      if (ctx.quiet) {
        keep(ctx.stderr, ctx.onStderr, text)
      } else {
        keep(ctx.stdout, ctx.onStdout, text)
      }
      const done = typeof encoding === "function" ? encoding : cb
      done?.()
      return true
    }
    return (origStdout as (...a: unknown[]) => boolean).apply(process.stdout, args)
  }) as typeof process.stdout.write

  process.stderr.write = ((...args: [
    chunk: string | Uint8Array,
    encoding?: BufferEncoding | ((err?: Error | null) => void),
    cb?: (err?: Error | null) => void,
  ]) => {
    const ctx = storage.getStore()
    if (ctx) {
      const [chunk, encoding, cb] = args
      const text = chunkToText(chunk, encoding)
      keep(ctx.stderr, ctx.onStderr, text)
      const done = typeof encoding === "function" ? encoding : cb
      done?.()
      return true
    }
    return (origStderr as (...a: unknown[]) => boolean).apply(process.stderr, args)
  }) as typeof process.stderr.write
}

const restoreCapture = () => {
  if (savedLog) console.log = savedLog
  if (savedError) console.error = savedError
  if (savedWarn) console.warn = savedWarn
  if (savedStdoutWrite) process.stdout.write = savedStdoutWrite
  if (savedStderrWrite) process.stderr.write = savedStderrWrite
  savedLog = undefined
  savedError = undefined
  savedWarn = undefined
  savedStdoutWrite = undefined
  savedStderrWrite = undefined
}

const isPromiseLike = (value: unknown): value is PromiseLike<unknown> =>
  (typeof value === "object" || typeof value === "function") && value !== null && typeof (value as { then?: unknown }).then === "function"

/**
 * Execute `fn` (sync or async) inside an isolated request context with captured stdout/stderr and
 * scoped env/stdin. Restores global console/stdio hooks when all concurrent scopes finish.
 */
export const runInRequestContext = <A>(ctx: RequestContext, fn: () => A): A => {
  if (activeCount++ === 0) installCapture()
  const release = () => {
    if (--activeCount === 0) restoreCapture()
  }
  try {
    const out = storage.run(ctx, fn)
    if (isPromiseLike(out)) {
      return Promise.resolve(out).finally(release) as A
    }
    release()
    return out
  } catch (err) {
    release()
    throw err
  }
}

/** Execute `fn` inside an isolated request context with captured stdout/stderr and scoped env/stdin. */
export const withRequestContext = async <A>(ctx: RequestContext, fn: () => Promise<A>): Promise<A> =>
  await runInRequestContext(ctx, fn)
