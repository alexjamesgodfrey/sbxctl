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
import type { Store } from "./state.ts"

export interface RequestContext {
  readonly env: Readonly<Record<string, string | undefined>>
  readonly stdin?: string
  readonly stdout: string[]
  readonly stderr: string[]
  quiet?: boolean
  readonly root?: Root
  readonly store?: Store
  readonly sessionSearchStore?: (url?: string, stateDir?: string) => SessionSearchStore
  readonly telemetryStore?: (url?: string, retentionHours?: number) => TelemetryStore
}

const storage = new AsyncLocalStorage<RequestContext>()

export const currentRequestContext = (): RequestContext | undefined => storage.getStore()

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
      const target = ctx.quiet ? ctx.stderr : ctx.stdout
      target.push(`${format(...args)}\n`)
      return
    }
    origLog(...args)
  }

  console.error = (...args: unknown[]) => {
    const ctx = storage.getStore()
    if (ctx) {
      ctx.stderr.push(`${format(...args)}\n`)
      return
    }
    origError(...args)
  }

  console.warn = (...args: unknown[]) => {
    const ctx = storage.getStore()
    if (ctx) {
      ctx.stderr.push(`${format(...args)}\n`)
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
      ctx.stdout.push(chunkToText(chunk, encoding))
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
      ctx.stderr.push(chunkToText(chunk, encoding))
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

/** Execute `fn` inside an isolated request context with captured stdout/stderr and scoped env/stdin. */
export const withRequestContext = async <A>(ctx: RequestContext, fn: () => Promise<A>): Promise<A> => {
  if (activeCount++ === 0) installCapture()
  try {
    return await storage.run(ctx, fn)
  } finally {
    if (--activeCount === 0) restoreCapture()
  }
}
