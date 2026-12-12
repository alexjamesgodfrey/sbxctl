/**
 * Internal shared helpers for the `nitro` provider modules.
 */
import { readDiskCache, writeDiskCache } from "../../core/aws-sigv4.ts"
import { SbxError } from "../../core/provider.ts"

export type KubeObject = Record<string, any>

export const fail = (message: string) => new SbxError({ message })

export const lastLine = (text: string) => text.trim().split("\n").pop() ?? ""

export const settled = <T>(
  promise: Promise<T>,
): Promise<{ readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown }> =>
  promise.then(
    (value) => ({ ok: true as const, value }),
    (error) => ({ ok: false as const, error }),
  )

export const k8sName = (raw: string): string =>
  raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "")

export const escapeJsonPointer = (seg: string): string => seg.replaceAll("~", "~0").replaceAll("/", "~1")

const TEXT_ENCODER = new TextEncoder()

export const toBytes = (data: unknown): Uint8Array => {
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  return typeof data === "string" ? TEXT_ENCODER.encode(data) : new Uint8Array(0)
}

export const combineSignals = (
  signal?: AbortSignal,
  timeoutMs?: number,
): { readonly signal?: AbortSignal; readonly cleanup: () => void } => {
  if (!signal && timeoutMs === undefined) return { cleanup: () => {} }
  if (!signal) {
    const timed = AbortSignal.timeout(timeoutMs!)
    return { signal: timed, cleanup: () => {} }
  }
  if (timeoutMs === undefined) return { signal, cleanup: () => {} }
  const ac = new AbortController()
  const onAbort = () => ac.abort(signal.reason)
  if (signal.aborted) ac.abort(signal.reason)
  else signal.addEventListener("abort", onAbort, { once: true })
  const timer = setTimeout(() => ac.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")), timeoutMs)
  timer.unref?.()
  return {
    signal: ac.signal,
    cleanup: () => {
      clearTimeout(timer)
      signal.removeEventListener("abort", onAbort)
    },
  }
}

export const sleepAbortable = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    if (signal?.aborted || ms <= 0) return resolve()
    const onAbort = () => {
      clearTimeout(t)
      resolve()
    }
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    t.unref?.()
    signal?.addEventListener("abort", onAbort, { once: true })
  })

/** Stream UTF-8 `\n`-delimited lines (including trailing line on EOF); returning `true` cancels and stops. */
export const readStreamLines = async (
  body: ReadableStream<Uint8Array>,
  onLine: (line: string) => boolean | void,
  opts?: {
    readonly signal?: AbortSignal
    readonly maxLineChars?: number
    readonly onTooLong?: (max: number) => Error
    readonly swallowAbort?: boolean
  },
): Promise<void> => {
  const reader = body.getReader()
  const decoder = new TextDecoder("utf-8")
  const signal = opts?.signal
  const onAbort = () => {
    void reader.cancel().catch(() => undefined)
  }
  if (signal?.aborted) onAbort()
  else signal?.addEventListener("abort", onAbort, { once: true })

  let buf = ""
  let stopped = false
  let reachedEof = false
  try {
    while (!stopped) {
      const { value, done } = await reader.read()
      if (value && value.length > 0) {
        buf += decoder.decode(value, { stream: true })
        if (opts?.maxLineChars && buf.length > opts.maxLineChars) {
          throw opts.onTooLong ? opts.onTooLong(opts.maxLineChars) : new Error(`stream line exceeded ${opts.maxLineChars} chars`)
        }
        let nl = buf.indexOf("\n")
        while (nl >= 0) {
          const line = buf.slice(0, nl).trim()
          buf = buf.slice(nl + 1)
          if (line && onLine(line)) {
            stopped = true
            break
          }
          nl = buf.indexOf("\n")
        }
      }
      if (done && !stopped) {
        reachedEof = true
        const tail = `${buf}${decoder.decode()}`.trim()
        if (tail) onLine(tail)
        break
      }
    }
  } catch (cause) {
    if (!opts?.swallowAbort || !signal?.aborted) throw cause
  } finally {
    signal?.removeEventListener("abort", onAbort)
    if (!reachedEof) await reader.cancel().catch(() => undefined)
    try {
      reader.releaseLock()
    } catch {
      // ignore
    }
  }
}

export interface DiskTtlEntry<T> {
  readonly value?: T
  readonly cachedAt?: number
}

export const readTtlJson = <T>(
  enabled: boolean,
  filePath: string,
  ttlMs: number,
  maxAgeMs?: number,
  nowMs = Date.now(),
): { readonly value: T; readonly cachedAt: number } | null => {
  if (!enabled) return null
  const raw = readDiskCache<DiskTtlEntry<T>>(filePath)
  if (
    raw?.value !== undefined &&
    typeof raw.cachedAt === "number" &&
    nowMs - raw.cachedAt < ttlMs &&
    (maxAgeMs === undefined || nowMs - raw.cachedAt <= maxAgeMs)
  ) {
    return { value: raw.value, cachedAt: raw.cachedAt }
  }
  return null
}

export const writeTtlJson = <T>(enabled: boolean, filePath: string, value: T, nowMs = Date.now()): void => {
  if (!enabled) return
  writeDiskCache(filePath, { value, cachedAt: nowMs })
}
