/**
 * When a control plane reads its database (its people, profiles and the team's settings), and how
 * long what it read is good for:
 *
 *   - older than half of `freshMs`: read again in the background, while requests go on with it;
 *   - older than `freshMs` (nobody asked for a while): a request waits for a read, `deadlineMs` at most;
 *   - reads fail: the last good one is used until it is `staleMs` old, and then nobody is signed in
 *     (`stale`). They are tried again by themselves, each time after a longer wait;
 *   - something was changed (`changed`): nothing asked after that is answered by a read that began
 *     before it. What was asked before it goes by the read it needed then (`need`), so that no
 *     number of changes, one after the other, keeps a request waiting or turns it away.
 *
 * One read at a time, and none that is waited for without end. What it says, it says when that
 * changes: that reads fail, that nobody is signed in for it, that they work again.
 */
import { within } from "../core/within.ts"

export interface ReaderOptions {
  /** One read, and taking it: what `read` gives is only taken when it came in time. */
  readonly read: () => Promise<(left: number) => Promise<void>>
  readonly freshMs: number
  readonly staleMs?: number
  readonly deadlineMs?: number
  /** The wait after the first failed read, doubled after each one more, up to `retryMostMs`. */
  readonly retryMs?: number
  readonly retryMostMs?: number
  /** Where it is read from, for what is said. */
  readonly from: string
  readonly say: (line: string) => void
}

export interface Reader {
  /** Read now, or wait for the read under way; nothing while it waits to try a failed one again. */
  readonly refresh: () => Promise<void>
  /** A read that begins from now on. */
  readonly reread: () => Promise<void>
  /** Something was changed: what was read before is used for nothing asked from now on, and this waits for a read. Says which (`need`). */
  readonly changed: () => Promise<number>
  /** The first read, by its number, that knows of every change made until now. */
  readonly need: () => number
  /** Before a request is answered that needs this read, or one after it. */
  readonly fresh: (need?: number) => Promise<void>
  /** What was read is too old, or from before the read that is needed: nobody is signed in by it. */
  readonly stale: (need?: number) => boolean
  /** The last read failed. */
  readonly failing: () => boolean
  readonly stop: () => void
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))
const seconds = (ms: number) => `${Math.round(ms / 1000)}s`

/** `work`, never twice at once: whoever asks while it runs waits for one more, which begins after they asked. */
export const oneAtATime = <A>(work: () => Promise<A>): (() => Promise<A>) => {
  let running: Promise<A> | undefined
  let next: Promise<A> | undefined
  const run = (): Promise<A> => {
    if (!running) return (running = work().finally(() => (running = undefined)))
    return (next ??= running
      .catch(() => {})
      .then(() => {
        next = undefined
        return run()
      }))
  }
  return run
}

export const reader = (options: ReaderOptions): Reader => {
  const { freshMs, from, say } = options
  const staleMs = options.staleMs ?? 120_000
  const deadlineMs = options.deadlineMs ?? 10_000
  const retryMs = options.retryMs ?? 500
  const retryMostMs = options.retryMostMs ?? 15_000

  /** Reads are numbered as they begin: `good` is the last that was taken, `needed` the first that may be used. */
  let started = 0
  let good = 0
  let needed = 1
  /** When the last good one began: what is served is at least as new as that. */
  let readAt = 0
  let failures = 0
  let failedSince = 0
  let saidStale = false
  let stopped = false
  let loading: Promise<void> | undefined
  let next: Promise<void> | undefined
  /** The wait before a failed read is tried again, and that read. */
  let retry: { readonly done: Promise<void>; readonly drop: () => void } | undefined

  const age = () => Date.now() - readAt
  const stale = (need = needed) => good < need || age() > Math.max(staleMs, freshMs) || (freshMs === 0 && failures > 0)

  const later = () => {
    retry?.drop()
    const most = Math.min(retryMostMs, retryMs * 2 ** Math.min(failures - 1, 20))
    let done = () => {}
    // Not all at one moment, where several wait for the same database.
    const timer = setTimeout(
      () => {
        retry = undefined
        void load().then(done)
      },
      most * (0.5 + Math.random() / 2),
    )
    timer.unref?.()
    retry = {
      done: new Promise<void>((ready) => (done = ready)),
      drop: () => {
        clearTimeout(timer)
        retry = undefined
        done()
      },
    }
  }

  const load = (): Promise<void> => {
    if (stopped) return Promise.resolve()
    loading ??= (async () => {
      const mine = ++started
      const began = Date.now()
      try {
        const take = await within(deadlineMs, "it was not read", options.read)
        await take(Math.max(began + deadlineMs - Date.now(), deadlineMs / 10))
        good = mine
        readAt = began
        if (failures) say(`what is kept in ${from} is read again, after ${seconds(Date.now() - failedSince)}`)
        failures = 0
        saidStale = false
        retry?.drop()
      } catch (cause) {
        if (!failures++) {
          failedSince = began
          say(`what is kept in ${from} was not read, and is tried again until it is: ${text(cause)}. What was read last is used until it is ${seconds(Math.max(staleMs, freshMs))} old`)
        }
        if (stale() && !saidStale) {
          saidStale = true
          say(`nobody is signed in until what is kept in ${from} is read again: ${text(cause)}`)
        }
        if (!stopped) later()
      } finally {
        loading = undefined
      }
    })()
    return loading
  }

  const refresh = () => (retry ? Promise.resolve() : load())
  const reread = (): Promise<void> => {
    if (!loading) return load()
    next ??= loading.then(() => {
      next = undefined
      return load()
    })
    return next
  }
  /** That read or one after it: the one under way when it is, else another. */
  const caughtUp = (need: number) => (loading && started >= need ? loading : reread())
  const changed = async () => {
    const need = (needed = started + 1)
    await caughtUp(need)
    return need
  }

  const fresh = async (need = needed): Promise<void> => {
    if (freshMs === 0) return reread()
    if (good >= need && age() <= (failures ? Math.max(staleMs, freshMs) : freshMs)) {
      if (age() > freshMs / 2) void refresh()
      return
    }
    const wait = async () => {
      if (!retry) await caughtUp(need)
      // One that failed is tried once more before anyone is turned away; after that they are, at once.
      if (stale(need) && failures === 1 && retry) await retry.done
    }
    await within(deadlineMs, "it was not read", wait).catch(() => {})
  }

  return {
    refresh,
    reread,
    changed,
    need: () => needed,
    fresh,
    stale,
    failing: () => failures > 0,
    stop: () => {
      stopped = true
      retry?.drop()
    },
  }
}
