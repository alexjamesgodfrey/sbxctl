/**
 * Requests that wait on a board (`GET /events?wait=`, `GET /me/inbox/events?wait=`), answered as
 * soon as there is something to answer.
 *
 * `@vercel/board` holds such a request by asking SQLite again and again, up to 2 s apart, for each
 * request on its own. Here one small question per board stands in for all of them: which rows came
 * into its log since the last look. It is asked at once after a write that passed through this
 * process, and every `LOOK_MS` for what another process or the board's own timers wrote. A request
 * that a new row may concern asks the board again, the way its caller would: with the permissions
 * and channel scopes of that moment, and from the cursor of its own last look.
 *
 * This only decides when to ask, never what to answer. Where the log can't be read this way (a
 * board in memory, a file that doesn't open, tables of another shape), the board holds the request
 * itself, as it did before.
 */
import { readdirSync } from "node:fs"
import { join } from "node:path"
import type { DatabaseSync, StatementSync } from "node:sqlite"

/** How often the log is looked at while someone waits, for what did not pass through this process. */
const LOOK_MS = 1_000
/** How often a waiting request asks the board again though no row came. */
const RECHECK_MS = 30_000
/** The board's own limit for `wait`, in seconds. Past it the board says what is wrong. */
const MAX_WAIT_S = 300
/** This many requests ask the board again at a time, so that a post to a board many wait on leaves room for others. */
const ASKING = 16
/** A look that moved its cursor this far without an event may have ended at the end of a page: it goes on at once. */
const PAGE = 50
const ROWS = 500

/** What one reader wrote for itself (its inbox, what it follows) is in sessions of this name, which end in its actor. */
const READERS = "board-readers\u001f"

interface Waiter {
  /** Something came since the last look began. */
  news: boolean
  readonly concerns: (session: string) => boolean
  wake: () => void
}

/** One board's log, looked at for everyone who waits on it. */
export class BoardLog {
  private db: DatabaseSync | undefined
  private rows: StatementSync | undefined
  private newest: StatementSync | undefined
  private last = 0
  private timer: ReturnType<typeof setInterval> | undefined
  private closed = false
  private readonly waiters = new Set<Waiter>()
  private asking = 0
  private readonly queue: Array<() => void> = []

  /** `dir` is where the board keeps its file; null for a board in memory. */
  constructor(private readonly dir: string | null) {}

  /** Whether whoever waits here is woken: the log can be looked at. */
  open(): boolean {
    if (this.db) return true
    if (this.closed || !this.dir) return false
    try {
      const files = readdirSync(this.dir).filter((name) => name.endsWith(".db"))
      if (files.length !== 1) return false
      // The same SQLite the board uses: two copies of it on one file undo each other's locks.
      const { DatabaseSync: Database } = process.getBuiltinModule("node:sqlite")
      this.db = new Database(join(this.dir, files[0]!), { readOnly: true })
      this.rows = this.db.prepare(`select rowid as at, session_id as session from a2_events where rowid > ? order by rowid limit ${ROWS}`)
      this.newest = this.db.prepare("select coalesce(max(rowid), 0) as at from a2_events")
      return true
    } catch {
      this.release()
      return false
    }
  }

  private release() {
    const db = this.db
    this.db = this.rows = this.newest = undefined
    try {
      db?.close()
    } catch {}
  }

  private hasUnreadableDb(): boolean {
    if (!this.dir) return false
    try {
      return readdirSync(this.dir).some((name) => name.endsWith(".db"))
    } catch {
      return false
    }
  }

  /** Wait on this log from now on. Always returns a waiter, even for in-memory or unreadable logs. */
  enter(concerns: Waiter["concerns"]): Waiter {
    if (this.waiters.size === 0) {
      if (this.open()) {
        try {
          this.last = Number(this.newest!.get()!.at)
        } catch {
          this.release()
        }
      }
      this.timer = setInterval(() => this.look(false), LOOK_MS)
      this.timer.unref?.()
    }
    const waiter: Waiter = { news: false, concerns, wake: () => {} }
    this.waiters.add(waiter)
    return waiter
  }

  leave(waiter: Waiter) {
    this.waiters.delete(waiter)
    if (this.waiters.size > 0) return
    clearInterval(this.timer)
    this.timer = undefined
  }

  /** Read what came into the log, and wake whom it may concern. */
  look(localWrite = false) {
    if (this.waiters.size === 0) return
    if (!this.db) {
      if (this.dir && this.open()) {
        try {
          this.last = Number(this.newest!.get()!.at)
        } catch {
          this.release()
        }
        for (const waiter of [...this.waiters]) {
          waiter.news = true
          waiter.wake()
        }
        return
      }
      if (localWrite || this.hasUnreadableDb()) {
        for (const waiter of [...this.waiters]) {
          waiter.news = true
          waiter.wake()
        }
      }
      return
    }
    let sessions: Set<string> | null
    try {
      const rows = this.rows!.all(this.last)
      const newest = Number(this.newest!.get()!.at)
      // More than one read takes, or fewer rows than there were: whoever waits looks for itself.
      sessions = rows.length === ROWS || newest < this.last ? null : new Set(rows.map((row) => String(row.session)))
      this.last = sessions ? Number(rows.at(-1)?.at ?? this.last) : newest
    } catch {
      this.lose()
      return
    }
    if (sessions?.size === 0) return
    for (const waiter of [...this.waiters]) {
      if (sessions && ![...sessions].some(waiter.concerns)) continue
      waiter.news = true
      waiter.wake()
    }
  }

  private lose() {
    this.release()
    for (const waiter of [...this.waiters]) {
      waiter.news = true
      waiter.wake()
    }
  }

  /** Until something came for `waiter`, `ms` passed, or `signal` stopped it. */
  sleep(waiter: Waiter, ms: number, signal: AbortSignal): Promise<void> {
    if (waiter.news || this.closed || signal.aborted || ms <= 0) return Promise.resolve()
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer)
        signal.removeEventListener("abort", done)
        waiter.wake = () => {}
        resolve()
      }
      const timer = setTimeout(done, ms)
      signal.addEventListener("abort", done, { once: true })
      waiter.wake = done
    })
  }

  /** Run `ask` when fewer than `ASKING` others do. */
  async turn<T>(ask: () => Promise<T>): Promise<T> {
    if (this.asking >= ASKING) await new Promise<void>((resolve) => this.queue.push(resolve))
    else this.asking++
    try {
      return await ask()
    } finally {
      const next = this.queue.shift()
      if (next) next()
      else this.asking--
    }
  }

  /** Before the board closes its own file. Whoever waits is let go. */
  close() {
    this.closed = true
    this.release()
    clearInterval(this.timer)
    this.timer = undefined
    for (const waiter of [...this.waiters]) {
      waiter.wake()
    }
  }

  get isClosed() {
    return this.closed
  }
}

const INBOX = "/me/inbox/events"

/**
 * On an answer of `/events`: a wait here hears of a post at once. A guest that finds it may hold one
 * request where it would otherwise ask several times a second (`board_wait`, plugins/board/guest/mcp.py).
 */
const WAKES = "x-sbx-board-wakes"
export const saysItWakes = (answer: Response): Response => {
  const headers = new Headers(answer.headers)
  headers.set(WAKES, "1")
  return new Response(answer.body, { status: answer.status, headers })
}

/** The seconds `request` asks the board at `base` to hold it for, when it is one to hold here; else null, and the board answers it as it is. */
export const heldFor = (request: Request, base: string): number | null => {
  if (request.method !== "GET" || (request.headers.get("accept") ?? "").includes("text/event-stream")) return null
  const { pathname, searchParams: params } = new URL(request.url)
  if (pathname !== `${base}/events` && pathname !== `${base}${INBOX}`) return null
  const waits = params.getAll("wait")
  if (waits.length !== 1 || !/^\d+(\.\d+)?$/.test(waits[0]!) || params.has("last") || params.getAll("after").length > 1) return null
  const seconds = Number(waits[0])
  return seconds > 0 && seconds <= MAX_WAIT_S ? seconds : null
}

export interface HoldOptions {
  readonly log: BoardLog
  readonly request: Request
  readonly seconds: number
  /** The caller's actor id, or (not `exact`) how it begins: what the board keeps for this reader alone concerns it, what it keeps for others doesn't. */
  readonly actor: { readonly id: string; readonly exact: boolean }
  /** Answer a request as the board does now, for this caller. */
  readonly ask: (request: Request) => Promise<Response>
}

/** Hold `request` until the board has something for it, or its time is over. */
export const hold = async ({ log, request, seconds, actor, ask }: HoldOptions): Promise<Response> => {
  const deadline = Date.now() + seconds * 1000
  const { signal } = request
  const url = new URL(request.url)
  const inbox = url.pathname.endsWith(INBOX)
  const own = `:${actor.id}`.toLowerCase()
  const isOwn = (session: string) => (actor.exact ? session.toLowerCase().endsWith(own) : session.toLowerCase().includes(own))
  const waiter = log.enter((session) => !session.startsWith(READERS) || (inbox && isOwn(session)))

  const headers = new Headers(request.headers)
  const asked = (path: URL) => ask(new Request(path.toString(), { headers, signal }))
  /** Milliseconds until the caller's earliest snooze ends (capped to RECHECK_MS), or null when none are snoozed. */
  const nextSnoozeMs = async (): Promise<number | null> => {
    const list = new URL(url)
    list.pathname = list.pathname.replace(/\/events$/, "")
    list.search = "?snoozed=true&limit=50"
    const answer = await asked(list)
    if (!answer.ok) return 500
    const { items } = (await answer.json()) as { items?: Array<{ snoozed?: string | null }> }
    if (!Array.isArray(items) || items.length === 0) return null
    let earliest = Infinity
    for (const item of items) {
      if (typeof item?.snoozed !== "string") continue
      const at = Date.parse(item.snoozed)
      if (Number.isFinite(at) && at < earliest) earliest = at
    }
    return Number.isFinite(earliest) ? Math.max(25, Math.min(RECHECK_MS, earliest - Date.now() + 25)) : 500
  }

  url.searchParams.delete("wait")
  let snoozeChecked = !inbox
  let snoozeMs: number | null = null
  /** The last look's answer: nothing yet, and the cursor to go on from. */
  let quiet: (() => Response) | undefined
  try {
    for (;;) {
      if (waiter.news) snoozeChecked = !inbox
      waiter.news = false
      const answer = await log.turn(() => asked(url))
      // A look that the end of this control plane cut off: the caller asks the next one, from its cursor.
      if (!answer.ok) return log.isClosed && quiet ? quiet() : answer
      const text = await answer.text()
      const now = (quiet = () => saysItWakes(new Response(text, { status: answer.status, headers: answer.headers })))
      const { events, cursor } = JSON.parse(text) as { events?: unknown; cursor?: unknown }
      if (!Array.isArray(events) || typeof cursor !== "string" || events.length > 0) return now()
      const moved = Number(cursor) - Number(url.searchParams.get("after") ?? cursor)
      url.searchParams.set("after", cursor)
      if (signal.aborted || log.isClosed || Date.now() >= deadline) return now()
      if (moved >= PAGE) continue
      if (!snoozeChecked) {
        snoozeMs = await log.turn(nextSnoozeMs)
        snoozeChecked = true
      }
      await log.sleep(waiter, Math.min(deadline - Date.now(), snoozeMs ?? RECHECK_MS), signal)
      if (snoozeMs !== null) snoozeChecked = !inbox
      if (signal.aborted || log.isClosed) return now()
      // The time is over: only a row that came since the last look is worth another.
      if (Date.now() >= deadline - 2) {
        log.look(false)
        if (!waiter.news) return now()
      }
    }
  } finally {
    log.leave(waiter)
  }
}
