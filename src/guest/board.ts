/**
 * Cross-agent board inbox watcher & T3 steer dispatcher, run inside the sandbox by `sbx daemon`
 * when `/run/sbx/guest.d/board.json` is present.
 *
 * Watches `GET /me/inbox/events` via long-poll and delivers steers ONLY for:
 *   1. Direct `@mention`s (including atomic scoped-channel invite / member-added notices)
 *   2. Active async `board_wait` watches registered by `mcp.py` in `/var/lib/sbx/guest/board-watches/`
 *
 * Ambient messages in shared channels or followed threads are ignored unless explicitly watched
 * or directly mentioning this sandbox. State (`board-cursor.json`, `board-affinity.json`,
 * `board-watches/`) lives in `/var/lib/sbx/guest/` so it survives sleep/wake snapshots.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { paths, readToken, type GuestConfig } from "./config.ts"

export interface BoardPart {
  readonly url: string
  readonly profile: string
  readonly tokenFile?: string
  readonly steerTarget?: "latest" | "new"
  readonly workdir?: string
  readonly debounceMs?: number
  readonly pollWaitSeconds?: number
  readonly maxAutoSteersPerThread?: number
  readonly cooldownMs?: number
  readonly t3Command?: string
  readonly t3BaseDir?: string
}

interface BoardMessage {
  readonly id: string
  /** Numeric root message id (passable to `board_reply` / `GET /messages/:id`). */
  readonly thread: string
  /** Optional internal `@vercel/board` thread UUID when present on message objects. */
  readonly threadUuid?: string
  readonly channel: string
  readonly text: string
  readonly re?: string | null
  readonly by?: { readonly actor?: string; readonly profile?: string; readonly handle?: string }
  readonly author?: { readonly handle?: string }
  readonly labels?: Record<string, string>
}

interface InboxItem {
  readonly thread: string
  readonly reader?: string
  readonly first?: Partial<BoardMessage>
  readonly last?: Partial<BoardMessage>
  readonly unread?: number
  readonly unreadFrom?: string | null
  readonly reasons?: ReadonlyArray<string>
}

interface InboxEvent {
  readonly type: string
  readonly cursor?: string
  readonly change?: string
  readonly item?: InboxItem
}

interface CursorState {
  cursor: string | null
  deliveredIds: string[]
  threadWatermark: Record<string, string>
}

interface AffinityState {
  threads: Record<string, string>
  channels: Record<string, string>
}

interface WatchReply {
  readonly id: string
  readonly sender: string
  readonly text: string
  readonly channel: string
  readonly thread: string
}

interface WatchRecord {
  readonly id: string
  readonly thread: string | null
  readonly threadUuid?: string | null
  readonly channel: string | null
  readonly after: string | null
  seenIds: string[]
  readonly from: string[]
  readonly mode: "any" | "all"
  received: Record<string, WatchReply>
  readonly targetThread: string | null
  readonly createdAt: number
  readonly expiresAt: number
  readonly autoFollowChannel?: boolean
}

const DEFAULT_DEBOUNCE_MS = 2_000
const DEFAULT_POLL_WAIT_S = 25
const DEFAULT_MAX_AUTO_STEERS = 8
const DEFAULT_COOLDOWN_MS = 5 * 60_000
const MAX_DELIVERED_IDS = 500
const MAX_WATERMARKS = 500
const MAX_AFFINITY = 200
const FENCED_CODE_RE = /```[\s\S]*?```/g
const INLINE_CODE_RE = /`[^`\n]*`/g
const BRACKET_MENTION_RE = /(?<![\w@.-])@\[([^\]\n]+)\]/g
const BARE_MENTION_RE = /(?<![\w@.-])@([a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9_-]*)?)(?![\w/-]|\.[a-z0-9])/gi

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")

const normMember = (raw: string): string => {
  let clean = raw.trim()
  if (clean.startsWith("@[") && clean.endsWith("]")) clean = clean.slice(2, -1).trim()
  clean = clean.replace(/^@+/, "")
  if (clean.includes("/")) clean = clean.slice(clean.lastIndexOf("/") + 1).trim()
  if (clean.includes("+")) clean = clean.slice(clean.lastIndexOf("+") + 1).trim()
  return clean
}

const compareMsgIds = (a: string, b: string): number => {
  const na = Number(a)
  const nb = Number(b)
  if (Number.isFinite(na) && Number.isFinite(nb)) return na - nb
  return a.localeCompare(b)
}

const atomicWriteJson = (filePath: string, data: unknown): void => {
  mkdirSync(dirname(filePath), { recursive: true })
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`)
  renameSync(tmp, filePath)
}

const readJsonSafe = <T>(filePath: string): T | null => {
  if (!existsSync(filePath)) return null
  try {
    return JSON.parse(readFileSync(filePath, "utf8")) as T
  } catch {
    return null
  }
}

export const messageMentionsActor = (text: string, myActor: string | null, myProfile: string): boolean => {
  if (!text) return false
  const prose = text.replace(FENCED_CODE_RE, " ").replace(INLINE_CODE_RE, " ")
  if (myActor) {
    const actorRe = new RegExp(`(?<![\\w@.-])@\\[${escapeRegExp(myActor)}\\]`, "i")
    if (actorRe.test(prose)) return true
  }
  const wantProfile = myProfile.trim().toLowerCase()
  if (!wantProfile) return false
  const matchesProfile = (tok: string): boolean => {
    const clean = tok.trim().toLowerCase()
    if (!clean) return false
    const tail = clean.includes("/") ? clean.slice(clean.lastIndexOf("/") + 1) : clean
    const plusTail = clean.includes("+") ? clean.slice(clean.lastIndexOf("+") + 1) : clean
    return tail === wantProfile || plusTail === wantProfile
  }
  for (const m of prose.matchAll(BRACKET_MENTION_RE)) {
    if (m[1] && matchesProfile(m[1])) return true
  }
  for (const m of prose.matchAll(BARE_MENTION_RE)) {
    if (m[1] && matchesProfile(m[1])) return true
  }
  return false
}

const senderNameOf = (msg: BoardMessage): string =>
  msg.by?.profile?.trim() || msg.by?.handle?.trim() || msg.author?.handle?.trim() || msg.by?.actor?.trim() || "unknown"

const senderAliasesOf = (msg: BoardMessage): string[] => {
  const raw = [msg.by?.profile, msg.by?.handle, msg.by?.actor, msg.author?.handle].filter((v): v is string => typeof v === "string" && Boolean(v.trim()))
  const out = new Set<string>()
  for (const r of raw) {
    out.add(r.trim().toLowerCase())
    const norm = normMember(r).toLowerCase()
    if (norm) out.add(norm)
  }
  return [...out]
}

const isOwnMessage = (msg: BoardMessage, myActor: string | null, myProfile: string): boolean => {
  if (myActor && msg.by?.actor && msg.by.actor.toLowerCase() === myActor.toLowerCase()) return true
  if (!myActor && myProfile && msg.by?.profile && msg.by.profile.toLowerCase() === myProfile.toLowerCase()) return true
  return false
}

const formatMentionSteer = (channel: string, thread: string, messages: ReadonlyArray<BoardMessage>): string => {
  if (messages.length === 1) {
    const m = messages[0]!
    return `[board #${channel} · thread #${m.thread || thread} · from @${senderNameOf(m)}]\n${m.text}`
  }
  const lines = messages.map((m) => `[@${senderNameOf(m)} · #${m.id}${m.thread && m.thread !== thread ? ` (thread #${m.thread})` : ""}] ${m.text}`)
  return `[board #${channel} · thread #${thread} · ${messages.length} new messages]\n${lines.join("\n")}`
}

const formatWatchSteer = (watch: WatchRecord, timedOut: boolean): string => {
  const replies = Object.values(watch.received)
  const target = watch.thread ? `thread #${watch.thread}` : `#${watch.channel ?? "board"}`
  if (timedOut) {
    const missing = watch.from.filter((f) => !watch.received[f.toLowerCase()])
    const header =
      watch.from.length > 0
        ? `[board watch ${target} timed out · ${replies.length}/${watch.from.length} replies${missing.length ? ` · missing: ${missing.map((m) => `@${m}`).join(", ")}` : ""}]`
        : `[board watch ${target} timed out · no replies received]`
    if (!replies.length) return header
    return `${header}\n${replies.map((r) => `@${r.sender} (#${r.id}): ${r.text}`).join("\n")}`
  }
  const header =
    watch.from.length > 1
      ? `[board watch ${target} · ${replies.length}/${watch.from.length} replies from ${watch.from.map((f) => `@${f}`).join(", ")}]`
      : `[board watch ${target} · reply from @${replies[0]?.sender ?? "peer"}]`
  return `${header}\n${replies.map((r) => `@${r.sender} (#${r.id}): ${r.text}`).join("\n")}`
}

const runCmd = async (
  cmd: ReadonlyArray<string>,
  stdinText?: string,
  timeoutMs = 20_000,
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> => {
  try {
    const proc = Bun.spawn([...cmd], {
      stdin: stdinText !== undefined ? new TextEncoder().encode(stdinText) : "ignore",
      stdout: "pipe",
      stderr: "pipe",
    })
    const timer = setTimeout(() => {
      try {
        proc.kill()
      } catch {}
    }, timeoutMs)
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ])
    clearTimeout(timer)
    return { exitCode, stdout, stderr }
  } catch (cause) {
    return { exitCode: -1, stdout: "", stderr: cause instanceof Error ? cause.message : String(cause) }
  }
}

export interface BoardWatcherHandle {
  readonly stop: () => Promise<void>
}

export const startBoardWatcher = (config: GuestConfig, part: BoardPart, log: (line: string) => void): BoardWatcherHandle => {
  const baseUrl = part.url.trim().replace(/\/+$/, "")
  const myProfile = (part.profile || config.sandbox).trim()
  const steerTarget = part.steerTarget === "new" ? "new" : "latest"
  const workdir = (part.workdir || config.workdir || "/work").trim()
  const debounceMs = Math.max(0, part.debounceMs ?? DEFAULT_DEBOUNCE_MS)
  const pollWaitSeconds = Math.max(1, Math.min(30, part.pollWaitSeconds ?? DEFAULT_POLL_WAIT_S))
  const maxAutoSteers = Math.max(1, part.maxAutoSteersPerThread ?? DEFAULT_MAX_AUTO_STEERS)
  const cooldownMs = Math.max(1_000, part.cooldownMs ?? DEFAULT_COOLDOWN_MS)
  const t3Bin = (part.t3Command || "t3").trim()
  const t3BaseDir = (part.t3BaseDir || "/root/.t3").trim()

  const stateDir = paths().state
  const cursorFile = join(stateDir, "board-cursor.json")
  const affinityFile = join(stateDir, "board-affinity.json")
  const watchesDir = join(stateDir, "board-watches")

  let stopping = false
  let activeAbort: AbortController | null = null
  let myActor: string | null = null

  const loadedCursor = readJsonSafe<Partial<CursorState>>(cursorFile)
  const state: CursorState = {
    cursor: typeof loadedCursor?.cursor === "string" && loadedCursor.cursor ? loadedCursor.cursor : null,
    deliveredIds: Array.isArray(loadedCursor?.deliveredIds) ? loadedCursor.deliveredIds.map(String).slice(-MAX_DELIVERED_IDS) : [],
    threadWatermark:
      loadedCursor?.threadWatermark && typeof loadedCursor.threadWatermark === "object"
        ? Object.fromEntries(Object.entries(loadedCursor.threadWatermark).map(([k, v]) => [k, String(v)]))
        : {},
  }
  const deliveredSet = new Set<string>(state.deliveredIds)

  const saveCursor = () => {
    try {
      const wmEntries = Object.entries(state.threadWatermark)
      if (wmEntries.length > MAX_WATERMARKS) {
        state.threadWatermark = Object.fromEntries(wmEntries.slice(-MAX_WATERMARKS))
      }
      state.deliveredIds = [...deliveredSet].slice(-MAX_DELIVERED_IDS)
      atomicWriteJson(cursorFile, state)
    } catch (cause) {
      log(`board: failed saving cursor state: ${cause instanceof Error ? cause.message : String(cause)}`)
    }
  }

  const markDelivered = (id: string) => {
    deliveredSet.add(id)
    if (deliveredSet.size > MAX_DELIVERED_IDS * 2) {
      const trimmed = [...deliveredSet].slice(-MAX_DELIVERED_IDS)
      deliveredSet.clear()
      for (const x of trimmed) deliveredSet.add(x)
    }
  }

  const readAffinity = (): AffinityState => {
    const raw = readJsonSafe<Partial<AffinityState>>(affinityFile)
    return {
      threads: raw?.threads && typeof raw.threads === "object" ? { ...raw.threads } : {},
      channels: raw?.channels && typeof raw.channels === "object" ? { ...raw.channels } : {},
    }
  }

  const saveAffinity = (boardThread: string | null, channel: string | null, t3ThreadId: string) => {
    if (!t3ThreadId || (!boardThread && !channel)) return
    try {
      const aff = readAffinity()
      if (boardThread) {
        delete aff.threads[boardThread]
        aff.threads[boardThread] = t3ThreadId
        const keys = Object.keys(aff.threads)
        if (keys.length > MAX_AFFINITY) {
          for (const k of keys.slice(0, keys.length - MAX_AFFINITY)) delete aff.threads[k]
        }
      }
      if (channel) {
        delete aff.channels[channel]
        aff.channels[channel] = t3ThreadId
        const keys = Object.keys(aff.channels)
        if (keys.length > MAX_AFFINITY) {
          for (const k of keys.slice(0, keys.length - MAX_AFFINITY)) delete aff.channels[k]
        }
      }
      atomicWriteJson(affinityFile, aff)
    } catch {
      // Best-effort affinity persistence.
    }
  }

  const resolveBoardToken = (): string | null => {
    const envTok = (process.env.SBX_BOARD_TOKEN || process.env.BOARD_TOKEN || "").trim()
    if (envTok) return envTok
    if (part.tokenFile === "none") return null
    if (part.tokenFile && part.tokenFile !== "/run/sbx/token") {
      try {
        const t = readFileSync(part.tokenFile, "utf8").trim()
        return t || null
      } catch {
        return null
      }
    }
    const r = readToken()
    return "token" in r ? r.token : null
  }

  const boardFetch = async (
    path: string,
    opts: { method?: string; body?: unknown; signal?: AbortSignal } = {},
  ): Promise<{ readonly status: number; readonly ok: boolean; readonly data: unknown }> => {
    const headers: Record<string, string> = { accept: "application/json" }
    const tok = resolveBoardToken()
    if (tok) headers.authorization = `Bearer ${tok}`
    if (myProfile) headers["x-board-profile"] = myProfile
    let bodyStr: string | undefined
    if (opts.body !== undefined) {
      headers["content-type"] = "application/json"
      bodyStr = JSON.stringify(opts.body)
    }
    const res = await fetch(`${baseUrl}${path}`, {
      method: opts.method ?? "GET",
      headers,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      signal: opts.signal,
    })
    const text = await res.text()
    let data: unknown = {}
    try {
      data = text ? JSON.parse(text) : {}
    } catch {
      data = { raw: text }
    }
    return { status: res.status, ok: res.ok, data }
  }

  // Serialized delivery queue so concurrent watches / debounces never race on t3 CLI.
  let deliveryChain: Promise<void> = Promise.resolve()
  const enqueueDelivery = (fn: () => Promise<void>) => {
    deliveryChain = deliveryChain.then(fn).catch((cause) => {
      log(`board: delivery error: ${cause instanceof Error ? cause.message : String(cause)}`)
    })
  }

  const listLatestT3Thread = async (): Promise<string | null> => {
    const r = await runCmd([t3Bin, "thread", "list", "--json", "--project", workdir, "--base-dir", t3BaseDir])
    if (r.exitCode !== 0 || !r.stdout.trim()) return null
    try {
      const parsed = JSON.parse(r.stdout) as unknown
      if (!Array.isArray(parsed)) return null
      for (const item of parsed) {
        if (typeof item !== "object" || item === null) continue
        const row = item as { threadId?: string; id?: string; archivedAt?: string | null }
        if (row.archivedAt) continue
        const tid = row.threadId ?? row.id
        if (typeof tid === "string" && tid.trim()) return tid.trim()
      }
    } catch {
      return null
    }
    return null
  }

  const startT3Thread = async (channel: string, payload: string): Promise<string | null> => {
    const title = `Board: #${channel || "coord"}`
    const r = await runCmd([t3Bin, "thread", "start", workdir, "-", "--title", title, "--base-dir", t3BaseDir, "--json"], payload)
    if (r.exitCode !== 0) {
      log(`board: t3 thread start failed (exit ${r.exitCode}): ${r.stderr.trim() || r.stdout.trim()}`)
      return null
    }
    const raw = r.stdout.trim()
    if (!raw) return null
    try {
      const parsed = JSON.parse(raw) as { threadId?: string; id?: string }
      const tid = parsed.threadId ?? parsed.id
      if (typeof tid === "string" && tid.trim()) return tid.trim()
    } catch {
      const firstLine = raw.split("\n").pop()?.trim()
      if (firstLine) return firstLine
    }
    return null
  }

  const deliverSteer = async (opts: {
    readonly channel: string
    readonly boardThread: string | null
    readonly preferredThreadId: string | null
    readonly payload: string
  }): Promise<void> => {
    const aff = readAffinity()
    let targetId =
      opts.preferredThreadId ||
      (opts.boardThread ? aff.threads[opts.boardThread] : undefined) ||
      (opts.channel ? aff.channels[opts.channel] : undefined) ||
      null

    if (!targetId && steerTarget === "latest") {
      targetId = await listLatestT3Thread()
    }

    if (targetId) {
      const sent = await runCmd([t3Bin, "thread", "send", targetId, "-", "--base-dir", t3BaseDir], opts.payload)
      if (sent.exitCode === 0) {
        saveAffinity(opts.boardThread, opts.channel, targetId)
        log(`board: steered T3 thread ${targetId} for #${opts.channel}${opts.boardThread ? ` #${opts.boardThread}` : ""}`)
        return
      }
      log(`board: t3 thread send ${targetId} failed (exit ${sent.exitCode}), falling back to new thread: ${sent.stderr.trim()}`)
    }

    const started = await startT3Thread(opts.channel, opts.payload)
    if (started) {
      saveAffinity(opts.boardThread, opts.channel, started)
      log(`board: started T3 thread ${started} for #${opts.channel}${opts.boardThread ? ` #${opts.boardThread}` : ""}`)
    }
  }

  // Circuit breaker for unsolicited steers (per board thread / channel)
  const breaker = new Map<string, { count: number; lastAt: number; paused: boolean }>()
  const checkCircuitBreaker = (key: string): "allow" | "pause-now" | "suppressed" => {
    const now = Date.now()
    const entry = breaker.get(key)
    if (!entry || now - entry.lastAt > cooldownMs) {
      breaker.set(key, { count: 1, lastAt: now, paused: false })
      return "allow"
    }
    if (entry.paused) return "suppressed"
    entry.count += 1
    entry.lastAt = now
    if (entry.count > maxAutoSteers) {
      entry.paused = true
      return "pause-now"
    }
    return "allow"
  }

  // Debounce buffer for unsolicited mentions & channel invites, keyed by channel so
  // `create` without text + immediate follow-up `board_post` coalesce into one steer.
  const pendingMentions = new Map<string, { timer: ReturnType<typeof setTimeout>; channel: string; thread: string; messages: BoardMessage[] }>()

  const flushMentionBatch = (key: string) => {
    const batch = pendingMentions.get(key)
    if (!batch) return
    pendingMentions.delete(key)
    clearTimeout(batch.timer)
    if (!batch.messages.length) return

    const gate = checkCircuitBreaker(`${batch.channel}\0${batch.thread}`)
    if (gate === "suppressed") {
      log(`board: auto-steer suppressed by circuit breaker on #${batch.channel} #${batch.thread}`)
      return
    }
    const payload =
      gate === "pause-now"
        ? `[board #${batch.channel} · thread #${batch.thread}] auto-steer paused after ${maxAutoSteers} consecutive steers; check the board manually.`
        : formatMentionSteer(batch.channel, batch.thread, batch.messages)

    enqueueDelivery(() =>
      deliverSteer({
        channel: batch.channel,
        boardThread: batch.thread,
        preferredThreadId: null,
        payload,
      }),
    )
  }

  const queueMention = (msg: BoardMessage) => {
    const key = msg.channel || msg.thread
    const existing = pendingMentions.get(key)
    if (existing) {
      clearTimeout(existing.timer)
      if (!existing.messages.some((m) => m.id === msg.id)) {
        existing.messages.push(msg)
      }
      // Prefer the newest real thread id if the earlier message was a bare `member_added` notice.
      if (existing.messages[0]?.labels?.["sbx.event"] === "member_added" && msg.labels?.["sbx.event"] !== "member_added") {
        existing.thread = msg.thread
      }
      existing.timer = setTimeout(() => flushMentionBatch(key), debounceMs)
      return
    }
    const timer = setTimeout(() => flushMentionBatch(key), debounceMs)
    pendingMentions.set(key, { timer, channel: msg.channel, thread: msg.thread, messages: [msg] })
  }

  // Watch file helpers
  const loadWatches = (): Array<{ readonly file: string; readonly watch: WatchRecord }> => {
    if (!existsSync(watchesDir)) return []
    const out: Array<{ readonly file: string; readonly watch: WatchRecord }> = []
    try {
      for (const name of readdirSync(watchesDir)) {
        if (!name.endsWith(".json")) continue
        const file = join(watchesDir, name)
        const parsed = readJsonSafe<WatchRecord>(file)
        if (parsed && typeof parsed.id === "string") out.push({ file, watch: parsed })
      }
    } catch {
      return []
    }
    return out
  }

  const removeWatch = (file: string, watch: WatchRecord) => {
    try {
      unlinkSync(file)
    } catch {}
    if (watch.autoFollowChannel && watch.channel) {
      void boardFetch("/me/inbox/unfollow", { method: "POST", body: { channel: watch.channel } }).catch(() => {})
    }
  }

  const processWatchesForMessage = (msg: BoardMessage): boolean => {
    let consumed = false
    const aliases = senderAliasesOf(msg)
    const sender = senderNameOf(msg)

    for (const { file, watch } of loadWatches()) {
      if (watch.thread || watch.threadUuid) {
        const matchesRoot = Boolean(watch.thread && msg.thread === watch.thread)
        const matchesUuid = Boolean(
          (watch.threadUuid && msg.threadUuid && msg.threadUuid === watch.threadUuid) ||
            (watch.thread && msg.threadUuid && msg.threadUuid === watch.thread),
        )
        if (!matchesRoot && !matchesUuid) continue
      } else if (watch.channel) {
        if (msg.channel !== watch.channel) continue
      } else {
        continue
      }

      if (Array.isArray(watch.seenIds) && watch.seenIds.includes(msg.id)) continue
      if (watch.after && compareMsgIds(msg.id, watch.after) <= 0) continue

      let matchedKey = sender.toLowerCase()
      if (Array.isArray(watch.from) && watch.from.length > 0) {
        const hit = watch.from.find((want) => aliases.includes(want.toLowerCase()))
        if (!hit) continue
        matchedKey = hit.toLowerCase()
      }

      consumed = true
      watch.received = watch.received ?? {}
      watch.received[matchedKey] = {
        id: msg.id,
        sender,
        text: msg.text,
        channel: msg.channel,
        thread: msg.thread,
      }
      watch.seenIds = Array.isArray(watch.seenIds) ? [...watch.seenIds, msg.id] : [msg.id]

      const complete =
        watch.mode === "any" ||
        (watch.from.length > 0 && watch.from.every((want) => Boolean(watch.received[want.toLowerCase()])))

      if (complete) {
        removeWatch(file, watch)
        const payload = formatWatchSteer(watch, false)
        const ch = watch.channel || msg.channel
        const thr = watch.thread || msg.thread
        enqueueDelivery(() =>
          deliverSteer({
            channel: ch,
            boardThread: thr,
            preferredThreadId: watch.targetThread || null,
            payload,
          }),
        )
      } else {
        try {
          atomicWriteJson(file, watch)
        } catch {}
      }
    }
    return consumed
  }

  const sweepExpiredWatches = () => {
    const now = Date.now()
    for (const { file, watch } of loadWatches()) {
      if (typeof watch.expiresAt === "number" && now >= watch.expiresAt) {
        removeWatch(file, watch)
        const payload = formatWatchSteer(watch, true)
        enqueueDelivery(() =>
          deliverSteer({
            channel: watch.channel || "board",
            boardThread: watch.thread || null,
            preferredThreadId: watch.targetThread || null,
            payload,
          }),
        )
      }
    }
  }

  const normalizeMsg = (
    raw: Partial<BoardMessage>,
    fallbackRootId: string,
    fallbackChannel: string,
    fallbackThreadUuid?: string,
  ): BoardMessage | null => {
    if (raw.id === undefined || raw.id === null) return null
    const id = String(raw.id)
    const rootId = fallbackRootId || (raw.re ? String(raw.re) : id)
    const rawThread = typeof raw.thread === "string" && raw.thread.trim() ? raw.thread.trim() : undefined
    const threadUuid = rawThread && rawThread !== rootId ? rawThread : fallbackThreadUuid
    const channel = (raw.channel || fallbackChannel || "").trim()
    const text = typeof raw.text === "string" ? raw.text : ""
    return {
      id,
      thread: rootId,
      ...(threadUuid ? { threadUuid } : {}),
      channel,
      text,
      re: raw.re ?? null,
      by: raw.by,
      author: raw.author,
      labels: raw.labels,
    }
  }

  const fetchUnseenMessagesForItem = async (item: InboxItem, signal?: AbortSignal): Promise<BoardMessage[]> => {
    const thread = String(item.thread || item.first?.id || "")
    if (!thread) return []
    const fallbackChannel = (item.first?.channel || item.last?.channel || "").trim()
    const fallbackThreadUuid = typeof item.first?.thread === "string" ? item.first.thread : undefined
    const watermark = state.threadWatermark[thread]

    const needFullRead = (item.unread ?? 0) > 1 || !item.last?.id || (watermark && item.last?.id && compareMsgIds(String(item.last.id), watermark) > 1)
    if (!needFullRead && item.last) {
      const m = normalizeMsg(item.last, thread, fallbackChannel, fallbackThreadUuid)
      return m ? [m] : []
    }

    try {
      const qs = watermark ? `?after=${encodeURIComponent(watermark)}&limit=100` : "?limit=100"
      const res = await boardFetch(`/messages/${encodeURIComponent(thread)}${qs}`, { signal })
      if (!res.ok || typeof res.data !== "object" || res.data === null) {
        const fallback = item.last ? normalizeMsg(item.last, thread, fallbackChannel, fallbackThreadUuid) : null
        return fallback ? [fallback] : []
      }
      const parsed = res.data as { message?: Partial<BoardMessage>; replies?: ReadonlyArray<Partial<BoardMessage>> }
      const out: BoardMessage[] = []
      const ch = parsed.message?.channel || fallbackChannel
      const uuid = typeof parsed.message?.thread === "string" ? parsed.message.thread : fallbackThreadUuid
      if (parsed.message && (!watermark || compareMsgIds(String(parsed.message.id), watermark) > 0)) {
        const root = normalizeMsg(parsed.message, thread, ch, uuid)
        if (root) out.push(root)
      }
      for (const r of parsed.replies ?? []) {
        const norm = normalizeMsg(r, thread, ch, uuid)
        if (norm && (!watermark || compareMsgIds(norm.id, watermark) > 0)) out.push(norm)
      }
      if (!watermark && item.unreadFrom) {
        return out.filter((m) => compareMsgIds(m.id, item.unreadFrom!) >= 0)
      }
      return out
    } catch {
      const fallback = item.last ? normalizeMsg(item.last, thread, fallbackChannel, fallbackThreadUuid) : null
      return fallback ? [fallback] : []
    }
  }

  const handleInboxItem = async (item: InboxItem, signal?: AbortSignal) => {
    if (item.reader && !myActor) myActor = item.reader
    const thread = String(item.thread || item.first?.id || "")
    if (!thread) return
    const messages = await fetchUnseenMessagesForItem(item, signal)
    let dirty = false
    for (const msg of messages) {
      const wm = state.threadWatermark[thread]
      if (!wm || compareMsgIds(msg.id, wm) > 0) {
        state.threadWatermark[thread] = msg.id
        dirty = true
      }
      if (deliveredSet.has(msg.id)) continue
      if (isOwnMessage(msg, myActor, myProfile)) {
        markDelivered(msg.id)
        dirty = true
        continue
      }

      const consumedByWatch = processWatchesForMessage(msg)
      if (consumedByWatch) {
        markDelivered(msg.id)
        dirty = true
        continue
      }

      if (messageMentionsActor(msg.text, myActor, myProfile)) {
        markDelivered(msg.id)
        dirty = true
        queueMention(msg)
      }
    }
    if (dirty) saveCursor()
  }

  const bootstrap = async (signal: AbortSignal): Promise<boolean> => {
    if (!myActor) {
      const meRes = await boardFetch("/me", { signal })
      if (meRes.ok && typeof meRes.data === "object" && meRes.data !== null) {
        const actor = (meRes.data as { actor?: unknown }).actor
        if (typeof actor === "string" && actor.trim()) myActor = actor.trim()
      }
    }
    if (state.cursor) return true

    const res = await boardFetch("/me/inbox?unread=true&limit=50", { signal })
    if (!res.ok || typeof res.data !== "object" || res.data === null) return false
    const parsed = res.data as { items?: ReadonlyArray<InboxItem>; cursor?: string }
    const items = Array.isArray(parsed.items) ? [...parsed.items].reverse() : []
    for (const item of items) {
      if (stopping) return false
      await handleInboxItem(item, signal)
    }
    if (typeof parsed.cursor === "string" && parsed.cursor) {
      state.cursor = parsed.cursor
      saveCursor()
    }
    return true
  }

  const sweepTimer = setInterval(sweepExpiredWatches, 1_000)

  const loop = (async () => {
    let backoffMs = 500
    log(`board: watching ${baseUrl} as ${myProfile} (steer_target=${steerTarget})`)
    while (!stopping) {
      const ac = new AbortController()
      activeAbort = ac
      try {
        if (!(await bootstrap(ac.signal))) {
          await Bun.sleep(backoffMs)
          backoffMs = Math.min(30_000, backoffMs * 2)
          continue
        }
        const qs = new URLSearchParams({ wait: String(pollWaitSeconds), ...(state.cursor ? { after: state.cursor } : {}) })
        const res = await boardFetch(`/me/inbox/events?${qs.toString()}`, { signal: ac.signal })
        if (stopping) break
        if (res.status === 410 || res.status === 400) {
          // Cursor expired or invalid: re-bootstrap cleanly.
          state.cursor = null
          saveCursor()
          continue
        }
        if (!res.ok || typeof res.data !== "object" || res.data === null) {
          log(`board: inbox events returned HTTP ${res.status}`)
          await Bun.sleep(backoffMs)
          backoffMs = Math.min(30_000, backoffMs * 2)
          continue
        }
        backoffMs = 500
        const payload = res.data as { events?: ReadonlyArray<InboxEvent>; cursor?: string }
        for (const ev of payload.events ?? []) {
          if (stopping) break
          if (ev.type === "inbox.item" && ev.item && (ev.change === "arrived" || ev.change === "added" || ev.change === "unread")) {
            await handleInboxItem(ev.item, ac.signal)
          }
          if (typeof ev.cursor === "string" && ev.cursor) {
            state.cursor = ev.cursor
          }
        }
        if (typeof payload.cursor === "string" && payload.cursor && payload.cursor !== state.cursor) {
          state.cursor = payload.cursor
          saveCursor()
        } else if ((payload.events?.length ?? 0) > 0) {
          saveCursor()
        }
      } catch (cause) {
        if (stopping) break
        log(`board: poll error: ${cause instanceof Error ? cause.message : String(cause)}`)
        await Bun.sleep(backoffMs)
        backoffMs = Math.min(30_000, backoffMs * 2)
      } finally {
        if (activeAbort === ac) activeAbort = null
      }
    }
  })()

  return {
    stop: async () => {
      stopping = true
      clearInterval(sweepTimer)
      try {
        activeAbort?.abort()
      } catch {}
      for (const key of [...pendingMentions.keys()]) {
        flushMentionBatch(key)
      }
      await Promise.allSettled([loop, deliveryChain])
      saveCursor()
    },
  }
}
