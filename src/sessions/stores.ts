/**
 * Where a profile's sessions are kept: a list of stores (`[sessions] stores`), each of which
 * takes every session, and the first that has an index of its own answers searches.
 *
 *   "knowledge"  the profile's knowledge store (core/knowledge.ts): a directory, an S3 bucket, a
 *                Modal Volume. Transcripts and each harness's own record (for `sbx sessions
 *                restore`), in a layout any of them holds. Searched by reading every transcript.
 *   "sql"        a database with a full-text index (sessions/sql.ts): PostgreSQL, or SQLite.
 *
 * Both ways sessions come in end in `put` here: the sbx that puts a sandbox to sleep or wakes it
 * (plugins/sessions, on the control plane for a shared profile), and the sandbox's own daemon,
 * through the control plane (`sbx sessions ingest`). A session that comes twice is skipped where
 * a store can tell (the same updatedAt, the same text), and written again where it cannot,
 * which changes nothing.
 */
import { createHash } from "node:crypto"
import { allEntries, indexKey, itemPrefix, part, readIndex, writeIndex, type Entry, type KnowledgeStore } from "../core/knowledge.ts"
import { currentRequestContext } from "../core/context.ts"
import { within } from "../core/within.ts"
import { normalizeRepoKey, openSessionSearchStore, type SessionSearchStore } from "./sql.ts"
import { readAhead } from "../core/read-ahead.ts"

const FOLDER = "sessions"
/** A transcript longer than this is cut, in every store. */
export const MAX_TRANSCRIPT_CHARS = 2_000_000
/** `newest`: how long one read may take, with a second try after `againMs` when it fails, and how many transcripts it reads at once. */
const READ = { ms: 60_000, againMs: 500, atOnce: 50 }

/** One session as a harness's exporter printed it (core/knowledge.ts, SessionSource). */
export interface IncomingSession {
  readonly harness: string
  readonly id: string
  readonly title: string
  readonly updatedAt: string
  readonly createdAt?: string | null
  readonly cwd?: string | null
  readonly branch?: string | null
  readonly commit?: string | null
  readonly transcript: string
  /** The harness's own record, for a harness that can take a session back. */
  readonly native?: string | null
}

/** What a session is made of that grows: its text, and the harness's own record. */
export type SessionPart = "transcript" | "native"
/** One of them as a sandbox sends it: `text` comes after the first `from` characters, and `sha256` is of the whole. */
export interface Added {
  readonly from: number
  readonly text: string
  readonly sha256: string
}

/** Whose sessions, from where: the sandbox they came from. */
export interface Target {
  readonly profile: string
  readonly sandbox: string
  /** The person who made the sandbox, by the name the stores know them by. */
  readonly person: string
  /** "owner/name", or "_none/_none". */
  readonly repo: string
  readonly branch?: string | null
  readonly commit?: string | null
}

export interface SessionSummary {
  readonly id: string
  readonly title: string
  readonly harness: string
  readonly sandbox: string
  readonly person: string
  readonly repo: string
  readonly profile: string
  readonly branch: string | null
  readonly commit: string | null
  readonly cwd: string | null
  readonly createdAt: string | null
  readonly updatedAt: string
  /** How long its transcript is, when the store knows. */
  readonly chars: number | null
}

export interface SessionHit extends SessionSummary {
  readonly snippet: string
  readonly score: number
}

export interface SessionFull extends SessionSummary {
  readonly transcript: string
  readonly truncated: boolean
}

export interface Filter {
  readonly profile: string
  readonly repo?: string
  readonly person?: string
  readonly sandbox?: string
  readonly harness?: string
  readonly branch?: string
  readonly since?: string
  readonly until?: string
  readonly limit?: number
  readonly offset?: number
}

export type Found = { readonly kind: "found"; readonly session: SessionFull } | { readonly kind: "not_found" } | { readonly kind: "ambiguous"; readonly matches: ReadonlyArray<SessionSummary> }

/** The newest sessions with their transcripts, and what could not be read: such a session is left out. */
export interface Newest {
  readonly sessions: ReadonlyArray<{ readonly summary: SessionSummary; readonly transcript: string }>
  readonly unread: ReadonlyArray<string>
}

export interface SessionStore {
  readonly name: "knowledge" | "sql"
  readonly description: string
  /** Whether it has an index of its own (and so answers searches before one that reads every transcript). */
  readonly indexed: boolean
  /** What it has of one sandbox: harness -> id -> updatedAt. */
  readonly known: (target: Target) => Promise<Record<string, Record<string, string>>>
  readonly put: (target: Target, sessions: ReadonlyArray<IncomingSession>) => Promise<{ readonly stored: number; readonly skipped: number }>
  /** Reads one part of one session of a sandbox as it is kept, for `joinAdded`. A store without it is sent whole sessions. */
  readonly held?: (target: Target) => Promise<(harness: string, id: string, part: SessionPart) => Promise<string | null>>
  readonly list: (filter: Filter) => Promise<{ readonly total: number; readonly sessions: ReadonlyArray<SessionSummary> }>
  readonly search: (query: string, filter: Filter) => Promise<{ readonly total: number; readonly results: ReadonlyArray<SessionHit> }>
  readonly get: (filter: Filter, id: string, maxChars?: number, offset?: number) => Promise<Found>
  /**
   * What `list`, and then `get` of each by its sandbox, harness, person and id, would answer, for a store
   * where each `get` reads the whole index. One read that fails or hangs does not cost the others.
   */
  readonly newest?: (filter: Filter) => Promise<Newest>
  /** Initialize or verify the store's backing schema, where the store has one. */
  readonly setup?: () => Promise<{ readonly dialect?: string; readonly description: string }>
  readonly deleteSession?: (
    filter: { readonly profile: string; readonly sandbox?: string; readonly harness?: string; readonly person?: string; readonly repo?: string },
    id: string,
  ) => Promise<number>
  readonly deleteBySandbox?: (profile: string, sandbox: string) => Promise<number>
  /** The harness's own record of a session, where the store keeps one. */
  readonly native?: (session: SessionSummary) => Promise<string | null>
  /**
   * A database's: give one person's sessions of a profile to another (`sbx team merge`), saying
   * how many (with `dryRun`, how many it would). The knowledge store has none: its sessions are
   * kept under the person's name in their keys, and are copied (`knowledge`, merge-sessions.ts).
   */
  readonly reown?: (profile: string, from: ReadonlyArray<string>, to: string, options?: { readonly dryRun?: boolean }) => Promise<number>
  /** The knowledge store's: the store itself, for what is kept in it under a person's name. */
  readonly knowledge?: KnowledgeStore
  readonly close: () => Promise<void>
}

const DEFAULT_LIMIT = 20
/** Comparable, as the exporters print them: second precision has no ".000". */
export const sameTime = (when: string) => {
  const ms = Date.parse(when)
  return Number.isFinite(ms) ? new Date(ms).toISOString().replace(".000Z", "Z") : when
}

// ---------------------------------------------------------------- the knowledge store

/** A search of the knowledge store: how many transcripts it reads at once, and how many characters of them it holds. */
const SEARCH = { atOnce: 16, room: 2 * MAX_TRANSCRIPT_CHARS }

/**
 * The knowledge store's layout: one index per (repo, person, sandbox), transcripts beside it.
 * Not scoped by profile: a knowledge store holds what every profile that uses it put there.
 */
export const knowledgeSessions = (store: KnowledgeStore, limits: Partial<typeof READ> = {}): SessionStore => {
  const summary = (e: Entry): SessionSummary => ({
    id: e.id,
    title: e.title,
    harness: e.extra?.harness ?? "",
    sandbox: e.source,
    person: e.person,
    repo: e.repo,
    profile: e.extra?.profile ?? "",
    branch: e.extra?.branch ?? null,
    commit: e.extra?.commit ?? null,
    cwd: e.extra?.cwd ?? null,
    createdAt: e.createdAt ?? null,
    updatedAt: e.updatedAt,
    chars: e.extra?.chars ? Number(e.extra.chars) : null,
  })
  /** Whether an entry is one a filter asks for, but for its repo, which is where its index is. */
  const matching = (filter: Filter) => {
    const since = filter.since ? Date.parse(filter.since) : undefined
    const until = filter.until ? Date.parse(filter.until) : undefined
    return (e: Entry) =>
      (!filter.person || e.person === filter.person) &&
      (!filter.sandbox || e.source === filter.sandbox) &&
      (!filter.harness || e.extra?.harness === filter.harness.toLowerCase()) &&
      (!filter.branch || e.extra?.branch === filter.branch) &&
      (since === undefined || Date.parse(e.updatedAt) >= since) &&
      (until === undefined || Date.parse(e.updatedAt) <= until)
  }
  const chosen = async (filter: Filter, read?: KnowledgeStore["get"]) =>
    (await allEntries(store, FOLDER, filter.repo ? normalizeRepoKey(filter.repo) : undefined, read)).filter(matching(filter))
  const page = <A>(all: ReadonlyArray<A>, filter: Filter) => all.slice(filter.offset ?? 0, (filter.offset ?? 0) + (filter.limit ?? DEFAULT_LIMIT))
  /** Those an id names: the ones with that id, or else the ones it is the start of. */
  const named = (entries: ReadonlyArray<Entry>, id: string) => {
    const all = entries.filter((e) => e.id.startsWith(id))
    const exact = all.filter((e) => e.id === id)
    return exact.length ? exact : all
  }
  return {
    name: "knowledge",
    description: store.description,
    indexed: false,
    knowledge: store,
    known: async (target) => {
      const out: Record<string, Record<string, string>> = {}
      for (const e of await readIndex(store, target.repo, target.person, FOLDER, target.sandbox)) (out[e.extra?.harness ?? ""] ??= {})[e.id] = e.updatedAt
      return out
    },
    held: async (target) => {
      const entries = new Map((await readIndex(store, target.repo, target.person, FOLDER, target.sandbox)).map((e) => [`${e.extra?.harness}/${e.id}`, e]))
      return async (harness, id, part) => {
        const e = entries.get(`${harness}/${id}`)
        const key = part === "native" ? e?.extra?.nativeKey : e?.bodyKey
        return key ? store.get(key) : null
      }
    },
    put: async (target, sessions) => {
      const before = await readIndex(store, target.repo, target.person, FOLDER, target.sandbox)
      const entries = new Map(before.map((e) => [`${e.extra?.harness}/${e.id}`, e]))
      const writes: Array<readonly [string, string]> = []
      let skipped = 0
      for (const s of sessions) {
        const had = entries.get(`${s.harness}/${s.id}`)
        if (had && sameTime(had.updatedAt) === sameTime(s.updatedAt) && had.extra?.chars === String(s.transcript.length)) {
          skipped++
          continue
        }
        const at = `${itemPrefix(target.repo, target.person, FOLDER, target.sandbox)}${part(s.harness)}/${part(s.id)}`
        const branch = s.branch !== undefined ? s.branch : target.branch
        const commit = s.commit !== undefined ? s.commit : target.commit
        const entry: Entry = {
          v: 1,
          folder: FOLDER,
          id: s.id,
          repo: target.repo,
          person: target.person,
          source: target.sandbox,
          title: s.title.replace(/\s+/g, " ").trim().slice(0, 200) || s.id,
          ...(s.createdAt ? { createdAt: s.createdAt } : {}),
          updatedAt: s.updatedAt,
          bodyKey: `${at}/transcript.md`,
          extra: {
            harness: s.harness,
            profile: target.profile,
            chars: String(s.transcript.length),
            ...(branch ? { branch } : {}),
            ...(commit ? { commit } : {}),
            ...(s.cwd ? { cwd: s.cwd } : {}),
            ...(s.native ? { nativeKey: `${at}/native` } : {}),
          },
        }
        writes.push([entry.bodyKey, s.transcript])
        if (s.native) writes.push([`${at}/native`, s.native])
        entries.set(`${s.harness}/${s.id}`, entry)
      }
      // A few at a time: a store over a network should neither wait for each nor be flooded.
      for (let i = 0; i < writes.length; i += 6) await Promise.all(writes.slice(i, i + 6).map(([key, body]) => store.put(key, body)))
      // The index is written last: an entry never points at a transcript that isn't there yet.
      if (writes.length) await writeIndex(store, target.repo, target.person, FOLDER, target.sandbox, [...entries.values()])
      return { stored: sessions.length - skipped, skipped }
    },
    list: async (filter) => {
      const all = await chosen(filter)
      return { total: all.length, sessions: page(all, filter).map(summary) }
    },
    search: async (query, filter) => {
      const words = query.toLowerCase().split(/\s+/).filter(Boolean)
      const found: SessionHit[] = []
      const entries = await chosen(filter)
      // One whose length its index doesn't say is taken for the longest there is.
      const chars = (e: Entry) => (Number(e.extra?.chars) > 0 ? Math.min(Number(e.extra!.chars), SEARCH.room) : MAX_TRANSCRIPT_CHARS)
      const bodies = readAhead(entries, async (e) => (await store.get(e.bodyKey)) ?? "", chars, SEARCH)
      for (const e of entries) {
        const body = (await bodies.next()).value ?? ""
        const all = `${e.title}\n${body}`.toLowerCase()
        if (!words.every((w) => all.includes(w))) continue
        const hit = body.toLowerCase().indexOf(words[0]!)
        found.push({ ...summary(e), snippet: hit >= 0 ? body.slice(Math.max(0, hit - 80), hit + 160).replace(/\s+/g, " ").trim() : "", score: words.reduce((n, w) => n + all.split(w).length - 1, 0) })
      }
      return { total: found.length, results: page(found, filter) }
    },
    get: async (filter, id, maxChars, offset) => {
      const found = named(await chosen(filter), id)
      if (!found.length) return { kind: "not_found" }
      if (found.length > 1) return { kind: "ambiguous", matches: found.slice(0, 20).map(summary) }
      const e = found[0]!
      const body = (await store.get(e.bodyKey)) ?? ""
      const start = offset !== undefined && offset > 0 ? Math.min(Math.floor(offset), body.length) : 0
      const cap = maxChars !== undefined && maxChars > 0 ? Math.floor(maxChars) : body.length - start
      const slice = body.slice(start, start + cap)
      const truncated = start + slice.length < body.length
      return { kind: "found", session: { ...summary(e), chars: body.length, transcript: slice, truncated } }
    },
    newest: async (filter) => {
      const { ms, againMs, atOnce } = { ...READ, ...limits }
      const unread = new Map<string, string>()
      const read = async (key: string) => {
        if (unread.has(key)) return null
        try {
          return await within(ms, "it did not answer", () => store.get(key).catch(() => Bun.sleep(againMs).then(() => store.get(key))))
        } catch (e) {
          unread.set(key, e instanceof Error ? e.message : String(e))
          return null
        }
      }
      const failed = () => [...unread].map(([key, why]) => `${key}: ${why}`)
      const look = (which: Filter) => chosen(which, read).catch(() => Bun.sleep(againMs).then(() => chosen(which, read)))
      const listed = page(await look(filter), filter)
      if (!listed.length) return { sessions: [], unread: failed() }
      // Looked at again, once for all of them, as `get` does: what was deleted since is not handed out,
      // and one whose id is in two repos' indexes is as ambiguous here as there.
      const now = await look({ profile: filter.profile })
      const bodies: Array<string | null> = []
      let next = 0
      const reader = async () => {
        while (next < listed.length) {
          const i = next++
          const e = listed[i]!
          const found = named(now.filter(matching({ profile: filter.profile, sandbox: e.source, harness: e.extra?.harness, person: e.person })), e.id)
          // Never another repo's in its place, when its own index lost it or could not be read again.
          bodies[i] = found.length === 1 && found[0]!.repo === e.repo ? await read(found[0]!.bodyKey) : null
        }
      }
      await Promise.all(Array.from({ length: atOnce }, reader))
      return { sessions: listed.flatMap((e, i) => (bodies[i] ? [{ summary: summary(e), transcript: bodies[i]! }] : [])), unread: failed() }
    },
    deleteSession: async (filter, id) => {
      const repo = filter.repo ? normalizeRepoKey(filter.repo) : undefined
      const matched = (await allEntries(store, FOLDER, repo)).filter(
        (e) =>
          e.id === id &&
          (!filter.sandbox || e.source === filter.sandbox) &&
          (!filter.person || e.person === filter.person) &&
          (!filter.harness || e.extra?.harness === filter.harness.toLowerCase()) &&
          (!e.extra?.profile || e.extra.profile === filter.profile),
      )
      if (!matched.length) return 0
      const groups = new Map<string, Entry[]>()
      for (const e of matched) {
        const key = `${e.repo}\0${e.person}\0${e.source}`
        groups.set(key, [...(groups.get(key) ?? []), e])
      }
      let removed = 0
      for (const group of groups.values()) {
        const first = group[0]!
        const removeKeys = new Set(group.map((e) => `${e.extra?.harness ?? ""}\0${e.id}`))
        const current = await readIndex(store, first.repo, first.person, FOLDER, first.source)
        const kept = current.filter((e) => !removeKeys.has(`${e.extra?.harness ?? ""}\0${e.id}`))
        const delta = current.length - kept.length
        if (delta > 0) {
          await writeIndex(store, first.repo, first.person, FOLDER, first.source, kept)
          removed += delta
        }
      }
      return removed
    },
    deleteBySandbox: async (profile, sandbox) => {
      const matched = (await allEntries(store, FOLDER)).filter(
        (e) => e.source === sandbox && (!e.extra?.profile || e.extra.profile === profile),
      )
      if (!matched.length) return 0
      const groups = new Map<string, Entry[]>()
      for (const e of matched) {
        const key = `${e.repo}\0${e.person}\0${e.source}`
        groups.set(key, [...(groups.get(key) ?? []), e])
      }
      let removed = 0
      for (const group of groups.values()) {
        const first = group[0]!
        const current = await readIndex(store, first.repo, first.person, FOLDER, first.source)
        const kept = current.filter((e) => e.extra?.profile && e.extra.profile !== profile)
        const delta = current.length - kept.length
        if (delta > 0) {
          await writeIndex(store, first.repo, first.person, FOLDER, first.source, kept)
          removed += delta
        }
      }
      return removed
    },
    native: async (session) => {
      const e = (await readIndex(store, session.repo, session.person, FOLDER, session.sandbox)).find((one) => one.id === session.id && (one.extra?.harness ?? "") === session.harness)
      return e?.extra?.nativeKey ? store.get(e.extra.nativeKey) : null
    },
    close: async () => {},
  }
}

// ---------------------------------------------------------------- a database with an index

export const sqlSessions = (options: { readonly url?: string; readonly stateDir?: string } = {}): SessionStore => {
  let owned: SessionSearchStore | undefined
  let borrowed: SessionSearchStore | undefined
  const open = () => {
    const shared = currentRequestContext()?.sessionSearchStore?.(options.url, options.stateDir)
    if (shared) return (borrowed = shared)
    return (owned ??= openSessionSearchStore(options))
  }
  const summary = (s: { profile: string; sandbox: string; owner: string; repo: string; branch: string | null; commit: string | null; harness: string; id: string; title: string; cwd: string | null; createdAt: string | null; updatedAt: string; transcriptChars: number }): SessionSummary => ({
    id: s.id,
    title: s.title,
    harness: s.harness,
    sandbox: s.sandbox,
    person: s.owner,
    repo: s.repo,
    profile: s.profile,
    branch: s.branch,
    commit: s.commit,
    cwd: s.cwd,
    createdAt: s.createdAt,
    updatedAt: s.updatedAt,
    chars: s.transcriptChars,
  })
  const sqlFilter = (filter: Filter) => ({ ...filter, ...(filter.person ? { person: filter.person } : {}) })
  return {
    name: "sql",
    get description() {
      return open().description
    },
    indexed: true,
    setup: async () => {
      const store = open()
      await store.setup()
      return { dialect: store.dialect, description: store.description }
    },
    known: async (target) => {
      const raw = await open().known(target.profile, target.sandbox)
      return Object.fromEntries(Object.entries(raw).map(([harness, ids]) => [harness, Object.fromEntries(Object.entries(ids).map(([id, at]) => [id, sameTime(at)]))]))
    },
    held: async (target) => async (harness, id, part) => {
      if (part === "native") return null
      const got = await open().get(target.profile, id, { sandbox: target.sandbox, harness })
      return got.kind === "found" && got.session.id === id ? got.session.transcript : null
    },
    put: async (target, sessions) => {
      let stored = 0
      let skipped = 0
      // The database takes a hundred at a time.
      for (let i = 0; i < sessions.length; i += 100) {
        const batch = sessions.slice(i, i + 100)
        const done = await open().ingest(
          { profile: target.profile, sandbox: target.sandbox, owner: target.person },
          {
            repo: target.repo,
            branch: target.branch ?? null,
            commit: target.commit ?? null,
            sessions: batch.map((s) => ({
              harness: s.harness.toLowerCase(),
              id: s.id.slice(0, 200),
              title: (s.title.replace(/\s+/g, " ").trim() || s.id).slice(0, 300),
              transcript: s.transcript.slice(0, MAX_TRANSCRIPT_CHARS),
              cwd: s.cwd ? s.cwd.slice(0, 500) : null,
              createdAt: s.createdAt && Number.isFinite(Date.parse(s.createdAt)) ? new Date(s.createdAt).toISOString() : null,
              updatedAt: Number.isFinite(Date.parse(s.updatedAt)) ? new Date(s.updatedAt).toISOString() : new Date().toISOString(),
              branch: s.branch !== undefined ? s.branch : (target.branch ?? null),
              commit: s.commit !== undefined ? s.commit : (target.commit ?? null),
            })),
          },
        )
        stored += done.ingested
        skipped += done.skipped
      }
      return { stored, skipped }
    },
    list: async (filter) => {
      const done = await open().list(sqlFilter(filter))
      return { total: done.total, sessions: done.sessions.map(summary) }
    },
    search: async (query, filter) => {
      const done = await open().search({ ...sqlFilter(filter), q: query })
      // Plain text: the database marks the words it matched, which reads as noise to people and agents alike.
      return { total: done.total, results: done.results.map((hit) => ({ ...summary(hit), snippet: hit.snippet.replace(/<<|>>/g, ""), score: hit.score })) }
    },
    get: async (filter, id, maxChars, offset) => {
      const got = await open().get(filter.profile, id, {
        ...(filter.sandbox ? { sandbox: filter.sandbox } : {}),
        ...(filter.harness ? { harness: filter.harness } : {}),
        ...(maxChars !== undefined ? { maxChars } : {}),
        ...(offset !== undefined ? { offset } : {}),
      })
      if (got.kind === "not_found") return got
      if (got.kind === "ambiguous") return { kind: "ambiguous", matches: got.matches.map(summary) }
      return { kind: "found", session: { ...summary(got.session), transcript: got.session.transcript, truncated: got.session.truncated } }
    },
    deleteSession: (filter, id) =>
      open().deleteSession(filter.profile, id, {
        ...(filter.sandbox ? { sandbox: filter.sandbox } : {}),
        ...(filter.harness ? { harness: filter.harness } : {}),
      }),
    deleteBySandbox: (profile, sandbox) => open().deleteBySandbox(profile, sandbox),
    reown: (profile, from, to, options) => open().reown(profile, from, to, options),
    close: async () => {
      borrowed = undefined
      const db = owned
      owned = undefined
      await db?.close()
    },
  }
}

// ---------------------------------------------------------------- the list of them

export const STORE_NAMES = ["knowledge", "sql"] as const

/** Every store takes every session; the first with an index of its own answers the rest. */
export interface SessionStores {
  readonly stores: ReadonlyArray<SessionStore>
  /** What the stores have of a sandbox, as one map: a session counts as kept only where every store has it, as new. */
  readonly known: (target: Target) => Promise<Record<string, Record<string, string>>>
  /** Into every store. A store that fails is said, and the others still take them. */
  readonly put: (target: Target, sessions: ReadonlyArray<IncomingSession>) => Promise<{ readonly stored: Record<string, number>; readonly skipped: Record<string, number>; readonly failed: Record<string, string> }>
  /** The store that answers searches, listings and reads. */
  readonly reader: SessionStore
  readonly close: () => Promise<void>
}

export const sessionStores = (stores: ReadonlyArray<SessionStore>): SessionStores => {
  if (!stores.length) throw new Error("[sessions] stores is empty: name at least one (\"knowledge\", \"sql\")")
  return {
    stores,
    known: async (target) => {
      const maps = await Promise.all(stores.map((store) => store.known(target).catch(() => ({}) as Record<string, Record<string, string>>)))
      const [first, ...rest] = maps
      const out: Record<string, Record<string, string>> = {}
      for (const [harness, ids] of Object.entries(first ?? {})) {
        for (const [id, at] of Object.entries(ids)) {
          if (rest.every((map) => map[harness]?.[id] !== undefined && sameTime(map[harness]![id]!) === sameTime(at))) (out[harness] ??= {})[id] = at
        }
      }
      return out
    },
    put: async (target, sessions) => {
      const done = await Promise.allSettled(stores.map((store) => store.put(target, sessions)))
      const stored: Record<string, number> = {}
      const skipped: Record<string, number> = {}
      const failed: Record<string, string> = {}
      done.forEach((result, i) => {
        const name = stores[i]!.name
        if (result.status === "fulfilled") {
          stored[name] = result.value.stored
          skipped[name] = result.value.skipped
        } else failed[name] = result.reason instanceof Error ? result.reason.message : String(result.reason)
      })
      if (Object.keys(failed).length === stores.length) throw new Error(`no store took the sessions: ${Object.entries(failed).map(([name, why]) => `${name}: ${why}`).join("; ")}`)
      return { stored, skipped, failed }
    },
    reader: stores.find((store) => store.indexed) ?? stores[0]!,
    close: async () => {
      await Promise.all(stores.map((store) => store.close().catch(() => {})))
    },
  }
}

/**
 * The whole of what a sandbox sent only the end of: the start is read from the first store that has
 * the right one, and what comes out must be, to the letter, what the sandbox has (`sha256`). null when
 * no store has it (one that was emptied, or put back from an older copy): the sandbox then sends it whole.
 */
export const joinAdded = async (readers: ReadonlyArray<() => Promise<string | null>>, added: Added): Promise<string | null> => {
  const whole = (start: string) => {
    const all = start + added.text
    return createHash("sha256").update(all).digest("hex") === added.sha256 ? all : null
  }
  if (added.from === 0) return whole("")
  for (const read of readers) {
    const has = await read().catch(() => null)
    // It may have more than the sandbox knows: a push that was stored, and whose answer was lost.
    const all = has !== null && has.length >= added.from ? whole(has.slice(0, added.from)) : null
    if (all !== null) return all
  }
  return null
}

/** The repo of a sandbox as the stores name it. */
export const repoOf = (repo: string | null | undefined) => normalizeRepoKey(repo)
export { indexKey }
