/**
 * Sessions: what the agents in a sandbox said and did, kept so it outlasts the sandbox and can be
 * searched, across sandboxes, harnesses and people, from this machine and from inside a sandbox.
 *
 * This plugin knows no harness. Each harness's own plugin says where its sessions are
 * (`registry.sessionSources`); this one asks each for what is new and puts it in every store of
 * `[sessions] stores` (sessions/stores.ts: the knowledge store, a database with a full-text
 * index, or both). Sessions come in two ways, and both end in the same `put`:
 *
 *   - when a sandbox is put to sleep and when it wakes (which catches one that slept by itself),
 *     the sbx doing it reads them out of the sandbox: on the control plane, for a shared profile.
 *     This one needs nothing in the sandbox, and is what makes the stores whole again;
 *   - every few minutes (`push_seconds`), the sandbox's own sbx (src/guest) sends what is new to
 *     its control plane as itself (`sbx sessions ingest`, which only a sandbox runs), so a
 *     session is found while the sandbox is still awake.
 *
 * Searching from inside a sandbox goes the same way: its `sbx sessions search|ls|show` (and the
 * MCP server `sessions`, which is `sbx mcp`) ask the control plane. A sandbox whose profile has no
 * control plane it can reach is handed what is stored about its repo as files when it wakes, and
 * its sbx searches those.
 */
import { envOf, readStdinText } from "../../core/context.ts"
import { sq } from "../../core/host.ts"
import type { CommandContext, Finding, Instance, ProfileContext, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { sandboxCaller, served } from "../../core/served.ts"
import { account } from "../../core/shared.ts"
import { joinAdded, MAX_TRANSCRIPT_CHARS, repoOf, sessionStores, type Added, type Filter, type IncomingSession, type SessionStore, type SessionSummary, type Target } from "../../sessions/stores.ts"

export interface SessionsOptions {
  /** Where they are kept: every one takes every session; the first with an index answers searches. */
  readonly stores: () => ReadonlyArray<SessionStore>
  /** Who the person on this machine is in the stores (their GitHub name). Default: this machine's account. */
  readonly person?: () => Promise<string>
  /** false: nothing of this is put into sandboxes (no search from inside, no push from inside). */
  readonly inSandbox?: boolean
  /** How often a sandbox's own sbx sends what is new, in seconds; 0: only at sleep and wake. */
  readonly pushSeconds?: number
}

/** Where a sandbox without a control plane finds what it was handed (src/guest/sessions.ts reads it). */
const HANDED = "/var/lib/sbx/knowledge/sessions"
/** What a sandbox is handed at most: the newest sessions of its repo, up to this much text. */
const HAND_OVER = { sessions: 200, chars: 8_000_000 }
/** Outside the repos: a restored transcript is not something to commit. */
const RESTORED = "/var/lib/sbx/knowledge/restored"
/**
 * What the control plane takes from a sandbox in one request, and makes of one: room for the longest
 * session an exporter prints (8,000,000 characters of its own record, 2,000,000 of text), as JSON.
 */
const MAX_INGEST_CHARS = 24_000_000

/** A session the harness printed (see SessionSource). */
interface Exported {
  id?: unknown
  title?: unknown
  updatedAt?: unknown
  createdAt?: unknown
  cwd?: unknown
  branch?: unknown
  commit?: unknown
  transcript?: unknown
  native?: unknown
}
const text = (value: unknown) => (typeof value === "string" ? value : "")
const incoming = (harness: string, got: Exported): IncomingSession | null => {
  const id = text(got?.id).trim()
  const transcript = text(got?.transcript)
  if (!id || !transcript.trim()) return null
  const branch = text(got.branch).trim().slice(0, 200)
  const rawCommit = text(got.commit).trim()
  const commit = /^[0-9a-f]{40}$/i.test(rawCommit) ? rawCommit.toLowerCase() : ""
  return {
    harness,
    id: id.slice(0, 200),
    title: text(got.title).replace(/\s+/g, " ").trim().slice(0, 300) || id,
    updatedAt: text(got.updatedAt) || new Date().toISOString(),
    ...(text(got.createdAt) ? { createdAt: text(got.createdAt) } : {}),
    ...(text(got.cwd) ? { cwd: text(got.cwd).slice(0, 500) } : {}),
    ...(branch ? { branch } : {}),
    ...(commit ? { commit } : {}),
    transcript: transcript.slice(0, MAX_TRANSCRIPT_CHARS),
    ...(text(got.native) ? { native: text(got.native) } : {}),
  }
}

/** A part of which only the end was sent (src/guest/sessions.ts), or null for anything else. */
const addedPart = (value: unknown): Added | null => {
  const got = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>
  return typeof got.from === "number" && Number.isInteger(got.from) && got.from >= 0 && typeof got.text === "string" && typeof got.sha256 === "string" ? { from: got.from, text: got.text, sha256: got.sha256 } : null
}

/** The plugin, with the stores it keeps sessions in: what `sbx team merge` moves to the new name (core/merge-sessions.ts). */
export type SessionsPlugin = SandboxPlugin & { readonly stores: () => ReadonlyArray<SessionStore> }

export const sessions = (options: SessionsOptions): SessionsPlugin => {
  const me = () => (options.person ? options.person() : Promise.resolve(account()))
  /** Whose a sandbox's sessions are: the person who made it. For one's own, the name one has in the stores. */
  const personOf = async (owner: string) => (!owner || account(owner) === account() ? me() : account(owner))
  const pushSeconds = options.pushSeconds ?? 300
  if (!Number.isInteger(pushSeconds) || pushSeconds < 0 || (pushSeconds > 0 && pushSeconds < 30)) throw new Error(`[sessions] push_seconds is 0 (only at sleep and wake) or at least 30, not ${JSON.stringify(options.pushSeconds)}`)
  /** Opened for each use and closed after: a database is not kept open by a CLI between commands. */
  const withStores = async <A>(use: (stores: ReturnType<typeof sessionStores>) => Promise<A>): Promise<A> => {
    const stores = sessionStores(options.stores())
    try {
      return await use(stores)
    } finally {
      await stores.close()
    }
  }

  const targetOf = async (ctx: SandboxContext, commit: string): Promise<Target> => ({
    profile: ctx.profile.name,
    sandbox: ctx.sandbox.name,
    person: await personOf(ctx.sandbox.owner),
    repo: repoOf(ctx.sandbox.repo),
    branch: ctx.sandbox.branch,
    commit: commit || null,
  })

  /** Read what is new out of a sandbox and store it everywhere; how many, by harness. */
  const sync = async (ctx: SandboxContext, instance: Instance): Promise<{ stored: Record<string, number>; failed: Record<string, string> }> =>
    withStores(async (stores) => {
      // Where the repo stood: a transcript says what was asked and answered, the code is in git.
      const head = (await instance.exec(`git -C ${sq(ctx.sandbox.workdir)} rev-parse HEAD 2>/dev/null`, { timeoutSeconds: 20 }).catch(() => null))?.stdout.trim() ?? ""
      const target = await targetOf(ctx, /^[0-9a-f]{40}$/.test(head) ? head : "")
      const known = await stores.known(target)
      const found: IncomingSession[] = []
      const byHarness: Record<string, number> = {}
      const sourceResults = await Promise.all(
        ctx.registry.sessionSources.map((source) =>
          instance
            .exec(source.command, { stdin: JSON.stringify(known[source.harness] ?? {}), timeoutSeconds: 180 })
            .catch((err): { code: number; stdout: string; stderr: string } => ({ code: 1, stdout: "", stderr: err instanceof Error ? err.message : String(err) })),
        ),
      )
      for (let i = 0; i < ctx.registry.sessionSources.length; i++) {
        const source = ctx.registry.sessionSources[i]!
        const ran = sourceResults[i]!
        if (ran.code !== 0) {
          ctx.say(`sessions: could not read ${source.harness}'s (${(ran.stderr || ran.stdout).trim().split("\n").pop()?.slice(0, 200) ?? `exit ${ran.code}`})`)
          continue
        }
        for (const line of ran.stdout.split("\n")) {
          let got: Exported
          try {
            got = JSON.parse(line) as Exported
          } catch {
            continue
          }
          const one = incoming(source.harness, got)
          if (!one) continue
          found.push(one)
          byHarness[source.harness] = (byHarness[source.harness] ?? 0) + 1
        }
      }
      if (!found.length) return { stored: {}, failed: {} }
      const done = await stores.put(target, found)
      // What a store took that it did not have: by harness, as the store that took the most says.
      const most = Math.max(0, ...Object.values(done.stored))
      if (!most) return { stored: {}, failed: done.failed }
      return { stored: most === found.length ? byHarness : { all: most }, failed: done.failed }
    })

  /** Whether a sandbox's own sbx can reach a control plane, so it asks there and is handed nothing. */
  const reaches = (ctx: SandboxContext) => Boolean(ctx.profile.sandboxUrl)

  /** The newest sessions with their transcripts: at once where a store can, else listed and read one by one. */
  const newestOf = async (reader: SessionStore, filter: Filter) => {
    if (reader.newest) return reader.newest(filter)
    const { sessions: listed } = await reader.list(filter)
    const loaded = await Promise.all(listed.map((e) => reader.get({ profile: filter.profile, sandbox: e.sandbox, harness: e.harness, person: e.person }, e.id)))
    return { sessions: loaded.flatMap((got, i) => (got.kind === "found" ? [{ summary: listed[i]!, transcript: got.session.transcript }] : [])), unread: [] }
  }

  /**
   * Hand a sandbox that reaches no control plane what is stored about its repo: the newest
   * sessions, anyone's that this machine can read, as files. Only into a sandbox this person made:
   * what one person may read is not for everyone who can enter a sandbox of someone else's.
   */
  const handOver = async (ctx: SandboxContext, instance: Instance): Promise<number> => {
    if (options.inSandbox === false || !ctx.sandbox.repo || reaches(ctx)) return 0
    if (ctx.sandbox.owner && account(ctx.sandbox.owner) !== account()) return 0
    return withStores(async (stores) => {
      const reader = stores.reader
      const files: Record<string, string> = {}
      const index: string[] = []
      let chars = 0
      const { sessions: newest, unread } = await newestOf(reader, { profile: ctx.profile.name, repo: repoOf(ctx.sandbox.repo), limit: HAND_OVER.sessions })
      // Nothing could be read: what the sandbox was handed before is better than nothing in its place.
      if (!newest.length && unread.length) throw new Error(`could not read the stored sessions: ${unread[0]}`)
      if (unread.length) ctx.say(`sessions: handed over without what could not be read: ${unread[0]}${unread.length > 1 ? ` (and ${unread.length - 1} more)` : ""}`)
      for (const { summary: e, transcript: body } of newest) {
        if (!body || chars + body.length > HAND_OVER.chars) continue
        chars += body.length
        const file = `${e.person}/${e.sandbox}/${e.harness || "agent"}/${e.id}.md`.replace(/[^A-Za-z0-9._@:+/-]/g, "_").replace(/(^|\/)\.+/g, "$1_")
        files[file] = body
        index.push(JSON.stringify({ ...e, file }))
      }
      files["index.jsonl"] = index.join("\n") + (index.length ? "\n" : "")
      const done = await instance.exec("sbx sessions receive", { stdin: JSON.stringify({ files }), timeoutSeconds: 120 })
      if (done.code !== 0) throw new Error((done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 200) ?? "could not hand them over")
      return index.length
    })
  }

  /** Never in the way of a sleep or a wake: a failure is said, and that is all. */
  const quietly = async (ctx: SandboxContext, what: () => Promise<void>) => {
    try {
      await what()
    } catch (e) {
      ctx.say(`sessions: ${(e as Error).message}`)
    }
  }
  const storeNow = (ctx: SandboxContext, instance: Instance) =>
    quietly(ctx, async () => {
      const { stored, failed } = await sync(ctx, instance)
      const total = Object.values(stored).reduce((a, b) => a + b, 0)
      if (total) ctx.say(`sessions: stored ${total} from ${ctx.sandbox.name} (${Object.entries(stored).map(([h, n]) => `${h} ${n}`).join(", ")})`)
      for (const [store, why] of Object.entries(failed)) ctx.say(`sessions: the ${store} store did not take them: ${why}`)
    })

  const wake = async (ctx: SandboxContext, instance: Instance) => {
    if (!ctx.sandbox.firstBoot) await storeNow(ctx, instance)
    await quietly(ctx, async () => void (await handOver(ctx, instance)))
  }

  const json = { json: { type: "boolean" as const, description: "print JSON" } }
  const narrow = {
    repo: { type: "string" as const, description: "only this repo's (owner/name)" },
    person: { type: "string" as const, description: "only this person's" },
    sandbox: { type: "string" as const, description: "only this sandbox's" },
    harness: { type: "string" as const, description: "only this harness's (claude, codex, t3, ...)" },
    branch: { type: "string" as const, description: "only those made on this branch" },
    since: { type: "string" as const, description: "only those changed since: an ISO time, or 30m, 2h, 7d" },
    until: { type: "string" as const, description: "only those changed up to: an ISO time" },
    limit: { type: "string" as const, description: "at most this many (default 20, at most 100)" },
    offset: { type: "string" as const, description: "skip this many first" },
  }
  const filterOf = (ctx: CommandContext, values: Record<string, unknown>): Filter => {
    const str = (name: string) => (typeof values[name] === "string" && values[name] ? (values[name] as string) : undefined)
    const int = (name: string, min: number, max: number) => {
      const raw = typeof values[name] === "string" ? (values[name] as string) : undefined
      if (raw === undefined) return undefined
      const n = Number(raw)
      if (!raw.trim() || !Number.isInteger(n) || n < min || n > max) throw new Error(`--${name} is a whole number from ${min} to ${max}, not ${JSON.stringify(raw)}`)
      return n
    }
    let since = str("since")
    if (since) {
      const rel = /^(\d+)([smhd])$/i.exec(since)
      const ms = rel ? Date.now() - Number(rel[1]) * { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[rel[2]!.toLowerCase() as "s"] : Date.parse(since)
      if (!Number.isFinite(ms)) throw new Error(`--since is an ISO time or a span (30m, 2h, 7d), not ${JSON.stringify(since)}`)
      since = new Date(ms).toISOString()
    }
    let until = str("until")
    if (until) {
      const ms = Date.parse(until)
      if (!Number.isFinite(ms)) throw new Error(`--until is an ISO time, not ${JSON.stringify(until)}`)
      until = new Date(ms).toISOString()
    }
    const limit = int("limit", 1, 100)
    const offset = int("offset", 0, 10_000)
    return {
      profile: ctx.profile.name,
      ...(str("repo") ? { repo: str("repo") } : {}),
      ...(str("person") ? { person: str("person") } : {}),
      ...(str("sandbox") ? { sandbox: str("sandbox") } : {}),
      ...(str("harness") ? { harness: str("harness") } : {}),
      ...(str("branch") ? { branch: str("branch") } : {}),
      ...(since ? { since } : {}),
      ...(until ? { until } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
    }
  }
  const table = (rows: ReadonlyArray<SessionSummary & { snippet?: string }>) => {
    if (!rows.length) return console.log("no sessions")
    for (const r of rows) {
      console.log(`${r.updatedAt.slice(0, 16).replace("T", " ")}  ${r.repo}  ${r.person}  ${r.sandbox}  ${r.harness}  ${r.id}\n    ${r.title}${r.snippet ? `\n    … ${r.snippet.replace(/\s+/g, " ")} …` : ""}`)
    }
  }
  /** The one stored session an id (or the start of one) names. */
  const one = async (ctx: CommandContext, stores: ReturnType<typeof sessionStores>, id: string | undefined, what: string, values: Record<string, unknown>, maxChars?: number, offset?: number) => {
    if (!id) throw new Error(`say which session: sbx sessions ${what} ID (sbx sessions ls lists them)`)
    const got = await stores.reader.get({ profile: ctx.profile.name, ...(typeof values.sandbox === "string" ? { sandbox: values.sandbox } : {}), ...(typeof values.harness === "string" ? { harness: values.harness } : {}) }, id, maxChars, offset)
    if (got.kind === "not_found") throw new Error(`no stored session ${id} (sbx sessions ls lists them)`)
    if (got.kind === "ambiguous") throw new Error(`${id} names ${got.matches.length} sessions (${got.matches.slice(0, 5).map((m) => `${m.sandbox}/${m.harness}/${m.id}`).join(", ")}): say more of the id, or --sandbox, --harness`)
    return got.session
  }
  const describe = () => options.stores().map((store) => `${store.name} (${store.description})`).join(", ")
  const hasLocalSessionDb = (ctx: ProfileContext) =>
    served() ||
    !ctx.profile.controlUrl ||
    Boolean(envOf("SBX_SESSIONS_DATABASE_URL")?.trim()) ||
    Boolean(envOf("SBX_SESSIONS_DATABASE_URL_FILE")?.trim()) ||
    Boolean(envOf("SBX_SESSIONS_DATABASE_SECRET")?.trim())

  return {
    id: "sessions",
    kind: "tool",
    stores: options.stores,
    register: (ctx) => {
      // One MCP server, which is the sandbox's own sbx: for an agent that looks for tools there.
      if (options.inSandbox !== false) ctx.registry.mcpServers.push({ name: "sessions", command: "/usr/local/bin/sbx", args: ["mcp"] })
    },
    guest: (ctx) => ({
      files: [
        {
          path: "/run/sbx/guest.d/sessions.json",
          content: `${JSON.stringify({ sources: ctx.registry.sessionSources.map((s) => ({ harness: s.harness, command: s.command })), pushSeconds: options.inSandbox === false ? 0 : pushSeconds, handed: HANDED }, null, 2)}\n`,
          mode: "644",
        },
      ],
      steps: [{ kind: "off", name: "sessions", script: "rm -f /run/sbx/guest.d/sessions.json\n" }],
    }),
    doctor: async (ctx): Promise<Finding[]> => {
      const findings: Finding[] = [
        { level: "ok", label: `sessions are kept in ${describe()}${pushSeconds ? `; a sandbox sends what is new every ${pushSeconds}s` : ""}` },
      ]
      if (hasLocalSessionDb(ctx)) {
        await withStores(async (stores) => {
          for (const store of stores.stores) {
            if (!store.setup) continue
            try {
              const info = await store.setup()
              findings.push({ level: "ok", label: `session search store (${info.dialect ?? store.name}): ${info.description}` })
            } catch (cause) {
              findings.push({
                level: "fix",
                label: `session search store: ${cause instanceof Error ? cause.message : String(cause)}`,
                fix: "check SBX_SESSIONS_DATABASE_URL or run `sbx sessions setup`",
              })
            }
          }
        })
      }
      return findings
    },
    beforeSleep: storeNow,
    // A sandbox that slept by itself was not asked first: what it had is read when it wakes.
    // Then one that reaches no control plane is handed what is stored about its repo, a new sandbox too.
    // Where the stores are: on the control plane, which boots it, for a profile that has one
    // (`afterBoot` runs there; `ready` never does), and on this machine for one that has none.
    afterBoot: async (ctx, instance) => {
      if (served()) await wake(ctx, instance)
    },
    ready: async (ctx, instance) => {
      if (!ctx.profile.controlUrl && !served()) await wake(ctx, instance)
    },
    commands: [
      {
        name: "sessions sync",
        summary: "store what is new in a sandbox's sessions now (it must be awake; this also happens at every sleep and wake, and the sandbox sends what is new every few minutes)",
        remote: true,
        positionals: "NAME",
        options: json,
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name) throw new Error("say which sandbox: sbx sessions sync NAME")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep: its sessions were stored when it went to sleep, or will be when it wakes (sbx up ${name})`)
          const { stored, failed } = await sync(opened.ctx, opened.instance)
          const handed = await handOver(opened.ctx, opened.instance)
          if (values.json) return console.log(JSON.stringify({ sandbox: name, stores: options.stores().map((s) => s.name), stored, failed, handedOver: handed }, null, 2))
          const total = Object.values(stored).reduce((a, b) => a + b, 0)
          ctx.say(total ? `stored ${total} session(s) from ${name} in ${describe()}` : `nothing new in ${name}`)
          for (const [store, why] of Object.entries(failed)) ctx.say(`the ${store} store did not take them: ${why}`)
        },
      },
      {
        name: "sessions ls",
        summary: "the stored sessions, newest first, from every repo, person, sandbox and harness",
        remote: true,
        sandbox: true,
        options: { ...json, ...narrow },
        run: async (ctx, { values }) =>
          withStores(async (stores) => {
            const filter = filterOf(ctx, values)
            const done = await stores.reader.list(filter)
            if (values.json) return console.log(JSON.stringify({ store: stores.reader.name, total: done.total, sessions: done.sessions }, null, 2))
            table(done.sessions)
          }),
      },
      {
        name: "sessions search",
        summary: "stored sessions whose title or transcript matches QUERY, best first (with a \"sql\" store: words, \"a phrase\", -not, or)",
        positionals: "QUERY...",
        remote: true,
        sandbox: true,
        options: { ...json, ...narrow },
        run: async (ctx, { values, positionals }) =>
          withStores(async (stores) => {
            const query = positionals.join(" ").trim()
            if (!query) throw new Error("say what to look for: sbx sessions search QUERY")
            if (query.length > 500) throw new Error("QUERY is at most 500 characters")
            const done = await stores.reader.search(query, filterOf(ctx, values))
            if (values.json) return console.log(JSON.stringify({ store: stores.reader.name, query, total: done.total, results: done.results }, null, 2))
            table(done.results)
          }),
      },
      {
        name: "sessions show",
        summary: "one stored session's transcript, by its id (or the start of it)",
        positionals: "ID",
        remote: true,
        sandbox: true,
        options: {
          ...json,
          sandbox: narrow.sandbox,
          harness: narrow.harness,
          "max-chars": { type: "string", description: "at most this much of the transcript" },
          offset: { type: "string", description: "start reading the transcript at this character offset (default 0)" },
        },
        run: async (ctx, { values, positionals }) =>
          withStores(async (stores) => {
            const raw = values["max-chars"]
            const maxChars = typeof raw === "string" ? Number(raw) : undefined
            if (maxChars !== undefined && (raw === "" || !Number.isInteger(maxChars) || maxChars < 1)) throw new Error(`--max-chars is a whole number above 0, not ${JSON.stringify(raw)}`)
            const rawOffset = values.offset
            const offset = typeof rawOffset === "string" ? Number(rawOffset) : undefined
            if (offset !== undefined && (rawOffset === "" || !Number.isInteger(offset) || offset < 0 || offset > MAX_TRANSCRIPT_CHARS)) {
              throw new Error(`--offset is a whole number from 0 to ${MAX_TRANSCRIPT_CHARS}, not ${JSON.stringify(rawOffset)}`)
            }
            const session = await one(ctx, stores, positionals[0], "show", values, maxChars, offset)
            if (values.json) return console.log(JSON.stringify({ store: stores.reader.name, session }, null, 2))
            console.log(session.transcript)
          }),
      },
      {
        name: "sessions setup",
        summary: "initialize or verify the session search database schema (PostgreSQL or SQLite)",
        remote: true,
        options: json,
        run: async (ctx, { values }) =>
          withStores(async (stores) => {
            const initialized: Array<{ name: string; dialect?: string; database: string }> = []
            for (const store of stores.stores) {
              if (!store.setup) continue
              const info = await store.setup()
              initialized.push({ name: store.name, ...(info.dialect ? { dialect: info.dialect } : {}), database: info.description })
            }
            if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, stores: initialized, ok: true }, null, 2))
            if (!initialized.length) return ctx.say(`no database store in ${describe()}`)
            for (const info of initialized) ctx.say(`session search store ready (${info.dialect ?? info.name}): ${info.database}`)
          }),
      },
      {
        name: "sessions rm",
        summary: "delete one stored session by id, or all stored sessions of a sandbox (only an admin or the sandbox's maker)",
        positionals: "[ID]",
        remote: true,
        options: { ...json, sandbox: narrow.sandbox, harness: narrow.harness },
        run: async (ctx, { values, positionals }) =>
          withStores(async (stores) => {
            const id = positionals[0]?.trim()
            const sandbox = typeof values.sandbox === "string" ? values.sandbox.trim() : undefined
            if (!id && !sandbox) throw new Error("say which session or sandbox: sbx sessions rm ID, or sbx sessions rm --sandbox NAME")
            const callerAdmin = !served() || envOf("SBX_PERSON_ADMIN") === "1"
            const callerPerson = envOf("SBX_USER") ?? ""
            const deletable = stores.stores.filter((s) => (id ? s.deleteSession : s.deleteBySandbox))
            if (id) {
              const session = await one(ctx, stores, id, "rm", values)
              if (served() && !callerAdmin && session.person && account(session.person) !== account(callerPerson)) {
                throw new Error(`only an admin or ${session.person} may delete session ${session.id}`)
              }
              const perStore: Record<string, number> = {}
              for (const store of deletable) {
                perStore[store.name] = await store.deleteSession!(
                  { profile: ctx.profile.name, sandbox: session.sandbox, harness: session.harness, person: session.person, repo: session.repo },
                  session.id,
                )
              }
              const deleted = Math.max(0, ...Object.values(perStore))
              if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, deleted, stores: perStore, id: session.id, sandbox: session.sandbox, harness: session.harness }, null, 2))
              return ctx.say(`deleted session ${session.id} (${session.sandbox}/${session.harness})`)
            }
            if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(sandbox!)) {
              throw new Error("sandbox must be a valid sandbox name (lowercase letters, digits, dashes, max 31)")
            }
            if (served() && !callerAdmin) {
              for (let offset = 0; ; offset += 100) {
                const listed = await stores.reader.list({ profile: ctx.profile.name, sandbox, limit: 100, offset })
                const foreign = listed.sessions.find((s) => s.person && account(s.person) !== account(callerPerson))
                if (foreign) throw new Error(`only an admin or ${foreign.person} may delete stored sessions for ${sandbox}`)
                if (listed.sessions.length < 100) break
              }
            }
            const perStore: Record<string, number> = {}
            for (const store of deletable) {
              perStore[store.name] = await store.deleteBySandbox!(ctx.profile.name, sandbox!)
            }
            const deleted = Math.max(0, ...Object.values(perStore))
            if (!deleted) throw new Error(`no stored sessions found for sandbox ${sandbox} in profile ${ctx.profile.name}`)
            if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, deleted, stores: perStore, sandbox }, null, 2))
            ctx.say(`deleted ${deleted} stored session(s) for ${sandbox}`)
          }),
      },
      {
        name: "sessions ingest",
        summary: "store sessions a sandbox sends (stdin: { repo, branch, commit, sessions: [...] }, a session whole or only what was added to it); only a sandbox runs this, through its control plane",
        internal: true,
        remote: true,
        sandbox: true,
        options: json,
        run: async (ctx, { values }) => {
          const caller = sandboxCaller()
          if (!caller || caller.profile !== ctx.profile.name) throw new Error("only a sandbox stores its sessions this way, through its control plane (the sandbox's own `sbx sessions push`); from here, `sbx sessions sync NAME`")
          const raw = await readStdinText()
          if (raw.length > MAX_INGEST_CHARS) throw new Error(`at most ${MAX_INGEST_CHARS} characters in one request`)
          let body: { repo?: unknown; branch?: unknown; commit?: unknown; sessions?: unknown }
          try {
            body = JSON.parse(raw) as typeof body
          } catch {
            throw new Error("stdin is one JSON object: { repo, branch, commit, sessions: [...] }")
          }
          if (!Array.isArray(body.sessions) || body.sessions.length > 100) throw new Error("sessions is a list of at most 100")
          const asked = (body.sessions as Array<Exported & { harness?: unknown; added?: { transcript?: unknown; native?: unknown } | null }>).flatMap((got) => {
            const harness = text(got?.harness).trim().toLowerCase()
            return /^[a-z0-9][a-z0-9._-]{0,31}$/.test(harness) ? [{ harness, got }] : []
          })
          const commit = text(body.commit)
          const target: Target = {
            profile: caller.profile,
            sandbox: caller.sandbox,
            person: await personOf(caller.owner),
            repo: repoOf(text(body.repo) || null),
            branch: text(body.branch).slice(0, 200) || null,
            commit: /^[0-9a-f]{40}$/i.test(commit) ? commit.toLowerCase() : null,
          }
          const found: IncomingSession[] = []
          /** Those whose start no store has as the sandbox does: it sends them again, whole. */
          const whole: Array<{ harness: string; id: string }> = []
          const done = await withStores(async (stores) => {
            const helds = asked.some(({ got }) => got.added) ? await Promise.all(stores.stores.map((store) => store.held?.(target).catch(() => undefined))) : []
            const keepsNative = stores.stores.some((store) => store.native)
            let chars = 0
            for (const { harness, got } of asked) {
              let full: Exported = got
              if (got.added) {
                const id = text(got.id).trim().slice(0, 200)
                const join = async (part: "transcript" | "native") => {
                  const added = addedPart(got.added?.[part])
                  if (!added || chars + added.from + added.text.length > MAX_INGEST_CHARS) return null
                  const all = await joinAdded(helds.flatMap((held) => (held ? [() => held(harness, id, part)] : [])), added)
                  chars += all?.length ?? 0
                  return all
                }
                const transcript = await join("transcript")
                const native = transcript !== null && got.added.native && keepsNative ? await join("native") : undefined
                if (transcript === null || native === null) {
                  // In the sandbox's own words, by which it finds it again.
                  whole.push({ harness: text(got.harness), id: text(got.id) })
                  continue
                }
                full = { ...got, transcript, native }
              }
              const one = incoming(harness, full)
              if (one) found.push(one)
            }
            return found.length ? stores.put(target, found) : { stored: {}, skipped: {}, failed: {} }
          })
          // `added`: this control plane takes the end of a session it has the start of.
          const result = { sandbox: caller.sandbox, received: found.length, ...done, added: true, whole }
          if (values.json) return console.log(JSON.stringify(result, null, 2))
          ctx.say(`stored ${found.length} session(s) from ${caller.sandbox}`)
        },
      },
      {
        name: "sessions reindex",
        summary: "put every session the knowledge store has into the profile's other stores (a \"sql\" store made after sessions were kept, or one that was emptied)",
        remote: true,
        options: { ...json, repo: narrow.repo },
        run: async (ctx, { values }) =>
          withStores(async (stores) => {
            const from = stores.stores.find((s) => s.name === "knowledge")
            const into = stores.stores.filter((s) => s !== from)
            if (!from || !into.length) throw new Error('reindex copies from the "knowledge" store into the others: [sessions] stores needs both, e.g. ["knowledge", "sql"]')
            const filter = { profile: ctx.profile.name, ...(typeof values.repo === "string" ? { repo: values.repo } : {}) }
            const all: SessionSummary[] = []
            for (let offset = 0; ; offset += 500) {
              const page = await from.list({ ...filter, limit: 500, offset })
              all.push(...page.sessions)
              if (page.sessions.length < 500) break
            }
            const groups = new Map<string, SessionSummary[]>()
            for (const s of all) {
              const key = `${s.repo}\0${s.person}\0${s.sandbox}\0${s.branch ?? ""}\0${s.commit ?? ""}`
              groups.set(key, [...(groups.get(key) ?? []), s])
            }
            const stored: Record<string, number> = {}
            for (const group of groups.values()) {
              const first = group[0]!
              const target: Target = { profile: first.profile || ctx.profile.name, sandbox: first.sandbox, person: first.person, repo: first.repo, branch: first.branch, commit: first.commit }
              const bodies: IncomingSession[] = []
              for (const s of group) {
                const got = await from.get({ profile: ctx.profile.name, sandbox: s.sandbox, harness: s.harness, person: s.person, repo: s.repo }, s.id)
                if (got.kind !== "found") continue
                bodies.push({ harness: s.harness, id: s.id, title: s.title, updatedAt: s.updatedAt, createdAt: s.createdAt, cwd: s.cwd, branch: s.branch, commit: s.commit, transcript: got.session.transcript })
              }
              for (const store of into) {
                const done = await store.put(target, bodies)
                stored[store.name] = (stored[store.name] ?? 0) + done.stored
              }
            }
            if (values.json) return console.log(JSON.stringify({ sessions: all.length, stored }, null, 2))
            ctx.say(`${all.length} session(s) in ${from.description}: ${Object.entries(stored).map(([name, n]) => `${n} stored in ${name}`).join(", ") || "nothing to do"}`)
          }),
      },
      {
        name: "sessions restore",
        summary: "put a stored session into an awake sandbox: where its harness can take one back, to go on with; otherwise its transcript, as a file to read",
        remote: true,
        positionals: "ID NAME",
        options: json,
        run: async (ctx, { values, positionals }) =>
          withStores(async (stores) => {
            const entry = await one(ctx, stores, positionals[0], "restore", {})
            const name = positionals[1]
            if (!name) throw new Error("say into which sandbox: sbx sessions restore ID NAME")
            const opened = await ctx.open(name)
            if (!opened) throw new Error(`${name} is asleep: wake it first (sbx up ${name})`)
            const harness = entry.harness
            const source = opened.ctx.registry.sessionSources.find((s) => s.harness === harness)
            const keeper = stores.stores.find((s) => s.native)
            const native = keeper?.native ? await keeper.native(entry) : null
            const cwd = opened.ctx.sandbox.workdir
            let result: { how: "resumable" | "transcript"; next: string }
            if (source?.restore && native) {
              const done = await opened.instance.exec(source.restore, { stdin: JSON.stringify({ id: entry.id, cwd, native }), timeoutSeconds: 120 })
              if (done.code !== 0) throw new Error(`${harness} did not take it back: ${(done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 300)}`)
              result = { how: "resumable", next: done.stdout.trim().split("\n").pop() ?? "" }
            } else {
              // No way back into this harness (or it is not in this sandbox): the transcript, to read.
              const file = `${RESTORED}/${(harness || "agent").replace(/[^A-Za-z0-9._-]/g, "_")}-${entry.id.replace(/[^A-Za-z0-9._-]/g, "_")}.md`
              const done = await opened.instance.exec(`mkdir -p ${RESTORED} && cat > ${sq(file)} && chmod 644 ${sq(file)}`, { stdin: entry.transcript, timeoutSeconds: 60 })
              if (done.code !== 0) throw new Error(`could not write ${file} in ${name}: ${(done.stderr || done.stdout).trim().slice(-200)}`)
              result = { how: "transcript", next: `its transcript is at ${file} in ${name}: start a new session and have the agent read it` }
            }
            const { transcript: _t, truncated: _u, ...row } = entry
            if (values.json) return console.log(JSON.stringify({ ...row, into: name, ...result }, null, 2))
            ctx.say(result.how === "resumable" ? `restored into ${name}: ${result.next}` : `${harness || "this harness"} cannot take a session back, so ${result.next}`)
          }),
      },
    ],
  }
}
