/**
 * Sessions: what the agents in a sandbox said and did, kept in the profile's knowledge store
 * (core/knowledge.ts) so it outlasts the sandbox and can be searched, across sandboxes,
 * harnesses and people, from this machine and from inside a sandbox.
 *
 * This plugin knows no harness. Each harness's own plugin says where its sessions are
 * (`registry.sessionSources`); this one asks each for what is new, when a sandbox is put to
 * sleep and when it wakes (which catches a sandbox that slept by itself), and stores them
 * under the sandbox's repo and the person who made the sandbox:
 *
 *   v1/repos/<owner>/<name>/people/<person>/sessions/_index/<sandbox>.jsonl
 *   v1/repos/<owner>/<name>/people/<person>/sessions/items/<sandbox>/<harness>/<id>/transcript.md
 *
 * Nothing is mounted into the sandbox and it is given no credential: the broker host reads the
 * sessions out and writes the store. The other way, what is stored about a sandbox's repo is
 * handed to it as plain files when it wakes, with an MCP server over them, so that its agents
 * can look up earlier work without reaching the store.
 */
import { allEntries, itemPrefix, part, readIndex, repoKey, writeIndex, type Entry, type KnowledgeStore } from "../../core/knowledge.ts"
import { sq } from "../../core/host.ts"
import type { Instance, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import mcp from "./guest/mcp.py" with { type: "text" }
import receive from "./guest/receive.py" with { type: "text" }

export interface SessionsOptions {
  readonly store: KnowledgeStore
  /** Who the person on this machine is in the store (their GitHub name). Default: this machine's account. */
  readonly person?: () => Promise<string>
  /** false: a sandbox is not handed what is stored about its repo. */
  readonly inSandbox?: boolean
}

const FOLDER = "sessions"
/** What a sandbox is handed at most: the newest sessions of its repo, up to this much text. */
const HAND_OVER = { sessions: 200, chars: 8_000_000 }
const MCP = "/run/sbx/sessions/mcp.py"
const RECEIVE = "/run/sbx/sessions/receive.py"
/** Outside the repos: a restored transcript is not something to commit. */
const RESTORED = "/var/lib/sbx/knowledge/restored"

/** A session the harness printed (see SessionSource). */
interface Exported {
  id?: unknown
  title?: unknown
  updatedAt?: unknown
  createdAt?: unknown
  cwd?: unknown
  transcript?: unknown
  native?: unknown
}
const text = (value: unknown) => (typeof value === "string" ? value : "")
/** A few at a time: a store over a network should neither wait for each nor be flooded. */
const inBatches = async <A>(items: ReadonlyArray<A>, each: (item: A) => Promise<void>, size = 6) => {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(each))
}

export const sessions = (options: SessionsOptions): SandboxPlugin => {
  const { store } = options
  const me = () => (options.person ? options.person() : Promise.resolve(account()))
  /** Whose a sandbox's sessions are: the person who made it. For one's own, the name one has in the store. */
  const personOf = async (ctx: SandboxContext) => (!ctx.sandbox.owner || account(ctx.sandbox.owner) === account() ? me() : account(ctx.sandbox.owner))

  /** Store what is new in a sandbox's sessions; how many were stored, by harness. */
  const sync = async (ctx: SandboxContext, instance: Instance): Promise<Record<string, number>> => {
    const { name } = ctx.sandbox
    const repo = repoKey(ctx.sandbox.repo)
    const person = await personOf(ctx)
    const before = await readIndex(store, repo, person, FOLDER, name)
    const entries = new Map(before.map((e) => [`${e.extra?.harness}/${e.id}`, e]))
    const stored: Record<string, number> = {}
    const writes: Array<readonly [string, string]> = []
    // Where the repo stood: a transcript says what was asked and answered, the code is in git.
    // Query HEAD and every harness exporter concurrently, then process results in deterministic order.
    const [headRan, ...sourceResults] = await Promise.all([
      instance.exec(`git -C ${sq(ctx.sandbox.workdir)} rev-parse HEAD 2>/dev/null`, { timeoutSeconds: 20 }).catch(() => null),
      ...ctx.registry.sessionSources.map((source) => {
        const known = Object.fromEntries(before.filter((e) => e.extra?.harness === source.harness).map((e) => [e.id, e.updatedAt]))
        return instance
          .exec(source.command, { stdin: JSON.stringify(known), timeoutSeconds: 180 })
          .catch((err): { code: number; stdout: string; stderr: string } => ({ code: 1, stdout: "", stderr: err instanceof Error ? err.message : String(err) }))
      }),
    ])
    const head = headRan?.stdout.trim() ?? ""
    const commit = /^[0-9a-f]{40}$/.test(head) ? head : ""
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
        const id = text(got?.id)
        const transcript = text(got?.transcript)
        if (!id || !transcript) continue
        const at = `${itemPrefix(repo, person, FOLDER, name)}${part(source.harness)}/${part(id)}`
        const native = text(got.native)
        const entry: Entry = {
          v: 1,
          folder: FOLDER,
          id,
          repo,
          person,
          source: name,
          title: text(got.title).replace(/\s+/g, " ").trim().slice(0, 200) || id,
          ...(text(got.createdAt) ? { createdAt: text(got.createdAt) } : {}),
          updatedAt: text(got.updatedAt) || new Date().toISOString(),
          bodyKey: `${at}/transcript.md`,
          extra: {
            harness: source.harness,
            profile: ctx.profile.name,
            ...(ctx.sandbox.branch ? { branch: ctx.sandbox.branch } : {}),
            ...(commit ? { commit } : {}),
            ...(text(got.cwd) ? { cwd: text(got.cwd) } : {}),
            ...(native ? { nativeKey: `${at}/native` } : {}),
          },
        }
        writes.push([entry.bodyKey, transcript])
        if (native) writes.push([`${at}/native`, native])
        entries.set(`${source.harness}/${id}`, entry)
        stored[source.harness] = (stored[source.harness] ?? 0) + 1
      }
    }
    await inBatches(writes, ([key, body]) => store.put(key, body), 16)
    // The index is written last: an entry never points at a transcript that isn't there yet.
    if (Object.keys(stored).length) await writeIndex(store, repo, person, FOLDER, name, [...entries.values()])
    return stored
  }

  /**
   * Hand a sandbox what is stored about its repo: the newest sessions, anyone's that this
   * machine can read, as files. Only into a sandbox this person made: what one person may read
   * is not for everyone who can enter a sandbox of someone else's.
   */
  const handOver = async (ctx: SandboxContext, instance: Instance): Promise<number> => {
    if (options.inSandbox === false || !ctx.sandbox.repo) return 0
    if (ctx.sandbox.owner && account(ctx.sandbox.owner) !== account()) return 0
    const files: Record<string, string> = {}
    const index: string[] = []
    let chars = 0
    const recent = (await allEntries(store, FOLDER, repoKey(ctx.sandbox.repo))).slice(0, HAND_OVER.sessions)
    const bodies = new Array<string>(recent.length)
    await inBatches(
      recent.map((e, i) => [e, i] as const),
      async ([e, i]) => {
        bodies[i] = (await store.get(e.bodyKey)) ?? ""
      },
      16,
    )
    for (let i = 0; i < recent.length; i++) {
      const e = recent[i]!
      const body = bodies[i]!
      if (!body || chars + body.length > HAND_OVER.chars) continue
      chars += body.length
      const file = `${part(e.person)}/${part(e.source)}/${part(e.extra?.harness ?? "agent")}/${part(e.id)}.md`
      files[file] = body
      index.push(JSON.stringify({ id: e.id, title: e.title, harness: e.extra?.harness ?? "", sandbox: e.source, person: e.person, updatedAt: e.updatedAt, file }))
    }
    files["index.jsonl"] = index.join("\n") + (index.length ? "\n" : "")
    const done = await instance.exec(`python3 ${RECEIVE}`, { stdin: JSON.stringify({ files }), timeoutSeconds: 120 })
    if (done.code !== 0) throw new Error((done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 200) ?? "could not hand them over")
    return index.length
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
      const stored = await sync(ctx, instance)
      const total = Object.values(stored).reduce((a, b) => a + b, 0)
      if (total) ctx.say(`sessions: stored ${total} from ${ctx.sandbox.name} (${Object.entries(stored).map(([h, n]) => `${h} ${n}`).join(", ")})`)
    })

  const row = (e: Entry) => ({
    id: e.id, title: e.title, harness: e.extra?.harness ?? "", sandbox: e.source, person: e.person, repo: e.repo, updatedAt: e.updatedAt,
    ...(e.extra?.branch ? { branch: e.extra.branch } : {}),
    ...(e.extra?.commit ? { commit: e.extra.commit } : {}),
  })
  const table = (rows: ReadonlyArray<ReturnType<typeof row> & { snippet?: string }>) => {
    if (!rows.length) return console.log("no sessions")
    for (const r of rows) {
      console.log(`${r.updatedAt.slice(0, 16).replace("T", " ")}  ${r.repo}  ${r.person}  ${r.sandbox}  ${r.harness}  ${r.id}\n    ${r.title}${r.snippet ? `\n    … ${r.snippet} …` : ""}`)
    }
  }
  const json = { json: { type: "boolean" as const, description: "print JSON" } }
  const narrow = {
    repo: { type: "string" as const, description: "only this repo's (owner/name)" },
    person: { type: "string" as const, description: "only this person's" },
    sandbox: { type: "string" as const, description: "only this sandbox's" },
    harness: { type: "string" as const, description: "only this harness's (claude, codex, t3, ...)" },
  }
  const chosen = async (values: Record<string, unknown>) =>
    (await allEntries(store, FOLDER, typeof values.repo === "string" ? repoKey(`https://github.com/${values.repo}`) : undefined)).filter(
      (e) => (!values.person || e.person === values.person) && (!values.sandbox || e.source === values.sandbox) && (!values.harness || e.extra?.harness === values.harness),
    )
  /** The one stored session an id (or the start of one) names. */
  const one = async (id: string | undefined, what: string) => {
    if (!id) throw new Error(`say which session: sbx sessions ${what} ID (sbx sessions ls lists them)`)
    const matches = (await allEntries(store, FOLDER)).filter((e) => e.id === id || e.id.startsWith(id))
    const exact = matches.filter((e) => e.id === id)
    const found = exact.length ? exact : matches
    if (!found.length) throw new Error(`no stored session ${id} (sbx sessions ls lists them)`)
    if (found.length > 1) throw new Error(`${id} is the start of ${found.length} sessions: ${found.slice(0, 5).map((e) => e.id).join(", ")}`)
    return found[0]!
  }

  return {
    id: "sessions",
    kind: "tool",
    register: (ctx) => {
      if (options.inSandbox !== false) ctx.registry.mcpServers.push({ name: "sessions", command: "python3", args: [MCP] })
    },
    guest: () => ({
      files: [
        { path: MCP, content: mcp },
        { path: RECEIVE, content: receive },
      ],
    }),
    doctor: async () => [{ level: "ok", label: `sessions are kept in ${store.description}` }],
    beforeSleep: storeNow,
    // A sandbox that slept by itself was not asked first: what it had is read when it wakes.
    // Then it is handed what is stored about its repo, a new sandbox too.
    ready: async (ctx, instance) => {
      if (!ctx.sandbox.firstBoot) await storeNow(ctx, instance)
      await quietly(ctx, async () => void (await handOver(ctx, instance)))
    },
    commands: [
      {
        name: "sessions sync",
        summary: "store what is new in a sandbox's sessions now, and hand it what is stored about its repo (it must be awake; both also happen at every wake, the first at every sleep)",
        positionals: "NAME",
        options: json,
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name) throw new Error("say which sandbox: sbx sessions sync NAME")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep: its sessions were stored when it went to sleep, or will be when it wakes (sbx up ${name})`)
          const stored = await sync(opened.ctx, opened.instance)
          const handed = await handOver(opened.ctx, opened.instance)
          if (values.json) return console.log(JSON.stringify({ sandbox: name, store: store.description, stored, handedOver: handed }, null, 2))
          const total = Object.values(stored).reduce((a, b) => a + b, 0)
          ctx.say(`${total ? `stored ${total} session(s) from ${name} in ${store.description}` : `nothing new in ${name}`}; it has ${handed} earlier session(s) of its repo`)
        },
      },
      {
        name: "sessions ls",
        summary: "the stored sessions, newest first, from every repo, person, sandbox and harness",
        options: { ...json, ...narrow },
        run: async (_ctx, { values }) => {
          const rows = (await chosen(values)).map(row)
          if (values.json) return console.log(JSON.stringify({ store: store.description, sessions: rows }, null, 2))
          table(rows)
        },
      },
      {
        name: "sessions search",
        summary: "stored sessions whose title or transcript has every word of QUERY",
        positionals: "QUERY...",
        options: { ...json, ...narrow },
        run: async (_ctx, { values, positionals }) => {
          const words = positionals.join(" ").toLowerCase().split(/\s+/).filter(Boolean)
          if (!words.length) throw new Error("say what to look for: sbx sessions search QUERY")
          const found: Array<ReturnType<typeof row> & { snippet?: string }> = []
          const entries = await chosen(values)
          const bodies = new Array<string>(entries.length)
          await inBatches(
            entries.map((e, i) => [e, i] as const),
            async ([e, i]) => {
              bodies[i] = (await store.get(e.bodyKey)) ?? ""
            },
            16,
          )
          for (let i = 0; i < entries.length; i++) {
            const e = entries[i]!
            const body = bodies[i]!
            const all = `${e.title}\n${body}`.toLowerCase()
            if (!words.every((w) => all.includes(w))) continue
            const hit = body.toLowerCase().indexOf(words[0]!)
            found.push({ ...row(e), ...(hit >= 0 ? { snippet: body.slice(Math.max(0, hit - 80), hit + 160).replace(/\s+/g, " ").trim() } : {}) })
          }
          if (values.json) return console.log(JSON.stringify({ store: store.description, query: words.join(" "), sessions: found }, null, 2))
          table(found)
        },
      },
      {
        name: "sessions show",
        summary: "one stored session's transcript, by its id (or the start of it)",
        positionals: "ID",
        options: json,
        run: async (_ctx, { values, positionals }) => {
          const entry = await one(positionals[0], "show")
          const transcript = (await store.get(entry.bodyKey)) ?? ""
          if (values.json) return console.log(JSON.stringify({ ...row(entry), transcript }, null, 2))
          console.log(transcript)
        },
      },
      {
        name: "sessions restore",
        summary: "put a stored session into an awake sandbox: where its harness can take one back, to go on with; otherwise its transcript, as a file to read",
        positionals: "ID NAME",
        options: json,
        run: async (ctx, { values, positionals }) => {
          const entry = await one(positionals[0], "restore")
          const name = positionals[1]
          if (!name) throw new Error("say into which sandbox: sbx sessions restore ID NAME")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep: wake it first (sbx up ${name})`)
          const harness = entry.extra?.harness ?? ""
          const source = opened.ctx.registry.sessionSources.find((s) => s.harness === harness)
          const native = entry.extra?.nativeKey ? await store.get(entry.extra.nativeKey) : null
          const cwd = opened.ctx.sandbox.workdir
          let result: { how: "resumable" | "transcript"; next: string }
          if (source?.restore && native) {
            const done = await opened.instance.exec(source.restore, { stdin: JSON.stringify({ id: entry.id, cwd, native }), timeoutSeconds: 120 })
            if (done.code !== 0) throw new Error(`${harness} did not take it back: ${(done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 300)}`)
            result = { how: "resumable", next: done.stdout.trim().split("\n").pop() ?? "" }
          } else {
            // No way back into this harness (or it is not in this sandbox): the transcript, to read.
            const file = `${RESTORED}/${part(harness || "agent")}-${part(entry.id)}.md`
            const done = await opened.instance.exec(`mkdir -p ${RESTORED} && cat > ${sq(file)} && chmod 644 ${sq(file)}`, { stdin: (await store.get(entry.bodyKey)) ?? "", timeoutSeconds: 60 })
            if (done.code !== 0) throw new Error(`could not write ${file} in ${name}: ${(done.stderr || done.stdout).trim().slice(-200)}`)
            result = { how: "transcript", next: `its transcript is at ${file} in ${name}: start a new session and have the agent read it` }
          }
          if (values.json) return console.log(JSON.stringify({ ...row(entry), into: name, ...result }, null, 2))
          ctx.say(result.how === "resumable" ? `restored into ${name}: ${result.next}` : `${harness || "this harness"} cannot take a session back, so ${result.next}`)
        },
      },
    ],
  }
}
