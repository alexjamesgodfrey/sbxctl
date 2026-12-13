/**
 * The start command: what a sandbox does by itself each time it wakes. A profile names one
 * command; it runs in the main repo's directory on every boot, after the setup scripts, with
 * nobody watching. Together with a wake schedule (`sbx wake NAME --cron ...`) that is a job: the
 * sandbox comes up, does its work, and goes back to sleep.
 *
 * Inside the sandbox a small runner (guest/run-start.sh) starts the command, ends it when it
 * runs too long, and writes how it ended. Outside, whatever acts on the schedules (`sbx wake
 * --due`, every minute) looks at awake sandboxes (`watch`): when a run has ended, its exit
 * status is noted on the sandbox, where `sbx ls --json` and `sbx runs ls` find it, and the end of
 * its log and the text files it left in `$SBX_OUT` are kept in the profile's knowledge store:
 *
 *   v1/repos/<owner>/<name>/people/<person>/runs/_index/<sandbox>.jsonl
 *   v1/repos/<owner>/<name>/people/<person>/runs/items/<sandbox>/<run>/status.json
 *   v1/repos/<owner>/<name>/people/<person>/runs/items/<sandbox>/<run>/log.txt
 *   v1/repos/<owner>/<name>/people/<person>/runs/items/<sandbox>/<run>/out/<file>
 *
 * The sandbox is given no credential for any of it: the broker host reads the result out, as it
 * does with sessions. After a wake nobody asked for by hand, the sandbox sleeps as soon as its
 * result was collected.
 */
import { allEntries, itemPrefix, part, readIndex, repoKey, writeIndex, type Entry, type KnowledgeStore } from "../../core/knowledge.ts"
import type { Instance, PluginCommand, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import gather from "./guest/gather.py" with { type: "text" }
import post from "./guest/post.sh" with { type: "text" }
import runStart from "./guest/run-start.sh" with { type: "text" }

export interface StartOptions {
  /** A shell command line, run in the main repo's directory on every boot, after the setup scripts. */
  readonly command: string
  /** The command is ended after this many minutes, and its run counts as failed (exit 124). 0: no limit. Default 60. */
  readonly timeoutMinutes?: number
  /** Where results are kept. Without one they are only noted on the sandbox. */
  readonly store?: KnowledgeStore
  /** Who the person on this machine is in the store. Default: this machine's account. */
  readonly person?: () => Promise<string>
}

/** How a run ended, as it is noted on its sandbox (`plugins.start.last`) and kept with its result. */
export interface RunResult {
  readonly run: string
  readonly exit: number
  /** Epoch seconds. */
  readonly startedAt: number
  readonly endedAt: number
  /** It ran into the profile's time limit and was ended. */
  readonly timedOut: boolean
  /** The wake was a schedule's: nobody asked for it by hand. */
  readonly unattended: boolean
  /** Where its log and files are in the knowledge store; null when the profile has none or storing failed. */
  readonly stored: string | null
}

const FOLDER = "runs"
/** Runs kept in a sandbox's index; their files stay, the index is what `sbx runs ls` reads. */
const KEEP = 500
const GATHER = "/run/sbx/start/gather.py"
const STATUS = "/var/lib/sbx/start/status"

interface GuestStatus {
  readonly run: string
  readonly state: "running" | "done"
  readonly startedAt: number
  readonly unattended: boolean
  readonly exit?: number
  readonly endedAt?: number
  readonly timedOut?: boolean
}
interface Gathered {
  readonly log: string
  readonly files: ReadonlyArray<{ readonly path: string; readonly size: number; readonly text?: string; readonly skipped?: string }>
}

const RUN_RE = /^[0-9A-Za-z-]{1,64}$/
const statusOf = (text: string): GuestStatus | null => {
  try {
    const got = JSON.parse(text.trim().split("\n").pop() ?? "") as GuestStatus
    return got && typeof got.run === "string" && RUN_RE.test(got.run) && (got.state === "running" || got.state === "done") && typeof got.startedAt === "number" ? got : null
  } catch {
    return null
  }
}
/** What a sandbox's record says of its last run, when it says one. */
export const lastRun = (noted: unknown): RunResult | null => {
  const last = (noted as { last?: RunResult } | undefined)?.last
  return last && typeof last.run === "string" && typeof last.exit === "number" && typeof last.endedAt === "number" ? last : null
}
const iso = (seconds: number) => new Date(seconds * 1000).toISOString()
const inBatches = async <A>(items: ReadonlyArray<A>, each: (item: A) => Promise<void>, size = 6) => {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(each))
}
/**
 * A file's place under a run, and back. Each part of its path is kept apart, and none can climb
 * out. A character a key can't hold is written as `+` and its bytes in hex, as is `+` itself and
 * a dot a part begins with: two different names never share a key, and the name is read back
 * from the key as it was.
 */
export const fileKey = (path: string) =>
  path
    .split("/")
    .filter((p) => p && p !== "." && p !== "..")
    .map((p) => [...new TextEncoder().encode(p)].map((byte, at) => (/[A-Za-z0-9_-]/.test(String.fromCharCode(byte)) || (byte === 0x2e && at > 0) ? String.fromCharCode(byte) : `+${byte.toString(16).toUpperCase().padStart(2, "0")}`)).join(""))
    .join("/")
export const fileName = (key: string) =>
  key
    .split("/")
    .map((p) => {
      const bytes: number[] = []
      for (let at = 0; at < p.length; at++) {
        if (p[at] === "+" && /^[0-9A-F]{2}$/.test(p.slice(at + 1, at + 3))) {
          bytes.push(parseInt(p.slice(at + 1, at + 3), 16))
          at += 2
        } else bytes.push(p.charCodeAt(at))
      }
      return new TextDecoder().decode(new Uint8Array(bytes))
    })
    .join("/")

export const start = (options: StartOptions): SandboxPlugin => {
  const command = options.command.trim()
  if (!command) throw new Error('start: command is a shell command line, such as ".sbxctl/jobs/nightly.sh"')
  const minutes = options.timeoutMinutes ?? 60
  if (!Number.isFinite(minutes) || minutes < 0) throw new Error(`start: timeout_minutes is a number of minutes, 0 for no limit, not ${JSON.stringify(options.timeoutMinutes)}`)
  const { store } = options
  const me = () => (options.person ? options.person() : Promise.resolve(account()))
  /** Whose a sandbox's runs are: the person who made it, as with its sessions. */
  const personOf = async (ctx: SandboxContext) => (!ctx.sandbox.owner || account(ctx.sandbox.owner) === account() ? me() : account(ctx.sandbox.owner))

  /** Keep a run's log and files in the knowledge store; where, or null without a store. */
  const keep = async (ctx: SandboxContext, instance: Instance, status: GuestStatus): Promise<string | null> => {
    if (!store) return null
    const { name } = ctx.sandbox
    const repo = repoKey(ctx.sandbox.repo)
    const person = await personOf(ctx)
    const at = `${itemPrefix(repo, person, FOLDER, name)}${part(status.run)}`
    const ran = await instance.exec(`python3 ${GATHER}`, { timeoutSeconds: 180 })
    let got: Gathered = { log: "", files: [] }
    if (ran.code === 0) {
      try {
        got = JSON.parse(ran.stdout) as Gathered
      } catch {
        ctx.say(`start: what ${name}'s run left could not be read; only how it ended is kept`)
      }
    } else {
      // No python3 in the image: the log is still worth having.
      const log = await instance.exec("tail -c 262144 /var/log/sbx-start.log 2>/dev/null", { timeoutSeconds: 60 }).catch(() => null)
      got = { log: log?.stdout ?? "", files: [] }
      ctx.say(`start: the files ${name}'s run left were not read (${(ran.stderr || ran.stdout).trim().split("\n").pop()?.slice(0, 200) || `exit ${ran.code}`}); its log is kept`)
    }
    const files = (got.files ?? []).filter((f) => typeof f?.path === "string")
    const kept = files.filter((f) => typeof f.text === "string")
    const result = { ...status, profile: ctx.profile.name, sandbox: name, command, files: files.map(({ path, size, skipped }) => ({ path, size, ...(skipped ? { skipped } : {}) })) }
    await inBatches(
      [[`${at}/log.txt`, got.log ?? ""] as const, [`${at}/status.json`, `${JSON.stringify(result, null, 2)}\n`] as const, ...kept.map((f) => [`${at}/out/${fileKey(f.path)}`, f.text!] as const)],
      ([key, body]) => store.put(key, body),
    )
    const entry: Entry = {
      v: 1,
      folder: FOLDER,
      id: status.run,
      repo,
      person,
      source: name,
      title: `${ctx.profile.name}: ${command.slice(0, 120)}: exit ${status.exit}${status.timedOut ? " (ended at the time limit)" : ""}`,
      createdAt: iso(status.startedAt),
      updatedAt: iso(status.endedAt ?? status.startedAt),
      bodyKey: `${at}/log.txt`,
      extra: {
        profile: ctx.profile.name,
        exit: String(status.exit),
        timedOut: String(status.timedOut === true),
        unattended: String(status.unattended === true),
        files: String(kept.length),
        ...(ctx.sandbox.branch ? { branch: ctx.sandbox.branch } : {}),
      },
    }
    // The index is written last: an entry never points at a log that isn't there yet.
    const before = (await readIndex(store, repo, person, FOLDER, name)).filter((e) => e.id !== status.run)
    await writeIndex(store, repo, person, FOLDER, name, [...before, entry].slice(-KEEP))
    return at
  }

  /**
   * Look at a running sandbox: when its start command has ended and that run is not noted yet,
   * keep its result, note it on the sandbox, and tell the sandbox, which then sleeps if the wake
   * was a schedule's. Says what it noted, or null when there was nothing new.
   */
  const collect = async (ctx: SandboxContext, instance: Instance): Promise<RunResult | null> => {
    const read = await instance.exec(`cat ${STATUS} 2>/dev/null`, { timeoutSeconds: 30 })
    const status = statusOf(read.stdout)
    if (!status || status.state !== "done" || typeof status.exit !== "number" || typeof status.endedAt !== "number") return null
    const told = () => instance.exec(`mkdir -p /run/sbx/start && echo ${status.run} > /run/sbx/start/collected`, { timeoutSeconds: 30 }).catch(() => undefined)
    if (lastRun(ctx.state.get())?.run === status.run) {
      await told()
      return null
    }
    let stored: string | null = null
    try {
      stored = await keep(ctx, instance, status)
    } catch (cause) {
      ctx.say(`start: ${ctx.sandbox.name}'s run was not kept in ${store?.description ?? "the knowledge store"} (${cause instanceof Error ? cause.message.split("\n")[0] : String(cause)}); how it ended is noted on the sandbox`)
    }
    const result: RunResult = { run: status.run, exit: status.exit, startedAt: status.startedAt, endedAt: status.endedAt, timedOut: status.timedOut === true, unattended: status.unattended === true, stored }
    ctx.state.set({ last: result })
    await told()
    ctx.say(`${ctx.sandbox.name}: the start command ended with exit ${result.exit}${result.timedOut ? ", at its time limit" : ""} after ${Math.max(0, result.endedAt - result.startedAt)}s${stored ? `; kept in ${store!.description}` : ""}`)
    return result
  }

  const json = { json: { type: "boolean" as const, description: "print it as JSON" } }
  const entries = async (sandbox?: string) => (store ? (await allEntries(store, FOLDER)).filter((e) => !sandbox || e.source === sandbox) : [])
  const row = (e: Entry) => ({
    run: e.id,
    sandbox: e.source,
    profile: e.extra?.profile ?? null,
    repo: e.repo,
    person: e.person,
    exit: e.extra?.exit === undefined ? null : Number(e.extra.exit),
    timedOut: e.extra?.timedOut === "true",
    unattended: e.extra?.unattended === "true",
    startedAt: e.createdAt ?? null,
    endedAt: e.updatedAt,
    files: Number(e.extra?.files ?? 0),
  })
  const commands: PluginCommand[] = [
    {
      name: "runs ls",
      summary: "how the start command ended each time it ran ([start]), the newest first; --sandbox NAME: only that sandbox's runs",
      output: {
        type: "object",
        properties: {
          store: { type: "string", description: "where the runs are kept" },
          runs: {
            type: "array",
            description: "the runs, the newest first",
            items: {
              type: "object",
              properties: {
                run: { type: "string", description: "the run's id (`runs show`)" },
                sandbox: { type: "string", description: "the sandbox it ran in" },
                profile: { anyOf: [{ type: "string" }, { type: "null" }], description: "its profile" },
                repo: { type: "string", description: "the repo" },
                person: { type: "string", description: "whose sandbox" },
                exit: { anyOf: [{ type: "integer" }, { type: "null" }], description: "how it ended; null while it runs" },
                timedOut: { type: "boolean", description: "it ran out of time" },
                unattended: { type: "boolean", description: "a scheduled run nobody watched" },
                startedAt: { anyOf: [{ type: "string" }, { type: "null" }], description: "when it started" },
                endedAt: { type: "string", description: "when it ended" },
                files: { type: "integer", description: "files it kept" },
              },
              required: ["run", "sandbox", "endedAt"],
            },
          },
        },
        required: ["runs"],
      },
      list: { items: "runs", key: ["run"], text: ["sandbox", "repo", "person", "profile"] },
      options: { ...json, sandbox: { type: "string", description: "only this sandbox's runs" } },
      remote: true,
      run: async (ctx, { values }) => {
        if (!store) throw new Error(`profile ${ctx.profile.name} has no knowledge store to keep runs in; the last run of each sandbox is in \`sbx ls --json\` (lastRun)`)
        const rows = (await entries(typeof values.sandbox === "string" ? values.sandbox : undefined)).map(row)
        if (values.json) return console.log(JSON.stringify({ store: store.description, runs: rows }, null, 2))
        if (!rows.length) return ctx.say("no runs are kept yet")
        for (const r of rows) console.log(`${r.endedAt}  ${r.sandbox.padEnd(20)} exit ${String(r.exit).padEnd(4)}${r.timedOut ? " (time limit)" : ""}  ${r.files} file(s)  ${r.run}`)
      },
    },
    {
      name: "runs show",
      summary: "one run: how it ended, the end of its log and the files it left in $SBX_OUT (--json has the files' contents)",
      positionals: "RUN",
      options: json,
      remote: true,
      run: async (ctx, { values, positionals }) => {
        if (!store) throw new Error(`profile ${ctx.profile.name} has no knowledge store to keep runs in`)
        const id = positionals[0]
        if (!id) throw new Error("say which run: sbx runs show RUN (`sbx runs ls` lists them)")
        const found = (await entries()).filter((e) => e.id === id || e.id.startsWith(id))
        if (!found.length) throw new Error(`no run is kept as ${id}: \`sbx runs ls\` lists them`)
        if (found.length > 1 && !found.some((e) => e.id === id)) throw new Error(`${id} is the start of ${found.length} runs: ${found.slice(0, 5).map((e) => e.id).join(", ")}`)
        const entry = found.find((e) => e.id === id) ?? found[0]!
        const at = entry.bodyKey.slice(0, -"/log.txt".length)
        const [log, statusText, keys] = await Promise.all([store.get(entry.bodyKey), store.get(`${at}/status.json`), store.list(`${at}/out/`)])
        const files = Object.fromEntries(await Promise.all([...keys].sort().map(async (key) => [fileName(key.slice(`${at}/out/`.length)), (await store.get(key)) ?? ""] as const)))
        if (values.json) return console.log(JSON.stringify({ ...row(entry), store: store.description, at, status: statusText ? JSON.parse(statusText) : null, log: log ?? "", out: files }, null, 2))
        const r = row(entry)
        console.log(`${r.run}: ${r.sandbox} (${r.profile ?? "?"}), exit ${r.exit}${r.timedOut ? ", ended at its time limit" : ""}, ${r.startedAt ?? "?"} to ${r.endedAt}`)
        console.log(`files: ${Object.keys(files).join(", ") || "none"}`)
        console.log((log ?? "").split("\n").slice(-60).join("\n"))
      },
    },
  ]

  return {
    id: "start",
    kind: "core",
    doctor: () => [
      {
        level: "info",
        label: `start: \`${command.slice(0, 80)}\` runs on every wake${minutes > 0 ? `, for ${minutes} minutes at most` : ""}; results are ${store ? `kept in ${store.description}` : "noted on the sandbox only (no knowledge store)"}`,
      },
    ],
    guest: (ctx) => ({
      env: {
        SBX_START_COMMAND: command,
        SBX_START_TIMEOUT_SECONDS: String(Math.round(minutes * 60)),
        // A schedule's wake: the sandbox sleeps again when the command has ended.
        SBX_START_UNATTENDED: ctx.sandbox.unattended ? "1" : "0",
        // `sbx up NAME --no-start`: to look around in it, not to run it.
        SBX_START_SKIP: ctx.sandbox.skipStart ? "1" : "0",
      },
      files: [
        { path: "/run/sbx/start/run-start.sh", content: runStart, mode: "700" },
        { path: GATHER, content: gather },
      ],
      steps: [
        // After the setup scripts (post 10), which it may need; the steps after it do not wait for it.
        { kind: "post", order: 12, name: "start", script: post },
        { kind: "activity", name: "start", script: activity },
      ],
    }),
    info: () => [`runs \`${command.slice(0, 80)}\` on every wake (--no-start: not this time)`],
    watch: async (ctx, instance) => void (await collect(ctx, instance)),
    // Put to sleep from outside (`sbx sleep`): a run that has ended is kept first.
    beforeSleep: async (ctx, instance) => void (await collect(ctx, instance)),
    commands,
  }
}
