#!/usr/bin/env bun
/**
 * The sandbox's own `sbx`: what the agents and people inside a sandbox use, and the daemon that
 * runs there. It is the same release as the sbx that booted the sandbox (plugins/guest writes it
 * in on every boot), and it reaches the profile's control plane as this sandbox, never with a
 * credential of the profile.
 *
 *   sbx sessions search|ls|show   earlier sessions, of every sandbox, harness and person
 *   sbx sessions push             store this sandbox's sessions now
 *   sbx wake                      when this sandbox wakes by itself, read or set from inside
 *   sbx sleep [--until TIME]      put it to sleep now, and wake it again then
 *   sbx status                    this sandbox's hardware and agents, now
 *   sbx psp                       say an agent's status (Program Status Protocol, OSC 7501)
 *   sbx daemon                    what runs in the background (started at boot)
 *   sbx mcp                       the same commands as an MCP server, for agents that look there
 *
 * Like the sbx on a person's machine: `--json` prints one document on stdout and nothing else
 * there; a failure is `sbx: <why>` on stderr and exit 1; an option it does not know, exit 2.
 */
import { parseArgs } from "node:util"
import { call, stream } from "./api.ts"
import { GuestError, partNames, readConfig, readPart } from "./config.ts"
import { daemon } from "./daemon.ts"
import { formatGitFetch, formatGitStatus, gitFetch, gitStatus } from "./git.ts"
import { mcp } from "./mcp.ts"
import { s3Link } from "./s3.ts"
import { FILTERS, sessionsList, sessionsPush, sessionsReceive, sessionsSearch, sessionsShow, type Filter } from "./sessions.ts"
import { pspCommand, statusCommand } from "./telemetry.ts"

export const GUEST_COMMANDS: ReadonlyArray<readonly [string, string]> = [
  ["sessions search QUERY... [--repo R] [--person P] [--sandbox S] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N] [--json]", "sessions whose title or transcript matches QUERY, from every sandbox, harness and person of the profile, best first"],
  ["sessions ls [--repo R] [--person P] [--sandbox S] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N] [--json]", "stored sessions, newest first"],
  ["sessions show ID [--sandbox S] [--harness H] [--max-chars N] [--offset N] [--json]", "one stored session's transcript, by its id or the start of it"],
  ["sessions push [--json]", "store what is new in this sandbox's sessions now (the daemon does it every few minutes, and sbx at every sleep and wake)"],
  ["wake [--cron \"M H DOM MON DOW\"] [--at TIME] [--tz ZONE] [--off] [--json]", "when this sandbox wakes by itself: on a cron line, once at a time (2026-12-08T08:00 in --tz, else UTC; or +90m, +2h, +3d), or (--off) never; each option changes only what it names. With none: its schedule"],
  ["sleep [--until TIME] [--tz ZONE] [--json]", "put this sandbox to sleep now; --until: wake again by itself then, once (a cron line it has stays). `sbx sleep NAME`: a sandbox it spawned"],
  ["resize [--cpu N] [--memory M] [--reset] [--no-wake] [--wait-setup] [--json]", "change this sandbox's CPU or memory (when enabled by [sandbox] self_resize = true; stages, snapshots, sleeps and wakes this sandbox, ending running processes)"],
  ["spawn [--name N] [--prompt TEXT] [--tag KEY=VALUE]... [--harness NAME] [--provider P] [--wait-setup] [--json]", "spawn a bounded child sandbox from this sandbox, enforcing depth and child limits; --provider: on which of the profile's providers"],
  ["children [--json]", "list direct child sandboxes spawned from this sandbox"],
  ["run NAME [--cwd DIR] [--timeout SECONDS] -- COMMAND...", "run a command in a sandbox this one spawned; what it prints comes back as it goes, and its exit code is this command's"],
  ["sleep NAME [--json]", "put a sandbox this one spawned to sleep"],
  ["up NAME [--wait-setup] [--json]", "wake a sandbox this one spawned (it makes none: that is spawn)"],
  ["rm NAME [--tree] [--force] [--json]", "remove a child sandbox (or with --tree, descendants bottom-up)"],
  ["s3 link --port PORT --slot SLOT [--dev-url URL | --base-dir DIR] [--wait] [--timeout SECONDS] [--json]", "link an extra local T3/S3 server in this sandbox to the maker's S3 Connect account via the control plane"],
  ["git status [--dir DIR] [--json]", "show this repo's clone state (shallow/promisor/partial filter, branches, commits, tags)"],
  ["git fetch [BRANCH...] [--deepen N] [--depth N] [--unshallow] [--all-branches] [--tags] [--blobs] [--checkout] [--dir DIR] [--json]", "lazily fetch history, branches, tags or blobs from origin into a thin or blobless clone"],
  ["status [--json]", "this sandbox's hardware use and its agents' status, now"],
  ["psp STATE [--app A] [--msg M] [--progress N] ... ", "say an agent's status (Program Status Protocol, OSC 7501): `sbx psp --help`"],
  ["daemon [--once]", "what runs in the background: telemetry and the sessions' push (started at boot; --once does one round)"],
  ["mcp", "the sessions commands as an MCP server on stdio, for an agent that looks for tools there"],
  ["commands [--json]", "these commands, as a list"],
  ["config [--json]", "what this sbx knows about the sandbox: its name, profile, repo, control plane and what plugins asked of it"],
  ["version [--json]", "which sbxctl this is"],
]

const usage = () =>
  [
    "sbx (inside a sandbox): the sandbox's own sbx",
    "",
    ...GUEST_COMMANDS.map(([command, summary]) => `  sbx ${command}\n      ${summary}`),
    "",
    "The sbx on your own machine (sbx up, sbx ls, ...) is another program: it is not in here.",
  ].join("\n")

/** An option this command does not take, or a missing argument: exit 2, as parseArgs refuses. */
class Usage extends Error {}

type Options = Record<string, { type: "string" | "boolean"; multiple?: boolean; short?: string }>
const strict = (argv: ReadonlyArray<string>, options: Options): { values: Record<string, string | boolean | ReadonlyArray<string> | undefined>; positionals: string[] } => {
  try {
    const parsed = parseArgs({ args: [...argv], options: { ...options, help: { type: "boolean", short: "h" } }, allowPositionals: true, strict: true })
    return { values: parsed.values as Record<string, string | boolean | ReadonlyArray<string> | undefined>, positionals: parsed.positionals }
  } catch (cause) {
    throw new Usage(cause instanceof Error ? cause.message : String(cause))
  }
}
const str = (value: unknown) => (typeof value === "string" ? value : undefined)

const filterOptions = Object.fromEntries(FILTERS.map((name) => [name, { type: "string" as const }])) as Record<(typeof FILTERS)[number], { type: "string" }>
const filterOf = (values: Record<string, unknown>): Filter => {
  const out: Record<string, string> = {}
  for (const name of FILTERS) if (typeof values[name] === "string" && values[name]) out[name] = values[name] as string
  return out
}
const print = (value: unknown) => console.log(JSON.stringify(value, null, 2))

/**
 * When this sandbox wakes, set from inside it: `sbx wake` on the control plane, for this sandbox
 * only (the control plane lets a sandbox do that much). `sbx sleep` then puts it to sleep here,
 * as the idle watchdog does. A time without a zone is UTC: the sandbox's clock says nothing of
 * where its people are.
 */
const schedule = async (command: "wake" | "sleep", argv: ReadonlyArray<string>): Promise<number> => {
  const sleeping = command === "sleep"
  const { values, positionals } = strict(argv, sleeping ? { until: { type: "string" }, tz: { type: "string" }, json: { type: "boolean" } } : { cron: { type: "string" }, at: { type: "string" }, tz: { type: "string" }, off: { type: "boolean" }, json: { type: "boolean" } })
  if (values.help) return console.log(usage()), 0
  // `sbx sleep NAME`: a sandbox this one spawned, through the control plane.
  if (sleeping && positionals.length === 1 && values.until === undefined && values.tz === undefined) return child("sleep", positionals[0]!, { json: true }, values.json === true)
  if (positionals.length) throw new Usage(sleeping ? "sbx sleep is for this sandbox, or `sbx sleep NAME` (no --until) for one it spawned" : `sbx ${command} is for this sandbox: it takes no name`)
  const config = readConfig()
  const at = str(sleeping ? values.until : values.at)
  const options: Record<string, unknown> = {
    ...(sleeping ? {} : { cron: str(values.cron), off: values.off === true || undefined }),
    ...(at !== undefined ? { at, tz: str(values.tz) ?? "UTC" } : str(values.tz) !== undefined ? { tz: str(values.tz) } : {}),
  }
  const setting = Object.values(options).some((value) => value !== undefined)
  let wake: unknown = null
  if (!sleeping || setting) {
    const done = await call(config, "wake", [config.sandbox], { ...options, json: true })
    if (done.exit !== 0 || done.document === null) throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx wake failed on the control plane (exit ${done.exit})`)
    wake = (done.document as { wake?: unknown }).wake ?? null
  }
  if (!sleeping) {
    if (values.json) print({ sandbox: config.sandbox, wake })
    else console.log(describeWake(config.sandbox, wake))
    return 0
  }
  if (values.json) print({ sandbox: config.sandbox, sleeping: true, wake })
  else console.error(`${config.sandbox} is going to sleep${wake ? `; ${describeWake(config.sandbox, wake)}` : ""}`)
  const done = Bun.spawnSync(["/run/sbx/sleep.sh", "asked from inside (sbx sleep)"], { stdout: "ignore", stderr: "pipe" })
  if (done.exitCode !== 0) throw new GuestError(`/run/sbx/sleep.sh did not start: ${done.stderr.toString().trim() || `exit ${done.exitCode}`}`)
  return 0
}

/**
 * `sbx sleep NAME`, `sbx up NAME`: to a sandbox this one spawned, on the control plane, answered as
 * it goes (waking one takes minutes). The control plane lets a sandbox do this to its own children only.
 */
const child = async (command: "sleep" | "up", name: string, options: Record<string, unknown>, json: boolean): Promise<number> => {
  const config = readConfig()
  const done = await stream(config, command, [name], options, json ? {} : { stderr: (text) => process.stderr.write(text) })
  if (done.exit !== 0) throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx ${command} ${name} failed (exit ${done.exit})`)
  if (json) print(done.document ?? { sandbox: name })
  else console.log(command === "sleep" ? `${name} is asleep` : `${name} is awake`)
  return 0
}

const describeWake = (sandbox: string, wake: unknown): string => {
  const w = wake as { cron?: string; tz?: string; at?: string; next?: string } | null
  if (!w) return `${sandbox} has no scheduled wake: it wakes when someone wakes it`
  const what = [w.cron ? `on "${w.cron}" (${w.tz ?? "UTC"})` : "", w.at ? `once at ${w.at}` : ""].filter(Boolean).join(", and ")
  return `${sandbox} wakes ${what}; next: ${w.next ?? "never"}`
}

export const main = async (argv: ReadonlyArray<string>): Promise<number> => {
  const [first, second] = argv
  if (!first || first === "help" || first === "--help" || first === "-h") {
    console.log(usage())
    return 0
  }
  if (first === "version" || first === "--version") {
    const { values } = strict(argv.slice(1), { json: { type: "boolean" } })
    let config: { version: string; commit: string } = { version: "unknown", commit: "" }
    try {
      config = readConfig()
    } catch {
      // Outside a sandbox: what it is, without where.
    }
    if (values.json) print({ version: config.version, commit: config.commit, runtime: `bun ${Bun.version}` })
    else console.log(`sbx ${config.version}${config.commit ? ` (${config.commit.slice(0, 12)})` : ""}, the sandbox's own`)
    return 0
  }
  if (first === "commands") {
    const { values } = strict(argv.slice(1), { json: { type: "boolean" } })
    if (values.json) print({ commands: GUEST_COMMANDS.map(([usage, summary]) => ({ name: usage.split(" ").filter((w) => /^[a-z0-9]+$/.test(w)).slice(0, usage.startsWith("sessions") || usage.startsWith("s3 ") || usage.startsWith("git ") ? 2 : 1).join(" "), usage: `sbx ${usage}`, summary })) })
    else console.log(usage())
    return 0
  }
  if (first === "config") {
    const { values } = strict(argv.slice(1), { json: { type: "boolean" } })
    const config = readConfig()
    const parts = Object.fromEntries(partNames().map((name) => [name, readPart(name)]))
    if (values.json) print({ ...config, parts })
    else {
      console.log(`${config.sandbox} (profile ${config.profile}, made by ${config.owner}), sbx ${config.version}`)
      console.log(`repo ${config.repo ?? "none"}${config.branch ? ` on ${config.branch}` : ""}, in ${config.workdir}`)
      console.log(config.api ? `control plane ${config.api}` : "no control plane this sandbox can reach")
      console.log(`asked of it: ${Object.keys(parts).join(", ") || "nothing"}`)
    }
    return 0
  }
  if (first === "wake" || first === "sleep") return schedule(first, argv.slice(1))
  if (first === "status") return statusCommand(argv.slice(1))
  if (first === "psp") return pspCommand(argv.slice(1))
  if (first === "mcp") {
    strict(argv.slice(1), {})
    await mcp()
    return 0
  }
  if (first === "daemon") {
    const { values } = strict(argv.slice(1), { once: { type: "boolean" } })
    return daemon({ once: values.once === true })
  }
  if (first === "sessions") {
    const rest = argv.slice(2)
    if (second === "search") {
      const { values, positionals } = strict(rest, { ...filterOptions, limit: { type: "string" }, offset: { type: "string" }, json: { type: "boolean" } })
      if (values.help) return console.log(usage()), 0
      const query = positionals.join(" ").trim()
      if (!query) throw new Usage("say what to look for: sbx sessions search QUERY")
      const found = await sessionsSearch(query, filterOf(values), str(values.limit), str(values.offset))
      if (values.json) print(found)
      else table(found.results)
      return 0
    }
    if (second === "ls") {
      const { values } = strict(rest, { ...filterOptions, limit: { type: "string" }, offset: { type: "string" }, json: { type: "boolean" } })
      if (values.help) return console.log(usage()), 0
      const found = await sessionsList(filterOf(values), str(values.limit), str(values.offset))
      if (values.json) print(found)
      else table(found.sessions)
      return 0
    }
    if (second === "show") {
      const { values, positionals } = strict(rest, { sandbox: { type: "string" }, harness: { type: "string" }, "max-chars": { type: "string" }, offset: { type: "string" }, json: { type: "boolean" } })
      if (values.help) return console.log(usage()), 0
      const id = positionals[0]
      if (!id) throw new Usage("say which session: sbx sessions show ID (sbx sessions ls lists them)")
      const found = await sessionsShow(id, { sandbox: str(values.sandbox), harness: str(values.harness), maxChars: str(values["max-chars"]), offset: str(values.offset) })
      if (values.json) print(found)
      else {
        const one = found.session
        console.error(`${one.title} (${one.harness} in ${one.sandbox}, ${one.person}, ${one.updatedAt.slice(0, 16).replace("T", " ")})`)
        console.log(one.transcript)
      }
      return 0
    }
    if (second === "push") {
      const { values } = strict(rest, { json: { type: "boolean" } })
      if (values.help) return console.log(usage()), 0
      const done = await sessionsPush((line) => console.error(line), { retry: true })
      if (values.json) print(done)
      else if (done.sent || !done.warnings.length) console.error(done.sent ? `stored ${done.sent} session(s) (${done.skipped} unchanged)` : "nothing new to store")
      for (const warning of done.warnings) console.error(`sbx: ${warning}`)
      return done.warnings.length ? 1 : 0
    }
    if (second === "receive") {
      // What the sbx that woke a sandbox without a control plane hands it (plugins/sessions).
      strict(rest, {})
      console.log(await sessionsReceive())
      return 0
    }
    throw new Usage(`sbx sessions has no command ${JSON.stringify(second ?? "")}: search, ls, show or push`)
  }
  if (first === "s3") {
    const rest = argv.slice(2)
    if (second === "link") {
      const { values } = strict(rest, {
        port: { type: "string" },
        slot: { type: "string" },
        "dev-url": { type: "string" },
        "base-dir": { type: "string" },
        wait: { type: "boolean" },
        timeout: { type: "string" },
        json: { type: "boolean" },
      })
      if (values.help) return console.log(usage()), 0
      const port = Number(values.port)
      const slot = str(values.slot) ?? ""
      if (!values.port || !Number.isInteger(port) || port < 1 || port > 65535) throw new Usage("give a valid --port (1-65535)")
      if (!slot) throw new Usage("give a --slot name (e.g. --slot dev)")
      let timeoutSeconds: number | undefined
      if (values.timeout !== undefined) {
        timeoutSeconds = Number(values.timeout)
        if (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0) throw new Usage("--timeout must be a positive number of seconds")
      }
      const done = await s3Link({
        port,
        slot,
        ...(str(values["dev-url"]) ? { devUrl: str(values["dev-url"])! } : {}),
        ...(str(values["base-dir"]) ? { baseDir: str(values["base-dir"])! } : {}),
        ...(values.wait ? { wait: true } : {}),
        ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
      })
      if (values.json) print(done)
      else console.error(done.status === "already_linked" ? `s3: slot ${done.slot} (127.0.0.1:${done.port}) is already linked` : `s3: linked slot ${done.slot} (127.0.0.1:${done.port}) to S3 Connect (${done.environmentId ?? "ok"})`)
      return 0
    }
    throw new Usage(`sbx s3 has no command ${JSON.stringify(second ?? "")}: link`)
  }
  if (first === "git") {
    const rest = argv.slice(2)
    if (second === "status") {
      const { values, positionals } = strict(rest, { dir: { type: "string" }, json: { type: "boolean" } })
      if (values.help) return console.log(usage()), 0
      if (positionals.length) throw new Usage("sbx git status takes no positional arguments (pass --dir DIR for another repo)")
      const status = gitStatus(str(values.dir))
      if (values.json) print(status)
      else console.log(formatGitStatus(status))
      return 0
    }
    if (second === "fetch") {
      const { values, positionals } = strict(rest, {
        dir: { type: "string" },
        deepen: { type: "string" },
        depth: { type: "string" },
        unshallow: { type: "boolean" },
        "all-branches": { type: "boolean" },
        tags: { type: "boolean" },
        blobs: { type: "boolean" },
        checkout: { type: "boolean", short: "c" },
        json: { type: "boolean" },
      })
      if (values.help) return console.log(usage()), 0
      const parsePosInt = (raw: unknown, flag: string): number | undefined => {
        if (raw === undefined) return undefined
        const s = String(raw).trim()
        if (!/^[1-9]\d*$/.test(s)) throw new Usage(`${flag} must be a positive integer, got ${JSON.stringify(raw)}`)
        return Number(s)
      }
      const deepen = parsePosInt(values.deepen, "--deepen")
      const depth = parsePosInt(values.depth, "--depth")
      if (values.unshallow && (deepen !== undefined || depth !== undefined)) {
        throw new Usage("cannot combine --unshallow with --deepen or --depth")
      }
      if (values["all-branches"] && positionals.length) {
        throw new Usage("cannot pass branch names with --all-branches")
      }
      if (values.checkout && positionals.length !== 1) {
        throw new Usage("--checkout requires exactly one branch name")
      }
      for (const b of positionals) {
        if (!b.trim() || b.startsWith("-") || /\s/.test(b)) throw new Usage(`invalid branch name ${JSON.stringify(b)}`)
      }
      const done = gitFetch({
        ...(str(values.dir) ? { dir: str(values.dir)! } : {}),
        ...(positionals.length ? { branches: positionals } : {}),
        ...(deepen !== undefined ? { deepen } : {}),
        ...(depth !== undefined ? { depth } : {}),
        ...(values.unshallow ? { unshallow: true } : {}),
        ...(values["all-branches"] ? { allBranches: true } : {}),
        ...(values.tags ? { tags: true } : {}),
        ...(values.blobs ? { blobs: true } : {}),
        ...(values.checkout ? { checkout: true } : {}),
      })
      if (values.json) print(done)
      else console.log(formatGitFetch(done))
      return 0
    }
    throw new Usage(`sbx git has no command ${JSON.stringify(second ?? "")}: status or fetch`)
  }
  if (first === "spawn") {
    const { values, positionals } = strict(argv.slice(1), {
      name: { type: "string" },
      prompt: { type: "string" },
      tag: { type: "string", multiple: true },
      harness: { type: "string" },
      provider: { type: "string" },
      "wait-setup": { type: "boolean" },
      json: { type: "boolean" },
    })
    if (values.help) return console.log(usage()), 0
    if (positionals.length) throw new Usage("sbx spawn inside a sandbox targets this sandbox automatically")
    const config = readConfig()
    const options: Record<string, unknown> = {
      ...(str(values.name) ? { name: str(values.name) } : {}),
      ...(str(values.prompt) ? { prompt: str(values.prompt) } : {}),
      ...(Array.isArray(values.tag) && values.tag.length ? { tag: values.tag } : {}),
      ...(str(values.harness) ? { harness: str(values.harness) } : {}),
      ...(str(values.provider) ? { provider: str(values.provider) } : {}),
      ...(values["wait-setup"] ? { "wait-setup": true } : {}),
      json: true,
    }
    // Making one takes minutes: answered as it goes, so nothing in between ends it.
    const done = await stream(config, "spawn", [config.sandbox], options, values.json ? {} : { stderr: (text) => process.stderr.write(text) })
    if (done.exit !== 0 || done.document === null) {
      throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx spawn failed (exit ${done.exit})`)
    }
    if (values.json) print(done.document)
    else {
      const out = done.document as { sandbox?: { name?: string }; depth?: number }
      console.log(`${out.sandbox?.name ?? "spawned"} (depth ${out.depth ?? "?"})`)
    }
    return 0
  }
  if (first === "children") {
    const { values, positionals } = strict(argv.slice(1), { json: { type: "boolean" } })
    if (values.help) return console.log(usage()), 0
    if (positionals.length) throw new Usage("sbx children inside a sandbox lists children of this sandbox")
    const config = readConfig()
    const done = await call(config, "children", [config.sandbox], { json: true })
    if (done.exit !== 0 || done.document === null) {
      throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx children failed (exit ${done.exit})`)
    }
    if (values.json) print(done.document)
    else {
      const doc = done.document as { children?: Array<{ name?: string; status?: string }> }
      for (const child of doc.children ?? []) console.log(`${child.name ?? ""}\t${child.status ?? ""}`)
    }
    return 0
  }
  if (first === "run") {
    // NAME and its options, then -- and the command: what follows -- is the command's own.
    const at = argv.indexOf("--")
    if (at < 0) throw new Usage("sbx run NAME [--cwd DIR] [--timeout SECONDS] -- COMMAND...")
    const { values, positionals } = strict(argv.slice(1, at), { cwd: { type: "string" }, timeout: { type: "string" } })
    if (values.help) return console.log(usage()), 0
    const command = argv.slice(at + 1)
    if (positionals.length !== 1 || !command.length) throw new Usage("sbx run NAME [--cwd DIR] [--timeout SECONDS] -- COMMAND...")
    const config = readConfig()
    const options: Record<string, unknown> = {
      ...(str(values.cwd) ? { cwd: str(values.cwd) } : {}),
      ...(str(values.timeout) ? { timeout: str(values.timeout) } : {}),
    }
    const done = await stream(config, "run", [positionals[0]!, "--", ...command], options, {
      stdout: (text) => process.stdout.write(text),
      stderr: (text) => process.stderr.write(text),
    })
    return done.exit
  }
  if (first === "up") {
    const { values, positionals } = strict(argv.slice(1), { "wait-setup": { type: "boolean" }, json: { type: "boolean" } })
    if (values.help) return console.log(usage()), 0
    if (positionals.length !== 1) throw new Usage("sbx up NAME [--wait-setup] [--json]: a sandbox this one spawned")
    return child("up", positionals[0]!, { "no-open": true, json: true, ...(values["wait-setup"] ? { "wait-setup": true } : {}) }, values.json === true)
  }
  if (first === "rm") {
    const { values, positionals } = strict(argv.slice(1), {
      tree: { type: "boolean" },
      force: { type: "boolean" },
      json: { type: "boolean" },
    })
    if (values.help) return console.log(usage()), 0
    if (positionals.length !== 1) throw new Usage("sbx rm NAME [--tree] [--force]")
    const config = readConfig()
    const options: Record<string, unknown> = {
      ...(values.tree ? { tree: true } : {}),
      ...(values.force ? { force: true } : {}),
      json: true,
    }
    const done = await call(config, "rm", [positionals[0]!], options)
    if (done.exit !== 0 || done.document === null) {
      throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx rm failed (exit ${done.exit})`)
    }
    if (values.json) print(done.document)
    else console.log((done.document as { removed?: string[] }).removed?.join(" ") ?? positionals[0]!)
    return 0
  }
  if (first === "resize") {
    const { values, positionals } = strict(argv.slice(1), {
      cpu: { type: "string" },
      memory: { type: "string" },
      reset: { type: "boolean" },
      "no-wake": { type: "boolean" },
      "wait-setup": { type: "boolean" },
      json: { type: "boolean" },
    })
    if (values.help) return console.log(usage()), 0
    if (positionals.length) throw new Usage("sbx resize is for this sandbox: it takes no name")
    if (values.reset && (values.cpu !== undefined || values.memory !== undefined)) {
      throw new GuestError("--reset returns this sandbox to its profile's default size; leave out --cpu and --memory with it")
    }
    if (!values.reset && values.cpu === undefined && values.memory === undefined) {
      throw new GuestError("give --cpu, --memory, or --reset to change this sandbox's size")
    }
    const config = readConfig()
    if (!config.api && config.selfResize !== true) {
      throw new GuestError(`resizing from inside a sandbox is disabled for profile ${config.profile} (set [sandbox] self_resize = true in its config to enable)`)
    }
    const options: Record<string, unknown> = {
      ...(values.cpu !== undefined ? { cpu: str(values.cpu) ?? "" } : {}),
      ...(values.memory !== undefined ? { memory: str(values.memory) ?? "" } : {}),
      ...(values.reset ? { reset: true } : {}),
      ...(values["no-wake"] ? { "no-wake": true } : {}),
      ...(values["wait-setup"] ? { "wait-setup": true } : {}),
      "no-open": true,
      json: true,
    }
    if (!values.json) {
      console.error(`requesting resize of ${config.sandbox} via control plane (this sandbox will snapshot, sleep, and wake at the new size if changed)`)
    }
    const done = await call(config, "resize", [config.sandbox], options, undefined, 600_000)
    if (done.exit !== 0 || done.document === null) {
      throw new GuestError(done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx resize failed on the control plane (exit ${done.exit})`)
    }
    if (values.json) print(done.document)
    else {
      const out = done.document as {
        changed?: boolean
        before?: { cpu?: number; memoryMiB?: number }
        resources?: { cpu?: number; memoryMiB?: number }
        status?: string
        sandbox?: { status?: string }
      }
      if (out.changed === false) {
        console.log(`${config.sandbox} is already ${out.resources?.cpu ?? "?"} CPU, ${out.resources?.memoryMiB ?? "?"} MiB`)
      } else {
        const status = out.status ?? out.sandbox?.status ?? "ok"
        console.log(
          `resized ${config.sandbox}: ${out.before?.cpu ?? "?"} CPU / ${out.before?.memoryMiB ?? "?"} MiB → ${out.resources?.cpu ?? "?"} CPU / ${out.resources?.memoryMiB ?? "?"} MiB (${status})`,
        )
      }
    }
    return 0
  }
  throw new Usage(`no command ${JSON.stringify(first)} in the sandbox's sbx: ${GUEST_COMMANDS.map(([c]) => c.split(" ").slice(0, c.startsWith("sessions") || c.startsWith("s3 ") || c.startsWith("git ") ? 2 : 1).join(" ")).join(", ")}`)
}

interface Row {
  readonly id: string
  readonly title: string
  readonly harness: string
  readonly sandbox: string
  readonly person?: string
  readonly owner?: string
  readonly repo?: string
  readonly updatedAt: string
  readonly snippet?: string
}
const table = (rows: ReadonlyArray<Row>) => {
  if (!rows.length) return console.log("no sessions")
  for (const r of rows) {
    console.log(`${r.updatedAt.slice(0, 16).replace("T", " ")}  ${r.repo ?? ""}  ${r.person ?? r.owner ?? ""}  ${r.sandbox}  ${r.harness}  ${r.id}\n    ${r.title}${r.snippet ? `\n    … ${r.snippet.replace(/\s+/g, " ")} …` : ""}`)
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (cause) => {
      if (cause instanceof Usage) {
        console.error(`sbx: ${cause.message}`)
        process.exit(2)
      }
      console.error(`sbx: ${cause instanceof GuestError || cause instanceof Error ? cause.message : String(cause)}`)
      process.exit(1)
    },
  )
}
