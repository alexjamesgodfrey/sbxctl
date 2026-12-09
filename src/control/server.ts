/**
 * The control plane (`sbx serve`): sbx's commands over HTTP, for programs, and for people who
 * have a sign-in in place of the profile's credentials.
 *
 * It adds nothing of its own. A request is one sbx command, run as a process of its own exactly
 * as a person would type it, and answered with what that command printed: the same JSON documents
 * (`--json`), the same messages. So whatever sbx can do, a program can do through this, and a
 * command that is added to sbx is here without anything being written twice.
 *
 * Two ways to run it:
 *
 *   - On your own machine (it listens on loopback): for an app that drives sbx without spawning
 *     it. No sign-in: whoever can reach loopback is you, and every command runs as you would run it.
 *   - Where a team's credentials are, for profiles with an auth provider (`[auth]`): a person signs
 *     in at the team's issuer, and each command they send runs here as them (core/served.ts): with
 *     the profile's provider, and with nothing of this machine added to the sandbox. Only what
 *     needs those credentials is taken (`control` in commands.ts); the rest is their own machine's.
 *
 * What it must never do is hand out the credentials themselves, or what they guard: a provider
 * secret is written or looked for, never read back, and a sidecar is not reachable from here.
 */
import { randomBytes, timingSafeEqual } from "node:crypto"
import { hostname } from "node:os"
import pkg from "../../package.json" with { type: "json" }
import { COMMANDS, rowsFor, type CommandInfo } from "../commands.ts"
import type { Identity, SignIn } from "../core/auth.ts"
import { providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { selfCommand } from "../core/self.ts"
import { checkedPerson, WAKE_FOR, WAKE_UNOWNED, type PersonInfo } from "../core/served.ts"
import { account, me } from "../core/shared.ts"
import type { About, Me } from "./client.ts"
import { readPersonSettings, type Sections } from "../core/person-settings.ts"
import { readTeamSettings, type TeamSections } from "../core/team-settings.ts"
import { profileWithTeam, sectionsForClient } from "../core/toml.ts"
import { openTelemetryStore, validateTelemetryPayload, type TelemetryStore } from "./telemetry-db.ts"
import { openSessionSearchStore, validateSessionIngestPayload, type SessionSearchStore } from "./session-search-db.ts"
import { resolveSigningKey, verifyTelemetryToken, type TelemetryTokenClaims } from "./telemetry-token.ts"

export interface ServeOptions {
  readonly root: Root
  readonly host: string
  readonly port: number
  readonly say: (line: string) => void
  /** How this sbx is started again for a request (tests). */
  readonly self?: ReadonlyArray<string>
  /** How often it acts on the schedules of the shared profiles it serves to people who sign in
   * (`wake --due`); 0: never. A minute, as a cron would. */
  readonly wakeEveryMs?: number
  /** PostgreSQL or SQLite URL for the central telemetry database (overrides SBX_TELEMETRY_DATABASE_URL). */
  readonly telemetryDb?: string
  /** PostgreSQL or SQLite URL for the central session search database (defaults to telemetryDb / SBX_SESSIONS_DATABASE_URL). */
  readonly sessionsDb?: string
  /** HMAC signing key override for sandbox telemetry bearer tokens (tests). */
  readonly telemetrySecret?: string
  /** Hours to retain historical telemetry samples (default 168). */
  readonly telemetryRetentionHours?: number
}

/** Commands the control plane runs for a client's own half, which are not in the table. */
const INTERNAL = new Set(["_records", "_instance", "_provider"])
/** What a command of a client may not carry: where it runs is the request's to say. */
const PROFILE_FLAG = /^(-p|--profile)(=|$)/

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"])
const HEARTBEAT_MS = 10_000
/** A way in that this process carries, if nobody connects to it: how long it is kept. */
const CARRY_IDLE_MS = 60_000
const MAX_TELEMETRY_BYTES = 65_536
const MAX_SESSION_INGEST_BYTES = 4 * 1024 * 1024
const SANDBOX_NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/

class Refused extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
  }
}

const json = (value: unknown, status = 200) => new Response(`${JSON.stringify(value)}\n`, { status, headers: { "content-type": "application/json", "cache-control": "no-store" } })
const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** Who a request is from, and which profile it is about. */
interface Caller {
  readonly profile: ProfileConfig
  /** Who they are; null when nobody signs in here (this machine's own). */
  readonly identity: Identity | null
  readonly person: PersonInfo
  /** Their own settings for the profile, as the control plane keeps them (core/person-settings.ts). */
  readonly settings?: Sections
  /** The team's settings for the profile that its admins changed here (core/team-settings.ts). */
  readonly team?: TeamSections
}

interface Carry {
  readonly token: string
  /** Where this machine reaches the sandbox's port, for as long as `child` lives. */
  readonly target: string
  readonly targetToken: string
  readonly header: string
  readonly child: { kill: (signal?: number | NodeJS.Signals) => void }
  connections: number
  idle?: ReturnType<typeof setTimeout>
}

/** The rows of the table, by what a control plane does with each. */
const row = (argv: ReadonlyArray<string>): CommandInfo | undefined => {
  const words = argv.filter((word) => !word.startsWith("-"))
  const found = rowsFor(words)
  return found.length === 1 ? found[0] : undefined
}

export const serve = (options: ServeOptions) => {
  const { root, say } = options
  const self = options.self ?? selfCommand()
  const local = LOOPBACK.has(options.host)

  // The profiles it serves: every one that resolves, and (anywhere but on loopback) says who may use it.
  const profiles = new Map<string, ProfileConfig>()
  for (const name of root.names) {
    let profile: ProfileConfig
    try {
      profile = root.profile(name)
    } catch (cause) {
      say(`not serving profile ${name}: ${text(cause)}`)
      continue
    }
    if (!profile.auth && !local) {
      say(`not serving profile ${name}: it has no auth provider, so nobody could be told apart ([profiles.${name}.auth] provider = "oidc")`)
      continue
    }
    profiles.set(name, profile)
  }
  if (!profiles.size) throw new Error(local ? "no profile to serve: the configuration has none that resolves" : `no profile to serve on ${options.host}: one that is reached from other machines needs an auth provider, [profiles.NAME.auth] provider = "oidc"`)
  // One sign-in for all of it: a client keeps one for the address, not one for each profile.
  const signIns = [...new Set([...profiles.values()].map((profile) => JSON.stringify(profile.auth?.signIn() ?? null)))]
  if (signIns.length > 1) throw new Error("the profiles here sign people in differently (their [auth] sections name different issuers or clients, or only some have one): a control plane has one sign-in, so serve them apart")
  const signIn = JSON.parse(signIns[0]!) as SignIn | null
  const defaultProfile = profiles.has(root.defaultProfile) ? root.defaultProfile : [...profiles.keys()][0]!

  // Telemetry & session search stores + HMAC signing key: initialized eagerly if explicitly configured, else lazily on first request.
  const explicitDb = Boolean(options.telemetryDb?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL_FILE?.trim())
  const explicitSessionsDb = Boolean(options.sessionsDb?.trim() || process.env.SBX_SESSIONS_DATABASE_URL?.trim() || process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim())
  let telemetryStore: TelemetryStore | undefined
  let sessionSearchStore: SessionSearchStore | undefined
  let signingKey: string | undefined
  const getSigningKey = () => (signingKey ??= resolveSigningKey(options.telemetrySecret ? { secret: options.telemetrySecret } : {}))
  const getTelemetryStore = () =>
    (telemetryStore ??= openTelemetryStore({
      ...(options.telemetryDb ? { url: options.telemetryDb } : {}),
      ...(options.telemetryRetentionHours !== undefined ? { retentionHours: options.telemetryRetentionHours } : {}),
    }))
  const getSessionSearchStore = () => {
    if (sessionSearchStore) return sessionSearchStore
    const hasEnvSessionsDb = Boolean(process.env.SBX_SESSIONS_DATABASE_URL?.trim() || process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim())
    const overrideUrl = options.sessionsDb?.trim() || (!hasEnvSessionsDb ? options.telemetryDb : undefined)
    sessionSearchStore = openSessionSearchStore({
      ...(overrideUrl ? { url: overrideUrl } : {}),
    })
    return sessionSearchStore
  }
  if (explicitDb) {
    const store = getTelemetryStore()
    void store.setup().then(
      () => say(`telemetry store (${store.dialect}): ${store.description}`),
      (cause) => say(`warning: telemetry store (${store.dialect}) setup failed: ${text(cause)}`),
    )
  }
  if (explicitDb || explicitSessionsDb) {
    const store = getSessionSearchStore()
    void store.setup().then(
      () => say(`session search store (${store.dialect}): ${store.description}`),
      (cause) => say(`warning: session search store (${store.dialect}) setup failed: ${text(cause)}`),
    )
  }

  const carries = new Map<string, Carry>()
  const dropCarry = (id: string) => {
    const carry = carries.get(id)
    if (!carry) return
    carries.delete(id)
    if (carry.idle) clearTimeout(carry.idle)
    carry.child.kill()
  }

  const caller = async (request: Request, named: unknown): Promise<Caller> => {
    const name = typeof named === "string" && named ? named : defaultProfile
    const profile = profiles.get(name)
    if (!profile) throw new Refused(404, `this control plane has no profile called ${name}: it serves ${[...profiles.keys()].join(", ")}`)
    let person: PersonInfo = {}
    const sent = request.headers.get("x-sbx-person")
    if (sent) {
      try {
        person = checkedPerson(JSON.parse(Buffer.from(sent, "base64").toString("utf8")))
      } catch {
        throw new Refused(400, "x-sbx-person is not what a person's machine sends (base64 of a JSON object)")
      }
    }
    if (!profile.auth) return { profile, identity: null, person }
    const header = request.headers.get("authorization") ?? ""
    const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1]
    if (!token) throw new Refused(401, "not signed in: `sbx login` (a program sends the sign-in as Authorization: Bearer)")
    try {
      const accessToken = request.headers.get("x-sbx-access-token")?.trim()
      const identity = await profile.auth.verify(token, accessToken ? { accessToken } : {})
      // Theirs, and the team's as admins changed them here: read for each request.
      const [settings, team] = await Promise.all([settingsOf(profile, identity.person), teamOf(profile)])
      return { profile: withTeamOf(profile, team), identity, person, settings, team }
    } catch (cause) {
      if (cause instanceof Refused) throw cause
      throw new Refused(401, text(cause))
    }
  }

  /** A person's own settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const settingsOf = async (profile: ProfileConfig, person: string): Promise<Sections> => {
    if (!profile.state) return {}
    try {
      return await readPersonSettings(profile.state, profile.name, person)
    } catch (cause) {
      throw new Refused(503, `could not read ${person}'s settings for ${profile.name} from ${profile.state.description}: ${text(cause)}`)
    }
  }

  /** The team's settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const teamOf = async (profile: ProfileConfig): Promise<TeamSections> => {
    if (!profile.state) return {}
    try {
      return await readTeamSettings(profile.state, profile.name)
    } catch (cause) {
      throw new Refused(503, `could not read the team's settings for ${profile.name} from ${profile.state.description}: ${text(cause)}`)
    }
  }

  /**
   * The profile as the team's settings make it, for what this process decides itself: which
   * commands and providers a request may use. Who signs in and where things are kept stay as the
   * file says (those are never the team's to change here). Made again only when they change.
   */
  const withTeams = new Map<string, { key: string; profile: ProfileConfig }>()
  const withTeamOf = (profile: ProfileConfig, team: TeamSections): ProfileConfig => {
    if (!root.toml || !Object.keys(team).length) return profile
    const key = JSON.stringify(team)
    const made = withTeams.get(profile.name)
    if (made?.key === key) return made.profile
    let resolved: ProfileConfig
    try {
      resolved = { ...profileWithTeam(root.toml, profile.name, team, root.path), auth: profile.auth, state: profile.state }
    } catch (cause) {
      say(`profile ${profile.name}: the team's settings kept here don't resolve, so the file's are used for what this control plane decides itself: ${text(cause)}`)
      resolved = profile
    }
    withTeams.set(profile.name, { key, profile: resolved })
    return resolved
  }

  /**
   * How a request's command is started: the same sbx, in the profile it is about. Signed in, it
   * runs as that person and as the control plane's own (core/served.ts); on a machine nobody
   * signs in to, as this machine's person would run it themselves.
   */
  const start = (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}) => {
    const env: Record<string, string | undefined> = {
      ...process.env,
      SBXCTL_PROG: "sbx",
      SBX_TOKEN: undefined,
      [WAKE_FOR]: undefined,
      ...(options.telemetryDb ? { SBX_TELEMETRY_DATABASE_URL: options.telemetryDb } : {}),
      ...(options.sessionsDb ? { SBX_SESSIONS_DATABASE_URL: options.sessionsDb } : {}),
      ...(options.telemetrySecret ? { SBX_TELEMETRY_SECRET: options.telemetrySecret } : {}),
      ...more,
    }
    if (who.identity) Object.assign(env, { SBX_SERVED: "1", SBX_USER: who.identity.person, SBX_PERSON: JSON.stringify(who.person), SBX_PERSON_ADMIN: who.identity.admin ? "1" : undefined, SBX_EMAIL: who.identity.email, SBX_NO_PIN: "1", SBX_PERSON_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.settings ?? {} }), SBX_TEAM_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.team ?? {} }) })
    else {
      delete env.SBX_PERSON_SETTINGS
      delete env.SBX_TEAM_SETTINGS
    }
    const child = Bun.spawn([...self, "-p", who.profile.name, ...argv], { env: env as Record<string, string>, stdin: stdin === undefined ? "ignore" : "pipe", stdout: "pipe", stderr: "pipe" })
    if (stdin !== undefined && child.stdin && typeof child.stdin !== "number") {
      child.stdin.write(stdin)
      void child.stdin.end()
    }
    return child
  }

  /** Whether this control plane runs a command for a client, and if not, why. */
  const takes = (who: Caller, argv: ReadonlyArray<string>): void => {
    if (!argv.length || argv.length > 400 || argv.some((word) => typeof word !== "string" || word.length > 200_000)) throw new Refused(400, "argv is what follows `sbx` on a command line: a list of strings")
    const options = argv.includes("--") ? argv.slice(0, argv.indexOf("--")) : argv
    if (options.some((word) => PROFILE_FLAG.test(word))) throw new Refused(400, 'the profile is the request\'s "profile", not an option among argv')
    // `--provider P` may come first: which of the profile's providers.
    const words = options[0] === "--provider" ? options.slice(2) : options[0]?.startsWith("--provider=") ? options.slice(1) : options
    const command = words[0] ?? ""
    if (INTERNAL.has(command)) return
    const found = row(words)
    if (found) {
      if (found.effect === "interactive" || found.effect === "serve") throw new Refused(400, `\`sbx ${found.name}\` is for a person at a terminal: it is not run through a control plane`)
      // On a machine nobody signs in to, a request is its person's own: any command they could type.
      if (!who.identity || found.control !== "local") return
      throw new Refused(400, `\`sbx ${found.name}\` is about the machine it is typed on, so this control plane does not run it: run it there`)
    }
    // A command of one of the profile's plugins or providers.
    const added = [...who.profile.plugins.flatMap((plugin) => plugin.commands ?? []), ...providersOf(who.profile.direct ? { provider: who.profile.direct.providers[0]!, providers: who.profile.direct.providers } : who.profile).flatMap((provider) => provider.commands ?? [])]
    const theirs = added.filter((one) => one.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.name.length - a.name.length)[0]
    if (!theirs) throw new Refused(400, `sbx has no command "${command}" in profile ${who.profile.name}: GET /v1/commands lists them`)
    if (who.identity && !theirs.remote) throw new Refused(400, `\`sbx ${theirs.name}\` is about the machine it is typed on, so this control plane does not run it: run it there`)
  }

  /** One command, answered as it runs: a line of JSON for each piece it prints, and one for how it ended. */
  const run = (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, signal: AbortSignal): Response => {
    takes(who, argv)
    const child = start(who, argv, stdin)
    const encoder = new TextEncoder()
    let closed = false
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        const send = (event: Record<string, unknown>) => {
          if (closed) return
          try {
            controller.enqueue(encoder.encode(`${JSON.stringify(event)}\n`))
          } catch {
            closed = true
          }
        }
        // Something in front of this may end a connection that is silent for long: a wake takes minutes.
        const beat = setInterval(() => send({}), HEARTBEAT_MS)
        const pump = async (stream: ReadableStream<Uint8Array>, key: "out" | "err") => {
          const decoder = new TextDecoder()
          for await (const chunk of stream as unknown as AsyncIterable<Uint8Array>) send({ [key]: decoder.decode(chunk, { stream: true }) })
          const rest = decoder.decode()
          if (rest) send({ [key]: rest })
        }
        // Whoever asked went away: the command stops as it would on Ctrl-C, giving back what it held.
        const stop = () => {
          child.kill("SIGINT")
          setTimeout(() => child.kill("SIGKILL"), 15_000).unref()
        }
        signal.addEventListener("abort", stop)
        void Promise.all([pump(child.stdout as ReadableStream<Uint8Array>, "out"), pump(child.stderr as ReadableStream<Uint8Array>, "err"), child.exited])
          .then(([, , exit]) => send({ exit }))
          .catch((cause) => send({ error: text(cause) }))
          .finally(() => {
            clearInterval(beat)
            signal.removeEventListener("abort", stop)
            if (!closed) {
              closed = true
              try {
                controller.close()
              } catch {
                // Already gone.
              }
            }
          })
      },
      cancel() {
        closed = true
        child.kill("SIGINT")
      },
    })
    return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "x-accel-buffering": "no" } })
  }

  /** One command to its end: what it printed, and the document that was, when it printed one. */
  const finish = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined) => {
    takes(who, argv)
    return complete(who, argv, stdin)
  }
  /** The same without asking whether a client may send it: for what this process starts itself. */
  const complete = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}) => {
    const child = start(who, argv, stdin, more)
    const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout as ReadableStream<Uint8Array>).text(), new Response(child.stderr as ReadableStream<Uint8Array>).text(), child.exited])
    let document: unknown
    try {
      document = JSON.parse(stdout)
    } catch {
      document = null
    }
    return { exit, stdout, stderr, document }
  }

  /** The same, for what this process asks of its own sbx: the document, or what the command said. */
  const ask = async <A>(who: Caller, argv: ReadonlyArray<string>, stdin?: string): Promise<A> => {
    const done = await complete(who, argv, stdin)
    if (done.exit !== 0 || done.document === null) throw new Refused(done.exit === 1 ? 400 : 502, done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx ${argv[0]} failed (exit ${done.exit})`)
    return done.document as A
  }

  const providerOf = (who: Caller, named: unknown): string[] => {
    if (named === undefined || named === null || named === "") return []
    const all = who.profile.direct?.providers ?? providersOf(who.profile)
    if (typeof named !== "string" || !all.some((provider) => provider.name === named)) throw new Refused(400, `profile ${who.profile.name} has no provider called ${JSON.stringify(named)}: it has ${all.map((provider) => provider.name).join(", ")}`)
    return ["--provider", named]
  }

  /**
   * A way in to a port of a running sandbox. Where the provider has a proxy of its own, the
   * token leads there and this process is out of it. Where the way in lives and ends with the
   * process that asked (a port-forward), this one keeps it and carries the connection itself.
   */
  const connect = async (who: Caller, body: { provider?: unknown; instance?: unknown; port?: unknown; metadata?: unknown }) => {
    const instance = String(body.instance ?? "")
    const port = Number(body.port)
    if (!instance || !Number.isInteger(port) || port < 1 || port > 65535) throw new Refused(400, 'a way in is asked for with { "instance": ID, "port": N }')
    // Who connects is this process's to say: what the sandbox hears of it, a client can't make up.
    let from = ""
    try {
      from = String((JSON.parse(String(body.metadata ?? "{}")) as { from?: unknown }).from ?? "").slice(0, 100)
    } catch {
      from = ""
    }
    const metadata = JSON.stringify({ user: account(who.identity?.person ?? me()), ...(from ? { from } : {}) })
    const child = start(who, [...providerOf(who, body.provider), "_connect", instance, "--port", String(port), "--metadata", metadata], "")
    // Its first line is the way in. It then stays for as long as that way in needs it to.
    const reader = (child.stdout as ReadableStream<Uint8Array>).getReader()
    const decoder = new TextDecoder()
    let line = ""
    while (!line.includes("\n")) {
      const { value, done } = await reader.read()
      if (done) break
      line += decoder.decode(value, { stream: true })
    }
    reader.releaseLock()
    let made: { url: string; token: string; header?: string; held?: boolean }
    try {
      made = JSON.parse(line.split("\n")[0]!) as typeof made
    } catch {
      const said = await new Response(child.stderr as ReadableStream<Uint8Array>).text()
      child.kill()
      throw new Refused(502, said.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || "no way in to that sandbox")
    }
    if (!made.held) return { url: made.url, token: made.token, ...(made.header ? { header: made.header } : {}) }
    const id = randomBytes(18).toString("base64url")
    const carry: Carry = { token: randomBytes(32).toString("base64url"), target: made.url, targetToken: made.token, header: made.header ?? "Authorization", child, connections: 0 }
    carry.idle = setTimeout(() => dropCarry(id), CARRY_IDLE_MS)
    carries.set(id, carry)
    void child.exited.then(() => dropCarry(id))
    return { carry: `/v1/carry/${id}`, token: carry.token }
  }

  /** A provider secret: kept, or looked for. A person keeps their own; what is the team's, an admin. */
  const secret = async (who: Caller, body: { provider?: unknown; action?: unknown; name?: unknown; values?: unknown }) => {
    const name = String(body.name ?? "")
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$/.test(name)) throw new Refused(400, "a secret's name is letters, digits, dashes, dots and underscores")
    if (body.action === "has") return ask<{ has: boolean }>(who, [...providerOf(who, body.provider), "_secret"], JSON.stringify({ action: "has", name }))
    if (body.action !== "put") throw new Refused(400, 'a secret is asked about with "action": "has" or "put"')
    const values = body.values
    if (typeof values !== "object" || values === null || Array.isArray(values) || !Object.keys(values).length || Object.entries(values).some(([key, value]) => !/^[A-Za-z_][A-Za-z0-9_]{0,100}$/.test(key) || typeof value !== "string") || JSON.stringify(values).length > 65_536) {
      throw new Refused(400, 'a secret is kept as "values": { NAME: "text", ... }, 64 KB at most')
    }
    // Whether it is theirs to keep is the command's own to say: it knows which names the
    // profile's plugins give a person (core/engine.ts, `mayKeep`).
    return ask<{ has: boolean }>(who, [...providerOf(who, body.provider), "_secret"], JSON.stringify({ action: "put", name, values }))
  }

  /**
   * Scheduled wakes: what a cron provider does for a profile, done here for the shared profiles
   * people sign in to that have none, so that nothing else has to run. Every minute, for each such profile,
   * `wake --due` once for each person who made a sandbox with a schedule, as them: a sandbox it
   * wakes comes up as its maker's, with their own settings, as if they had woken it. A run that
   * finds nothing (or the one for sandboxes with no maker) is the control plane's own; each run
   * is noted where the profile keeps its sandboxes, which is what says that something acts on
   * its schedules (`sbx cron status`). One profile's run never waits on another's, a profile's
   * next run waits for its last, and what goes wrong is said here and tried again next minute.
   */
  const wakeEvery = options.wakeEveryMs ?? 60_000
  // A profile with a cron provider of its own ([cron]) has that act on its schedules instead.
  const scheduled = [...profiles.values()].filter((profile) => profile.auth && profile.state && !profile.cron)
  const wakingNow = new Set<string>()
  const wakeDue = async (profile: ProfileConfig) => {
    if (wakingNow.has(profile.name)) return
    wakingNow.add(profile.name)
    const own: Caller = { profile, identity: null, person: {} }
    try {
      const { sandboxes } = await ask<{ sandboxes: Array<{ owner?: string; plugins?: { core?: { wake?: unknown } } }> }>(own, ["_records"])
      const makers = [...new Set(sandboxes.filter((sandbox) => sandbox.plugins?.core?.wake).map((sandbox) => (sandbox.owner ? account(sandbox.owner) : WAKE_UNOWNED)))]
      for (const maker of makers.length ? makers : [WAKE_UNOWNED]) {
        let who = own
        if (maker !== WAKE_UNOWNED) {
          let settings: Sections = {}
          try {
            settings = await settingsOf(profile, maker)
          } catch (cause) {
            say(`scheduled wakes in ${profile.name}: ${maker}'s own settings were not read, so their sandboxes wake with the team's: ${text(cause)}`)
          }
          let team: TeamSections = {}
          try {
            team = await teamOf(profile)
          } catch (cause) {
            say(`scheduled wakes in ${profile.name}: the team's settings were not read, so sandboxes wake as the file says: ${text(cause)}`)
          }
          who = { profile, identity: { subject: `sbx-wake:${maker}`, person: maker, admin: false }, person: {}, settings, team }
        }
        const done = await complete(who, ["wake", "--due", "--json"], undefined, { [WAKE_FOR]: maker })
        if (done.exit !== 0) say(`scheduled wakes in ${profile.name}${maker === WAKE_UNOWNED ? "" : ` for ${maker}`}: ${done.stderr.trim().split("\n").pop() || `exit ${done.exit}`}`)
      }
    } catch (cause) {
      say(`scheduled wakes in ${profile.name}: ${text(cause)}`)
    } finally {
      wakingNow.delete(profile.name)
    }
  }
  const wakes = wakeEvery > 0 && scheduled.length ? setInterval(() => scheduled.forEach((profile) => void wakeDue(profile)), wakeEvery) : undefined

  const handle = async (request: Request, upgrade: (data: { readonly id: string }) => boolean): Promise<Response | undefined> => {
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/+$/, "") || "/"
    if (path === "/healthz") return new Response("ok\n")
    if (path === "/v1" && request.method === "GET") {
      return json({ name: "sbxctl", version: pkg.version, profiles: [...profiles.keys()], defaultProfile, signIn } satisfies About)
    }
    const carried = /^\/v1\/carry\/([A-Za-z0-9_-]+)$/.exec(path)
    if (carried) {
      const carry = carries.get(carried[1]!)
      const given = Buffer.from(/^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? "")
      const wanted = Buffer.from(carry?.token ?? "")
      if (!carry || given.length !== wanted.length || !timingSafeEqual(given, wanted)) return json({ error: "there is no such way in (it was not used in time, or its sandbox went away): ask for it again" }, 404)
      return upgrade({ id: carried[1]! }) ? undefined : json({ error: "this is a WebSocket" }, 426)
    }
    if (path === "/v1/me" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      return json({ person: who.identity?.person ?? me(), email: who.identity?.email ?? null, admin: who.identity?.admin ?? true, signedIn: who.identity !== null } satisfies Me)
    }
    // The profiles as a person's machine uses them, with their own settings in: what lets a
    // machine with nothing but a sign-in use them (`sbx login`). Only for a configuration that is
    // data: code runs where it is read, and is not handed out.
    if (path === "/v1/config" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      if (!root.toml) return json({ error: "this control plane's configuration is code, which it does not hand out: a machine uses its profiles with a config of its own ([control] url)" }, 404)
      const all: Record<string, unknown> = {}
      for (const name of profiles.keys()) {
        const settings = who.identity ? (name === who.profile.name ? who.settings : await settingsOf(profiles.get(name)!, who.identity.person)) : undefined
        const team = who.identity ? (name === who.profile.name ? who.team : await teamOf(profiles.get(name)!)) : undefined
        all[name] = sectionsForClient(root.toml, name, settings, team)
      }
      return json({ defaultProfile, profiles: all, person: who.identity?.person ?? me() })
    }
    if (path === "/v1/commands" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const added = who.profile.plugins.flatMap((plugin) => (plugin.commands ?? []).filter((one) => !one.internal).map((one) => ({ name: one.name, args: one.positionals ?? "", summary: one.summary, plugin: plugin.id, options: Object.keys(one.options ?? {}).map((o) => `--${o}`), control: one.remote ? "forward" : "local" })))
      return json({ commands: COMMANDS, profile: who.profile.name, pluginCommands: added })
    }
    if (path === "/v1/telemetry" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const staleParam = url.searchParams.get("staleSeconds")
      let staleSeconds: number | undefined
      if (staleParam !== null && staleParam !== "") {
        staleSeconds = Number(staleParam)
        if (!Number.isFinite(staleSeconds) || staleSeconds < 1) throw new Refused(400, "staleSeconds must be a positive number")
      }
      const activeParam = url.searchParams.get("active")
      const active = activeParam === "true" || activeParam === "1" ? true : activeParam === "false" || activeParam === "0" ? false : undefined
      const store = getTelemetryStore()
      const sandboxes = await store.listLatest({
        profile: who.profile.name,
        ...(url.searchParams.get("sandbox") ? { sandbox: url.searchParams.get("sandbox")! } : {}),
        ...(url.searchParams.get("state") ? { state: url.searchParams.get("state")! } : {}),
        ...(active !== undefined ? { active } : {}),
        ...(staleSeconds !== undefined ? { staleSeconds } : {}),
      })
      return json({ profile: who.profile.name, dialect: store.dialect, database: store.description, sandboxes })
    }
    if (path === "/v1/telemetry/agents" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const sessions = await getTelemetryStore().listAgentSessions({
        profile: who.profile.name,
        ...(url.searchParams.get("sandbox") ? { sandbox: url.searchParams.get("sandbox")! } : {}),
        ...(url.searchParams.get("state") ? { state: url.searchParams.get("state")! } : {}),
        ...(url.searchParams.get("app") ? { app: url.searchParams.get("app")! } : {}),
      })
      return json({ profile: who.profile.name, sessions })
    }
    const telemetrySandboxMatch = /^\/v1\/telemetry\/([a-z0-9][a-z0-9-]{0,30})$/.exec(path)
    if (telemetrySandboxMatch && request.method === "GET") {
      const sandbox = telemetrySandboxMatch[1]!
      const who = await caller(request, url.searchParams.get("profile"))
      const historyParam = url.searchParams.get("history")
      let historyLimit = 0
      if (historyParam !== null && historyParam !== "") {
        historyLimit = Number(historyParam)
        if (!Number.isInteger(historyLimit) || historyLimit < 0 || historyLimit > 1000) {
          throw new Refused(400, "history must be an integer between 0 and 1000")
        }
      }
      const sinceParam = url.searchParams.get("since")
      let since: string | undefined
      if (sinceParam) {
        const parsed = Date.parse(sinceParam)
        if (!Number.isFinite(parsed)) throw new Refused(400, "since must be an ISO 8601 timestamp")
        since = new Date(parsed).toISOString()
      }
      const staleParam = url.searchParams.get("staleSeconds")
      let staleSeconds: number | undefined
      if (staleParam !== null && staleParam !== "") {
        staleSeconds = Number(staleParam)
        if (!Number.isFinite(staleSeconds) || staleSeconds < 1) throw new Refused(400, "staleSeconds must be a positive number")
      }
      const data = await getTelemetryStore().getSandbox(who.profile.name, sandbox, { historyLimit, since, staleSeconds })
      if (!data.latest) return json({ error: `no telemetry recorded yet for ${sandbox} in profile ${who.profile.name}` }, 404)
      return json({ profile: who.profile.name, sandbox, ...data })
    }
    if (telemetrySandboxMatch && request.method === "DELETE") {
      const sandbox = telemetrySandboxMatch[1]!
      const who = await caller(request, url.searchParams.get("profile"))
      const store = getTelemetryStore()
      const existing = await store.getSandbox(who.profile.name, sandbox)
      if (
        who.identity &&
        !who.identity.admin &&
        existing.latest &&
        existing.latest.owner &&
        account(existing.latest.owner) !== account(who.identity.person)
      ) {
        throw new Refused(403, `only an admin or ${existing.latest.owner} may delete telemetry for ${sandbox}`)
      }
      if (!existing.latest) return json({ error: `no telemetry recorded yet for ${sandbox} in profile ${who.profile.name}` }, 404)
      await store.deleteSandbox(who.profile.name, sandbox)
      return json({ deleted: true, profile: who.profile.name, sandbox })
    }
    if (path === "/v1/telemetry/report" && request.method === "POST") {
      const header = request.headers.get("authorization") ?? ""
      const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1]
      if (!token) throw new Refused(401, "missing telemetry bearer token")
      const claims = verifyTelemetryToken(token, getSigningKey())
      if (!claims) throw new Refused(401, "invalid or expired telemetry bearer token")
      if (!profiles.has(claims.profile)) {
        throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
      }
      const contentLen = Number(request.headers.get("content-length") ?? 0)
      if (Number.isFinite(contentLen) && contentLen > MAX_TELEMETRY_BYTES) {
        return json({ error: `telemetry report exceeds ${MAX_TELEMETRY_BYTES} bytes` }, 413)
      }
      const rawBuf = new Uint8Array(await request.arrayBuffer())
      if (rawBuf.byteLength > MAX_TELEMETRY_BYTES) {
        return json({ error: `telemetry report exceeds ${MAX_TELEMETRY_BYTES} bytes` }, 413)
      }
      let rawBody: unknown
      try {
        rawBody = JSON.parse(Buffer.from(rawBuf).toString("utf8"))
      } catch {
        return json({ error: "telemetry report must be valid JSON" }, 400)
      }
      let validated: ReturnType<typeof validateTelemetryPayload>
      try {
        validated = validateTelemetryPayload(rawBody)
      } catch (cause) {
        return json({ error: text(cause) }, 400)
      }
      const receivedAt = new Date()
      await getTelemetryStore().ingest(claims, validated, receivedAt)
      return json({ ok: true, profile: claims.profile, sandbox: claims.sandbox, receivedAt: receivedAt.toISOString() })
    }
    const bearerOf = (request: Request) => /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? ""
    const parseTimestampParam = (raw: string | null, field: string, allowRelative = false): string | undefined => {
      if (!raw) return undefined
      if (allowRelative) {
        const rel = /^(\d+)([smhd])$/i.exec(raw.trim())
        if (rel) {
          const n = Number(rel[1])
          const mult = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[rel[2]!.toLowerCase()]!
          return new Date(Date.now() - n * mult).toISOString()
        }
      }
      const ms = Date.parse(raw)
      if (!Number.isFinite(ms)) throw new Refused(400, `${field} must be an ISO 8601 timestamp`)
      return new Date(ms).toISOString()
    }
    const parseIntParam = (raw: string | null, field: string, min: number, max: number): number | undefined => {
      if (raw === null || raw === "") return undefined
      const n = Number(raw)
      if (!Number.isInteger(n) || n < min || n > max) {
        throw new Refused(400, `${field} must be an integer between ${min} and ${max}`)
      }
      return n
    }
    const resolveSessionReader = async (
      request: Request,
      requestUrl: URL,
    ): Promise<{ readonly isSandbox: true; readonly profile: ProfileConfig; readonly claims: TelemetryTokenClaims } | { readonly isSandbox: false; readonly profile: ProfileConfig; readonly who: Caller }> => {
      const token = bearerOf(request)
      if (token.startsWith("v1.")) {
        const claims = verifyTelemetryToken(token, getSigningKey())
        if (!claims) throw new Refused(401, "invalid or expired telemetry bearer token")
        const profile = profiles.get(claims.profile)
        if (!profile) throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
        return { isSandbox: true, profile, claims }
      }
      const who = await caller(request, requestUrl.searchParams.get("profile"))
      return { isSandbox: false, profile: who.profile, who }
    }
    const parseSessionFilterParams = (profileName: string, requestUrl: URL) => ({
      profile: profileName,
      ...(requestUrl.searchParams.get("repo") ? { repo: requestUrl.searchParams.get("repo")! } : {}),
      ...((requestUrl.searchParams.get("person") ?? requestUrl.searchParams.get("owner")) ? { person: (requestUrl.searchParams.get("person") ?? requestUrl.searchParams.get("owner"))! } : {}),
      ...(requestUrl.searchParams.get("sandbox") ? { sandbox: requestUrl.searchParams.get("sandbox")! } : {}),
      ...(requestUrl.searchParams.get("harness") ? { harness: requestUrl.searchParams.get("harness")! } : {}),
      ...(requestUrl.searchParams.get("branch") ? { branch: requestUrl.searchParams.get("branch")! } : {}),
      ...(requestUrl.searchParams.get("since") ? { since: parseTimestampParam(requestUrl.searchParams.get("since"), "since", true) } : {}),
      ...(requestUrl.searchParams.get("until") ? { until: parseTimestampParam(requestUrl.searchParams.get("until"), "until", false) } : {}),
      ...(parseIntParam(requestUrl.searchParams.get("limit"), "limit", 1, 100) !== undefined ? { limit: parseIntParam(requestUrl.searchParams.get("limit"), "limit", 1, 100) } : {}),
      ...(parseIntParam(requestUrl.searchParams.get("offset"), "offset", 0, 10_000) !== undefined ? { offset: parseIntParam(requestUrl.searchParams.get("offset"), "offset", 0, 10_000) } : {}),
    })
    if (path === "/v1/sessions/ingest" && request.method === "POST") {
      const token = bearerOf(request)
      let tokenClaims: TelemetryTokenClaims | undefined
      let preCaller: Caller | undefined
      if (token.startsWith("v1.")) {
        const claims = verifyTelemetryToken(token, getSigningKey())
        if (!claims) throw new Refused(401, "invalid or expired telemetry bearer token")
        if (!profiles.has(claims.profile)) {
          throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
        }
        tokenClaims = claims
      } else {
        preCaller = await caller(request, url.searchParams.get("profile"))
      }
      const contentLen = Number(request.headers.get("content-length") ?? 0)
      if (Number.isFinite(contentLen) && contentLen > MAX_SESSION_INGEST_BYTES) {
        return json({ error: `session ingest payload exceeds ${MAX_SESSION_INGEST_BYTES} bytes` }, 413)
      }
      const rawBuf = new Uint8Array(await request.arrayBuffer())
      if (rawBuf.byteLength > MAX_SESSION_INGEST_BYTES) {
        return json({ error: `session ingest payload exceeds ${MAX_SESSION_INGEST_BYTES} bytes` }, 413)
      }
      let rawBody: unknown
      try {
        rawBody = JSON.parse(Buffer.from(rawBuf).toString("utf8"))
      } catch {
        return json({ error: "session ingest payload must be valid JSON" }, 400)
      }
      if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
        return json({ error: "session ingest payload must be a JSON object" }, 400)
      }
      const rawObj = rawBody as Record<string, unknown>
      let target: { profile: string; sandbox: string; owner: string }
      if (tokenClaims) {
        target = { profile: tokenClaims.profile, sandbox: tokenClaims.sandbox, owner: tokenClaims.owner }
      } else {
        const bodyProfile = typeof rawObj.profile === "string" && rawObj.profile.trim() ? rawObj.profile.trim() : undefined
        const who = bodyProfile && bodyProfile !== preCaller!.profile.name ? await caller(request, bodyProfile) : preCaller!
        const sandbox = typeof rawObj.sandbox === "string" ? rawObj.sandbox.trim() : ""
        if (!SANDBOX_NAME_RE.test(sandbox)) {
          throw new Refused(400, "sandbox must be a valid sandbox name (lowercase letters, digits, dashes, max 31)")
        }
        const owner =
          who.identity?.admin && typeof rawObj.owner === "string" && rawObj.owner.trim()
            ? account(rawObj.owner.trim())
            : account(who.identity?.person ?? me())
        target = { profile: who.profile.name, sandbox, owner }
      }
      let validated: ReturnType<typeof validateSessionIngestPayload>
      try {
        validated = validateSessionIngestPayload(rawBody)
      } catch (cause) {
        return json({ error: text(cause) }, 400)
      }
      const res = await getSessionSearchStore().ingest(target, validated)
      return json({ ok: true, profile: target.profile, sandbox: target.sandbox, ...res })
    }
    if (path === "/v1/sessions/search" && request.method === "GET") {
      const reader = await resolveSessionReader(request, url)
      const q = (url.searchParams.get("q") ?? "").trim()
      if (!q || q.length > 500) {
        throw new Refused(400, "q is required and must be between 1 and 500 characters")
      }
      const filter = parseSessionFilterParams(reader.profile.name, url)
      const result = await getSessionSearchStore().search({ ...filter, q })
      return json({ profile: reader.profile.name, query: q, ...result })
    }
    if (path === "/v1/sessions" && request.method === "GET") {
      const reader = await resolveSessionReader(request, url)
      const filter = parseSessionFilterParams(reader.profile.name, url)
      const result = await getSessionSearchStore().list(filter)
      return json({ profile: reader.profile.name, ...result })
    }
    if (path === "/v1/sessions" && request.method === "DELETE") {
      if (bearerOf(request).startsWith("v1.")) {
        throw new Refused(403, "sandboxes may not delete indexed sessions")
      }
      const who = await caller(request, url.searchParams.get("profile"))
      const sandbox = (url.searchParams.get("sandbox") ?? "").trim()
      if (!SANDBOX_NAME_RE.test(sandbox)) {
        throw new Refused(400, "sandbox query parameter is required and must be a valid sandbox name")
      }
      const store = getSessionSearchStore()
      if (who.identity && !who.identity.admin) {
        const listed = await store.list({ profile: who.profile.name, sandbox, limit: 100 })
        const foreign = listed.sessions.find((s) => s.owner && account(s.owner) !== account(who.identity!.person))
        if (foreign) {
          throw new Refused(403, `only an admin or ${foreign.owner} may delete indexed sessions for ${sandbox}`)
        }
      }
      const deleted = await store.deleteBySandbox(who.profile.name, sandbox)
      if (!deleted) return json({ error: `no indexed sessions found for sandbox ${sandbox} in profile ${who.profile.name}` }, 404)
      return json({ deleted, profile: who.profile.name, sandbox })
    }
    const sessionIdMatch = /^\/v1\/sessions\/([^/]+)$/.exec(path)
    if (sessionIdMatch && request.method === "GET") {
      let id: string
      try {
        id = decodeURIComponent(sessionIdMatch[1]!)
      } catch {
        throw new Refused(400, "invalid session id encoding")
      }
      const reader = await resolveSessionReader(request, url)
      const maxChars = parseIntParam(url.searchParams.get("maxChars"), "maxChars", 1, 2_000_000)
      const sandbox = url.searchParams.get("sandbox") ?? undefined
      const harness = url.searchParams.get("harness") ?? undefined
      const got = await getSessionSearchStore().get(reader.profile.name, id, { sandbox, harness, maxChars })
      if (got.kind === "not_found") return json({ error: `no indexed session ${id} in profile ${reader.profile.name}` }, 404)
      if (got.kind === "ambiguous") return json({ error: `${id} matches ${got.matches.length} indexed sessions: narrow with sandbox or harness`, matches: got.matches }, 409)
      return json({ profile: reader.profile.name, session: got.session })
    }
    if (sessionIdMatch && request.method === "DELETE") {
      if (bearerOf(request).startsWith("v1.")) {
        throw new Refused(403, "sandboxes may not delete indexed sessions")
      }
      let id: string
      try {
        id = decodeURIComponent(sessionIdMatch[1]!)
      } catch {
        throw new Refused(400, "invalid session id encoding")
      }
      const who = await caller(request, url.searchParams.get("profile"))
      const sandbox = url.searchParams.get("sandbox") ?? undefined
      const harness = url.searchParams.get("harness") ?? undefined
      const store = getSessionSearchStore()
      const got = await store.get(who.profile.name, id, { sandbox, harness })
      if (got.kind === "not_found") return json({ error: `no indexed session ${id} in profile ${who.profile.name}` }, 404)
      if (got.kind === "ambiguous") return json({ error: `${id} matches ${got.matches.length} indexed sessions: narrow with sandbox or harness`, matches: got.matches }, 409)
      if (who.identity && !who.identity.admin && got.session.owner && account(got.session.owner) !== account(who.identity.person)) {
        throw new Refused(403, `only an admin or ${got.session.owner} may delete session ${got.session.id}`)
      }
      const deleted = await store.deleteSession(who.profile.name, got.session.id, {
        sandbox: got.session.sandbox,
        harness: got.session.harness,
      })
      return json({ deleted, profile: who.profile.name, id: got.session.id, sandbox: got.session.sandbox, harness: got.session.harness })
    }
    if (request.method !== "POST") return json({ error: `there is nothing at ${request.method} ${path}: see GET /v1` }, 404)
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
    } catch {
      return json({ error: "the request is a JSON object" }, 400)
    }
    const who = await caller(request, body.profile)
    const argv = (): string[] => {
      if (Array.isArray(body.argv)) return body.argv as string[]
      // The same command as its parts: { "command": "up", "args": ["api"], "options": { "repo": "acme/app" } }.
      if (typeof body.command !== "string") throw new Refused(400, 'a command is "argv": [...], or "command" with "args" and "options"')
      const options = (typeof body.options === "object" && body.options !== null ? body.options : {}) as Record<string, unknown>
      const flags = Object.entries(options).flatMap(([name, value]) =>
        value === true ? [`--${name}`] : value === false || value === null || value === undefined ? [] : Array.isArray(value) ? value.flatMap((one) => [`--${name}`, String(one)]) : [`--${name}`, String(value)],
      )
      return [...body.command.split(" ").filter(Boolean), ...flags, ...(Array.isArray(body.args) ? (body.args as unknown[]).map(String) : [])]
    }
    const stdin = typeof body.stdin === "string" ? body.stdin : undefined
    if (path === "/v1/run") return run(who, argv(), stdin, request.signal)
    if (path === "/v1/call") return json(await finish(who, argv(), stdin))
    if (path === "/v1/connect") return json(await connect(who, body))
    if (path === "/v1/secret") return json(await secret(who, body))
    return json({ error: `there is nothing at POST ${path}: see GET /v1` }, 404)
  }

  const server = Bun.serve<{ readonly id: string; upstream?: WebSocket; waiting?: Array<string | Uint8Array | ArrayBuffer> }, never>({
    hostname: options.host,
    port: options.port,
    idleTimeout: 255,
    fetch: async (request, bun) => {
      try {
        return (await handle(request, (data) => bun.upgrade(request, { data }))) as Response
      } catch (cause) {
        if (cause instanceof Refused) return json({ error: cause.message }, cause.status)
        return json({ error: text(cause) }, 500)
      }
    },
    websocket: {
      // A way in this process carries: what comes from the client goes to the sandbox's port, and back.
      open(socket) {
        const carry = carries.get(socket.data.id)
        if (!carry) return socket.close(1011, "gone")
        if (carry.idle) clearTimeout(carry.idle)
        carry.connections++
        socket.data.waiting = []
        const upstream = new WebSocket(carry.target.replace(/^http/, "ws"), { headers: { [carry.header]: `Bearer ${carry.targetToken}` } } as unknown as string[])
        upstream.binaryType = "arraybuffer"
        socket.data.upstream = upstream
        upstream.onopen = () => {
          for (const message of socket.data.waiting ?? []) upstream.send(message)
          delete socket.data.waiting
        }
        upstream.onmessage = (event) => void socket.send(event.data as ArrayBuffer)
        upstream.onclose = () => socket.close()
        upstream.onerror = () => socket.close(1011, "the sandbox's port did not answer")
      },
      message(socket, message) {
        const upstream = socket.data.upstream
        if (socket.data.waiting) socket.data.waiting.push(typeof message === "string" ? message : new Uint8Array(message))
        else upstream?.send(message)
      },
      close(socket) {
        try {
          socket.data.upstream?.close()
        } catch {
          // Already closed.
        }
        const carry = carries.get(socket.data.id)
        if (!carry) return
        // A connection that never opened is tried again with the same way in: it stays a little.
        if (--carry.connections <= 0) carry.idle = setTimeout(() => dropCarry(socket.data.id), CARRY_IDLE_MS / 4)
      },
    },
  })
  say(`serving ${[...profiles.keys()].join(", ")} on http://${options.host}:${server.port} (${hostname().split(".")[0]})${signIn ? `, signed in to at ${signIn.issuer}` : ": no sign-in, every request runs as you"}`)
  if (wakes) say(`acting on the schedules of ${scheduled.map((profile) => profile.name).join(", ")} every ${Math.round(wakeEvery / 1000)}s (\`sbx wake --due\`)`)
  return {
    server,
    stop: () => (
      clearInterval(wakes),
      carries.forEach((_carry, id) => dropCarry(id)),
      void telemetryStore?.close().catch(() => {}),
      void sessionSearchStore?.close().catch(() => {}),
      server.stop(true)
    ),
  }
}
