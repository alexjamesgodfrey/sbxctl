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
import { Effect } from "effect"
import pkg from "../../package.json" with { type: "json" }
import { COMMANDS, rowsFor, type CommandInfo } from "../commands.ts"
import type { Identity, SignIn } from "../core/auth.ts"
import { providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { SandboxProvider, type DirectTunnel } from "../core/provider.ts"
import { selfCommand } from "../core/self.ts"
import { checkedPerson, WAKE_FOR, WAKE_UNOWNED, type PersonInfo } from "../core/served.ts"
import { account, me } from "../core/shared.ts"
import type { Store } from "../core/state.ts"
import type { About, Me } from "./client.ts"
import { createInProcessRunner, directProvidersOf, profileCommands } from "./in-process.ts"
import { onPersonSettingsWritten, readPersonSettings, type Sections } from "../core/person-settings.ts"
import { onTeamSettingsWritten, readTeamSettings, type TeamSections } from "../core/team-settings.ts"
import { profileWithTeam, sectionsForClient } from "../core/toml.ts"
import { getInProcessNitroScheduler, setInProcessNitroScheduler, startNitroSchedulerServer } from "../providers/nitro/scheduler.ts"

export interface ServeOptions {
  readonly root: Root
  readonly host: string
  readonly port: number
  readonly say: (line: string) => void
  /** How this sbx is started again for a request (tests). */
  readonly self?: ReadonlyArray<string>
  /** Run supported commands in-process instead of spawning a child `sbx` per request. Default: `!self`. */
  readonly inProcess?: boolean
  /** Shared SQLite store for in-process execution (tests). */
  readonly store?: Store
  /** TTL for cached person/team settings reads in milliseconds (default 30_000; 0 disables caching). */
  readonly settingsCacheTtlMs?: number
  /** How often it acts on the schedules of the shared profiles it serves to people who sign in
   * (`wake --due`); 0: never. A minute, as a cron would. */
  readonly wakeEveryMs?: number
}

/** Commands the control plane runs for a client's own half, which are not in the table. */
const INTERNAL = new Set(["_records", "_instance", "_provider"])
/** What a command of a client may not carry: where it runs is the request's to say. */
const PROFILE_FLAG = /^(-p|--profile)(=|$)/

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"])
const HEARTBEAT_MS = 10_000
/** A way in that this process carries, if nobody connects to it: how long it is kept. */
const CARRY_IDLE_MS = 60_000
const DEFAULT_SETTINGS_CACHE_TTL_MS = 30_000
/** Commands whose execution never consults person/team settings, so `caller()` skips those reads. */
const NO_SETTINGS_COMMANDS = new Set(["_instance", "_provider"])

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

interface BufferedDirectTunnel {
  readonly tunnel: DirectTunnel
  attach: (onData: (chunk: Uint8Array) => void, onClose: () => void) => void
  close: () => void
}

const bufferDirectTunnel = (tunnel: DirectTunnel): BufferedDirectTunnel => {
  const pending: Uint8Array[] = []
  let closed = false
  let dataCb: ((chunk: Uint8Array) => void) | undefined
  let closeCb: (() => void) | undefined
  tunnel.onData((chunk) => {
    if (dataCb) dataCb(chunk)
    else pending.push(chunk)
  })
  tunnel.onClose(() => {
    closed = true
    closeCb?.()
  })
  return {
    tunnel,
    attach(onData, onClose) {
      dataCb = onData
      closeCb = onClose
      while (pending.length > 0) onData(pending.shift()!)
      if (closed) onClose()
    },
    close() {
      closed = true
      try {
        tunnel.close()
      } catch {
        // Already closed.
      }
    },
  }
}

interface ProxyCarry {
  readonly kind: "proxy"
  readonly token: string
  /** Where this machine reaches the sandbox's port, for as long as `child` lives. */
  readonly target: string
  readonly targetToken: string
  readonly header: string
  readonly child: { kill: (signal?: number | NodeJS.Signals) => void }
  connections: number
  idle?: ReturnType<typeof setTimeout>
}

interface DirectCarry {
  readonly kind: "direct"
  readonly token: string
  preopened: BufferedDirectTunnel | null
  readonly openTunnel: () => Promise<DirectTunnel | null>
  connections: number
  idle?: ReturnType<typeof setTimeout>
}

type Carry = ProxyCarry | DirectCarry

/** The rows of the table, by what a control plane does with each. */
const row = (argv: ReadonlyArray<string>): CommandInfo | undefined => {
  const words = argv.filter((word) => !word.startsWith("-"))
  const found = rowsFor(words)
  return found.length === 1 ? found[0] : undefined
}

/** First command word after an optional leading `--provider P`, for skipping settings reads. */
const leadingCommand = (body: Record<string, unknown>): string => {
  const words = Array.isArray(body.argv)
    ? (body.argv as unknown[]).filter((w): w is string => typeof w === "string")
    : typeof body.command === "string"
      ? body.command.split(" ").filter(Boolean)
      : []
  if (words[0] === "--provider") return words[2] ?? ""
  if (words[0]?.startsWith("--provider=")) return words[1] ?? ""
  return words[0] ?? ""
}

const mutatesSettings = (argv: ReadonlyArray<string>): boolean => {
  const words = argv.filter((w) => !w.startsWith("-"))
  return words[0] === "profile" && (words[1] === "set" || words[1] === "unset")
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

  const carries = new Map<string, Carry>()
  const nitroScheduler = startNitroSchedulerServer()
  const useInProcess = options.inProcess ?? options.self === undefined
  if (useInProcess) setInProcessNitroScheduler(nitroScheduler.registry)
  const inProcess = useInProcess
    ? createInProcessRunner({
        root,
        ...(options.store ? { store: options.store } : {}),
        schedulerEnv: { url: nitroScheduler.url, token: nitroScheduler.token },
      })
    : undefined
  const settingsTtlMs = options.settingsCacheTtlMs ?? DEFAULT_SETTINGS_CACHE_TTL_MS
  const personSettingsCache = new Map<string, { readonly at: number; readonly value: Sections }>()
  const teamSettingsCache = new Map<string, { readonly at: number; readonly value: TeamSections }>()
  const invalidateSettings = (profileName: string, person?: string) => {
    if (person) {
      personSettingsCache.delete(`${profileName}\0${person}`)
    } else {
      for (const key of [...personSettingsCache.keys()]) if (key.startsWith(`${profileName}\0`)) personSettingsCache.delete(key)
    }
    teamSettingsCache.delete(profileName)
    inProcess?.invalidateProfile(profileName)
  }
  const unsubPerson = onPersonSettingsWritten((_state, profileName, person) => personSettingsCache.delete(`${profileName}\0${person}`))
  const unsubTeam = onTeamSettingsWritten((_state, profileName) => {
    teamSettingsCache.delete(profileName)
    inProcess?.invalidateProfile(profileName)
  })
  const dropCarry = (id: string) => {
    const carry = carries.get(id)
    if (!carry) return
    carries.delete(id)
    if (carry.idle) clearTimeout(carry.idle)
    if (carry.kind === "proxy") {
      carry.child.kill()
    } else {
      carry.preopened?.close()
      carry.preopened = null
    }
  }

  const caller = async (
    request: Request,
    named: unknown,
    opts: { readonly needSettings?: boolean; readonly freshSettings?: boolean } = {},
  ): Promise<Caller> => {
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
      if (opts.needSettings === false) return { profile, identity, person }
      // Theirs, and the team's as admins changed them here (TTL-cached unless `freshSettings`).
      const fresh = opts.freshSettings === true
      const [settings, team] = await Promise.all([settingsOf(profile, identity.person, fresh), teamOf(profile, fresh)])
      return { profile: withTeamOf(profile, team), identity, person, settings, team }
    } catch (cause) {
      if (cause instanceof Refused) throw cause
      throw new Refused(401, text(cause))
    }
  }

  /** A person's own settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const settingsOf = async (profile: ProfileConfig, person: string, fresh = false): Promise<Sections> => {
    if (!profile.state) return {}
    const key = `${profile.name}\0${person}`
    const now = Date.now()
    if (!fresh && settingsTtlMs > 0) {
      const hit = personSettingsCache.get(key)
      if (hit && now - hit.at < settingsTtlMs) return hit.value
    }
    try {
      const value = await readPersonSettings(profile.state, profile.name, person)
      if (settingsTtlMs > 0) personSettingsCache.set(key, { at: Date.now(), value })
      return value
    } catch (cause) {
      throw new Refused(503, `could not read ${person}'s settings for ${profile.name} from ${profile.state.description}: ${text(cause)}`)
    }
  }

  /** The team's settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const teamOf = async (profile: ProfileConfig, fresh = false): Promise<TeamSections> => {
    if (!profile.state) return {}
    const now = Date.now()
    if (!fresh && settingsTtlMs > 0) {
      const hit = teamSettingsCache.get(profile.name)
      if (hit && now - hit.at < settingsTtlMs) return hit.value
    }
    try {
      const value = await readTeamSettings(profile.state, profile.name)
      if (settingsTtlMs > 0) teamSettingsCache.set(profile.name, { at: Date.now(), value })
      return value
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
      SBX_NITRO_SCHEDULER_URL: nitroScheduler.url,
      SBX_NITRO_SCHEDULER_TOKEN: nitroScheduler.token,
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
    const added = profileCommands(who.profile)
    const theirs = added.filter((one) => one.command.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.command.name.length - a.command.name.length)[0]?.command
    if (!theirs) {
      if (command === "reserve") {
        const hasNitro = directProvidersOf(who.profile).some((p) => p.name === "nitro")
        if (hasNitro) {
          throw new Refused(400, `\`sbx reserve\` is off in profile ${who.profile.name} ([nitro] reserve = 0): an admin can turn it on with \`sbx profile set ${who.profile.name} nitro.reserve N\``)
        }
        throw new Refused(400, `\`sbx reserve\` is the nitro provider's, which profile ${who.profile.name} does not have`)
      }
      throw new Refused(400, `sbx has no command "${command}" in profile ${who.profile.name}: GET /v1/commands lists them`)
    }
    if (who.identity && !theirs.remote) throw new Refused(400, `\`sbx ${theirs.name}\` is about the machine it is typed on, so this control plane does not run it: run it there`)
  }

  /** One command, answered as it runs: a line of JSON for each piece it prints, and one for how it ended. */
  const run = (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, signal: AbortSignal): Response => {
    takes(who, argv)
    const encoder = new TextEncoder()
    let closed = false
    if (inProcess?.canHandle(who, argv)) {
      const ac = new AbortController()
      const forwardAbort = () => ac.abort()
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
          const beat = setInterval(() => send({}), HEARTBEAT_MS)
          if (signal.aborted) ac.abort()
          else signal.addEventListener("abort", forwardAbort, { once: true })
          void inProcess
            .run(who, argv, stdin, {
              stdout: (chunk) => send({ out: chunk }),
              stderr: (chunk) => send({ err: chunk }),
              onEvent: (event) => send({ event }),
              onResult: (res) => send({ sandbox: res.sandbox, firstBoot: res.firstBoot, ...(res.urls ? { urls: res.urls } : {}) }),
              signal: ac.signal,
            })
            .then((exit) => send({ exit }))
            .catch((cause) => send({ error: text(cause) }))
            .finally(() => {
              clearInterval(beat)
              signal.removeEventListener("abort", forwardAbort)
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
          ac.abort()
        },
      })
      return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "x-accel-buffering": "no" } })
    }
    const child = start(who, argv, stdin)
    const invalidateAfter = mutatesSettings(argv)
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
          .then(([, , exit]) => {
            if (invalidateAfter && exit === 0) invalidateSettings(who.profile.name, who.identity?.person)
            send({ exit })
          })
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
    if (inProcess?.canHandle(who, argv)) {
      const done = await inProcess.complete(who, argv, stdin, more[WAKE_FOR])
      return { exit: done.exit, stdout: done.stdout, stderr: done.stderr, document: done.document }
    }
    const child = start(who, argv, stdin, more)
    const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout as ReadableStream<Uint8Array>).text(), new Response(child.stderr as ReadableStream<Uint8Array>).text(), child.exited])
    if (mutatesSettings(argv) && exit === 0) invalidateSettings(who.profile.name, who.identity?.person)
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

  const tryOpenDirectTunnel = async (
    who: Caller,
    providerNamed: unknown,
    instanceId: string,
    port: number,
  ): Promise<{ readonly first: DirectTunnel; readonly openTunnel: () => Promise<DirectTunnel | null> } | null> => {
    if (!useInProcess) return null
    const requested = typeof providerNamed === "string" && providerNamed ? providerNamed : undefined
    const defs = directProvidersOf(who.profile).filter((def) => !requested || def.name === requested)
    for (const def of defs) {
      try {
        const found = await Effect.runPromise(
          Effect.scoped(
            Effect.gen(function* () {
              const prov = yield* SandboxProvider
              return yield* prov.find(instanceId)
            }).pipe(Effect.provide(def.layer)),
          ),
        )
        if (!found) continue
        if (!found.openDirectTunnel) return null
        const first = await found.openDirectTunnel(port)
        if (!first) return null
        return { first, openTunnel: () => found.openDirectTunnel!(port) }
      } catch {
        // Fall back cleanly to `_connect` subprocess on any direct lookup/tunnel failure.
      }
    }
    return null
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
    const providerArgs = providerOf(who, body.provider)
    // Fast in-process path: bridge `/v1/carry/<id>` directly to `openDirectTunnel(port)` with 0 child process spawn.
    const direct = await tryOpenDirectTunnel(who, body.provider, instance, port)
    if (direct) {
      const id = randomBytes(18).toString("base64url")
      const carry: DirectCarry = {
        kind: "direct",
        token: randomBytes(32).toString("base64url"),
        preopened: bufferDirectTunnel(direct.first),
        openTunnel: direct.openTunnel,
        connections: 0,
      }
      carry.idle = setTimeout(() => dropCarry(id), CARRY_IDLE_MS)
      carries.set(id, carry)
      return { carry: `/v1/carry/${id}`, token: carry.token }
    }
    // Who connects is this process's to say: what the sandbox hears of it, a client can't make up.
    let from = ""
    try {
      from = String((JSON.parse(String(body.metadata ?? "{}")) as { from?: unknown }).from ?? "").slice(0, 100)
    } catch {
      from = ""
    }
    const metadata = JSON.stringify({ user: account(who.identity?.person ?? me()), ...(from ? { from } : {}) })
    const child = start(who, [...providerArgs, "_connect", instance, "--port", String(port), "--metadata", metadata], "")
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
    const carry: ProxyCarry = { kind: "proxy", token: randomBytes(32).toString("base64url"), target: made.url, targetToken: made.token, header: made.header ?? "Authorization", child, connections: 0 }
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
      let team: TeamSections = {}
      if (makers.some((maker) => maker !== WAKE_UNOWNED)) {
        try {
          team = await teamOf(profile)
        } catch (cause) {
          say(`scheduled wakes in ${profile.name}: the team's settings were not read, so sandboxes wake as the file says: ${text(cause)}`)
        }
      }
      for (const maker of makers.length ? makers : [WAKE_UNOWNED]) {
        let who = own
        if (maker !== WAKE_UNOWNED) {
          let settings: Sections = {}
          try {
            settings = await settingsOf(profile, maker)
          } catch (cause) {
            say(`scheduled wakes in ${profile.name}: ${maker}'s own settings were not read, so their sandboxes wake with the team's: ${text(cause)}`)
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
      const providerFacts = inProcess ? await inProcess.providerFactsFor(profiles).catch(() => undefined) : undefined
      return json({ name: "sbxctl", version: pkg.version, profiles: [...profiles.keys()], defaultProfile, signIn, ...(providerFacts ? { providerFacts } : {}) } satisfies About)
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
      const who = await caller(request, url.searchParams.get("profile"), { needSettings: false })
      return json({ person: who.identity?.person ?? me(), email: who.identity?.email ?? null, admin: who.identity?.admin ?? true, signedIn: who.identity !== null } satisfies Me)
    }
    // The profiles as a person's machine uses them, with their own settings in: what lets a
    // machine with nothing but a sign-in use them (`sbx login`). Only for a configuration that is
    // data: code runs where it is read, and is not handed out.
    if (path === "/v1/config" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"), { freshSettings: true })
      if (!root.toml) return json({ error: "this control plane's configuration is code, which it does not hand out: a machine uses its profiles with a config of its own ([control] url)" }, 404)
      const [entries, providerFacts] = await Promise.all([
        Promise.all(
          [...profiles.entries()].map(async ([name, profile]) => {
            const [settings, team] = who.identity
              ? name === who.profile.name
                ? [who.settings, who.team]
                : await Promise.all([settingsOf(profile, who.identity.person, true), teamOf(profile, true)])
              : [undefined, undefined]
            return [name, sectionsForClient(root.toml!, name, settings, team)] as const
          }),
        ),
        inProcess ? inProcess.providerFactsFor(profiles).catch(() => undefined) : Promise.resolve(undefined),
      ])
      return json({ defaultProfile, profiles: Object.fromEntries(entries), person: who.identity?.person ?? me(), ...(providerFacts ? { providerFacts } : {}) })
    }
    if (path === "/v1/commands" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const added = profileCommands(who.profile)
        .filter(({ command }) => !command.internal)
        .map(({ command: one, plugin }) => ({ name: one.name, args: one.positionals ?? "", summary: one.summary, plugin, options: Object.keys(one.options ?? {}).map((o) => `--${o}`), control: one.remote ? "forward" : "local" }))
      return json({ commands: COMMANDS, profile: who.profile.name, pluginCommands: added })
    }
    if (request.method !== "POST") return json({ error: `there is nothing at ${request.method} ${path}: see GET /v1` }, 404)
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
    } catch {
      return json({ error: "the request is a JSON object" }, 400)
    }
    const skipSettings = path === "/v1/connect" || ((path === "/v1/run" || path === "/v1/call") && NO_SETTINGS_COMMANDS.has(leadingCommand(body)))
    const who = await caller(request, body.profile, { needSettings: !skipSettings })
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

  const toTunnelBytes = (message: string | Uint8Array | ArrayBuffer): Uint8Array => {
    if (typeof message === "string") return Buffer.from(message, "utf8")
    if (message instanceof ArrayBuffer) return new Uint8Array(message)
    return new Uint8Array(message.buffer, message.byteOffset, message.byteLength)
  }

  const server = Bun.serve<
    { readonly id: string; upstream?: WebSocket; directTunnel?: DirectTunnel; directClosed?: boolean; waiting?: Array<string | Uint8Array | ArrayBuffer> },
    never
  >({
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
        if (carry.kind === "direct") {
          if (carry.preopened) {
            const pre = carry.preopened
            carry.preopened = null
            socket.data.directTunnel = pre.tunnel
            pre.attach(
              (chunk) => void socket.send(chunk),
              () => socket.close(),
            )
            return
          }
          socket.data.waiting = []
          void carry
            .openTunnel()
            .then((tunnel) => {
              if (socket.data.directClosed) {
                tunnel?.close()
                return
              }
              if (!tunnel) {
                socket.close(1011, "the sandbox's port did not answer")
                return
              }
              socket.data.directTunnel = tunnel
              const queued = socket.data.waiting ?? []
              delete socket.data.waiting
              for (const message of queued) tunnel.send(toTunnelBytes(message))
              tunnel.onData((chunk) => void socket.send(chunk))
              tunnel.onClose(() => socket.close())
            })
            .catch(() => {
              if (!socket.data.directClosed) socket.close(1011, "the sandbox's port did not answer")
            })
          return
        }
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
        if (socket.data.waiting) {
          socket.data.waiting.push(typeof message === "string" ? message : new Uint8Array(message))
        } else if (socket.data.directTunnel) {
          socket.data.directTunnel.send(toTunnelBytes(message))
        } else {
          socket.data.upstream?.send(message)
        }
      },
      close(socket) {
        socket.data.directClosed = true
        try {
          socket.data.directTunnel?.close()
        } catch {
          // Already closed.
        }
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
    nitroScheduler,
    stop: () => {
      clearInterval(wakes)
      unsubPerson()
      unsubTeam()
      carries.forEach((_carry, id) => dropCarry(id))
      if (useInProcess && getInProcessNitroScheduler() === nitroScheduler.registry) setInProcessNitroScheduler(null)
      void inProcess?.dispose()
      nitroScheduler.stop()
      server.stop(true)
    },
  }
}
