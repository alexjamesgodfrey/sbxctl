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
import { join } from "node:path"
import { stringify } from "smol-toml"
import pkg from "../../package.json" with { type: "json" }
import { COMMANDS, rowsFor, type CommandInfo } from "../commands.ts"
import type { Identity, SignIn } from "../core/auth.ts"
import { providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import type { DirectTunnel } from "../core/provider.ts"
import { selfCommand } from "../core/self.ts"
import { getInProcessNitroScheduler, setInProcessNitroScheduler, startNitroSchedulerServer } from "../providers/nitro/scheduler.ts"
import { checkedPerson, WAKE_FOR, WAKE_UNOWNED, type PersonInfo } from "../core/served.ts"
import { account, me } from "../core/shared.ts"
import type { Store } from "../core/state.ts"
import type { About, Me } from "./client.ts"
import { onPersonSettingsWritten, readPersonSettings, type Sections } from "../core/person-settings.ts"
import { onTeamSettingsWritten, readTeamSettings, type TeamSections } from "../core/team-settings.ts"
import { createInProcessRunner, directProvidersOf, profileCommands } from "./in-process.ts"
import { catalogStateOf, defaultsProfileOf, profileWithTeam, sectionsForClient, tomlRoot } from "../core/toml.ts"
import { STATE_DIR } from "../core/host.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { catalogSnapshot, readCatalog, STORED_ENV, type Catalog } from "../core/stored-profiles.ts"

export interface ServeOptions {
  readonly root: Root
  readonly host: string
  readonly port: number
  readonly say: (line: string) => void
  /** How this sbx is started again for a request (tests). */
  readonly self?: ReadonlyArray<string>
  /** Run control-plane commands in-process instead of spawning child `bun` processes. Default: true unless `self` is given. */
  readonly inProcess?: boolean
  /** Shared SQLite state store for in-process execution (defaults to `new Store()`). */
  readonly store?: Store
  /** TTL for cached person/team settings reads in milliseconds (default 30_000; 0 disables caching). */
  readonly settingsCacheTtlMs?: number
  /** How often it acts on the schedules of the shared profiles it serves to people who sign in
   * (`wake --due`); 0: never. A minute, as a cron would. */
  readonly wakeEveryMs?: number
  /** Where the profiles and the team made here are kept, in place of what the configuration's
   * [defaults] say (tests); null: nowhere, so none are made here. */
  readonly catalog?: StateProvider | null
  /** How long what was read of them is used before it is read again, for a request. */
  readonly freshMs?: number
}

/** What a command changes that this process decides with: it reads them again when one is done. */
const CHANGES_CATALOG = /^(profile (add|rm|set|unset)|team (add|rm))$/
/** What an auth provider says when a sign-in is not one of a profile's people (auth/oidc.ts), as against when it could not tell. */
const REFUSED = /may not use|not for this profile|lacks |this profile takes|is not verified|not signed by|a program's name/
/** What a request may ask of a control plane that has no profile yet: to make one, and its team. */
const BARE = new Set(["profile add", "profile ls", "team ls", "team add", "team rm"])

/** Commands the control plane runs for a client's own half, which are not in the table. */
const INTERNAL = new Set(["_records", "_instance", "_provider"])
/** What a command of a client may not carry: where it runs is the request's to say. */
const PROFILE_FLAG = /^(-p|--profile)(=|$)/

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"])
const HEARTBEAT_MS = 10_000
/** A way in that this process carries, if nobody connects to it: how long it is kept. */
const CARRY_IDLE_MS = 60_000
const DEFAULT_SETTINGS_CACHE_TTL_MS = 30_000
/** Commands whose execution never consults per-person settings (team settings still apply via `teamOf`). */
const NO_SETTINGS_COMMANDS = new Set(["_instance", "_provider", "_records", "_secret", "ls"])

/** First command word after an optional leading `--provider P`, for skipping per-person settings reads. */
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
  const start = argv[0] === "--provider" ? 2 : argv[0]?.startsWith("--provider=") ? 1 : 0
  const words = argv.slice(start).filter((w) => !w.startsWith("-"))
  return words[0] === "profile" && (words[1] === "set" || words[1] === "unset")
}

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

const MAX_PREOPEN_BUFFER_BYTES = 2 * 1024 * 1024

interface BufferedDirectTunnel {
  readonly tunnel: DirectTunnel
  attach: (onData: (chunk: Uint8Array) => void, onClose: () => void) => void
  close: () => void
}

const bufferDirectTunnel = (tunnel: DirectTunnel): BufferedDirectTunnel => {
  const pending: Uint8Array[] = []
  let pendingBytes = 0
  let closed = false
  let dataCb: ((chunk: Uint8Array) => void) | undefined
  let closeCb: (() => void) | undefined
  tunnel.onData((chunk) => {
    if (closed) return
    if (dataCb) {
      dataCb(chunk)
      return
    }
    pendingBytes += chunk.byteLength
    if (pendingBytes > MAX_PREOPEN_BUFFER_BYTES) {
      closed = true
      pending.length = 0
      pendingBytes = 0
      try {
        tunnel.close()
      } catch {
        // Already closed.
      }
      return
    }
    pending.push(chunk)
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
      pendingBytes = 0
      if (closed) onClose()
    },
    close() {
      closed = true
      pending.length = 0
      pendingBytes = 0
      dataCb = undefined
      closeCb = undefined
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

export const serve = (options: ServeOptions) => {
  const { root, say } = options
  const self = options.self ?? selfCommand()
  const local = LOOPBACK.has(options.host)

  // Where the profiles and the team made here are kept: for a configuration that is a config.toml
  // of its own, the state provider of its [defaults].
  const tomlPath = root.toml && root.path.endsWith(".toml") && !root.repo ? root.path : undefined
  let catalogState: StateProvider | undefined
  if (options.catalog !== undefined) catalogState = options.catalog ?? undefined
  else if (tomlPath && root.toml?.defaults?.state?.provider) {
    try {
      catalogState = catalogStateOf(root.toml, tomlPath)
    } catch (cause) {
      say(`profiles and people can't be made here: [defaults.state] does not resolve: ${text(cause)}`)
    }
  }

  /** What it serves, as of the last time it read what is kept here. */
  interface Serving {
    readonly root: Root
    /** Every profile that resolves, and (anywhere but on loopback) says who may use it. */
    readonly profiles: Map<string, ProfileConfig>
    readonly defaultProfile: string | undefined
    /** Who a request that names no profile is asked of: the default profile, or with none yet, the file's [defaults]. */
    readonly home: ProfileConfig
    readonly signIn: SignIn | null
    /** A command reads what is kept here from this file (core/stored-profiles.ts). */
    readonly snapshot?: string
    readonly scheduled: ReadonlyArray<ProfileConfig>
  }
  const noted = new Map<string, string>()
  const note = (name: string, why: string) => {
    if (noted.get(name) !== why) say(why)
    noted.set(name, why)
  }
  const build = (catalog: Catalog | undefined): Serving => {
    let current = root
    if (catalog && tomlPath) {
      const made = tomlRoot(tomlPath, catalog)
      const names = [...new Set([...root.names, ...made.names])]
      current = { ...root, names, toml: made.toml!, profile: (name) => (made.names.includes(name) ? made.profile(name) : root.profile(name)), ...(made.describe ? { describe: made.describe } : {}) }
    }
    const profiles = new Map<string, ProfileConfig>()
    for (const name of current.names) {
      let profile: ProfileConfig
      try {
        profile = current.profile(name)
      } catch (cause) {
        note(name, `not serving profile ${name}: ${text(cause)}`)
        continue
      }
      if (!profile.auth && !local) {
        note(name, `not serving profile ${name}: it has no auth provider, so nobody could be told apart ([profiles.${name}.auth] provider = "oidc")`)
        continue
      }
      noted.delete(name)
      profiles.set(name, profile)
    }
    const defaultProfile = profiles.has(current.defaultProfile) ? current.defaultProfile : [...profiles.keys()][0]
    let home = defaultProfile ? profiles.get(defaultProfile) : undefined
    if (!home && catalogState && tomlPath && current.toml) {
      try {
        const bare = defaultsProfileOf(current.toml, tomlPath)
        if (bare.auth || local) home = bare
      } catch (cause) {
        note("", `the configuration's [defaults] do not resolve: ${text(cause)}`)
      }
    }
    if (!home) {
      throw new Error(
        local ? "no profile to serve: the configuration has none that resolves" : `no profile to serve on ${options.host}: one that is reached from other machines needs an auth provider, [profiles.NAME.auth] provider = "oidc" (or, for profiles made on it, [defaults.auth] and [defaults.state])`,
      )
    }
    // One sign-in for all of it: a client keeps one for the address, not one for each profile.
    const signIns = [...new Set([home, ...profiles.values()].map((profile) => JSON.stringify(profile.auth?.signIn() ?? null)))]
    if (signIns.length > 1) throw new Error("the profiles here sign people in differently (their [auth] sections name different issuers or clients, or only some have one): a control plane has one sign-in, so serve them apart")
    withTeams.clear()
    return {
      root: current,
      profiles,
      defaultProfile,
      home,
      signIn: JSON.parse(signIns[0]!) as SignIn | null,
      ...(catalog ? { snapshot: catalogSnapshot(join(STATE_DIR, "served-profiles"), catalog) } : {}),
      // A profile with a cron provider of its own ([cron]) has that act on its schedules instead.
      scheduled: [...profiles.values()].filter((profile) => profile.auth && profile.state && !profile.cron),
    }
  }
  /** The profile's settings as the team's make them, made again only when those change (or what it serves does). */
  const withTeams = new Map<string, { key: string; profile: ProfileConfig }>()
  let now = build(undefined)
  /** A request's profile that is no profile of its own: the file's [defaults], before any is made. */
  const bare = (profile: ProfileConfig) => !now.profiles.has(profile.name)

  // What is kept here, read again when a request finds it older than this, and as soon as a
  // command changed it.
  const freshMs = options.freshMs ?? 15_000
  let loadedAt = 0
  let lastCatalog = ""
  let loading: Promise<void> | undefined
  const reload = (): Promise<void> => {
    if (!catalogState) return Promise.resolve()
    loading ??= (async () => {
      try {
        const catalog = await readCatalog(catalogState!)
        // Made again only when it changed: what each sign-in verified stays known until then.
        const seen = JSON.stringify(catalog)
          if (seen !== lastCatalog) {
          const before = [...now.profiles.keys()].join(", ")
          now = build(catalog)
          inProcess?.invalidateAll()
          const after = [...now.profiles.keys()].join(", ")
          if (after !== before) say(`serving ${after || "no profile"}`)
        }
        lastCatalog = seen
      } catch (cause) {
        say(`what is kept in ${catalogState!.description} was not read, so the profiles and people as they were are served: ${text(cause)}`)
      } finally {
        loadedAt = Date.now()
        loading = undefined
      }
    })()
    return loading
  }
  const fresh = () => (catalogState && Date.now() - loadedAt > freshMs ? reload() : loading)
  const changes = (argv: ReadonlyArray<string>) => CHANGES_CATALOG.test(argv.filter((word) => !word.startsWith("-")).slice(0, 2).join(" "))
  void reload()

  const carries = new Map<string, Carry>()
  const nitroScheduler = startNitroSchedulerServer()
  const useInProcess = options.inProcess ?? !options.self
  if (useInProcess) setInProcessNitroScheduler(nitroScheduler.registry)
  const inProcess = useInProcess ? createInProcessRunner({ getRoot: () => now.root, ...(options.store ? { store: options.store } : {}) }) : null

  const settingsTtlMs = options.settingsCacheTtlMs ?? DEFAULT_SETTINGS_CACHE_TTL_MS
  const personSettingsCache = new Map<string, { readonly at: number; readonly value: Sections }>()
  const teamSettingsCache = new Map<string, { readonly at: number; readonly value: TeamSections }>()
  const invalidatePersonSettings = (stateDesc: string | undefined, profileName: string, person: string) => {
    const suffix = `\0${profileName}\0${person}`
    for (const k of personSettingsCache.keys()) {
      if (k.endsWith(suffix) && (!stateDesc || k.startsWith(`${stateDesc}\0`))) personSettingsCache.delete(k)
    }
  }
  const invalidateTeamSettings = (stateDesc: string | undefined, profileName: string) => {
    const suffix = `\0${profileName}`
    for (const k of teamSettingsCache.keys()) {
      if (k.endsWith(suffix) && (!stateDesc || k.startsWith(`${stateDesc}\0`))) teamSettingsCache.delete(k)
    }
    withTeams.delete(profileName)
    inProcess?.invalidateProfile(profileName)
  }
  const invalidateAfterSubprocess = (profileName: string, person: string | undefined, argv: ReadonlyArray<string>) => {
    if (person) invalidatePersonSettings(undefined, profileName, person)
    if (argv.includes("--team") || now.root.toml?.profiles?.[profileName] === undefined) {
      invalidateTeamSettings(undefined, profileName)
    }
  }
  const unsubPerson = onPersonSettingsWritten((state, profileName, person) => invalidatePersonSettings(state.description, profileName, person))
  const unsubTeam = onTeamSettingsWritten((state, profileName) => invalidateTeamSettings(state.description, profileName))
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

  interface CallerOpts {
    readonly needPersonSettings?: boolean
    readonly needTeamSettings?: boolean
    readonly freshSettings?: boolean
  }

  /**
   * Who a request is from, for the profile it names. One that names none (who am I, what do you
   * serve) is asked of the default profile first and then of the others: a profile can let in
   * someone the default one does not know, such as a program that only it is for.
   */
  const caller = async (request: Request, named: unknown, opts: CallerOpts = {}): Promise<Caller> => {
    if (typeof named === "string" && named) return callerOf(request, named, opts)
    const { defaultProfile, home, profiles } = now
    try {
      return await callerAt(request, home, opts)
    } catch (first) {
      if (!(first instanceof Refused) || first.status !== 401 || !request.headers.get("authorization")) throw first
      for (const name of profiles.keys()) {
        if (name === defaultProfile) continue
        try {
          return await callerOf(request, name, opts)
        } catch {
          // Not this one's either: the next.
        }
      }
      throw first
    }
  }

  /** Whether a profile lets in whoever sent the request (the profile's own word, not the default's). */
  const admits = async (request: Request, name: string): Promise<boolean> => {
    const profile = now.profiles.get(name)
    if (!profile?.auth) return true
    const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
    if (!token) return false
    const accessToken = request.headers.get("x-sbx-access-token")?.trim()
    return profile.auth.verify(token, accessToken ? { accessToken } : {}).then(
      () => true,
      (cause) => {
        // Not theirs: left out. Not known (the issuer did not answer): the request fails, so that
        // a machine keeps the profiles it had rather than losing one it may use.
        if (REFUSED.test(text(cause))) return false
        throw new Refused(503, `could not tell whether you may use ${name}: ${text(cause)}`)
      },
    )
  }

  const callerOf = async (request: Request, name: string, opts: CallerOpts = {}): Promise<Caller> => {
    const profile = now.profiles.get(name)
    if (!profile) throw new Refused(404, `this control plane has no profile called ${name}: ${now.profiles.size ? `it serves ${[...now.profiles.keys()].join(", ")}` : "it has none yet (`sbx profile add NAME --control`)"}`)
    return callerAt(request, profile, opts)
  }

  const callerAt = async (request: Request, profile: ProfileConfig, opts: CallerOpts = {}): Promise<Caller> => {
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
      if (bare(profile)) return { profile, identity, person }
      const fresh = opts.freshSettings === true
      const [settings, team] = await Promise.all([
        opts.needPersonSettings === false ? Promise.resolve(undefined) : settingsOf(profile, identity.person, fresh),
        opts.needTeamSettings === false ? Promise.resolve(undefined) : teamOf(profile, fresh),
      ])
      return {
        profile: team ? withTeamOf(profile, team) : profile,
        identity,
        person,
        ...(settings !== undefined ? { settings } : {}),
        ...(team !== undefined ? { team } : {}),
      }
    } catch (cause) {
      if (cause instanceof Refused) throw cause
      throw new Refused(401, text(cause))
    }
  }

  /** A person's own settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const settingsOf = async (profile: ProfileConfig, person: string, fresh = false): Promise<Sections> => {
    if (!profile.state) return {}
    const key = `${profile.state.description}\0${profile.name}\0${person}`
    if (!fresh && settingsTtlMs > 0) {
      const hit = personSettingsCache.get(key)
      if (hit && Date.now() - hit.at < settingsTtlMs) return hit.value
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
    const key = `${profile.state.description}\0${profile.name}`
    if (!fresh && settingsTtlMs > 0) {
      const hit = teamSettingsCache.get(key)
      if (hit && Date.now() - hit.at < settingsTtlMs) return hit.value
    }
    try {
      const value = await readTeamSettings(profile.state, profile.name)
      if (settingsTtlMs > 0) teamSettingsCache.set(key, { at: Date.now(), value })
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
  const withTeamOf = (profile: ProfileConfig, team: TeamSections): ProfileConfig => {
    const root = now.root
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
      [STORED_ENV]: now.snapshot,
      SBX_NITRO_SCHEDULER_URL: nitroScheduler.url,
      SBX_NITRO_SCHEDULER_TOKEN: nitroScheduler.token,
      ...more,
    }
    if (who.identity) Object.assign(env, { SBX_SERVED: "1", SBX_USER: who.identity.person, SBX_PERSON: JSON.stringify(who.person), SBX_PERSON_ADMIN: who.identity.admin ? "1" : undefined, SBX_EMAIL: who.identity.email, SBX_NO_PIN: "1", SBX_PERSON_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.settings ?? {} }), SBX_TEAM_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.team ?? {} }) })
    else {
      delete env.SBX_PERSON_SETTINGS
      if (who.team) env.SBX_TEAM_SETTINGS = JSON.stringify({ profile: who.profile.name, sections: who.team })
      else delete env.SBX_TEAM_SETTINGS
    }
    for (const key of Object.keys(env)) if (env[key] === undefined) delete env[key]
    const child = Bun.spawn([...self, ...(bare(who.profile) ? [] : ["-p", who.profile.name]), ...argv], { env: env as Record<string, string>, stdin: stdin === undefined ? "ignore" : "pipe", stdout: "pipe", stderr: "pipe" })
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
    const found = row(words)
    // Before a profile is made, only that, and the team.
    if (bare(who.profile)) {
      if (found && BARE.has(found.name)) return
      throw new Refused(400, `this control plane has no profile yet, so \`sbx ${found?.name ?? command}\` has none to run in: make one first, \`sbx profile add NAME --control\` (POST /v1/profiles)`)
    }
    if (INTERNAL.has(command)) return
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
            .then(async (exit) => {
              if (exit === 0 && changes(argv)) await reload()
              send({ exit })
            })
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
          // What it changed is served before it is said to be done: the next request has it.
          .then(async ([, , exit]) => {
            if (exit === 0 && invalidateAfter) invalidateAfterSubprocess(who.profile.name, who.identity?.person, argv)
            if (exit === 0 && changes(argv)) await reload()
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
    const done = await complete(who, argv, stdin)
    if (done.exit === 0 && changes(argv)) await reload()
    return done
  }
  /** The same without asking whether a client may send it: for what this process starts itself. */
  const complete = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}) => {
    if (inProcess?.canHandle(who, argv)) {
      const done = await inProcess.complete(who, argv, stdin, more[WAKE_FOR])
      return { exit: done.exit, stdout: done.stdout, stderr: done.stderr, document: done.document }
    }
    const child = start(who, argv, stdin, more)
    const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout as ReadableStream<Uint8Array>).text(), new Response(child.stderr as ReadableStream<Uint8Array>).text(), child.exited])
    if (exit === 0 && mutatesSettings(argv)) invalidateAfterSubprocess(who.profile.name, who.identity?.person, argv)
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
    const provFlag = providerOf(who, body.provider)
    const requestedProvider = typeof body.provider === "string" && body.provider ? body.provider : undefined
    if (inProcess) {
      await inProcess.findInstance(who, instance, requestedProvider).catch((cause) => {
        throw new Refused(404, text(cause))
      })
      const direct = await inProcess.openDirectTunnel(who, instance, port, requestedProvider)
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
    }
    // Who connects is this process's to say: what the sandbox hears of it, a client can't make up.
    let from = ""
    try {
      from = String((JSON.parse(String(body.metadata ?? "{}")) as { from?: unknown }).from ?? "").slice(0, 100)
    } catch {
      from = ""
    }
    const metadata = JSON.stringify({ user: account(who.identity?.person ?? me()), ...(from ? { from } : {}) })
    const child = start(who, [...provFlag, "_connect", instance, "--port", String(port), "--metadata", metadata], "")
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
  let stopped = false
  const wakingNow = new Map<string, Promise<void>>()
  const wakeDue = (profile: ProfileConfig): Promise<void> => {
    if (stopped || wakingNow.has(profile.name)) return Promise.resolve()
    const task = (async () => {
      let profileTeam: TeamSections = {}
      if (profile.state) {
        try {
          profileTeam = await teamOf(profile)
        } catch (cause) {
          say(`scheduled wakes in ${profile.name}: the team's settings were not read, so sandboxes wake as the file says: ${text(cause)}`)
        }
      }
      if (stopped) return
      const effective = withTeamOf(profile, profileTeam)
      const own: Caller = { profile: effective, identity: null, person: {}, ...(Object.keys(profileTeam).length ? { team: profileTeam } : {}) }
      try {
        const { sandboxes } = await ask<{ sandboxes: Array<{ owner?: string; plugins?: { core?: { wake?: unknown } } }> }>(own, ["_records"])
        if (stopped) return
        const makers = [...new Set(sandboxes.filter((sandbox) => sandbox.plugins?.core?.wake).map((sandbox) => (sandbox.owner ? account(sandbox.owner) : WAKE_UNOWNED)))]
        for (const maker of makers.length ? makers : [WAKE_UNOWNED]) {
          // Stopped meanwhile: nothing more is started.
          if (stopped) return
          let who = own
          if (maker !== WAKE_UNOWNED) {
            let settings: Sections = {}
            try {
              settings = await settingsOf(profile, maker)
            } catch (cause) {
              say(`scheduled wakes in ${profile.name}: ${maker}'s own settings were not read, so their sandboxes wake with the team's: ${text(cause)}`)
            }
            if (stopped) return
            who = { profile: effective, identity: { subject: `sbx-wake:${maker}`, person: maker, admin: false }, person: {}, settings, team: profileTeam }
          }
          const done = await complete(who, ["wake", "--due", "--json"], undefined, { [WAKE_FOR]: maker })
          if (done.exit !== 0) say(`scheduled wakes in ${profile.name}${maker === WAKE_UNOWNED ? "" : ` for ${maker}`}: ${done.stderr.trim().split("\n").pop() || `exit ${done.exit}`}`)
        }
      } catch (cause) {
        say(`scheduled wakes in ${profile.name}: ${text(cause)}`)
      }
    })().finally(() => {
      wakingNow.delete(profile.name)
    })
    wakingNow.set(profile.name, task)
    return task
  }
  // Profiles made here later are acted on too, from the next minute on.
  const wakes = wakeEvery > 0 && (now.scheduled.length || catalogState) ? setInterval(() => now.scheduled.forEach((profile) => void wakeDue(profile)), wakeEvery) : undefined

  /** A request's JSON body, when it has one; {} when it has none. */
  const bodyOf = async (request: Request): Promise<Record<string, unknown>> => {
    const raw = await request.text()
    if (!raw.trim()) return {}
    let body: unknown
    try {
      body = JSON.parse(raw)
    } catch {
      throw new Refused(400, "the request is a JSON object")
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Refused(400, "the request is a JSON object")
    return body as Record<string, unknown>
  }
  /** One command for a resource, answered with the document it printed, or with what it said went wrong. */
  const command = async (request: Request, profile: string | undefined, argv: string[], stdin?: string) => {
    const who = await caller(request, profile)
    const done = await finish(who, argv, stdin)
    if (done.exit === 0) return { ok: true as const, document: done.document ?? {} }
    const said = done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx ${argv.slice(0, 2).join(" ")} failed (exit ${done.exit})`
    return { ok: false as const, status: done.exit === 1 || done.exit === 2 ? (/only an admin|only they|is not yours|may not/.test(said) ? 403 : 400) : 502, error: said }
  }
  const answer = (done: Awaited<ReturnType<typeof command>>) => (done.ok ? json(done.document) : json({ error: done.error }, done.status))
  /** A setting's value as `sbx profile set` takes it: TOML. */
  const literal = (value: unknown) => {
    if (value === undefined || value === null) throw new Refused(400, "a setting is set to a value (to take one out: unset)")
    return stringify({ v: value }).replace(/^v = /, "").trim()
  }
  const adminFlag = (value: unknown): string[] => (value === true ? ["--admin"] : value === false ? ["--not-admin"] : [])
  const flag = (name: string, value: unknown): string[] => (value === undefined || value === null || value === false ? [] : value === true ? [`--${name}`] : [`--${name}`, String(value)])

  /**
   * The profiles and the team, as resources (a client's machine has these as `sbx profile ...` and
   * `sbx team ...`, which reach the same commands):
   *
   *   GET    /v1/profiles                  profile ls
   *   POST   /v1/profiles                  profile add: { name, provider?, repo?, like?, settings?, dryRun? }
   *   GET    /v1/profiles/NAME             profile settings
   *   PATCH  /v1/profiles/NAME             profile set and unset: { set?: { "section.key": value }, unset?: [...], team? }
   *   DELETE /v1/profiles/NAME             profile rm
   *   GET    /v1/profiles/NAME/history     profile history
   *   GET    /v1/team                      team ls
   *   POST   /v1/team                      team add: { email, admin?, name? } (admin false: no longer one)
   *   PUT    /v1/team/EMAIL                the same, for that email
   *   DELETE /v1/team/EMAIL                team rm
   */
  const manage = async (request: Request, path: string, url: URL): Promise<Response | undefined> => {
    const method = request.method
    if (path === "/v1/profiles") {
      if (method === "GET") return answer(await command(request, url.searchParams.get("profile") ?? undefined, ["profile", "ls", "--json"]))
      if (method !== "POST") return json({ error: `${method} /v1/profiles: GET lists them, POST makes one` }, 405)
      const body = await bodyOf(request)
      if (typeof body.name !== "string" || !body.name) throw new Refused(400, 'a profile is made with { "name": NAME, ... }')
      if (body.settings !== undefined && (typeof body.settings !== "object" || body.settings === null || Array.isArray(body.settings))) throw new Refused(400, '"settings" is its sections, as a config.toml\'s [profiles.NAME] has them: { "sandbox": { "repo": "acme/app" } }')
      const argv = ["profile", "add", body.name, ...flag("provider", body.provider), ...flag("repo", body.repo), ...flag("like", body.like), ...flag("dry-run", body.dryRun), ...(body.settings ? ["--settings", "-"] : []), "--json"]
      const done = await command(request, undefined, argv, body.settings ? JSON.stringify(body.settings) : undefined)
      return done.ok ? json(done.document, 201) : answer(done)
    }
    const one = /^\/v1\/profiles\/([a-z][a-z0-9-]{0,19})(\/history)?$/.exec(path)
    if (one) {
      const name = one[1]!
      if (one[2]) return method === "GET" ? answer(await command(request, name, ["profile", "history", name, "--json"])) : json({ error: "GET only" }, 405)
      if (method === "GET") return answer(await command(request, name, ["profile", "settings", name, "--json"]))
      if (method === "DELETE") return answer(await command(request, name, ["profile", "rm", name, "--json"]))
      if (method !== "PATCH") return json({ error: `${method} /v1/profiles/${name}: GET, PATCH or DELETE` }, 405)
      const body = await bodyOf(request)
      const set = body.set ?? {}
      const unset = body.unset ?? []
      if (typeof set !== "object" || set === null || Array.isArray(set) || !Array.isArray(unset) || unset.some((key) => typeof key !== "string")) throw new Refused(400, '{ "set": { "section.key": value }, "unset": ["section.key"] }')
      const steps = [...Object.entries(set as Record<string, unknown>).map(([key, value]) => ["profile", "set", name, key, "--", literal(value)]), ...(unset as string[]).map((key) => ["profile", "unset", name, key])]
      if (!steps.length) throw new Refused(400, "nothing to change: { \"set\": {...} } or { \"unset\": [...] }")
      // One at a time, in order: what was changed before one is refused stays changed, and is said.
      const changes: unknown[] = []
      for (const step of steps) {
        const argv = [...step.slice(0, step.indexOf("--") < 0 ? step.length : step.indexOf("--")), ...(body.team ? ["--team"] : []), "--json", ...(step.includes("--") ? ["--", step[step.length - 1]!] : [])]
        const done = await command(request, name, argv)
        if (!done.ok) return json({ error: done.error, changes }, done.status)
        changes.push(done.document)
      }
      return json({ profile: name, changes })
    }
    if (path === "/v1/team") {
      if (method === "GET") return answer(await command(request, undefined, ["team", "ls", "--json"]))
      if (method !== "POST") return json({ error: `${method} /v1/team: GET lists who may sign in, POST adds someone` }, 405)
      const body = await bodyOf(request)
      if (typeof body.email !== "string") throw new Refused(400, 'someone is added with { "email": EMAIL, "admin"?: true, "name"?: NAME }')
      return answer(await command(request, undefined, ["team", "add", body.email, ...adminFlag(body.admin), ...flag("name", body.name), "--json"]))
    }
    const member = /^\/v1\/team\/([^/]+)$/.exec(path)
    if (member) {
      const email = decodeURIComponent(member[1]!)
      if (method === "DELETE") return answer(await command(request, undefined, ["team", "rm", email, "--json"]))
      if (method !== "PUT") return json({ error: `${method} /v1/team/${email}: PUT or DELETE` }, 405)
      const body = await bodyOf(request)
      return answer(await command(request, undefined, ["team", "add", email, ...adminFlag(body.admin), ...flag("name", body.name), "--json"]))
    }
    return undefined
  }

  const handle = async (request: Request, upgrade: (data: { readonly id: string }) => boolean): Promise<Response | undefined> => {
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/+$/, "") || "/"
    if (path === "/healthz") return new Response("ok\n")
    await fresh()
    if (path === "/v1" && request.method === "GET") {
      let providerFacts: About["providerFacts"]
      if (inProcess) {
        const teamed = new Map<string, ProfileConfig>()
        const teamKeys = new Map<string, string>()
        await Promise.all(
          [...now.profiles.entries()].map(async ([name, profile]) => {
            if (!profile.state) {
              teamed.set(name, profile)
              return
            }
            const team = await teamOf(profile).catch(() => null)
            if (team === null) return
            teamed.set(name, withTeamOf(profile, team))
            if (Object.keys(team).length) teamKeys.set(name, JSON.stringify(team))
          }),
        )
        if (teamed.size) providerFacts = await inProcess.providerFactsFor(teamed, teamKeys).catch(() => undefined)
      }
      return json({ name: "sbxctl", version: pkg.version, profiles: [...now.profiles.keys()], defaultProfile: now.defaultProfile ?? "", signIn: now.signIn, ...(providerFacts ? { providerFacts } : {}) } satisfies About)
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
      const who = await caller(request, url.searchParams.get("profile"), { needPersonSettings: false, needTeamSettings: false })
      return json({ person: who.identity?.person ?? me(), email: who.identity?.email ?? null, admin: who.identity?.admin ?? true, signedIn: who.identity !== null } satisfies Me)
    }
    // The profiles as a person's machine uses them, with their own settings in: what lets a
    // machine with nothing but a sign-in use them (`sbx login`). Only for a configuration that is
    // data: code runs where it is read, and is not handed out.
    if (path === "/v1/config" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"), { freshSettings: true })
      const { root, profiles, defaultProfile = "" } = now
      if (!root.toml) return json({ error: "this control plane's configuration is code, which it does not hand out: a machine uses its profiles with a config of its own ([control] url)" }, 404)
      const admittedNames = await Promise.all(
        [...profiles.keys()].map(async (name) => (!who.identity || name === who.profile.name || (await admits(request, name)) ? name : null)),
      )
      const visible = new Map<string, ProfileConfig>()
      for (const name of admittedNames) if (name) visible.set(name, profiles.get(name)!)
      const resolved = await Promise.all(
        [...visible.entries()].map(async ([name, profile]) => {
          const [settings, team] = who.identity
            ? name === who.profile.name
              ? [who.settings, who.team]
              : await Promise.all([settingsOf(profile, who.identity.person, true), teamOf(profile, true)])
            : [undefined, undefined]
          return { name, profile, settings, team }
        }),
      )
      const entries = resolved.map(({ name, settings, team }) => [name, sectionsForClient(root.toml!, name, settings, team)] as const)
      const teamed = new Map<string, ProfileConfig>()
      const teamKeys = new Map<string, string>()
      for (const { name, profile, team } of resolved) {
        teamed.set(name, team ? withTeamOf(profile, team) : profile)
        if (team && Object.keys(team).length) teamKeys.set(name, JSON.stringify(team))
      }
      const providerFacts = inProcess ? await inProcess.providerFactsFor(teamed, teamKeys).catch(() => undefined) : undefined
      const all = Object.fromEntries(entries)
      return json({ defaultProfile: defaultProfile in all ? defaultProfile : (Object.keys(all)[0] ?? defaultProfile), profiles: all, person: who.identity?.person ?? me(), ...(providerFacts ? { providerFacts } : {}) })
    }
    if (path === "/v1/commands" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const added = profileCommands(who.profile)
        .filter(({ command }) => !command.internal)
        .map(({ command: one, plugin }) => ({ name: one.name, args: one.positionals ?? "", summary: one.summary, plugin, options: Object.keys(one.options ?? {}).map((o) => `--${o}`), control: one.remote ? "forward" : "local" }))
      return json({ commands: COMMANDS, profile: who.profile.name, pluginCommands: added })
    }
    // The profiles and the team, as resources: each is the sbx command that does it.
    const managed = await manage(request, path, url)
    if (managed) return managed
    if (request.method !== "POST") return json({ error: `there is nothing at ${request.method} ${path}: see GET /v1` }, 404)
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
    } catch {
      return json({ error: "the request is a JSON object" }, 400)
    }
    const skipPerson = path === "/v1/connect" || ((path === "/v1/run" || path === "/v1/call") && NO_SETTINGS_COMMANDS.has(leadingCommand(body)))
    const who = await caller(request, body.profile, { needPersonSettings: !skipPerson, needTeamSettings: true })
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
    {
      readonly id: string
      upstream?: WebSocket
      directTunnel?: DirectTunnel
      directClosed?: boolean
      waiting?: Array<string | Uint8Array | ArrayBuffer>
      waitingBytes?: number
    },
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
              (chunk) => {
                if (!socket.data.directClosed) void socket.send(chunk)
              },
              () => {
                if (!socket.data.directClosed) socket.close()
              },
            )
            return
          }
          socket.data.waiting = []
          socket.data.waitingBytes = 0
          void carry
            .openTunnel()
            .then((tunnel) => {
              const queued = socket.data.waiting ?? []
              delete socket.data.waiting
              socket.data.waitingBytes = 0
              if (socket.data.directClosed) {
                tunnel?.close()
                return
              }
              if (!tunnel) {
                socket.close(1011, "the sandbox's port did not answer")
                return
              }
              socket.data.directTunnel = tunnel
              for (const message of queued) tunnel.send(toTunnelBytes(message))
              tunnel.onData((chunk) => {
                if (!socket.data.directClosed) void socket.send(chunk)
              })
              tunnel.onClose(() => {
                if (!socket.data.directClosed) socket.close()
              })
            })
            .catch(() => {
              delete socket.data.waiting
              socket.data.waitingBytes = 0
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
          const item = typeof message === "string" ? message : new Uint8Array(message)
          const itemBytes = typeof item === "string" ? Buffer.byteLength(item, "utf8") : item.byteLength
          const nextBytes = (socket.data.waitingBytes ?? 0) + itemBytes
          if (nextBytes > MAX_PREOPEN_BUFFER_BYTES) {
            delete socket.data.waiting
            socket.data.waitingBytes = 0
            socket.close(1009, "buffered frame limit exceeded")
            return
          }
          socket.data.waitingBytes = nextBytes
          socket.data.waiting.push(item)
        } else if (socket.data.directTunnel) {
          socket.data.directTunnel.send(toTunnelBytes(message))
        } else {
          socket.data.upstream?.send(message)
        }
      },
      close(socket) {
        socket.data.directClosed = true
        delete socket.data.waiting
        socket.data.waitingBytes = 0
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
  say(`serving ${[...now.profiles.keys()].join(", ") || (catalogState ? "the profiles made here" : "no profile")} on http://${options.host}:${server.port} (${hostname().split(".")[0]})${now.signIn ? `, signed in to at ${now.signIn.issuer}` : ": no sign-in, every request runs as you"}`)
  if (catalogState) say(`profiles and people made here are kept in ${catalogState.description}`)
  if (wakes) say(`acting on the schedules of ${now.scheduled.map((profile) => profile.name).join(", ") || "the profiles made here"} every ${Math.round(wakeEvery / 1000)}s (\`sbx wake --due\`)`)
  return {
    server,
    nitroScheduler,
    stop: () => {
      stopped = true
      clearInterval(wakes)
      unsubPerson()
      unsubTeam()
      carries.forEach((_carry, id) => dropCarry(id))
      if (useInProcess && getInProcessNitroScheduler() === nitroScheduler.registry) setInProcessNitroScheduler(null)
      void inProcess?.dispose()
      nitroScheduler.stop()
      server.stop(true)
      return Promise.allSettled([...wakingNow.values()]).then(() => undefined)
    },
  }
}
