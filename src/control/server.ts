/**
 * The control plane (`sbx serve`): sbx's commands over HTTP, for programs, and for people who
 * have a sign-in in place of the profile's credentials.
 *
 * It adds nothing of its own. A request is one sbx command, answered with what that command
 * printed: the same JSON documents (`--json`), the same messages. One-shot calls run in-process
 * with per-request isolation (core/context.ts) and warm SQL/state stores; streaming runs and held
 * port-forwards run as child processes. So whatever sbx can do, a program can do through this, and
 * a command that is added to sbx is here without anything being written twice.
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
import { join, resolve } from "node:path"
import { stringify } from "smol-toml"
import pkg from "../../package.json" with { type: "json" }
import { COMMANDS, rowsFor, type CommandInfo } from "../commands.ts"
import type { Identity, SignIn } from "../core/auth.ts"
import type { ServerWebSocket } from "bun"
import { providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { selfCommand } from "../core/self.ts"
import { checkedPerson, WAKE_FOR, WAKE_UNOWNED, type PersonInfo } from "../core/served.ts"
import { account, me } from "../core/shared.ts"
import { Store, type Sandbox } from "../core/state.ts"
import type { About, Me } from "./client.ts"
import { BRIDGE_AUTH_HEADER, bridgeDirectTunnelLoopback } from "../core/loopback-bridge.ts"
import { onPersonSettingsWritten, readPersonSettings, type Sections } from "../core/person-settings.ts"
import { onTeamSettingsWritten, readTeamSettings, type TeamSections } from "../core/team-settings.ts"
import { catalogStateOf, defaultsProfileOf, profileWithTeam, sectionsForClient, tomlRoot } from "../core/toml.ts"
import { STATE_DIR } from "../core/host.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { catalogSnapshot, readCatalog, STORED_ENV, type Catalog } from "../core/stored-profiles.ts"
import { createInProcessRunner, directProvidersOf, profileCommands } from "./in-process.ts"
import { createBoardHost, type BoardHost, type BoardPostedMessage, type BoardSandboxRecord } from "./board-host.ts"
import { DEFAULT_SANDBOX_CAN, signBoardUserToken, verifyBoardUserToken } from "./board-token.ts"
import { boardSettingsOf } from "../plugins/board/index.ts"
import { gateway, hostOf, page as gatewayPage, type GatewaySocket } from "./gateway.ts"
import { openSessionSearchStore, resolveSessionSearchDbUrl, type SessionSearchStore } from "../sessions/sql.ts"
import { openTelemetryStore, resolveTelemetryDbUrl, validateTelemetryPayload, type TelemetryLatest, type TelemetryStore } from "./telemetry-db.ts"
import { resolveSigningKey, verifySandboxToken } from "./sandbox-token.ts"
import {
  computeFacets,
  createTrackingReader,
  DashboardHistoryStore,
  DEFAULT_TRACKING_REGION,
  filtersFromSearch,
  filterSandboxes,
  GROUP_FIELDS,
  hasNarrowingFilter,
  matchesDashboardToken,
  mergeSandboxes,
  normalizeSandbox,
  normalizeTrackingItem,
  parseFilterValues,
  resolveDashboardToken,
  SNAPSHOT_INTERVAL_MS,
  summarizeSandboxes,
  type GroupByField,
  type LoadedSandboxData,
  type MonitoredSandbox,
  type SandboxFilters,
  type TrackingReader,
} from "./dashboard.ts"
import dashboardHtml from "./dashboard-ui.txt" with { type: "text" }
import { getInProcessNitroScheduler, NitroSchedulerRegistry, setInProcessNitroScheduler } from "../providers/nitro/scheduler.ts"

/** What a WebSocket this process carries keeps: a way in of a client's, or the gateway's. */
type Carried = { readonly id: string; upstream?: WebSocket; waiting?: Array<string | Uint8Array | ArrayBuffer>; waitingBytes?: number }
type SocketData = Carried | GatewaySocket

export interface ServeOptions {
  readonly root: Root
  readonly host: string
  readonly port: number
  readonly say: (line: string) => void
  /** How this sbx is started again for a request (tests). */
  readonly self?: ReadonlyArray<string>
  /** Run eligible commands in-process instead of spawning a subprocess per request (defaults to true unless `self` overrides the CLI). */
  readonly inProcess?: boolean
  /** Shared SQLite state store for in-process execution (defaults to single-writer `new Store()`). */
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
  /** PostgreSQL or SQLite URL for the central telemetry database (overrides SBX_TELEMETRY_DATABASE_URL). */
  readonly telemetryDb?: string
  /** PostgreSQL or SQLite URL for the central session search database (overrides SBX_SESSIONS_DATABASE_URL). */
  readonly sessionsDb?: string
  /** HMAC signing key override for sandbox bearer tokens (tests). */
  readonly telemetrySecret?: string
  /** Hours to retain historical telemetry samples (default 168). */
  readonly telemetryRetentionHours?: number
  /** Directory where per-profile `@vercel/board` SQLite databases live (`SBX_BOARD_DIR` or `<STATE_DIR>/board`). */
  readonly boardDir?: string
  /** Keep `@vercel/board` databases in memory instead of on disk (tests). */
  readonly boardMemory?: boolean
  /** HMAC signing key override for board bearer tokens (defaults to `telemetrySecret` / `SBX_SANDBOX_SECRET`). */
  readonly boardSecret?: string
  /** Host the built-in sandbox tracking dashboard UI at `/dashboard` and record 15-minute history snapshots (`SBX_DASHBOARD=1`). */
  readonly dashboard?: boolean
  /** SQLite path for dashboard history snapshots (`SBX_DASHBOARD_DB` or `<STATE_DIR>/dashboard.db`; `:memory:` in tests). */
  readonly dashboardDb?: string
  /** Read-only bearer token accepted exclusively on `GET /v1/dashboard/*` (overrides `SBX_DASHBOARD_TOKEN`). */
  readonly dashboardToken?: string
  /** Optional DynamoDB tracking table name (e.g. `sbx-tracking`) to merge with control-plane sandboxes (`SBX_TRACKING_TABLE`). */
  readonly trackingTable?: string
  /** Optional AWS region for `trackingTable` (`SBX_TRACKING_REGION` or `AWS_REGION`, default `us-west-2`). */
  readonly trackingRegion?: string
  /** Optional custom tracking reader override (tests). */
  readonly trackingReader?: TrackingReader | null
  /** Interval for periodic dashboard history snapshots in ms (default 15m; 0 disables timer in tests). */
  readonly dashboardSnapshotMs?: number
}

/** What a command changes that this process decides with: it reads them again when one is done. */
const CHANGES_CATALOG = /^(profile (add|rm|set|unset)|team (add|rm))$/
const CHANGES_SANDBOXES = /^(up|sleep|rm|wake)$/
/**
 * Run to their end even when whoever asked goes away: stopped half-way they leave a sandbox with its
 * services stopped and no snapshot. Often the asker is in the sandbox, and the sleep stops it.
 */
const FINISHES_ALONE = /^(sleep|rm)$/
/** A command's words, after `--provider P` (which of the profile's providers), which may come first. */
const wordsOf = (options: ReadonlyArray<string>) =>
  options[0] === "--provider" ? options.slice(2) : options[0]?.startsWith("--provider=") ? options.slice(1) : options
const BOARD_WAKE_FAIL_COOLDOWN_MS = 30_000
/** What an auth provider says when a sign-in is not one of a profile's people (auth/oidc.ts), as against when it could not tell. */
const REFUSED = /may not use|not for this profile|lacks |this profile takes|is not verified|not signed by|a program's name/
/** What a request may ask of a control plane that has no profile yet: to make one, and its team. */
const BARE = new Set(["profile add", "profile ls", "team ls", "team add", "team rm"])

/** Commands the control plane runs for a client's own half, which are not in the table. */
const INTERNAL = new Set(["_records", "_instance", "_provider"])
/** What a command of a client may not carry: where it runs is the request's to say. */
const PROFILE_FLAG = /^(-p|--profile)(=|$)/

/**
 * `sbx wake` as a sandbox may run it: for itself, named, to read or set when it wakes, and
 * nothing more (no --due, no other sandbox).
 */
export const ownWake = (words: ReadonlyArray<string>, sandbox: string): boolean => {
  if (words[0] !== "wake") return false
  const named: string[] = []
  for (let i = 1; i < words.length; i++) {
    const word = words[i]!
    if (word === "--cron" || word === "--at" || word === "--tz") {
      if (words[i + 1] === undefined) return false
      i++
    } else if (word === "--off" || word === "--json") continue
    else if (word.startsWith("-")) return false
    else named.push(word)
  }
  return named.length === 1 && named[0] === sandbox
}

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"])
const HEARTBEAT_MS = 10_000
/** A way in that this process carries, if nobody connects to it: how long it is kept. */
const CARRY_IDLE_MS = 60_000
const DEFAULT_SETTINGS_CACHE_TTL_MS = 30_000
const MAX_PREOPEN_BUFFER_BYTES = 2 * 1024 * 1024
/** Commands whose execution never consults per-person settings (team settings still apply via `teamOf`). */
const NO_SETTINGS_COMMANDS = new Set(["_instance", "_provider", "_records", "_secret", "ls"])
const MAX_TELEMETRY_BYTES = 65_536
const OWN_CLI = resolve(import.meta.dir, "..", "cli.ts")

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

interface Carry {
  readonly token: string
  /** Where this machine reaches the sandbox's port, for as long as `child` lives. */
  readonly target: string
  readonly targetToken: string
  readonly header: string
  readonly metadata?: string
  readonly child?: { kill: (signal?: number | NodeJS.Signals) => void }
  readonly close?: () => void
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
  const useInProcess = options.inProcess ?? (options.self === undefined || (options.self.length >= 2 && resolve(options.self.at(-1)!) === OWN_CLI))
  const nitroScheduler = new NitroSchedulerRegistry()
  if (useInProcess) setInProcessNitroScheduler(nitroScheduler)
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

  // Telemetry & session search stores + HMAC signing key: pooled warmly in-process.
  const explicitDb = Boolean(options.telemetryDb?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL_FILE?.trim() || process.env.SBX_TELEMETRY_DATABASE_SECRET?.trim())
  const explicitSessionsDb = Boolean(options.sessionsDb?.trim() || process.env.SBX_SESSIONS_DATABASE_URL?.trim() || process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim() || process.env.SBX_SESSIONS_DATABASE_SECRET?.trim())
  const sandboxSecret = options.boardSecret ?? options.telemetrySecret
  const telemetryStores = new Map<string, TelemetryStore>()
  const sessionSearchStores = new Map<string, SessionSearchStore>()
  let inProcess: ReturnType<typeof createInProcessRunner> | null = null
  let signingKey: string | undefined
  const getSigningKey = () => (signingKey ??= resolveSigningKey(sandboxSecret ? { secret: sandboxSecret } : {}))
  const getTelemetryStore = (url?: string, retentionHours?: number) => {
    const resolvedUrl = resolveTelemetryDbUrl(url ?? options.telemetryDb)
    const effectiveRetention = retentionHours ?? options.telemetryRetentionHours
    const key = `${resolvedUrl}\0${effectiveRetention ?? ""}`
    let store = telemetryStores.get(key)
    if (!store) {
      store = openTelemetryStore({
        url: resolvedUrl,
        ...(effectiveRetention !== undefined ? { retentionHours: effectiveRetention } : {}),
      })
      telemetryStores.set(key, store)
    }
    return store
  }
  const getSessionSearchStore = (url?: string, stateDir?: string) => {
    const resolvedUrl = resolveSessionSearchDbUrl(url ?? options.sessionsDb, stateDir)
    let store = sessionSearchStores.get(resolvedUrl)
    if (!store) {
      store = openSessionSearchStore({ url: resolvedUrl })
      sessionSearchStores.set(resolvedUrl, store)
    }
    return store
  }
  if (explicitDb) {
    const store = getTelemetryStore()
    void store.setup().then(
      () => say(`telemetry store (${store.dialect}): ${store.description}`),
      (cause) => say(`warning: telemetry store (${store.dialect}) setup failed: ${text(cause)}`),
    )
  }
  if (explicitSessionsDb) {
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
    carry.child?.kill()
    carry.close?.()
  }

  // Dashboard UI + optional DynamoDB tracking table + 15-minute SQLite history store.
  const dashboardEnabled = Boolean(options.dashboard || /^(1|true|yes)$/i.test(process.env.SBX_DASHBOARD?.trim() ?? ""))
  const trackingTableName = (options.trackingTable ?? process.env.SBX_TRACKING_TABLE ?? "").trim()
  const trackingRegion = (options.trackingRegion ?? process.env.SBX_TRACKING_REGION ?? process.env.AWS_REGION ?? DEFAULT_TRACKING_REGION).trim()
  const trackingReader: TrackingReader | null =
    options.trackingReader !== undefined
      ? options.trackingReader
      : trackingTableName
        ? createTrackingReader({
            table: trackingTableName,
            region: trackingRegion,
            ...(process.env.SBX_TRACKING_AWS_PROFILE?.trim() ? { profile: process.env.SBX_TRACKING_AWS_PROFILE.trim() } : {}),
          })
        : null
  let dashboardHistory: DashboardHistoryStore | undefined
  const getDashboardHistory = () =>
    (dashboardHistory ??= new DashboardHistoryStore(options.dashboardDb ?? (process.env.SBX_DASHBOARD_DB?.trim() || join(STATE_DIR, "dashboard.db"))))
  let dashboardTokenResolved: string | null | undefined
  const getDashboardToken = (): string | null => {
    if (dashboardTokenResolved !== undefined) return dashboardTokenResolved
    try {
      dashboardTokenResolved = resolveDashboardToken(options.dashboardToken)
    } catch (cause) {
      say(`warning: dashboard token could not be loaded: ${text(cause)}`)
      dashboardTokenResolved = null
    }
    return dashboardTokenResolved
  }

  let stopped = false
  let boardHost: BoardHost | undefined
  let listenPort: number | undefined
  const getBoardHost = () =>
    (boardHost ??= createBoardHost({
      ...((options.boardDir ?? process.env.SBX_BOARD_DIR?.trim())
        ? { dir: options.boardDir ?? process.env.SBX_BOARD_DIR?.trim() }
        : {}),
      ...(options.boardMemory ? { memory: true } : {}),
      ...(process.env.SBX_CONTROL_PUBLIC_URL?.trim()
        ? { publicBaseUrl: process.env.SBX_CONTROL_PUBLIC_URL.trim() }
        : {}),
      resolveSandboxes: (profileName, opts) => {
        const profile = now.profiles.get(profileName)
        return profile ? sandboxesOf(profile, opts?.maxAgeMs) : Promise.resolve([])
      },
      onMessagesPosted: (profileName, event) => {
        void wakeForInbox(profileName, event)
      },
    }))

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

  /** Per-request env overrides for both in-process execution and spawned child commands. */
  const requestEnv = (who: Caller, argv: ReadonlyArray<string>, more: Record<string, string> = {}): Record<string, string | undefined> => {
    const hasBoard = !bare(who.profile) && who.profile.plugins.some((p) => p.id === "board")
    const cmdWord = argv[0] === "--provider" ? argv[2] : argv[0]?.startsWith("--provider=") ? argv[1] : argv[0]
    const isBoardCmd = hasBoard && cmdWord === "board"
    return {
      SBXCTL_PROG: "sbx",
      SBX_TOKEN: undefined,
      [WAKE_FOR]: undefined,
      [STORED_ENV]: now.snapshot,
      // Who a sandbox is, for a command a sandbox runs: only ever this process's to say.
      SBX_SANDBOX_CALLER: undefined,
      ...(options.telemetryDb ? { SBX_TELEMETRY_DATABASE_URL: options.telemetryDb } : {}),
      ...(options.sessionsDb ? { SBX_SESSIONS_DATABASE_URL: options.sessionsDb } : {}),
      ...(sandboxSecret ? { SBX_SANDBOX_SECRET: sandboxSecret } : {}),
      ...(hasBoard && options.boardDir ? { SBX_BOARD_DIR: options.boardDir } : {}),
      ...(isBoardCmd && listenPort !== undefined ? { SBX_BOARD_INTERNAL_URL: `http://127.0.0.1:${listenPort}/v1/board/${who.profile.name}` } : {}),
      ...(isBoardCmd
        ? {
            SBX_BOARD_INTERNAL_TOKEN: signBoardUserToken(
              { profile: who.profile.name, person: who.identity?.person ?? me(), admin: who.identity?.admin ?? true, ttlSeconds: 300 },
              getSigningKey(),
            ),
          }
        : {}),
      ...(who.identity
        ? {
            SBX_SERVED: "1",
            SBX_USER: who.identity.person,
            SBX_PERSON: JSON.stringify(who.person),
            SBX_PERSON_ADMIN: who.identity.admin ? "1" : undefined,
            SBX_EMAIL: who.identity.email,
            SBX_NO_PIN: "1",
            SBX_PERSON_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.settings ?? {} }),
            SBX_TEAM_SETTINGS: JSON.stringify({ profile: who.profile.name, sections: who.team ?? {} }),
          }
        : {
            SBX_SERVED: undefined,
            SBX_PERSON: undefined,
            SBX_PERSON_ADMIN: undefined,
            SBX_EMAIL: undefined,
            SBX_PERSON_SETTINGS: undefined,
            SBX_TEAM_SETTINGS: who.team ? JSON.stringify({ profile: who.profile.name, sections: who.team }) : undefined,
          }),
      ...more,
    }
  }
  inProcess = useInProcess
    ? createInProcessRunner({
        getRoot: () => now.root,
        ...(options.store ? { store: options.store } : {}),
        buildEnv: requestEnv,
        sessionSearchStore: getSessionSearchStore,
        telemetryStore: getTelemetryStore,
      })
    : null

  /**
   * How a command is started in a subprocess (streaming `/v1/run` fallback, held `_connect`, or custom
   * `options.self` test doubles).
   */
  const start = (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}) => {
    inProcess?.flushStore()
    const env: Record<string, string | undefined> = { ...process.env, ...requestEnv(who, argv, more) }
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
    const words = wordsOf(options)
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
    const alone = FINISHES_ALONE.test(wordsOf(argv)[0] ?? "")
    const encoder = new TextEncoder()
    let closed = false
    if (inProcess?.canHandle(who, argv)) {
      const ac = new AbortController()
      const forwardAbort = () => {
        if (!alone) ac.abort()
      }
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
          if (!alone && signal.aborted) ac.abort()
          else if (!alone) signal.addEventListener("abort", forwardAbort, { once: true })
          void inProcess!
            .run(who, argv, stdin, {
              stdout: (chunk) => send({ out: chunk }),
              stderr: (chunk) => send({ err: chunk }),
              onEvent: (event) => send({ event }),
              onResult: (res) => send({ sandbox: res.sandbox, firstBoot: res.firstBoot, ...(res.urls ? { urls: res.urls } : {}) }),
              signal: ac.signal,
            })
            .then(async (exit) => {
              if (exit === 0 && changes(argv)) await reload()
              if (exit === 0 && CHANGES_SANDBOXES.test(wordsOf(argv)[0] ?? "")) invalidateSandboxCache(who.profile.name)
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
          if (!alone) ac.abort()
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
          if (alone) return
          child.kill("SIGINT")
          setTimeout(() => child.kill("SIGKILL"), 15_000).unref()
        }
        signal.addEventListener("abort", stop)
        void Promise.all([pump(child.stdout as ReadableStream<Uint8Array>, "out"), pump(child.stderr as ReadableStream<Uint8Array>, "err"), child.exited])
          // What it changed is served before it is said to be done: the next request has it.
          .then(async ([, , exit]) => {
            if (exit === 0 && invalidateAfter) invalidateAfterSubprocess(who.profile.name, who.identity?.person, argv)
            if (exit === 0 && changes(argv)) await reload()
            if (exit === 0 && CHANGES_SANDBOXES.test(wordsOf(argv)[0] ?? "")) invalidateSandboxCache(who.profile.name)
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
        if (!alone) child.kill("SIGINT")
      },
    })
    return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "x-accel-buffering": "no" } })
  }

  /** One command to its end: what it printed, and the document that was, when it printed one. */
  const finish = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, signal?: AbortSignal) => {
    takes(who, argv)
    const effSignal = FINISHES_ALONE.test(wordsOf(argv)[0] ?? "") ? undefined : signal
    const done = await complete(who, argv, stdin, {}, effSignal)
    if (done.exit === 0 && changes(argv)) await reload()
    if (done.exit === 0 && CHANGES_SANDBOXES.test(wordsOf(argv)[0] ?? "")) invalidateSandboxCache(who.profile.name)
    return done
  }

  /** The same without asking whether a client may send it: for what this process starts itself. */
  const complete = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}, signal?: AbortSignal) => {
    if (inProcess?.canHandle(who, argv)) {
      const done = await inProcess.complete(who, argv, stdin, more, signal)
      return { exit: done.exit, stdout: done.stdout, stderr: done.stderr, document: done.document }
    }
    const child = start(who, argv, stdin, more)
    let killTimer: ReturnType<typeof setTimeout> | undefined
    const onAbort = () => {
      child.kill("SIGINT")
      killTimer = setTimeout(() => child.kill("SIGKILL"), 15_000)
      killTimer.unref?.()
    }
    if (signal?.aborted) onAbort()
    else signal?.addEventListener("abort", onAbort, { once: true })
    try {
      const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout as ReadableStream<Uint8Array>).text(), new Response(child.stderr as ReadableStream<Uint8Array>).text(), child.exited])
      if (exit === 0 && mutatesSettings(argv)) invalidateAfterSubprocess(who.profile.name, who.identity?.person, argv)
      let document: unknown
      try {
        document = JSON.parse(stdout)
      } catch {
        document = null
      }
      return { exit, stdout, stderr, document }
    } finally {
      signal?.removeEventListener("abort", onAbort)
      if (killTimer) clearTimeout(killTimer)
    }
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
    // Who connects is this process's to say: what the sandbox hears of it, a client can't make up.
    let from = ""
    try {
      from = String((JSON.parse(String(body.metadata ?? "{}")) as { from?: unknown }).from ?? "").slice(0, 100)
    } catch {
      from = ""
    }
    const metadata = JSON.stringify({ user: account(who.identity?.person ?? me()), ...(from ? { from } : {}) })
    if (inProcess) {
      await inProcess.findInstance(who, instance, requestedProvider).catch((cause) => {
        throw new Refused(404, text(cause))
      })
      const direct = await inProcess.openDirectTunnel(who, instance, port, requestedProvider).catch((cause) => {
        if ((cause as { status?: unknown } | null | undefined)?.status === 403) {
          throw new Refused(403, text(cause))
        }
        throw cause
      })
      if (direct) {
        const bridgeSecret = randomBytes(24).toString("base64url")
        const bridge = await bridgeDirectTunnelLoopback(direct.first, direct.openTunnel, { secret: bridgeSecret })
        const id = randomBytes(18).toString("base64url")
        const carry: Carry = {
          token: randomBytes(32).toString("base64url"),
          target: bridge.url,
          targetToken: bridgeSecret,
          header: BRIDGE_AUTH_HEADER,
          metadata,
          close: bridge.close,
          connections: 0,
        }
        carry.idle = setTimeout(() => dropCarry(id), CARRY_IDLE_MS)
        carries.set(id, carry)
        return { carry: `/v1/carry/${id}`, token: carry.token }
      }
    }
    const { made, child } = await wayIn(who, { provFlag, instance, port, metadata })
    if (!made.held) return { url: made.url, token: made.token, ...(made.header ? { header: made.header } : {}) }
    const id = randomBytes(18).toString("base64url")
    const carry: Carry = { token: randomBytes(32).toString("base64url"), target: made.url, targetToken: made.token, header: made.header ?? "Authorization", child, connections: 0 }
    carry.idle = setTimeout(() => dropCarry(id), CARRY_IDLE_MS)
    carries.set(id, carry)
    void child.exited.then(() => dropCarry(id))
    return { carry: `/v1/carry/${id}`, token: carry.token }
  }

  /** The way in itself, and the process that holds it (for one that lives with it). */
  const wayIn = async (who: Caller, body: { provider?: unknown; provFlag?: string[]; instance: string; port: number; from?: string; metadata?: string }) => {
    const metadata = body.metadata ?? JSON.stringify({ user: account(who.identity?.person ?? me()), ...(body.from ? { from: body.from } : {}) })
    const provFlag = body.provFlag ?? providerOf(who, body.provider)
    const child = start(who, [...provFlag, "_connect", body.instance, "--port", String(body.port), "--metadata", metadata], "")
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
    return { made, child }
  }

  /** A provider secret: kept, looked for or taken away. A person keeps (and takes away) their own; what is the team's, an admin. */
  const secret = async (who: Caller, body: { provider?: unknown; action?: unknown; name?: unknown; values?: unknown }) => {
    const name = String(body.name ?? "")
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$/.test(name)) throw new Refused(400, "a secret's name is letters, digits, dashes, dots and underscores")
    if (body.action === "has") return ask<{ has: boolean }>(who, [...providerOf(who, body.provider), "_secret"], JSON.stringify({ action: "has", name }))
    // Like keeping one: whether it is theirs to take away is the command's own to say (`mayKeep`).
    if (body.action === "rm") return ask<{ removed: boolean }>(who, [...providerOf(who, body.provider), "_secret"], JSON.stringify({ action: "rm", name }))
    if (body.action !== "put") throw new Refused(400, 'a secret is asked about with "action": "has", "put" or "rm"')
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
  const wakingNow = new Map<string, Promise<void>>()
  const sandboxCache = new Map<string, { readonly at: number; readonly records: ReadonlyArray<BoardSandboxRecord> }>()
  const sandboxInflight = new Map<string, Promise<ReadonlyArray<BoardSandboxRecord>>>()
  const invalidateSandboxCache = (profileName: string) => {
    sandboxCache.delete(profileName)
  }
  const sandboxesOf = async (profile: ProfileConfig, maxAgeMs = 1_000): Promise<ReadonlyArray<BoardSandboxRecord>> => {
    const cached = sandboxCache.get(profile.name)
    if (maxAgeMs > 0 && cached && Date.now() - cached.at <= maxAgeMs) return cached.records
    const inflight = sandboxInflight.get(profile.name)
    if (inflight) return inflight
    const p = ask<{ sandboxes: BoardSandboxRecord[] }>({ profile, identity: null, person: {} }, ["_records"])
      .then((res) => {
        const records = Array.isArray(res?.sandboxes) ? res.sandboxes : []
        sandboxCache.set(profile.name, { at: Date.now(), records })
        return records
      })
      .finally(() => sandboxInflight.delete(profile.name))
    sandboxInflight.set(profile.name, p)
    return p
  }

  /** A person, for a command run as them (gateway and inbox wakes). */
  const callerFor = async (profile: ProfileConfig, identity: Identity): Promise<Caller> => {
    const [settings, team] = await Promise.all([settingsOf(profile, identity.person), teamOf(profile)])
    return { profile, identity, person: {}, settings, team }
  }

  const wakingBoardSandboxes = new Set<string>()
  const failedBoardWakes = new Map<string, number>()
  const inboxMatched = (items: ReadonlyArray<Record<string, unknown>>, messages: ReadonlyArray<BoardPostedMessage>): boolean =>
    messages.some((m) =>
      items.some((it) => {
        const unread = Number(it.unread ?? 0)
        if (!(unread > 0)) return false
        const first = typeof it.first === "object" && it.first !== null ? (it.first as Record<string, unknown>) : undefined
        const last = typeof it.last === "object" && it.last !== null ? (it.last as Record<string, unknown>) : undefined
        const rootId = m.re ?? m.id
        const sameThread = first?.thread === m.thread || String(it.thread ?? "") === rootId
        if (!sameThread) return false
        if (!last?.id) return true
        const lastNum = Number(last.id)
        const msgNum = Number(m.id)
        return String(last.id) === m.id || (Number.isFinite(lastNum) && Number.isFinite(msgNum) && lastNum >= msgNum)
      }),
    )

  const wakeForInbox = async (
    profileName: string,
    event: { readonly messages: ReadonlyArray<BoardPostedMessage>; readonly senderSandbox?: string },
  ) => {
    if (stopped || !event.messages.length) return
    const profile = now.profiles.get(profileName)
    if (!profile) return
    const cfg = boardSettingsOf(profile.plugins)
    if (!cfg?.wakeOnInbox) return

    try {
      const records = await sandboxesOf(profile, 0)
      if (stopped) return
      const candidates = records.filter((s) => s.status === "asleep" && s.name !== event.senderSandbox)
      await Promise.all(
        candidates.map(async (s) => {
          const key = `${profile.name}/${s.name}`
          if (stopped || wakingBoardSandboxes.has(key)) return
          const blockedUntil = failedBoardWakes.get(key)
          if (blockedUntil && Date.now() < blockedUntil) return

          const nowSec = Math.floor(Date.now() / 1000)
          const inboxRes = await getBoardHost()
            .handleRequest(
              profile.name,
              new Request(`http://127.0.0.1/v1/board/${profile.name}/me/inbox?unread=true&limit=25`),
              {
                kind: "sandbox",
                claims: {
                  profile: profile.name,
                  sandbox: s.name,
                  owner: s.owner ?? "",
                  bootId: "inbox-wake",
                  can: cfg.can,
                  iat: nowSec,
                  exp: nowSec + 60,
                },
              },
            )
            .catch(() => null)
          if (!inboxRes?.ok) return
          let items: ReadonlyArray<Record<string, unknown>> = []
          try {
            const parsed = (await inboxRes.json()) as { items?: ReadonlyArray<Record<string, unknown>> }
            items = Array.isArray(parsed.items) ? parsed.items : []
          } catch {
            return
          }
          if (!inboxMatched(items, event.messages)) return
          if (stopped || wakingBoardSandboxes.has(key)) return

          wakingBoardSandboxes.add(key)
          try {
            const maker = s.owner ? account(s.owner) : ""
            const who: Caller =
              profile.auth && maker
                ? await callerFor(profile, { subject: `sbx-board:${maker}`, person: maker, admin: false }).catch((cause) => {
                    say(`board wake of ${s.name} in ${profile.name}: settings for ${maker} were not read: ${text(cause)}`)
                    return { profile, identity: { subject: `sbx-board:${maker}`, person: maker, admin: false }, person: {} }
                  })
                : { profile, identity: null, person: {} }
            say(`board: waking ${s.name} in ${profile.name} for inbox message in #${event.messages[0]!.channel}`)
            const done = await complete(who, ["up", s.name, "--no-open", "--json"], undefined)
            if (done.exit !== 0) {
              failedBoardWakes.set(key, Date.now() + BOARD_WAKE_FAIL_COOLDOWN_MS)
              say(`board wake of ${s.name} in ${profile.name}: ${done.stderr.trim().split("\n").pop() || `exit ${done.exit}`}`)
            } else {
              failedBoardWakes.delete(key)
            }
          } catch (cause) {
            failedBoardWakes.set(key, Date.now() + BOARD_WAKE_FAIL_COOLDOWN_MS)
            say(`board wake of ${s.name} in ${profile.name}: ${text(cause)}`)
          } finally {
            wakingBoardSandboxes.delete(key)
            invalidateSandboxCache(profile.name)
          }
        }),
      )
    } catch {
      // Registry refresh failures never surface as HTTP errors to the posting sandbox.
    }
  }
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
        // And whose the profile's own runs are ([schedule]), each minute whether due or not: that
        // run also removes the runs that are over.
        const plan = effective.settings.schedule
        const makers = [
          ...new Set([
            ...sandboxes.filter((sandbox) => sandbox.plugins?.core?.wake).map((sandbox) => (sandbox.owner ? account(sandbox.owner) : WAKE_UNOWNED)),
            ...(plan ? [plan.owner ? account(plan.owner) : WAKE_UNOWNED] : []),
          ]),
        ]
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

  const gate = gateway({
    profiles: async () => {
      const all: ProfileConfig[] = []
      for (const profile of now.profiles.values()) {
        let team: TeamSections = {}
        try {
          team = await teamOf(profile)
        } catch {
          // The file's settings, then.
        }
        const resolved = withTeamOf(profile, team)
        if (resolved.gateway) all.push(resolved)
      }
      return all
    },
    sandboxes: async (profile) => (await ask<{ sandboxes: Sandbox[] }>({ profile, identity: null, person: {} }, ["_records"])).sandboxes,
    runAs: async (profile, identity, argv) => complete(await callerFor(profile, identity), argv, undefined),
    wayIn: async (profile, identity, request) => {
      const { made, child } = await wayIn(await callerFor(profile, identity), { provider: request.provider, instance: request.instance, port: request.port, from: "gateway" })
      return { url: made.url, token: made.token, ...(made.header ? { header: made.header } : {}), ...(made.held ? { held: true, close: () => child.kill() } : {}) }
    },
    keyPath: join(STATE_DIR, "gateway.key"),
    dashboard: dashboardEnabled,
    say,
  })

  type DashboardAccess =
    | { readonly kind: "token" | "local" | "internal"; readonly allProfiles: true; readonly signedIn: false; readonly person?: undefined; readonly email?: undefined }
    | { readonly kind: "user"; readonly request: Request; readonly who: Caller; readonly allProfiles: boolean; readonly signedIn: boolean; readonly person: string; readonly email: string | null }
    | { readonly kind: "browser"; readonly allProfiles: boolean; readonly signedIn: true; readonly person: string; readonly email: string | null }

  const dashboardAccess = async (request: Request, isApi: boolean): Promise<DashboardAccess> => {
    const bearer = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? ""
    if (bearer) {
      if (matchesDashboardToken(bearer, getDashboardToken())) {
        return { kind: "token", allProfiles: true, signedIn: false }
      }
      if (bearer.startsWith("v1.")) throw new Refused(403, "a sandbox token may not read the dashboard API")
      const who = await caller(request, undefined)
      return {
        kind: "user",
        request,
        who,
        allProfiles: !who.identity || who.identity.admin,
        signedIn: who.identity !== null,
        person: who.identity?.person ?? me(),
        email: who.identity?.email ?? null,
      }
    }
    const session = gate.dashboardSession(request, { api: isApi })
    if (session) {
      return { kind: "browser", allProfiles: true, signedIn: true, person: session.p, email: session.e ?? null }
    }
    if (local && !now.home.auth) {
      return { kind: "local", allProfiles: true, signedIn: false }
    }
    throw new Refused(401, "not signed in: open /dashboard in a browser, or send Authorization: Bearer")
  }

  const loadDashboardData = async (access: DashboardAccess, filters: SandboxFilters = {}): Promise<LoadedSandboxData> => {
    const sourceValues = parseFilterValues(filters.source)
    const wantTracking = sourceValues.length === 0 || sourceValues.includes("sbx-tracking")
    const wantState = sourceValues.length === 0 || sourceValues.includes("sbx-state")

    const trackingPromise =
      wantTracking && trackingReader
        ? trackingReader
            .read(filters)
            .then((res) => ({
              ok: true as const,
              items: res.items.map(normalizeTrackingItem).filter((item): item is MonitoredSandbox => item !== null),
              truncated: res.truncated,
              configured: true as const,
            }))
            .catch((cause) => ({ ok: false as const, items: [] as MonitoredSandbox[], truncated: false, configured: true as const, error: text(cause) }))
        : Promise.resolve({
            ok: true as const,
            items: [] as MonitoredSandbox[],
            truncated: false,
            configured: Boolean(trackingReader),
          })

    const statePromise = wantState
      ? (async () => {
          // Determine which profiles this caller may see.
          const visibleProfiles = new Map<string, ProfileConfig>()
          for (const [name, profile] of now.profiles) {
            if (!access.allProfiles && access.kind === "user" && name !== access.who.profile.name && !(await admits(access.request, name))) {
              continue
            }
            visibleProfiles.set(name, profile)
          }

          // Optional telemetry enrichment when a telemetry DB is configured.
          const telemetryByKey = new Map<string, TelemetryLatest>()
          if (explicitDb) {
            try {
              const latest = await getTelemetryStore().listLatest({})
              for (const row of latest) telemetryByKey.set(`${row.profile}\0${row.sandbox}`, row)
            } catch {
              // Telemetry enrichment is best-effort.
            }
          }

          const rawEntries: Array<{ sandbox: Sandbox; publishedAt?: number; publishedBy?: string }> = []
          const seenKeys = new Set<string>()
          const visitedProviders = new Map<string, StateProvider>()

          for (const profile of visibleProfiles.values()) {
            if (profile.state) visitedProviders.set(profile.state.description, profile.state)
          }
          if (access.allProfiles && catalogState) {
            visitedProviders.set(catalogState.description, catalogState)
          }

          // Read each unique shared StateProvider once (instead of scanning per profile).
          await Promise.all(
            [...visitedProviders.values()].map(async (provider) => {
              const rows = await provider.list("sandbox/")
              for (const row of rows) {
                try {
                  const parsed = JSON.parse(row.value) as { sandbox?: Sandbox; at?: number; by?: string }
                  const sb = parsed?.sandbox
                  if (!sb || typeof sb !== "object" || typeof sb.name !== "string") continue
                  if (!access.allProfiles && !visibleProfiles.has(sb.profile)) continue
                  const dedupeKey = `${sb.profile}\0${sb.name}`
                  if (seenKeys.has(dedupeKey)) continue
                  seenKeys.add(dedupeKey)
                  rawEntries.push({ sandbox: sb, publishedAt: parsed.at, publishedBy: parsed.by })
                } catch {
                  // Ignore malformed registry entries.
                }
              }
            }),
          )

          // Profiles without a shared StateProvider (e.g. local SQLite) are read via sandboxesOf().
          const localProfiles = [...visibleProfiles.values()].filter((p) => !p.state)
          await Promise.all(
            localProfiles.map(async (profile) => {
              const records = await ask<{ sandboxes: Sandbox[] }>({ profile, identity: null, person: {} }, ["_records"]).then((r) => r.sandboxes ?? [])
              for (const sb of records) {
                const dedupeKey = `${sb.profile}\0${sb.name}`
                if (seenKeys.has(dedupeKey)) continue
                seenKeys.add(dedupeKey)
                rawEntries.push({ sandbox: sb })
              }
            }),
          )

          const items = rawEntries.map(({ sandbox, publishedAt, publishedBy }) => {
            const profile = now.profiles.get(sandbox.profile)
            const defaultResources =
              profile && (typeof profile.settings.cpu === "number" || typeof profile.settings.memoryMiB === "number")
                ? {
                    ...(typeof profile.settings.cpu === "number" ? { cpu: profile.settings.cpu } : {}),
                    ...(typeof profile.settings.memoryMiB === "number" ? { memory_mb: profile.settings.memoryMiB } : {}),
                  }
                : null
            return normalizeSandbox(sandbox, {
              publishedAt,
              publishedBy,
              defaultProvider: profile?.provider.name ?? null,
              defaultRegion: profile?.settings.region ?? trackingReader?.region ?? (process.env.AWS_REGION?.trim() || null),
              defaultResources,
              telemetry: telemetryByKey.get(`${sandbox.profile}\0${sandbox.name}`) ?? null,
            })
          })

          return { ok: true as const, items, truncated: false }
        })().catch((cause) => ({ ok: false as const, items: [] as MonitoredSandbox[], truncated: false, error: text(cause) }))
      : Promise.resolve({ ok: true as const, items: [] as MonitoredSandbox[], truncated: false })

    const [trackingRes, stateRes] = await Promise.all([trackingPromise, statePromise])
    const trackingErr = !trackingRes.ok ? trackingRes.error : undefined
    const stateErr = !stateRes.ok ? stateRes.error : undefined
    const requestedFailed = wantTracking && trackingReader && !trackingRes.ok && (!wantState || !stateRes.ok)
    const stateOnlyFailed = !wantTracking && wantState && !stateRes.ok
    if (requestedFailed || stateOnlyFailed || (!trackingRes.ok && !stateRes.ok)) {
      throw new Refused(
        502,
        [trackingErr && `sbx-tracking: ${trackingErr}`, stateErr && `sbx-state: ${stateErr}`].filter(Boolean).join("; ") ||
          "could not load sandbox data",
      )
    }

    return {
      sandboxes: mergeSandboxes(trackingRes.items, stateRes.items),
      sources: {
        tracking: {
          ok: trackingRes.ok,
          count: trackingRes.items.length,
          truncated: trackingRes.truncated,
          configured: trackingRes.configured,
          ...("error" in trackingRes && trackingRes.error ? { error: trackingRes.error } : {}),
        },
        state: {
          ok: stateRes.ok,
          count: stateRes.items.length,
          truncated: stateRes.truncated,
          ...("error" in stateRes && stateRes.error ? { error: stateRes.error } : {}),
        },
      },
    }
  }

  const handleDashboardApi = async (request: Request, subPath: string, url: URL): Promise<Response | undefined> => {
    if (request.method !== "GET") return undefined
    if (subPath === "/sandboxes") {
      const access = await dashboardAccess(request, true)
      const filters = filtersFromSearch(url.searchParams)
      const loaded = await loadDashboardData(access, filters)
      if (!hasNarrowingFilter(filters) && access.allProfiles) {
        try {
          getDashboardHistory().maybeRecordLiveSnapshot(loaded)
        } catch {
          // Best-effort live snapshot recording.
        }
      }
      const sandboxes = filterSandboxes(loaded.sandboxes, filters)
      const groupParam = url.searchParams.get("groupBy")
      const groupBy = GROUP_FIELDS.includes(groupParam as GroupByField) ? (groupParam as GroupByField) : undefined
      return json({
        fetchedAt: new Date().toISOString(),
        region: trackingReader?.region ?? (process.env.AWS_REGION?.trim() || DEFAULT_TRACKING_REGION),
        sources: loaded.sources,
        sandboxes,
        facets: computeFacets(loaded.sandboxes),
        summary: summarizeSandboxes(sandboxes, groupBy),
      })
    }
    if (subPath === "/history") {
      const access = await dashboardAccess(request, true)
      const filters = filtersFromSearch(url.searchParams)
      const payload = await getDashboardHistory().loadHistory({
        range: url.searchParams.get("range"),
        seriesBy: url.searchParams.get("seriesBy"),
        basis: url.searchParams.get("basis"),
        filters,
        loadSandboxes: () => loadDashboardData(access),
        allowRecord: access.allProfiles,
      })
      return json(payload)
    }
    if (subPath.startsWith("/sandboxes/")) {
      const access = await dashboardAccess(request, true)
      const rawId = subPath.slice("/sandboxes/".length)
      let id: string
      try {
        id = decodeURIComponent(rawId)
      } catch {
        throw new Refused(400, "invalid sandbox identifier")
      }
      if (!id) throw new Refused(400, "missing sandbox identifier")
      const loaded = await loadDashboardData(access)
      const sandbox = loaded.sandboxes.find((item) => item.sandbox_id === id) ?? loaded.sandboxes.find((item) => item.name === id)
      if (!sandbox) return json({ error: `Sandbox "${id}" was not found.` }, 404)
      return json({ sandbox })
    }
    return undefined
  }

  const snapshotEvery = options.dashboardSnapshotMs ?? SNAPSHOT_INTERVAL_MS
  const recordPeriodicSnapshot = async () => {
    if (stopped) return
    try {
      const loaded = await loadDashboardData({ kind: "internal", allProfiles: true, signedIn: false })
      getDashboardHistory().recordSnapshot(loaded, { triggerKind: "cron" })
    } catch (cause) {
      say(`dashboard snapshot: ${text(cause)}`)
    }
  }
  const dashboardSnapshots =
    dashboardEnabled && snapshotEvery > 0
      ? setInterval(() => void recordPeriodicSnapshot(), snapshotEvery)
      : undefined
  dashboardSnapshots?.unref?.()

  const handle = async (request: Request, upgrade: (data: SocketData, headers?: Record<string, string>) => boolean): Promise<Response | undefined> => {
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/+$/, "") || "/"
    if (path === "/healthz" && !gate.claims(hostOf(request))) return new Response("ok\n")
    await fresh()
    // A sandbox's address, or the sign-in for one: the gateway's.
    const gated = await gate.handle(request, upgrade)
    if (gated !== "not-mine") return gated
    if (path === "/v1/dashboard" || path.startsWith("/v1/dashboard/")) {
      const sub = path.slice("/v1/dashboard".length)
      const answered = await handleDashboardApi(request, sub, url)
      if (answered) return answered
    }
    if (dashboardEnabled && (path === "/dashboard" || path.startsWith("/dashboard/"))) {
      if (path === "/dashboard/sign-out" && request.method === "GET") {
        return gate.dashboardSignOut(request)
      }
      if (path.startsWith("/dashboard/api/")) {
        const sub = path.slice("/dashboard/api".length)
        const answered = await handleDashboardApi(request, sub, url)
        if (answered) return answered
        return json({ error: `there is nothing at ${request.method} ${path}` }, 404)
      }
      if (path === "/dashboard" && request.method === "GET") {
        let access: DashboardAccess
        try {
          access = await dashboardAccess(request, false)
        } catch (cause) {
          if (cause instanceof Refused && cause.status === 401) {
            const redirect = await gate.dashboardSignIn(request)
            if (redirect) return redirect
            return gatewayPage(
              "Sign in required",
              "<p>This dashboard requires authentication. Configure <code>[gateway] domain</code> and <code>client_id</code> on the control plane for browser sign-in, or query <code>/v1/dashboard/sandboxes</code> with <code>Authorization: Bearer</code>.</p>",
              401,
            )
          }
          throw cause
        }
        const ctxJson = JSON.stringify({
          signedIn: access.signedIn,
          person: access.person ?? null,
          email: access.email ?? null,
          apiBase: "/dashboard/api",
        }).replace(/</g, "\\u003c")
        const html = dashboardHtml.replace("__DASHBOARD_CONTEXT__", ctxJson)
        return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } })
      }
    }
    if (path === "/v1" && request.method === "GET") {
      let providerFacts: About["providerFacts"]
      if (inProcess && !now.signIn) {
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
    if (path === "/v1/board" && request.method === "GET") {
      const who = await caller(request, url.searchParams.get("profile"))
      const origin = process.env.SBX_CONTROL_PUBLIC_URL?.trim().replace(/\/+$/, "") || url.origin
      const visible: Array<{ profile: string; url: string }> = []
      for (const name of now.profiles.keys()) {
        if (who.identity && name !== who.profile.name && !(await admits(request, name))) continue
        visible.push({ profile: name, url: `${origin}/v1/board/${name}` })
      }
      return json({ profiles: visible })
    }
    const boardMatch = /^\/v1\/board\/([^/]+)(\/.*)?$/.exec(path)
    if (boardMatch) {
      let profileName: string
      try {
        profileName = decodeURIComponent(boardMatch[1]!)
      } catch {
        throw new Refused(400, "invalid board profile name")
      }
      const profile = now.profiles.get(profileName)
      if (!profile) {
        throw new Refused(404, `this control plane has no profile called ${profileName}: it serves ${[...now.profiles.keys()].join(", ")}`)
      }
      const subpath = boardMatch[2] ?? ""
      if (request.method === "GET" && (subpath === "" || subpath === "/openapi.json" || /^\/avatars\/[^/]+$/.test(subpath))) {
        return getBoardHost().handleRequest(profileName, request, { kind: "public" })
      }
      const authHeader = request.headers.get("authorization") ?? ""
      const bearer = /^Bearer\s+(\S+)$/i.exec(authHeader)?.[1] ?? ""
      if (bearer.startsWith("v1.")) {
        const claims = verifySandboxToken(bearer, getSigningKey())
        if (!claims) throw new Refused(401, "invalid or expired sandbox board token")
        if (claims.profile !== profileName) {
          throw new Refused(403, `sandbox board token is for profile ${claims.profile}, not ${profileName}`)
        }
        const can = boardSettingsOf(profile.plugins)?.can ?? DEFAULT_SANDBOX_CAN
        return getBoardHost().handleRequest(profileName, request, { kind: "sandbox", claims: { ...claims, can } })
      }
      if (bearer.startsWith("sbx_brd_u1.")) {
        const claims = verifyBoardUserToken(bearer, getSigningKey())
        if (!claims) throw new Refused(401, "invalid or expired internal board token")
        if (claims.profile !== profileName) {
          throw new Refused(403, `internal board token is for profile ${claims.profile}, not ${profileName}`)
        }
        return getBoardHost().handleRequest(profileName, request, { kind: "user", person: claims.person, admin: claims.admin })
      }
      const who = await caller(request, profileName)
      return getBoardHost().handleRequest(profileName, request, {
        kind: "user",
        person: who.identity?.person ?? me(),
        admin: who.identity?.admin ?? true,
      })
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
      const claims = verifySandboxToken(token, getSigningKey())
      if (!claims) throw new Refused(401, "invalid or expired telemetry bearer token")
      if (!now.profiles.has(claims.profile)) {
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
    if (request.method !== "POST") return json({ error: `there is nothing at ${request.method} ${path}: see GET /v1` }, 404)
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
    } catch {
      return json({ error: "the request is a JSON object" }, 400)
    }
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
    // A sandbox, as itself (its own sbx, src/guest): only what a plugin lets a sandbox run, in
    // the sandbox's profile, with the command told which sandbox it is.
    const bearer = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? ""
    if (bearer.startsWith("v1.")) {
      const claims = verifySandboxToken(bearer, getSigningKey())
      if (!claims) throw new Refused(401, "this sandbox's token is not good here (it ran out, or another control plane signed it): the sandbox gets a new one when it wakes")
      if (path !== "/v1/call") throw new Refused(403, "a sandbox runs its commands with POST /v1/call, and nothing else")
      const profile = now.profiles.get(claims.profile)
      if (!profile) throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
      if (body.profile !== undefined && body.profile !== claims.profile) throw new Refused(403, `a sandbox of ${claims.profile} runs commands in its own profile only`)
      const who: Caller = { profile, identity: null, person: {} }
      const words = argv()
      if (words.some((word) => PROFILE_FLAG.test(word) || word === "--provider" || word.startsWith("--provider="))) throw new Refused(400, "a sandbox's command names no profile and no provider")
      const allowed = profile.plugins.flatMap((plugin) => plugin.commands ?? []).filter((one) => one.sandbox)
      const theirs = allowed.filter((one) => one.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.name.length - a.name.length)[0]
      if (!theirs && !ownWake(words, claims.sandbox)) {
        throw new Refused(403, `a sandbox may run only \`sbx wake\` for itself${allowed.map((one) => `, \`sbx ${one.name}\``).join("")} in profile ${profile.name}`)
      }
      return json(await complete(who, words, stdin, { SBX_SANDBOX_CALLER: JSON.stringify({ profile: claims.profile, sandbox: claims.sandbox, owner: claims.owner }) }))
    }
    const skipPerson = path === "/v1/connect" || ((path === "/v1/run" || path === "/v1/call") && NO_SETTINGS_COMMANDS.has(leadingCommand(body)))
    const who = await caller(request, body.profile, { needPersonSettings: !skipPerson, needTeamSettings: true })
    if (path === "/v1/run") return run(who, argv(), stdin, request.signal)
    if (path === "/v1/call") return json(await finish(who, argv(), stdin, request.signal))
    if (path === "/v1/connect") return json(await connect(who, body))
    if (path === "/v1/secret") return json(await secret(who, body))
    return json({ error: `there is nothing at POST ${path}: see GET /v1` }, 404)
  }

  const server = Bun.serve<SocketData, never>({
    hostname: options.host,
    port: options.port,
    idleTimeout: 255,
    fetch: async (request, bun) => {
      try {
        return (await handle(request, (data, headers) => bun.upgrade(request, { data, ...(headers ? { headers } : {}) }))) as Response
      } catch (cause) {
        if (cause instanceof Refused) return json({ error: cause.message }, cause.status)
        return json({ error: text(cause) }, 500)
      }
    },
    websocket: {
      // A way in this process carries: what comes from the client goes to the sandbox's port, and back.
      // The gateway's own sockets (an app's, in a browser) are the gateway's to carry.
      open(socket) {
        if ("gateway" in socket.data) return gate.socket.open(socket as ServerWebSocket<GatewaySocket>)
        const carried = socket as ServerWebSocket<Carried>
        const carry = carries.get(carried.data.id)
        if (!carry) return carried.close(1011, "gone")
        if (carry.idle) clearTimeout(carry.idle)
        carry.connections++
        carried.data.waiting = []
        carried.data.waitingBytes = 0
        const upstreamHeaders: Record<string, string> = {
          [carry.header]: `Bearer ${carry.targetToken}`,
          ...(carry.metadata ? { "X-Verified-User-Data": carry.metadata } : {}),
        }
        const upstream = new WebSocket(carry.target.replace(/^http/, "ws"), { headers: upstreamHeaders } as unknown as string[])
        upstream.binaryType = "arraybuffer"
        carried.data.upstream = upstream
        upstream.onopen = () => {
          for (const message of carried.data.waiting ?? []) upstream.send(message)
          delete carried.data.waiting
          delete carried.data.waitingBytes
        }
        upstream.onmessage = (event) => void carried.send(event.data as ArrayBuffer)
        upstream.onclose = () => carried.close()
        upstream.onerror = () => carried.close(1011, "the sandbox's port did not answer")
      },
      message(socket, message) {
        if ("gateway" in socket.data) return gate.socket.message(socket as ServerWebSocket<GatewaySocket>, message)
        const carried = socket as ServerWebSocket<Carried>
        const upstream = carried.data.upstream
        if (carried.data.waiting) {
          const item = typeof message === "string" ? message : new Uint8Array(message)
          const itemBytes = typeof item === "string" ? Buffer.byteLength(item, "utf8") : item.byteLength
          const nextBytes = (carried.data.waitingBytes ?? 0) + itemBytes
          if (nextBytes > MAX_PREOPEN_BUFFER_BYTES) {
            delete carried.data.waiting
            carried.data.waitingBytes = 0
            carried.close(1009, "buffered frame limit exceeded")
            return
          }
          carried.data.waitingBytes = nextBytes
          carried.data.waiting.push(item)
        } else {
          upstream?.send(message)
        }
      },
      close(socket) {
        if ("gateway" in socket.data) return gate.socket.close(socket as ServerWebSocket<GatewaySocket>)
        const carried = socket as ServerWebSocket<Carried>
        delete carried.data.waiting
        carried.data.waitingBytes = 0
        try {
          carried.data.upstream?.close()
        } catch {
          // Already closed.
        }
        const carry = carries.get(carried.data.id)
        if (!carry) return
        // A connection that never opened is tried again with the same way in: it stays a little.
        if (--carry.connections <= 0) carry.idle = setTimeout(() => dropCarry(carried.data.id), CARRY_IDLE_MS / 4)
      },
    },
  })
  say(`serving ${[...now.profiles.keys()].join(", ") || (catalogState ? "the profiles made here" : "no profile")} on http://${options.host}:${server.port} (${hostname().split(".")[0]})${now.signIn ? `, signed in to at ${now.signIn.issuer}` : ": no sign-in, every request runs as you"}`)
  listenPort = server.port
  if (catalogState) say(`profiles and people made here are kept in ${catalogState.description}`)
  if (dashboardEnabled) say(`dashboard at http://${options.host}:${server.port}/dashboard${trackingReader ? ` (with ${trackingReader.table} in ${trackingReader.region})` : ""}`)
  if (wakes) say(`acting on the schedules of ${now.scheduled.map((profile) => profile.name).join(", ") || "the profiles made here"} every ${Math.round(wakeEvery / 1000)}s (\`sbx wake --due\`)`)
  return {
    server,
    nitroScheduler,
    stop: () => {
      stopped = true
      if (useInProcess && getInProcessNitroScheduler() === nitroScheduler) setInProcessNitroScheduler(null)
      nitroScheduler.stop()
      clearInterval(wakes)
      clearInterval(dashboardSnapshots)
      unsubPerson()
      unsubTeam()
      carries.forEach((_carry, id) => dropCarry(id))
      gate.stop()
      dashboardHistory?.close()
      dashboardHistory = undefined
      const disposeInProcess = inProcess?.dispose()
      for (const store of telemetryStores.values()) void store.close().catch(() => {})
      telemetryStores.clear()
      for (const store of sessionSearchStores.values()) void store.close().catch(() => {})
      sessionSearchStores.clear()
      void boardHost?.close().catch(() => {})
      server.stop(true)
      return Promise.allSettled([...wakingNow.values(), ...(disposeInProcess ? [disposeInProcess] : [])]).then(() => undefined)
    },
  }
}
