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
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { parse } from "smol-toml"
import { join, resolve } from "node:path"
import { isExternalCommand } from "../core/plugin.ts"
import { deviceLogin } from "./dashboard-login.ts"
import { assetBase, assetOf, compressed, serveAsset } from "./dashboard-assets.ts"
import { markCatalog, availableRelease, browserId, browserSessions, dashboardHost, identityPage, workspacePage, type BrowserLogin } from "./workspace.ts"
import pkg from "../../package.json" with { type: "json" }
import { COMMANDS, rowsFor, type CommandInfo } from "../commands.ts"
import { sanitizeRequestContext, verifyDelegatedToken } from "../auth/delegated.ts"
import { NotOpen, type Identity, type SignIn } from "../core/auth.ts"
import { activePeople, emailsOf, formerNames, MayJoin, nameNow, normalEmail, PeopleUnreadable, Unclaimed, type People } from "../core/people.ts"
import { claimWith, joinByDomain, programsIn, setupCode, type SetupCode } from "./people.ts"
import { awsIamClient, makeTeamRoles, rolesConfigOf, rolesEnv, writeRolesStatus, type IamClient } from "./person-roles.ts"
import type { ServerWebSocket } from "bun"
import { providersOf, type ProfileConfig, type Root } from "../core/config.ts"
import { SbxError } from "../core/provider.ts"
import { selfCommand } from "../core/self.ts"
import { openWebhooks, receiveWebhook, webhookIdentity, webhookWorker, WEBHOOKS_DB, WEBHOOKS_URL, type Webhooks } from "./webhooks.ts"
import { SUBJECT } from "./webhook-commands.ts"
import { webhookVerifiersOf } from "../plugins/webhooks/index.ts"
import { checkedPerson, WAKE_FOR, WAKE_UNOWNED, type PersonInfo } from "../core/served.ts"
import { account, me, sameOwner, sandboxVisibleToCurrentCaller } from "../core/shared.ts"
import { Store, type Sandbox } from "../core/state.ts"
import type { About, Me } from "./client.ts"
import { BRIDGE_AUTH_HEADER, bridgeDirectTunnelLoopback } from "../core/loopback-bridge.ts"
import { onPersonSettingsWritten, readPersonSettings, type Sections } from "../core/person-settings.ts"
import { catalogStateOf, defaultsProfileOf, read as readConfig, scheduleRefusal, sectionsForClient, signInProfileOf, tomlRoot } from "../core/toml.ts"
import { STATE_DIR } from "../core/host.ts"
import { MAYBE_WRITTEN, type StateProvider } from "../core/state-provider.ts"
import { within } from "../core/within.ts"
import { oneAtATime } from "../core/one-at-a-time.ts"
import { reader } from "./reader.ts"
import { createUpkeep } from "../core/upkeep.ts"
import { catalogSnapshot, readCatalogParts, readPeople, readStoredProfile, STORED_ENV, type Catalog } from "../core/stored-profiles.ts"
import { createInProcessRunner, directProvidersOf, lastSaid, profileCommands } from "./in-process.ts"
import { createBoardHost, type BoardHost, type BoardPostedMessage, type BoardSandboxRecord } from "./board-host.ts"
import { DEFAULT_SANDBOX_CAN, signBoardUserToken, verifyBoardUserToken } from "./board-token.ts"
import { boardSettingsOf } from "../plugins/board/index.ts"
import { answered, bounded, lengthOf, MOST_CARRIED, MOST_HELD, TooLarge } from "./body-limit.ts"
import { gateway, gatewayKey, hostOf, SESSION_COOKIE, page as gatewayPage, type GatewaySocket } from "./gateway.ts"
import { openSessionSearchStore, resolveSessionSearchDbUrl, type SessionSearchStore } from "../sessions/sql.ts"
import { openTelemetryStore, resolveTelemetryDbUrl, validateTelemetryPayload, type TelemetryLatest, type TelemetryStore } from "./telemetry-db.ts"
import { EDGE_BOOT_NOTE, EDGE_USE, resolveSigningKey, verifySandboxToken } from "./sandbox-token.ts"
import { answerSecretFetch } from "./sandbox-secrets.ts"
import { algFor, discoveryOf, jwksOf, normalIssuer, resolveOidcKey, signIdentityToken, identityRefusal, type IdentityAlg } from "./sandbox-identity.ts"
import { DelegationRefused, delegationFrom, delegationOfIdentity, delegationRefusal, notForDelegation, sameDelegation, stampContext, type Delegation } from "../core/delegation.ts"
import { ALL_SCOPES, inputOf, operations, OpError, routeOf, SCOPES, type Kit, type OpContext, type Operation } from "./api/index.ts"
import { openapiOf } from "./api/openapi.ts"
import { profileRuns } from "./profile-runs.ts"
import { mcp } from "./mcp/server.ts"
import { MCP_PATH, oauth, runResourceOf, type GrantStore } from "./mcp/oauth.ts"
import guideText from "../skill/guide.md" with { type: "text" }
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
import { drained, passOn } from "./slow-reader.ts"
import { PROFILE_NAME_PATTERN } from "../core/names.ts"
import { waitingOutput } from "./waiting-output.ts"
import { getInProcessNitroScheduler, NitroSchedulerRegistry, setInProcessNitroScheduler } from "../providers/nitro/scheduler.ts"

/** /v1/profiles/NAME, /v1/profiles/NAME/history and /v1/profiles/NAME/rename. */
const PROFILE_PATH = new RegExp(`^/v1/profiles/(${PROFILE_NAME_PATTERN})(/history|/rename)?$`)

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
  /** How long the last good read is used while reads fail, how long one may take, and the wait before the first is tried again (tests). */
  readonly reads?: { readonly staleMs?: number; readonly deadlineMs?: number; readonly retryMs?: number }
  /** How often it makes each person's AWS roles as the team's settings say (`aws_roles`), besides
   * whenever the team or those settings change; 0: only then. Ten minutes. */
  readonly rolesEveryMs?: number
  /** IAM, in place of the control plane's own AWS credentials (tests). */
  readonly iam?: IamClient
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
  /** Defaults to profile-runs.sqlite on the controller's data disk. */
  readonly runsDb?: string
  /** Defaults to webhooks.sqlite on the controller's data disk. */
  readonly webhooksDb?: string
  /** How often it looks for something to do for a webhook, besides whenever one arrives (tests). */
  readonly webhookEveryMs?: number
  /** Read-only bearer token accepted exclusively on `GET /v1/dashboard/*` (overrides `SBX_DASHBOARD_TOKEN`). */
  readonly dashboardToken?: string
  /** Fallback team name for sandboxes without a `team` tag or `[tags]` `team` setting (`SBX_DASHBOARD_TEAM`). */
  readonly dashboardTeam?: string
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
const CHANGES_CATALOG = /^(profile (add|rm|rename|set|unset)|welcome (set|unset)|team (add|change|rm|email (add|rm)|set|unset|merge|domain))( |$)/
const CHANGES_SANDBOXES = /^(up|sleep|rm|wake|image|restore|resize)$/
/**
 * Run to their end even when whoever asked goes away: stopped half-way they leave a sandbox with its
 * services stopped and no snapshot. Often the asker is in the sandbox, and the sleep stops it.
 */
const FINISHES_ALONE = /^(sleep|rm|resize)$/
/** A command's words, after `--provider P` (which of the profile's providers), which may come first. */
const wordsOf = (options: ReadonlyArray<string>) =>
  options[0] === "--provider" ? options.slice(2) : options[0]?.startsWith("--provider=") ? options.slice(1) : options
/** The name of the sandbox a run is given (control/profile-runs.ts). */
const RUN_SANDBOX = /^run-[0-9a-f]{24}$/
/** What sandboxes send of themselves, and often: no person asks for it. */
const NOT_ASKED_BY_PEOPLE = /^\/v1\/(telemetry|board|hooks)\//
/** How long what was read waits for the external plugins of its profiles before it is served without them. */
const PLUGINS_MS = 3_000
const BOARD_WAKE_FAIL_COOLDOWN_MS = 30_000
/** What an auth provider says when a sign-in is not one of a profile's people (auth/oidc.ts), as against when it could not tell. */
const REFUSED = /may not use|not for this profile|lacks |this profile takes|is not verified|not signed by/
/** What a request may ask that is about no profile it runs in (there is none yet, or none is open to who asks): profiles by their name, and the team. */
const BARE = new Set(["profile add", "profile ls", "profile settings", "profile set", "profile unset", "profile history", "profile rename", "profile rm", "team ls", "team add", "team change", "team rm", "team email add", "team email rm", "team merge", "team domain", "team settings", "team set", "team unset", "team history"])

/** Commands the control plane runs for a client's own half, which are not in the table. */
const INTERNAL = new Set(["_records", "_instance", "_provider", "_image"])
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

/**
 * `sbx resize` as a sandbox may run it: for itself only, with known resize options.
 */
export const ownResize = (words: ReadonlyArray<string>, sandbox: string): boolean => {
  if (words[0] !== "resize") return false
  const named: string[] = []
  for (let i = 1; i < words.length; i++) {
    const word = words[i]!
    if (word === "--cpu" || word === "--memory" || word === "--gpu") {
      if (words[i + 1] === undefined || words[i + 1] === "") return false
      i++
    } else if (word.startsWith("--cpu=") || word.startsWith("--memory=") || word.startsWith("--gpu=")) {
      if (!word.slice(word.indexOf("=") + 1)) return false
    } else if (word === "--reset" || word === "--no-wake" || word === "--wait-setup" || word === "--no-open" || word === "--json") continue
    else if (word.startsWith("-")) return false
    else named.push(word)
  }
  return named.length === 1 && named[0] === sandbox
}

/**
 * What a sandbox may do to the sandboxes it spawned, on a profile that lets it spawn: run a command
 * in one, put one to sleep, wake one, each with the few options listed; and pick the provider of a
 * new one (`spawn --provider`). Which sandbox it names is the engine's to check: itself or one it
 * spawned, never another (engine.ts, sandboxCallerCanManage). Null: allowed; else why not.
 */
const CHILD_OPTIONS: Readonly<Record<string, { readonly flags: ReadonlySet<string>; readonly valued: ReadonlySet<string> }>> = {
  run: { flags: new Set(["--stdin"]), valued: new Set(["--cwd", "--timeout", "--env", "--user"]) },
  sleep: { flags: new Set(["--json"]), valued: new Set() },
  up: { flags: new Set(["--no-open", "--json", "--wait-setup"]), valued: new Set() },
}
export const childCommandRefusal = (words: ReadonlyArray<string>): string | null => {
  const [command, ...rest] = words
  const allowed = CHILD_OPTIONS[command ?? ""]
  if (!allowed) return null
  const own = rest.includes("--") ? rest.slice(0, rest.indexOf("--")) : rest
  const named: string[] = []
  for (let i = 0; i < own.length; i++) {
    const word = own[i]!
    const key = word.includes("=") ? word.slice(0, word.indexOf("=")) : word
    if (allowed.valued.has(key)) {
      if (!word.includes("=")) i++
    } else if (allowed.flags.has(word)) continue
    else if (word.startsWith("-")) return `a sandbox's \`sbx ${command}\` takes ${[...allowed.flags, ...allowed.valued].join(", ") || "no option"}, not ${word}`
    else named.push(word)
  }
  if (named.length !== 1) return `a sandbox's \`sbx ${command}\` names one sandbox it spawned`
  if (command === "run" && !rest.includes("--")) return "a sandbox's `sbx run` gives its command after --"
  return null
}

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"])
const HEARTBEAT_MS = 10_000
/** A way in that this process carries, if nobody connects to it: how long it is kept. */
const CARRY_IDLE_MS = 60_000
const DEFAULT_SETTINGS_CACHE_TTL_MS = 30_000
const MAX_PREOPEN_BUFFER_BYTES = 2 * 1024 * 1024
/** Commands whose execution never consults per-person settings. */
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
  return (words[0] === "profile" || words[0] === "welcome") && (words[1] === "set" || words[1] === "unset")
}

class Refused extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
  }
}
/** Someone who is signed in, and whom the profile they asked about is not open to. */
class Barred extends Refused {
  constructor(message: string) {
    super(403, message)
  }
}

/** A list that what a command says on stderr is kept in, and that hands each whole line to `progress` as it comes. */
const linesTo = (progress?: (line: string) => void): string[] => {
  const chunks: string[] = []
  if (!progress) return chunks
  let partial = ""
  const push = chunks.push.bind(chunks)
  chunks.push = (...items: string[]) => {
    for (const item of items) {
      partial += item
      const lines = partial.split("\n")
      partial = lines.pop() ?? ""
      for (const line of lines) if (line.trim()) progress(line.replace(/^sbx(ctl)?: /, ""))
    }
    return push(...items)
  }
  return chunks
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
  /** Non-persisted per-request context passed to plugins for this request only. */
  readonly requestContext?: Readonly<Record<string, string>>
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
  /** It leads through a bridge in this process, which can't be held back (slow-reader.ts). */
  readonly bridged?: boolean
  /** Whose it is, for the profile it leads into: it ends when they may no longer use that (cutClosed). */
  readonly of: { readonly profile: string; readonly identity: Identity | null }
  readonly sockets: Set<{ close: (code?: number, reason?: string) => void }>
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
  let root = options.root
  const { say } = options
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
    /** The control plane itself, apart from any profile: who signs in, whichever profiles are open to them. */
    readonly plane: ProfileConfig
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
  const build = (catalog: Catalog | undefined, prebuilt?: Root): Serving => {
    let current = root
    if (catalog && tomlPath) {
      const made = prebuilt ?? tomlRoot(tomlPath, catalog)
      current = {
        ...root,
        // Not `root`'s: it has the profiles that were made here as this process started.
        names: made.names,
        toml: made.toml!,
        profile: made.profile,
        ...(made.describe ? { describe: made.describe } : {}),
        ...(made.preloadProfile ? { preloadProfile: made.preloadProfile } : {}),
        ...(made.externalPlugins ? { externalPlugins: made.externalPlugins } : {}),
        ...(made.pluginPolicy ? { pluginPolicy: made.pluginPolicy } : {}),
      }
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
      if (!profile.auth && !Object.keys(profile.delegators ?? {}).length && !local) {
        note(name, `not serving profile ${name}: it has no auth provider, so nobody could be told apart ([profiles.${name}.auth] provider = "oidc")`)
        continue
      }
      noted.delete(name)
      profiles.set(name, profile)
    }
    let defaultProfile = profiles.has(current.defaultProfile) ? current.defaultProfile : [...profiles.keys()][0]
    let home = defaultProfile ? profiles.get(defaultProfile) : undefined
    let plane: ProfileConfig | undefined
    if (catalogState && tomlPath && current.toml) {
      try {
        const bare = defaultsProfileOf(current.toml, tomlPath)
        if (bare.auth || local) plane = bare
      } catch (cause) {
        // No team settings yet (a new control plane, its file only the bootstrap): it signs people
        // in, and nothing else, until an admin puts them there.
        try {
          const bare = signInProfileOf(current.toml, tomlPath)
          if (bare.auth) {
            plane = bare
            if (!home) note("", `the team's settings do not make a profile yet (${text(cause)}): signing people in only, until an admin puts them here (\`sbx team set\`)`)
          }
        } catch {
          if (!home) note("", `the configuration's [defaults] do not resolve: ${text(cause)}`)
        }
      }
    }
    home ??= plane
    if (!home) {
      throw new Error(
        local ? "no profile to serve: the configuration has none that resolves" : `no profile to serve on ${options.host}: one that is reached from other machines needs an auth provider, [profiles.NAME.auth] provider = "oidc" (or, for profiles made on it, [defaults.auth] and [defaults.state])`,
      )
    }
    // One sign-in for all of it: a client keeps one for the address, not one for each profile. One
    // made here that has another is left out, and takes nothing else with it.
    if (catalog && plane?.auth) {
      const theirs = JSON.stringify(plane.auth.signIn())
      for (const [name, profile] of [...profiles]) {
        if (JSON.stringify(profile.auth?.signIn() ?? null) === theirs || !(name in catalog.profiles)) continue
        note(`sign-in ${name}`, `not serving profile ${name}: its [auth] signs people in differently from the control plane`)
        profiles.delete(name)
      }
      if (defaultProfile && !profiles.has(defaultProfile)) {
        defaultProfile = [...profiles.keys()][0]
        home = (defaultProfile ? profiles.get(defaultProfile) : undefined) ?? plane
      }
    }
    const signIns = [...new Set([home, ...profiles.values()].map((profile) => JSON.stringify(profile.auth?.signIn() ?? null)))]
    if (signIns.length > 1) throw new Error("the profiles here sign people in differently (their [auth] sections name different issuers or clients, or only some have one): a control plane has one sign-in, so serve them apart")
    return {
      root: current,
      profiles,
      defaultProfile,
      home,
      plane: plane ?? home,
      signIn: JSON.parse(signIns[0]!) as SignIn | null,
      ...(catalog ? { snapshot: catalogSnapshot(join(STATE_DIR, "served-profiles"), catalog) } : {}),
      // A profile with a cron provider of its own ([cron]) has that act on its schedules instead.
      scheduled: [...profiles.values()].filter((profile) => (profile.auth || Object.keys(profile.delegators ?? {}).length > 0) && profile.state && !profile.cron),
    }
  }
  /** The profile's settings as the team's make them, made again only when those change (or what it serves does). */
  /** Every operation, for what is served now: made again when that changes. */
  let madeOps: { readonly for: Serving; readonly ops: ReadonlyArray<Operation> } | undefined
  let now = build(undefined)
  /** A request's profile that is no profile of its own: the file's [defaults], before any is made. */
  const bare = (profile: ProfileConfig) => !now.profiles.has(profile.name)

  // What is kept here, read again when a request finds it older than this, and as soon as a
  // command changed it.
  const freshMs = options.freshMs ?? 15_000
  let lastCatalog = ""
  let lastServed = ""
  let lastPeople: string | undefined
  let servedPeople: People | undefined
  /** The config file's text, while part of what is served is what it last was: another text is tried. */
  let brokenBy: string | undefined
  const configText = (): string => {
    try {
      return tomlPath ? readFileSync(tomlPath, "utf8") : ""
    } catch {
      return ""
    }
  }
  /** What was last made of a read that worked: what goes on being served where a later one does not. */
  let worked: { readonly file: ReturnType<typeof readConfig>; readonly defaults: Catalog["defaults"] } | undefined
  /** Why the people can't be read, while they can't: nobody is signed in by what was read before. */
  let unreadable: string | undefined
  /** The setup code, while the control plane has no one: made when that was read, gone once someone is there. */
  let setup: SetupCode | undefined

  /**
   * Serve what was read. The people and the profiles always as they are now: where the config file
   * or the team's settings make no control plane any more, with those as they last did. Throws
   * when nothing does, and then nobody is signed in.
   */
  const take = async (catalog: Catalog, bad: Error | undefined, left: number): Promise<void> => {
    // Made again only when it changed: what each sign-in verified stays known until then.
    const seen = JSON.stringify([catalog, bad?.message ?? null])
    if (seen === lastCatalog && (brokenBy === undefined || brokenBy === configText())) return
    const before = [...now.profiles.keys()].join(", ")
    const { defaults: _, ...rest } = catalog
    const ways: Array<{ readonly catalog: Catalog; readonly file?: ReturnType<typeof readConfig> }> = [
      ...(bad ? [] : [{ catalog }, ...(worked ? [{ catalog, file: worked.file }] : [])]),
      ...(worked ? [{ catalog: { ...rest, ...(worked.defaults ? { defaults: worked.defaults } : {}) }, file: worked.file }] : []),
    ]
    let why: unknown = bad
    let served: Catalog | undefined
    for (const way of ways) {
      try {
        const file = tomlPath ? (way.file ?? readConfig(tomlPath)) : undefined
        const made = tomlPath ? tomlRoot(tomlPath, way.catalog, { file: file! }) : undefined
        if (made) {
          // One that takes long to load goes on by itself: its profile is made again once it is there.
          const plugins = Promise.all(made.names.map((name) => made.preloadProfile?.(name)))
          await within(Math.min(left, PLUGINS_MS), "the plugins were not loaded", () => plugins).catch(() => void plugins.finally(() => ((lastCatalog = ""), void reads.reread())).catch(() => {}))
        }
        now = build(way.catalog, made)
        served = way.catalog
        if (file) worked = { file, defaults: way.catalog.defaults }
        break
      } catch (cause) {
        why ??= cause
      }
    }
    if (!served) throw why
    if (why) note("serving", `what is kept in ${catalogState!.description}, with ${tomlPath}, makes no control plane (${text(why)}): its people and profiles are served as they are now, and the rest as it last was`)
    else noted.delete("serving")
    inProcess?.invalidateAll()
    const kept = JSON.stringify(served)
    if (kept !== lastServed) void makeRoles(served)
    lastServed = kept
    void cutClosed().catch((cause) => say(`open connections were not looked at again: ${text(cause)}`))
    for (const name of Object.keys(served.profiles)) {
      const refused = scheduleRefusal(served, name, now.root.toml?.defaults ?? {})
      if (refused) note(`schedule ${name}`, `the schedule of ${name} makes no runs: ${refused}`)
      else noted.delete(`schedule ${name}`)
    }
    const after = [...now.profiles.keys()].join(", ")
    if (after !== before) say(`serving ${after || "no profile"}`)
    // As it last was, in part: made again when what is kept changes, or the config file does.
    brokenBy = why ? configText() : undefined
    lastCatalog = seen
  }
  /** Nobody is signed in until it is put right: by what was read before either. */
  const notReadable = (why: string) => {
    if (unreadable !== why) say(why)
    unreadable = why
  }
  const reads = reader({
    freshMs,
    ...options.reads,
    from: catalogState?.description ?? "",
    say,
    read: async () => {
      let kept: Awaited<ReturnType<typeof readCatalogParts>>
      try {
        kept = await readCatalogParts(catalogState!)
      } catch (cause) {
        if (!(cause instanceof PeopleUnreadable)) throw cause
        return async () => {
          notReadable(cause.message)
          setup = undefined
        }
      }
      const { catalog, badDefaults } = kept
      return async (left) => {
        lastPeople = JSON.stringify(catalog.people)
        servedPeople = catalog.people
        try {
          await take(catalog, badDefaults, left)
          unreadable = undefined
        } catch (cause) {
          notReadable(`what is kept in ${catalogState!.description}, with ${tomlPath}, makes no control plane, so nobody is signed in: ${text(cause)}`)
        }
        // Only a record that is not there at all is "no one yet"; one that can't be read is not.
        if (catalog.people) setup = undefined
        else if (!setup && now.signIn) {
          setup = setupCode()
          say(`this control plane has no one on its team yet. Its first admin signs in with this setup code, which works once and until this process ends: ${setup.code}`)
          say("  `sbx login URL --setup-code-stdin` (the code on stdin), or its dashboard's sign-in page")
        }
      }
    },
  })
  /** Before a request is answered; says which read it goes by, whatever is changed after it was asked. */
  const fresh = async (need = reads.need()): Promise<number> => {
    if (catalogState) await reads.fresh(need)
    return need
  }
  /** Too old to sign anyone in by: the database can't be read. */
  const stale = (need?: number) => catalogState !== undefined && reads.stale(need)
  /** The people as they are now: one read for all who ask while the last one is under way, begun after they did. */
  const peopleNow = oneAtATime(() => within(options.reads?.deadlineMs ?? 5_000, "the people were not read", () => readPeople(catalogState!)))
  /** For a request that changes something: the people exactly as they are now, whatever was read lately. Says which read it goes by. */
  const current = async (need: number): Promise<number> => {
    if (!catalogState || freshMs === 0 || reads.failing()) return need
    let people: string | undefined
    try {
      people = JSON.stringify(await peopleNow())
    } catch {
      await reads.reread()
      return need
    }
    // Known to be others now: nobody is let in by those before them, also when they can't be read.
    if (people === lastPeople) return need
    return reads.changed()
  }
  const changes = (argv: ReadonlyArray<string>) => {
    const words = argv.filter((word) => !word.startsWith("-"))
    if (argv.includes("--dry-run") || !CHANGES_CATALOG.test(words.slice(0, 3).join(" "))) return false
    // `team domain` alone says which it is.
    return words[1] !== "domain" || words.length > 2 || argv.includes("--off")
  }
  /** Reload catalog (or single-user local config.toml when no auth/catalog is configured) after a mutating command. */
  const reloadAfterChange = async (who: Caller): Promise<void> => {
    if (catalogState) return void (await reads.changed())
    if (!who.identity && tomlPath && existsSync(tomlPath)) {
      try {
        const reloaded = tomlRoot(tomlPath)
        await Promise.all([reloaded.preloadDefaults?.(), ...reloaded.names.map((n) => reloaded.preloadProfile?.(n))])
        root = reloaded
        now = build(undefined)
        inProcess?.invalidateAll()
      } catch (cause) {
        say(`could not reload ${tomlPath}: ${text(cause)}`)
      }
    }
  }
  /** One that changes the people or a profile too: stopped half-way, nobody would know what it did. */
  const finishesAlone = (argv: ReadonlyArray<string>) => FINISHES_ALONE.test(wordsOf(argv)[0] ?? "") || changes(argv)
  /**
   * After a command, however it was asked for: what it changed is what the next request finds. One
   * that failed is read after too, and is taken for a change only where it may have written: a
   * command that was refused takes nothing from anyone while the database can't be read.
   */
  const settled = async (who: Caller, argv: ReadonlyArray<string>, exit: number | null, stderr: string): Promise<void> => {
    if (changes(argv)) {
      if (exit === 0) await reloadAfterChange(who)
      // 1 and 2 are its own; anything else is a process that was stopped somewhere.
      else if (catalogState) await (stderr.includes(MAYBE_WRITTEN) || (exit !== 1 && exit !== 2) ? reads.changed() : reads.reread())
    }
    if (exit === 0 && CHANGES_SANDBOXES.test(wordsOf(argv)[0] ?? "")) invalidateSandboxCache(who.profile.name)
  }
  if (catalogState) void reads.refresh()

  // Each person's own AWS roles, as the team's settings say (control/person-roles.ts): when the
  // team or those settings change, and every so often, so that what was changed by hand is put back.
  let lastRolesCatalog: Catalog | undefined
  let makingRoles: Promise<void> | undefined
  let rolesAgain = false
  /** A run that failed is what `sbx team settings` and doctor say, not the last one that worked. */
  const failedRoles = (why: string) =>
    catalogState
      ? writeRolesStatus(catalogState, { at: new Date().toISOString(), ok: false, path: rolesEnv().path ?? "", roles: [], created: [], updated: [], removed: [], skipped: [], errors: [why] }).catch(() => {})
      : Promise.resolve()
  let lastRolesSaid = ""
  const makeRoles = (catalog: Catalog | undefined = lastRolesCatalog): Promise<void> => {
    lastRolesCatalog = catalog
    if (!catalog?.defaults || !catalogState) return Promise.resolve()
    // One at a time; a change while one runs is made right after it, with what was read last.
    if (makingRoles) {
      rolesAgain = true
      return makingRoles
    }
    const run = (async () => {
      await Promise.resolve()
      try {
        let config
        try {
          config = rolesConfigOf(catalog.defaults!.sections)
        } catch (cause) {
          const said = `AWS roles for each person are not made: ${text(cause)}`
          if (said !== lastRolesSaid) say(said)
          lastRolesSaid = said
          await failedRoles(text(cause))
          return
        }
        if (!config) return
        // The people as sign-in has them, by the names sandboxes' identity tokens carry.
        const people = catalog.people
        if (!people) return
        const names = activePeople(people).map(([name]) => account(name))
        // Those taken off, and the names of those merged into another: nobody's any more.
        const removed = [...Object.entries(people.people).filter(([, one]) => one.removed).map(([name]) => name), ...formerNames(people)].map((name) => account(name)).filter((name) => !names.includes(name))
        const done = await makeTeamRoles({ state: catalogState!, iam: options.iam ?? awsIamClient(), config, team: { people: names, removed }, holder: `${hostname()}:${process.pid}` })
        if ("busy" in done) return
        const report = done
        const said = `AWS roles under ${report.path}: ${report.roles.length}${report.created.length ? `, made ${report.created.join(", ")}` : ""}${report.updated.length ? `, put right ${report.updated.join(", ")}` : ""}${report.removed.length ? `, removed ${report.removed.join(", ")}` : ""}${report.errors.length ? `; refused: ${report.errors.join("; ")}` : ""}${report.skipped.length ? `; left out: ${report.skipped.join("; ")}` : ""}`
        if (said !== lastRolesSaid || report.created.length || report.updated.length || report.removed.length) say(said)
        lastRolesSaid = said
      } catch (cause) {
        say(`AWS roles for each person were not made: ${text(cause)}`)
        await failedRoles(text(cause))
      }
    })()
    makingRoles = run.finally(() => {
      makingRoles = undefined
      if (rolesAgain) {
        rolesAgain = false
        void makeRoles()
      }
    })
    return makingRoles
  }
  const rolesEvery = options.rolesEveryMs ?? 600_000
  // Every so often from a read made just then: a stale read never counts as seeing someone missing.
  const rolesTimer =
    rolesEvery > 0 && catalogState
      ? setInterval(() => {
          void reads.reread().then(() => (reads.failing() || unreadable ? failedRoles("the team was not read") : makeRoles()))
        }, rolesEvery)
      : undefined

  // Telemetry & session search stores + HMAC signing key: pooled warmly in-process.
  const explicitDb = Boolean(options.telemetryDb?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL?.trim() || process.env.SBX_TELEMETRY_DATABASE_URL_FILE?.trim() || process.env.SBX_TELEMETRY_DATABASE_SECRET?.trim())
  const explicitSessionsDb = Boolean(options.sessionsDb?.trim() || process.env.SBX_SESSIONS_DATABASE_URL?.trim() || process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim() || process.env.SBX_SESSIONS_DATABASE_SECRET?.trim())
  const sandboxSecret = options.boardSecret ?? options.telemetrySecret
  const telemetryStores = new Map<string, TelemetryStore>()
  const sessionSearchStores = new Map<string, SessionSearchStore>()
  let inProcess: ReturnType<typeof createInProcessRunner> | null = null
  let signingKey: string | undefined
  const getSigningKey = () => (signingKey ??= resolveSigningKey(sandboxSecret ? { secret: sandboxSecret } : {}))
  // The key sandbox identity tokens are signed with (control/sandbox-identity.ts), made when first asked for.
  const oidcKeys = new Map<IdentityAlg, ReturnType<typeof resolveOidcKey>>()
  const getOidcKey = (alg: IdentityAlg = "EdDSA") => {
    let key = oidcKeys.get(alg)
    if (!key) oidcKeys.set(alg, (key = resolveOidcKey({ alg })))
    return key
  }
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
      () => {
        say(`session search store (${store.dialect}): ${store.description}`)
        if ([...sessionSearchStores.values()].includes(store)) store.keepIndexed?.(say)
      },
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
    for (const socket of carry.sockets) socket.close(1008, "not open to you any more")
  }

  /** Someone let in before, as the record and the profile have them now; undefined when they are not any more. */
  const still = (name: string, identity: Identity): Identity | undefined => {
    const profile = now.profiles.get(name)
    if (!profile) return undefined
    // A delegator's caller is let in by the delegator, for as long as the profile trusts it.
    if (identity.delegatedBy) return profile.delegators?.[identity.delegatedBy] ? identity : undefined
    if (!profile.auth?.admit) return identity
    try {
      return profile.auth.admit({ subject: identity.subject, person: identity.person, ...(identity.email ? { email: identity.email } : {}) })
    } catch {
      return undefined
    }
  }
  /** The same as an answer, for a connection that is being made: whose it is may have been taken off meanwhile. */
  const stillTheirs = (of: Carry["of"]): boolean => !of.identity || still(of.profile, of.identity) !== undefined
  /** End the connections of whoever may no longer have them: taken off, or not one the profile is open to. */
  const cutClosed = async (): Promise<void> => {
    for (const [id, carry] of [...carries]) if (!stillTheirs(carry.of)) dropCarry(id)
    await gate.recheck()
  }

  // Dashboard UI + optional DynamoDB tracking table + 15-minute SQLite history store.
  const dashboardEnabled = Boolean(options.dashboard || /^(1|true|yes)$/i.test(process.env.SBX_DASHBOARD?.trim() ?? ""))
  const dashboardTeam = (options.dashboardTeam ?? process.env.SBX_DASHBOARD_TEAM ?? "").trim() || undefined
  const sessions = browserSessions()
  const login = deviceLogin(SESSION_COOKIE)
  const deviceOrigin = process.env.SBX_DASHBOARD_ORIGIN?.trim()
  const browser = new WeakMap<Request, BrowserLogin>()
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
      resolvePublicChannels: (profileName) => {
        const profile = now.profiles.get(profileName)
        return profile ? (boardSettingsOf(profile.plugins)?.channels ?? []) : []
      },
      onMessagesPosted: (profileName, event) => {
        void wakeForInbox(profileName, event)
      },
    }))

  const settingsTtlMs = options.settingsCacheTtlMs ?? DEFAULT_SETTINGS_CACHE_TTL_MS
  const settingsStaleMs = settingsTtlMs > 0 ? Math.max(settingsTtlMs * 10, 300_000) : 0
  const personSettingsCache = new Map<string, { readonly at: number; readonly value: Sections }>()
  const personSettingsInflight = new Map<string, Promise<Sections>>()
  const invalidatePersonSettings = (stateDesc: string | undefined, profileName: string, person: string) => {
    const suffix = `\0${profileName}\0${person}`
    for (const k of personSettingsCache.keys()) {
      if (k.endsWith(suffix) && (!stateDesc || k.startsWith(`${stateDesc}\0`))) personSettingsCache.delete(k)
    }
    for (const k of personSettingsInflight.keys()) {
      if (k.endsWith(suffix) && (!stateDesc || k.startsWith(`${stateDesc}\0`))) personSettingsInflight.delete(k)
    }
  }
  const invalidateAfterSubprocess = (profileName: string, person: string | undefined, argv: ReadonlyArray<string>) => {
    if (person) invalidatePersonSettings(undefined, profileName, person)
  }
  const unsubPerson = onPersonSettingsWritten((state, profileName, person) => invalidatePersonSettings(state.description, profileName, person))

  interface CallerOpts {
    readonly needPersonSettings?: boolean
    readonly freshSettings?: boolean
  }

  /** What someone whom a profile is not open to is told: who it is open to only when they may change that. */
  const notOpenTo = (name: string, cause: NotOpen): string =>
    `you may not use profile ${name}${cause.admin ? `: it is open to ${cause.open.join(", ")} only (as an admin you may change that: \`sbx profile set ${name} access.people '["NAME"]'\`, or \`unset\` for everyone)` : ": ask an admin of the control plane"}`

  /** Someone the team's domain lets in, signing in for the first time, joins it; then it is asked again. */
  const joining = async <A>(attempt: () => Promise<A>): Promise<A> => {
    try {
      return await attempt()
    } catch (cause) {
      if (!(cause instanceof MayJoin) || !catalogState) throw cause
      try {
        const name = await joinByDomain(catalogState, cause.email, programsIn(now.root.toml).map((one) => one.name))
        if (name) say(`${cause.email} joined the team as ${name}, by their domain`)
      } catch (why) {
        throw new Refused(403, text(why))
      }
      await reads.changed()
      return attempt()
    }
  }

  /**
   * Who a request is from, for the profile it names. One that names none (who am I, what do you
   * serve) is asked of the default profile first and then of the others: a profile can let in
   * someone the default one does not know, such as a program that only it is for.
   */
  const caller = async (request: Request, named: unknown, opts: CallerOpts = {}): Promise<Caller> => joining(() => callerNow(request, named, opts))
  const callerNow = async (request: Request, named: unknown, opts: CallerOpts): Promise<Caller> => {
    if (typeof named === "string" && named) return callerOf(request, named, opts)
    const { defaultProfile, home, profiles } = now
    try {
      return await callerAt(request, home, opts)
    } catch (first) {
      const barred = first instanceof Barred
      if (!(first instanceof Refused) || (first.status !== 401 && !barred) || (!request.headers.get("authorization") && !browser.has(request))) throw first
      for (const name of profiles.keys()) {
        if (name === defaultProfile) continue
        try {
          return await callerOf(request, name, opts)
        } catch {
          // Not this one's either: the next.
        }
      }
      // Someone of the team whom no profile here is open to is still someone: they see the team.
      if (barred) return callerAt(request, now.plane, opts)
      throw first
    }
  }

  const verifyLogin = (profile: ProfileConfig, session: BrowserLogin) => {
    const auth = profile.auth
    if (!auth) throw new Refused(403, "This profile has no sign-in.")
    const more = { accessToken: session.accessToken }
    if (!session.clientId) return auth.verify(session.token, more)
    if (auth.verifyBrowser) return auth.verifyBrowser(session.clientId, session.token, more)
    if (profile.gateway?.clientId === session.clientId && profile.gateway.auth) return profile.gateway.auth.verify(session.token, more)
    throw new Refused(403, "This profile does not accept browser sign-in.")
  }

  /**
   * The setup code given with a sign-in: whoever signed in is the first person, an admin. Only while
   * the database has no people at all, and once (control/people.ts, claimWith).
   */
  const claim = async (login: { readonly token: string; readonly accessToken?: string }, code: string, name: string | undefined): Promise<{ person: string; email: string; admin: true }> => {
    await reads.reread()
    const taken = () => new Refused(409, "this control plane has its people already: an admin of theirs adds you (`sbx team add EMAIL`)")
    if (!setup || !catalogState || unreadable) throw taken()
    if (!now.plane.auth?.signsIn) throw new Refused(403, "nobody signs in to this control plane")
    let who: { readonly email: string; readonly subject: string }
    try {
      who = await now.plane.auth.signsIn(login.token, login.accessToken ? { accessToken: login.accessToken } : {})
    } catch (cause) {
      throw new Refused(401, text(cause))
    }
    // Someone else's was taken while the issuer was asked about this one.
    if (!setup) throw taken()
    const is = setup.try(code, who.subject)
    if (is === "wait") throw new Refused(429, "too many setup codes tried: wait a minute")
    if (is === "no") {
      say(`a wrong setup code was given by ${who.email}`)
      throw new Refused(403, "that is not the setup code: it is in the control plane's log, and is a new one each time it starts")
    }
    try {
      const { person } = await claimWith(catalogState, who.email, name, programsIn(now.root.toml).map((one) => one.name))
      setup = undefined
      await reads.changed()
      say(`${who.email} is the first admin, as ${person}`)
      return { person, email: who.email, admin: true }
    } catch (cause) {
      await reads.reread()
      if (!setup) throw new Refused(409, "someone else was just made the first admin")
      throw new Refused(400, text(cause))
    }
  }

  /**
   * Who asks for a command. One about the profile it names (`profile settings NAME`, `set`, ...) is
   * asked of the control plane when that profile is not open to them: an admin manages it all the
   * same, and anyone else is told that there is none of that name.
   */
  const askingFor = async (argv: ReadonlyArray<string>, profile: unknown, ask: (profile: unknown) => Promise<Caller>): Promise<Caller> => {
    try {
      return await ask(profile)
    } catch (cause) {
      const [command, action, ...rest] = argv
      const about = command === "profile" && /^(settings|set|unset|history|rename|rm)$/.test(action ?? "") && rest.find((word) => !word.startsWith("-")) === profile
      if (!(cause instanceof Barred && about)) throw cause
      const who = await ask(undefined)
      if (!who.identity?.admin) throw new Refused(404, `there is no profile called ${String(profile)} here (\`sbx profile ls\`)`)
      return who
    }
  }

  /** Whether a profile lets in whoever sent the request (the profile's own word, not the default's). */
  const audiencesOf = (request: Request, profile: ProfileConfig): string[] => {
    const out = [originOf(request)]
    if (profile.control?.url) out.push(profile.control.url)
    return out
  }

  const parseContext = (raw: unknown, label: string): Readonly<Record<string, string>> | undefined => {
    try {
      return sanitizeRequestContext(raw, label)
    } catch (cause) {
      throw new Refused(400, text(cause))
    }
  }

  const admits = async (request: Request, name: string): Promise<boolean> => {
    const profile = now.profiles.get(name)
    if (!profile) return false
    const hasDelegators = Boolean(profile.delegators && Object.keys(profile.delegators).length)
    const session = browser.get(request)
    if (session) return profile.auth ? verifyLogin(profile, session).then(() => true, () => false) : false
    if (!profile.auth && !hasDelegators) return true
    const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
    if (!token) return false
    try {
      if (verifyDelegatedToken(token, profile.delegators, { profile: profile.name, audiences: audiencesOf(request, profile), ...(profile.auth?.nameOf ? { nameOf: profile.auth.nameOf } : {}) })) return true
    } catch {
      return false
    }
    if (!profile.auth) return false
    const accessToken = request.headers.get("x-sbx-access-token")?.trim()
    return profile.auth.verify(token, accessToken ? { accessToken } : {}).then(
      () => true,
      (cause) => {
        // Not theirs: left out. Not known (the issuer did not answer): the request fails, so that
        // a machine keeps the profiles it had rather than losing one it may use.
        if (REFUSED.test(text(cause)) || cause instanceof MayJoin || cause instanceof Unclaimed) return false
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
    const session = browser.get(request)
    const sent = session ? null : request.headers.get("x-sbx-person")
    if (sent) {
      try {
        person = checkedPerson(JSON.parse(Buffer.from(sent, "base64").toString("utf8")))
      } catch {
        throw new Refused(400, "x-sbx-person is not what a person's machine sends (base64 of a JSON object)")
      }
    }
    const hasDelegators = Boolean(profile.delegators && Object.keys(profile.delegators).length)
    if (!profile.auth && !hasDelegators && session) throw new Refused(403, "This profile has no sign-in.")
    if (!profile.auth && !hasDelegators) return { profile, identity: null, person }
    const header = request.headers.get("authorization") ?? ""
    const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1]
    if (!session && !token) throw new Refused(401, "not signed in: `sbx login` (a program sends the sign-in as Authorization: Bearer)")
    try {
      if (!session && token) {
        const delegated = verifyDelegatedToken(token, profile.delegators, { profile: profile.name, audiences: audiencesOf(request, profile), ...(profile.auth?.nameOf ? { nameOf: profile.auth.nameOf } : {}) })
        if (delegated) {
          // A delegation a sandbox identity can't carry is refused: never served as a person.
          const why = delegationRefusal(delegated.identity)
          if (why) throw new Refused(403, why)
          if (bare(profile)) {
            return {
              profile,
              identity: delegated.identity,
              person,
              ...(delegated.requestContext ? { requestContext: delegated.requestContext } : {}),
            }
          }
          const fresh = opts.freshSettings === true
          const settings = opts.needPersonSettings === false ? undefined : await settingsOf(profile, delegated.identity.person, fresh)
          return {
            profile,
            identity: delegated.identity,
            person,
            ...(settings !== undefined ? { settings } : {}),
            ...(delegated.requestContext ? { requestContext: delegated.requestContext } : {}),
          }
        }
      }
      if (!profile.auth) {
        if (session) throw new Refused(403, "This profile does not use browser sign-in.")
        throw new Refused(401, "not signed in: delegated bearer token required")
      }
      const accessToken = request.headers.get("x-sbx-access-token")?.trim()
      const identity = session ? await verifyLogin(profile, session) : await profile.auth.verify(token!, accessToken ? { accessToken } : {})
      if (bare(profile)) return { profile, identity, person }
      const fresh = opts.freshSettings === true
      const settings = opts.needPersonSettings === false ? undefined : await settingsOf(profile, identity.person, fresh)
      return {
        profile,
        identity,
        person,
        ...(settings !== undefined ? { settings } : {}),
      }
    } catch (cause) {
      if (cause instanceof Refused) throw cause
      if (cause instanceof DelegationRefused) throw new Refused(403, cause.message)
      if (cause instanceof MayJoin) throw cause
      if (cause instanceof Unclaimed) throw new Refused(403, cause.message)
      if (cause instanceof NotOpen) throw new Barred(notOpenTo(profile.name, cause))
      throw new Refused(401, text(cause))
    }
  }

  /** A person's own settings for a profile, from where it keeps its sandboxes; none without such a place. */
  const refreshPersonSettings = (state: NonNullable<ProfileConfig["state"]>, key: string, profileName: string, person: string): Promise<Sections> => {
    const active = personSettingsInflight.get(key)
    if (active) return active
    const work = readPersonSettings(state, profileName, person)
      .then((value) => {
        if (settingsTtlMs > 0) personSettingsCache.set(key, { at: Date.now(), value })
        return value
      })
      .finally(() => {
        if (personSettingsInflight.get(key) === work) personSettingsInflight.delete(key)
      })
    personSettingsInflight.set(key, work)
    return work
  }
  const settingsOf = async (profile: ProfileConfig, person: string, fresh = false): Promise<Sections> => {
    if (!profile.state) return {}
    const key = `${profile.state.description}\0${profile.name}\0${person}`
    if (!fresh && settingsTtlMs > 0) {
      const hit = personSettingsCache.get(key)
      if (hit) {
        const age = Date.now() - hit.at
        if (age < settingsTtlMs) return hit.value
        if (age < settingsStaleMs) {
          void refreshPersonSettings(profile.state, key, profile.name, person).catch(() => {})
          return hit.value
        }
      }
    }
    try {
      return await refreshPersonSettings(profile.state, key, profile.name, person)
    } catch (cause) {
      throw new Refused(503, `could not read ${person}'s settings for ${profile.name} from ${profile.state.description}: ${text(cause)}`)
    }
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
      [WEBHOOKS_DB]: webhooksDb,
      [WEBHOOKS_URL]: webhookBase(),
      [SUBJECT]: who.identity?.subject,
      [STORED_ENV]: now.snapshot,
      // Who a sandbox is, for a command a sandbox runs: only ever this process's to say.
      SBX_SANDBOX_CALLER: undefined,
      // What a caller gave, without what only this process says (a delegator's caller's
      // delegation, core/delegation.ts), and with that.
      SBX_REQUEST_CONTEXT: ((stamped) => (stamped ? JSON.stringify(stamped) : undefined))(stampContext(who.requestContext, who.identity)),
      ...(options.telemetryDb ? { SBX_TELEMETRY_DATABASE_URL: options.telemetryDb } : {}),
      ...(options.sessionsDb ? { SBX_SESSIONS_DATABASE_URL: options.sessionsDb } : {}),
      ...(sandboxSecret ? { SBX_SANDBOX_SECRET: sandboxSecret } : {}),
      ...(hasBoard && options.boardDir ? { SBX_BOARD_DIR: options.boardDir } : {}),
      ...(isBoardCmd && listenPort !== undefined ? { SBX_BOARD_INTERNAL_URL: `http://127.0.0.1:${listenPort}/v1/board/${who.profile.name}` } : {}),
      ...(isBoardCmd
        ? {
            SBX_BOARD_INTERNAL_TOKEN: signBoardUserToken(
              {
                profile: who.profile.name,
                person: who.identity?.person ?? more.SBX_USER ?? me(),
                admin: who.identity ? who.identity.admin : more.SBX_PERSON_ADMIN === "1" ? true : more.SBX_SERVED ? false : true,
                ttlSeconds: 300,
              },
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
          }
        : {
            SBX_SERVED: undefined,
            SBX_PERSON: undefined,
            SBX_PERSON_ADMIN: undefined,
            SBX_EMAIL: undefined,
            SBX_PERSON_SETTINGS: undefined,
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
    if (options.find((word) => !word.startsWith("-")) === "webhook" && who.identity?.delegatedBy) throw new Refused(403, "a webhook is a person's: one is not made or read on someone's behalf")
    if (options.some((word) => PROFILE_FLAG.test(word))) throw new Refused(400, 'the profile is the request\'s "profile", not an option among argv')
    const words = wordsOf(options)
    const command = words[0] ?? ""
    const found = row(words)
    // Before a profile is made, only that, and the team.
    if (bare(who.profile)) {
      if (found && BARE.has(found.name)) return
      throw new Refused(400, now.profiles.size ? `no profile is open to you here, so \`sbx ${found?.name ?? command}\` has none to run in: an admin of the control plane says who uses which` : `this control plane has no profile yet, so \`sbx ${found?.name ?? command}\` has none to run in: make one first, \`sbx profile add NAME --control\` (POST /v1/profiles)`)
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
      const family = added
        .filter((one) => !one.command.internal && (!who.identity || one.command.remote) && one.command.name.split(" ")[0] === command)
        .map((one) => `\`sbx ${one.command.name}\``)
      if (family.length) {
        throw new Refused(400, `\`sbx ${command}\` is ${family.join(", ")}: say which`)
      }
      if (command === "external") {
        throw new Refused(400, `profile ${who.profile.name} has no external command "${words.slice(1).join(" ")}": \`sbx external\` lists those of its external plugins`)
      }
      if (command === "reserve") {
        const hasNitro = directProvidersOf(who.profile).some((p) => p.name === "nitro")
        if (hasNitro) {
          throw new Refused(400, `\`sbx reserve\` is off in profile ${who.profile.name} ([nitro] reserve = 0): an admin can turn it on with \`sbx profile set ${who.profile.name} nitro.reserve N\``)
        }
        throw new Refused(400, `\`sbx reserve\` is the nitro provider's, which profile ${who.profile.name} does not have`)
      }
      const optIn: Readonly<Record<string, { readonly setting: string; readonly on: string; readonly of: string }>> = {
        image: { setting: "image.enabled", on: "true", of: "the image plugin" },
        sessions: { setting: "sessions.enabled", on: "true", of: "the sessions plugin" },
        board: { setting: "board.enabled", on: "true", of: "the board plugin" },
        telemetry: { setting: "telemetry.enabled", on: "true", of: "the telemetry plugin" },
      }
      const off = optIn[command]
      if (off) {
        throw new Refused(400, `\`sbx ${command}\` comes with ${off.of}, which is off in profile ${who.profile.name}: an admin can turn it on with \`sbx profile set ${who.profile.name} ${off.setting} ${off.on}\``)
      }
      const external = added.filter((one) => !one.command.internal && isExternalCommand(one.command.name) && one.command.name.split(" ")[1] === command).map((one) => `\`sbx ${one.command.name}\``)
      if (external.length) throw new Refused(400, `\`sbx ${command}\` is an external plugin's: ${external.join(", ")}. An external plugin's commands are run under \`sbx external\``)
      throw new Refused(400, `sbx has no command "${command}" in profile ${who.profile.name}: GET /v1/commands lists them`)
    }
    if (who.identity && !theirs.remote) throw new Refused(400, `\`sbx ${theirs.name}\` is about the machine it is typed on, so this control plane does not run it: run it there`)
  }

  /** Who connects is this process's to say: what the sandbox hears of it, a client can't make up. Of what it sent, only where from is kept. */
  const connectingAs = (who: Caller, sent: unknown): string => {
    let from = ""
    try {
      from = String((JSON.parse(String(sent ?? "{}")) as { from?: unknown }).from ?? "").slice(0, 100)
    } catch {
      from = ""
    }
    return JSON.stringify({ user: account(who.identity?.person ?? me()), ...(from ? { from } : {}) })
  }
  /** What a client's command reads on stdin: as it was sent, but for who connects (`_instance`, "connect"), which is said here as for /v1/connect. */
  const stdinFrom = (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined): string | undefined => {
    if (stdin === undefined || wordsOf(argv)[0] !== "_instance") return stdin
    let request: { action?: unknown; metadata?: unknown } | null
    try {
      request = JSON.parse(stdin) as typeof request
    } catch {
      return stdin
    }
    return request?.action === "connect" ? JSON.stringify({ ...request, metadata: connectingAs(who, request.metadata) }) : stdin
  }

  /**
   * One command, answered as it runs: a line of JSON for each piece it prints, and one for how it
   * ended. `more`: what the command is told besides who asked (a sandbox's own call, as itself).
   */
  const run = (who: Caller, argv: ReadonlyArray<string>, sent: string | undefined, signal: AbortSignal, more: Record<string, string> = {}): Response => {
    takes(who, argv)
    const stdin = stdinFrom(who, argv, sent)
    const alone = finishesAlone(argv)
    const encoder = new TextEncoder()
    // The end of what it says on stderr: whether it may have written is said there.
    let erred = ""
    const hear = (chunk: string) => void (erred = (erred + chunk).slice(-8_000))
    let closed = false
    if (inProcess?.canHandle(who, argv)) {
      const ac = new AbortController()
      const forwardAbort = () => {
        if (!alone) ac.abort()
      }
      const body = waitingOutput({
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
              stderr: (chunk) => (hear(chunk), send({ err: chunk })),
              onEvent: (event) => send({ event }),
              onCreated: (sandbox, firstBoot) => send({ created: sandbox, firstBoot }),
              onResult: (res) => send({ sandbox: res.sandbox, firstBoot: res.firstBoot, ...(res.urls ? { urls: res.urls } : {}) }),
              signal: ac.signal,
              ...(Object.keys(more).length ? { env: more } : {}),
            })
            .then(async (exit) => {
              await settled(who, argv, exit, erred)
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
      }, { signal })
      return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "x-accel-buffering": "no" } })
    }
    const child = start(who, argv, stdin, more)
    const invalidateAfter = mutatesSettings(argv)
    const body = waitingOutput({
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
          for await (const chunk of stream as unknown as AsyncIterable<Uint8Array>) {
            const said = decoder.decode(chunk, { stream: true })
            if (key === "err") hear(said)
            send({ [key]: said })
          }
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
            await settled(who, argv, exit, erred)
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
    }, { signal })
    return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "x-accel-buffering": "no" } })
  }

  type CompleteOpts = ((line: string) => void) | { readonly progress?: (line: string) => void; readonly signal?: AbortSignal }

  /** One command to its end: what it printed, and the document that was, when it printed one. */
  const finish = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, opts?: CompleteOpts) => {
    takes(who, argv)
    const effOpts = typeof opts === "function" ? opts : opts?.signal && finishesAlone(argv) ? { ...(opts.progress ? { progress: opts.progress } : {}) } : opts
    const done = await complete(who, argv, stdinFrom(who, argv, stdin), {}, effOpts)
    await settled(who, argv, done.exit, done.stderr)
    return done
  }

  /** The same without asking whether a client may send it: for what this process starts itself. */
  const complete = async (who: Caller, argv: ReadonlyArray<string>, stdin: string | undefined, more: Record<string, string> = {}, opts?: CompleteOpts) => {
    const progress = typeof opts === "function" ? opts : opts?.progress
    const signal = typeof opts === "function" ? undefined : opts?.signal
    if (inProcess?.canHandle(who, argv)) {
      const done = await inProcess.complete(who, argv, stdin, more, { ...(progress ? { progress } : {}), ...(signal ? { signal } : {}) })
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
      const stderrText = async () => {
        const chunks = linesTo(progress)
        const decoder = new TextDecoder()
        for await (const chunk of child.stderr as unknown as AsyncIterable<Uint8Array>) chunks.push(decoder.decode(chunk, { stream: true }))
        chunks.push(decoder.decode())
        return chunks.join("")
      }
      const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout as ReadableStream<Uint8Array>).text(), stderrText(), child.exited])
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

  /** Who asked for a way in may have been taken off while it was made: then it is not given. */
  const theirsStill = (who: Caller): void => {
    if (!stillTheirs({ profile: who.profile.name, identity: who.identity })) throw new Refused(403, `you may not use profile ${who.profile.name}, or this control plane, any more: ask an admin of it`)
  }
  const keepCarry = (id: string, who: Caller, carry: Carry) => {
    carries.set(id, carry)
    try {
      theirsStill(who)
    } catch (cause) {
      dropCarry(id)
      throw cause
    }
    carry.idle = setTimeout(() => dropCarry(id), CARRY_IDLE_MS)
    return { carry: `/v1/carry/${id}`, token: carry.token }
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
    const metadata = connectingAs(who, body.metadata)
    if (inProcess) {
      const foundSandbox = await inProcess.findInstance(who, instance, requestedProvider).catch((cause) => {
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
          bridged: true,
          of: { profile: who.profile.name, identity: who.identity },
          sockets: new Set(),
          connections: 0,
        }
        return keepCarry(id, who, carry)
      }
      const sandboxProvider = typeof foundSandbox.plugins.core?.provider === "string" ? foundSandbox.plugins.core.provider : requestedProvider
      const tok = await inProcess.connectToken(who, instance, port, metadata, sandboxProvider).catch((cause) => {
        if ((cause as { status?: unknown } | null | undefined)?.status === 403) throw new Refused(403, text(cause))
        if (cause instanceof SbxError) throw new Refused(404, text(cause))
        return null
      })
      if (tok) theirsStill(who)
      if (tok) return { url: tok.url, token: tok.token, ...(tok.header ? { header: tok.header } : {}) }
    }
    const { made, child } = await wayIn(who, { provFlag, instance, port, metadata })
    if (!child) {
      theirsStill(who)
      return { url: made.url, token: made.token, ...(made.header ? { header: made.header } : {}) }
    }
    const id = randomBytes(18).toString("base64url")
    const carry: Carry = { token: randomBytes(32).toString("base64url"), target: made.url, targetToken: made.token, header: made.header ?? "Authorization", child, of: { profile: who.profile.name, identity: who.identity }, sockets: new Set(), connections: 0 }
    void child.exited.then(() => dropCarry(id))
    return keepCarry(id, who, carry)
  }

  /** The way in itself, and the process that holds it (`child`, only for one that lives with it). */
  const wayIn = async (who: Caller, body: { provider?: unknown; provFlag?: string[]; instance: string; port: number; from?: string; metadata?: string }): Promise<{ readonly made: { readonly url: string; readonly token: string; readonly header?: string }; readonly child?: ReturnType<typeof start> }> => {
    const metadata = body.metadata ?? JSON.stringify({ user: account(who.identity?.person ?? me()), ...(body.from ? { from: body.from } : {}) })
    const provFlag = body.provFlag ?? providerOf(who, body.provider)
    // Made here where it can be; a process of its own is for one that lives with it, and for anything unexpected.
    const here = await inProcess?.wayIn(who, provFlag, { instance: body.instance, port: body.port, metadata })
    if (here && "refused" in here) throw new Refused(502, here.refused)
    if (here) return { made: here }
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
      throw new Refused(502, lastSaid(said) || "no way in to that sandbox")
    }
    return { made, ...(made.held ? { child } : {}) }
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
  const sandboxCache = new Map<string, { readonly at: number; readonly gen: number; readonly records: ReadonlyArray<BoardSandboxRecord> }>()
  const sandboxInflight = new Map<string, { readonly gen: number; readonly promise: Promise<ReadonlyArray<BoardSandboxRecord>> }>()
  const sandboxGen = new Map<string, number>()
  const bumpSandboxGen = (profileName: string): number => {
    const next = (sandboxGen.get(profileName) ?? 0) + 1
    sandboxGen.set(profileName, next)
    return next
  }
  const invalidateSandboxCache = (profileName: string) => {
    bumpSandboxGen(profileName)
    sandboxCache.delete(profileName)
  }
  const sandboxesOf = async (profile: ProfileConfig, maxAgeMs = 1_000): Promise<ReadonlyArray<BoardSandboxRecord>> => {
    const cached = sandboxCache.get(profile.name)
    if (maxAgeMs > 0 && cached && Date.now() - cached.at <= maxAgeMs) return cached.records
    const curGen = sandboxGen.get(profile.name) ?? 0
    const inflight = sandboxInflight.get(profile.name)
    if (maxAgeMs > 0 && inflight && inflight.gen === curGen) return inflight.promise
    const gen = bumpSandboxGen(profile.name)
    const startedAt = Date.now()
    const p = ask<{ sandboxes: BoardSandboxRecord[] }>({ profile, identity: null, person: {} }, ["_records"])
      .then((res) => {
        const records = Array.isArray(res?.sandboxes) ? res.sandboxes : []
        if ((sandboxGen.get(profile.name) ?? 0) === gen) {
          sandboxCache.set(profile.name, { at: startedAt, gen, records })
        }
        return records
      })
      .finally(() => {
        if (sandboxInflight.get(profile.name)?.promise === p) sandboxInflight.delete(profile.name)
      })
    sandboxInflight.set(profile.name, { gen, promise: p })
    return p
  }

  /** A person, for a command run as them (gateway and inbox wakes). */
  const callerFor = async (profile: ProfileConfig, identity: Identity): Promise<Caller> => {
    const why = (now.profiles.get(profile.name)?.auth ?? profile.auth)?.barred?.(identity.person)
    if (why) throw new Refused(403, `nothing is done in ${profile.name} for ${identity.person}: ${why}`)
    return { profile, identity, person: {}, settings: await settingsOf(profile, identity.person) }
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
            const why = maker ? profile.auth?.barred?.(maker) : undefined
            if (why) {
              note(`wake ${profile.name} ${maker}`, `board wakes in ${profile.name}: ${maker}'s sandboxes are not woken: ${why}`)
              return
            }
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
  // Webhooks (control/webhooks.ts): kept from when the first is made.
  const webhooksDb = options.webhooksDb ?? join(STATE_DIR, "webhooks.sqlite")
  let keptWebhooks: Webhooks | undefined
  const webhooks = () => (keptWebhooks ??= existsSync(webhooksDb) ? openWebhooks(webhooksDb, getSigningKey) : undefined)
  /** Where a webhook's service reaches this control plane. */
  const webhookBase = () =>
    (process.env.SBX_CONTROL_PUBLIC_URL?.trim() || process.env.SBX_SANDBOX_CONTROL_URL?.trim() || now.home.settings.sandboxControlUrl?.trim() || `http://${options.host}:${listenPort ?? options.port}`).replace(/\/+$/, "")
  /** Every schedule here, once, by the people and profiles as they are now; none while those can't be known. */
  const wakesDue = async (): Promise<void> => {
    if (catalogState) await reads.refresh()
    const need = await fresh()
    if (stopped || unreadable || stale(need)) return
    for (const profile of now.scheduled) void wakeDue(profile)
    void upkeep.due()
  }
  /** Of every profile here, also one whose schedules a cron provider of its own acts on: that only wakes. */
  const keptUp = () => [...now.profiles.values()].filter((profile) => profile.state && profile.plugins.some((plugin) => plugin.upkeep))
  /** What plugins do for the profiles here on a schedule, as whoever made each profile. */
  const upkeep = createUpkeep({
    profiles: () => (stopped ? [] : keptUp()),
    run: async (profile, argv) => {
      const maker = catalogState ? (await readStoredProfile(catalogState, profile.name))?.by : undefined
      const who: Caller = maker
        ? { profile, identity: { subject: `sbx-upkeep:${maker}`, person: maker, admin: false }, person: {}, settings: await settingsOf(profile, maker) }
        : { profile, identity: null, person: {} }
      return complete(who, argv, undefined)
    },
    say,
    stopping: () => stopped,
  })
  const wakeDue = (profile: ProfileConfig): Promise<void> => {
    if (wakingNow.has(profile.name)) return Promise.resolve()
    const task = (async () => {
      if (stopped) return
      const own: Caller = { profile, identity: null, person: {} }
      try {
        const { sandboxes } = await ask<{ sandboxes: Array<{ owner?: string; plugins?: { core?: { wake?: unknown } } }> }>(own, ["_records"])
        if (stopped) return
        // And whose the profile's own runs are ([schedule]), each minute whether due or not: that
        // run also removes the runs that are over.
        const plan = profile.settings.schedule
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
            const why = now.profiles.get(profile.name)?.auth?.barred?.(maker)
            if (why) {
              note(`wake ${profile.name} ${maker}`, `scheduled wakes in ${profile.name}: ${maker}'s sandboxes are not woken: ${why}`)
              continue
            }
            who = { profile, identity: { subject: `sbx-wake:${maker}`, person: maker, admin: false }, person: {}, settings }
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
  // A connection that is open asks nothing more: what changed about whose it is has to be looked for.
  const watching = catalogState ? setInterval(() => void ((carries.size || gate.connections()) && !stopped && reads.refresh()), Math.max(freshMs, 1_000)) : undefined
  watching?.unref?.()
  // Profiles made here later are acted on too, from the next minute on.
  const wakes = wakeEvery > 0 && (now.scheduled.length || keptUp().length || catalogState) ? setInterval(() => void wakesDue(), wakeEvery) : undefined

  const gate = gateway({
    profiles: async () => {
      return [...now.profiles.values()].filter((profile) => profile.gateway)
    },
    sandboxes: async (profile) => (await ask<{ sandboxes: Sandbox[] }>({ profile, identity: null, person: {} }, ["_records"])).sandboxes,
    runAs: async (profile, identity, argv) => complete(await callerFor(profile, identity), argv, undefined),
    wayIn: async (profile, identity, request) => {
      const who = await callerFor(profile, identity)
      if (inProcess) {
        const direct = await inProcess.openDirectTunnel(who, request.instance, request.port, request.provider).catch((cause) => {
          if ((cause as { status?: unknown } | null | undefined)?.status === 403) {
            throw new Refused(403, text(cause))
          }
          throw cause
        })
        if (direct) {
          const bridgeSecret = randomBytes(24).toString("base64url")
          const bridge = await bridgeDirectTunnelLoopback(direct.first, direct.openTunnel, { secret: bridgeSecret })
          return { url: bridge.url, token: bridgeSecret, header: BRIDGE_AUTH_HEADER, bridged: true, close: bridge.close }
        }
      }
      const { made, child } = await wayIn(who, { provider: request.provider, instance: request.instance, port: request.port, from: "gateway" })
      return { url: made.url, token: made.token, ...(made.header ? { header: made.header } : {}), ...(child ? { held: true, close: () => child.kill() } : {}) }
    },
    // A cookie says who signed in, up to twelve hours ago: who they are here is the record's to say, each time.
    admit: (name, who) => {
      const identity = still(name, { ...who, admin: false })
      if (!identity) throw new Refused(403, `${who.email ?? who.person} may not use profile ${name}, or this control plane, any more: ask an admin of it`)
      return identity
    },
    barred: (name, person) => now.profiles.get(name)?.auth?.barred?.(person),
    keyPath: join(STATE_DIR, "gateway.key"),
    dashboard: dashboardEnabled,
    // The control plane's own pages sign people in with the default profile's browser client (or any profile's).
    controlSignIn: () => (now.home.browserSignIn ? now.home : [...now.profiles.values()].find((profile) => profile.browserSignIn)),
    dashboardCookie: sessions.create,
    say,
  })

  type DashboardAccess =
    | { readonly kind: "token" | "local" | "internal"; readonly allProfiles: true; readonly signedIn: false; readonly person?: undefined; readonly email?: undefined }
    | { readonly kind: "user"; readonly admits: (name: string) => Promise<boolean>; readonly who: Caller; readonly allProfiles: boolean; readonly signedIn: boolean; readonly person: string; readonly email: string | null }
    | { readonly kind: "browser"; readonly admits: (name: string) => Promise<boolean>; readonly request: Request; readonly who: Caller; readonly session: BrowserLogin; readonly allProfiles: boolean; readonly signedIn: true; readonly person: string; readonly email: string | null }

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
        admits: (name: string) => admits(request, name),
        who,
        allProfiles: !who.identity || (await Promise.all([...now.profiles.keys()].map(name => admits(request, name)))).every(Boolean),
        signedIn: who.identity !== null,
        person: who.identity?.person ?? me(),
        email: who.identity?.email ?? null,
      }
    }
    const session = dashboardEnabled && sessions.read(request, isApi)
    if (session) {
      browser.set(request, session)
      const who = await caller(request, undefined)
      const identity = who.identity!
      const visible = await Promise.all([...now.profiles.keys()].map(name => admits(request, name)))
      return { kind: "browser", admits: (name: string) => admits(request, name), request, who, session, allProfiles: visible.every(Boolean), signedIn: true, person: identity.person, email: identity.email ?? null }
    }
    if (local && !now.home.auth) {
      return { kind: "local", allProfiles: true, signedIn: false }
    }
    throw new Refused(401, "not signed in: open /dashboard in a browser, or send Authorization: Bearer")
  }

  type SandboxPlugins = { readonly core?: { readonly delegation?: unknown } }
  const delegationOfRecord = (record: { readonly plugins?: SandboxPlugins } | undefined): unknown => record?.plugins?.core?.delegation
  /** The boot whose edge token is answered (core/engine.ts, EDGE_BOOT_NOTE): a boot id, null for
   * none now, undefined on a record from before it was kept. */
  const edgeBootOf = (record: { readonly plugins?: SandboxPlugins } | undefined): string | null | undefined => {
    const kept = (record?.plugins?.core as Record<string, unknown> | undefined)?.[EDGE_BOOT_NOTE]
    return typeof kept === "string" || kept === null ? kept : undefined
  }
  /** For a delegator's caller: a sandbox that exists but was not made for its delegation is refused
   * with 403, saying so. Anyone else, and a sandbox that doesn't exist, are left to the usual checks. */
  const refuseForDelegation = (identity: Identity | null, name: string, record: { readonly plugins?: SandboxPlugins } | undefined): void => {
    const mine = delegationOfIdentity(identity)
    if (!identity?.delegatedBy || !record) return
    if (!mine || !sameDelegation(mine, delegationOfRecord(record))) throw new Refused(403, notForDelegation(name, mine ?? { delegator: identity.delegatedBy, onBehalfOf: identity.subject }))
  }
  /** Each sandbox's delegation by name, for a delegator's caller (empty for anyone else). */
  const delegationsOf = async (who: Caller): Promise<Map<string, unknown>> => {
    if (!who.identity?.delegatedBy) return new Map()
    const records = (await sandboxesOf(who.profile, 0).catch(() => [])) as ReadonlyArray<{ readonly name: string; readonly plugins?: SandboxPlugins }>
    return new Map(records.map((one) => [one.name, delegationOfRecord(one)]))
  }

  /** Whether `identity` may see a sandbox of `profile` made by `owner`. A delegator's caller sees
   * only the sandboxes made for its delegation (`delegation`, the sandbox's `core.delegation`; none
   * given: none). */
  const ownerVisible = (profile: ProfileConfig, identity: Identity | null, owner: string | null | undefined, delegation?: unknown): boolean => {
    const mine = delegationOfIdentity(identity)
    if (identity?.delegatedBy) return mine !== undefined && sameDelegation(mine, delegation)
    if (!identity || identity.admin) return true
    if (profile.settings.visibility !== "owner") return true
    return sameOwner(owner ?? undefined, identity.person)
  }

  const dashboardSandboxVisible = (access: DashboardAccess, profileName: string, owner: string | null | undefined, delegation?: unknown): boolean => {
    if (access.kind !== "user" && access.kind !== "browser") return true
    const profile = now.profiles.get(profileName)
    // A delegator's caller: only its delegation's sandboxes, of a profile it may use.
    if (access.who.identity?.delegatedBy) return profile !== undefined && ownerVisible(profile, access.who.identity, owner, delegation)
    if (access.who.identity?.admin) return true
    if (!profile) return true
    return ownerVisible(profile, access.who.identity, owner)
  }

  const canSeeAllInDashboard = (access: DashboardAccess): boolean =>
    access.allProfiles &&
    ((access.kind !== "user" && access.kind !== "browser") ||
      Boolean(access.who.identity?.admin) ||
      ![...now.profiles.values()].some((p) => p.settings.visibility === "owner"))

  const trackingSandboxVisible = (access: DashboardAccess, item: MonitoredSandbox): boolean => {
    if (access.kind !== "user" && access.kind !== "browser") return true
    if (access.who.identity?.delegatedBy) return false
    if (access.who.identity?.admin) return true
    if (![...now.profiles.values()].some((p) => p.settings.visibility === "owner")) return true
    return Boolean(access.who.identity && sameOwner(item.owner ?? undefined, access.who.identity.person))
  }

  const loadDashboardData = async (access: DashboardAccess, filters: SandboxFilters = {}): Promise<LoadedSandboxData> => {
    const sourceValues = parseFilterValues(filters.source)
    const wantTracking = access.allProfiles && (sourceValues.length === 0 || sourceValues.includes("sbx-tracking"))
    const wantState = sourceValues.length === 0 || sourceValues.includes("sbx-state")

    const trackingPromise =
      wantTracking && trackingReader
        ? trackingReader
            .read(filters)
            .then((res) => ({
              ok: true as const,
              items: res.items
                .map(normalizeTrackingItem)
                .filter((item): item is MonitoredSandbox => item !== null && trackingSandboxVisible(access, item)),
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
            if (!access.allProfiles && name !== access.who.profile.name && !(await access.admits(name))) {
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
                  if (!dashboardSandboxVisible(access, sb.profile, sb.owner, sb.plugins?.core?.delegation)) continue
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
                if (!dashboardSandboxVisible(access, sb.profile, sb.owner, sb.plugins?.core?.delegation)) continue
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
              defaultTags: profile ? profile.settings.tags : now.home.settings.tags,
              defaultTeam: dashboardTeam,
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

  // ---------------------------------------------------------------- the API (control/api), and MCP

  /**
   * Who asked, for a profile: a REST request's sign-in, which the profile checks; or the person an
   * MCP token names, whom the profile lets in by their email (its people and team as they are now).
   */
  const askerOf = (ctx: OpContext, profile: string | undefined, opts: CallerOpts = {}): Promise<Caller> =>
    ctx.asked.identity === undefined ? caller(ctx.asked.request!, profile, opts) : callerByIdentity(ctx.asked.identity, profile, opts)
  const callerByIdentity = async (identity: Identity | null, name: string | undefined, opts: CallerOpts = {}): Promise<Caller> => {
    try {
      return await callerNamed(identity, name ? now.profiles.get(name) : now.home, name, opts)
    } catch (cause) {
      // One that asks about no profile in particular, whom the default one is not open to.
      if (cause instanceof Barred && !name) return callerNamed(identity, now.plane, undefined, opts)
      throw cause
    }
  }
  const callerNamed = async (identity: Identity | null, profile: ProfileConfig | undefined, name: string | undefined, opts: CallerOpts): Promise<Caller> => {
    if (!profile) throw new Refused(404, `this control plane has no profile called ${name}: ${now.profiles.size ? `it serves ${[...now.profiles.keys()].join(", ")}` : "it has none yet (`sbx profile add NAME --control`)"}`)
    const hasDelegators = Boolean(profile.delegators && Object.keys(profile.delegators).length)
    if ((!profile.auth && !hasDelegators) || identity === null) return { profile, identity: null, person: {} }
    let admitted: Identity
    if (identity.delegatedBy) {
      const delegator = profile.delegators?.[identity.delegatedBy]
      if (!delegator || (delegator.profiles?.length && !delegator.profiles.includes(profile.name))) {
        throw new Refused(403, `delegator ${identity.delegatedBy} may not use profile ${profile.name}`)
      }
      admitted = { ...identity, admin: false }
    } else {
      if (!profile.auth) throw new Refused(403, `profile ${profile.name} accepts delegated identities only`)
      if (!profile.auth.admit) throw new Refused(403, `profile ${profile.name}'s auth provider can't say who someone is without their own sign-in, so it is not used through MCP`)
      try {
        admitted = profile.auth.admit({ ...(identity.email ? { email: identity.email } : {}), subject: identity.subject, person: identity.person })
      } catch (cause) {
        if (cause instanceof NotOpen) throw new Barred(notOpenTo(profile.name, cause))
        throw new Refused(403, `you may not use ${bare(profile) ? "this control plane" : `profile ${profile.name}`}: ${text(cause)}`)
      }
    }
    if (bare(profile)) return { profile, identity: admitted, person: {} }
    const fresh = opts.freshSettings === true
    const settings = opts.needPersonSettings === false ? undefined : await settingsOf(profile, admitted.person, fresh)
    return {
      profile,
      identity: admitted,
      person: {},
      ...(settings !== undefined ? { settings } : {}),
    }
  }
  /** Whether whoever asked may use a profile (the profile's own word). */
  const mayUse = async (ctx: OpContext, name: string): Promise<boolean> => {
    if (ctx.asked.identity === undefined) return admits(ctx.asked.request!, name)
    const identity = ctx.asked.identity
    const profile = now.profiles.get(name)
    if (!profile) return false
    if (identity === null) return true
    if (identity.delegatedBy) {
      const delegator = profile.delegators?.[identity.delegatedBy]
      return Boolean(delegator && (!delegator.profiles?.length || delegator.profiles.includes(profile.name)))
    }
    if (!profile.auth) return true
    try {
      return Boolean(profile.auth.admit?.({ ...(identity.email ? { email: identity.email } : {}), subject: identity.subject, person: identity.person }))
    } catch {
      return false
    }
  }
  /** What the dashboard shows whoever asked. */
  const dashboardAccessOf = async (ctx: OpContext): Promise<DashboardAccess> => {
    if (ctx.asked.identity === undefined) return dashboardAccess(ctx.asked.request!, true)
    if (ctx.asked.identity === null) return { kind: "local", allProfiles: true, signedIn: false }
    const who = await callerByIdentity(ctx.asked.identity, undefined)
    const identity = who.identity ?? ctx.asked.identity
    const visible = await Promise.all([...now.profiles.keys()].map((name) => mayUse(ctx, name)))
    return { kind: "user", admits: (name) => mayUse(ctx, name), who, allProfiles: visible.every(Boolean), signedIn: true, person: identity.person, email: identity.email ?? null }
  }
  const positive = (value: unknown, name: string): number | undefined => {
    if (value === undefined || value === null || value === "") return undefined
    const number = Number(value)
    if (!Number.isFinite(number) || number < 1) throw new Refused(400, `${name} must be a positive number`)
    return number
  }
  const SANDBOX_NAME = /^[a-z0-9][a-z0-9-]{0,30}$/
  const telemetrySandbox = (sandbox: string) => {
    if (!SANDBOX_NAME.test(sandbox)) throw new Refused(400, `${JSON.stringify(sandbox)} is not a sandbox's name`)
    return sandbox
  }
  const about = async (): Promise<About> => {
    let providerFacts: About["providerFacts"]
    if (inProcess && !now.signIn) {
      if (now.profiles.size) providerFacts = await inProcess.providerFactsFor(now.profiles).catch(() => undefined)
    }
    return { name: "sbxctl", version: pkg.version, profiles: [...now.profiles.keys()], defaultProfile: now.defaultProfile ?? "", signIn: now.signIn, ...(providerFacts ? { providerFacts } : {}) }
  }

  const actor = (who: Caller) => ({
    identity: who.identity,
    endpoint: who.profile.settings.endpoint,
    ...(who.requestContext ? { requestContext: who.requestContext } : {}),
    version: JSON.stringify([now.root.toml?.defaults, now.root.toml?.profiles?.[who.profile.name], who.settings]),
    execute: (args: string[], stdin?: string, requestContext?: Readonly<Record<string, string>>) => {
      const merged = requestContext || who.requestContext ? { ...(who.requestContext ?? {}), ...(requestContext ?? {}) } : undefined
      const effective: Caller = merged && Object.keys(merged).length ? { ...who, requestContext: merged } : who
      return complete(effective, args, stdin).finally(() => invalidateSandboxCache(who.profile.name))
    },
  })
  /**
   * Whose a run or its key is: the person's who made it, not of the email they signed in with that
   * day. One who has taken that email out since is known by one they have now, and one who was merged
   * into another is that one. One who is nobody now is refused here, whoever has the email since:
   * by that email alone, it would become theirs. (A sign-in is by its own email: `still`.)
   */
  const asTheyAreNow = (identity: Identity | null): Identity | null => {
    if (!identity?.email || identity.delegatedBy || !servedPeople) return identity
    const person = nameNow(servedPeople, identity.person)
    if (person === undefined) throw new Refused(403, `${identity.person} is not on the control plane's team any more`)
    const emails = emailsOf(servedPeople, person)
    return { ...identity, person, email: emails.includes(normalEmail(identity.email)) ? identity.email : emails[0]! }
  }
  const runsPath = options.runsDb ?? join(STATE_DIR, "profile-runs.sqlite")
  let runs: ReturnType<typeof profileRuns> | undefined
  const runQueue = () => runs ??= profileRuns({
    path: runsPath,
    state: (name) => now.profiles.get(name)?.state,
    profiles: () => [...now.profiles.keys()],
    webhookFile: process.env.SBX_RUN_WEBHOOKS_FILE,
    say,
    resolve: async (name, identity) => {
      const need = await fresh()
      if (unreadable || stale(need)) throw new Refused(503, "The control plane's database can't be read just now: try again in a moment.")
      const profile = now.profiles.get(name)
      const hasAuth = Boolean(profile?.auth || (profile?.delegators && Object.keys(profile.delegators).length))
      if (Boolean(identity) !== hasAuth) throw new Refused(403, "Profile authentication changed.")
      return actor(await callerByIdentity(asTheyAreNow(identity), name))
    },
    // The one thing done for a run whoever made it, and it is this and no other command.
    remove: async (name, sandbox) => {
      const profile = now.profiles.get(name)
      if (!profile) throw new Refused(404, "No such profile.")
      if (!RUN_SANDBOX.test(sandbox)) throw new Refused(400, "Not a run's sandbox.")
      return complete({ profile, identity: null, person: {} }, ["rm", sandbox, "--tree", "--force", "--json"], undefined).finally(() => invalidateSandboxCache(name))
    },
  })
  if (existsSync(runsPath)) runQueue()
  const webhookWork = webhookWorker({
    hooks: webhooks,
    say,
    ...(options.webhookEveryMs ? { everyMs: options.webhookEveryMs } : {}),
    // As its person, by what they may do now: like a run's (`resolve`, above).
    actor: async (hook) => {
      const need = await fresh()
      if (unreadable || stale(need)) throw new Refused(503, "the control plane's team could not be read, so nothing was done")
      const profile = now.profiles.get(hook.profile)
      if (!profile) throw new Refused(404, `there is no profile ${hook.profile} here any more`)
      if (!webhookVerifiersOf(profile.plugins)) throw new Refused(403, `webhooks are off in profile ${hook.profile} (webhooks.enabled)`)
      const identity = webhookIdentity(hook)
      if (Boolean(identity) !== Boolean(profile.auth)) throw new Refused(403, `how people sign in to ${hook.profile} changed since this webhook was made: make it again`)
      const who = await callerByIdentity(asTheyAreNow(identity), hook.profile)
      const doer = actor(who)
      return {
        execute: doer.execute,
        workdir: async (sandbox) => {
          const found = (await sandboxesOf(profile, 0)).find((one) => one.name === sandbox)
          return found !== undefined && ownerVisible(profile, who.identity, found.owner) ? ((found as { workdir?: string }).workdir ?? "") : undefined
        },
        submit: (key, input, tags) => runQueue().request(doer, hook.profile, "submit", { key, tags, input: doer.endpoint?.inputType === "string" ? JSON.stringify(input) : input }) as { id: string },
        run: (id) => runQueue().request(doer, hook.profile, "read", { id }) as { status: string; error: string | null },
      }
    },
  })
  const kit: Kit = {
    profileRuns: async (ctx, action, input) => {
      if (typeof input.profile !== "string" || !now.profiles.has(input.profile)) throw new Refused(404, "No such profile.")
      const bearer = ctx.asked.identity === undefined ? /^Bearer\s+(\S+)$/i.exec(ctx.asked.request?.headers.get("authorization") ?? "")?.[1] : undefined
      const serviceKey = bearer?.startsWith("sbxrun_") ? bearer : undefined
      const runClaims = !serviceKey && bearer && ctx.asked.request && now.signIn !== null
        ? auth.verify(bearer, runResourceOf(originOf(ctx.asked.request), input.profile))
        : null
      if (runClaims) {
        if (runClaims.runProfile !== input.profile || !runClaims.scope.split(" ").includes(SCOPES.read) || !(await auth.granted(runClaims))) {
          throw new Refused(401, "This token is not valid for this profile's runs, or it is over: sign in again.")
        }
        if (action !== "list" && action !== "read" && action !== "access") {
          throw new Refused(403, "This token can only read runs of its authorized profile.")
        }
      }
      const who = serviceKey
        ? await runQueue().service(input.profile, serviceKey)
        : runClaims
          ? actor(await callerByIdentity({ subject: runClaims.sub, ...(runClaims.email ? { email: runClaims.email } : {}), person: runClaims.person, admin: false }, input.profile))
          : actor(await askerOf(ctx, input.profile))
      const scoped = ctx.asked.identity !== undefined || Boolean(runClaims)
      if ((ctx.asked.identity || runClaims) && !who.endpoint && (action === "list" || action === "read" || action === "access")) {
        throw new Refused(403, "This profile no longer serves runs.")
      }
      return runQueue().request(who, input.profile, action, input, scoped)
    },
    profiles: () => [...now.profiles.keys()],
    signsIn: () => now.signIn !== null,
    command: async (ctx, profile, argv, stdin) => {
      const who = await askingFor(argv, profile, (one) => askerOf(ctx, one as string | undefined))
      // A person in a browser or through MCP sees, and copies, only the profiles they may use.
      const personal = ctx.asked.identity !== undefined ? ctx.asked.identity !== null : browser.has(ctx.asked.request!)
      const words = argv.filter((word) => !word.startsWith("-"))
      if (personal && words[0] === "profile" && words[1] === "add") {
        const like = argv.find((word, i) => argv[i - 1] === "--like") ?? argv.find((word) => word.startsWith("--like="))?.slice("--like=".length)
        if (like && !(await mayUse(ctx, like))) throw new Refused(403, "This profile cannot be copied.")
      }
      const done = await finish(who, argv, stdin, ctx.progress)
      if (personal && done.exit === 0 && words[0] === "profile" && words[1] === "ls" && done.document) {
        const listing = done.document as { profiles: Array<{ name: string; open?: boolean }>; defaultProfile: string }
        const profiles = []
        for (const row of listing.profiles ?? []) if (row.open === false || (await mayUse(ctx, row.name))) profiles.push(row)
        const document = { ...listing, profiles, defaultProfile: profiles.some((one) => one.name === listing.defaultProfile) ? listing.defaultProfile : (profiles[0]?.name ?? null) }
        return { ...done, document, stdout: JSON.stringify(document) }
      }
      return done
    },
    me: async (ctx, profile) => {
      const who = await askerOf(ctx, profile, { needPersonSettings: false })
      return { person: who.identity?.person ?? me(), email: who.identity?.email ?? null, admin: who.identity?.admin ?? true, signedIn: who.identity !== null } satisfies Me
    },
    about: () => about() as unknown as Promise<Record<string, unknown>>,
    // The profiles as a person's machine uses them, with their own settings in: what lets a
    // machine with nothing but a sign-in use them (`sbx login`). Only for a configuration that is
    // data: code runs where it is read, and is not handed out.
    config: async (ctx, profile) => {
      const who = await askerOf(ctx, profile, { freshSettings: true })
      const { root, profiles, defaultProfile = "" } = now
      if (!root.toml) throw new OpError(404, "this control plane's configuration is code, which it does not hand out: a machine uses its profiles with a config of its own ([control] url)")
      const admittedNames = await Promise.all(
        [...profiles.keys()].map(async (name) => (!who.identity || name === who.profile.name || (await mayUse(ctx, name)) ? name : null)),
      )
      const visible = new Map<string, ProfileConfig>()
      for (const name of admittedNames) if (name) visible.set(name, profiles.get(name)!)
      const entries = await Promise.all(
        [...visible.entries()].map(async ([name, one]) => {
          const settings = !who.identity ? undefined : name === who.profile.name ? who.settings : await settingsOf(one, who.identity.person, true)
          return [name, sectionsForClient(root.toml!, name, settings)] as const
        }),
      )
      const providerFacts = inProcess ? await inProcess.providerFactsFor(visible).catch(() => undefined) : undefined
      const all = Object.fromEntries(entries)
      // What an admin may manage without using it: said, so that it is not taken to be gone.
      const notOpen = who.identity?.admin
        ? [...profiles.keys()].filter((name) => !visible.has(name)).map((name) => ({ name, open: [...((root.toml!.profiles?.[name]?.access?.people as string[] | undefined) ?? [])] })).filter((one) => one.open.length)
        : []
      return { defaultProfile: defaultProfile in all ? defaultProfile : (Object.keys(all)[0] ?? defaultProfile), profiles: all, ...(notOpen.length ? { notOpen } : {}), person: who.identity?.person ?? me(), ...(providerFacts ? { providerFacts } : {}) }
    },
    commands: async (ctx, profile) => {
      const who = await askerOf(ctx, profile)
      const added = profileCommands(who.profile)
        .filter(({ command }) => !command.internal)
        .map(({ command: one, plugin }) => ({ name: one.name, args: one.positionals ?? "", summary: one.summary, plugin, options: Object.keys(one.options ?? {}).map((o) => `--${o}`), external: isExternalCommand(one.name), control: one.remote ? "forward" : "local" }))
      return { commands: COMMANDS, profile: who.profile.name, pluginCommands: added }
    },
    secret: async (ctx, profile, body) => secret(await askerOf(ctx, profile), body),
    connect: async (ctx, profile, body) => {
      const who = await askerOf(ctx, profile, { needPersonSettings: false })
      if (body.instance === undefined && typeof body.sandbox === "string") {
        // A sandbox by its name: its instance, as the profile keeps it.
        const found = (await sandboxesOf(who.profile, 0)).find((one) => one.name === body.sandbox) as { instanceId?: string | null; status?: string; owner?: string; plugins?: SandboxPlugins } | undefined
        refuseForDelegation(who.identity, body.sandbox, found)
        if (!found || !ownerVisible(who.profile, who.identity, found.owner, delegationOfRecord(found))) {
          throw new Refused(404, `no sandbox of profile ${who.profile.name} is called ${body.sandbox}`)
        }
        if (!found.instanceId || found.status !== "awake") throw new Refused(400, `${body.sandbox} is not awake: wake it first (up)`)
        return connect(who, { ...body, instance: found.instanceId })
      }
      if (typeof body.instance === "string" && who.identity && !who.identity.admin && (who.profile.settings.visibility === "owner" || who.identity.delegatedBy)) {
        const found = (await sandboxesOf(who.profile, 0)).find((one) => (one as { instanceId?: string | null }).instanceId === body.instance) as (BoardSandboxRecord & { plugins?: SandboxPlugins }) | undefined
        if (found) refuseForDelegation(who.identity, found.name, found)
        if (!found || !ownerVisible(who.profile, who.identity, found.owner, delegationOfRecord(found))) {
          throw new Refused(404, `no sandbox of profile ${who.profile.name} has instance ${body.instance}`)
        }
      }
      return connect(who, body)
    },
    telemetry: {
      list: async (ctx, profile, filter) => {
        const who = await askerOf(ctx, profile)
        const staleSeconds = positive(filter.staleSeconds, "staleSeconds")
        const active = filter.active === true || filter.active === "true" || filter.active === "1" ? true : filter.active === false || filter.active === "false" || filter.active === "0" ? false : undefined
        const store = getTelemetryStore()
        const raw = await store.listLatest({
          profile: who.profile.name,
          ...(filter.sandbox ? { sandbox: String(filter.sandbox) } : {}),
          ...(filter.state ? { state: String(filter.state) } : {}),
          ...(active !== undefined ? { active } : {}),
          ...(staleSeconds !== undefined ? { staleSeconds } : {}),
        })
        const delegations = await delegationsOf(who)
        const sandboxes = raw.filter((row) => ownerVisible(who.profile, who.identity, row.owner, delegations.get(row.sandbox)))
        return { profile: who.profile.name, dialect: store.dialect, database: store.description, sandboxes }
      },
      agents: async (ctx, profile, filter) => {
        const who = await askerOf(ctx, profile)
        const store = getTelemetryStore()
        const raw = await store.listAgentSessions({
          profile: who.profile.name,
          ...(filter.sandbox ? { sandbox: String(filter.sandbox) } : {}),
          ...(filter.state ? { state: String(filter.state) } : {}),
          ...(filter.app ? { app: String(filter.app) } : {}),
        })
        if (!who.identity || (!who.identity.delegatedBy && (who.identity.admin || who.profile.settings.visibility !== "owner"))) {
          return { profile: who.profile.name, sessions: raw }
        }
        const [latestRows, stateRecords] = await Promise.all([
          store.listLatest({ profile: who.profile.name }),
          sandboxesOf(who.profile, 0).catch(() => []),
        ])
        const ownerBySandbox = new Map<string, string>()
        for (const r of latestRows) if (r.owner) ownerBySandbox.set(r.sandbox, r.owner)
        for (const r of stateRecords) if (r.owner) ownerBySandbox.set(r.name, r.owner)
        const delegations = await delegationsOf(who)
        const sessions = raw.filter((row) => ownerVisible(who.profile, who.identity, ownerBySandbox.get(row.sandbox), delegations.get(row.sandbox)))
        return { profile: who.profile.name, sessions }
      },
      sandbox: async (ctx, profile, sandbox, options) => {
        const who = await askerOf(ctx, profile)
        telemetrySandbox(sandbox)
        const historyLimit = options.history === undefined || options.history === null || options.history === "" ? 0 : Number(options.history)
        if (!Number.isInteger(historyLimit) || historyLimit < 0 || historyLimit > 1000) throw new Refused(400, "history must be an integer between 0 and 1000")
        let since: string | undefined
        if (options.since) {
          const parsed = Date.parse(String(options.since))
          if (!Number.isFinite(parsed)) throw new Refused(400, "since must be an ISO 8601 timestamp")
          since = new Date(parsed).toISOString()
        }
        const staleSeconds = positive(options.staleSeconds, "staleSeconds")
        const delegations = await delegationsOf(who)
        if (who.identity?.delegatedBy) refuseForDelegation(who.identity, sandbox, delegations.has(sandbox) ? { plugins: { core: { delegation: delegations.get(sandbox) } } } : undefined)
        const data = await getTelemetryStore().getSandbox(who.profile.name, sandbox, { historyLimit, since, staleSeconds })
        if (!data.latest || !ownerVisible(who.profile, who.identity, data.latest.owner, delegations.get(sandbox))) {
          throw new OpError(404, `no telemetry recorded yet for ${sandbox} in profile ${who.profile.name}`)
        }
        return { profile: who.profile.name, sandbox, ...data }
      },
      remove: async (ctx, profile, sandbox) => {
        const who = await askerOf(ctx, profile)
        telemetrySandbox(sandbox)
        if (who.identity?.delegatedBy) {
          const delegations = await delegationsOf(who)
          refuseForDelegation(who.identity, sandbox, delegations.has(sandbox) ? { plugins: { core: { delegation: delegations.get(sandbox) } } } : undefined)
        }
        const store = getTelemetryStore()
        const existing = await store.getSandbox(who.profile.name, sandbox)
        if (who.identity && !who.identity.admin && existing.latest && existing.latest.owner && !sameOwner(existing.latest.owner, who.identity.person)) {
          throw new Refused(403, `only an admin or ${existing.latest.owner} may delete telemetry for ${sandbox}`)
        }
        if (!existing.latest) throw new OpError(404, `no telemetry recorded yet for ${sandbox} in profile ${who.profile.name}`)
        await store.deleteSandbox(who.profile.name, sandbox)
        return { deleted: true, profile: who.profile.name, sandbox }
      },
    },
    dashboard: {
      sandboxes: async (ctx, search) => {
        const access = await dashboardAccessOf(ctx)
        const filters = filtersFromSearch(search)
        const loaded = await loadDashboardData(access, filters)
        if (!hasNarrowingFilter(filters) && canSeeAllInDashboard(access)) {
          try {
            getDashboardHistory().maybeRecordLiveSnapshot(loaded)
          } catch {
            // Best-effort live snapshot recording.
          }
        }
        const sandboxes = filterSandboxes(loaded.sandboxes, filters)
        const groupParam = search.get("groupBy")
        const groupBy = GROUP_FIELDS.includes(groupParam as GroupByField) ? (groupParam as GroupByField) : undefined
        return {
          fetchedAt: new Date().toISOString(),
          region: trackingReader?.region ?? (process.env.AWS_REGION?.trim() || DEFAULT_TRACKING_REGION),
          sources: loaded.sources,
          sandboxes,
          facets: computeFacets(loaded.sandboxes),
          summary: summarizeSandboxes(sandboxes, groupBy),
        }
      },
      sandbox: async (ctx, id) => {
        if (!id) throw new Refused(400, "missing sandbox identifier")
        const access = await dashboardAccessOf(ctx)
        const loaded = await loadDashboardData(access)
        const sandbox = loaded.sandboxes.find((item) => item.sandbox_id === id) ?? loaded.sandboxes.find((item) => item.name === id)
        if (!sandbox) throw new OpError(404, `Sandbox "${id}" was not found.`)
        return { sandbox }
      },
      history: async (ctx, search) => {
        const access = await dashboardAccessOf(ctx)
        return (await getDashboardHistory().loadHistory({
          range: search.get("range"),
          seriesBy: search.get("seriesBy"),
          // Counts a person may see only some of are made from what they may see, not from the snapshots of everything.
          basis: canSeeAllInDashboard(access) ? search.get("basis") : "reconstructed",
          filters: filtersFromSearch(search),
          loadSandboxes: () => loadDashboardData(access),
          allowRecord: canSeeAllInDashboard(access),
        })) as unknown as Record<string, unknown>
      },
    },
    board: async (ctx, profile, method, path, query, body) => {
      const name = profile ?? now.defaultProfile
      if (!name || !now.profiles.has(name)) throw new Refused(404, `this control plane has no profile called ${name}: it serves ${[...now.profiles.keys()].join(", ")}`)
      const who = await askerOf(ctx, name)
      const search = new URLSearchParams()
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null) continue
        for (const one of Array.isArray(value) ? value : [value]) search.append(key, typeof one === "object" ? JSON.stringify(one) : String(one))
      }
      const request = new Request(`http://127.0.0.1/v1/board/${encodeURIComponent(name)}${path}${search.size ? `?${search}` : ""}`, {
        method,
        headers: { accept: "application/json", ...(body !== undefined ? { "content-type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      })
      const answer = await getBoardHost().handleRequest(name, request, { kind: "user", person: who.identity?.person ?? me(), admin: who.identity?.admin ?? true })
      const raw = await answer.text()
      let parsed: unknown = raw
      try {
        parsed = raw ? JSON.parse(raw) : {}
      } catch {
        parsed = raw
      }
      return { status: answer.status, body: parsed }
    },
    boards: async (ctx, profile, origin) => {
      const who = await askerOf(ctx, profile)
      const base = origin || (ctx.asked.request ? originOf(ctx.asked.request) : "")
      const visible: Array<{ profile: string; url: string }> = []
      for (const name of now.profiles.keys()) {
        if (who.identity && name !== who.profile.name && !(await mayUse(ctx, name))) continue
        visible.push({ profile: name, url: `${base}/v1/board/${name}` })
      }
      return { profiles: visible }
    },
  }

  /** The board's OpenAPI document, read once from a board of its own in memory (it is the same for every profile). */
  let boardDocument: unknown
  void createBoardHost({ memory: true })
    .handleRequest("_", new Request("http://127.0.0.1/v1/board/_/openapi.json"), { kind: "public" })
    .then((answer) => answer.json())
    .then((document) => {
      boardDocument = document
      madeOps = undefined
    })
    .catch((cause) => say(`the board's operations are not served over MCP: its OpenAPI document was not read: ${text(cause)}`))

  const ops = (): ReadonlyArray<Operation> => {
    if (madeOps?.for === now) return madeOps.ops
    const pluginCommands = [...now.profiles.values()].flatMap((profile) => {
      return [
        ...profile.plugins.flatMap((plugin) => (plugin.commands ?? []).map((command) => ({ plugin: plugin.id, command, profiles: [profile.name] }))),
        ...providersOf(profile.direct ? { provider: profile.direct.providers[0]!, providers: profile.direct.providers } : profile).flatMap((provider) => (provider.commands ?? []).map((command) => ({ plugin: provider.name, command, profiles: [profile.name] }))),
      ]
    })
    const list = operations({ signsIn: now.signIn !== null, pluginCommands, ...(boardDocument ? { boards: { profiles: [...now.profiles.keys()], openapi: boardDocument } } : {}) })
    madeOps = { for: now, ops: list }
    return list
  }

  /** This control plane's address as whoever asked reached it: the issuer and resource of its OAuth. */
  const originOf = (request: Request) => {
    const set = process.env.SBX_CONTROL_PUBLIC_URL?.trim().replace(/\/+$/, "")
    if (set) return set
    const host = (request.headers.get("host") ?? new URL(request.url).host).toLowerCase()
    return /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host) ? `http://${host}` : `https://${host}`
  }

  /** The issuer of sandbox identity tokens: SBX_OIDC_ISSUER, else where sandboxes reach this
   * control plane (SBX_SANDBOX_CONTROL_URL, the profile's sandbox_url), else its own address. */
  const issuerOf = (request: Request) =>
    normalIssuer(process.env.SBX_OIDC_ISSUER?.trim() || process.env.SBX_SANDBOX_CONTROL_URL?.trim() || now.home.settings.sandboxControlUrl?.trim() || originOf(request))

  /** Where the grants of MCP clients' refresh tokens are kept: with the profiles, or (with nowhere for them) on this machine. */
  const grantsPath = join(STATE_DIR, "mcp-grants.json")
  const grantStore = (): GrantStore => {
    const state = catalogState ?? now.home.state
    if (state) return { get: (id) => state.get(`mcp/grant/${id}`), put: async (id, value) => void (await state.put(`mcp/grant/${id}`, value)), delete: (id) => state.delete(`mcp/grant/${id}`) }
    const read = (): Record<string, string> => {
      try {
        return JSON.parse(readFileSync(grantsPath, "utf8")) as Record<string, string>
      } catch {
        return {}
      }
    }
    const write = (all: Record<string, string>) => writeFileSync(grantsPath, JSON.stringify(all), { mode: 0o600 })
    return {
      get: async (id) => read()[id] ?? null,
      put: async (id, value) => write({ ...read(), [id]: value }),
      delete: async (id) => {
        const all = read()
        delete all[id]
        write(all)
      },
    }
  }
  let mcpKey: Buffer | undefined
  const runProfiles = async (identity: Identity) => {
    const names = [...now.profiles.keys()]
    const allowed = await Promise.all(names.map(async (name) => {
      try { return Boolean((await callerByIdentity(identity, name)).profile.settings.endpoint) }
      catch { return false }
    }))
    return names.filter((_, i) => allowed[i])
  }
  const auth = oauth({
    runProfiles,
    key: () => (mcpKey ??= gatewayKey(join(STATE_DIR, "mcp.key"))),
    grants: grantStore,
    // The person signed in on this browser at the control plane's own address (the dashboard's
    // sign-in), as the default profile takes that sign-in now.
    session: async (request) => {
      const session = sessions.read(request, false)
      return session ? joining(async () => verifyLogin(now.plane, session)) : null
    },
    signIn: (request, to) => gate.controlSignIn(request, to),
    admit: (who) => {
      const signIn = now.plane.auth
      if (!signIn?.admit) throw new Error("this control plane's sign-in can't say who someone is without their own sign-in")
      return signIn.admit(who)
    },
    exchange: async (token, accessToken) =>
      joining(async () => {
        const signIn = now.plane.auth
        if (!signIn) throw new Error("nobody signs in to this control plane")
        return signIn.verify(token, accessToken ? { accessToken } : {})
      }),
    say,
  })
  const mcpServer = mcp({
    operations: ops,
    kit,
    signsIn: () => now.signIn !== null,
    authenticate: async (request) => {
      if (now.signIn === null) return { identity: null, scopes: ALL_SCOPES }
      const origin = originOf(request)
      const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
      if (!token) return auth.unauthorized(origin)
      const claims = auth.verify(token, `${origin}${MCP_PATH}`)
      if (!claims || (claims.runProfile && !await auth.granted(claims))) return auth.unauthorized(origin, { code: "invalid_token", description: "this token is not one this server made for its MCP endpoint, or it is over: sign in again" })
      return { identity: { subject: claims.sub, ...(claims.email ? { email: claims.email } : {}), person: claims.person, admin: false }, scopes: claims.scope.split(" "), ...(claims.runProfile ? { runProfile: claims.runProfile } : {}) }
    },
    insufficient: (request, scopes, description) => auth.insufficient(originOf(request), scopes, description),
    guide: () => guideText,
    say,
  })

  /** The dashboard's API for a browser signed in on the control plane's host: the same operations. */
  /** The dashboard page's own calls (`/dashboard/workspace/<sub>`), for the browser signed in to it: the profile and team operations, and what only the page shows. */
  const workspaceApi = async (request: Request, sub: string, url: URL): Promise<Response> => {
    const access = await dashboardAccess(request, true)
    if (access.kind !== "browser") throw new Refused(403, "Sign in through the dashboard.")
    if (sub === "/release" && request.method === "GET") {
      if (!access.who.identity?.admin) throw new Refused(403, "Only an admin can check for releases.")
      return json({ available: await availableRelease() })
    }
    if (sub === "/repositories" && request.method === "GET") {
      const result: Record<string, unknown> = {}
      await Promise.all([...now.profiles].map(async ([name, profile]) => {
        if (!await admits(request, name)) return
        const who = name === access.who.profile.name ? access.who : await callerAt(request, profile)
        const config = now.root.toml ? sectionsForClient(now.root.toml, name, who.settings).sandbox : undefined
        result[name] = { primary: config?.repo ?? profile.settings.repo ?? "", extra: config?.repos ?? profile.settings.repos ?? [] }
      }))
      return json(result)
    }
    // Only the profile and team resources, never the general command, secret or run endpoints.
    const routed = routeOf(ops().filter((op) => !op.name.startsWith("profile_run") && (op.http ?? []).some((binding) => /^\/v1\/(profiles|team)(\/|$)/.test(binding.path))), request.method, sub)
    if (!routed) return json({ error: "Unknown dashboard action." }, 404)
    if ("allowed" in routed) return json({ error: `${request.method} ${sub}: ${[...new Set(routed.allowed)].join(" or ")} only` }, 405)
    try {
      const input = await inputOf(routed.op, routed.binding, routed.params, request, url)
      return json(await routed.op.run({ kit, asked: { request } }, input), routed.binding.status ?? 200)
    } catch (cause) {
      if (cause instanceof OpError) return json(cause.body ?? { error: cause.message }, cause.status)
      throw cause
    }
  }

  const handleDashboardApi = async (request: Request, subPath: string, url: URL): Promise<Response | undefined> => {
    if (request.method !== "GET") return undefined
    const ctx: OpContext = { kit, asked: { request } }
    try {
      if (subPath === "/sandboxes") return json(await kit.dashboard.sandboxes(ctx, url.searchParams))
      if (subPath === "/history") return json(await kit.dashboard.history(ctx, url.searchParams))
      if (subPath.startsWith("/sandboxes/")) {
        let id: string
        try {
          id = decodeURIComponent(subPath.slice("/sandboxes/".length))
        } catch {
          throw new Refused(400, "invalid sandbox identifier")
        }
        return json(await kit.dashboard.sandbox(ctx, id))
      }
    } catch (cause) {
      if (cause instanceof OpError) return json(cause.body ?? { error: cause.message }, cause.status)
      throw cause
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

  /**
   * A request. What is not an operation of the API (control/api, whose routes and MCP tools are
   * made from one list) is one of these ways in, each carrying what an operation can't: the
   * gateway's sandbox addresses and sign-in, the MCP endpoint and its OAuth server, the dashboard's
   * pages, a sandbox's own reports and calls, its edge's identity token and the keys that check it, a WebSocket carried to a sandbox's port, a profile's
   * board as the board itself serves it, and any command by its words (/v1/call, /v1/run).
   * `bun run lint` holds the routes here to that list (scripts/lint.ts, TRANSPORT_ROUTES).
   */
  const handle = async (whole: Request, upgrade: (data: SocketData, headers?: Record<string, string>) => boolean, client?: string): Promise<Response | undefined> => {
    // Only the gateway passes a large body on, and gets `whole`: nothing else here can read one.
    const request = bounded(whole)
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/+$/, "") || "/"
    if (path === "/healthz" && !gate.claims(hostOf(request))) return new Response("ok\n")
    if (path === "/v1/marks.json" && request.method === "GET" && !gate.claims(hostOf(request))) {
      const servedProfiles = [...new Set([now.home, ...now.profiles.values()])]
      return new Response(await markCatalog(servedProfiles), {
        headers: {
          "content-type": "application/json",
          "cache-control": "public, max-age=300",
          "access-control-allow-origin": "*",
          "x-content-type-options": "nosniff",
        },
      })
    }
    // The control plane as the issuer of sandbox identities (control/sandbox-identity.ts): what a
    // service that trusts them reads to check their signatures.
    if ((path === "/.well-known/openid-configuration" || path === "/.well-known/jwks.json") && !gate.claims(hostOf(request))) {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: `${request.method} ${path}: GET only` }, 405)
      const document = path === "/.well-known/jwks.json" ? jwksOf(getOidcKey("EdDSA"), getOidcKey("ES256")) : discoveryOf(issuerOf(request))
      return new Response(request.method === "HEAD" ? null : JSON.stringify(document), {
        headers: { "content-type": "application/json", "cache-control": "public, max-age=300", "access-control-allow-origin": "*", "x-content-type-options": "nosniff" },
      })
    }
    // Anything but a read is done on the word of the people as they are now, not as they lately were
    // (what a sandbox reports of itself, and its board, are not a person's to be asked about).
    // A sandbox's address is the gateway's, which asks who someone is at each request by itself.
    const changing = request.method !== "GET" && request.method !== "HEAD" && !NOT_ASKED_BY_PEOPLE.test(path)
    const sandboxes = gate.claims(hostOf(request))
    let need = reads.need()
    if (changing && !sandboxes) need = await current(need)
    await fresh(need)
    // The people can't be read: nobody is taken to be anyone, by what was read before either. Why
    // is in the log: it may name someone, and whoever asks may be anyone.
    const nobody = () => ((unreadable || stale(need)) && now.signIn ? new Response(JSON.stringify({ error: unreadable ? "the control plane's team can't be read, so nobody is signed in until that is put right: its log says why" : "the control plane's database can't be read just now, so nobody is signed in until it can: try again in a moment" }), { status: 503, headers: { "content-type": "application/json", "retry-after": "30" } }) : undefined)
    const refused = nobody()
    if (refused) return refused
    if (path === "/v1/claim") {
      if (request.method !== "POST") return json({ error: `${request.method} ${path}: POST only` }, 405)
      const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
      if (!token) throw new Refused(401, "not signed in: the first admin signs in at the issuer first (`sbx login URL --setup-code-stdin` does both)")
      let body: Record<string, unknown>
      try {
        body = (await request.json()) as Record<string, unknown>
        if (typeof body?.code !== "string" || (body.name !== undefined && typeof body.name !== "string")) throw new Error("not that")
      } catch {
        return json({ error: 'the body is { "code": "<the setup code>", "name": "<what you are called in sandboxes>" }, name only where your email gives none' }, 400)
      }
      const accessToken = request.headers.get("x-sbx-access-token")?.trim()
      return json(await claim({ token, ...(accessToken ? { accessToken } : {}) }, body.code as string, body.name as string | undefined))
    }
    // A sandbox's address, or the sign-in for one: the gateway's.
    const gated = await gate.handle(whole, upgrade, client)
    if (gated !== "not-mine") return gated
    if (path === "/v1/files") {
      if (changing && sandboxes) {
        need = await fresh(await current(need))
        const refusedFiles = nobody()
        if (refusedFiles) return refusedFiles
      }
      if (request.method !== "GET" && request.method !== "PUT") return json({ error: `${request.method} /v1/files: GET or PUT only` }, 405)
      const bearerFiles = /^Bearer\s+(\S+)$/i.exec(whole.headers.get("authorization") ?? "")?.[1] ?? ""
      const reqProfile = url.searchParams.get("profile") || undefined
      const providerParam = url.searchParams.get("provider") || undefined
      let who: Caller
      let extraEnv: Record<string, string> | undefined
      if (bearerFiles.startsWith("v1.")) {
        const claims = verifySandboxToken(bearerFiles, getSigningKey())
        if (!claims) throw new Refused(401, "this sandbox's token is not good here (it ran out, or another control plane signed it): the sandbox gets a new one when it wakes")
        if (claims.use) throw new Refused(403, `a token for the ${claims.use} runs no commands: the sandbox uses its own (/run/sbx/token)`)
        const profile = now.profiles.get(claims.profile)
        if (!profile) throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
        if (reqProfile && reqProfile !== claims.profile) throw new Refused(403, `a sandbox of ${claims.profile} accesses files in its own profile only`)
        const why = claims.owner ? profile.auth?.barred?.(claims.owner) : undefined
        if (why) throw new Refused(403, `${claims.sandbox} runs nothing here any more: ${why}`)
        if ((profile.settings.maxDepth ?? 0) <= 0) throw new Refused(403, `a sandbox may not access /v1/files when [sandbox] max_depth = 0 for profile ${profile.name}`)
        if (providerParam) throw new Refused(400, "a sandbox's file request names no provider")
        who = { profile, identity: null, person: {} }
        extraEnv = {
          SBX_SERVED: "1",
          SBX_USER: claims.owner ?? "",
          SBX_SANDBOX_CALLER: JSON.stringify({ profile: claims.profile, sandbox: claims.sandbox, owner: claims.owner }),
        }
      } else {
        who = await caller(whole, reqProfile)
      }
      if (!inProcess) return json({ error: "streaming /v1/files requires the in-process control-plane engine" }, 501)
      const name = (url.searchParams.get("name") ?? url.searchParams.get("sandbox") ?? "").trim()
      const filePath = url.searchParams.get("path") ?? ""
      if (!name || !filePath) throw new Refused(400, "query parameters name and path are required")
      const userParam = url.searchParams.get("user") || undefined
      const timeoutRaw = url.searchParams.get("timeout")
      const timeoutSeconds = timeoutRaw !== null && timeoutRaw !== "" ? Number(timeoutRaw) : undefined
      if (timeoutSeconds !== undefined && (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0)) {
        throw new Refused(400, "timeout must be a positive number of seconds")
      }
      const fileError = (cause: unknown): never => {
        if (cause instanceof Refused) throw cause
        const message = text(cause)
        if (/no such file|not found|no sandbox|does not exist/i.test(message)) throw new Refused(404, message)
        if (/may only manage itself or its descendants|not allowed|forbidden/i.test(message)) throw new Refused(403, message)
        if (/is a directory|must be octal|required|invalid/i.test(message)) throw new Refused(400, message)
        throw new Refused(500, message)
      }
      if (request.method === "PUT") {
        const modeParam = url.searchParams.get("mode") || undefined
        const mkdirRaw = url.searchParams.get("mkdir")
        const mkdir = mkdirRaw === null || mkdirRaw === "" ? true : mkdirRaw !== "false" && mkdirRaw !== "0"
        const bodyStream = whole.body ?? new ReadableStream<Uint8Array>({ start: (c) => c.close() })
        try {
          const res = await inProcess.writeFileFromStream(who, name, filePath, bodyStream, {
            ...(providerParam ? { provider: providerParam } : {}),
            ...(userParam ? { user: userParam } : {}),
            ...(modeParam ? { mode: modeParam } : {}),
            mkdir,
            ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
            ...(extraEnv ? { extraEnv } : {}),
            signal: whole.signal,
          })
          return json({ ok: true, path: filePath, size: res.size })
        } catch (cause) {
          return fileError(cause)
        }
      }
      try {
        const stream = await inProcess.readFileAsStream(who, name, filePath, {
          ...(providerParam ? { provider: providerParam } : {}),
          ...(userParam ? { user: userParam } : {}),
          ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
          ...(extraEnv ? { extraEnv } : {}),
          signal: whole.signal,
        })
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "application/octet-stream", "x-content-type-options": "nosniff" },
        })
      } catch (cause) {
        return fileError(cause)
      }
    }
    if ((lengthOf(whole) ?? 0) > MOST_HELD) throw new TooLarge()
    // Not a sandbox's address after all.
    if (changing && sandboxes) {
      need = await fresh(await current(need))
      const refused = nobody()
      if (refused) return refused
    }
    // A webhook's: from a service that is nobody here, and shows by its signature that it may.
    const hooked = /^\/v1\/hooks\/([A-Za-z0-9_-]+)$/.exec(path)
    if (hooked) return receiveWebhook(webhooks(), hooked[1]!, request, (name) => webhookVerifiersOf(now.profiles.get(name)?.plugins ?? []), say, webhookWork.pump)
    // The MCP server, and (where people sign in) the OAuth server its clients sign them in with.
    if (path === MCP_PATH) return mcpServer.handle(request, url)
    if (now.signIn !== null) {
      const authorized = await auth.handle(request, url, originOf(request))
      if (authorized) return authorized
    }
    if (path === "/v1/openapi.json" && request.method === "GET") return json(openapiOf(ops(), originOf(request), pkg.version, url.searchParams.get("only") ?? undefined))
    if (dashboardEnabled && (path === "/dashboard" || path.startsWith("/dashboard/"))) {
      const origin = "https://" + dashboardHost(request)
      const device = deviceOrigin === origin && now.signIn?.kind === "oidc" ? now.signIn : null
      if (request.method !== "GET" && (request.headers.get("origin") !== origin ||
          (request.headers.get("sec-fetch-site") ?? "same-origin") !== "same-origin" ||
          request.headers.get("content-type") !== "application/json")) throw new Refused(403, "Open the dashboard on its own host.")
      if (device && request.method === "POST" && (path === "/dashboard/sign-in" || path === "/dashboard/poll")) {
        // While the control plane has no one: the setup code its page asks for, sent with the poll.
        const asked = setup ? ((await request.json().catch(() => ({}))) as { code?: unknown; name?: unknown } | null) : null
        if (setup && path === "/dashboard/poll" && (typeof asked?.code !== "string" || !asked.code.trim())) throw new Refused(403, "This control plane has no one on its team yet: enter the setup code from its log.")
        return login(path.slice("/dashboard".length), browserId(request), device, async (tokens, endpoint) => {
          if (setup && typeof asked?.code === "string") {
            await claim({ token: (tokens.id_token || tokens.access_token)!, ...(tokens.access_token ? { accessToken: tokens.access_token } : {}) }, asked.code, typeof asked.name === "string" && asked.name.trim() ? asked.name.trim() : undefined)
          }
          const headers = new Headers({ authorization: "Bearer " + (tokens.id_token || tokens.access_token) })
          if (tokens.access_token) headers.set("x-sbx-access-token", tokens.access_token)
          const who = await caller(new Request(request.url, { headers }), undefined)
          if (!who.identity) throw new Refused(403, "Sign-in required.")
          const cookie = await sessions.create(dashboardHost(request), tokens, endpoint, who.identity.email ?? null)
          return Response.json({ ready: true }, { headers: { "set-cookie": cookie, "cache-control": "no-store" } })
        })
      }
      if (path.startsWith("/dashboard/assets/") && request.method === "GET") {
        const wanted = assetOf(path)
        if (wanted.name !== "inter.woff2" && !sessions.read(request, true)) throw new Refused(401, "Sign in to continue.")
        return serveAsset(request, wanted)
      }
      if (path.startsWith("/dashboard/workspace/")) return workspaceApi(request, path.slice("/dashboard/workspace".length), url)
      if (path === "/dashboard/sign-out" && (request.method === "GET" || request.method === "POST")) {
        sessions.end(request)
        const out = gate.dashboardSignOut(request)
        // With a browser sign-in: on to the issuer, which asks again, instead of signing straight back in.
        const again = dashboardHost(request) === hostOf(request) ? await gate.controlSignIn(request, "/dashboard", true) : null
        const to = again?.headers.get("location") ?? null
        if (request.method === "POST") return Response.json(to ? { to } : {}, { headers: { "set-cookie": out.headers.get("set-cookie")! } })
        if (to) return new Response(null, { status: 302, headers: { location: to, "set-cookie": out.headers.get("set-cookie")!, "cache-control": "no-store" } })
        return out
      }
      if (path.startsWith("/dashboard/api/")) {
        const sub = path.slice("/dashboard/api".length)
        const answered = await handleDashboardApi(request, sub, url)
        if (answered) return compressed(request, answered)
        return json({ error: `there is nothing at ${request.method} ${path}` }, 404)
      }
      if (path === "/dashboard" && request.method === "GET") {
        let access: DashboardAccess
        try {
          access = await dashboardAccess(request, false)
        } catch (cause) {
          if (cause instanceof Refused && cause.status === 401) {
            // With no one yet, the page that asks for the setup code, which the issuer's does not.
            if (device && setup) return identityPage(device.issuer, true, await assetBase())
            const redirect = dashboardHost(request) === hostOf(request) ? await gate.dashboardSignIn(request) : null
            // With a browser sign-in, straight to the issuer: no page of our own to click through.
            if (redirect && now.signIn) return redirect
            if (device) return identityPage(device.issuer, setup !== undefined, await assetBase())
            return gatewayPage(
              "Sign in required",
              "<p>This dashboard requires authentication. Configure <code>[gateway] domain</code> and <code>client_id</code> on the control plane for browser sign-in, or query <code>/v1/dashboard/sandboxes</code> with <code>Authorization: Bearer</code>.</p>",
              401,
            )
          }
          throw cause
        }
        if (access.kind === "browser") return compressed(request, workspacePage({
          control: origin, issuer: now.signIn!.issuer, person: access.person, email: access.email,
          admin: access.who.identity!.admin, expires: access.session.expires, picture: access.session.picture,
          environment: process.env.SBX_DASHBOARD_LABEL?.trim() || hostOf(request),
        }, await assetBase()))
        const ctxJson = JSON.stringify({
          signedIn: access.signedIn,
          person: access.person ?? null,
          email: access.email ?? null,
          apiBase: "/dashboard/api",
        }).replace(/</g, "\\u003c")
        const html = dashboardHtml.replace("__DASHBOARD_CONTEXT__", ctxJson)
        return compressed(request, new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } }))
      }
    }
    const carried = /^\/v1\/carry\/([A-Za-z0-9_-]+)$/.exec(path)
    if (carried) {
      const carry = carries.get(carried[1]!)
      const given = Buffer.from(/^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? "")
      const wanted = Buffer.from(carry?.token ?? "")
      if (!carry || given.length !== wanted.length || !timingSafeEqual(given, wanted)) return json({ error: "there is no such way in (it was not used in time, or its sandbox went away): ask for it again" }, 404)
      if (!stillTheirs(carry.of)) {
        dropCarry(carried[1]!)
        return json({ error: "this way in is not open to you any more" }, 403)
      }
      return upgrade({ id: carried[1]! }) ? undefined : json({ error: "this is a WebSocket" }, 426)
    }
    // What a sandbox reports of itself, with its own token.
    if (path === "/v1/telemetry/report" && request.method === "POST") {
      const header = request.headers.get("authorization") ?? ""
      const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1]
      if (!token) throw new Refused(401, "missing telemetry bearer token")
      const claims = verifySandboxToken(token, getSigningKey())
      if (!claims) throw new Refused(401, "invalid or expired telemetry bearer token")
      if (claims.use) throw new Refused(403, `a token for the ${claims.use} reports no telemetry: the sandbox reports with its own (/run/sbx/token)`)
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
    // A sandbox's identity, signed for a service that trusts this control plane: asked for by the
    // sandbox's edge sidecar with its own token (use "edge"), never by the sandbox itself.
    if (path === "/v1/sandbox/identity-token") {
      if (request.method !== "POST") return json({ error: `${request.method} ${path}: POST only` }, 405)
      const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
      if (!token) throw new Refused(401, "an identity token is asked for with the edge's token (Authorization: Bearer $SBX_EDGE_TOKEN)")
      const claims = verifySandboxToken(token, getSigningKey())
      if (!claims) throw new Refused(401, "the edge's token is not good here (it ran out, or another control plane signed it): the edge gets a new one when the sandbox wakes")
      if (claims.use !== EDGE_USE) throw new Refused(403, "only a sandbox's edge sidecar asks for its identity token (with SBX_EDGE_TOKEN); the sandbox's own token cannot")
      const profile = now.profiles.get(claims.profile)
      if (!profile) throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
      let body: Record<string, unknown>
      try {
        body = (await request.json()) as Record<string, unknown>
        if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
      } catch {
        return json({ error: 'the body is { "audience": "<who the token is for>" }' }, 400)
      }
      const input = { audience: typeof body.audience === "string" ? body.audience : "", person: claims.owner, profile: profile.base || profile.name, sandbox: claims.sandbox }
      const why = identityRefusal(input)
      if (why) return json({ error: why }, 400)
      if (body.alg !== undefined && body.alg !== "EdDSA" && body.alg !== "ES256") return json({ error: 'alg is "EdDSA" (the default) or "ES256" (the default for AWS STS)' }, 400)
      // AWS STS takes no EdDSA: its tokens are ES256 (sandbox-identity.ts, algFor).
      const identityKey = getOidcKey(algFor(input.audience, body.alg))
      // Only a sandbox that is still there. The person is the one the edge's token was signed
      // for: its maker at boot, or someone let in to it since (plugins/aws, admit).
      const found = (await sandboxesOf(profile)).find((one) => one.name === claims.sandbox)
      if (!found) throw new Refused(403, `${claims.sandbox} is no longer a sandbox of profile ${claims.profile}`)
      // One made for a delegator (core/delegation.ts) has that delegation's identity and no other:
      // its maker's edge token gets it; anyone else's, or a delegation that can't be read, nothing.
      // It never falls back to a person's.
      const stored = delegationOfRecord(found as { plugins?: SandboxPlugins })
      if (stored !== undefined && stored !== null) {
        const delegation: Delegation | undefined = delegationFrom(stored)
        if (!delegation) throw new Refused(403, `${claims.sandbox} was made for a delegation its identity can't carry, so it has no identity to sign`)
        if (claims.owner !== account(found.owner || "")) throw new Refused(403, `${claims.sandbox} was made for ${delegation.delegator} (for ${delegation.onBehalfOf}): only that delegation's identity is signed for it, not ${claims.owner}'s`)
        // A delegator the profile no longer trusts gets nothing more for what it made.
        if (!Object.keys(profile.delegators ?? {}).includes(delegation.delegator)) throw new Refused(403, `${delegation.delegator} is no longer a delegator of profile ${claims.profile}, so ${claims.sandbox} has no identity to sign`)
        return json(signIdentityToken({ ...input, issuer: issuerOf(request), boot: claims.bootId, delegation }, identityKey))
      }
      // The edge token outlives a place on the team (days): whoever it names must still be on the
      // profile, by the same rule sign-in uses, every time.
      if (profile.auth?.knows && !profile.auth.knows(claims.owner)) throw new Refused(403, `${claims.owner} may not use profile ${claims.profile}${((why) => (why ? ` (${why})` : ""))(profile.auth.barred?.(claims.owner))}, so no identity is signed for them`)
      const emails = profile.auth?.emailsOf?.(claims.owner) ?? []
      return json(signIdentityToken({ ...input, issuer: issuerOf(request), boot: claims.bootId, emails }, identityKey))
    }
    // A sandbox's secrets, from the one store the profile keeps them in: asked for by the sandbox's
    // edge with its own token, which names them (control/sandbox-secrets.ts). Never by a person.
    if (path === "/v1/sandbox/secrets") {
      if (request.method !== "POST") return json({ error: `${request.method} ${path}: POST only` }, 405)
      const token = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
      if (!token) throw new Refused(401, "a sandbox's secrets are fetched with the edge's token (Authorization: Bearer $SBX_EDGE_TOKEN)")
      const claims = verifySandboxToken(token, getSigningKey())
      let names: ReadonlyArray<string> | undefined
      try {
        const raw = await request.text()
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {}
        if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error("not an object")
        if (body.names !== undefined) {
          if (!Array.isArray(body.names) || body.names.length > 100 || body.names.some((one) => typeof one !== "string")) throw new Error("names")
          names = body.names as string[]
        }
      } catch {
        return json({ error: 'the body is {} for every secret the edge is given, or { "names": ["<a secret it is given>", ...] }' }, 400)
      }
      const profile = claims ? now.profiles.get(claims.profile) : undefined
      const found = claims && profile?.secretStore ? (await sandboxesOf(profile)).find((one) => one.name === claims.sandbox) : undefined
      const delegation = found ? delegationOfRecord(found as { plugins?: SandboxPlugins }) : undefined
      const answer = await answerSecretFetch({
        claims,
        profile: profile
          ? {
              name: profile.name,
              ...(profile.secretStore ? { store: profile.secretStore } : {}),
              ...(profile.auth?.knows ? { knows: profile.auth.knows } : {}),
              delegators: Object.keys(profile.delegators ?? {}),
            }
          : null,
        sandbox: found ? { ...(found.owner ? { owner: found.owner } : {}), status: found.status, sleptAt: (found as { sleptAt?: number | null }).sleptAt ?? null, createdAt: (found as { createdAt?: number | null }).createdAt ?? null, edgeBoot: edgeBootOf(found as { plugins?: SandboxPlugins }), ...(delegation !== undefined && delegation !== null ? { delegator: delegationFrom(delegation)?.delegator ?? "a delegation that can't be read" } : {}) } : null,
        ...(names ? { names } : {}),
      })
      // Which secrets went where, never what they hold.
      if (claims) {
        const gave = Object.keys(answer.body.secrets ?? {})
        say(`sandbox secrets: ${claims.profile}/${claims.sandbox} (${claims.owner || "no one"}'s edge): ${answer.status === 200 ? `gave ${gave.length ? gave.join(", ") : "none"}${answer.body.missing?.length ? `; not kept: ${answer.body.missing.join(", ")}` : ""}${answer.body.refused ? `; refused: ${Object.keys(answer.body.refused).join(", ")}` : ""}` : `refused (${answer.status}): ${answer.body.error}`}`)
      }
      return json(answer.body, answer.status)
    }
    // An operation of the API, at its route.
    const routed = routeOf(ops(), request.method, path)
    if (routed && "allowed" in routed) return json({ error: `${request.method} ${path}: ${[...new Set(routed.allowed)].join(" or ")} only` }, 405)
    if (routed) {
      try {
        const input = await inputOf(routed.op, routed.binding, routed.params, request, url)
        const result = await routed.op.run({ kit, asked: { request } }, input)
        return json(result, routed.binding.status ?? 200)
      } catch (cause) {
        if (cause instanceof OpError) return json(cause.body ?? { error: cause.message }, cause.status)
        throw cause
      }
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
        if (claims.use) throw new Refused(403, `a token for the ${claims.use} has no board: the sandbox uses its own (/run/sbx/token)`)
        if (claims.profile !== profileName) {
          throw new Refused(403, `sandbox board token is for profile ${claims.profile}, not ${profileName}`)
        }
        const why = claims.owner ? profile.auth?.barred?.(claims.owner) : undefined
        if (why) throw new Refused(403, `${claims.sandbox} has no board here any more: ${why}`)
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
      if (claims.use) throw new Refused(403, `a token for the ${claims.use} runs no commands: the sandbox uses its own (/run/sbx/token)`)
      // /v1/run answers as the command goes, for one that takes minutes (waking a child).
      if (path !== "/v1/call" && path !== "/v1/run") throw new Refused(403, "a sandbox runs its commands with POST /v1/call or /v1/run, and nothing else")
      const profile = now.profiles.get(claims.profile)
      if (!profile) throw new Refused(404, `this control plane has no profile called ${claims.profile}`)
      if (body.profile !== undefined && body.profile !== claims.profile) throw new Refused(403, `a sandbox of ${claims.profile} runs commands in its own profile only`)
      const why = claims.owner ? profile.auth?.barred?.(claims.owner) : undefined
      if (why) throw new Refused(403, `${claims.sandbox} runs nothing here any more: ${why}`)
      const who: Caller = { profile, identity: null, person: {} }
      const words = argv()
      const ownWords = words.includes("--") ? words.slice(0, words.indexOf("--")) : words
      const cmdWord = wordsOf(ownWords)[0] ?? ""
      if (ownWords.some((word) => PROFILE_FLAG.test(word))) throw new Refused(400, "a sandbox's command names no profile")
      // Which of the profile's providers a child is made on is the sandbox's to choose; nothing else.
      if (cmdWord !== "spawn" && ownWords.some((word) => word === "--provider" || word.startsWith("--provider="))) throw new Refused(400, "a sandbox's command names no provider, but for the child it spawns")
      const canSpawn = (profile.settings.maxDepth ?? 0) > 0
      const canSelfResize = profile.settings.selfResize === true
      const childCmd = canSpawn && (cmdWord === "run" || cmdWord === "sleep" || cmdWord === "up")
      if (childCmd) {
        const refusal = childCommandRefusal(wordsOf(words))
        if (refusal) throw new Refused(400, refusal)
      }
      const allowedSpawnCmd = canSpawn && (cmdWord === "spawn" || cmdWord === "children" || cmdWord === "rm" || childCmd)
      const allowedResizeCmd = canSelfResize && ownResize(words, claims.sandbox)
      const allowed = profile.plugins.flatMap((plugin) => plugin.commands ?? []).filter((one) => one.sandbox)
      const theirs = allowed.filter((one) => one.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.name.length - a.name.length)[0]
      if (!theirs && !allowedSpawnCmd && !allowedResizeCmd && !ownWake(words, claims.sandbox)) {
        if (cmdWord === "resize") {
          throw new Refused(
            403,
            canSelfResize
              ? `a sandbox may only run \`sbx resize\` for itself (${claims.sandbox})`
              : `resizing from inside a sandbox is disabled for profile ${profile.name} (set [sandbox] self_resize = true in its config to enable)`,
          )
        }
        throw new Refused(
          403,
          `a sandbox may run only \`sbx wake\` for itself${allowed.map((one) => `, \`sbx ${one.name}\``).join("")}${canSpawn ? ", `sbx spawn`, `sbx children`, `sbx rm`, and `sbx run`, `sbx sleep` and `sbx up` for a sandbox it spawned" : ""}${canSelfResize ? ", `sbx resize` (for itself)" : ""} in profile ${profile.name}`,
        )
      }
      const env = {
        ...(allowedSpawnCmd || allowedResizeCmd ? { SBX_SERVED: "1", SBX_USER: claims.owner ?? "" } : {}),
        SBX_SANDBOX_CALLER: JSON.stringify({ profile: claims.profile, sandbox: claims.sandbox, owner: claims.owner }),
      }
      if (path === "/v1/run") return run(who, words, stdin, request.signal, env)
      const done = await complete(who, words, stdin, env)
      if (done.exit === 0 && CHANGES_SANDBOXES.test(cmdWord)) invalidateSandboxCache(who.profile.name)
      return json(done)
    }
    const skipPerson = (path === "/v1/run" || path === "/v1/call") && NO_SETTINGS_COMMANDS.has(leadingCommand(body))
    const baseWho = await askingFor(argv(), body.profile, (one) => caller(request, one, { needPersonSettings: !skipPerson }))
    const reqCtx = body.context !== undefined && body.context !== null ? parseContext(body.context, "request context") : undefined
    if (reqCtx && baseWho.identity && !baseWho.identity.admin && !baseWho.identity.delegatedBy) {
      throw new Refused(403, "Only admins or trusted delegators may pass request context.")
    }
    const who: Caller = reqCtx ? { ...baseWho, requestContext: { ...(baseWho.requestContext ?? {}), ...reqCtx } } : baseWho
    if (path === "/v1/run") return run(who, argv(), stdin, request.signal)
    if (path === "/v1/call") return json(await finish(who, argv(), stdin, { signal: request.signal }))
    return json({ error: `there is nothing at POST ${path}: see GET /v1` }, 404)
  }

  const server = Bun.serve<SocketData, never>({
    hostname: options.host,
    port: options.port,
    idleTimeout: 255,
    maxRequestBodySize: MOST_CARRIED,
    fetch: async (request, bun) => {
      try {
        const answer = await handle(request, (data, headers) => bun.upgrade(request, { data, ...(headers ? { headers } : {}) }), bun.requestIP(request)?.address)
        return (answer && answered(request, answer)) as Response
      } catch (cause) {
        if (cause instanceof Refused) return answered(request, json({ error: cause.message }, cause.status))
        if (cause instanceof TooLarge) return answered(request, json({ error: cause.message }, 413))
        return answered(request, json({ error: text(cause) }, 500))
      }
    },
    websocket: {
      // None of Bun's, which drops what is over it: slow-reader.ts has the limit.
      backpressureLimit: 0,
      // A way in this process carries: what comes from the client goes to the sandbox's port, and back.
      // The gateway's own sockets (an app's, in a browser) are the gateway's to carry.
      open(socket) {
        if ("gateway" in socket.data) return gate.socket.open(socket as ServerWebSocket<GatewaySocket>)
        const carried = socket as ServerWebSocket<Carried>
        const carry = carries.get(carried.data.id)
        if (!carry) return carried.close(1011, "gone")
        if (!stillTheirs(carry.of)) {
          dropCarry(carried.data.id)
          return carried.close(1008, "not open to you any more")
        }
        if (carry.idle) clearTimeout(carry.idle)
        carry.connections++
        carry.sockets.add(carried)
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
        upstream.onmessage = (event) => passOn(carried, upstream, event.data as string | ArrayBuffer, carry.bridged)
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
      drain(socket) {
        drained(socket, socket.data.upstream)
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
        carry.sockets.delete(carried)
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
      clearInterval(watching)
      reads.stop()
      clearInterval(rolesTimer)
      webhookWork.stop()
      keptWebhooks?.close()
      keptWebhooks = undefined
      runs?.stop()
      clearInterval(dashboardSnapshots)
      unsubPerson()
      carries.forEach((_carry, id) => dropCarry(id))
      gate.stop()
      sessions.stop()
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
