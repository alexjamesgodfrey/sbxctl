/**
 * Configuration. A profile is one work context: a sandbox provider, a list of plugins and a few
 * sizing settings. Profiles come from two places:
 *
 *   ~/.config/sbx/                yours: `sbxctl.config.ts` (config as code) or `config.toml`
 *   <repo>/.sbxctl/               a repo's, shared by everyone who clones it: `config.ts` or
 *                                 `config.toml` (see repo.ts)
 *
 * A repo's profile usually `extends` one of yours: the provider, the network and the credentials
 * stay on your machine under a name the repo only refers to, and the repo adds what is the same
 * for everyone (setup, panes, ports, the sleep rule).
 */
import { existsSync } from "node:fs"
import { join } from "node:path"
import { CONFIG_DIR, gitGlobal, isRepo, isRepoSpec } from "./host.ts"
import { PROFILE_NAME_RULE, PROFILE_RE } from "./names.ts"
import { currentSandboxRequestContext, envOf } from "./context.ts"
import { delegationOfContext } from "./delegation.ts"
import { isGitCloneMode, type CoreSettings, type GitCloneMode, type ProfileSchedule, type PublishedPort, type SandboxPlugin } from "./plugin.ts"
import { validateConfigTags, type Tags } from "./tags.ts"
import { validateWelcomeScript, validateWelcomeStarter } from "../plugins/welcome/starters.ts"
import { SbxError, type ProviderDefinition } from "./provider.ts"
import type { AuthProvider, DelegatorConfig } from "./auth.ts"
import type { CronProvider } from "./cron-provider.ts"
import { controlOff, served, servedUser } from "./served.ts"
import { me } from "./shared.ts"
import { servedSettings } from "./person-settings.ts"
import { controlProvider, type Control } from "../control/provider.ts"
import type { StateProvider } from "./state-provider.ts"
import type { Catalog } from "./stored-profiles.ts"
import { withSecretStore, type SandboxSecretStore } from "../secrets/store.ts"
import { DEFAULT_PLUGIN_POLICY, ensureSelfPlugin, type PluginPolicy } from "./external-plugins.ts"
import { findRepo, knownAs, knownRepos, originOf, reposDefining, touch, trustOf, type RepoSource } from "./repo.ts"

export interface ProfileConfig {
  readonly name: string
  /** The profile whose accounts and credentials it uses: itself, or the one it extends. */
  readonly base: string
  /** The base profile's files on the broker host: your setup scripts, certificates. */
  readonly dir: string
  /** The provider its sandboxes run on. Where a profile has several, the one a new sandbox is
   * made on unless another is named (`sbx up NAME --provider X`); see `onProvider`. */
  readonly provider: ProviderDefinition
  /** Every provider a sandbox of the profile can be made on: its own first. Left out: only that one. */
  readonly providers?: ReadonlyArray<ProviderDefinition>
  readonly plugins: ReadonlyArray<SandboxPlugin>
  readonly settings: CoreSettings
  /** Where its sandboxes are kept for everyone who uses the profile: its state provider. */
  readonly state?: StateProvider
  /** It has a state provider: everyone who uses the profile sees and wakes the same sandboxes. */
  readonly shared: boolean
  /** The one store of its sandbox secrets (`[sandbox_secrets] store`, secrets/store.ts): where
   * they are kept in place of a copy with each provider, and fetched from by each sandbox's edge
   * through the control plane. Where the profile is used through its control plane, it is the
   * control plane's to read and write, and only said here. */
  readonly secretStore?: SandboxSecretStore
  /** Where that store would be, while the profile does not use it yet: `sbx secret migrate
   * --keep-copies` fills it before it is turned on, so that no sandbox finds it empty. */
  readonly secretStoreAt?: SandboxSecretStore
  /** What wakes its sandboxes on their schedules with nobody's machine on: its cron provider. */
  readonly cron?: CronProvider
  /** Who may use it through a control plane (`sbx serve`), and how they sign in: its auth provider. */
  readonly auth?: AuthProvider
  /** Config-file-only Ed25519 service callers allowed to submit delegated requests (`[auth.delegators.<name>]`). */
  readonly delegators?: Readonly<Record<string, DelegatorConfig>>
  /**
   * Its control plane, on a machine that uses it through one: `provider` and `providers` are then
   * the ones the control plane has, reached through it, and its sandboxes are everyone's. Not set
   * where the profile is used with its own credentials: on the control plane itself, and with
   * SBX_CONTROL=off.
   */
  readonly control?: Control
  /** Its gateway ([gateway]): its sandboxes' published ports served by its control plane, to
   * whoever signs in there and may use the profile. */
  readonly gateway?: Gateway
  /**
   * How a person signs in with a browser at its control plane's own address: its [gateway]
   * domain and client_id, whether or not the gateway serves its sandboxes. For pages of the
   * control plane itself: the dashboard, and the OAuth server MCP clients sign people in with.
   */
  readonly browserSignIn?: Gateway
  /** Its control plane as the config names it, in use or not, and its providers as they are
   * without one: what a profile that builds on this one starts from. */
  readonly direct?: { readonly control?: Control; readonly providers: ReadonlyArray<ProviderDefinition> }
  /** The config file that defines it. */
  readonly source: string
  /** The repo whose config defines it, if one does. */
  readonly repo?: string
  /** Your own settings for it that were left out ("section.key"): in a shared repo profile,
   * everything but what only touches your machine. */
  readonly ignored?: ReadonlyArray<string>
  /** Settings that personal settings may not overwrite ("section.key", "section.*", "*"). */
  readonly locked?: ReadonlyArray<string>
}

/** A profile's settings, each with where its value comes from (`sbx profile settings`). */
export interface ProfileSettings {
  readonly source: string
  readonly repo?: string
  readonly shared: boolean
  /** Your own settings that are left out ("section.key"). */
  readonly ignored: ReadonlyArray<string>
  /** Settings that personal settings may not overwrite ("section.key", "section.*", "*"). */
  readonly locked?: ReadonlyArray<string>
  readonly sections: ReadonlyArray<{
    /** "" for the profile's top level (shared, extends). */
    readonly name: string
    readonly entries: ReadonlyArray<{ readonly key: string; readonly value: unknown; readonly from: string; readonly changeable: boolean; readonly locked?: boolean }>
  }>
}

/** A TOML document as parsed. */
type Section = Record<string, any>

/** One resolved external plugin entry for a profile, with its owning layer and base directory. */
export interface ExternalPluginEntry {
  readonly name: string
  readonly raw: unknown
  readonly from: string
  readonly baseDir: string
}

/** Options controlling whether external plugins are preloaded when reading configuration. */
export interface LoadOptions {
  /** `"none"` (default): preload lazily via `root.preloadProfile(name)`; `"cached"`: load only local + already-cached remote plugins (no network/writes); `"all"`: preload every profile's plugins. */
  readonly preload?: "none" | "cached" | "all"
  /** On a control plane's own machine: what its database keeps, over the file (control/host-catalog.ts). */
  readonly kept?: Catalog
}

export interface Root {
  readonly path: string
  readonly defaultProfile: string
  readonly names: ReadonlyArray<string>
  /** One profile, resolved. Throws an SbxError saying what is missing. */
  readonly profile: (name: string) => ProfileConfig
  /** Preload external plugins declared for `name` (no-op for config-as-code or profiles without external plugins). */
  readonly preloadProfile?: (name: string, options?: { readonly cachedOnly?: boolean }) => Promise<void>
  /** Preload external plugins declared in `[defaults.plugins.*]` (for control planes with no `[profiles.*]` yet). */
  readonly preloadDefaults?: (options?: { readonly cachedOnly?: boolean }) => Promise<void>
  /** Merged external plugin declarations for `name` (with per-plugin `baseDir` and layer `from`). */
  readonly externalPlugins?: (name: string) => ReadonlyArray<ExternalPluginEntry>
  /** Resolved `[plugin_policy]` for `name` (respecting `locked` and layering). */
  readonly pluginPolicy?: (name: string) => PluginPolicy
  /** A `config.toml` as parsed, for a repo's `config.toml` to build on. */
  readonly toml?: Section
  /** The repo config in effect in this directory. */
  readonly repo?: RepoSource
  /** A repo config found in this directory that this machine was not told to trust. */
  readonly untrusted?: RepoSource
  /** Each setting with where it comes from; only for profiles in a `config.toml`. */
  readonly describe?: (name: string) => ProfileSettings
  /** Profiles a control plane handed this machine (`sbx login`), by name: the control plane's address. */
  readonly handed?: Readonly<Record<string, string>>
  /** Profiles of a control plane that this person, an admin of it, manages and may not use: open to others only. */
  readonly notOpen?: Readonly<Record<string, { readonly url: string; readonly open: ReadonlyArray<string> }>>
}

export { PROFILE_RE } from "./names.ts"
const PANE_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$/
const PORT_NAME_RE = /^[a-z][a-z0-9-]{0,23}$/
const GATEWAY_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/

/** A profile's gateway: its control plane serves the sandboxes' published ports to people who sign in. */
export interface Gateway {
  /** The control plane's own name: sandboxes are at https://<sandbox>.<domain>. */
  readonly domain: string
  /** The OpenID client a browser signs in with, at the profile's issuer. "" for a public one. */
  readonly clientId: string
  /** Serve to anyone on the internet, with no sign-in: for apps that authenticate on their own. */
  readonly public?: boolean
  /** "subdomain": a port is at https://<port>.<sandbox>.<domain>; otherwise (flat) at
   * https://<sandbox>.<domain> and https://<sandbox>--<port>.<domain>. */
  readonly hosts?: "flat" | "subdomain"
  /** Who may open them: the profile's people, by a token made out to `clientId`. Only where
   * the profile's [auth] is (its control plane). */
  readonly auth?: AuthProvider
}

type Panes = Readonly<Record<string, ReadonlyArray<{ readonly label: string; readonly command: string }>>>

/** A profile as written in config as code. Everything but the provider has a default. */
export interface ProfileInput {
  /**
   * Build on another profile: it gives the provider and its plugins, and this one adds plugins
   * (one with the same id replaces the base's) and settings. In a repo's config it names a
   * profile each person has in their own `~/.config/sbx`.
   */
  readonly extends?: string
  /** Keep the sandboxes in this store, so that everyone using the profile sees and can wake the
   * same ones: `awsState({ table })`, `cloudflareState({ accountId, token })`. Without one, a
   * profile's sandboxes are known only to the machine that made them. */
  readonly state?: StateProvider
  /** No longer used: a profile is shared when it has a `state`. `true` without one is refused. */
  readonly shared?: boolean
  /** Keep every sandbox secret in this one store, and nowhere else: `awsSecretStore({ region })`.
   * Each sandbox's edge fetches what it needs from the control plane, which alone reads the store;
   * no provider is given a copy. Needs a control plane. */
  readonly secretStore?: SandboxSecretStore
  /** Where it would be, before the profile uses it (`sbx secret migrate --keep-copies`). */
  readonly secretStoreAt?: SandboxSecretStore
  /** Run `sbx wake --due` for the profile every minute, somewhere that is always on:
   * `modalCron({ ... })`. Set up once with `sbx cron setup`; needs a `state`. */
  readonly cron?: CronProvider
  /** Who may use the profile through a control plane, and how they sign in: `oidc({ ... })`. */
  readonly auth?: AuthProvider
  /** Trusted Ed25519 delegators (`[auth.delegators.<name>]`). */
  readonly delegators?: Readonly<Record<string, DelegatorConfig>>
  /** Where the profile's control plane is: an `sbx serve` that has its credentials. With it, a
   * person's machine needs none of them, only a sign-in there (`sbx login`). */
  readonly control?: Control
  /** Serve the sandboxes' published ports at https://<sandbox>.<domain> from the control plane. */
  readonly gateway?: Gateway
  /** How a browser signs in at the control plane's own address (its dashboard, MCP clients' OAuth); the gateway's when it has one. */
  readonly browserSignIn?: Gateway
  readonly provider?: ProviderDefinition
  /**
   * More providers a sandbox of this profile can be made on, next to `provider`, which stays the
   * one a new sandbox gets unless another is named. A sandbox stays on the one it was made on.
   */
  readonly providers?: ReadonlyArray<ProviderDefinition>
  /** Falsy entries are skipped, so `condition && plugin()` works. */
  readonly plugins?: ReadonlyArray<SandboxPlugin | false | null | undefined>
  readonly cpu?: number
  readonly memoryMiB?: number
  /** How long the provider lets an instance run; a sandbox puts itself to sleep shortly before it. */
  readonly timeoutHours?: number
  readonly idleMinutes?: number
  readonly keepSnapshots?: number
  readonly region?: string
  readonly gpu?: string
  readonly runtime?: "gvisor" | "vm"
  readonly visibility?: "profile" | "owner"
  /** Default tags seeded onto new sandboxes of this profile and shown on the dashboard; `""` clears an inherited default, and per-sandbox `sbx tag` wins. */
  readonly tags?: Readonly<Record<string, string>>
  readonly maxDepth?: number
  readonly maxChildren?: number
  /** Commit author inside sandboxes (default: this host's `git config --global`), and repo clone mode (`full`, `thin`, `blobless`). */
  readonly git?: { readonly name?: string; readonly email?: string; readonly clone?: GitCloneMode }
  readonly welcome?: { readonly enabled?: boolean; readonly prompt?: string; readonly starter?: string; readonly script?: string }
  /** Main repo for `sbx up NAME` without --repo: "owner/name" or a git URL. In a repo's config
   * the default is that repo. */
  readonly repo?: string
  /** True: that repo's own `.sbxctl/setup.sh` runs in the sandboxes, as it does in a profile of
   * the repo's own config that you trusted. For a repo's config used without a checkout. */
  readonly repoSetup?: boolean
  /** Where a sandbox's own sbx reaches the control plane (`[control] sandbox_url`), when that is
   * not `control.url`: on the control plane itself, its address as sandboxes reach it. */
  readonly sandboxControlUrl?: string
  /** True: every wake starts from the profile's image, as a new sandbox does, and not from the
   * snapshot the last one left: for a sandbox that wakes to run the profile's start command. */
  readonly fresh?: boolean
  /** True: allow a sandbox to resize itself from inside via its own `sbx resize` (through the control plane; default false). */
  readonly selfResize?: boolean
  /** A new sandbox for each run of the start command, on a cron line ([schedule]). */
  readonly schedule?: ProfileSchedule
  readonly endpoint?: CoreSettings["endpoint"]
  /** Repos cloned next to it into /work. */
  readonly repos?: ReadonlyArray<string>
  /** Per repo (its directory name under /work): terminals started on every boot. */
  readonly repoPanes?: Panes
  /** Dockerfile commands for the sandbox image, e.g. `"RUN apt-get install -y musl-tools"`:
   * slow installs every new sandbox would otherwise repeat in its setup script. */
  readonly image?: ReadonlyArray<string>
  /** Allow ad-hoc per-task custom images (`[image] ad_hoc`, default true). */
  readonly adHocImages?: boolean
  /** Allowed S3 buckets or bucket/prefix entries (`[mounts] s3_allow`). */
  readonly s3Allow?: ReadonlyArray<string>
  /** Ports people open from outside a sandbox, e.g. a dev server: `{ name: "web", port: 3000 }`. */
  readonly ports?: ReadonlyArray<PublishedPort>
  /** What differs in the sandboxes `sbx preview` makes, one per branch. */
  readonly preview?: { readonly idleMinutes?: number; readonly repoPanes?: Panes; readonly ports?: ReadonlyArray<PublishedPort>; readonly wakeUrl?: string }
}

export interface ConfigInput {
  readonly defaultProfile?: string
  /** Shared by every profile; a profile's own values win, and its plugins are added after these. */
  readonly defaults?: ProfileInput
  readonly profiles: Readonly<Record<string, ProfileInput>>
}

export const defineConfig = (config: ConfigInput): ConfigInput => config

export const profileDir = (name: string) => join(CONFIG_DIR, "profiles", name)

const MAX_PROFILE_CACHE = 128

export type MemoizedProfile = ((name: string) => ProfileConfig) & { readonly clear: () => void }

/**
 * Memoize `root.profile(name)` per Root instance, keyed by name + dynamic caller context
 * (`me()`, `served()`, `controlOff()`, and any served person's settings) so repeated lookups
 * avoid reconstructing plugins/providers while staying isolated across concurrent users/settings.
 */
export const memoizeProfile = (resolve: (name: string) => ProfileConfig): MemoizedProfile => {
  const cache = new Map<string, ProfileConfig>()
  const fn = (name: string) => {
    const isServed = served()
    const key = isServed
      ? `${name}\x00${me()}\x001\x00${controlOff() ? "1" : "0"}\x00${JSON.stringify(servedSettings(name) ?? null)}`
      : `${name}\x00${me()}\x000\x00${controlOff() ? "1" : "0"}`
    const hit = cache.get(key)
    if (hit) return { ...hit, settings: structuredClone(hit.settings) }
    const value = resolve(name)
    if (cache.size >= MAX_PROFILE_CACHE) cache.clear()
    cache.set(key, value)
    return { ...value, settings: structuredClone(value.settings) }
  }
  return Object.assign(fn, { clear: () => cache.clear() })
}

/** Where a profile comes from, and what it is built on. */
export interface Origin {
  /** The config file that defines it. */
  readonly source?: string
  /** The repo whose config defines it. */
  readonly repo?: string
  /** The resolved profile it extends (config as code). */
  readonly base?: ProfileConfig
  /** The name of the profile it extends, when its settings are already merged in (config.toml). */
  readonly baseName?: string
  /** Your own settings that were left out. */
  readonly ignored?: ReadonlyArray<string>
  /** Settings that personal settings may not overwrite. */
  readonly locked?: ReadonlyArray<string>
}

const checkedPanes = (refuse: (message: string) => never, panes: Panes, what = "") => {
  for (const [repo, list] of Object.entries(panes)) {
    if (!Array.isArray(list)) refuse(`${what}panes of repo ${repo} must be a list of { label, command }, got ${JSON.stringify(list)}`)
    for (const pane of list) {
      if (!PANE_LABEL_RE.test(String(pane?.label ?? "")) || !String(pane?.command ?? "").trim()) {
        refuse(`${what}panes of repo ${repo} need a label (letters, digits, - and _) and a command, got ${JSON.stringify(pane)}`)
      }
    }
  }
  return Object.fromEntries(Object.entries(panes).map(([repo, list]) => [repo, list.map((p) => ({ label: p.label, command: p.command.trim() }))]))
}

export const DOCKERFILE_RE = /^(RUN|ENV|WORKDIR|ARG|SHELL|USER) /
export const checkedImage = (refuse: (message: string) => never, commands: ReadonlyArray<string>) => {
  if (!Array.isArray(commands)) refuse(`image must be a list of Dockerfile commands, got ${JSON.stringify(commands)}`)
  const out: string[] = []
  for (const command of commands) {
    // No COPY or ADD: the image is built by the provider, without any files of yours.
    if (typeof command !== "string" || command.includes("\0") || !DOCKERFILE_RE.test(command.trim())) {
      refuse(`an image command starts with RUN, ENV, WORKDIR, ARG, SHELL or USER, got ${JSON.stringify(command)}`)
    }
    out.push(command.trim())
  }
  return out
}

/** Fill in defaults and check what can be checked without talking to anything. */
/** Every provider a sandbox of the profile can be made on, its own (the default) first. */
export const providersOf = (profile: Pick<ProfileConfig, "provider" | "providers"> | undefined): ReadonlyArray<ProviderDefinition> =>
  profile ? (profile.providers?.length ? profile.providers : [profile.provider]) : []

/**
 * The profile as one of its providers runs it: the same profile, with `provider` the one named.
 * Without a name, as it is. Everything that works on a sandbox works on the profile this gives
 * for the sandbox's provider.
 */
export const onProvider = (profile: ProfileConfig, name: string | undefined): ProfileConfig => {
  if (name === undefined || name === profile.provider.name) return profile
  const all = providersOf(profile)
  const chosen = all.find((p) => p.name === name)
  if (!chosen) throw new SbxError({ message: `profile ${profile.name} has no provider called ${name}: it has ${all.map((p) => p.name).join(", ")}` })
  return { ...profile, provider: chosen, providers: all }
}

export const resolveProfile = (name: string, input: ProfileInput, defaults: ProfileInput = {}, origin: Origin = {}): ProfileConfig => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }
  if (!PROFILE_RE.test(name)) refuse(`profile names are ${PROFILE_NAME_RULE}`)
  const base = origin.base
  // A base that is used through its control plane: this one builds on its providers as they are.
  const baseProviders = base?.direct?.providers ?? providersOf(base)
  const own = input.provider ?? defaults.provider ?? baseProviders[0] ?? refuse("needs a sandbox provider, e.g. provider: modal({ profile: \"...\" })")
  // Its own first, then the others it names, then the base's: one of each name.
  const direct: ProviderDefinition[] = []
  for (const one of [own, ...(input.providers ?? defaults.providers ?? []), ...baseProviders]) {
    if (one?.kind !== "provider") refuse("providers is a list of sandbox providers, such as [nitro({ region: \"us-west-2\" })]")
    if (!direct.some((p) => p.name === one.name)) direct.push(one)
  }
  const given: Control | undefined = input.control ?? defaults.control ?? base?.direct?.control
  if (given !== undefined && typeof given?.url !== "string") refuse('control is where the profile\'s control plane is: { url: "https://..." }')
  // Through its control plane, unless this is the control plane's own sbx, or it is switched off.
  const control = given?.url && !served() && !controlOff() ? given : undefined
  const secretStore: SandboxSecretStore | undefined = input.secretStore ?? defaults.secretStore ?? base?.secretStore
  if (secretStore !== undefined && secretStore?.kind !== "sandbox-secrets") refuse("secretStore is the one store of sandbox secrets, such as awsSecretStore({ region })")
  // Where the profile's credentials are, its providers keep no secret: the store does. Through a
  // control plane, the control plane does that.
  const stored = secretStore ? direct.map((one) => withSecretStore(one, secretStore)) : direct.map((one) => one.unstored ?? one)
  let providers: ProviderDefinition[] = stored
  if (control) {
    try {
      providers = direct.map((one) => controlProvider(one.unstored ?? one, control, name))
    } catch (cause) {
      refuse(`[control] url: ${(cause as Error).message}`)
    }
  }
  const provider = providers[0]!
  const pick = <K extends keyof ProfileInput>(key: K) => input[key] ?? defaults[key]
  const from = <K extends keyof CoreSettings>(key: K): CoreSettings[K] | undefined => base?.settings[key]

  // A plugin of this profile replaces the base's plugin of the same id, in its place.
  const plugins: SandboxPlugin[] = [...(base?.plugins ?? [])]
  for (const plugin of [...(defaults.plugins ?? []), ...(input.plugins ?? [])]) {
    if (!plugin) continue
    const at = base ? plugins.findIndex((p) => p.id === plugin.id) : -1
    if (at >= 0) plugins[at] = plugin
    else plugins.push(plugin)
  }

  const repoPanes = checkedPanes(refuse, { ...from("repoPanes"), ...defaults.repoPanes, ...input.repoPanes })
  const preview = { ...from("preview"), ...defaults.preview, ...input.preview }
  const checkedPorts = (ports: ReadonlyArray<PublishedPort>, what = ""): PublishedPort[] => {
    if (!Array.isArray(ports)) refuse(`${what}ports must be a list of { name, port }, got ${JSON.stringify(ports)}`)
    for (const p of ports) {
      if (!PORT_NAME_RE.test(String(p?.name ?? "")) || !Number.isInteger(p?.port) || p.port < 1 || p.port > 65535) {
        refuse(`a ${what}port needs a name (lowercase letters, digits and dashes) and a port number, got ${JSON.stringify(p)}`)
      }
    }
    if (new Set(ports.map((p) => p.name)).size !== ports.length || new Set(ports.map((p) => p.port)).size !== ports.length) refuse(`two ${what}ports have the same name or number`)
    return ports.map((p) => ({ name: p.name, port: p.port, ...(p.serve === false ? { serve: false } : {}), ...(Number.isInteger(p.local) ? { local: p.local! } : {}), ...(typeof p.enter === "string" && p.enter.trim() ? { enter: p.enter } : {}), ...(p.wildcard === true ? { wildcard: true } : {}) }))
  }

  const git = { ...defaults.git, ...input.git }
  const gitClone = git.clone ?? from("git")?.clone ?? "full"
  if (!isGitCloneMode(gitClone)) refuse(`git.clone is "full", "thin" or "blobless", not ${JSON.stringify(gitClone)}`)
  const welcome = { ...defaults.welcome, ...input.welcome }
  const region = pick("region") ?? from("region")
  const gpu = pick("gpu") ?? from("gpu")
  const runtime = pick("runtime") ?? from("runtime")
  const repo = pick("repo") ?? from("repo") ?? (origin.repo ? originOf(origin.repo) : undefined)
  const repos = pick("repos") ?? from("repos") ?? []
  if (!Array.isArray(repos)) refuse(`repos must be a list, got ${JSON.stringify(repos)}`)
  if (repo !== undefined && !isRepo(repo)) refuse(`a repo is "owner/name" or a git URL, not ${JSON.stringify(repo)}`)
  for (const spec of repos) {
    if (!isRepoSpec(spec)) refuse(`a repo in repos is "owner/name" or a git URL, with #BRANCH for a branch of its own, not ${JSON.stringify(spec)}`)
  }
  const baseName = base?.base ?? origin.baseName ?? name
  const kept: StateProvider | undefined = pick("state") ?? base?.state
  if (kept !== undefined && kept?.kind !== "state") refuse("state is a state provider, such as awsState({ table }) or cloudflareState({ accountId, token })")
  // Through a control plane the sandboxes are read from it, not from where it keeps them.
  const state = control ? undefined : kept
  if (pick("shared") === true && !kept) {
    refuse(
      "shared = true is now said by where the sandboxes are kept: a state provider. " +
        'In config.toml, [profiles.<name>.state] provider = "aws" (a DynamoDB table) or "cloudflare" (a D1 database); in config as code, state: awsState({ ... })',
    )
  }
  const cron: CronProvider | undefined = pick("cron") ?? base?.cron
  if (cron !== undefined && cron?.kind !== "cron") refuse("cron is a cron provider, such as modalCron({ ... })")
  const auth: AuthProvider | undefined = pick("auth") ?? base?.auth
  if (auth !== undefined && auth?.kind !== "auth") refuse("auth is an auth provider, such as oidc({ issuer, clientId, allow })")
  const delegators = { ...(base?.delegators ?? {}), ...(defaults.delegators ?? {}), ...(input.delegators ?? {}) }
  const visibility = pick("visibility") ?? from("visibility") ?? "profile"
  if (visibility !== "profile" && visibility !== "owner") refuse(`visibility is "profile" or "owner", not ${JSON.stringify(visibility)}`)
  if (defaults.tags !== undefined && (!defaults.tags || typeof defaults.tags !== "object" || Array.isArray(defaults.tags))) {
    refuse(`tags: must be a table of tag name = "value" pairs, not ${JSON.stringify(defaults.tags)}`)
  }
  if (input.tags !== undefined && (!input.tags || typeof input.tags !== "object" || Array.isArray(input.tags))) {
    refuse(`tags: must be a table of tag name = "value" pairs, not ${JSON.stringify(input.tags)}`)
  }
  let tags: Tags = {}
  try {
    tags = validateConfigTags({ ...(from("tags") ?? {}), ...(defaults.tags ?? {}), ...(input.tags ?? {}) }, "tags:")
  } catch (cause) {
    refuse(cause instanceof Error ? cause.message : String(cause))
  }
  const maxDepth = pick("maxDepth") ?? from("maxDepth") ?? 0
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > 5) refuse(`maxDepth must be an integer between 0 and 5, got ${JSON.stringify(maxDepth)}`)
  const maxChildren = pick("maxChildren") ?? from("maxChildren") ?? 4
  if (!Number.isInteger(maxChildren) || maxChildren < 0 || maxChildren > 32) refuse(`maxChildren must be an integer between 0 and 32, got ${JSON.stringify(maxChildren)}`)
  const selfResize = pick("selfResize") ?? from("selfResize")
  if (selfResize !== undefined && typeof selfResize !== "boolean") refuse(`selfResize is true or false, not ${JSON.stringify(selfResize)}`)
  const gateway: Gateway | undefined = pick("gateway") ?? base?.gateway
  if (gateway !== undefined && gateway.public !== undefined && typeof gateway.public !== "boolean") refuse(`gateway public is true or false, got ${JSON.stringify(gateway.public)}`)
  if (gateway !== undefined && gateway.hosts !== undefined && gateway.hosts !== "flat" && gateway.hosts !== "subdomain") refuse(`gateway hosts is "flat" or "subdomain", got ${JSON.stringify(gateway.hosts)}`)
  if (gateway !== undefined && (!GATEWAY_DOMAIN_RE.test(gateway.domain) || (!gateway.clientId && gateway.public !== true))) refuse(`gateway needs a domain (the control plane's own name, such as "sbx.example.com") and a client_id, got ${JSON.stringify({ domain: gateway.domain, clientId: gateway.clientId })}`)
  const browserSignIn: Gateway | undefined = gateway ?? pick("browserSignIn") ?? base?.browserSignIn
  return {
    name,
    base: baseName,
    dir: base?.dir ?? profileDir(baseName),
    provider,
    providers,
    plugins,
    ...(state ? { state } : {}),
    shared: state !== undefined || control !== undefined,
    ...(secretStore ? { secretStore } : {}),
    ...(!secretStore && (input.secretStoreAt ?? defaults.secretStoreAt) ? { secretStoreAt: (input.secretStoreAt ?? defaults.secretStoreAt)! } : {}),
    ...(cron ? { cron } : {}),
    ...(auth ? { auth } : {}),
    ...(Object.keys(delegators).length ? { delegators } : {}),
    ...(control ? { control } : {}),
    ...(gateway ? { gateway } : {}),
    ...(browserSignIn?.auth ? { browserSignIn } : {}),
    direct: { ...(given?.url ? { control: given } : {}), providers: stored },
    source: origin.source ?? "",
    ...(origin.repo ? { repo: origin.repo } : {}),
    ...(origin.ignored?.length ? { ignored: origin.ignored } : {}),
    ...(origin.locked?.length ? { locked: origin.locked } : {}),
    settings: {
      cpu: pick("cpu") ?? from("cpu") ?? 4,
      memoryMiB: pick("memoryMiB") ?? from("memoryMiB") ?? 8192,
      timeoutHours: pick("timeoutHours") ?? from("timeoutHours") ?? 24,
      idleMinutes: pick("idleMinutes") ?? from("idleMinutes") ?? 30,
      keepSnapshots: pick("keepSnapshots") ?? from("keepSnapshots") ?? 2,
      ...(region ? { region } : {}),
      ...(gpu ? { gpu } : {}),
      ...(runtime ? { runtime } : {}),
      visibility,
      ...(Object.keys(tags).length ? { tags } : {}),
      maxDepth,
      maxChildren,
      git: {
        name: git.name && git.name !== "auto" ? git.name : (from("git")?.name ?? gitGlobal("name")),
        email: git.email && git.email !== "auto" ? git.email : (from("git")?.email ?? gitGlobal("email")),
        clone: gitClone,
      },
      welcome: {
        enabled: welcome.enabled ?? from("welcome")?.enabled ?? true,
        prompt: welcome.prompt ?? from("welcome")?.prompt ?? "hello world",
        starter: (() => {
          try {
            // Defer membership checks when plugins with `register` hooks may add `registry.welcomeStarters`
            // (validated in makeEngine right after every plugin's `register` runs).
            const mayRegisterStarters = plugins.some((p) => typeof p.register === "function")
            return validateWelcomeStarter(welcome.starter ?? from("welcome")?.starter ?? "default", undefined, mayRegisterStarters)
          } catch (cause) {
            refuse(cause instanceof Error ? cause.message : String(cause))
          }
        })(),
        script: (() => {
          try {
            return validateWelcomeScript(welcome.script ?? from("welcome")?.script ?? "")
          } catch (cause) {
            refuse(cause instanceof Error ? cause.message : String(cause))
          }
        })(),
      },
      ...(repo ? { repo } : {}),
      ...(repo && (pick("repoSetup") ?? from("repoSetup")) === true ? { repoSetup: true } : {}),
      ...((pick("sandboxControlUrl") ?? from("sandboxControlUrl")) ? { sandboxControlUrl: (pick("sandboxControlUrl") ?? from("sandboxControlUrl"))! } : {}),
      ...((pick("fresh") ?? from("fresh")) === true ? { fresh: true } : {}),
      ...(selfResize === true ? { selfResize: true } : {}),
      ...(input.endpoint ? { endpoint: input.endpoint } : {}),
      ...((pick("schedule") ?? from("schedule")) ? { schedule: (pick("schedule") ?? from("schedule"))! } : {}),
      repos,
      repoPanes,
      image: checkedImage(refuse, pick("image") ?? from("image") ?? []),
      ...(pick("adHocImages") !== undefined || from("adHocImages") !== undefined ? { adHocImages: pick("adHocImages") ?? from("adHocImages") } : {}),
      ...((pick("s3Allow") ?? from("s3Allow"))?.length ? { s3Allow: pick("s3Allow") ?? from("s3Allow") } : {}),
      ports: checkedPorts(pick("ports") ?? from("ports") ?? []),
      preview: {
        ...(preview.idleMinutes ? { idleMinutes: preview.idleMinutes } : {}),
        ...(preview.repoPanes ? { repoPanes: checkedPanes(refuse, preview.repoPanes, "preview ") } : {}),
        ...(preview.ports ? { ports: checkedPorts(preview.ports, "preview ") } : {}),
        ...(preview.wakeUrl ? { wakeUrl: String(preview.wakeUrl).replace(/\/+$/, "") } : {}),
      },
    },
  }
}

/** `apart`: this machine is signed in to no control plane, so a profile of one is not known here. */
const unknown = (name: string, names: ReadonlyArray<string>, apart = false) =>
  new SbxError({ message: `unknown profile "${name}" (configured: ${names.join(", ") || "none"}; see \`sbx profile ls\`)${apart ? ". If it is a control plane's, this machine is signed in to none: the person runs `sbx login URL`, with its address" : ""}` })

/**
 * Profiles from config as code. For a repo's config, `user` is your own configuration, where
 * the profiles it extends are looked up.
 */
export const rootFromInput = (path: string, input: ConfigInput, context: { user?: Root | null; repo?: RepoSource; bases?: Readonly<Record<string, string>> } = {}): Root => {
  const names = Object.keys(input.profiles)
  const profile = (name: string, seen: ReadonlyArray<string> = []): ProfileConfig => {
    const own = input.profiles[name]
    if (!own) throw unknown(name, names)
    const origin = { source: path, ...(context.repo ? { repo: context.repo.root } : {}) }
    const baseName = context.bases?.[name] ?? own.extends ?? input.defaults?.extends
    if (!baseName) return resolveProfile(name, own, input.defaults, origin)
    if (seen.includes(baseName) || baseName === name) throw new SbxError({ message: `profile ${name}: extends itself, by way of ${[...seen, name].join(" → ")}` })
    // Another profile of this file, or (for a repo's config) one of your own.
    const base = input.profiles[baseName] ? profile(baseName, [...seen, name]) : (context.user ?? missingBase(name, baseName, path)).profile(baseName)
    return resolveProfile(name, own, input.defaults, { ...origin, base })
  }
  const memoized = memoizeProfile((name) => profile(name))
  const preloadProfile = async (name: string, opts?: { readonly cachedOnly?: boolean }, seen: ReadonlyArray<string> = []): Promise<void> => {
    const own = input.profiles[name]
    if (!own || seen.includes(name)) return
    const baseName = context.bases?.[name] ?? own.extends ?? input.defaults?.extends
    if (!baseName) return
    if (input.profiles[baseName]) await preloadProfile(baseName, opts, [...seen, name])
    else await context.user?.preloadProfile?.(baseName, opts)
    if (seen.length === 0) memoized.clear()
  }
  // A repo's default is only ever one of its own profiles: naming one of yours would move your
  // commands to other accounts.
  const defaultProfile = input.defaultProfile !== undefined && (!context.repo || names.includes(input.defaultProfile)) ? input.defaultProfile : (names[0] ?? "")
  return { path, defaultProfile, names, profile: memoized, preloadProfile: (name, opts) => preloadProfile(name, opts), ...(context.repo ? { repo: context.repo } : {}) }
}

export const missingBase = (name: string, base: string, source: string): never => {
  throw new SbxError({
    message:
      `profile ${name} (${source}) builds on a profile of your own called "${base}", and there is no configuration in ${CONFIG_DIR}. ` +
      `Create ${join(CONFIG_DIR, "config.toml")} with a [profiles.${base}] that has your sandbox provider, network and credentials (see the README)`,
  })
}

/** `import ... from "sbxctl"` in a config (and in plugin packages it imports) resolves to this
 * running sbxctl, so a config needs no package.json and everything shares one copy. */
const importConfig = async (file: string): Promise<ConfigInput> => {
  ensureSelfPlugin()
  const module = (await import(file)) as { default?: ConfigInput }
  if (!module.default?.profiles) throw new SbxError({ message: `${file}: export default defineConfig({ profiles: {...} })` })
  return module.default
}

/** Your own configuration: `sbxctl.config.ts` if there is one, else `config.toml`; null without either. */
export const loadUser = async (options: LoadOptions = {}): Promise<Root | null> => {
  const code = join(CONFIG_DIR, "sbxctl.config.ts")
  if (existsSync(code)) return rootFromInput(code, await importConfig(code))
  const toml = join(CONFIG_DIR, "config.toml")
  if (!existsSync(toml)) return null
  const { preloadTomlPlugins, tomlRoot } = await import("./toml.ts")
  const mode = options.preload ?? "none"
  if (mode !== "none") await preloadTomlPlugins(toml, { cachedOnly: mode === "cached" })
  return tomlRoot(toml, options.kept, { allowUncachedPlugins: mode === "cached", ...(options.kept ? { onHost: true } : {}) })
}

/** A repo's config, on top of yours. Call only for a config that is trusted (repo.ts). */
export const loadRepo = async (source: RepoSource, user: Root | null, options: LoadOptions = {}): Promise<Root> => {
  const bases = knownAs(source.root)?.bases ?? {}
  if (source.kind === "ts") return rootFromInput(source.file, await importConfig(source.file), { user, repo: source, bases })
  const { preloadRepoTomlPlugins, repoTomlRoot } = await import("./toml.ts")
  const mode = options.preload ?? "none"
  if (mode !== "none") await preloadRepoTomlPlugins(source, user, { bases, cachedOnly: mode === "cached" })
  return repoTomlRoot(source, user, bases, { allowUncachedPlugins: mode === "cached" })
}

/**
 * Load the configuration: yours, the repo's config in this directory (if you trust it), and the
 * configs of the other repos you trust, so that their profiles work from anywhere.
 */
export const loadRoot = async (cwd: string = process.cwd(), options: LoadOptions & { readonly freshHanded?: boolean } = {}): Promise<Root> => {
  const mode = options.preload ?? "none"
  const user = await loadUser({ preload: mode, ...(options.kept ? { kept: options.kept } : {}) })
  const found = findRepo(cwd)
  const here = found && trustOf(found) === "trusted" ? await loadRepo(found, user, { preload: mode }) : null
  const untrusted = found && !here ? found : undefined
  if (here) touch(found!, here.names)
  // Profiles of the control planes this machine signed in to: theirs, used through them.
  const { handedConfigs } = await import("../control/client.ts")
  const { controlledProfile } = await import("./toml.ts")
  const handed = new Map<string, { readonly url: string; readonly sections: Record<string, unknown> }>()
  const notOpen = new Map<string, { readonly url: string; readonly open: ReadonlyArray<string> }>()
  let handedDefault = ""
  for (const config of await handedConfigs({ fresh: options.freshHanded ?? false })) {
    for (const [name, sections] of Object.entries(config.profiles)) if (!handed.has(name)) handed.set(name, { url: config.url, sections })
    for (const one of config.notOpen ?? []) if (!notOpen.has(one.name)) notOpen.set(one.name, { url: config.url, open: one.open })
    handedDefault ||= config.defaultProfile
  }
  for (const name of handed.keys()) notOpen.delete(name)
  if (!user && !here && !handed.size && !notOpen.size) {
    const also = untrusted ? `, or trust this repo's config (${untrusted.file}) with \`sbx trust\`` : ""
    throw new SbxError({ message: `no configuration: create ${join(CONFIG_DIR, "config.toml")} or ${join(CONFIG_DIR, "sbxctl.config.ts")} (see the README)${also}. To use a control plane's profiles neither is needed: the person signs in to it, \`sbx login URL\`` })
  }

  // Profiles of other repos you trust, read when one of them is asked for.
  const elsewhere = new Map<string, Root | SbxError>()
  for (const repo of envOf("SBX_REPO") === "off" ? [] : knownRepos()) {
    for (const name of repo.profiles) {
      // Also when your own config has sections under that name: those are your additions to the
      // repo's profile (see toml.ts), not a profile to use instead of it.
      if (here?.names.includes(name) || elsewhere.has(name)) continue
      const source = reposDefining(name)[0]
      if (!source) continue
      if (trustOf(source) !== "trusted") {
        elsewhere.set(name, new SbxError({ message: `profile ${name} comes from ${source.file}, which changed since you trusted it: read it, then run \`sbx trust\` in that repo` }))
        continue
      }
      try {
        elsewhere.set(name, await loadRepo(source, user, { preload: mode }))
      } catch (cause) {
        elsewhere.set(name, cause instanceof SbxError ? cause : new SbxError({ message: `${source.file}: ${cause instanceof Error ? cause.message : String(cause)}`, cause }))
      }
    }
  }

  const names = [...new Set([...(here?.names ?? []), ...handed.keys(), ...(user?.names ?? []), ...elsewhere.keys()])]
  const fromControl = (name: string) => (here?.names.includes(name) ? undefined : handed.get(name))
  const ownerRootOf = (name: string): Root | undefined => {
    if (here?.names.includes(name)) return here
    if (fromControl(name)) return undefined
    const other = elsewhere.get(name)
    if (other && !(other instanceof SbxError)) return other
    if (user?.names.includes(name)) return user
    return undefined
  }
  const memoized = memoizeProfile((name) => {
    if (here?.names.includes(name)) return here.profile(name)
    const control = fromControl(name)
    if (control) return controlledProfile(name, control.sections, control.url, user?.toml?.profiles?.[name], control.url)
    const other = elsewhere.get(name)
    if (other instanceof SbxError) throw other
    if (other) return other.profile(name)
    if (user?.names.includes(name)) return user.profile(name)
    const closed = notOpen.get(name)
    if (closed) throw new SbxError({ message: `profile ${name} is open to ${closed.open.join(", ")} only, not to you. As an admin you may change that: \`sbx profile set ${name} access.people '["NAME"]'\`, or \`sbx profile unset ${name} access.people\` for everyone on the team` })
    throw unknown(name, names, !handed.size && !notOpen.size && !served())
  })
  for (const name of names) notOpen.delete(name)
  return {
    path: here?.path ?? user?.path ?? [...handed.values(), ...notOpen.values()][0]!.url,
    // In a repo, its profile is the one you mean.
    defaultProfile: here?.defaultProfile || user?.defaultProfile || handedDefault || "",
    names,
    profile: memoized,
    preloadProfile: async (name, opts) => {
      const owner = ownerRootOf(name)
      await owner?.preloadProfile?.(name, opts)
      memoized.clear()
    },
    preloadDefaults: async (opts) => {
      await user?.preloadDefaults?.(opts)
      await here?.preloadDefaults?.(opts)
      memoized.clear()
    },
    externalPlugins: (name) => ownerRootOf(name)?.externalPlugins?.(name) ?? [],
    pluginPolicy: (name) => ownerRootOf(name)?.pluginPolicy?.(name) ?? DEFAULT_PLUGIN_POLICY,
    describe: (name) => {
      if (fromControl(name)) throw new SbxError({ message: `${name} comes from the control plane at ${fromControl(name)!.url}, which says what its settings are: \`sbx profile settings ${name}\`` })
      const from = here?.names.includes(name) ? here : elsewhere.get(name)
      if (from instanceof SbxError) throw from
      const root = from ?? (user?.names.includes(name) ? user : undefined)
      if (!root) throw unknown(name, names)
      if (!root.describe) throw new SbxError({ message: `${name} is defined in code (${root.path}): its settings are what that code says (\`sbx profile show ${name}\` says what they come to)` })
      return root.describe(name)
    },
    ...(user?.toml ? { toml: user.toml } : {}),
    ...(here?.repo ? { repo: here.repo } : {}),
    ...(handed.size ? { handed: Object.fromEntries([...handed].filter(([name]) => fromControl(name)).map(([name, one]) => [name, one.url])) } : {}),
    ...(notOpen.size ? { notOpen: Object.fromEntries(notOpen) } : {}),
    ...(untrusted ? { untrusted } : {}),
  }
}

/** On a control plane: the people a profile is open to (`access.people`), when it is not to everyone on the team. */
export const accessOf = (root: Root, name: string): ReadonlyArray<string> | undefined => {
  const people = (root.toml?.profiles?.[name] as { access?: { people?: unknown } } | undefined)?.access?.people
  return Array.isArray(people) && people.length ? people.map(String) : undefined
}

/**
 * Whom a profile is for, when that is not whoever asks; undefined off a control plane, and for a
 * profile they may use. A program that signs in to some profiles, and a delegator's caller, is for
 * those alone, whether the profile is open to everyone on the team or not: neither is on it.
 */
export const closedTo = (root: Root, name: string): ReadonlyArray<string> | undefined => {
  if (!served()) return undefined
  const open = accessOf(root, name)
  const who = servedUser() ?? ""
  // A delegator's token is for one profile: the one the request is about.
  if (delegationOfContext(currentSandboxRequestContext())) return servedSettings(name) !== undefined ? undefined : (open ?? ["the team"])
  if (open?.includes(who)) return undefined
  if (programNames(root).has(who)) {
    try {
      if (root.profile(name).auth?.knows?.(who)) return undefined
    } catch {
      // One that does not resolve is no program's.
    }
    return open ?? ["the team"]
  }
  return open
}

/** The names of the programs that sign in here (`[[auth.also]]` with person), to whichever profiles. */
const programNames = (root: Root): Set<string> => {
  const sections = [root.toml?.defaults, ...Object.values(root.toml?.profiles ?? {})] as Array<{ auth?: { also?: unknown } } | undefined>
  return new Set(sections.flatMap((one) => (Array.isArray(one?.auth?.also) ? (one.auth.also as Array<{ person?: unknown } | null>) : [])).flatMap((one) => (typeof one?.person === "string" ? [one.person] : [])))
}
