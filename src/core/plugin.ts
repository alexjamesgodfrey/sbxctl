/**
 * The plugin contract.
 *
 * sbxctl has two kinds of extension:
 *
 * - a **sandbox provider** (one per profile; see provider.ts) owns compute: images, instances,
 *   exec, snapshots. It declares the capabilities it has.
 * - **sandbox plugins** (any number per profile) are plain objects with optional hooks. Each
 *   contributes to what a sandbox is made of (image steps, environment, egress rules, sidecars,
 *   files and steps that run inside it) and reacts to its lifecycle on the broker host.
 *
 * A sandbox is what a person makes with `sbx up NAME`, and it lasts: a repo, snapshots, an owner.
 * While it is awake it has a running **instance** at the provider (a Modal Sandbox, a Docker
 * container), a new one on every wake. Hooks that run while it is up are handed that instance.
 *
 * Hooks may return a plain value, a Promise or an Effect; a plugin author needs no Effect.
 * Plugins never import each other. What one plugin offers another goes through the registry
 * (`register`), e.g. agents announce themselves there and clients such as T3 and Rex read them.
 */
import type { Effect } from "effect"
import type { SessionSource } from "./knowledge.ts"
import type { PersonInfo } from "./served.ts"
import type { Tags } from "./tags.ts"

// ---------------------------------------------------------------- capabilities

/** What a sandbox provider can do. A plugin lists the ones it cannot work without in `requires`. */
export type Capability =
  | "egress.headerInjection" // set request headers from a secret, outside the sandbox
  | "sidecars" // containers next to the sandbox, reachable by name, with their own secrets
  | "sidecars.identity" // a sidecar gets an OIDC identity token of its own
  | "snapshots" // filesystem snapshots (sleep and wake)
  | "runtime.vm" // a full VM with its own kernel (needed for Docker)
  | "secrets" // named secrets stored with the provider
  | "volumes" // persistent named volumes mounted into sandboxes
  | "volumes.subPath" // mounting a single subdirectory of a named volume
  | "mounts.s3" // mounting S3 buckets/prefixes (or .rafs datasets on Nitro) into sandboxes
  | "tunnels" // provider-managed public HTTPS to a port
  | "connectTokens" // short-lived tokens that let one client through the provider's HTTPS proxy to one port
  | "images" // images built ahead of a sandbox (`buildImage`), each of which any number of sandboxes start from
  | "egress.allowlist" // a sandbox can be held to a list of destinations, everything else refused outside it
  | "gpu" // GPU accelerators attached to sandboxes

/**
 * What a profile's network can do for people and their machines. A plugin lists the ones it cannot
 * work without in `needs`; a network offers one by having what it stands for in its `NetworkInfo`.
 */
export type NetworkFeature =
  | "ssh" // people reach the sandbox over ssh, each in an account of their own, by a name this machine's ssh knows
  | "lends" // it carries what people's machines lend the sandbox (the registry's `lends`)
  | "forwards" // the sandbox joins a private network, where the registry's `forwards` are reached

/** Each network feature in words, and how a network's `NetworkInfo` shows that it offers it. */
export const NETWORK_FEATURES: Readonly<Record<NetworkFeature, { readonly what: string; readonly by: string; readonly offered: (network: NetworkInfo) => boolean }>> = {
  ssh: { what: "people reaching the sandbox over ssh, each in an account of their own", by: "ssh", offered: (network) => network.ssh !== undefined },
  lends: { what: "a network that carries what people's machines lend", by: "ssh", offered: (network) => network.relend !== undefined },
  forwards: { what: "a private network that the sandbox joins", by: "tailscale", offered: (network) => network.forwards === true },
}

// ---------------------------------------------------------------- the sandbox spec

/** One image layer: Dockerfile commands. Layers are applied in ascending `order`, then by `id`. */
export interface ImageStep {
  readonly id: string
  readonly order: number
  readonly commands: ReadonlyArray<string>
}

/** A file baked into the image by a layer of its own (small text files only). */
export interface ImageFile {
  readonly path: string
  readonly content: string
  readonly mode?: string
}

export interface ImageSpec {
  /** A registry reference any provider can pull, such as "python:3.12-slim-trixie". */
  readonly base: string
  readonly steps: ReadonlyArray<ImageStep>
  /**
   * An image the provider itself made earlier (it built it, or it is a snapshot it took): start
   * from that in place of `base`, with `steps` on top. Only a provider with the capability
   * `images` is ever given one, and nothing but that provider reads the text.
   */
  readonly prebuilt?: string
}

/** Set `headers` on HTTPS requests to `domain`. `$NAME` in a value is a key of `secret`. */
export interface EgressRule {
  readonly domain: string
  readonly headers: Readonly<Record<string, string>>
  readonly secret?: string
}

export interface SidecarSpec {
  readonly name: string
  readonly image: ImageSpec
  readonly command: ReadonlyArray<string>
  readonly env?: Readonly<Record<string, string>>
  /** Named provider secrets exposed to the sidecar only. */
  readonly secrets?: ReadonlyArray<string>
  readonly identityToken?: boolean
  /** Domain names routed to this sidecar via `/etc/hosts` and the egress proxy (provider `nitro`). */
  readonly domains?: ReadonlyArray<string>
  /** Generate an ephemeral CA and pass `SBX_EGRESS_CA_CERT` / `SBX_EGRESS_CA_KEY` into this sidecar only. */
  readonly ca?: boolean
  readonly memoryMiB: number
  /** The TCP ports the sandbox reaches it on, by its name. A provider that carries a sidecar's
   * traffic itself (one whose sidecars are not on the sandbox's own network) needs them named. */
  readonly ports?: ReadonlyArray<number>
}

/**
 * A persistent volume mounted into a sandbox (capability `volumes`). It is kept at the provider
 * under its name, outside every sandbox and its snapshots: made the first time it is asked for,
 * and there again in the next sandbox that asks for the same name. Which kind of volume that is
 * belongs to the provider.
 */
export interface VolumeMountSpec {
  /** The volume's name at the provider: letters, digits, dots, dashes and underscores. */
  readonly name: string
  /** Where it appears in the sandbox: an absolute path, and only one volume at each. */
  readonly mountPath: string
  readonly readOnly?: boolean
  /** Mount only this directory of the volume (made when it is missing), e.g. "users/ada". */
  readonly subPath?: string
}

export interface S3MountSpec {
  readonly bucket: string
  /** Optional prefix or `.rafs` object key inside the bucket. */
  readonly prefix?: string
  /** Optional explicit `.rafs` object key (takes precedence over `prefix`). */
  readonly key?: string
  /** Absolute path inside the sandbox. */
  readonly mountPath: string
  readonly readOnly: boolean
  /** Optional provider secret containing S3 credentials (Modal CloudBucketMount). */
  readonly secret?: string
  /** Dataset format hint (`"auto"` probes `.rafs` on Nitro; `"raw"` requires Modal/Docker). */
  readonly format?: "auto" | "rafs" | "raw"
}

export const VOLUME_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** What a sandbox's instance is created with, on every wake. Never holds a credential. */
export interface SandboxSpec {
  readonly env: Readonly<Record<string, string>>
  readonly egress: ReadonlyArray<EgressRule>
  readonly sidecars: ReadonlyArray<SidecarSpec>
  /** Volumes to mount (capability `volumes`). */
  readonly volumes?: ReadonlyArray<VolumeMountSpec>
  /** S3 bucket/prefix or `.rafs` dataset mounts (capability `mounts.s3`). */
  readonly s3Mounts?: ReadonlyArray<S3MountSpec>
  readonly runtime?: "gvisor" | "vm"
  /** Ports the provider should publish as public tunnels (capability `tunnels`). */
  readonly ports?: ReadonlyArray<number>
  readonly inboundCidrs?: ReadonlyArray<string>
  /**
   * Where the sandbox may connect to, when it may not connect anywhere (capability
   * `egress.allowlist`). With `only`, it reaches the domains of its `egress` rules and what
   * `allow` lists, and nothing else: a domain is reached as TLS on port 443 (`*.example.com`:
   * its subdomains at any depth, not the domain itself), a CIDR on any port. A plugin that needs
   * a destination of its own lists it in `allow` without `only`: it counts once another part
   * holds the sandbox to a list.
   */
  readonly outbound?: { readonly only?: boolean; readonly allow: ReadonlyArray<string> }
}

/** A destination an outbound list can hold: a domain, optionally with `*.` before it, or a CIDR. */
export const OUTBOUND_DOMAIN_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/
export const OUTBOUND_CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$|^[0-9a-f:]+\/\d{1,3}$/i

// ---------------------------------------------------------------- inside the sandbox

/**
 * A step that runs inside the sandbox (see core/guest/runner.sh):
 * - `boot`: sourced in order on every wake; the sandbox is ready after the last one
 * - `post`: run in order in the background once it is ready
 * - `stop`: run in order before the sleep snapshot
 * - `off`: kept in the snapshot and run once on the first boot where the plugin is gone
 * - `activity`: a probe, run whenever something asks what is in use (see core/guest/activity.sh).
 *   It prints `busy`, or the epoch second of the last use, or nothing when it can't tell. One
 *   that knows several things prints a line for each: `<source> <busy|epoch> [<terminal device>]`.
 */
export interface GuestStep {
  readonly kind: "boot" | "post" | "stop" | "off" | "activity"
  /** Position among steps of the same kind (two digits). Unused for `off` and `activity`. */
  readonly order?: number
  readonly name: string
  readonly script: string
}

export interface GuestFile {
  readonly path: string
  readonly content: string
  readonly mode?: string
}

export interface GuestContribution {
  /** Settings for the steps. `SBX_*` names are also kept for later `sbx setup` / `sbx run`. */
  readonly env?: Readonly<Record<string, string>>
  /** One-shot values for this boot only (an auth key). Must not be named `SBX_*`. */
  readonly secretEnv?: Readonly<Record<string, string>>
  readonly files?: ReadonlyArray<GuestFile>
  readonly steps?: ReadonlyArray<GuestStep>
}

// ---------------------------------------------------------------- what plugins offer each other

/** A coding agent, as clients (T3, Rex) need to know it. It names no client: what a client calls
 * the agent on its own side (T3's provider, say) is that client's to know, by the agent's `id`. */
export interface AgentInfo {
  /** Also the label of its Rex pane. */
  readonly id: string
  readonly name: string
  /** Shell command that starts it interactively; the welcome prompt is appended. */
  readonly command: string
  readonly model?: string
  /** true: a person signs in to it themselves, inside the sandbox, so a new sandbox's cannot
   * answer yet. A client leaves it out of what it starts by itself (T3's first-boot thread). */
  readonly signIn?: boolean
}

/** How clients reach the sandbox. Offered by the profile's network plugin. */
export interface NetworkInfo {
  /** "tailscale", "ssh", ... Steps inside the sandbox see it as SBX_NETWORK. */
  readonly kind: string
  /** The sandbox's name on the network; also how clients label it (e.g. work-api). */
  readonly hostname: (sandbox: string) => string
  /** The sandbox's base URL, e.g. https://work-api.example.ts.net (no trailing slash). */
  readonly url: (sandbox: string, instance: Instance) => Promise<string>
  /** Where one of the profile's published ports is reached from outside. */
  readonly portUrl?: (sandbox: string, instance: Instance, port: PublishedPort) => Promise<string>
  /** For a network that people reach over SSH: the host name this machine's ssh knows the
   * sandbox by, and the account a person here logs in as. */
  readonly ssh?: {
    readonly host: (sandbox: string) => string
    readonly user: string
    /** A second name for the sandbox, whose connection never wakes it: a sleeping sandbox answers
     * "asleep" and the connection fails. For apps that reconnect by themselves. This machine's
     * ssh knows the name from the first time it is asked for. */
    readonly noWakeHost?: (sandbox: string) => string
  }
  /** Where this machine reaches one of the registry's `clientPorts`, for a network that brings
   * them here (ssh's forwards). */
  readonly clientUrl?: (sandbox: string, name: string) => Promise<string | undefined>
  /** For a network that carries the registry's `lends`: carry this machine's to a sandbox anew,
   * after what it offers that sandbox changed. */
  readonly relend?: (sandbox: string) => void
  /** The sandboxes this machine's lends are being carried to right now, of every profile. */
  readonly lending?: () => ReadonlyArray<string>
  /** true: the sandbox joins a private network, and the registry's `forwards` are reachable in it. */
  readonly forwards?: boolean
}

/** A port of the sandbox that people open from outside it: a dev server, a preview. */
export interface PublishedPort {
  /** For people and for `SBX_URL_<NAME>` inside the sandbox: letters, digits and dashes. */
  readonly name: string
  readonly port: number
  /** false: the app publishes this port itself (say with `tailscale serve`); sbxctl only knows its
   * address. Default true: sbxctl publishes 127.0.0.1:<port> on the sandbox's address. */
  readonly serve?: boolean
  /** The loopback port the app listens on, when that isn't `port`. Connections to it count as
   * the sandbox being in use. */
  readonly local?: number
  /** With the profile's gateway on ([gateway]): a shell command run as root in the sandbox's main
   * repo directory the first time a browser opens this port through it. The last http(s) address
   * it prints is where that browser is sent, on the gateway's own address: a pairing link, say. */
  readonly enter?: string
  /** With the gateway's subdomain hosts ([gateway] hosts = "subdomain"): any one more label in
   * front of the port's host (`<label>.<port>.<sandbox>.<domain>`) reaches this port too. */
  readonly wildcard?: boolean
}

/**
 * An MCP server the sandbox's agents get. Any plugin can register one; each agent plugin writes
 * the registered ones into its own configuration, for the sandbox itself and for every person's
 * account. The entry is the same for everyone: what differs per person (whose browser, say) is
 * for the server's own command to find out when it runs.
 *
 * It never holds a credential. A secret that an HTTP server needs is added to its requests
 * outside the sandbox, by an egress rule of the plugin that registers it.
 */
export type McpServer = (
  | { readonly name: string; readonly command: string; readonly args?: ReadonlyArray<string>; readonly env?: Readonly<Record<string, string>> }
  | { readonly name: string; readonly url: string; readonly headers?: Readonly<Record<string, string>> }
) & {
  /** A person's own (their `mcp.servers` in a shared profile): only in sandboxes they made, never
   * in a teammate's, even one they wake. */
  readonly makersOnly?: true
}

export const MCP_NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/

/**
 * Something on a person's own machine that sandboxes may use while that person is connected:
 * their browser, say. A plugin registers it; the profile's network carries it. Inside the sandbox
 * it is a socket per person, `lendSocket(name, account)`, that leads to a port on that person's
 * loopback. It is there only while their machine is connected, and each person's leads to their
 * own machine.
 *
 * Like accounts, the sockets say whose a thing is; they don't keep people apart (everyone in a
 * sandbox may use sudo). What a machine lends is therefore its owner's choice, sandbox by sandbox
 * (`offered`).
 */
export interface Lend {
  /** Lowercase letters, digits and dashes; also the directory of its sockets in the sandbox. */
  readonly name: string
  /** On the person's machine, before anything is started: does it lend this to this sandbox? */
  readonly offered: (ctx: SandboxContext) => boolean | Promise<boolean>
  /**
   * On the person's machine, in the background process that carries lends to one sandbox: start
   * what serves it and say on which loopback port (null: nothing to lend after all). `close` is
   * called when that process ends. `ctx.state` and `ctx.local` are the network plugin's here.
   */
  readonly open: (ctx: SandboxContext, instance: Instance, log: (message: string) => void) => Promise<{ readonly port: number; readonly close: () => void | Promise<void> } | null>
}

export const LEND_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/
/** Where one person's socket for a lend is, inside a sandbox. */
export const lendSocket = (lend: string, account: string) => `/run/sbx-lend/${lend}/${account}.sock`

export interface Registry {
  agents: AgentInfo[]
  /** Where each harness keeps its sessions, for whoever stores them (plugins/sessions). */
  sessionSources: SessionSource[]
  /** MCP servers for the agents (see McpServer). Also given to guest steps as /run/sbx/mcp.json. */
  mcpServers: McpServer[]
  /** What people's own machines lend to their sandboxes (see Lend). */
  lends: Lend[]
  /** The editor, for the pane it gets in the first-boot terminal layout. */
  editor?: { label: string; command: string }
  /** Additional starter scripts offered by plugins for `welcome.starter` (built-ins come from plugins/welcome). */
  welcomeStarters?: Array<{ readonly name: string; readonly summary: string; readonly layout: string; readonly script: string }>
  /** `host:port` on the private network that must be reachable from inside the sandbox. */
  forwards: string[]
  /** Ports inside the sandbox that clients on people's machines use (T3's server, Rex's): a
   * network that doesn't publish the sandbox itself brings these to each machine. */
  clientPorts: Array<{ readonly name: string; readonly port: number; readonly wait?: boolean }>
  /**
   * Where any machine reaches one of the `clientPorts`, besides the network: S3 Connect's tunnel
   * to T3's server, say. In the order to try them; `url` is undefined while there is none.
   * Unlike the network's addresses these are not this machine's own (an ssh forward), so a
   * control plane can hand them to others.
   */
  clientAddresses?: Array<{ readonly name: string; readonly url: (sandbox: string, instance: Instance) => Promise<string | undefined> }>
  /** Standalone release feed for the T3 plugin (set by plugins/s3 so sandboxes run S3 Code builds). */
  t3ReleaseBaseUrl?: string
  network?: NetworkInfo
  /** Where agents reach their models when a proxy holds the keys (see plugins/models). */
  /** `owner`: whose settings these are (an account name); agents use them only in sandboxes that
   * person made. A personal model proxy must not end up in a teammate's sandbox. */
  models?: { anthropicBaseUrl?: string; openaiBaseUrl?: string; owner?: string }
  /**
   * What other plugins ask of the edge sidecar (plugins/aws), which holds credentials outside
   * the sandbox: more domains to route through it and mint certificates for, names to put in
   * /etc/hosts for programs that skip the name service, and provider secrets it should have.
   */
  edge: {
    domains: string[]
    hosts: string[]
    secrets: Array<(sandbox: SandboxInfo, planning: boolean) => Promise<ReadonlyArray<string>>>
    /** Services whose tokens the edge gets for the sandbox by token exchange (see EdgeExchange). */
    exchanges: EdgeExchange[]
    /** With the one store of sandbox secrets: of these domains, the ones the edge's CA can't sign
     * for (set by the plugin that runs the edge). */
    uncovered?: (domains: ReadonlyArray<string>) => ReadonlyArray<string>
    /** With the one store of sandbox secrets: the domains of the profile's header rules with a
     * secret, which the edge then adds itself (set by the engine; its CA must cover them). */
    headerDomains?: () => Promise<ReadonlyArray<string>>
  }
  /**
   * The provider secrets that are one person's own, by their account name: what a plugin keeps
   * for each person (their GitHub token). Through a control plane a person may write these for
   * themselves, and no one else's; any other secret is the team's, kept by its admins. Left out
   * by a registry that names none.
   */
  personSecrets?: Array<(account: string) => string>
  /**
   * Secrets the team keeps that a plugin reads itself, where the profile's credentials are (S3
   * Connect's link secret), and that no sandbox is given: with the one store of sandbox secrets
   * they are kept there too, and `sbx secret migrate` moves them. A sandbox's own are known from
   * its spec. A name with `{person}` is each person's.
   */
  usedSecrets?: string[]
  /**
   * For `sbx secret migrate`: a provider's copy that is not to go into the one store as it is
   * (a person's GitHub token that is not a fine-grained one, which they replace): why, or null.
   * `applies` says which names it looks at; those copies are read to decide.
   */
  migrateDrop?: Array<{ readonly applies: (name: string) => boolean; readonly why: (name: string, values: Readonly<Record<string, string>>) => string | null }>
  /** Optional GitHub token reader for control-plane/host pre-checks (e.g. live remote SHA lookup).
   * Must resolve quickly or return null without blocking boot. */
  githubToken?: (sandbox: SandboxInfo) => Promise<string | null>
}

/**
 * A service whose own short-lived token the edge sidecar (plugins/aws) attaches to the sandbox's
 * requests to it, so that no token of it is kept in the sandbox or anywhere else. The edge asks
 * the control plane for the sandbox's identity token (a JWT for `audience`, see
 * control/sandbox-identity.ts), trades it at `tokenEndpoint` (RFC 8693 token exchange) for the
 * service's access token, and puts that in `header` of every request to `domains`, replacing
 * whatever the sandbox sent there. It needs the profile to be served by a control plane.
 */
export interface EdgeExchange {
  /** A name for the exchange, unique in the profile: "acme". */
  readonly id: string
  /** Hosts, or parent domains, whose requests the edge intercepts and authorizes. */
  readonly domains: ReadonlyArray<string>
  /** The service's RFC 8693 token endpoint. */
  readonly tokenEndpoint: string
  /** The `aud` of the sandbox identity token: who the service says it is. */
  readonly audience: string
  /** The header the token goes in. Default "Authorization". */
  readonly header?: string
  /** What the header says, with {token} for the token. Default "Bearer {token}". */
  readonly format?: string
  /** Sent as the RFC 8693 `resource` parameter: which of the service's tokens is asked for, when
   * one token endpoint gives several ("github"). Left out by default. */
  readonly resource?: string
  /** For a service that takes the token as a Basic password too (git over HTTPS): a request that
   * sent `Authorization: Basic ...` leaves with Basic base64("<basicUser>:<token>"), and one that
   * sent `token ...` with `token <token>`; any other gets `format`. The header must be
   * Authorization. A placeholder of the github plugin's (`sbx-gh-<account>`, as the Basic password
   * or user, or the token) names its person as an unsigned JWT placeholder does. */
  readonly basicUser?: string
  /** The token is a person's own (the maker's GitHub, say): a sandbox made for a delegator, which
   * acts as no person, is not given this exchange at all. */
  readonly personOnly?: boolean
}

/** The provider secrets a person keeps for themselves under names of their own choosing: the
 * dots keep them apart from every other name, since an account name has none. */
export const ownSecret = (account: string, name: string) => `p.${account}.${name}`

/**
 * A secret's name as a profile writes it, for one person: `{person}` in it is their account. So
 * `secret = "p.{person}.linear"` is, in each sandbox, the secret its maker keeps as `linear`
 * (`sbx secret set linear`).
 */
export const secretOf = (name: string, account: string) => name.replaceAll("{person}", account)

/**
 * Whose a sandbox secret is, for a sandbox `maker` made: "maker" (theirs, `p.<maker>.NAME` or a
 * name a plugin gives each person, such as their GitHub token's), "team" (no person's), or the
 * other person whose it is, which no one else's sandbox is ever given.
 */
export const secretOwner = (name: string, maker: string, personSecrets: ReadonlyArray<(account: string) => string> = []): "maker" | "team" | { readonly other: string } => {
  const whose = (person: string) => (person === maker ? "maker" : { other: person })
  if (name.startsWith("p.")) return whose(name.split(".")[1] ?? "")
  for (const of of personSecrets) {
    const prefix = of("")
    if (!prefix || !name.startsWith(prefix)) continue
    const person = name.slice(prefix.length)
    if (person && of(person) === name) return whose(person)
  }
  return "team"
}

// ---------------------------------------------------------------- contexts

export interface ExecResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/** A sandbox's running instance, as plugins see it: where a hook runs commands. */
export interface Instance {
  readonly id: string
  /** Run a shell command (bash -c). Never throws on a non-zero exit. */
  readonly exec: (command: string, options?: { timeoutSeconds?: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void }) => Promise<ExecResult>
  /** Public URL of a port the provider publishes (capability `tunnels`). */
  readonly tunnelUrl: (port: number) => Promise<string>
  /** A token that lets one client through the provider's proxy to `port` of this instance, and
   * the URL to use it at (capability `connectTokens`). The client sends it as `Bearer <token>` in
   * `header` (default `Authorization`). `metadata` reaches the server inside in a header the
   * client can't forge, which the instance's environment names (SBX_CONNECT_METADATA_HEADER;
   * `X-Verified-User-Data` when it doesn't). */
  readonly connectToken: (port: number, metadata: string) => Promise<{ readonly url: string; readonly token: string; readonly header?: string }>
  /** Run a shell command in one of the instance's sidecars (capability `sidecars`). */
  readonly sidecarExec: (sidecar: string, command: string, options?: { timeoutSeconds?: number; stdin?: string }) => Promise<ExecResult>
}

/**
 * A profile that makes a new sandbox for each run ([schedule]): on its cron line, a sandbox
 * named after the profile and the time is made from the profile's image and runs the start
 * command; once it has ended and slept, one that succeeded is removed.
 */
export interface ProfileSchedule {
  /** Five fields, as for `sbx wake --cron`. */
  readonly cron: string
  /** The zone the cron line is read in. Default UTC. */
  readonly tz: string
  /** Whose sandboxes the runs are (an account, as a sandbox's `owner` shows it): their settings and credentials. "": whoever acts on the schedules. */
  readonly owner: string
  /** Keep the newest failed run's sandbox, asleep, to look into; older failed ones are removed. */
  readonly keepFailed: boolean
}

/** One fixed command for authenticated submissions, each in a new sandbox. */
export interface RunEndpoint {
  readonly dailyLimit?: number
  readonly inputType?: "json" | "object" | "string"
  readonly maxInputBytes?: number
  readonly command: string
  readonly concurrency: number
  readonly retentionDays: number
  readonly timeoutMinutes: number
  readonly outputs: ReadonlyArray<string>
  readonly mcpOutputs?: ReadonlyArray<string>
  readonly submitters: ReadonlyArray<string>
}

export const GIT_CLONE_MODES = ["full", "thin", "blobless"] as const
export type GitCloneMode = (typeof GIT_CLONE_MODES)[number]
export const isGitCloneMode = (value: unknown): value is GitCloneMode =>
  typeof value === "string" && (GIT_CLONE_MODES as ReadonlyArray<string>).includes(value)

export interface CoreSettings {
  readonly endpoint?: RunEndpoint
  readonly cpu: number
  readonly memoryMiB: number
  readonly timeoutHours: number
  readonly idleMinutes: number
  readonly keepSnapshots: number
  readonly region?: string
  readonly gpu?: string
  readonly runtime?: "gvisor" | "vm"
  /** Who sees sandboxes on a shared control plane: `"profile"` (everyone admitted) or `"owner"` (owner + admins only). */
  readonly visibility?: "profile" | "owner"
  /** Default tags seeded onto new sandboxes of this profile and merged on the dashboard (`sbx tag` wins). */
  readonly tags?: Tags
  /** Maximum sub-agent tree depth allowed by `sbx spawn`. 0 disables sub-agent spawning. */
  readonly maxDepth?: number
  /** Maximum direct children a single sandbox may spawn. */
  readonly maxChildren?: number
  readonly git: { readonly name: string; readonly email: string; readonly clone?: GitCloneMode }
  readonly welcome: { readonly enabled: boolean; readonly prompt: string; readonly starter?: string; readonly script?: string }
  /** Main repo for `sbx up NAME` without --repo, and repos cloned next to it. */
  readonly repo?: string
  /** True: the main repo's own .sbxctl/setup.sh runs in its sandboxes, as for its trusted config. */
  readonly repoSetup?: boolean
  /** Where a sandbox's own sbx reaches the control plane, when not at `[control] url` (on the
   * control plane itself, its address as sandboxes reach it). */
  readonly sandboxControlUrl?: string
  /** True: every wake starts from the profile's image, as a new sandbox does, and not from the
   * snapshot the last one left ([start] fresh). `sbx restore` still wakes from a snapshot. */
  readonly fresh?: boolean
  /** True: allow a sandbox to resize itself from inside via its own `sbx resize` (through the control plane; default false). */
  readonly selfResize?: boolean
  /** A new sandbox for each run of the start command, made on a cron line ([schedule]). */
  readonly schedule?: ProfileSchedule
  readonly repos: ReadonlyArray<string>
  /** Per repo (by its directory name under /work): terminals to start on every boot. */
  readonly repoPanes: Readonly<Record<string, ReadonlyArray<{ readonly label: string; readonly command: string }>>>
  /** Dockerfile commands added to the sandbox image, after everything the plugins add: the
   * slow, rarely changing installs that would otherwise run in every new sandbox's setup. */
  readonly image: ReadonlyArray<string>
  /** True (default): allow ad-hoc per-task image builds via `sbx bridge` / SDK `build_image`. */
  readonly adHocImages?: boolean
  /** Allowed S3 bucket or bucket/prefix patterns for per-sandbox S3 mounts (`[mounts] s3_allow`). */
  readonly s3Allow?: ReadonlyArray<string>
  /** Ports people open from outside the sandbox, at stable addresses. */
  readonly ports: ReadonlyArray<PublishedPort>
  /** What differs in a preview (`sbx preview`): a sandbox for one branch, to look at the running app. */
  readonly preview: {
    readonly idleMinutes?: number
    readonly repoPanes?: Readonly<Record<string, ReadonlyArray<{ readonly label: string; readonly command: string }>>>
    /** The ports a preview publishes, in place of the profile's. */
    readonly ports?: ReadonlyArray<PublishedPort>
    /** Where a doorman runs (`sbx doorman`), e.g. https://always-on.example.ts.net:8320. Links
     * to previews then go through it, and wake a preview that is asleep. */
    readonly wakeUrl?: string
  }
}

/** The ports a sandbox publishes: a preview's own where the profile has some, else the profile's. */
export const publishedPorts = (settings: CoreSettings, kind: "dev" | "preview"): ReadonlyArray<PublishedPort> =>
  kind === "preview" && settings.preview.ports ? settings.preview.ports : settings.ports

/** The profile's sandbox provider, as plugins see it. */
export interface ProviderAccess {
  readonly name: string
  readonly description: string
  readonly app: string
  readonly capabilities: ReadonlySet<Capability>
  /** false: the provider lets an instance run until it is stopped, so `timeoutHours` limits
   * nothing. Left out or true: it stops an instance after `timeoutHours`. */
  readonly lifetimeLimit?: boolean
  /** True when `connectToken` opens a process-bound transport that cannot be reused by a separate process. */
  readonly ephemeralConnectTokens?: boolean
  /** Named secrets stored with the provider (capability `secrets`). */
  readonly hasSecret: (name: string) => Promise<boolean>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  /** Take a named secret away: false when there was none. Left out by a provider that can't. */
  readonly deleteSecret?: (name: string) => Promise<boolean>
  /** Read a named secret back, by running a throwaway instance that has it. */
  readonly readSecret: (name: string) => Promise<Readonly<Record<string, string>>>
  /** With the one store of sandbox secrets: whether one is kept, and when it runs out when it
   * says (its EXPIRES_AT key). Never its value. */
  readonly describeSecret?: (name: string) => Promise<{ readonly has: boolean; readonly expires?: string }>
  /** The identity a sidecar presents to third parties (capability `sidecars.identity`). */
  readonly identity: (sidecar: string) => Promise<{ readonly issuer: string; readonly audience: string; readonly subjects: ReadonlyArray<string>; readonly account: string }>
}

/** Available to every hook: the profile, its provider and what other plugins registered. */
export interface ProfileContext {
  readonly profile: {
    readonly name: string
    /**
     * The profile whose accounts and credentials this one uses: itself, or the profile it extends
     * (a repo's profile built on one of your own). Name tags, roles and secrets after this one.
     */
    readonly base: string
    /** The base profile's directory on the broker host: your own setup scripts. */
    readonly dir: string
    /**
     * Where this machine keeps what it read back from the provider (a certificate, say). A
     * profile can have several providers, each with secrets of its own, so what is kept of one
     * is kept apart: `dir` itself for the profile's own provider, a folder in it for another.
     */
    readonly providerDir: string
    /**
     * How a command names this profile and provider, for a line that tells a person what to run:
     * `sbx init ${flags}`. "-p work", or "-p work --provider nitro" for a provider that is not
     * the profile's own.
     */
    readonly flags: string
    /** The file the profile is defined in, when it is known: a `.toml` that `sbx profile set`
     * changes, or code (`sbxctl.config.ts`), which only its author changes. */
    readonly source?: string
    /** The profile's control plane URL (`[control] url`), if configured. */
    readonly controlUrl?: string
    /** Where a sandbox's own sbx reaches the control plane (`[control] sandbox_url`, else
     * `[control] url`, else SBX_SANDBOX_CONTROL_URL where it is booted); none: it reaches none. */
    readonly sandboxUrl?: string
    /** The one store of its sandbox secrets, for people (`[sandbox_secrets] store`): then no
     * provider keeps a secret, and the edge fetches what its sandbox needs from the control plane. */
    readonly secretStore?: string
  }
  readonly settings: CoreSettings
  readonly provider: ProviderAccess
  readonly registry: Registry
  readonly say: (message: string) => void
}

export interface SandboxInfo {
  readonly name: string
  readonly repo: string | null
  readonly branch: string | null
  readonly workdir: string
  /** Directory names under /work of the sandbox's repos: its main one first, then the others. */
  readonly repos: ReadonlyArray<string>
  /** The repos cloned next to the main one, as URLs: the sandbox's own (`sbx up --repo A --repo
   * B`), then the profile's `repos`. */
  readonly extraRepos: ReadonlyArray<string>
  readonly firstBoot: boolean
  /** "preview": made by `sbx preview` for one branch, to look at the running app. */
  readonly kind: "dev" | "preview"
  /** Who created it (their user name on their machine). */
  readonly owner: string
  /** Clone mode override for this sandbox (`full`, `thin`, or `blobless`). */
  readonly clone?: GitCloneMode
  /** true: made by a plugin's command to be thrown away (`CommandContext.scratch`). Nobody
   * connects to it, and only a few plugins take part in it. */
  readonly scratch?: boolean
  /** true: an unattended background wake (`sbx wake --due`), where no caller is connecting from this machine. */
  readonly unattended?: boolean
  /** true: this boot was asked not to run the profile's start command (`sbx up NAME --no-start`). */
  readonly skipStart?: boolean
  /** Per-sandbox idle timeout override in minutes (`0` disables idle sleep). */
  readonly idleMinutes?: number
  /** Per-sandbox lifetime timeout override in seconds. */
  readonly timeoutSeconds?: number
  /** The delegator it was made for (core/delegation.ts): it acts as no person, so no person's own
   * credential (a `{person}` secret, a GitHub token, a role per person) is ever loaded for it,
   * whatever name its owner has. */
  readonly delegated?: string
}

/** A plugin's own persistent data for one sandbox (a JSON object in the state database). */
export interface PluginState {
  readonly get: () => Record<string, unknown>
  readonly set: (patch: Record<string, unknown>) => void
}

export interface SandboxContext extends ProfileContext {
  readonly sandbox: SandboxInfo
  /** The plugin's data about the sandbox itself. In a shared profile everyone sees it. */
  readonly state: PluginState
  /** The plugin's data about this machine and the sandbox (is my desktop app paired with it?).
   * Never shared. */
  readonly local: PluginState
  /** True for `sbx plan`: describe what would happen, but mint and change nothing. */
  readonly planning: boolean
  /** Transient non-persisted per-request context (delegated tokens / endpoint triggers / spawn hooks). Never persisted. */
  readonly requestContext?: Readonly<Record<string, string>>
}

export interface SpawnChildRequest {
  readonly parent: SandboxInfo
  readonly childName: string
  readonly childDepth: number
  readonly root: string
  readonly harness?: string
  readonly prompt?: string
  readonly tags: Readonly<Record<string, string>>
}

export interface SpawnChildContribution {
  readonly tags?: Readonly<Record<string, string>>
  readonly requestContext?: Readonly<Record<string, string>>
  readonly extraPrompt?: string
}

// ---------------------------------------------------------------- the plugin

export type Awaitable<A> = A | Promise<A> | Effect.Effect<A, unknown, never>

export interface Finding {
  readonly level: "ok" | "fix" | "info"
  readonly label: string
  /** For `fix`: what to do about it. */
  readonly fix?: string
}

/** What a plugin's command gets: the profile, and a way to reach one of its sandboxes. */
export interface CommandContext extends ProfileContext {
  /**
   * What the command was given on stdin. Read it with this, not `Bun.stdin`: on a control plane
   * a command runs in its process, and its stdin is what the person's machine sent with it
   * (`sbx … --stdin` forwards this machine's stdin).
   */
  readonly readStdin: () => Promise<string>
  /**
   * Who runs the command, as their account name (the one their sandboxes are made by): on a
   * control plane, the person signed in, not the user the control plane runs as.
   */
  readonly person: string
  /**
   * A sandbox of the profile and its running instance, with this plugin's context for it.
   * `wake`: wake it when it is asleep (without introducing it to this machine's apps); otherwise
   * a sandbox that is asleep is null. Output of a wake goes to stderr. `admit`: and let this
   * person in to one that was awake already (the plugins' `admit`), for a command that then
   * enters it: someone else may have woken it.
   */
  readonly open: (name: string, options?: { readonly wake?: boolean; readonly admit?: boolean }) => Promise<{ readonly ctx: SandboxContext; readonly instance: Instance } | null>
  /**
   * Read a sandbox's record and this plugin's persistent state (refreshing from the shared state
   * provider first, without contacting the sandbox provider). Null when not in this profile.
   */
  readonly sandboxState?: (name: string) => Promise<{ readonly sandbox: SandboxInfo & { readonly status: string }; readonly state: Record<string, unknown> } | null>
  /**
   * Update this plugin's persistent state for one sandbox under its shared lock (refreshing
   * before `fn` and publishing afterwards). Returns null when the sandbox no longer exists.
   */
  readonly updateState?: <A>(
    name: string,
    what: string,
    fn: (sandbox: SandboxInfo & { readonly status: string }, state: PluginState) => Awaitable<A>,
  ) => Promise<A | null>
  /** What the profile's image is built from when no plugin changes it (`startFrom`): sbxctl's
   * base, and every plugin's layers. */
  readonly imageSpec: () => ImageSpec
  /** What a new sandbox starts from, after plugins' `startFrom` hooks (e.g. `[image] base` and `prebuilt`). */
  readonly startSpec?: () => Promise<ImageSpec>
  /** Sidecar image specs, whether egress proxy is used, and whether anything runs next to a sandbox that is its own
   * (a sidecar other than the edge, or the proxy of a list of destinations), computed in planning mode without minting credentials. */
  readonly companionSpecs?: () => Promise<{ readonly sidecarImages: ReadonlyArray<ImageSpec>; readonly hasEgress: boolean; readonly ownCompanions?: boolean }>
  /** Build an image now, without starting anything from it: what the provider calls it. Refused,
   * saying so, where the provider has no capability `images`. */
  readonly buildImage: (spec: ImageSpec) => Promise<string>
  /** Delete an image a snapshot was kept for (`scratch`). Sandboxes made from it keep working. */
  readonly deleteImage: (id: string) => Promise<void>
  /**
   * A sandbox that is nobody's, made to be thrown away: it is created as any sandbox of the
   * profile is, from `image`, and inside it run the steps of `base` (the repos, the setup
   * scripts), of the credential plugins (what a clone and a setup script need) and of this
   * plugin, and no others. So it has no account, no network identity, no agent and no app in
   * it, and no machine is introduced to it. `use` is handed it once it is ready, which is before
   * its setup scripts have finished. When `use` returns, a snapshot is taken and the sandbox is
   * removed, also when anything failed. Returns the snapshot, which stays: an image for a
   * provider with the capability `images`.
   */
  readonly scratch: (
    options: { readonly image: ImageSpec; readonly repo?: string; readonly branch?: string; readonly repos?: ReadonlyArray<string>; readonly clone?: GitCloneMode },
    use: (ctx: SandboxContext, instance: Instance) => Promise<void>,
  ) => Promise<{ readonly snapshot: string; readonly repo: string | null; readonly branch: string | null; readonly repos: ReadonlyArray<string> }>
}

/**
 * The word an external plugin's commands are under (a plugin loaded from a `source`, not one
 * sbxctl ships): `sbx external acme auth`. Its author names the command `acme auth`, and sbxctl
 * puts this word before it when the plugin is loaded (core/external-plugins.ts), so that the CLI,
 * `sbx commands` and the control plane's operations (`external_acme_auth`) all have it.
 */
export const EXTERNAL = "external"

/** Whether a command, by its name as sbx has it, is an external plugin's. */
export const isExternalCommand = (name: string): boolean => name.startsWith(`${EXTERNAL} `)

/** A subcommand a plugin adds to the CLI, e.g. `sbx aws-setup`. Runs in a profile. */
export interface PluginCommand {
  /** As typed after `sbx`. An external plugin's is typed after `sbx external`: sbxctl adds that word. */
  readonly name: string
  readonly summary: string
  /** Options as accepted by node:util parseArgs. */
  readonly options?: Readonly<Record<string, { type: "string" | "boolean"; multiple?: boolean; short?: string; description?: string }>>
  readonly positionals?: string
  /** What each positional is, by its name in `positionals` (`NAME`): what an MCP client is told of it. */
  readonly positionalsAbout?: Readonly<Record<string, string>>
  /**
   * What it prints with --json, as JSON Schema (never closed): what an MCP client is told it
   * answers (control/api). Without it, any object.
   */
  readonly output?: { readonly [key: string]: unknown }
  /** It prints a list (`items`, an array of its output), which MCP gives in pages (control/mcp/answers.ts). */
  readonly list?: { readonly items: string; readonly key: ReadonlyArray<string>; readonly text: ReadonlyArray<string>; readonly order?: "given" }
  /** Hidden from the command list: run by sbxctl itself (an ssh ProxyCommand, say). */
  readonly internal?: boolean
  /**
   * It needs the profile's credentials and nothing of the machine it is typed on: for a profile
   * with a control plane, the control plane runs it, and what it prints is shown here.
   */
  readonly remote?: boolean
  /** It may take minutes: over MCP a client is sent progress and keep-alives while it runs. */
  readonly long?: boolean
  /**
   * It acts on one of the profile's sandbox providers (`--provider P`), so over MCP and the API
   * it accepts an optional `provider` parameter in addition to its own options.
   */
  readonly takesProvider?: boolean
  /**
   * A sandbox may run it through its control plane, as itself (the sandbox's own `sbx`, with
   * its token): in the sandbox's profile only, with SBX_SANDBOX_CALLER saying which sandbox.
   * Only for what a sandbox may do to the whole profile: read what is stored, add its own.
   */
  readonly sandbox?: boolean
  readonly run: (ctx: CommandContext, args: { values: Record<string, unknown>; positionals: string[] }) => Awaitable<void | number>
}

/**
 * What a plugin is, for people (`sbx profile show`); only `network` changes what sbxctl does.
 * Each answers one question about a sandbox (what it runs on is the provider's, not a plugin's):
 * - `network`: how people reach it (ssh, tailscale)
 * - `credential`: what it may use without the secret going inside (models, github, aws)
 * - `harness`: which coding agent runs in it (codex, claude, antigravity, opencode); announced in `registry.agents`
 * - `client`: which app on a person's machine it is added to (t3, rex, codex-app)
 * - `tool`: what is in it for people or agents to use (lazyvim, docker, browse, mcp)
 * - `core`: sbxctl's own behaviour, written as plugins (base, sleep)
 *
 * Any kind may have a half on each person's machine (T3's pairing, Rex's host list, browse's
 * lending): `ready` sets it up and `removed` takes it away, with what this machine has in
 * `ctx.local`. `ready` runs on every `sbx up` and `sbx pair` on that machine, so a teammate gets
 * theirs by running either; nothing of it lives in the sandbox.
 */
export type PluginKind = "network" | "credential" | "harness" | "client" | "tool" | "core"

export interface PluginUiTag {
  readonly key: string
  readonly label: string
  readonly tone?: "neutral" | "info" | "success" | "warning" | "danger"
}

export interface PluginUiLink {
  readonly label: string
  readonly tag: string
  readonly urlTemplate: string
}

export interface PluginUiAction {
  readonly command: string
  readonly label: string
  readonly confirm?: boolean
  readonly scope?: "sandbox" | "tree"
  readonly tone?: "default" | "danger"
}

export interface PluginUiMetadata {
  readonly displayName: string
  readonly markSvg?: string
  readonly markIcon?: string
  readonly tags?: ReadonlyArray<PluginUiTag>
  readonly links?: ReadonlyArray<PluginUiLink>
  readonly parentTag?: string
  readonly actions?: ReadonlyArray<PluginUiAction>
}

/** A request to a webhook, as a verifier sees it. */
export interface WebhookRequest {
  /** The secret the webhook has: what the service signs with. Never empty. */
  readonly secret: string
  /** The header the webhook names, for a verifier that takes one (`takesHeader`); "" for none. */
  readonly header: string
  readonly headers: Headers
  /** The body as it came: what a signature is over. */
  readonly raw: Buffer
  /** The same as JSON, a form's fields, or text. */
  readonly body: unknown
  /** Epoch milliseconds. */
  readonly now: number
}

/** Whether a request is the service's. `why` is shown to the webhook's maker, and to whoever sent it. */
export type WebhookVerdict =
  | { readonly ok: false; readonly why: string }
  | {
      readonly ok: true
      /** As the service names it: "pull_request.opened". `--event pull_request` takes every one that goes on after a dot. */
      readonly event?: string | undefined
      /** Which delivery it is, so that one sent twice is acted on once. Without it every request is a new one. */
      readonly delivery?: string | undefined
      /** Answer this, with 200, and do nothing: a hello, or a question the service asks when it is given the address. */
      readonly reply?: Readonly<Record<string, unknown>>
    }

/** What a verifier's `send` makes a request of. */
export interface WebhookSend {
  readonly secret: string
  readonly header: string
  /** The event it is to be, as `verify` would name it; and a delivery of its own. */
  readonly event: string
  readonly delivery: string
  /** The JSON to send. */
  readonly body: unknown
  /** Epoch milliseconds. */
  readonly now: number
}

/**
 * How one service shows that a request to a webhook is its own (plugins/webhooks). It runs on the
 * control plane, for a request from anyone: it only looks, and does nothing. One that throws
 * refuses the request.
 */
export interface WebhookVerifier {
  /** What `sbx webhook add --verify` calls it: "github". */
  readonly id: string
  /** For people: "GitHub". */
  readonly name: string
  /** What to do there with the address and the secret, in a sentence or two. */
  readonly setup: string
  /** Who makes the secret: "service" for one that gives its own. Default "sbx". */
  readonly secretFrom?: "sbx" | "service"
  /** A secret in the form the service takes. Default: 32 random bytes as base64url. */
  readonly newSecret?: () => string
  /** The webhook may name the header (`--header`). */
  readonly takesHeader?: boolean
  /** Some of its events, as `verify` names them, each with what it is for: what `--event` takes. */
  readonly events?: Readonly<Record<string, string>>
  readonly verify: (request: WebhookRequest) => WebhookVerdict | Promise<WebhookVerdict>
  /** A request as the service would send it, for `sbx webhook test NAME --event EVENT`: it then goes
   * through `verify` like any other. Without it a webhook is tried without its check only. */
  readonly send?: (request: WebhookSend) => { readonly headers: Readonly<Record<string, string>>; readonly raw: string }
}

/** What a plugin does for its profile on a schedule, such as baking its image anew. */
export interface Upkeep {
  /** When, as a cron line in UTC. */
  readonly cron: string
  /** Do it. What it returns is kept, and given to the next one. Throw for one that failed: it is
   * said, `sbx doctor` shows it, and the next time is the next try. One that a restart of the
   * control plane cut off is begun again a few minutes later, with the same `kept`. */
  readonly run: (ctx: UpkeepContext) => Promise<Readonly<Record<string, unknown>>>
}

export interface UpkeepContext {
  /** What the last one that succeeded returned. */
  readonly kept: Readonly<Record<string, unknown>>
  /** Run sbx in the profile, as whoever made the profile: what it printed as JSON. */
  readonly sbx: (argv: ReadonlyArray<string>) => Promise<unknown>
  /** Change a setting of the profile, for everyone, as `sbx profile set` does. */
  readonly set: (setting: string, value: string) => Promise<void>
  readonly say: (line: string) => void
}

export interface SandboxPlugin {
  /** Unique within a profile; also names the plugin's guest steps and state. */
  readonly id: string
  readonly kind: PluginKind
  /** Public UI metadata published via `/v1/marks.json` for desktop/web clients. */
  readonly ui?: PluginUiMetadata
  /** The profile is refused, with this plugin named, when the provider lacks one of these. */
  readonly requires?: ReadonlyArray<Capability>
  /** The same for the profile's network: refused when it doesn't offer one of these, or there is none. */
  readonly needs?: ReadonlyArray<NetworkFeature>

  /** Runs first, for every plugin, before any other hook: announce what other plugins may use. */
  readonly register?: (ctx: ProfileContext) => void
  /** Before a new sandbox is created: throw if this plugin can't do its part (for example its
   * credentials are missing), so that nothing is left half-made. */
  readonly preflight?: (ctx: ProfileContext) => Awaitable<void>
  /** `sbx doctor`: is everything this plugin needs in place? */
  readonly doctor?: (ctx: ProfileContext) => Awaitable<ReadonlyArray<Finding>>
  readonly commands?: ReadonlyArray<PluginCommand>
  /** Services whose requests the profile's webhooks can be given, for a profile that has the
   * webhooks plugin. A field, as `commands` is: the control plane reads it as a request arrives. */
  readonly webhookVerifiers?: ReadonlyArray<WebhookVerifier>

  /** Work it does for its profile on a schedule. The control plane that serves the profile does it
   * (core/upkeep.ts); a profile without one has none. */
  readonly upkeep?: Upkeep

  /** Layers for the sandbox image (built once, then reused by every sandbox of the profile). */
  readonly image?: (ctx: ProfileContext) => ReadonlyArray<ImageStep>
  /**
   * Change what a new sandbox starts from. `spec` is the profile's image: sbxctl's base and every
   * plugin's layers (or what a plugin before this one made of it). Return it with another `base`,
   * or with `prebuilt` and only the steps that image lacks. Asked for every new sandbox and by
   * `sbx plan`, so it reads and changes nothing.
   */
  readonly startFrom?: (ctx: ProfileContext, spec: ImageSpec) => Awaitable<ImageSpec>
  /** Environment, egress rules, sidecars, volumes and runtime for the sandbox. */
  readonly sandbox?: (ctx: SandboxContext) => Awaitable<Partial<SandboxSpec>>
  /** Just before a boot: what to put and run inside the sandbox. May mint one-shot values. */
  readonly guest?: (ctx: SandboxContext) => Awaitable<GuestContribution>

  /** After every boot attempt, successful or not (e.g. to record what was registered). */
  readonly afterBoot?: (ctx: SandboxContext, instance: Instance) => Awaitable<void>
  /** Called asynchronously during boot when the instance is created ("created") or when the guest
   * writes a milestone to /run/sbx/events (e.g. "ssh:ready", "t3:ready"). */
  readonly bootEvent?: (ctx: SandboxContext, instance: Instance, event: string, options: { readonly pair: boolean; readonly open: boolean }) => Awaitable<void>
  /**
   * On a person's machine, before a sandbox is made or woken for them by the profile's control
   * plane: what of theirs it needs from here. What is returned is told to the control plane with
   * the request (their public key, their git name); what is to be kept for later wakes the hook
   * stores itself, as a secret of the provider (their GitHub token). Only called for a profile
   * that has a control plane.
   */
  readonly bring?: (ctx: ProfileContext) => Awaitable<PersonInfo | void>
  /**
   * A person is let in to a sandbox that runs: what they need inside it and at its edge, done
   * with the profile's credentials (their account and key, their token at the edge). Called where
   * those credentials are: on the person's own machine before `ready`, or on the profile's
   * control plane, where `ready` is never called.
   */
  readonly admit?: (ctx: SandboxContext, instance: Instance) => Awaitable<void>
  /**
   * The sandbox is up: this machine's half (its way in, its apps). `firstBoot` and `pair` say
   * whether to introduce it to clients. Never called on a control plane.
   */
  readonly ready?: (ctx: SandboxContext, instance: Instance, options: { pair: boolean; open: boolean }) => Awaitable<void>
  /** Lines for `sbx up` to print about a running sandbox. */
  readonly info?: (ctx: SandboxContext, instance: Instance) => Awaitable<ReadonlyArray<string>>
  /**
   * Look at a sandbox that is awake, with nobody asking: called for each running sandbox of the
   * profile by whatever acts on its schedules (`sbx wake --due`, every minute), as the sandbox's
   * maker where a control plane runs it. For what has to be read out of a sandbox before it
   * sleeps by itself (the start command's result). Keep it to one cheap command when nothing has
   * changed. What it notes in `ctx.state` is published with the sandbox.
   */
  readonly watch?: (ctx: SandboxContext, instance: Instance) => Awaitable<void>
  readonly beforeSleep?: (ctx: SandboxContext, instance: Instance) => Awaitable<void>
  /** Called right before `sbx spawn` creates a child sandbox from `parent`. May mint attenuated credentials in `requestContext`. */
  readonly onSpawnChild?: (ctx: SandboxContext, req: SpawnChildRequest) => Awaitable<SpawnChildContribution | void>
  /** Return a reason to refuse `sbx rm` (overridden by --force). `instance` is null when asleep. */
  readonly beforeRemove?: (ctx: SandboxContext, instance: Instance | null) => Awaitable<string | null>
  readonly removed?: (ctx: SandboxContext) => Awaitable<void>
  /** Once per command, after its last lifecycle operation: flush anything batched (e.g. one
   * restart of a desktop app for several removed sandboxes). */
  readonly finish?: (ctx: ProfileContext) => Awaitable<void>
}

/** A plugin factory's usual signature: options in, plugin out. */
export const definePlugin = (plugin: SandboxPlugin): SandboxPlugin => plugin
