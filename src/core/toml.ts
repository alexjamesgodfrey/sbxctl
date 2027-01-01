/**
 * `config.toml`: the built-in plugins declared as data, for setups that don't need config as
 * code. Layering: built-in defaults <- [defaults.<section>] <- [profiles.<name>.<section>].
 * Each section maps onto a plugin's options or onto the profile's own settings; the result is
 * the same ProfileInput a `sbxctl.config.ts` would produce.
 *
 * A repo's `.sbxctl/config.toml` is layered on top of yours, section by section:
 *   built in <- your [defaults] <- your [profiles.<base>] <- the repo's [defaults]
 *            <- the repo's [profiles.<name>] <- your own [profiles.<name>], if you have one
 * where <base> is the profile of yours that the repo's profile `extends`.
 */
import { existsSync, readFileSync } from "node:fs"
import { dirname } from "node:path"
import { parseEd25519PublicKey } from "../auth/delegated.ts"
import type { DelegatorConfig } from "./auth.ts"
import { checkZone, parseCron } from "./wake.ts"
import {
  DEFAULT_PLUGIN_POLICY,
  instantiatePreloadedPlugin,
  parsePluginPolicy,
  PLUGIN_DECL_KEYS,
  PLUGIN_DECL_NAME_RE,
  preloadExternalPlugin,
  type ExternalPluginSpec,
  type PluginPolicy,
} from "./external-plugins.ts"
import { envOf } from "./context.ts"
import { servedSettings } from "./person-settings.ts"
import type { People } from "./people.ts"
import { asRead, DEFAULTS_PROFILE, ownerRefusal, scheduleOwnerOf, servedCatalog, storedRefusal, type Catalog } from "./stored-profiles.ts"
import { profileDefaultsOf, secretsFindTheDatabase } from "./team-defaults.ts"
import type { StateProvider } from "./state-provider.ts"
import { parse, stringify } from "smol-toml"
import { formatGpu, parseGpu } from "./resources.ts"
import { CODEX_MODEL } from "../plugins/codex/index.ts"
import { validateWelcomeScript, validateWelcomeStarter } from "../plugins/welcome/starters.ts"
import { OPENCODE_VERSION } from "../plugins/opencode/index.ts"
import { GATEWAY_FORWARD_PORT } from "../plugins/gateway/index.ts"
import { antigravity, aws, board, edgeExchanges, s3Connect, browse, cache, claude, coauthors, codex, codexApp, docker, egressAllow, egressHeader, gatewayForwarder, github, image, lazyvim, mcp, models as modelProxy, opencode, rex, sessions, sleep, ssh, start, t3, t3Link, tailscale, tailscaleSsh, telemetry, webhooks } from "../plugins/index.ts"
import { DEFAULT_SANDBOX_CAN } from "../control/board-token.ts"
import { exe } from "../providers/exe/index.ts"
import { credentials as modalProfileToken, modal } from "../providers/modal/index.ts"
import { awsSecrets } from "../secrets/aws.ts"
import { awsSecretStore } from "../secrets/store.ts"
import { localStore } from "../knowledge/local.ts"
import { modalVolumeStore } from "../knowledge/modal.ts"
import { person } from "../knowledge/person.ts"
import { s3Store } from "../knowledge/s3.ts"
import { knowledgeSessions, sqlSessions, STORE_NAMES } from "../sessions/stores.ts"
import { onePassword } from "../secrets/onepassword.ts"
import { modalCron } from "../cron/modal.ts"
import { oidc, type OidcOptions } from "../auth/oidc.ts"
import { secretFields } from "./secrets.ts"
import { awsState } from "../state/aws.ts"
import { cloudflareState } from "../state/cloudflare.ts"
import { fileState } from "../state/file.ts"
import { nitro } from "../providers/nitro/index.ts"
import { PROFILE_NAME_RULE } from "./names.ts"
import { memoizeProfile, missingBase, PROFILE_RE, resolveProfile, type ExternalPluginEntry, type Gateway, type ProfileInput, type ProfileSettings, type Root } from "./config.ts"
import { isGitCloneMode, type GitCloneMode } from "./plugin.ts"
import { SbxError } from "./provider.ts"
import { validateConfigTags, type Tags } from "./tags.ts"
import type { RepoSource } from "./repo.ts"
import type { SecretProvider } from "./secrets.ts"
import type { KnowledgeStore } from "./knowledge.ts"

type Section = Record<string, any>

export const DEFAULTS: Record<string, Section> = {
  // The profile's secret provider: where the sandbox provider's own credentials are kept, when
  // they aren't on each person's machine. provider: "aws" (Secrets Manager, read with the aws CLI
  // and your AWS sign-in; region, and profile for a sign-in that isn't your default one) or
  // "1password" (an item, read with the op CLI; vault, and account when you have several).
  // keep_hours, for 1Password, which asks you to approve: how long what was read is kept on your
  // machine before it is asked again (0: never kept). [modal] secret and [exe] secret name a
  // secret in it.
  secrets: { provider: "aws", region: "us-west-2", profile: "", vault: "", account: "", keep_hours: 12 },
  // The profile's state provider: where its sandboxes are kept for everyone who uses it. A profile
  // with one is shared; one without keeps its sandboxes on each machine. provider: "aws" (a
  // DynamoDB table, reached with your AWS sign-in: table, region, and profile for a sign-in that
  // isn't your default one; region and profile default to [secrets]'s) or "cloudflare" (a D1
  // database: account_id, database, and secret, a secret of the profile's secret provider with
  // the field api_token) or "file" (a SQLite file, path: for one machine, such as a control plane's
  // own). Made once with `sbx state setup`.
  state: { provider: "", table: "sbx-state", region: "", profile: "", account_id: "", database: "sbx-state", secret: "", path: "", pinned: false },
  // The one store of the profile's sandbox secrets: store = "aws" keeps every secret its sandboxes
  // use (a person's GitHub token, p.<person>.NAME, a header rule's secret, the edge's CA) in AWS
  // Secrets Manager, under prefix in region, and never with a sandbox provider. Each sandbox's
  // edge fetches what it needs from the control plane when it starts, and keeps it in memory.
  // Needs a control plane. "": each provider keeps its own copy, as before.
  sandbox_secrets: { store: "", region: "", prefix: "sbx/store/" },
  // The profile's cron provider: what runs `sbx wake --due` every minute with nobody's machine on,
  // so that sandboxes wake when their schedules say (`sbx wake NAME --cron "0 8 * * 1-5"`).
  // provider: "modal" (a Modal function on a schedule, in the workspace and environment of
  // [modal]). It signs in to AWS as role_arn, with its Modal identity, where the profile's
  // secrets or state are there; secret names a Modal secret whose keys it gets in its
  // environment. Made once with `sbx cron setup`; needs a state provider.
  cron: { provider: "", app: "", role_arn: "", region: "", secret: "" },
  // The profile's control plane: an `sbx serve` that runs where the profile's credentials are.
  // With url, a person's machine needs none of them, only a sign-in there (`sbx login`): the
  // control plane makes, wakes and removes the sandboxes, and this machine keeps its own half
  // (its way in, its apps). On the control plane itself, and with SBX_CONTROL=off, it is not used.
  // Where the profile's control plane is (url), and where a sandbox's own sbx reaches it, when
  // not there (sandbox_url: on the control plane itself, its address as sandboxes reach it).
  control: { url: "", sandbox_url: "" },
  // The profile's auth provider: how people sign in to use it through a control plane.
  // provider: "oidc" (any OpenID Connect issuer: issuer, and client_id, the public client people
  // sign in to with a device code). Who they are is the control plane's team (`sbx team`), never
  // here. [auth.require] lists claims a sign-in must carry. [[auth.also]]: another issuer
  // whose tokens are taken for the same people (issuer, client_id or audience, require). With
  // person, it is an issuer of programs (a CI system): a token with every require claim is that
  // one name, with no email.
  auth: { provider: "", issuer: "", client_id: "", audience: "", scopes: [], require: {}, also: [], delegators: {} },
  // Which of a control plane's people may use the profile, by name; [] is everyone on its team.
  access: { people: [] },
  // Credentials: profile, a profile in ~/.modal.toml; or secret, a secret of the profile's secret
  // provider ([secrets]) with the fields token_id and token_secret. workspace only names the
  // Modal workspace for people. cpu_reserved: how many of a sandbox's CPUs Modal keeps for it, and
  // bills while it is awake whether used or not; the rest it uses when it needs them. 0: all of them.
  modal: { profile: "", secret: "", workspace: "", environment: "dev", app: "sbx", cpu_reserved: 0 },
  // exe.dev as the sandbox provider. A profile with both [modal] and [exe] says which with
  // `provider = "modal"` or `provider = "exe"` next to its sections. Credentials: ssh_key, a
  // private key file whose public half is registered with the exe.dev account; or secret, a
  // secret of the profile's secret provider ([secrets]) with the field ssh_key. placement: "standalone" (a sandbox's VM is
  // billed while it is awake) or "pool" (in `pool`, or the account's own). llm: exe.dev's model
  // gateway, which an account has on every VM: false takes it off them all, true gives it to
  // each sandbox, "" leaves the account as it is.
  exe: { ssh_key: "", secret: "", app: "sbx", placement: "standalone", pool: "", disk: "", llm: "" },
  // AWS Nitro Sandboxes as the sandbox provider. `region` says where; the rest are the names the
  // recommended setup (infra/nitro) uses, to be changed only for a cluster set up another way:
  // "" is that name.
  nitro: {
    region: "", aws_profile: "", app: "sbx", cluster: "sbx", namespace: "", runtime_class: "isolated-sandbox", disk: "ephemeral", storage_class: "",
    sidecar_service_account: "", snapshot_service_account: "", snapshot_bucket: "", ecr_repo: "", disk_gib: 30, platform: "linux/arm64", kubeconfig: "", kube_context: "",
    // `sbx reserve`: how much room may be held on the cluster ahead of time, in sandboxes. 0: none.
    reserve: 0,
    // "auto": .rafs lazy range-loaded image at >=64 MiB (.tar.zst below); "rafs"; or "tar".
    snapshot_format: "auto",
  },
  sandbox: {
    // "auto": match the T3 desktop app on the broker host. Or pin an exact npm version of `t3`.
    t3_version: "auto",
    cpu: 4.0,
    memory: 8192,
    timeout_hours: 24,
    // Minutes without use before a sandbox sleeps. [sleep] idle_minutes, when set, wins.
    idle_minutes: 30,
    keep_snapshots: 2,
    region: "",
    gpu: "",
    // "" is the provider's default (gVisor); "vm" is a full virtual machine with its own kernel.
    runtime: "",
    // Who sees sandboxes on a control plane: "profile" (everyone admitted) or "owner" (owner + admins only).
    visibility: "profile",
    // Maximum nesting depth allowed for `sbx spawn` sub-agents (0 disables).
    max_depth: 0,
    // Maximum direct child sandboxes a single parent may spawn.
    max_children: 4,
    // Docker in every sandbox. Needs, and implies, runtime "vm".
    docker: false,
    // The main repo for `sbx up NAME` without --repo, and repos cloned next to it.
    repo: "",
    // true: the main repo's own .sbxctl/setup.sh runs on every boot, as for its trusted config.
    repo_setup: false,
    // true: every wake starts from the profile's image, as a new sandbox does, not from the
    // snapshot the last one left. For sandboxes that wake to run [start] command.
    fresh: false,
    // true: allow a sandbox to resize itself from inside via `sbx resize`.
    self_resize: false,
    repos: [],
    // What people open from outside a sandbox, [{ name = "web", port = 3000 }]. With
    // serve = false the app publishes the port itself and sbxctl only knows its address.
    ports: [],
    // Dockerfile commands added to the sandbox image (slow installs, done once).
    image: [],
  },
  // Default tags seeded onto new sandboxes of this profile and shown on the dashboard; "" clears an inherited default.
  tags: {},
  // How people reach a sandbox: one of these. Tailscale: the sandbox joins your tailnet
  // (oauth_file: default <config dir>/tailscale-oauth.json). ssh: plain ssh through the
  // provider's proxy, with nothing to install and nothing public (needs connect tokens).
  tailscale: { enabled: false, tailnet: "", tag: "", hostname_prefix: "", oauth_file: "" },
  ssh: { enabled: false, relay_port: 2222, reuse_connections: false },
  // The coding agents, each in a section of its own. model: for its first-boot pane and thread.
  // [codex] auth: "proxy" (through your model proxy, like Claude; see [models]) or "api-key"
  // (straight to OpenAI, with the key in the provider secret `secret`, added at the egress:
  // `sbx secret openai`).
  codex: { enabled: true, model: CODEX_MODEL, auth: "proxy", secret: "sbx-openai" },
  // [claude] auth: "proxy" (through your model proxy) or "api-key" (straight to Anthropic, with
  // the key in the provider secret `secret`, added at the egress: `sbx secret anthropic`).
  claude: { enabled: true, model: "claude-opus-5-5", auth: "proxy", secret: "sbx-anthropic" },
  // Google Antigravity: Google's own client, which T3 runs and a terminal has as `agy`. sbx gives
  // it no credentials: a person signs in to it themselves, inside the sandbox, and that login
  // stays there. So sign in only in a sandbox that is yours alone.
  antigravity: { enabled: true },
  // OpenCode, with the model providers you declare, [opencode.providers.NAME]: OpenCode's own
  // provider block, with secret naming the provider secret whose key is added at the egress
  // (`sbx secret opencode NAME`). model: "provider/model". Providers and model are yours: in a
  // shared profile they come from your own config and only reach sandboxes you made.
  opencode: { enabled: false, version: OPENCODE_VERSION, model: "", providers: {} },
  extra_tailnet: { name: "", tag: "", oauth_file: "", ssh: [] },
  // Your model proxy. On the tailnet (tailnet_forwards), the tailnet policy is what lets sandboxes
  // in; elsewhere (a public address), key_secret names the provider secret whose SBX_MODELS_KEY
  // is added to requests to the proxy at the egress (`sbx secret models`).
  models: { anthropic_base_url: "", openai_base_url: "", tailnet_forwards: [], key_secret: "" },
  editor: { lazyvim: true, nvim_version: "0.12.4", lazygit_version: "0.67.0", nvim_config: "~/.config/nvim" },
  // enabled = false: no T3 server in sandboxes. app = false: leave T3 Code on this machine alone
  // (no pairing), for yourself, while sandboxes keep their T3 server. strip_client = true: drop
  // bundled web UI assets from the sandbox image for T3 Desktop only (~163 MB smaller).
  t3: { enabled: true, app: true, auto_pair: true, auto_confirm: true, strip_client: false },
  // S3 Connect: each sandbox's T3 server is linked to its maker's S3 Code account at relay_url, so
  // that it shows up on their phone. It links where the credentials are (on a control plane), with
  // the relay's link secret in the provider secret `secret` (field S3_LINK_SECRET). [s3.accounts]:
  // a person's S3 account by their name in sandboxes, where it is not the email they signed in with.
  s3: { enabled: false, relay_url: "", secret: "s3-connect", accounts: {}, account: "" },
  repo: {},
  // The gateway: the control plane serves each sandbox's published ports at
  // https://<sandbox>.<domain> (other ports: <sandbox>--<port>.<domain>) to whoever signs in there
  // and may use the profile. domain: the control plane's own name, with *.<domain> pointing at it
  // too. client_id: the OpenID client at [auth] issuer a browser signs in with (a public client;
  // its redirect address is https://<domain>/v1/auth/callback). Off: published ports are only
  // reached the network's way ([ssh], [tailscale]). hosts = "subdomain": a port is at
  // https://<port>.<sandbox>.<domain> instead, and a port with wildcard = true also at
  // <label>.<port>.<sandbox>.<domain>. public = true: anyone on the internet opens them, with no
  // sign-in and no client_id, for apps that authenticate on their own.
  gateway: { enabled: false, domain: "", client_id: "", public: false, hosts: "flat" },
  // What differs in the sandboxes `sbx preview` makes: idle_minutes (0: the profile's), ports
  // in place of [sandbox] ports, and [preview.repo.<name>] panes in place of the repo's own.
  // wake_url: where `sbx doorman` runs, for links that wake a sleeping preview.
  preview: { idle_minutes: 0, repo: {}, wake_url: "" },
  welcome: { enabled: true, prompt: "hello world", threads: false, starter: "default", script: "" },
  // per_person: each person acts on GitHub as themselves (their `gh auth token`), swapped in at
  // the edge (needs [aws]); otherwise everyone acts with the token in secret. broker: an identity
  // broker that gives each person's GitHub token for a sandbox's identity ({ token_endpoint,
  // audience, resource }): each person as themselves, with no token kept by sbx.
  github: { enabled: false, secret: "sbx-github", per_person: false, broker: {} },
  git: { name: "auto", email: "auto", clone: "full" },
  aws: { enabled: false, role_arn: "", identity: "provider", secret: "sbx-aws", region: "us-west-2", intercept: ["amazonaws.com"], bedrock: false },
  edge: { ca_secret: "sbx-edge-ca", memory: 512, exchanges: {} },
  rex: {
    enabled: true,
    cli: "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
    port: 8443,
    icon: "globe",
    channel: "preview",
    app_relaunch: true,
    // false: leave Rex.app on this machine alone; sandboxes still run their Rex server.
    app: true,
  },
  // The Codex desktop app on your machine gets each sandbox as a remote connection, its repos as
  // project folders; needs [ssh] and [codex]. Yours to choose, per machine: nothing of it is in a
  // sandbox.
  codex_app: { enabled: false },
  // Linked environments: T3 Code on your machine (S3 Code) is linked to each sandbox's T3 server,
  // so its agents can work there; needs [t3]. access: what they may do there, T3's modes
  // ("full-access", "auto", "auto-accept-edits", "approval-required", "read-only"). Yours, per
  // machine: the link is in your T3 Code. sandboxes: links between two of the profile's
  // sandboxes, made on request (`sbx t3-link sandbox add FROM NAME`); the team's.
  t3_link: { enabled: false, access: "full-access", sandboxes: false },
  // header: tokens for other services, added outside the sandbox. allow: hold sandboxes to a list
  // of destinations, domains ("*.example.com": its subdomains) and CIDRs; with it they reach
  // these, the hosts their credentials are for, and nothing else. false: no list, anywhere.
  egress: { header: [], allow: false },
  // MCP servers for the agents, [mcp.servers.NAME]: command (with args, env) for one the agent
  // starts, or url for an HTTP one, whose headers are written as they are, or, with secret (a
  // provider secret whose keys `$NAME` in a header names), added outside the sandbox.
  mcp: { servers: {} },
  // The agents use a person's real browser (https://opencode.ai/browse), lent from that person's
  // own machine while they are connected; needs [ssh]. Yours to choose, per machine: lend, to
  // "own" (the sandboxes you made), "all" (every one you connect to) or "off"; and context, a
  // relay of its own for a browser profile kept for agents (`sbx browse context add NAME`).
  // Once per machine: `sbx browse setup`.
  browse: { enabled: false, version: "", lend: "own", context: "" },
  // A commit made by the sandbox's shared account (T3, Rex, an agent) names the people connected
  // at that moment, each in a `Co-authored-by:` trailer; needs [ssh].
  coauthors: { enabled: false },
  // The knowledge store: where a profile keeps what should outlast its sandboxes, by repo and
  // by person. backend "local": a directory on this machine (path; "" is <state dir>/knowledge).
  // backend "s3": a bucket a team shares (bucket, region, aws_profile; made once by
  // infra/knowledge). backend "modal": a Modal Volume v2 in [modal]'s workspace and environment
  // (volume, created on first use). person: who you are in it; "" is the GitHub name `gh` is
  // signed in with.
  knowledge: { backend: "local", path: "", bucket: "", region: "us-west-2", aws_profile: "", volume: "sbx-knowledge", person: "" },
  // Cross-agent message board (`@vercel/board`) hosted alongside the control plane (`sbx serve`),
  // or external via url + egress secret. url: "" uses `[control] url` (`/v1/board/<profile>`).
  board: { enabled: false, url: "", secret: "", can: DEFAULT_SANDBOX_CAN, channels: [], mcp: true, cli: true, wake_on_inbox: true, steer_on_inbox: true, steer_target: "latest" },
  // The agents' sessions (T3's threads, Claude Code's, Codex's, OpenCode's, Antigravity's) are
  // kept when a sandbox sleeps and wakes, and sent by the sandbox itself every push_seconds
  // through the control plane: `sbx sessions ls`, `search`, `show`, `restore`. stores: where,
  // every one of them: "knowledge" ([knowledge]) and "sql" (a database with a full-text index,
  // SBX_SESSIONS_DATABASE_URL where sessions are stored, else SQLite in the state directory).
  // in_sandbox: the sandbox's own `sbx sessions` (and an MCP server) for its agents.
  sessions: { enabled: false, in_sandbox: true, stores: ["knowledge"], push_seconds: 300 },
  // Images made ahead of time, off unless enabled: `sbx image build`, `sbx image bake`.
  // base: the registry image the sandbox image is built on ("" is sbxctl's own,
  // python:3.12-slim-trixie). prebuilt: the id one of those two commands printed, which new
  // sandboxes then start from ("" builds the image when it is first needed). rebake: a cron line
  // (UTC) on which the control plane bakes it anew and gives it to new sandboxes.
  image: { enabled: false, base: "", prebuilt: "", rebake: "", ad_hoc: true },
  // Allowed S3 buckets or bucket/prefix patterns for per-sandbox S3 mounts (`Mount.from_s3` / `--s3-mount`).
  mounts: { s3_allow: [] },
  // A cache that outlives sandboxes: a volume of the provider's (local Docker), mounted at
  // mount_path, that keeps what package managers downloaded (pkg_caches) and bare mirrors of the
  // repos to clone with (git_mirrors). Each person's sandboxes use a part of it of their own.
  cache: { enabled: false, volume: "sbx-cache", mount_path: "/mnt/sbx-cache", git_mirrors: true, pkg_caches: true },
  // What a sandbox does by itself on every wake: command, a shell command line run in the main
  // repo's directory after the setup scripts ("": nothing). timeout_minutes: it is ended after
  // that long (0: never). With a wake schedule (`sbx wake NAME --cron ...`) that is a job: after
  // a scheduled wake the sandbox sleeps again when the command has ended. How it ended is noted
  // on the sandbox, and its log and the files it left in $SBX_OUT are kept in [knowledge].
  start: { command: "", timeout_minutes: 60 },
  endpoint: { enabled: false, daily_limit: 100, input_type: "json", max_input_bytes: 32768, command: "", concurrency: 1, timeout_minutes: 15, retention_days: 7, outputs: [], mcp_outputs: false, submitters: [] },
  // A new sandbox for each run of [start] command: on the cron line (in tz), one named after the
  // profile and the time is made from the profile's image; once its run has ended and it has
  // slept, it is removed if the command succeeded. keep_failed: the newest failed run's sandbox is
  // kept, asleep, to look into. owner: whose sandboxes they are ("": whoever acts on schedules).
  schedule: { cron: "", tz: "UTC", owner: "", keep_failed: true },
  // When a sandbox sleeps. ignore: sources that don't count as use, by the names `sbx activity`
  // shows ("pane:dev", "tty:*"). load: awake while the 5-minute load average is at least this
  // (0: off). keep_awake: [{ name, command }], awake while the command exits 0.
  sleep: { enabled: true, idle_minutes: 0, ignore: [], load: 0, keep_awake: [], check_seconds: 60 },
  // In-sandbox telemetry daemon: tracks hardware usage and Program Status Protocol (OSC 7501)
  // agent status, reporting to the control plane database.
  telemetry: { enabled: false, interval_seconds: 15, retention_hours: 168 },
  // Wake a sandbox, or start a run of [endpoint], when a service sends to the control plane (`sbx webhook`).
  webhooks: { enabled: false },
  // External plugins loaded from a source link (git URL, GitHub owner/repo, npm package, tarball
  // URL, or local directory): [plugins.NAME] source = "...", enabled = true, path = "", export = "", options = {}.
  plugins: {},
  // Policy for external plugins ([plugins.*]), lockable via `locked = ["plugin_policy.*"]`.
  // enabled = false disables all external plugins; allow_domains restricts sources ("*" allows all;
  // otherwise host patterns like "github.com" / "*.acme.com", "local", and "npm"; [] blocks all);
  // allow_plugins (when non-empty) restricts loading to exact { name, source, path? } entries.
  plugin_policy: { enabled: true, allow_domains: ["*"], allow_plugins: [] },
}

const isTable = (v: unknown): v is Section => typeof v === "object" && v !== null && !Array.isArray(v)

/** [github] broker, checked: undefined when it is not set (an empty table). */
const githubBroker = (raw: unknown, refuse: (why: string) => never): { tokenEndpoint: string; audience: string; resource?: string } | undefined => {
  if (raw === undefined || (isTable(raw) && Object.keys(raw).length === 0)) return undefined
  if (!isTable(raw)) refuse(`[github] broker is a table: broker = { token_endpoint = "https://auth.example.com/oauth2/token", audience = "https://auth.example.com" }`)
  const b = raw as Record<string, unknown>
  const extra = Object.keys(b).filter((k) => !["token_endpoint", "audience", "resource"].includes(k))
  if (extra.length) refuse(`[github] broker: ${extra.join(", ")} ${extra.length > 1 ? "are not settings" : "is not a setting"} of it (token_endpoint, audience, resource)`)
  if (typeof b.token_endpoint !== "string" || !/^https:\/\/[^\s]+$/.test(b.token_endpoint)) refuse(`[github] broker needs token_endpoint, the broker's RFC 8693 token endpoint (https), not ${JSON.stringify(b.token_endpoint)}`)
  if (typeof b.audience !== "string" || !b.audience) refuse("[github] broker needs audience: the `aud` the broker expects of a sandbox's identity token (its origin, usually)")
  if (b.resource !== undefined && (typeof b.resource !== "string" || !/^[\x21-\x7e]{1,200}$/.test(b.resource))) refuse(`[github] broker: resource is one word (default "github"), not ${JSON.stringify(b.resource)}`)
  return { tokenEndpoint: b.token_endpoint as string, audience: b.audience as string, ...(typeof b.resource === "string" ? { resource: b.resource } : {}) }
}

/**
 * Settings that moved to a section of their own, as [old section, old key, section, key]. The old
 * names still work: each gives its value to the new one, layer by layer, unless that same layer
 * sets the new one too. A later layer wins over an earlier one whichever name either uses.
 */
const MOVED: ReadonlyArray<readonly [string, string, string, string]> = [
  ["agents", "codex", "codex", "enabled"],
  ["welcome", "codex_model", "codex", "model"],
  ["models", "codex_auth", "codex", "auth"],
  ["models", "openai_secret", "codex", "secret"],
  ["agents", "claude", "claude", "enabled"],
  ["welcome", "claude_model", "claude", "model"],
  // From when AWS Secrets Manager was the only place a provider's credentials could be kept.
  ["modal", "aws_secret", "modal", "secret"],
  ["modal", "aws_region", "secrets", "region"],
  ["modal", "aws_profile", "secrets", "profile"],
  ["exe", "aws_secret", "exe", "secret"],
  ["exe", "aws_region", "secrets", "region"],
  ["exe", "aws_profile", "secrets", "profile"],
  // Legacy v0.5.67 name before general [tags] defaults.
  ["sandbox", "team", "tags", "team"],
]

/** A setting's name today, as "section.key", and the names it had before (see MOVED). */
export const todaysName = (key: string): string => {
  const found = MOVED.find(([from, old]) => `${from}.${old}` === key)
  return found ? `${found[2]}.${found[3]}` : key
}
export const earlierNames = (key: string): string[] => MOVED.filter(([, , to, name]) => `${to}.${name}` === key).map(([from, old]) => `${from}.${old}`)

/** One layer of settings (a profile's sections, or [defaults]) under today's names. */
export const renamed = (layer: Section): Section => {
  const out: Section = structuredClone(layer)
  for (const [from, old, to, key] of MOVED) {
    if (!isTable(out[from]) || out[from][old] === undefined) continue
    const value = out[from][old]
    delete out[from][old]
    if (!Object.keys(out[from]).length) delete out[from]
    if (out[to] === undefined) out[to] = {}
    if (isTable(out[to]) && out[to][key] === undefined) out[to][key] = value
  }
  // Normalize plugin shorthand (`name = "SOURCE"` -> `{ source: "SOURCE", enabled: true }`,
  // `name = false` -> `{ enabled: false }`) so [defaults.plugins.NAME] and [profiles.P.plugins.NAME]
  // merge key-by-key cleanly and a profile string shorthand re-enables a disabled default.
  if (isTable(out.plugins)) {
    for (const [name, value] of Object.entries(out.plugins)) {
      if (typeof value === "string") out.plugins[name] = { source: value, enabled: true }
      else if (value === false) out.plugins[name] = { enabled: false }
    }
  }
  return out
}

/** A config.toml as read, with every layer under today's names. */
export const read = (path: string): Section => {
  const file = parse(readFileSync(path, "utf8")) as Section
  if (isTable(file.defaults)) file.defaults = renamed(file.defaults)
  if (isTable(file.profiles)) for (const [name, profile] of Object.entries(file.profiles)) if (isTable(profile)) file.profiles[name] = renamed(profile)
  return file
}

/**
 * Settings that only change what happens on your own machine, never what a sandbox is: which
 * desktop apps hear of it, which AWS sign-in reads the profile's provider token, your model proxy
 * and your own MCP servers (only ever added to sandboxes you made), which browser of yours you lend, your commit author
 * and the welcome on the first boot of a sandbox you make (it runs only there, and sends nothing anywhere). In a shared repo profile these
 * are the only ones your own config can change; the rest is the repo's.
 */
export const MACHINE_ONLY: ReadonlyArray<string> = [
  "secrets.profile", "secrets.account", "secrets.keep_hours", "state.profile",
  "nitro.aws_profile", "nitro.kubeconfig", "nitro.kube_context",
  "models.anthropic_base_url", "models.openai_base_url", "models.key_secret",
  "opencode.model", "opencode.providers",
  "mcp.servers",
  "rex.app", "rex.cli", "rex.icon", "rex.app_relaunch",
  "t3.app", "t3.auto_pair", "t3.auto_confirm",
  "codex_app.enabled",
  "t3_link.enabled", "t3_link.access",
  "browse.lend", "browse.context",
  "git.name", "git.email",
  "s3.account",
  "aws.bedrock",
  "welcome.enabled", "welcome.prompt", "welcome.threads", "welcome.starter", "welcome.script",
  "knowledge.path", "knowledge.aws_profile", "knowledge.person",
]

/** Combine `locked` lists across layers: `[defaults]` and `[profiles.<name>]` are additive. */
export const mergeLocked = (a: unknown, b: unknown): unknown => {
  if (a === undefined) return b
  if (b === undefined) return a
  if (Array.isArray(a) && Array.isArray(b)) return [...new Set([...a, ...b])]
  return Array.isArray(a) ? b : a
}

/** Validate and normalize a `locked` setting list. */
export const checkedLocked = (refuse: (message: string) => never, value: unknown): string[] => {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.some((one) => typeof one !== "string" || !one.trim())) {
    refuse(`locked must be a list of setting names (such as ["aws.bedrock", "models.*"]), not ${JSON.stringify(value)}`)
  }
  const normalized: string[] = []
  for (const raw of value) {
    const trimmed = raw.trim()
    const item = trimmed === "*" || trimmed.endsWith(".*") ? trimmed : todaysName(trimmed)
    if (!normalized.includes(item)) normalized.push(item)
  }
  return normalized
}

/** Whether `setting` ("section.key", or top-level key) matches any rule in `locked`. */
export const isLocked = (setting: string, rules: ReadonlyArray<string>): boolean => {
  if (!rules.length || setting === "locked" || setting === "extends") return false
  const canonical = todaysName(setting)
  const dot = canonical.indexOf(".")
  const section = dot < 0 ? undefined : canonical.slice(0, dot)
  return rules.some((raw) => {
    const rule = raw.trim()
    if (!rule) return false
    if (rule === "*") return true
    if (section !== undefined && rule === `${section}.*`) return true
    return todaysName(rule) === canonical
  })
}

/**
 * What a person says once, for every profile, at the top of their own `config.toml`:
 * `aws_profile`, the profile of the aws CLI on this machine that sbx signs in to AWS with. It is
 * theirs and their machine's, so a repo's config cannot say it. A profile whose AWS account is
 * another one names its own sign-in in its sections (YOUR_AWS_SIGN_IN).
 */
export interface Yours {
  readonly awsProfile?: string
  /** True when `awsProfile` comes from a person's own config layered onto a repo's. */
  readonly personal?: boolean
  /** A person's own MCP servers in a shared profile, kept apart from the team's (`ownServers`). */
  readonly mcpServers?: Section
  /** Directory of the config file being resolved (for relative local plugin paths). */
  readonly configDir?: string
  /** Per-plugin base directory override (when a repo profile inherits plugins from the user's config). */
  readonly pluginBaseDirs?: Readonly<Record<string, string>>
  /** True during `sbx config check`: allow uncached remote plugins without network fetch. */
  readonly allowUncachedPlugins?: boolean
  /** On a control plane: its people (core/people.ts), whom the profile's sign-in knows. */
  readonly people?: People
}

/** The settings of a profile that name an AWS sign-in on this machine: `aws_profile` is each one's default. */
export const YOUR_AWS_SIGN_IN: ReadonlyArray<string> = ["secrets.profile", "nitro.aws_profile", "knowledge.aws_profile"]

/** `aws_profile` of a person's own config, as parsed. */
const yoursOf = (file: Section | undefined, path: string): Yours => {
  const named: unknown = file?.aws_profile
  if (named === undefined || named === "") return {}
  if (typeof named !== "string") throw new SbxError({ message: `${path}: aws_profile is the name of a profile of the aws CLI on this machine, like "work", not ${JSON.stringify(named)}` })
  return { awsProfile: named }
}

/** `aws_profile` as the layer of settings it stands for, under the profiles' own (for `sbx profile settings`). */
const yoursLayer = (yours: Yours, locked: ReadonlyArray<string> = []): Layer[] => {
  if (!yours.awsProfile) return []
  const data: Section = {}
  for (const key of YOUR_AWS_SIGN_IN) {
    if (yours.personal && isLocked(key, locked)) continue
    const [section, name] = key.split(".") as [string, string]
    ;(data[section] ??= {})[name] = yours.awsProfile
  }
  return Object.keys(data).length ? [{ from: "your aws_profile", data }] : []
}

/**
 * Of those, what a person may keep on a control plane for themselves: what touches only their own
 * apps and sandboxes. Not how the control plane reaches the team's accounts (its AWS sign-in, its
 * cluster, where it keeps things). A provider secret's name only when the secret is their own
 * (`ownSecretValue`): another would let a person have a team secret sent where they say.
 */
export const PERSON_ONLY: ReadonlyArray<string> = MACHINE_ONLY.filter((key) => !/^(secrets|state|nitro|knowledge)\./.test(key))

/** A secret of one person's: `p.{person}.NAME`, which is in each sandbox its maker's, or `p.<their name>.NAME`. */
const ownName = (value: unknown, person: string): boolean =>
  typeof value === "string" && (value.startsWith("p.{person}.") || value.startsWith(`p.${person}.`))

/**
 * A person's own setting that names a provider secret must name one of theirs. Their OpenCode
 * providers each name one: a provider of theirs is laid over the team's of the same name, and
 * its secret over the team's, so the team's key is never added for an address they gave.
 */
export const ownSecretValue = (key: string, value: unknown, person: string): boolean => {
  if (key === "models.key_secret") return ownName(value, person)
  if (key === "opencode.providers") return isTable(value) && Object.values(value).every((provider) => isTable(provider) && ownName(provider.secret, person))
  // An MCP server of theirs needs no secret, but one it names is theirs.
  if (key === "mcp.servers") return isTable(value) && Object.values(value).every((server) => isTable(server) && (server.secret === undefined || ownName(server.secret, person)))
  return true
}

/**
 * A person's own settings in a shared profile, with their MCP servers taken out to be given to
 * the profile as theirs (`Yours.mcpServers`): not laid over the team's, where one of the same
 * name would take the team's secret for an address they gave, and they go only into sandboxes
 * that person made (plugins/mcp).
 */
const ownServers = (kept: Section): { kept: Section; servers?: Section } => {
  const servers = isTable(kept.mcp) ? kept.mcp.servers : undefined
  if (servers === undefined) return { kept }
  const { servers: _, ...mcp } = kept.mcp as Section
  const rest: Section = { ...kept, mcp }
  if (!Object.keys(mcp).length) delete rest.mcp
  return { kept: rest, servers }
}

/**
 * A person's own model proxy is used with their own key, or none: the team's key is not added for
 * an address they gave. What is left of their settings once it is so.
 */
const ownModels = (kept: Section): Section => {
  const models = kept.models
  if (isTable(models) && (models.anthropic_base_url !== undefined || models.openai_base_url !== undefined) && models.key_secret === undefined) {
    return { ...kept, models: { ...models, key_secret: "" } }
  }
  return kept
}

/** One layer of a profile's settings, and who it is from (for `sbx profile settings`). */
interface Layer {
  readonly from: string
  readonly data: Section
}

/** Whether a profile's own sections (over [defaults]) give it a state provider: it is shared.
 * `shared = true` as well, from before there were state providers, which is refused when the
 * profile is read with a message saying what to write instead. */
const sharedIn = (own: Section | undefined, defaults: Section | undefined): boolean => {
  const provider = (isTable(own?.state) && own.state.provider !== undefined ? own.state.provider : isTable(defaults?.state) ? defaults.state.provider : undefined) ?? ""
  return Boolean(provider) || (own?.shared ?? defaults?.shared) === true
}

/** The keys of a profile's own sections, as "section.key" ("key" for one at its top level). */
const keysOf = (data: Section): string[] =>
  Object.entries(data).flatMap(([section, value]) => (isTable(value) ? Object.keys(value).map((key) => `${section}.${key}`) : [section]))

/** Only what a person's own config may change (respecting `allowed` and `locked`); and what was left out. */
const filterPersonal = (
  mine: Section,
  options: { readonly allowed?: ReadonlyArray<string>; readonly locked: ReadonlyArray<string>; readonly keepExtends?: boolean },
): { kept: Section; ignored: string[] } => {
  const kept: Section = {}
  const ignored: string[] = []
  for (const [section, value] of Object.entries(mine)) {
    if (section === "extends") {
      if (options.keepExtends) kept.extends = value
      else ignored.push(section)
      continue
    }
    if (section === "locked") {
      ignored.push(section)
      continue
    }
    if (!isTable(value)) {
      if ((!options.allowed || options.allowed.includes(section)) && !isLocked(section, options.locked)) kept[section] = value
      else ignored.push(section)
      continue
    }
    for (const [key, setting] of Object.entries(value)) {
      const full = `${section}.${key}`
      if ((!options.allowed || options.allowed.includes(full)) && !isLocked(full, options.locked)) (kept[section] ??= {})[key] = setting
      else ignored.push(full)
    }
  }
  return { kept, ignored }
}

/** Each setting as the layers leave it, with the layer it comes from. */
const describe = (layers: ReadonlyArray<Layer>, changeable: (key: string) => boolean, more: Omit<ProfileSettings, "sections">): ProfileSettings => {
  const merged = layers.map((layer) => layer.data).reduce(merge, {}) as Section
  const lockedCombined = layers.reduce<unknown>((acc, layer) => mergeLocked(acc, layer.data.locked), undefined)
  const locked = more.locked ?? []
  if (locked.length) merged.locked = [...locked]
  else if (lockedCombined !== undefined) merged.locked = lockedCombined
  const fromOf = (section: string, key?: string) => {
    for (let i = layers.length - 1; i >= 0; i--) {
      const data = layers[i]!.data
      const has = key === undefined ? data[section] !== undefined && !isTable(data[section]) : isTable(data[section]) && data[section][key] !== undefined
      if (has) return layers[i]!.from
    }
    return "default"
  }
  const sections: Array<ProfileSettings["sections"][number]> = []
  const top = Object.entries(merged).filter(([, value]) => !isTable(value))
  if (top.length) {
    sections.push({
      name: "",
      entries: top.map(([key, value]) => ({
        key,
        value,
        from: fromOf(key),
        changeable: changeable(key),
        ...(isLocked(key, locked) ? { locked: true } : {}),
      })),
    })
  }
  for (const [name, value] of Object.entries(merged)) {
    if (!isTable(value)) continue
    sections.push({
      name,
      entries: Object.entries(value).map(([key, v]) => ({
        key,
        value: v,
        from: fromOf(name, key),
        changeable: changeable(`${name}.${key}`),
        ...(isLocked(`${name}.${key}`, locked) ? { locked: true } : {}),
      })),
    })
  }
  return { sections, ...more }
}

const merge = (base: Section, over: Section): Section => {
  const out: Section = structuredClone(base)
  for (const [key, value] of Object.entries(over)) out[key] = isTable(value) && isTable(out[key]) ? merge(out[key], value) : structuredClone(value)
  return out
}

/** One profile's sections, layered. */
export const layered = (file: Section, name: string): Record<string, Section> => {
  const defaults = renamed(file.defaults ?? {})
  const own = renamed(file.profiles?.[name] ?? {})
  const out = merge(merge(DEFAULTS, defaults), own) as Record<string, Section>
  const locked = mergeLocked(defaults.locked, own.locked)
  if (locked !== undefined) out.locked = locked as Section
  return out
}

/** The plugins and settings a profile's sections stand for. */
export const profileInput = (name: string, c: Record<string, Section>, yours: Yours = {}): ProfileInput => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }
  const locked = checkedLocked(refuse, c.locked)
  /** The AWS sign-in on this machine for one part of the profile: the one it names, else the person's for every profile. */
  const awsProfile = (own: unknown, setting: string): string =>
    typeof own === "string" && own ? own : yours.personal && isLocked(setting, locked) ? "" : (yours.awsProfile ?? "")
  /** A plugin that refuses its options says so as an error of the profile's section. */
  const checked = <A>(section: string, make: () => A): A => {
    try {
      return make()
    } catch (cause) {
      return refuse(`${section} ${(cause as Error).message.replace(/^[a-z-]+: /, "")}`)
    }
  }
  const m = c.modal!
  const x = c.exe!
  const n = c.nitro!
  const hasModal = Boolean(m.profile || m.secret)
  const hasExe = Boolean(x.ssh_key || x.secret)
  const hasNitro = Boolean(n.region || n.aws_profile)
  const configured = [hasModal && "modal", hasExe && "exe", hasNitro && "nitro"].filter(Boolean) as string[]
  // With settings for one of them, that is the provider. With several, a sandbox of the profile can
  // be made on any of them, and `provider` names the one a new sandbox gets unless another is
  // asked for (`sbx up NAME --provider X`).
  const which: unknown = c.provider ?? (configured.length === 1 ? configured[0]! : "modal")
  if (which !== "modal" && which !== "exe" && which !== "nitro") refuse(`provider is "modal", "exe" or "nitro", not ${JSON.stringify(which)}`)
  if (c.provider === undefined && configured.length > 1) {
    refuse(`has settings for several providers (${configured.join(", ")}): say which a new sandbox is made on unless another is asked for, [profiles.${name}] provider = ${configured.map((p) => `"${p}"`).join(" or ")}`)
  }
  if (which === "modal" && !hasModal) refuse(`needs Modal credentials: [profiles.${name}.modal] profile = "<a profile in ~/.modal.toml>", or secret = "<a secret of its secret provider, [secrets]>"`)
  if (which === "exe" && !hasExe) refuse(`needs exe.dev credentials: [profiles.${name}.exe] ssh_key = "<a private key registered with your exe.dev account>", or secret = "<a secret of its secret provider, [secrets]>"`)
  if (which === "nitro" && !n.region && !process.env.AWS_REGION && !process.env.AWS_DEFAULT_REGION) refuse(`needs the AWS region of its cluster: [profiles.${name}.nitro] region = "us-west-2"`)
  const from = c.secrets!
  if (from.provider !== "aws" && from.provider !== "1password") refuse(`[secrets] provider is "aws" or "1password", not ${JSON.stringify(from.provider)}`)
  if (typeof from.keep_hours !== "number" || !Number.isFinite(from.keep_hours) || from.keep_hours < 0) refuse(`[secrets] keep_hours is a number of hours, 0 or more, not ${JSON.stringify(from.keep_hours)}`)
  /** The profile's secret provider. Made only for a profile whose provider's credentials are a secret. */
  const secretProvider = (): SecretProvider =>
    from.provider === "1password"
      ? onePassword({ ...(from.vault ? { vault: from.vault } : {}), ...(from.account ? { account: from.account } : {}), keepHours: from.keep_hours })
      : awsSecrets({ region: from.region, ...(awsProfile(from.profile, "secrets.profile") ? { profile: awsProfile(from.profile, "secrets.profile") } : {}) })
  if (x.llm !== "" && typeof x.llm !== "boolean") refuse(`[exe] llm is true, false or "" (leave the account as it is), not ${JSON.stringify(x.llm)}`)
  const tailnet = c.tailscale!.enabled === true
  const sshOn = c.ssh!.enabled === true
  if (tailnet && sshOn) refuse("has two networks: turn one of [tailscale] and [ssh] off")
  if (!tailnet && !sshOn) refuse("needs a network: [tailscale] enabled = true, or [ssh] enabled = true")
  if (tailnet && !c.tailscale!.tailnet) refuse('needs a tailnet: [defaults.tailscale] tailnet = "<name>.ts.net"')
  const sandbox = c.sandbox!
  if (sandbox.docker && !["", "vm"].includes(sandbox.runtime)) refuse(`[sandbox] docker = true needs runtime = "vm", not "${sandbox.runtime}"`)
  if (!["profile", "owner"].includes(sandbox.visibility)) refuse(`[sandbox] visibility is "profile" or "owner", not ${JSON.stringify(sandbox.visibility)}`)
  let tags: Tags = {}
  try {
    tags = validateConfigTags(c.tags, "[tags]")
  } catch (cause) {
    refuse(cause instanceof Error ? cause.message : String(cause))
  }
  if (!Number.isInteger(sandbox.max_depth) || sandbox.max_depth < 0 || sandbox.max_depth > 5) refuse(`[sandbox] max_depth must be an integer between 0 and 5, got ${JSON.stringify(sandbox.max_depth)}`)
  if (!Number.isInteger(sandbox.max_children) || sandbox.max_children < 0 || sandbox.max_children > 32) refuse(`[sandbox] max_children must be an integer between 0 and 32, got ${JSON.stringify(sandbox.max_children)}`)
  if (typeof c.image!.ad_hoc !== "boolean") refuse(`[image] ad_hoc is true or false, not ${JSON.stringify(c.image!.ad_hoc)}`)
  if (!Array.isArray(c.mounts!.s3_allow) || !c.mounts!.s3_allow.every((x: unknown) => typeof x === "string" && x.trim().length > 0)) {
    refuse(`[mounts] s3_allow must be a list of bucket or bucket/prefix strings, not ${JSON.stringify(c.mounts!.s3_allow)}`)
  }
  const s3Allow = (c.mounts!.s3_allow as string[]).map((s) => s.trim())
  if (typeof sandbox.self_resize !== "boolean") refuse(`[sandbox] self_resize is true or false, not ${JSON.stringify(sandbox.self_resize)}`)
  if (typeof sandbox.gpu !== "string") refuse(`[sandbox] gpu is a string (e.g. "T4", "A100:2", or ""), not ${JSON.stringify(sandbox.gpu)}`)
  let defaultGpu: string | undefined
  try {
    const parsed = parseGpu(sandbox.gpu)
    defaultGpu = parsed ? formatGpu(parsed) : undefined
  } catch (cause) {
    refuse(`[sandbox] ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!isGitCloneMode(c.git!.clone)) refuse(`[git] clone is "full", "thin" or "blobless", not ${JSON.stringify(c.git!.clone)}`)
  const rest = c.sleep!
  // The knowledge store, made when something asks for it: the stored sessions, a start command's results.
  let madeStore: KnowledgeStore | undefined
  const knowledgeStore = (): KnowledgeStore => {
    if (madeStore) return madeStore
    const k = c.knowledge!
    if (k.backend !== "local" && k.backend !== "s3" && k.backend !== "modal") {
      throw new Error(`backend is "local" (a directory on this machine), "s3" (a bucket) or "modal" (a Modal Volume), not ${JSON.stringify(k.backend)}`)
    }
    madeStore =
      k.backend === "s3"
        ? s3Store({ bucket: String(k.bucket ?? ""), region: String(k.region || "us-west-2"), ...(awsProfile(k.aws_profile, "knowledge.aws_profile") ? { profile: awsProfile(k.aws_profile, "knowledge.aws_profile") } : {}) })
        : k.backend === "modal"
          ? (() => {
              if (!hasModal) throw new Error(`backend = "modal" keeps its volume in the Modal workspace of [modal], which this profile has no credentials for: [profiles.${name}.modal] profile = "..." or secret = "..."`)
              return modalVolumeStore({
                volume: String(k.volume ?? "sbx-knowledge"),
                ...(m.profile ? { profile: m.profile } : { secret: { from: secretProvider(), name: m.secret } }),
                ...(m.workspace ? { workspace: m.workspace } : {}),
                environment: m.environment,
              })
            })()
          : localStore(k.path ? { path: String(k.path) } : {})
    return madeStore
  }
  const knowledgePerson = () => person(c.knowledge!.person ? String(c.knowledge!.person) : undefined)
  if (typeof c.start!.command !== "string") refuse(`[start] command is a shell command line, not ${JSON.stringify(c.start!.command)}`)
  const startCommand = String(c.start!.command).trim()
  const trigger = c.endpoint!
  if (typeof trigger.enabled !== "boolean") refuse("[endpoint] enabled is true or false")
  if (trigger.enabled) {
    if (typeof trigger.command !== "string" || !trigger.command.trim() || trigger.command.length > 4096 || trigger.command.includes("\0")) refuse("[endpoint] command must be a fixed shell command of 1 to 4096 characters")
    if (!["json", "object", "string"].includes(trigger.input_type)) refuse("[endpoint] input_type is json, object or string")
    for (const [field, max] of [["daily_limit", 10000], ["max_input_bytes", 262144], ["concurrency", 16], ["timeout_minutes", 60], ["retention_days", 30]] as const) {
      if (!Number.isInteger(trigger[field]) || trigger[field] < 1 || trigger[field] > max) refuse(`[endpoint] ${field} must be between 1 and ${max}`)
    }
    if (!Array.isArray(trigger.outputs) || trigger.outputs.length > 16 || new Set(trigger.outputs).size !== trigger.outputs.length || !trigger.outputs.every((file: unknown) => typeof file === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(file))) refuse("[endpoint] outputs must list up to sixteen file names without directories")
    if (trigger.mcp_outputs !== false && (!Array.isArray(trigger.mcp_outputs) || !trigger.mcp_outputs.every((file: unknown) => trigger.outputs.includes(file)))) refuse("[endpoint] mcp_outputs is a subset of outputs or false to share all retained files")
    if (!Array.isArray(trigger.submitters) || !trigger.submitters.every((name: unknown) => typeof name === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99}$/.test(name))) refuse("[endpoint] submitters must be a list of account names")
  }
  const sch = c.schedule!
  const scheduleCron = typeof sch.cron === "string" ? sch.cron.trim().split(/\s+/).filter(Boolean).join(" ") : refuse(`[schedule] cron is a cron line, not ${JSON.stringify(sch.cron)}`)
  if (scheduleCron) {
    try {
      parseCron(scheduleCron)
      checkZone(String(sch.tz || "UTC"))
    } catch (cause) {
      refuse(`[schedule] ${cause instanceof Error ? cause.message : String(cause)}`)
    }
    if (!startCommand) refuse("[schedule] cron makes a new sandbox for each run of [start] command: set that too")
    if (typeof sch.owner !== "string") refuse(`[schedule] owner is an account name, not ${JSON.stringify(sch.owner)}`)
  }
  if (!Array.isArray(rest.ignore) || !Array.isArray(rest.keep_awake)) refuse("[sleep] ignore and keep_awake are lists")
  const xt = c.extra_tailnet!
  const models = c.models!
  const hasProxy = models.anthropic_base_url || models.openai_base_url || models.tailnet_forwards.length
  const browseOn = c.browse!.enabled === true
  const servers = c.mcp!.servers
  if (!isTable(servers)) refuse("[mcp] servers is a table of servers: [mcp.servers.NAME]")
  const ownMcp = yours.mcpServers ?? {}
  if (!isTable(ownMcp)) refuse("[mcp] servers of yours is a table of servers: [mcp.servers.NAME]")
  const ghBroker = githubBroker(c.github!.broker, refuse)
  if (c.github!.per_person && !ghBroker && !c.aws!.enabled) refuse("[github] per_person = true needs [aws]: each person's token is added by the edge sidecar")
  const panesOf = (repos: Section | undefined) => {
    const panes: Record<string, Array<{ label: string; command: string }>> = {}
    for (const [repo, settings] of Object.entries(repos ?? {})) if (settings?.panes) panes[repo] = settings.panes
    return panes
  }
  const repoPanes = panesOf(c.repo)
  const previewPanes = panesOf(c.preview!.repo)
  if (c.shared !== undefined && typeof c.shared !== "boolean") refuse(`shared is true or false, not ${JSON.stringify(c.shared)}`)
  const st = c.state!
  if (!["", "aws", "cloudflare", "file"].includes(st.provider)) refuse(`[state] provider is "aws", "cloudflare" or "file", not ${JSON.stringify(st.provider)}`)
  if (st.provider === "file" && !st.path) refuse(`[state] provider = "file" needs the SQLite file: path = "/var/lib/sbx/state.db"`)
  if ((c.shared as unknown) === true && !st.provider) {
    refuse(`shared = true is now said by where the sandboxes are kept. In its place: [profiles.${name}.state] provider = "aws" (a DynamoDB table, with your AWS sign-in) or "cloudflare" (a D1 database), then \`sbx state setup\` once`)
  }
  if (st.provider === "cloudflare" && !st.account_id) refuse(`[state] provider = "cloudflare" needs the account: account_id = "<the Cloudflare account's id>"`)
  if (st.provider === "cloudflare" && !st.secret) refuse(`[state] provider = "cloudflare" needs its API token: secret = "<a secret of the profile's secret provider, [secrets], with the field api_token>"`)
  /** The aws sign-in is the secret provider's, unless the state provider says another. */
  // On a control plane, where its database is was fixed from its file alone (withCatalog): no
  // fallback to [secrets], which a team setting changes.
  const fromAws = from.provider === "aws" && st.pinned !== true
  const stateProfile = st.pinned === true ? st.profile : awsProfile(st.profile || (fromAws ? from.profile : ""), "state.profile")
  const state =
    st.provider === "aws"
      ? awsState({ table: st.table, region: st.region || (fromAws ? from.region : "") || "us-west-2", ...(stateProfile ? { profile: stateProfile } : {}) })
      : st.provider === "cloudflare"
        ? checked("[state]", () => cloudflareState({ accountId: st.account_id, database: st.database, token: { from: secretProvider(), name: st.secret } }))
        : st.provider === "file"
          ? fileState({ path: st.path })
          : undefined

  const ss = c.sandbox_secrets!
  if (!["", "aws"].includes(ss.store)) refuse(`[sandbox_secrets] store is "aws" (AWS Secrets Manager) or "" (each provider keeps its own copy), not ${JSON.stringify(ss.store)}`)
  if (typeof ss.prefix !== "string") refuse(`[sandbox_secrets] prefix is what each secret's name in the store starts with, such as "sbx/store/", not ${JSON.stringify(ss.prefix)}`)
  // Where the store is, also before it is turned on: `sbx secret migrate --keep-copies` fills it first.
  const storeAt = checked("[sandbox_secrets]", () => awsSecretStore({ region: String(ss.region || (fromAws ? from.region : "") || "us-west-2"), prefix: ss.prefix }))
  const secretStore = ss.store === "aws" ? storeAt : undefined

  const cr = c.cron!
  if (!["", "modal"].includes(cr.provider)) refuse(`[cron] provider is "modal", not ${JSON.stringify(cr.provider)}`)
  if (cr.provider && !st.provider) refuse(`[cron] needs the profile's sandboxes kept where it can read them: a state provider, [profiles.${name}.state] provider = "aws" or "cloudflare"`)
  if (cr.provider === "modal" && !hasModal) refuse(`[cron] provider = "modal" runs in the Modal workspace of [modal], which this profile has no credentials for: [profiles.${name}.modal] secret = "..."`)
  const cron =
    cr.provider === "modal"
      ? modalCron({
          profile: name,
          ...(cr.app ? { app: cr.app } : {}),
          environment: m.environment,
          ...(m.workspace ? { workspace: m.workspace } : {}),
          token: async () => {
            if (m.profile) return modalProfileToken(m.profile)
            const found = await secretFields({ from: secretProvider(), name: m.secret }, "the Modal token", ["token_id", "token_secret"])
            return { tokenId: found.token_id!, tokenSecret: found.token_secret! }
          },
          ...(cr.role_arn ? { roleArn: cr.role_arn } : {}),
          ...(cr.region || (cr.role_arn && fromAws) ? { region: cr.region || from.region } : {}),
          ...(cr.secret ? { secret: cr.secret } : {}),
        })
      : undefined

  const ctl = c.control!
  if (typeof ctl.url !== "string") refuse(`[control] url is the address of the profile's control plane, not ${JSON.stringify(ctl.url)}`)
  const au = c.auth!
  if (!["", "oidc"].includes(au.provider)) refuse(`[auth] provider is "oidc", not ${JSON.stringify(au.provider)}`)
  for (const key of ["scopes"]) if (!Array.isArray(au[key])) refuse(`[auth] ${key} is a list, not ${JSON.stringify(au[key])}`)
  for (const key of ["require", "delegators"]) if (!isTable(au[key])) refuse(`[auth.${key}] is a table, not ${JSON.stringify(au[key])}`)
  const delegators: Record<string, DelegatorConfig> = {}
  for (const [dName, rawCfg] of Object.entries(au.delegators)) {
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(dName)) refuse(`[auth.delegators.${dName}] delegator name must match [a-z0-9][a-z0-9_-]*`)
    if (!isTable(rawCfg)) refuse(`[auth.delegators.${dName}] must be a table`)
    const cfg = rawCfg as Record<string, unknown>
    if (typeof cfg.public_key !== "string" || !cfg.public_key.trim()) refuse(`[auth.delegators.${dName}] requires public_key`)
    checked(`[auth.delegators.${dName}]`, () => parseEd25519PublicKey(String(cfg.public_key)))
    let profiles: string[] | undefined
    if (cfg.profiles !== undefined) {
      if (!Array.isArray(cfg.profiles) || cfg.profiles.some((p: unknown) => typeof p !== "string" || !p)) {
        refuse(`[auth.delegators.${dName}] profiles must be a list of profile names`)
      }
      profiles = (cfg.profiles as unknown[]).map(String)
    }
    if (cfg.issuer !== undefined && typeof cfg.issuer !== "string") refuse(`[auth.delegators.${dName}] issuer must be a string`)
    delegators[dName] = {
      publicKey: String(cfg.public_key),
      ...(profiles ? { profiles } : {}),
      ...(typeof cfg.issuer === "string" && cfg.issuer.trim() ? { issuer: cfg.issuer.trim() } : {}),
    }
  }
  if (!Array.isArray(au.also) || au.also.some((one: unknown) => !isTable(one))) refuse(`[[auth.also]] is a list of tables (issuer, client_id or audience), not ${JSON.stringify(au.also)}`)
  const open = c.access!.people as unknown[]
  if (!Array.isArray(open) || open.some((one) => typeof one !== "string" || !one)) refuse(`[access] people is a list of names (\`sbx team ls\`), not ${JSON.stringify(open)}`)
  const oidcOptions = (clientId: string): OidcOptions => ({
    issuer: String(au.issuer),
    clientId,
    ...(au.audience ? { audience: String(au.audience) } : {}),
    ...(au.scopes.length ? { scopes: au.scopes.map(String) } : {}),
    ...(yours.people ? { people: yours.people } : {}),
    ...(open.length ? { access: open.map(String) } : {}),
    require: Object.fromEntries(Object.entries(au.require).map(([claim, value]) => [claim, String(value)])),
    ...(au.also.length
      ? {
          also: au.also.map((one: Section) => ({
            issuer: String(one.issuer ?? ""),
            ...(one.client_id ? { clientId: String(one.client_id) } : {}),
            ...(one.audience ? { audience: String(one.audience) } : {}),
            ...(isTable(one.require) ? { require: Object.fromEntries(Object.entries(one.require).map(([claim, value]) => [claim, String(value)])) } : {}),
            ...(one.person !== undefined ? { person: String(one.person) } : {}),
          })),
        }
      : {}),
  })
  const auth = au.provider === "oidc" ? checked("[auth]", () => oidc(oidcOptions(String(au.client_id)))) : undefined
  const gw = c.gateway!
  // A control plane's profile (its [auth], or [control] url where people use it): elsewhere nothing serves the ports.
  const gatewayServed = au.provider === "oidc" || Boolean(ctl.url)
  const gateway: Gateway | undefined =
    gw.enabled === true
      ? checked("[gateway]", () => {
          const domain = String(gw.domain ?? "").trim().toLowerCase().replace(/\.$/, "")
          const clientId = String(gw.client_id ?? "").trim()
          const taken = [...(Array.isArray(c.sandbox!.ports) ? c.sandbox!.ports : []), ...(Array.isArray(c.preview!.ports) ? c.preview!.ports : [])].find((p: { port?: unknown }) => p?.port === GATEWAY_FORWARD_PORT)
          if (taken) throw new Error(`port ${GATEWAY_FORWARD_PORT} is the gateway's own in the sandbox, so no app may publish it: ${JSON.stringify(taken)}`)
          if (gw.public !== undefined && typeof gw.public !== "boolean") throw new Error(`public is true or false, got ${JSON.stringify(gw.public)}`)
          if (gw.hosts !== undefined && gw.hosts !== "flat" && gw.hosts !== "subdomain") throw new Error(`hosts is "flat" or "subdomain", got ${JSON.stringify(gw.hosts)}`)
          const open = gw.public === true
          if (open) {
            const entered = [...(Array.isArray(c.sandbox!.ports) ? c.sandbox!.ports : []), ...(Array.isArray(c.preview!.ports) ? c.preview!.ports : [])].find((p: { enter?: unknown }) => p?.enter)
            if (entered) throw new Error(`a public gateway runs no enter command (nobody signs in to run it as): ${JSON.stringify(entered)}`)
          }
          if (!domain || (!clientId && !open)) {
            if (!gatewayServed) return undefined
            throw new Error(open ? 'needs domain, the control plane\'s own name ("sbx.example.com")' : 'needs domain, the control plane\'s own name ("sbx.example.com"), and client_id, the OpenID client a browser signs in with')
          }
          return {
            domain,
            clientId,
            ...(open ? { public: true } : {}),
            ...(gw.hosts === "subdomain" ? { hosts: "subdomain" as const } : {}),
            ...(au.provider === "oidc" && clientId ? { auth: oidc(oidcOptions(clientId)) } : {}),
          }
        })
      : undefined
  // The same client signs people in at the control plane's own address (its dashboard, MCP
  // clients' OAuth) whether or not the gateway serves this profile's sandboxes.
  const browserDomain = String(gw.domain ?? "").trim().toLowerCase().replace(/\.$/, "")
  const browserClient = String(gw.client_id ?? "").trim()
  const browserSignIn: Gateway | undefined =
    gateway ?? (au.provider === "oidc" && browserDomain && browserClient ? checked("[gateway]", () => ({ domain: browserDomain, clientId: browserClient, auth: oidc(oidcOptions(browserClient)) })) : undefined)

  const build = {
    modal: () =>
      checked("[modal]", () => modal({
        ...(m.profile ? { profile: m.profile } : { secret: { from: secretProvider(), name: m.secret } }),
        ...(m.workspace ? { workspace: m.workspace } : {}),
        environment: m.environment,
        app: m.app,
        ...(m.cpu_reserved ? { cpuReserved: m.cpu_reserved } : {}),
      })),
    exe: () =>
      checked("[exe]", () =>
        exe({
          ...(x.ssh_key ? { sshKey: x.ssh_key } : { secret: { from: secretProvider(), name: x.secret } }),
          app: x.app,
          placement: x.placement,
          ...(x.pool ? { pool: x.pool } : {}),
          ...(x.disk ? { disk: x.disk } : {}),
          ...(typeof x.llm === "boolean" ? { llm: x.llm } : {}),
        }),
      ),
    nitro: () =>
      checked("[nitro]", () =>
        nitro({
          ...(n.region ? { region: n.region } : {}),
          ...(awsProfile(n.aws_profile, "nitro.aws_profile") ? { awsProfile: awsProfile(n.aws_profile, "nitro.aws_profile") } : {}),
          app: n.app,
          cluster: n.cluster,
          ...(n.namespace ? { namespace: n.namespace } : {}),
          runtimeClass: n.runtime_class,
          disk: n.disk,
          ...(n.storage_class ? { storageClass: n.storage_class } : {}),
          ...(n.sidecar_service_account ? { sidecarServiceAccount: n.sidecar_service_account } : {}),
          ...(n.snapshot_service_account ? { snapshotServiceAccount: n.snapshot_service_account } : {}),
          ...(n.snapshot_bucket ? { snapshotBucket: n.snapshot_bucket } : {}),
          ...(n.ecr_repo ? { ecrRepo: n.ecr_repo } : {}),
          diskGiB: n.disk_gib,
          platform: n.platform,
          ...(n.kubeconfig ? { kubeconfig: n.kubeconfig } : {}),
          ...(n.kube_context ? { kubeContext: n.kube_context } : {}),
          reserve: n.reserve,
          snapshotFormat: n.snapshot_format,
        }),
      ),
  }
  return {
    provider: build[which as keyof typeof build](),
    providers: (configured as Array<keyof typeof build>).filter((other) => other !== which).map((other) => build[other]()),
    plugins: [
      tailnet &&
        tailscale({
          tailnet: c.tailscale!.tailnet,
          ...(c.tailscale!.tag ? { tag: c.tailscale!.tag } : {}),
          ...(c.tailscale!.hostname_prefix !== "" ? { hostnamePrefix: c.tailscale!.hostname_prefix } : {}),
          ...(c.tailscale!.oauth_file ? { oauthFile: c.tailscale!.oauth_file } : {}),
        }),
      sshOn && ssh({ relayPort: c.ssh!.relay_port, reuseConnections: c.ssh!.reuse_connections }),
      tailnet && xt.name && tailscaleSsh({ name: xt.name, tag: xt.tag, oauthFile: xt.oauth_file, ssh: xt.ssh }),
      // In a shared profile also without a proxy of one's own: a sandbox is woken with its
      // maker's, which is kept with it (plugins/models).
      (hasProxy || state) &&
        modelProxy({
          ...(models.anthropic_base_url ? { anthropicBaseUrl: models.anthropic_base_url } : {}),
          ...(models.openai_base_url ? { openaiBaseUrl: models.openai_base_url } : {}),
          forwards: models.tailnet_forwards,
          ...(models.key_secret ? { keySecret: models.key_secret } : {}),
        }),
      c.github!.enabled && github({ secret: c.github!.secret, perPerson: c.github!.per_person === true || ghBroker !== undefined, ...(ghBroker ? { broker: ghBroker } : {}) }),
      // Without [aws], the edge still serves exchanges (its own or a plugin's): an edge with no
      // AWS access, which does nothing in a profile that has none.
      // With the one store of sandbox secrets, the edge also adds the headers of rules with a
      // secret (GitHub's, [egress] header) and holds the maker's GitHub token.
      !c.aws!.enabled &&
        (Object.keys((c.edge!.exchanges as Record<string, unknown> | undefined) ?? {}).length > 0 || (isTable(c.plugins) && Object.keys(c.plugins).length > 0) || ss.store !== "" || (c.github!.enabled && ghBroker !== undefined)) &&
        aws({ access: false, caSecret: c.edge!.ca_secret, memoryMiB: c.edge!.memory }),
      c.aws!.enabled &&
        aws({
          ...(c.aws!.role_arn ? { roleArn: c.aws!.role_arn } : {}),
          ...(c.aws!.identity === "control-plane" ? { identity: "control-plane" as const } : {}),
          secret: c.aws!.secret,
          region: c.aws!.region,
          intercept: c.aws!.intercept,
          bedrock: c.aws!.bedrock === true,
          caSecret: c.edge!.ca_secret,
          memoryMiB: c.edge!.memory,
        }),
      Object.keys((c.edge!.exchanges as Record<string, unknown> | undefined) ?? {}).length > 0 &&
        checked("[edge.exchanges]", () => edgeExchanges(c.edge!.exchanges as Record<string, Record<string, unknown>>)),
      ...(c.egress!.header as Array<{ domain: string; headers: Record<string, string>; secret?: string }>).map((rule) => egressHeader(rule)),
      c.egress!.allow !== false &&
        checked("[egress]", () => {
          if (!Array.isArray(c.egress!.allow)) throw new Error(`allow is a list of domains and CIDRs, or false for no list, not ${JSON.stringify(c.egress!.allow)}`)
          return egressAllow({ allow: c.egress!.allow as string[] })
        }),
      sandbox.docker && docker(),
      Object.keys({ ...servers, ...ownMcp }).length > 0 && checked("[mcp]", () => mcp(servers, ownMcp)),
      browseOn &&
        checked("[browse]", () =>
          browse({ ...(c.browse!.version ? { version: String(c.browse!.version) } : {}), lend: c.browse!.lend, ...(c.browse!.context ? { context: c.browse!.context } : {}) }),
        ),
      c.coauthors!.enabled === true && coauthors(),
      c.board!.enabled === true &&
        checked("[board]", () =>
          board({
            ...(c.board!.url ? { url: String(c.board!.url) } : {}),
            ...(c.board!.secret ? { secret: String(c.board!.secret) } : {}),
            ...(c.board!.can ? { can: String(c.board!.can) } : {}),
            channels: Array.isArray(c.board!.channels) ? c.board!.channels.map(String) : undefined,
            mcp: c.board!.mcp !== false,
            cli: c.board!.cli !== false,
            wakeOnInbox: c.board!.wake_on_inbox !== false,
            steerOnInbox: c.board!.steer_on_inbox !== false,
            steerTarget: String(c.board!.steer_target || "latest") as "latest" | "new",
          }),
        ),
      c.sessions!.enabled === true &&
        ((names: unknown) => {
          if (!Array.isArray(names) || !names.length || names.some((n) => !(STORE_NAMES as ReadonlyArray<unknown>).includes(n)) || new Set(names).size !== names.length) {
            return refuse(`[sessions] stores is a list of ${STORE_NAMES.map((n) => JSON.stringify(n)).join(" and ")}, each at most once, not ${JSON.stringify(names)}`)
          }
          // The knowledge store is made now, so a [knowledge] that does not resolve is said now.
          const knowledge = names.includes("knowledge") ? checked("[knowledge]", knowledgeStore) : undefined
          return checked("[sessions]", () => sessions({
            stores: () => (names as ReadonlyArray<string>).map((name) => (name === "knowledge" ? knowledgeSessions(knowledge!) : sqlSessions())),
            person: knowledgePerson,
            inSandbox: c.sessions!.in_sandbox !== false,
            pushSeconds: Number(c.sessions!.push_seconds),
          }))
        })(c.sessions!.stores),
      startCommand !== "" &&
        checked("[start]", () => start({ command: startCommand, timeoutMinutes: Number(c.start!.timeout_minutes), store: checked("[knowledge]", knowledgeStore), person: knowledgePerson })),
      c.image!.enabled === true &&
        checked("[image]", () => image({ ...(c.image!.base ? { base: String(c.image!.base) } : {}), ...(c.image!.prebuilt ? { prebuilt: String(c.image!.prebuilt) } : {}), ...(c.image!.rebake ? { rebake: String(c.image!.rebake) } : {}) })),
      c.cache!.enabled === true &&
        checked("[cache]", () => cache({ volume: String(c.cache!.volume), mountPath: String(c.cache!.mount_path), gitMirrors: c.cache!.git_mirrors !== false, pkgCaches: c.cache!.pkg_caches !== false })),
      // Agents in the order of the first-boot layout, top to bottom.
      c.codex!.enabled && checked("[codex]", () => codex({ model: c.codex!.model, auth: c.codex!.auth, secret: c.codex!.secret })),
      c.claude!.enabled && checked("[claude]", () => claude({ model: c.claude!.model, auth: c.claude!.auth, secret: c.claude!.secret })),
      c.antigravity!.enabled && antigravity(),
      c.opencode!.enabled === true &&
        checked("[opencode]", () => opencode({ version: String(c.opencode!.version), model: String(c.opencode!.model ?? ""), providers: c.opencode!.providers })),
      c.editor!.lazyvim && lazyvim({ nvimVersion: c.editor!.nvim_version, lazygitVersion: c.editor!.lazygit_version, config: c.editor!.nvim_config }),
      // T3 before Rex: clients are introduced in this order, and T3's pairing is the one to see first.
      c.t3!.enabled !== false &&
        checked("[t3]", () =>
          t3({
            version: sandbox.t3_version,
            autoPair: c.t3!.auto_pair,
            autoConfirm: c.t3!.auto_confirm,
            welcomeThreads: c.welcome!.threads,
            app: c.t3!.app !== false,
            stripClient: c.t3!.strip_client === true,
          }),
        ),
      (tailnet || sshOn) && c.rex!.enabled && rex({ cli: c.rex!.cli, port: c.rex!.port, icon: c.rex!.icon, channel: c.rex!.channel, appRelaunch: c.rex!.app_relaunch, app: c.rex!.app !== false }),
      c.codex_app!.enabled === true && codexApp(),
      gw.enabled === true && gatewayForwarder({ served: gatewayServed }),
      c.s3!.enabled === true &&
        checked("[s3]", () => {
          if (!isTable(c.s3!.accounts)) throw new Error(`accounts is a table, [s3.accounts] NAME = "EMAIL", not ${JSON.stringify(c.s3!.accounts)}`)
          return s3Connect({
            relayUrl: String(c.s3!.relay_url),
            secret: String(c.s3!.secret || "s3-connect"),
            accounts: Object.fromEntries(Object.entries(c.s3!.accounts).map(([person, email]) => [person, String(email)])),
            ...(c.s3!.account ? { account: String(c.s3!.account) } : {}),
          })
        }),
      // After [s3]: its tunnel is the address a link tries first.
      (c.t3_link!.enabled === true || c.t3_link!.sandboxes === true) &&
        checked("[t3_link]", () => t3Link({ access: String(c.t3_link!.access) as never, desktop: c.t3_link!.enabled === true, sandboxes: c.t3_link!.sandboxes === true })),
      rest.enabled && checked("[sleep]", () => sleep({ ignore: rest.ignore, load: rest.load, keepAwake: rest.keep_awake, checkSeconds: rest.check_seconds })),
      c.webhooks!.enabled === true && webhooks(),
      c.telemetry!.enabled === true &&
        checked("[telemetry]", () =>
          telemetry({
            intervalSeconds: c.telemetry!.interval_seconds,
            retentionHours: c.telemetry!.retention_hours,
          }),
        ),
      ...resolveExternalPlugins(c.plugins, parsePluginPolicy(c.plugin_policy, refuse), yours, refuse),
    ],
    cpu: sandbox.cpu,
    memoryMiB: sandbox.memory,
    timeoutHours: sandbox.timeout_hours,
    idleMinutes: rest.idle_minutes || sandbox.idle_minutes,
    keepSnapshots: sandbox.keep_snapshots,
    ...(sandbox.region ? { region: sandbox.region } : {}),
    ...(defaultGpu ? { gpu: defaultGpu } : {}),
    ...(sandbox.runtime ? { runtime: sandbox.runtime } : {}),
    visibility: sandbox.visibility as "profile" | "owner",
    ...(Object.keys(tags).length ? { tags } : {}),
    maxDepth: sandbox.max_depth as number,
    maxChildren: sandbox.max_children as number,
    git: c.git as { name: string; email: string; clone: GitCloneMode },
    welcome: {
      enabled: c.welcome!.enabled,
      prompt: c.welcome!.prompt,
      // External plugins can register extra starters in `registry.welcomeStarters`; defer membership
      // validation to `makeEngine` when any external plugin is declared.
      starter: checked("[welcome]", () => validateWelcomeStarter(c.welcome!.starter ?? "default", undefined, isTable(c.plugins) && Object.keys(c.plugins).length > 0)),
      script: checked("[welcome]", () => validateWelcomeScript(c.welcome!.script ?? "")),
    },
    ...(sandbox.repo ? { repo: sandbox.repo } : {}),
    ...(sandbox.repo_setup === true ? { repoSetup: true } : {}),
    ...(ctl.sandbox_url ? { sandboxControlUrl: String(ctl.sandbox_url) } : {}),
    ...(sandbox.fresh === true ? { fresh: true } : {}),
    ...(sandbox.self_resize === true ? { selfResize: true } : {}),
    ...(trigger.enabled ? { endpoint: { dailyLimit: trigger.daily_limit, inputType: trigger.input_type, maxInputBytes: trigger.max_input_bytes, command: trigger.command, concurrency: trigger.concurrency, retentionDays: trigger.retention_days, timeoutMinutes: trigger.timeout_minutes, outputs: trigger.outputs, ...(trigger.mcp_outputs !== false ? { mcpOutputs: trigger.mcp_outputs } : {}), submitters: trigger.submitters } } : {}),
    ...(scheduleCron ? { schedule: { cron: scheduleCron, tz: String(sch.tz || "UTC"), owner: String(sch.owner).trim(), keepFailed: sch.keep_failed !== false } } : {}),
    repos: sandbox.repos,
    repoPanes,
    ports: sandbox.ports,
    image: sandbox.image,
    adHocImages: c.image!.ad_hoc !== false,
    ...(s3Allow.length ? { s3Allow } : {}),
    preview: {
      ...(c.preview!.idle_minutes ? { idleMinutes: c.preview!.idle_minutes } : {}),
      ...(Object.keys(previewPanes).length ? { repoPanes: previewPanes } : {}),
      ...(c.preview!.ports ? { ports: c.preview!.ports } : {}),
      ...(c.preview!.wake_url ? { wakeUrl: c.preview!.wake_url } : {}),
    },
    ...(state ? { state } : {}),
    ...(secretStore ? { secretStore } : { secretStoreAt: storeAt }),
    ...(cron ? { cron } : {}),
    ...(auth ? { auth } : {}),
    ...(Object.keys(delegators).length ? { delegators } : {}),
    ...(gateway ? { gateway } : {}),
    ...(browserSignIn ? { browserSignIn } : {}),
    ...(ctl.url ? { control: { url: ctl.url } } : {}),
  }
}

/**
 * A `config.toml` without one profile, as text, so that everything else in it (comments, order)
 * stays as it was: its `[profiles.NAME…]` tables with the comment lines right above each, and a
 * `default_profile` that names it. Throws when what is left isn't valid TOML.
 */
export const withoutProfile = (text: string, name: string): string => {
  const header = /^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/
  const isOurs = (table: string) => {
    const [first, second] = table.split(".").map((part) => part.trim().replace(/^["']|["']$/g, ""))
    return first === "profiles" && second === name
  }
  const out: string[] = []
  let dropping = false
  // Inside a table being dropped, comments and blank lines wait: they belong to the next table.
  let pending: string[] = []
  for (const line of text.split("\n")) {
    const found = header.exec(line)
    if (found) {
      const ours = isOurs(found[1]!)
      if (ours) while (out.length && /^\s*#/.test(out.at(-1)!)) out.pop()
      else out.push(...pending)
      pending = []
      dropping = ours
    }
    if (dropping) {
      if (/^\s*(#.*)?$/.test(line)) pending.push(line)
      else pending = []
      continue
    }
    const named = /^\s*default_profile\s*=\s*["']([^"']*)["']/.exec(line)
    if (named?.[1] === name) continue
    out.push(line)
  }
  const result = out.join("\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "")
  parse(result)
  return result
}

/**
 * A `config.toml` with profile `from` called `to`, as text: its tables (`[profiles.from]`,
 * `[profiles.from.section]`), `default_profile` when it names it, and every `extends` that names
 * it. Comments and everything else stay as written. Throws when the result isn't valid TOML.
 */
export const withRenamedProfile = (text: string, from: string, to: string): string => {
  const header = /^(\s*\[\[?\s*)([^\]]+?)(\s*\]\]?\s*(#.*)?)$/
  const out = text.split("\n").map((line) => {
    const found = header.exec(line)
    if (found) {
      const parts = found[2]!.split(".")
      const [first, second] = parts.map((part) => part.trim().replace(/^["']|["']$/g, ""))
      if (first !== "profiles" || second !== from) return line
      return `${found[1]}${["profiles", to, ...parts.slice(2).map((part) => part.trim())].join(".")}${found[3]}`
    }
    return line.replace(/^(\s*(?:default_profile|extends)\s*=\s*)(["'])([^"']*)\2/, (whole, lead: string, quote: string, value: string) => (value === from ? `${lead}${quote}${to}${quote}` : whole))
  })
  const result = out.join("\n")
  // A profile written as an inline table or with dotted keys has no [profiles.NAME] header to change.
  const profiles = (parse(result) as { profiles?: Record<string, unknown> }).profiles ?? {}
  if (from in profiles || (from in ((parse(text) as { profiles?: Record<string, unknown> }).profiles ?? {}) && !(to in profiles))) {
    throw new Error(`${from} is not written as [profiles.${from}] tables (an inline table or dotted keys), which rename does not change: write it as [profiles.${from}.SECTION] tables, or rename it in the file`)
  }
  return result
}

/**
 * A `config.toml` with one setting of a profile set to `literal` (a TOML value as written, e.g.
 * `false` or `"blue"`), or taken out when it is undefined, as text: everything else stays as
 * written. `key` is "section.key", or "key" for one at the profile's top level. Throws when the
 * result isn't valid TOML.
 */
export const withSetting = (text: string, profile: string, key: string, literal: string | undefined): string => {
  const dot = key.indexOf(".")
  const [section, name] = dot < 0 ? ["", key] : [key.slice(0, dot), key.slice(dot + 1)]
  const want = ["profiles", profile, ...(section ? [section] : [])]
  const header = /^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/
  const path = (table: string) => table.split(".").map((part) => part.trim().replace(/^["']|["']$/g, ""))
  const lines = text.split("\n")
  const headers = lines.flatMap((line, i) => {
    const found = header.exec(line)
    return found ? [{ i, array: found[1] === "[[", path: path(found[2]!) }] : []
  })
  const at = headers.findIndex((h) => !h.array && h.path.join("\u0000") === want.join("\u0000"))
  const escRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  const quotedName = JSON.stringify(name)
  const keyRe = new RegExp(`^\\s*(?:["']?${escRe(name)}["']?|${escRe(quotedName)})\\s*=`)
  const line = literal === undefined ? undefined : `${/^[A-Za-z0-9_-]+$/.test(name) ? name : JSON.stringify(name)} = ${literal}`
  if (at >= 0) {
    const start = headers[at]!.i
    const end = headers[at + 1]?.i ?? lines.length
    const existing = lines.findIndex((l, i) => i > start && i < end && keyRe.test(l))
    /** Where a table's own lines end: before the comments that head the next table. */
    const ownEnd = (from: number, to: number) => {
      let i = to
      while (i - 1 > from && /^\s*#/.test(lines[i - 1]!)) i--
      return i
    }
    if (existing >= 0) {
      // Handle multi-line TOML strings ("""...""" or '''...''') if hand-edited in the file.
      let existingEnd = existing
      const rhs = lines[existing]!.slice(lines[existing]!.indexOf("=") + 1).trimStart()
      for (const quote of ['"""', "'''"] as const) {
        if (rhs.startsWith(quote) && !rhs.slice(3).includes(quote)) {
          for (let j = existing + 1; j < end; j++) {
            if (lines[j]!.includes(quote)) {
              existingEnd = j
              break
            }
          }
          break
        }
      }
      // An inline comment on the line stays with it (only for single-line values).
      const comment = existingEnd === existing ? (/(\s+#[^"'\n]*)$/.exec(lines[existing]!)?.[1] ?? "") : ""
      if (line === undefined) lines.splice(existing, existingEnd - existing + 1)
      else lines.splice(existing, existingEnd - existing + 1, `${line}${comment}`)
    } else if (line !== undefined) {
      let last = start
      for (let i = start + 1; i < ownEnd(start, end); i++) if (lines[i]!.trim() && !/^\s*#/.test(lines[i]!)) last = i
      lines.splice(last + 1, 0, line)
    }
    // A table left with nothing of its own in it goes too.
    if (line === undefined) {
      const next = lines.findIndex((l, i) => i > start && header.test(l))
      const stop = ownEnd(start, next < 0 ? lines.length : next)
      if (lines.slice(start + 1, stop).every((l) => !l.trim() || /^\s*#/.test(l))) lines.splice(start, stop - start)
    }
  } else if (line !== undefined) {
    // After the profile's last table (before the comments that head the next one), or at the end.
    const ours = headers.filter((h) => h.path[0] === "profiles" && h.path[1] === profile)
    const lastOurs = ours.at(-1)
    const next = lastOurs ? headers[headers.indexOf(lastOurs) + 1]?.i : undefined
    let insertAt = next ?? lines.length
    while (next !== undefined && insertAt - 1 > lastOurs!.i && /^\s*#/.test(lines[insertAt - 1]!)) insertAt--
    let before = insertAt
    while (before > 0 && !lines[before - 1]!.trim()) before--
    const table = `[${want.map((p) => (/^[A-Za-z0-9_-]+$/.test(p) ? p : JSON.stringify(p))).join(".")}]`
    lines.splice(before, insertAt - before, "", table, line, ...(insertAt < lines.length ? [""] : []))
  }
  const result = `${lines.join("\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "").replace(/\n*$/, "")}\n`
  parse(result)
  return result
}

/**
 * A config.toml as parsed, with what its control plane keeps (core/stored-profiles.ts): the
 * profiles made there after the file's own (one of the same name as the file's is not used), and
 * its people, whom each profile's sign-in knows (PEOPLE). `stored` names the profiles that came from there.
 */
export const withCatalog = (file: Section, catalog: Catalog | undefined): { file: Section; stored: string[] } => {
  if (!catalog || (!Object.keys(catalog.profiles).length && !catalog.people && !catalog.defaults)) return { file, stored: [] }
  const own = file.profiles ?? {}
  const stored = Object.keys(catalog.profiles).filter((name) => !(name in own) && PROFILE_RE.test(name) && name !== DEFAULTS_PROFILE).sort()
  const profiles: Section = { ...own }
  for (const name of stored) profiles[name] = renamed(structuredClone(asRead(catalog.profiles[name]!.sections)) as Section)
  // The team's settings, once moved to the database (core/team-defaults.ts), over the file's
  // bootstrap: where the database is and how people sign in stay the file's.
  const team = catalog.defaults ? (renamed(profileDefaultsOf(catalog.defaults.sections)) as Section) : undefined
  const defaults: Section = team ? (merge(file.defaults ?? {}, team) as Section) : { ...(file.defaults ?? {}) }
  // What finds the database is the file's alone: no team setting moves it, for the catalog or for
  // any profile. Its region and AWS sign-in are resolved from the file here and pinned, so that a
  // [secrets] kept as a team setting changes nothing about where any profile's state is; a
  // database reached with a secret keeps the file's [secrets] whole.
  if (team && isTable(file.defaults?.state)) defaults.state = pinnedState(file.defaults!)
  if (team && file.defaults && secretsFindTheDatabase(file.defaults) && isTable(file.defaults.secrets)) defaults.secrets = file.defaults.secrets
  // A schedule whose runs would be someone's who never said so (ownerRefusal) makes none.
  for (const name of stored) if (scheduleRefusal(catalog, name, defaults)) profiles[name] = merge(profiles[name], { schedule: { cron: "" } })
  return { file: { ...file, defaults, profiles, ...(catalog.people ? { [PEOPLE]: catalog.people } : {}) }, stored }
}

/** Why a stored profile's schedule makes no runs: whose they would be was not theirs, its maker's or an admin's to say. */
export const scheduleRefusal = (catalog: Catalog, name: string, defaults: Section = {}): string | undefined => {
  const stored = catalog.profiles[name]
  return stored ? ownerRefusal(stored, scheduleOwnerOf(stored.sections) || scheduleOwnerOf(defaults), catalog.people) : undefined
}

/** Where the control plane's people travel with its configuration: a symbol, so that nothing a file says can be them. */
const PEOPLE = Symbol("people")
const peopleOf = (file: Section | undefined): People | undefined => (file as { [PEOPLE]?: People } | undefined)?.[PEOPLE]

/** A config file's [state], with what it took from its [secrets] written in, and pinned there. */
const pinnedState = (defaults: Section): Section => {
  const st = { ...(defaults.state as Section) }
  const from = (isTable(defaults.secrets) ? defaults.secrets : {}) as Record<string, string>
  if (st.provider === "aws") {
    const fromAws = from.provider === "aws"
    st.region = st.region || (fromAws ? from.region : "") || "us-west-2"
    st.profile = st.profile || (fromAws ? from.profile : "") || ""
    st.pinned = true
  }
  return st
}

const yoursWithDir = (file: Section | undefined, path: string): Yours => ({
  ...yoursOf(file, path),
  ...(path ? { configDir: dirname(path) } : {}),
  ...(peopleOf(file) ? { people: peopleOf(file)! } : {}),
})

/** Parse and validate one `[plugins.<name>]` entry; null when `enabled = false`. */
export const parseExternalPluginEntry = (
  pluginName: string,
  raw: unknown,
  refuse: (message: string) => never,
): ExternalPluginSpec | null => {
  if (!PLUGIN_DECL_NAME_RE.test(pluginName)) {
    refuse(`[plugins.${pluginName}] name must be letters, digits, dots, dashes or underscores, starting with a letter or digit`)
  }
  const entry = typeof raw === "string" ? { source: raw } : raw === false ? { enabled: false } : raw
  if (!isTable(entry)) {
    refuse(`[plugins.${pluginName}] must be a table with source = "...", a source string, or false, not ${JSON.stringify(raw)}`)
  }
  for (const key of Object.keys(entry)) {
    if (!(PLUGIN_DECL_KEYS as ReadonlyArray<string>).includes(key)) {
      refuse(`[plugins.${pluginName}] has unknown key ${JSON.stringify(key)} (allowed: ${PLUGIN_DECL_KEYS.join(", ")})`)
    }
  }
  if (entry.enabled !== undefined && typeof entry.enabled !== "boolean") {
    refuse(`[plugins.${pluginName}] enabled must be true or false, not ${JSON.stringify(entry.enabled)}`)
  }
  if (entry.enabled === false) return null
  if (typeof entry.source !== "string" || !entry.source.trim()) {
    if (Object.hasOwn(DEFAULTS, pluginName)) refuse(`[plugins.${pluginName}]: ${pluginName} is built in, with a section of its own: [profiles.NAME.${pluginName}]. [plugins.*] is for a plugin with a source`)
    refuse(`[plugins.${pluginName}] needs source = "<git URL, owner/repo, npm package, URL, or local path>"`)
  }
  if (entry.path !== undefined && typeof entry.path !== "string") {
    refuse(`[plugins.${pluginName}] path must be a relative path string, not ${JSON.stringify(entry.path)}`)
  }
  if (entry.export !== undefined && typeof entry.export !== "string") {
    refuse(`[plugins.${pluginName}] export must be an export name string, not ${JSON.stringify(entry.export)}`)
  }
  if (entry.options !== undefined && !isTable(entry.options)) {
    refuse(`[plugins.${pluginName}] options must be a table, not ${JSON.stringify(entry.options)}`)
  }
  return {
    source: entry.source.trim(),
    ...(entry.enabled !== undefined ? { enabled: entry.enabled } : {}),
    ...(entry.path ? { path: entry.path } : {}),
    ...(entry.export ? { export: entry.export } : {}),
    ...(entry.options ? { options: entry.options } : {}),
  }
}

const resolveExternalPlugins = (pluginsSection: unknown, policy: PluginPolicy, yours: Yours, refuse: (message: string) => never) => {
  if (!policy.enabled) return []
  if (pluginsSection === undefined) return []
  if (!isTable(pluginsSection)) refuse(`[plugins] must be a table of plugins: [plugins.NAME]`)
  const defaultDir = yours.configDir ?? process.cwd()
  const out = []
  for (const [pluginName, raw] of Object.entries(pluginsSection)) {
    const spec = parseExternalPluginEntry(pluginName, raw, refuse)
    if (!spec) continue
    const baseDir = yours.pluginBaseDirs?.[pluginName] ?? defaultDir
    try {
      const instantiated = instantiatePreloadedPlugin(pluginName, spec, baseDir, {
        allowUncached: yours.allowUncachedPlugins,
        policy,
      })
      if (instantiated) out.push(instantiated)
    } catch (cause) {
      refuse(`[plugins.${pluginName}] ${cause instanceof Error ? cause.message : String(cause)}`)
    }
  }
  return out
}

/** Resolve merged `[plugin_policy]` for one profile (or `[defaults]` when `profileName` is omitted) in a user `config.toml`. */
export const tomlPluginPolicyFor = (file: Section, profileName?: string): PluginPolicy => {
  const sections = profileName
    ? layered(file, profileName)
    : (merge(DEFAULTS, renamed(file.defaults ?? {})) as Record<string, Section>)
  return parsePluginPolicy(sections.plugin_policy, (message) => {
    throw new SbxError({ message: `${profileName ? `profile ${profileName}` : "[defaults]"}: ${message}` })
  })
}

/** Resolve merged `[plugin_policy]` for one profile in a repo `config.toml` (respecting `locked` and layering). */
const repoPluginPolicyFor = (
  file: Section,
  source: RepoSource,
  user: Root | null,
  bases: Readonly<Record<string, string>>,
  profileName: string,
): PluginPolicy => {
  const own: Section = file.profiles?.[profileName] ?? {}
  const locked = checkedLocked(() => {
    throw new SbxError({ message: `profile ${profileName} (${source.file}): invalid locked` })
  }, mergeLocked(file.defaults?.locked, own.locked))
  const shared = sharedIn(own, file.defaults)
  const yoursAll: Section = user?.toml?.profiles?.[profileName] ?? {}
  const { kept } = filterPersonal(yoursAll, { ...(shared ? { allowed: MACHINE_ONLY } : {}), locked, keepExtends: true })
  const mine: Section = shared ? ownServers(kept).kept : kept
  const baseName: string | undefined = bases[profileName] ?? mine.extends ?? own.extends
  const layers: Section[] = [DEFAULTS]
  if (baseName && user?.toml?.profiles?.[baseName]) {
    layers.push(withoutLocked(user.toml.defaults), withoutLocked(user.toml.profiles[baseName]))
  }
  layers.push(file.defaults ?? {}, own, mine)
  const merged = layers.reduce(merge) as Record<string, Section>
  return parsePluginPolicy(merged.plugin_policy, (message) => {
    throw new SbxError({ message: `profile ${profileName} (${source.file}): ${message}` })
  })
}

/** Collect merged external plugin entries (with owning layer and `baseDir`) for one profile in a user `config.toml`. */
const tomlExternalPluginsFor = (file: Section, path: string, profileName: string, ownFrom = "yours"): ExternalPluginEntry[] => {
  const dir = dirname(path)
  const defaults = renamed(file.defaults ?? {})
  const own = renamed(file.profiles?.[profileName] ?? {})
  const defaultPlugins = isTable(defaults.plugins) ? defaults.plugins : {}
  const ownPlugins = isTable(own.plugins) ? own.plugins : {}
  const merged = merge(defaultPlugins, ownPlugins)
  return Object.entries(merged).map(([name, raw]) => ({
    name,
    raw,
    from: name in ownPlugins ? ownFrom : "your defaults",
    baseDir: dir,
  }))
}

/** Collect merged external plugin entries (with owning layer and per-plugin `baseDir`) for one profile in a repo `config.toml`. */
const repoExternalPluginsFor = (
  file: Section,
  source: RepoSource,
  user: Root | null,
  bases: Readonly<Record<string, string>>,
  profileName: string,
): ExternalPluginEntry[] => {
  const own: Section = file.profiles?.[profileName] ?? {}
  const locked = checkedLocked(() => {
    throw new SbxError({ message: `profile ${profileName} (${source.file}): invalid locked` })
  }, mergeLocked(file.defaults?.locked, own.locked))
  const shared = sharedIn(own, file.defaults)
  const yoursAll: Section = user?.toml?.profiles?.[profileName] ?? {}
  const { kept } = filterPersonal(yoursAll, { ...(shared ? { allowed: MACHINE_ONLY } : {}), locked, keepExtends: true })
  const mine: Section = shared ? ownServers(kept).kept : kept
  const baseName: string | undefined = bases[profileName] ?? mine.extends ?? own.extends
  const repoDir = dirname(source.file)
  const userDir = user?.path ? dirname(user.path) : repoDir

  const layerSpecs: Array<{ from: string; data: Section; dir: string }> = []
  if (baseName && user?.toml?.profiles?.[baseName]) {
    layerSpecs.push(
      { from: "your defaults", data: withoutLocked(user.toml.defaults), dir: userDir },
      { from: `your ${baseName}`, data: withoutLocked(user.toml.profiles[baseName]), dir: userDir },
    )
  }
  layerSpecs.push(
    { from: "repo defaults", data: file.defaults ?? {}, dir: repoDir },
    { from: "repo", data: own, dir: repoDir },
    { from: "yours", data: mine, dir: userDir },
  )

  let mergedPlugins: Section = {}
  const baseDirs: Record<string, string> = {}
  const froms: Record<string, string> = {}
  for (const layer of layerSpecs) {
    const norm = renamed(layer.data)
    if (!isTable(norm.plugins)) continue
    mergedPlugins = merge(mergedPlugins, norm.plugins)
    for (const [pluginName, val] of Object.entries(norm.plugins)) {
      froms[pluginName] = layer.from
      if (typeof val === "string" || (isTable(val) && typeof val.source === "string")) baseDirs[pluginName] = layer.dir
    }
  }
  return Object.entries(mergedPlugins).map(([name, raw]) => ({
    name,
    raw,
    from: froms[name] ?? "repo",
    baseDir: baseDirs[name] ?? repoDir,
  }))
}

/** Preload external plugins for a list of merged entries under `policy` (best-effort per plugin: errors surface when that profile resolves). */
const preloadEntries = async (entries: ReadonlyArray<ExternalPluginEntry>, policy: PluginPolicy, cachedOnly = false): Promise<void> => {
  if (!policy.enabled) return
  const specs: Array<{ readonly name: string; readonly spec: ExternalPluginSpec; readonly baseDir: string }> = []
  const seen = new Set<string>()
  for (const entry of entries) {
    let spec: ExternalPluginSpec | null = null
    try {
      spec = parseExternalPluginEntry(entry.name, entry.raw, (m) => {
        throw new Error(m)
      })
    } catch {
      continue
    }
    if (!spec) continue
    const dedupe = `${entry.name}\0${entry.baseDir}\0${spec.source}\0${spec.path ?? ""}`
    if (seen.has(dedupe)) continue
    seen.add(dedupe)
    specs.push({ name: entry.name, spec, baseDir: entry.baseDir })
  }
  if (!specs.length) return
  await Promise.allSettled(specs.map(({ name, spec, baseDir }) => preloadExternalPlugin(spec, baseDir, { name, policy, cachedOnly })))
}

/** Preload external plugins for `profileName` under its `[plugin_policy]`. */
export const preloadProfilePlugins = async (
  file: Section,
  path: string,
  profileName: string,
  options: { readonly cachedOnly?: boolean } = {},
): Promise<void> => {
  const policy = tomlPluginPolicyFor(file, profileName)
  await preloadEntries(tomlExternalPluginsFor(file, path, profileName), policy, options.cachedOnly ?? false)
}

/**
 * Validate and preload external plugins for a candidate control-plane profile update before it is
 * saved. Entries in `touchedPlugins` fail when invalid, disallowed by `[plugin_policy]`, or unable
 * to load; untouched inherited entries are preloaded best-effort so synchronous `profileOf`
 * sees them.
 */
export const validateAndPreloadProfilePlugins = async (
  file: Section,
  path: string,
  profileName: string,
  options: { readonly touchedPlugins?: ReadonlySet<string>; readonly cachedOnly?: boolean } = {},
): Promise<void> => {
  const policy = tomlPluginPolicyFor(file, profileName)
  const entries = tomlExternalPluginsFor(file, path, profileName)
  const touched = options.touchedPlugins
  if (touched?.size) {
    for (const entry of entries) {
      if (!touched.has(entry.name)) continue
      const spec = parseExternalPluginEntry(entry.name, entry.raw, (message) => {
        throw new SbxError({ message })
      })
      if (!spec) continue
      await preloadExternalPlugin(spec, entry.baseDir, {
        name: entry.name,
        policy,
        cachedOnly: options.cachedOnly,
      })
    }
  }
  await preloadEntries(entries, policy, options.cachedOnly ?? false)
}

/** Preload external plugins referenced by `path` (one profile when `profile` is given, else all profiles). */
export const preloadTomlPlugins = async (path: string, options: { readonly profile?: string; readonly cachedOnly?: boolean } = {}): Promise<void> => {
  let parsed: Section
  try {
    parsed = read(path)
  } catch {
    return
  }
  const { file } = withCatalog(parsed, servedCatalog())
  const targets = options.profile ? [options.profile] : Object.keys(file.profiles ?? {})
  if (!targets.length && isTable(file.defaults?.plugins)) {
    try {
      const policy = tomlPluginPolicyFor(file)
      await preloadEntries(tomlExternalPluginsFor(file, path, DEFAULTS_PROFILE), policy, options.cachedOnly ?? false)
    } catch {}
  }
  for (const name of targets) {
    let policy = DEFAULT_PLUGIN_POLICY
    try {
      policy = tomlPluginPolicyFor(file, name)
    } catch {
      continue
    }
    await preloadEntries(tomlExternalPluginsFor(file, path, name), policy, options.cachedOnly ?? false)
  }
}

/** Preload external plugins referenced by a repo's `config.toml` after merging any extended user profile layers. */
export const preloadRepoTomlPlugins = async (
  source: RepoSource,
  user: Root | null,
  options: { readonly profile?: string; readonly bases?: Readonly<Record<string, string>>; readonly cachedOnly?: boolean } = {},
): Promise<void> => {
  let file: Section
  try {
    file = read(source.file)
  } catch {
    return
  }
  const bases = options.bases ?? {}
  const targets = options.profile ? [options.profile] : Object.keys(file.profiles ?? {})
  for (const name of targets) {
    try {
      const policy = repoPluginPolicyFor(file, source, user, bases, name)
      const entries = repoExternalPluginsFor(file, source, user, bases, name)
      await preloadEntries(entries, policy, options.cachedOnly ?? false)
    } catch {
      // Malformed profile/locked/policy: surfaces cleanly when the profile resolves.
    }
  }
}

/** Where a control plane whose configuration is this file keeps the profiles and people made on it: its [defaults]' state provider. */
export const catalogStateOf = (given: Section, path: string): StateProvider | undefined => {
  // Found from the config file itself, never from what is kept in the database (a team setting
  // must not move the database): its [defaults.state], and its [secrets] where they find it.
  let file = given
  if (path.endsWith(".toml") && existsSync(path)) {
    try {
      file = read(path)
    } catch {
      file = given
    }
  }
  const st = { ...DEFAULTS.state, ...(isTable(file.defaults?.state) ? file.defaults!.state : {}) } as Record<string, string>
  if (st.provider === "aws") {
    // As a profile finds it: the secret provider's AWS sign-in and region, unless [state] says another.
    const from = (isTable(file.defaults?.secrets) ? file.defaults!.secrets : {}) as Record<string, string>
    const fromAws = from.provider === "aws"
    const profile = st.profile || (fromAws ? from.profile : "") || ""
    return awsState({ table: st.table, region: st.region || (fromAws ? from.region : "") || "us-west-2", ...(profile ? { profile } : {}) })
  }
  if (st.provider === "file") {
    if (!st.path) throw new SbxError({ message: `[defaults.state] provider = "file" needs the SQLite file: path = "/var/lib/sbx/state.db"` })
    return fileState({ path: st.path })
  }
  // One that needs a secret to be reached (cloudflare) is found as the profile it is in finds it.
  return st.provider ? defaultsProfileOf(file, path).state : undefined
}

/** The file's [defaults] resolved as a profile of their own: what a control plane with no profile yet signs people in with. */
export const defaultsProfileOf = (file: Section, path: string) =>
  resolveProfile(DEFAULTS_PROFILE, profileInput(DEFAULTS_PROFILE, layered({ ...file, profiles: {} }, DEFAULTS_PROFILE), yoursWithDir(file, path)), {}, { source: path })

/**
 * A control plane's sign-in alone, for one whose file is only its bootstrap and that keeps no team
 * settings yet: its [defaults] name no provider whose credentials it has, so they are no profile.
 * It signs people in (the first with its setup code), and an admin sets the team's settings
 * (`sbx team set`); nothing is made with it (a request that needs a profile is refused: none yet).
 */
export const signInProfileOf = (file: Section, path: string) =>
  defaultsProfileOf({ ...file, defaults: { ...(file.defaults ?? {}), provider: "nitro", nitro: { region: "us-east-1" }, ssh: { enabled: true }, tailscale: { enabled: false } } }, path)

/** Where `sbx profile settings` says the settings of a profile made on its control plane come from. */
export const STORED_LAYER = "profile (control plane)"

export const tomlRoot = (path: string, catalog: Catalog | undefined = servedCatalog(), options: { readonly allowUncachedPlugins?: boolean; /** The file as read before, in place of what it says now. */ readonly file?: Section; /** Read on its control plane's own machine, where nothing of it is changed. */ readonly onHost?: boolean } = {}): Root => {
  const read_ = options.file ?? read(path)
  const own = Object.keys(read_.profiles ?? {})
  for (const name of own) {
    if (!PROFILE_RE.test(name)) throw new SbxError({ message: `${path}: profile name "${name}" must be ${PROFILE_NAME_RULE}` })
  }
  const { file, stored } = withCatalog(read_, catalog)
  const names = [...own, ...stored]
  const yours: Yours = { ...yoursWithDir(file, path), ...(options.allowUncachedPlugins ? { allowUncachedPlugins: true } : {}) }
  const sourceOf = (name: string) => (stored.includes(name) ? `${path} (made on its control plane by ${catalog!.profiles[name]!.by})` : path)
  const memoized = memoizeProfile((name) => {
      if (!names.includes(name)) throw new SbxError({ message: `unknown profile "${name}" (configured: ${names.join(", ") || "none"}; see \`sbx profile ls\`)` })
      // On a control plane: the person's own on top, what is theirs to change.
      const shared = ownSections(file, name, path)
      const locked = checkedLocked((message) => {
        throw new SbxError({ message: `profile ${name}: ${message}` })
      }, shared.locked)
      const person = personLayer(name, locked)
      const own = person ? ownServers(person.kept) : undefined
      const sections = own ? (merge(shared, own.kept) as Record<string, Section>) : shared
      return resolveProfile(
        name,
        profileInput(name, sections, own?.servers ? { ...yours, mcpServers: own.servers } : yours),
        {},
        { source: sourceOf(name), ...(person?.ignored.length ? { ignored: person.ignored } : {}), ...(locked.length ? { locked } : {}) },
      )
    })
  return {
    path,
    defaultProfile: file.default_profile || names[0] || "",
    names,
    toml: file,
    preloadProfile: async (name, opts) => {
      if (!names.includes(name)) return
      try {
        await preloadProfilePlugins(file, path, name, opts)
        memoized.clear()
      } catch {}
    },
    preloadDefaults: async (opts) => {
      try {
        const policy = tomlPluginPolicyFor(file)
        await preloadEntries(tomlExternalPluginsFor(file, path, DEFAULTS_PROFILE), policy, opts?.cachedOnly ?? false)
        memoized.clear()
      } catch {}
    },
    externalPlugins: (name) => (names.includes(name) ? tomlExternalPluginsFor(file, path, name, stored.includes(name) ? STORED_LAYER : "yours") : []),
    pluginPolicy: (name) => (names.includes(name) ? tomlPluginPolicyFor(file, name) : DEFAULT_PLUGIN_POLICY),
    profile: memoized,
    describe: (name) => {
      const locked = checkedLocked((message) => {
        throw new SbxError({ message: `profile ${name}: ${message}` })
      }, mergeLocked(file.defaults?.locked, file.profiles?.[name]?.locked))
      const person = personLayer(name, locked)
      const admin = envOf("SBX_PERSON_ADMIN") === "1"
      const made = stored.includes(name) ? catalog!.profiles[name]! : undefined
      // A profile made on the control plane is its maker's and the admins' to change, as it was made.
      const owner = admin || (made !== undefined && made.by === envOf("SBX_USER"))
      const isKeyLocked = (key: string) => isLocked(key, locked)
      // Seen by a person through a control plane, this file is the team's, and theirs is what it keeps for them.
      return describe(
        [
          { from: "default", data: DEFAULTS },
          ...yoursLayer(yours),
          { from: person || options.onHost ? "team defaults" : "your defaults", data: file.defaults ?? {} },
          { from: made ? STORED_LAYER : person ? "team" : "yours", data: file.profiles?.[name] ?? {} },
          ...(person ? [{ from: "yours", data: person.kept }] : []),
        ],
        person ? (key) => (PERSON_ONLY.includes(key) && !isKeyLocked(key)) || (made !== undefined && owner && !storedRefusal(key, admin, isKeyLocked)) : () => !options.onHost,
        { source: sourceOf(name), shared: sharedIn(file.profiles?.[name], file.defaults), ignored: person?.ignored ?? [], ...(locked.length ? { locked } : {}) },
      )
    },
  }
}

/** A profile's sections in a config.toml, over its [defaults]. */
const ownSections = (file: Section, name: string, path: string): Record<string, Section> => {
  const sections = layered(file, name)
  if (sections.extends) throw new SbxError({ message: `profile ${name}: only a repo's config (.sbxctl/config.toml) can extend a profile; in ${path} give ${name} its own sections` })
  return sections
}

/** A profile of a config.toml resolved with nobody's own settings: for a control plane, to check a change. */
export const profileOf = (file: Section, name: string, path: string, options: { readonly allowUncachedPlugins?: boolean } = {}) => {
  const yours: Yours = { ...yoursWithDir(file, path), ...(options.allowUncachedPlugins ? { allowUncachedPlugins: true } : {}) }
  return resolveProfile(name, profileInput(name, ownSections(file, name, path), yours), {}, { source: path })
}

/** A person's own settings for a profile, as the control plane that runs this command read them. */
const personLayer = (name: string, locked: ReadonlyArray<string> = []): { kept: Section; ignored: string[] } | undefined => {
  const given = servedSettings(name)
  if (!given) return undefined
  const found = filterPersonal(renamed(given), { allowed: PERSON_ONLY, locked })
  // Kept before this rule, or written around it: a secret that is not theirs is left out.
  const person = envOf("SBX_USER") ?? ""
  for (const [section, values] of Object.entries(found.kept)) {
    if (!isTable(values)) continue
    for (const [key, value] of Object.entries(values)) {
      if (!ownSecretValue(`${section}.${key}`, value, person)) {
        delete values[key]
        found.ignored.push(`${section}.${key}`)
      }
    }
  }
  return { ...found, kept: ownModels(found.kept) }
}

/**
 * A profile as a person's machine gets it from its control plane: its sections as the control
 * plane has them for that person, used through it (`url`). `mine` is the person's own
 * `[profiles.<name>]` on this machine, of which only what is theirs to change counts.
 */
export const controlledProfile = (name: string, sections: Section, url: string, mine: Section | undefined, source: string) => {
  const normalized = renamed(sections)
  const locked = checkedLocked((message) => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }, normalized.locked)
  const filtered = filterPersonal(renamed(mine ?? {}), { allowed: MACHINE_ONLY, locked })
  const { ignored } = filtered
  const own = ownServers(filtered.kept)
  const all = merge(merge(merge(DEFAULTS, normalized), own.kept), { control: { url } }) as Record<string, Section>
  return resolveProfile(name, profileInput(name, all, own.servers ? { mcpServers: own.servers } : {}), {}, { source, ignored, ...(locked.length ? { locked } : {}) })
}

/** A profile's sections for a person's machine, with their own settings in: everything but who signs in and where it is kept. */
export const sectionsForClient = (file: Section, name: string, person: Section | undefined): Section => {
  const all = layered(file, name) as Section
  const locked = checkedLocked((message) => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }, all.locked)
  // Their MCP servers are not laid over the team's: the control plane, which makes the sandboxes, adds them to theirs.
  const sections = person ? merge(all, ownServers(ownModels(filterPersonal(renamed(person), { allowed: PERSON_ONLY, locked }).kept)).kept) : all
  if (locked.length) sections.locked = locked
  else delete sections.locked
  delete sections.auth
  delete sections.access
  delete sections.state
  delete sections.cron
  delete sections.plugins
  return sections
}

const withoutLocked = (table: Section | undefined): Section => {
  if (!table || !("locked" in table)) return table ?? {}
  const { locked: _, ...rest } = table
  return rest
}

/**
 * A repo's `.sbxctl/config.toml`, on top of your own configuration (see the layering above).
 * `user` is null on a machine without one, where a repo's profile has to stand by itself.
 */
export const repoTomlRoot = (
  source: RepoSource,
  user: Root | null,
  bases: Readonly<Record<string, string>> = {},
  options: { readonly allowUncachedPlugins?: boolean } = {},
): Root => {
  const file = read(source.file)
  const names = Object.keys(file.profiles ?? {})
  for (const name of names) {
    if (!PROFILE_RE.test(name)) throw new SbxError({ message: `${source.file}: profile name "${name}" must be ${PROFILE_NAME_RULE}` })
  }
  // The person's, from their own config: what a repo's config has at its top is not read for it.
  const baseYours = yoursOf(user?.toml, user?.path ?? "")
  const yours: Yours = {
    ...(baseYours.awsProfile ? { ...baseYours, personal: true } : {}),
    ...(options.allowUncachedPlugins ? { allowUncachedPlugins: true } : {}),
  }
  const memoized = memoizeProfile((name) => {
      if (!names.includes(name)) throw new SbxError({ message: `unknown profile "${name}" (${source.file} has: ${names.join(", ") || "none"})` })
      const refuse = (message: string): never => {
        throw new SbxError({ message: `profile ${name} (${source.file}): ${message}` })
      }
      const own: Section = file.profiles[name]
      const locked = checkedLocked(refuse, mergeLocked(file.defaults?.locked, own.locked))
      // Your own additions to the repo's profile, e.g. another base or a longer idle time. In a
      // shared profile only what touches your own machine: the sandboxes are everyone's, and
      // whoever wakes one makes it from their config. Locked settings can never be overridden.
      const shared = sharedIn(own, file.defaults)
      const yoursAll: Section = user?.toml?.profiles?.[name] ?? {}
      const { kept, ignored } = filterPersonal(yoursAll, { ...(shared ? { allowed: MACHINE_ONLY } : {}), locked, keepExtends: true })
      // In a shared profile your MCP servers are yours alone, for the sandboxes you make.
      const yourServers = shared ? ownServers(kept) : { kept, servers: undefined }
      const mine: Section = yourServers.kept
      // Which profile of yours it builds on: your choice (`sbx trust --base`, or your own
      // [profiles.<name>] extends) before the repo's suggestion.
      const baseName: string | undefined = bases[name] ?? mine.extends ?? own.extends
      const layers: Section[] = [DEFAULTS]
      if (baseName !== undefined) {
        if (typeof baseName !== "string" || !PROFILE_RE.test(baseName)) refuse(`extends names a profile, not ${JSON.stringify(baseName)}`)
        if (!user) missingBase(name, baseName, source.file)
        if (!user!.toml) {
          refuse(`builds on your profile "${baseName}", and a config.toml can only build on a config.toml. Yours is ${user!.path}: ask for the repo's config as .sbxctl/config.ts, or keep your profile in a config.toml`)
        }
        const base: Section | undefined = user!.toml!.profiles?.[baseName]
        if (!base) {
          refuse(
            `builds on a profile of your own called "${baseName}", which ${user!.path} doesn't have. ` +
              `Add [profiles.${baseName}] there with your sandbox provider, network and credentials, or name the one to use: [profiles.${name}] extends = "<yours>"`,
          )
        }
        layers.push(withoutLocked(user!.toml!.defaults), withoutLocked(base))
      }
      layers.push(file.defaults ?? {}, own, mine)
      const sections = layers.reduce(merge) as Record<string, Section>
      if (locked.length) sections.locked = locked as unknown as Section
      else delete sections.locked
      // Track which config directory each plugin's `source` came from, so relative local paths resolve against their owning file.
      const pluginBaseDirs: Record<string, string> = {}
      const repoDir = dirname(source.file)
      const userDir = user?.path ? dirname(user.path) : repoDir
      const tagDir = (layer: Section | undefined, dir: string) => {
        if (!isTable(layer?.plugins)) return
        for (const [pluginName, val] of Object.entries(layer.plugins)) {
          if (typeof val === "string" || (isTable(val) && typeof val.source === "string")) pluginBaseDirs[pluginName] = dir
        }
      }
      if (baseName !== undefined) {
        tagDir(user!.toml!.defaults, userDir)
        tagDir(user!.toml!.profiles?.[baseName], userDir)
      }
      tagDir(file.defaults, repoDir)
      tagDir(own, repoDir)
      tagDir(mine, userDir)
      return resolveProfile(
        name,
        profileInput(name, sections, { ...yours, configDir: repoDir, pluginBaseDirs, ...(yourServers.servers ? { mcpServers: yourServers.servers } : {}) }),
        {},
        { source: source.file, repo: source.root, ignored, ...(baseName ? { baseName } : {}), ...(locked.length ? { locked } : {}) },
      )
    })
  return {
    path: source.file,
    // Only ever one of its own: naming one of yours would move your commands to other accounts.
    defaultProfile: names.includes(file.default_profile) ? file.default_profile : (names[0] ?? ""),
    names,
    repo: source,
    preloadProfile: async (name, opts) => {
      if (!names.includes(name)) return
      try {
        const policy = repoPluginPolicyFor(file, source, user, bases, name)
        await preloadEntries(repoExternalPluginsFor(file, source, user, bases, name), policy, opts?.cachedOnly ?? false)
        memoized.clear()
      } catch {}
    },
    externalPlugins: (name) => {
      if (!names.includes(name)) return []
      try {
        return repoExternalPluginsFor(file, source, user, bases, name)
      } catch {
        return []
      }
    },
    pluginPolicy: (name) => (names.includes(name) ? repoPluginPolicyFor(file, source, user, bases, name) : DEFAULT_PLUGIN_POLICY),
    profile: memoized,
    describe: (name) => {
      const own: Section = file.profiles?.[name] ?? {}
      const locked = checkedLocked((message) => {
        throw new SbxError({ message: `profile ${name} (${source.file}): ${message}` })
      }, mergeLocked(file.defaults?.locked, own.locked))
      const shared = sharedIn(own, file.defaults)
      const yoursAll: Section = user?.toml?.profiles?.[name] ?? {}
      const { kept, ignored } = filterPersonal(yoursAll, { ...(shared ? { allowed: MACHINE_ONLY } : {}), locked, keepExtends: true })
      const baseName: string | undefined = bases[name] ?? yoursAll.extends ?? own.extends
      const base: Section | undefined = baseName ? user?.toml?.profiles?.[baseName] : undefined
      return describe(
        [
          { from: "default", data: DEFAULTS },
          ...yoursLayer(yours, locked),
          ...(base ? [{ from: "your defaults", data: withoutLocked(user?.toml?.defaults) }, { from: `your ${baseName}`, data: withoutLocked(base) }] : []),
          { from: "repo defaults", data: file.defaults ?? {} },
          { from: "repo", data: own },
          { from: "yours", data: kept },
        ],
        (key) => key !== "locked" && (!shared || MACHINE_ONLY.includes(key)) && !isLocked(key, locked),
        { source: source.file, repo: source.root, shared, ignored, ...(locked.length ? { locked } : {}) },
      )
    },
  }
}

/**
 * Keeps a profile's meaning from changing under someone's `[defaults]`: every setting `defaults`
 * has that `profile` does not set is set in `profile` to its built-in value. Returns those that
 * have no built-in value ("section.key"), which the profile will take from `defaults` after all.
 */
const isolate = (defaults: Section, profile: Section, builtin: Section, at: string): string[] =>
  Object.entries(defaults).flatMap(([key, value]) => {
    const here = at ? `${at}.${key}` : key
    if (isTable(value) && (builtin[key] === undefined || isTable(builtin[key]))) {
      if (profile[key] !== undefined && !isTable(profile[key])) return []
      profile[key] ??= {}
      const left = isolate(value, profile[key], builtin[key] ?? {}, here)
      if (Object.keys(profile[key]).length === 0) delete profile[key]
      return left
    }
    if (key in profile) return []
    if (key in builtin) {
      profile[key] = structuredClone(builtin[key])
      return []
    }
    return [here]
  })

/** What a token looks like: GitHub, OpenAI, Anthropic, Stripe-style, AWS keys, Slack, Linear, Modal. */
const CREDENTIAL_RE = /^(gh[pousr]_|github_pat_|sk-|sk_live_|rk_live_|AKIA[0-9A-Z]{12}|ASIA[0-9A-Z]{12}|xox[abposr]-|lin_api_|ak-[A-Za-z0-9]{10}|as-[A-Za-z0-9]{10})/

/** What `withImported` made of a configuration someone gave the person. */
export interface Imported {
  /** The person's `config.toml` with the given profiles in it. */
  readonly text: string
  /** The profiles added, in the order given. */
  readonly profiles: ReadonlyArray<string>
  /** Those that were there already and were put in place of the old ones (only with `replace`). */
  readonly replaced: ReadonlyArray<string>
  /** The default profile the file has now, or null when it has none. */
  readonly defaultProfile: string | null
  /** True when the default profile was set by this import. */
  readonly defaultSet: boolean
  /** What in the given file was left out, and why. */
  readonly dropped: ReadonlyArray<string>
  /** What the person should know about it. */
  readonly notes: ReadonlyArray<string>
}

/**
 * The person's `config.toml` (`current`, as text; "" when there is none) with the profiles of
 * another configuration added: one a teammate sent, or a repo's `.sbxctl/config.toml`. The
 * person's file stays as written, and the given profiles go at its end, each with the given
 * file's `[defaults]` folded into it, so they mean what they meant there without changing the
 * person's other profiles. The given `default_profile` becomes the default only when the person
 * has none. A profile the person already has is refused unless `replace`. With `repo`, the
 * given file is that repo's own config: its profiles get the repo as their main repo, and the
 * repo's own `.sbxctl/setup.sh` runs in their sandboxes (sandbox.repo_setup), as it would where
 * the repo is checked out and trusted. A repo's own config (one that pins sbxctl) that names its
 * repo in sandbox.repo is taken as that repo's without `repo`. Throws, saying why, when the given file is not a
 * configuration or the result would not be valid TOML.
 */
export const withImported = (current: string, given: string, replace = false, repo?: string): Imported => {
  let file: Section
  try {
    file = parse(given) as Section
  } catch (cause) {
    throw new Error(`it is not valid TOML: ${String((cause as Error).message ?? cause).split("\n")[0]}`)
  }
  const dropped: string[] = []
  const notes: string[] = []
  if (repo !== undefined && !/^[\w.-]+\/[\w.-]+$/.test(repo) && !/^(https?:\/\/|git@|ssh:\/\/)/.test(repo)) throw new Error(`--repo is "owner/name" on GitHub or a git URL, not ${JSON.stringify(repo)}`)
  // A repo's own config pins sbxctl. Its profiles are that repo's: the repo it names
  // (sandbox.repo), or the one given with --repo.
  const pinned = "sbxctl" in file
  for (const key of Object.keys(file)) {
    if (key === "sbxctl") dropped.push(`sbxctl = "${String(file.sbxctl)}": a repo's pin of sbxctl, which only means something in that repo`)
    else if (key === "aws_profile") dropped.push(`aws_profile = ${JSON.stringify(file.aws_profile)}: the AWS sign-in of whoever wrote the file, on their machine. Yours: \`sbx config aws-profile NAME\``)
    else if (!["profiles", "defaults", "default_profile"].includes(key)) throw new Error(`it has ${key} at its top level, which a configuration does not: it should have [profiles.NAME.SECTION] tables, and may have [defaults.SECTION] and default_profile`)
  }
  if (!isTable(file.profiles) || Object.keys(file.profiles).length === 0) throw new Error("it has no profile: a configuration has [profiles.NAME.SECTION] tables")
  if (file.defaults !== undefined && !isTable(file.defaults)) throw new Error("its defaults is not a table of sections")
  // A credential is never kept in the configuration: a file with one is not imported at all.
  const leak = (value: unknown, at: string): string | undefined => {
    if (typeof value === "string") return CREDENTIAL_RE.test(value.trim()) ? at : undefined
    if (Array.isArray(value)) return value.map((v, i) => leak(v, `${at}[${i}]`)).find(Boolean)
    if (isTable(value)) return Object.entries(value).map(([k, v]) => leak(v, at ? `${at}.${k}` : k)).find(Boolean)
    return undefined
  }
  const found = leak(file, "")
  if (found) throw new Error(`${found} looks like a credential, which is never kept in the configuration: import a copy without it, and store the credential as \`sbx skill show config\`, "What stays with the person", says`)
  const names = Object.keys(file.profiles)
  for (const name of names) {
    if (!PROFILE_RE.test(name)) throw new Error(`"${name}" is not a profile name: ${PROFILE_NAME_RULE}`)
    if (!isTable(file.profiles[name])) throw new Error(`profiles.${name} is not a table`)
  }
  let mine: Section
  try {
    mine = current.trim() ? (parse(current) as Section) : {}
  } catch (cause) {
    throw new Error(`your own config.toml is not valid TOML, so nothing was added to it: ${String((cause as Error).message ?? cause).split("\n")[0]}`)
  }
  const there = names.filter((name) => isTable(mine.profiles) && name in mine.profiles)
  if (there.length && !replace) throw new Error(`you have a profile called ${there.join(" and ")} already. To put the given one in its place, run it again with --replace (your file is copied first); to keep both, rename the given one in its file`)
  let text = there.reduce(withoutProfile, current)
  const before = text.trim() ? (parse(text) as Section) : {}
  const date = new Date().toISOString().slice(0, 10)
  const added = names.map((name) => {
    const own: Section = file.profiles[name]
    const folded: Section = isTable(file.defaults) ? merge(file.defaults, own) : structuredClone(own)
    if (isTable(file.defaults)) {
      const locked = mergeLocked(file.defaults.locked, own.locked)
      if (locked !== undefined) folded.locked = locked
    }
    // Never silently import external plugins: they execute third-party code on this machine (and
    // relative local paths break after copying to ~/.config/sbx/config.toml). List them in
    // `dropped` so the person can review and install any they want explicitly with `sbx plugin add`.
    if (isTable(folded.plugins)) {
      for (const [pluginName, cfg] of Object.entries(folded.plugins)) {
        const src = typeof cfg === "string" ? cfg : isTable(cfg) && typeof cfg.source === "string" ? cfg.source : undefined
        if (src) {
          dropped.push(
            `[profiles.${name}.plugins.${pluginName}] (${src}): external plugins run code on this machine and are not imported automatically. Review it first, then run \`sbx plugin add -p ${name} ${src}\``,
          )
        } else {
          dropped.push(`[profiles.${name}.plugins.${pluginName}]: external plugin entries are not imported automatically`)
        }
      }
      delete folded.plugins
    }
    let profile: Section
    const base = folded.extends
    if (base !== undefined) {
      // A repo's profile built on one of the person's own: what it means is that base, then the
      // repo's settings, which a profile of the person's own has to spell out (extends is a repo's).
      if (typeof base !== "string" || !isTable(mine.profiles?.[base])) {
        throw new Error(`profile ${name} builds on a profile of yours called ${JSON.stringify(base)} (extends), which you don't have: add that one first, or take extends out of the file and give ${name} its own provider and network`)
      }
      const { extends: _, ...rest } = folded
      profile = merge(mine.profiles[base], rest)
      notes.push(`${name} is built on your profile ${base}: its settings are copied into ${name}, so a later change to ${base} does not reach it`)
    } else {
      profile = folded
      // The person's own [defaults] apply to every profile of theirs: to this one only where it
      // says nothing and the built-in default is the same. Elsewhere it says the built-in value.
      const inherited = isTable(before.defaults) ? isolate(before.defaults, profile, { ...DEFAULTS, shared: false }, "") : []
      if (inherited.length) notes.push(`${name} also takes ${inherited.join(", ")} from your [defaults], which have no built-in value to set it back to`)
    }
    const named = isTable(profile.sandbox) && typeof profile.sandbox.repo === "string" && profile.sandbox.repo ? profile.sandbox.repo : undefined
    const itsRepo = repo ?? (pinned ? named : undefined)
    if (itsRepo !== undefined) {
      profile = merge(profile, { sandbox: { repo: itsRepo, repo_setup: true } })
      if (repo === undefined) notes.push(`${name} is the profile of the repo ${itsRepo}, which its config names: its sandboxes get that repo, and run its .sbxctl/setup.sh`)
    } else if (pinned) {
      notes.push(`it pins sbxctl, so it is a repo's own .sbxctl/config.toml, and it does not say which repo: with --repo OWNER/NAME the sandboxes of ${name} get that repo and run its .sbxctl/setup.sh`)
    }
    return `# ---- ${name}: imported ${date}\n${stringify({ profiles: { [name]: profile } }).trim()}\n`
  })
  text = `${text.replace(/\s*$/, "")}${text.trim() ? "\n\n" : ""}${added.join("\n")}`
  // The person's default, as it was before any profile was replaced: a replaced one is back.
  const had = typeof mine.default_profile === "string" ? mine.default_profile : null
  const wanted = typeof file.default_profile === "string" && names.includes(file.default_profile) ? file.default_profile : names.length === 1 && !isTable(before.profiles) ? names[0]! : null
  if (typeof file.default_profile === "string" && !names.includes(file.default_profile)) dropped.push(`default_profile = "${file.default_profile}": no profile of that name is in it`)
  const defaultSet = had === null && wanted !== null
  const final = had ?? wanted
  if (final !== null && typeof before.default_profile !== "string") text = `default_profile = "${final}"\n\n${text}`
  if (had !== null && wanted !== null && wanted !== had) dropped.push(`default_profile = "${wanted}": yours stays ${had} (\`sbx profile ls\`; edit default_profile in the file to change it)`)
  parse(text)
  return { text: text.endsWith("\n") ? text : `${text}\n`, profiles: names, replaced: there, defaultProfile: final, defaultSet, dropped, notes }
}

/**
 * A `config.toml` with `name` as its default profile, as text: the `default_profile` line is
 * changed in place, or added before the first table. Throws when the result isn't valid TOML.
 */
export const withDefault = (text: string, name: string): string => withTop(text, "default_profile", name)

/**
 * A `config.toml` with `aws_profile`, the person's AWS sign-in for every profile, set to `name`,
 * or taken out when it is undefined, as text. Throws when the result isn't valid TOML.
 */
export const withAwsProfile = (text: string, name: string | undefined): string => withTop(text, "aws_profile", name)

/** One `key = "value"` line at the top of a `config.toml`, before its first table: set, or taken out. */
const withTop = (text: string, key: string, value: string | undefined): string => {
  const lines = text.split("\n")
  const firstTable = lines.findIndex((l) => /^\s*\[/.test(l))
  const top = firstTable < 0 ? lines.length : firstTable
  const isKey = (l: string, named = "[A-Za-z0-9_-]+") => new RegExp(`^\\s*${named}\\s*=`).test(l)
  const at = lines.findIndex((l, i) => i < top && isKey(l, key))
  if (value === undefined) {
    if (at < 0) return text
    lines.splice(at, 1)
    const out = lines.join("\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "")
    parse(out)
    return out
  }
  const line = `${key} = ${JSON.stringify(value)}`
  if (at >= 0) {
    const comment = /(\s+#[^"'\n]*)$/.exec(lines[at]!)?.[1] ?? ""
    lines[at] = `${line}${comment}`
  } else {
    // Next to the other lines of its kind, if there are any; else after the comments that open the file.
    let last = -1
    for (let i = 0; i < top; i++) if (isKey(lines[i]!)) last = i
    if (last >= 0) lines.splice(last + 1, 0, line)
    else {
      let i = 0
      while (i < top && /^\s*#/.test(lines[i]!)) i++
      lines.splice(i, 0, ...(i > 0 ? ["", line] : [line]), ...(lines.length > i && lines[i]!.trim() ? [""] : []))
    }
  }
  const out = lines.join("\n")
  parse(out)
  return out.endsWith("\n") ? out : `${out}\n`
}

const formatTomlSegment = (segment: string) => (/^[A-Za-z0-9_-]+$/.test(segment) ? segment : JSON.stringify(segment))

const formatTomlValue = (value: unknown): string => {
  if (value === null || value === undefined) {
    throw new SbxError({ message: "TOML does not support null values in plugin options" })
  }
  if (Array.isArray(value)) return `[${value.map(formatTomlValue).join(", ")}]`
  if (isTable(value)) return `{ ${Object.entries(value).map(([k, v]) => `${formatTomlSegment(k)} = ${formatTomlValue(v)}`).join(", ")} }`
  return JSON.stringify(value)
}

/** Quote-aware split of a TOML dotted key/table path (handles `"acme.dotfiles"` and `'acme.dotfiles'`). */
const splitTomlPath = (raw: string): string[] => {
  const parts: string[] = []
  let i = 0
  const s = raw.trim()
  while (i < s.length) {
    while (i < s.length && (s[i] === " " || s[i] === "\t")) i++
    if (i >= s.length) break
    const ch = s[i]!
    if (ch === '"' || ch === "'") {
      const quote = ch
      i++
      let val = ""
      while (i < s.length && s[i] !== quote) {
        if (quote === '"' && s[i] === "\\" && i + 1 < s.length) {
          i++
          const esc = s[i]!
          val += esc === "n" ? "\n" : esc === "t" ? "\t" : esc === "r" ? "\r" : esc
        } else {
          val += s[i]
        }
        i++
      }
      if (i < s.length && s[i] === quote) i++
      parts.push(val)
      while (i < s.length && (s[i] === " " || s[i] === "\t")) i++
      if (s[i] === ".") i++
    } else {
      let start = i
      while (i < s.length && s[i] !== ".") i++
      parts.push(s.slice(start, i).trim())
      if (s[i] === ".") i++
    }
  }
  return parts
}

/** Extract the key path on the left-hand side of a TOML assignment line, or null if not an assignment. */
const tomlLineKeyPath = (line: string): string[] | null => {
  const trimmed = line.trim()
  if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("[")) return null
  let quote: string | null = null
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!
    if (quote) {
      if (quote === '"' && ch === "\\") i++
      else if (ch === quote) quote = null
    } else if (ch === '"' || ch === "'") {
      quote = ch
    } else if (ch === "=") {
      return splitTomlPath(trimmed.slice(0, i))
    } else if (ch === "#") {
      return null
    }
  }
  return null
}

/**
 * A `config.toml` without external plugin `name` under `target` (`{ profile }` or `"defaults"`),
 * preserving comments and formatting. Removes `[...plugins.NAME]` (and subtables like
 * `[...plugins.NAME.options]`), inline `NAME = ...`, and dotted `NAME.key = ...` inside `[...plugins]`.
 */
export const withoutPlugin = (text: string, target: { readonly profile: string } | "defaults", name: string): string => {
  const prefix = target === "defaults" ? ["defaults", "plugins"] : ["profiles", target.profile, "plugins"]
  const headerRe = /^\s*(\[\[?)\s*(.+?)\s*\]\]?\s*(#.*)?$/
  const samePrefix = (parts: string[], want: string[]) => parts.length >= want.length && want.every((w, i) => parts[i] === w)
  const isTargetPluginTable = (parts: string[]) => samePrefix(parts, [...prefix, name])
  const isPluginsParentTable = (parts: string[]) => parts.length === prefix.length && samePrefix(parts, prefix)

  // First drop `[...plugins.NAME]` and `[...plugins.NAME.*]` tables.
  const lines = text.split("\n")
  const out: string[] = []
  let dropping = false
  let pending: string[] = []
  for (const line of lines) {
    const found = headerRe.exec(line)
    if (found) {
      const parts = splitTomlPath(found[2]!)
      const drop = isTargetPluginTable(parts)
      if (!drop) out.push(...pending)
      pending = []
      dropping = drop
    }
    if (dropping) {
      if (/^\s*(#.*)?$/.test(line)) pending.push(line)
      else pending = []
      continue
    }
    out.push(line)
  }

  // Next drop any inline `NAME = ...` or dotted `NAME.key = ...` inside `[...plugins]` (and remove `[...plugins]` if left empty).
  for (let i = 0; i < out.length; i++) {
    const found = headerRe.exec(out[i]!)
    if (!found || found[1] === "[[") continue
    if (!isPluginsParentTable(splitTomlPath(found[2]!))) continue
    let end = out.length
    for (let j = i + 1; j < out.length; j++) {
      if (headerRe.test(out[j]!)) {
        end = j
        break
      }
    }
    let ownEnd = end
    while (ownEnd - 1 > i && /^\s*#/.test(out[ownEnd - 1]!)) ownEnd--
    for (let j = ownEnd - 1; j > i; j--) {
      const lhs = tomlLineKeyPath(out[j]!)
      if (lhs && lhs[0] === name) {
        out.splice(j, 1)
        ownEnd--
      }
    }
    if (out.slice(i + 1, ownEnd).every((l) => !l.trim() || /^\s*#/.test(l))) {
      out.splice(i, ownEnd - i)
      i--
    }
  }

  const result = `${out.join("\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "").replace(/\n*$/, "")}${out.some((l) => l.trim()) ? "\n" : ""}`
  parse(result)
  return result
}

/**
 * A `config.toml` with external plugin `name` set under `target` (`{ profile }` or `"defaults"`),
 * preserving comments and formatting. Throws if the result is not valid TOML.
 */
export const withPlugin = (
  text: string,
  target: { readonly profile: string } | "defaults",
  name: string,
  entry: ExternalPluginSpec,
): string => {
  const cleaned = withoutPlugin(text, target, name)
  const prefix = target === "defaults" ? ["defaults", "plugins", name] : ["profiles", target.profile, "plugins", name]
  const tableHeader = `[${prefix.map(formatTomlSegment).join(".")}]`
  const block: string[] = [tableHeader, `source = ${JSON.stringify(entry.source)}`]
  if (entry.enabled === false) block.push("enabled = false")
  if (entry.path) block.push(`path = ${JSON.stringify(entry.path)}`)
  if (entry.export) block.push(`export = ${JSON.stringify(entry.export)}`)
  if (entry.options && Object.keys(entry.options).length > 0) {
    block.push(`options = ${formatTomlValue(entry.options)}`)
  }

  const headerRe = /^\s*(\[\[?)\s*(.+?)\s*\]\]?\s*(#.*)?$/
  const lines = cleaned ? cleaned.split("\n") : []
  const headers = lines.flatMap((line, i) => {
    const found = headerRe.exec(line)
    return found ? [{ i, path: splitTomlPath(found[2]!) }] : []
  })
  const ours = headers.filter((h) => (target === "defaults" ? h.path[0] === "defaults" : h.path[0] === "profiles" && h.path[1] === target.profile))
  const lastOurs = ours.at(-1)
  const next = lastOurs ? headers[headers.indexOf(lastOurs) + 1]?.i : undefined
  let insertAt = next ?? lines.length
  while (next !== undefined && insertAt - 1 > lastOurs!.i && /^\s*#/.test(lines[insertAt - 1]!)) insertAt--
  let before = insertAt
  while (before > 0 && !lines[before - 1]!.trim()) before--
  lines.splice(before, insertAt - before, ...(before > 0 ? [""] : []), ...block, ...(insertAt < lines.length ? [""] : []))

  const result = `${lines.join("\n").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "").replace(/\n*$/, "")}\n`
  parse(result)
  return result
}
