/**
 * `config.toml`: the built-in plugins declared as data, for setups that don't need config as
 * code. Layering: built-in defaults <- [defaults.<section>] <- [profiles.<name>.<section>].
 * Each section maps onto a plugin's options or onto the profile's own settings; the result is
 * the same ProfileInput a `sbxctl.config.ts` would produce.
 */
import { readFileSync } from "node:fs"
import { parse } from "smol-toml"
import { aws, claude, codex, docker, egressHeader, github, models as modelProxy, nvim, rex, sleep, t3, tailscale, tailscaleSsh, tunnel } from "../plugins/index.ts"
import { modal } from "../providers/modal/index.ts"
import { PROFILE_RE, resolveProfile, type ProfileInput, type Root } from "./config.ts"
import { SbxError } from "./provider.ts"

type Section = Record<string, any>

export const DEFAULTS: Record<string, Section> = {
  modal: { profile: "", environment: "dev", app: "sbx" },
  sandbox: {
    // "auto": match the T3 desktop app on the broker host. Or pin an exact npm version of `t3`.
    t3_version: "auto",
    cpu: 4.0,
    memory: 8192,
    timeout_hours: 24,
    // Minutes without use before a workspace sleeps. [sleep] idle_minutes, when set, wins.
    idle_minutes: 30,
    keep_snapshots: 2,
    region: "",
    // "" is the provider's default (gVisor); "vm" is a full virtual machine with its own kernel.
    runtime: "",
    // Docker in every workspace. Needs, and implies, runtime "vm".
    docker: false,
  },
  // "tailscale": the sandbox joins your tailnet. "tunnel": the provider's public TLS tunnel,
  // limited to network.tunnel_allow_cidrs (for testing).
  network: { mode: "tailscale", tunnel_allow_cidrs: [] },
  // oauth_file: default <config dir>/tailscale-oauth.json
  tailscale: { tailnet: "", tag: "", hostname_prefix: "", oauth_file: "" },
  agents: { claude: true, codex: true },
  extra_tailnet: { name: "", tag: "", oauth_file: "", ssh: [] },
  // Your model proxy on the tailnet. codex_auth: "proxy" (through it, like Claude) or "api-key"
  // (straight to OpenAI, with the key in openai_secret added at the egress).
  models: { anthropic_base_url: "", openai_base_url: "", tailnet_forwards: [], codex_auth: "proxy", openai_secret: "sbx-openai" },
  editor: { nvim: true, nvim_version: "0.12.4", nvim_config: "~/.config/nvim" },
  t3: { auto_pair: true, auto_confirm: true },
  workspace: { repo: "", repos: [] },
  repo: {},
  welcome: { enabled: true, prompt: "hello world", threads: true, claude_model: "claude-opus-5-5", codex_model: "gpt-6.2-sol" },
  github: { enabled: false, secret: "sbx-github" },
  git: { name: "auto", email: "auto" },
  aws: { enabled: false, role_arn: "", secret: "sbx-aws", region: "us-west-2", intercept: ["amazonaws.com"] },
  edge: { ca_secret: "sbx-edge-ca", memory: 512 },
  rex: {
    enabled: true,
    cli: "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
    port: 8443,
    icon: "globe",
    channel: "preview",
    app_relaunch: true,
  },
  egress: { header: [] },
  // When a workspace sleeps. ignore: sources that don't count as use, by the names `sbx activity`
  // shows ("pane:dev", "tty:*"). load: awake while the 5-minute load average is at least this
  // (0: off). keep_awake: [{ name, command }], awake while the command exits 0. self: the sandbox
  // puts itself to sleep where the provider allows it; false leaves it to `sbx reap`.
  sleep: { enabled: true, idle_minutes: 0, ignore: [], load: 0, keep_awake: [], self: true, check_seconds: 60 },
}

const isTable = (v: unknown): v is Section => typeof v === "object" && v !== null && !Array.isArray(v)

const merge = (base: Section, over: Section): Section => {
  const out: Section = structuredClone(base)
  for (const [key, value] of Object.entries(over)) out[key] = isTable(value) && isTable(out[key]) ? merge(out[key], value) : structuredClone(value)
  return out
}

/** One profile's sections, layered. */
export const layered = (file: Section, name: string): Record<string, Section> =>
  merge(merge(DEFAULTS, file.defaults ?? {}), file.profiles?.[name] ?? {}) as Record<string, Section>

/** The plugins and settings a profile's sections stand for. */
export const profileInput = (name: string, c: Record<string, Section>): ProfileInput => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }
  /** A plugin that refuses its options says so as an error of the profile's section. */
  const checked = <A>(section: string, make: () => A): A => {
    try {
      return make()
    } catch (cause) {
      return refuse(`${section} ${(cause as Error).message.replace(/^[a-z-]+: /, "")}`)
    }
  }
  if (!c.modal!.profile) refuse(`needs [profiles.${name}.modal] profile = "<a profile in ~/.modal.toml>"`)
  const tailnet = c.network!.mode === "tailscale"
  if (tailnet && !c.tailscale!.tailnet) refuse('needs a tailnet: [defaults.tailscale] tailnet = "<name>.ts.net"')
  const sandbox = c.sandbox!
  if (sandbox.docker && !["", "vm"].includes(sandbox.runtime)) refuse(`[sandbox] docker = true needs runtime = "vm", not "${sandbox.runtime}"`)
  const rest = c.sleep!
  if (!Array.isArray(rest.ignore) || !Array.isArray(rest.keep_awake)) refuse("[sleep] ignore and keep_awake are lists")
  const xt = c.extra_tailnet!
  const models = c.models!
  if (!["proxy", "api-key", "gateway"].includes(models.codex_auth)) refuse(`[models] codex_auth is "proxy" or "api-key", not "${models.codex_auth}"`)
  const hasProxy = models.anthropic_base_url || models.openai_base_url || models.tailnet_forwards.length
  const repoPanes: Record<string, Array<{ label: string; command: string }>> = {}
  for (const [repo, settings] of Object.entries(c.repo ?? {})) if (settings?.panes) repoPanes[repo] = settings.panes

  return {
    provider: modal({ profile: c.modal!.profile, environment: c.modal!.environment, app: c.modal!.app }),
    plugins: [
      tailnet
        ? tailscale({
            tailnet: c.tailscale!.tailnet,
            ...(c.tailscale!.tag ? { tag: c.tailscale!.tag } : {}),
            ...(c.tailscale!.hostname_prefix !== "" ? { hostnamePrefix: c.tailscale!.hostname_prefix } : {}),
            ...(c.tailscale!.oauth_file ? { oauthFile: c.tailscale!.oauth_file } : {}),
          })
        : tunnel({ allowCidrs: c.network!.tunnel_allow_cidrs }),
      tailnet && xt.name && tailscaleSsh({ name: xt.name, tag: xt.tag, oauthFile: xt.oauth_file, ssh: xt.ssh }),
      hasProxy &&
        modelProxy({
          ...(models.anthropic_base_url ? { anthropicBaseUrl: models.anthropic_base_url } : {}),
          ...(models.openai_base_url ? { openaiBaseUrl: models.openai_base_url } : {}),
          forwards: models.tailnet_forwards,
        }),
      c.github!.enabled && github({ secret: c.github!.secret }),
      c.aws!.enabled &&
        aws({
          ...(c.aws!.role_arn ? { roleArn: c.aws!.role_arn } : {}),
          secret: c.aws!.secret,
          region: c.aws!.region,
          intercept: c.aws!.intercept,
          caSecret: c.edge!.ca_secret,
          memoryMiB: c.edge!.memory,
        }),
      ...(c.egress!.header as Array<{ domain: string; headers: Record<string, string>; secret?: string }>).map((rule) => egressHeader(rule)),
      sandbox.docker && docker(),
      // Agents in the order of the first-boot layout, top to bottom.
      c.agents!.codex && codex({ model: c.welcome!.codex_model, auth: models.codex_auth, secret: models.openai_secret }),
      c.agents!.claude && claude({ model: c.welcome!.claude_model }),
      c.editor!.nvim && nvim({ version: c.editor!.nvim_version, config: c.editor!.nvim_config }),
      // T3 before Rex: clients are introduced in this order, and T3's pairing is the one to see first.
      t3({ version: sandbox.t3_version, autoPair: c.t3!.auto_pair, autoConfirm: c.t3!.auto_confirm, welcomeThreads: c.welcome!.threads }),
      tailnet && c.rex!.enabled && rex({ cli: c.rex!.cli, port: c.rex!.port, icon: c.rex!.icon, channel: c.rex!.channel, appRelaunch: c.rex!.app_relaunch }),
      rest.enabled && checked("[sleep]", () => sleep({ ignore: rest.ignore, load: rest.load, keepAwake: rest.keep_awake, self: rest.self, checkSeconds: rest.check_seconds })),
    ],
    cpu: sandbox.cpu,
    memoryMiB: sandbox.memory,
    timeoutHours: sandbox.timeout_hours,
    idleMinutes: rest.idle_minutes || sandbox.idle_minutes,
    keepSnapshots: sandbox.keep_snapshots,
    ...(sandbox.region ? { region: sandbox.region } : {}),
    ...(sandbox.runtime ? { runtime: sandbox.runtime } : {}),
    git: c.git as { name: string; email: string },
    welcome: { enabled: c.welcome!.enabled, prompt: c.welcome!.prompt },
    ...(c.workspace!.repo ? { repo: c.workspace!.repo } : {}),
    repos: c.workspace!.repos,
    repoPanes,
  }
}

export const tomlRoot = (path: string): Root => {
  const file = parse(readFileSync(path, "utf8")) as Section
  const names = Object.keys(file.profiles ?? {})
  for (const name of names) {
    if (!PROFILE_RE.test(name)) throw new SbxError({ message: `${path}: profile name "${name}" must be lowercase letters, digits, dashes (max 20)` })
  }
  return {
    path,
    defaultProfile: file.default_profile || names[0] || "",
    names,
    profile: (name) => {
      if (!names.includes(name)) throw new SbxError({ message: `unknown profile "${name}" (configured: ${names.join(", ") || "none"}; see \`sbx profile ls\`)` })
      return resolveProfile(name, profileInput(name, layered(file, name)))
    },
  }
}
