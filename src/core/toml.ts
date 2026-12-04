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
import { readFileSync } from "node:fs"
import { parse } from "smol-toml"
import { aws, browse, claude, codex, docker, egressHeader, github, mcp, models as modelProxy, nvim, rex, sleep, ssh, t3, tailscale, tailscaleSsh } from "../plugins/index.ts"
import { exe } from "../providers/exe/index.ts"
import { modal } from "../providers/modal/index.ts"
import { nitro } from "../providers/nitro/index.ts"
import { missingBase, PROFILE_RE, resolveProfile, type ProfileInput, type ProfileSettings, type Root } from "./config.ts"
import { SbxError } from "./provider.ts"
import type { RepoSource } from "./repo.ts"

type Section = Record<string, any>

export const DEFAULTS: Record<string, Section> = {
  // Credentials: profile, a profile in ~/.modal.toml; or aws_secret, a secret in AWS Secrets
  // Manager holding {"token_id", "token_secret"}, read with your AWS sign-in (aws_profile and
  // aws_region say where). workspace only names the Modal workspace for people.
  modal: { profile: "", aws_secret: "", aws_region: "us-west-2", aws_profile: "", workspace: "", environment: "dev", app: "sbx" },
  // exe.dev as the sandbox provider. A profile with both [modal] and [exe] says which with
  // `provider = "modal"` or `provider = "exe"` next to its sections. Credentials: ssh_key, a
  // private key file whose public half is registered with the exe.dev account; or aws_secret, a
  // secret in AWS Secrets Manager holding {"ssh_key"}. placement: "standalone" (a sandbox's VM is
  // billed while it is awake) or "pool" (in `pool`, or the account's own). llm: exe.dev's model
  // gateway, which an account has on every VM: false takes it off them all, true gives it to
  // each sandbox, "" leaves the account as it is.
  exe: { ssh_key: "", aws_secret: "", aws_region: "us-west-2", aws_profile: "", app: "sbx", placement: "standalone", pool: "", disk: "", llm: "" },
  // AWS Nitro Sandboxes as the sandbox provider: backend = "eks", "ecs", or "ec2".
  nitro: {
    backend: "", region: "", aws_profile: "", app: "sbx", isolation: "isolated",
    image_builder: "local", platform: "linux/amd64", ecr_repo: "", disk_gib: 30, connect_gateway_url: "",
    // EKS
    cluster: "", namespace: "sbx", runtime_class: "", storage_class: "gp3", snapshot_class: "csi-aws-vsc",
    sidecar_service_account: "", kubeconfig: "", kube_context: "",
    // ECS
    capacity_provider: "", subnets: [], security_groups: [], assign_public_ip: "DISABLED",
    execution_role_arn: "", task_role_arn: "", snapshot_bucket: "", efs_file_system_id: "", sidecar_task_role_arn: "", oidc_issuer: "", attestation_policy: "",
    // EC2
    host: "", transport: "", ssh_user: "ec2-user", ssh_key: "", ec2_runtime: "containerd",
    containerd_runtime: "io.containerd.nitro-sandbox.v2", kernel_path: "/opt/sbx/kernel/vmlinux",
    data_dir: "/var/lib/sbx-nitro", gateway_port: 8443,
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
    // "" is the provider's default (gVisor); "vm" is a full virtual machine with its own kernel.
    runtime: "",
    // Docker in every sandbox. Needs, and implies, runtime "vm".
    docker: false,
    // The main repo for `sbx up NAME` without --repo, and repos cloned next to it.
    repo: "",
    repos: [],
    // What people open from outside a sandbox, [{ name = "web", port = 3000 }]. With
    // serve = false the app publishes the port itself and sbxctl only knows its address.
    ports: [],
    // Dockerfile commands added to the sandbox image (slow installs, done once).
    image: [],
  },
  // How people reach a sandbox: one of these. Tailscale: the sandbox joins your tailnet
  // (oauth_file: default <config dir>/tailscale-oauth.json). ssh: plain ssh through the
  // provider's proxy, with nothing to install and nothing public (needs connect tokens).
  tailscale: { enabled: false, tailnet: "", tag: "", hostname_prefix: "", oauth_file: "" },
  ssh: { enabled: false, relay_port: 2222 },
  agents: { claude: true, codex: true },
  extra_tailnet: { name: "", tag: "", oauth_file: "", ssh: [] },
  // Your model proxy. On the tailnet (tailnet_forwards), the tailnet policy is what lets sandboxes
  // in; elsewhere (a public address), key_secret names the provider secret whose SBX_MODELS_KEY
  // is added to requests to the proxy at the egress (`sbx secret models`). codex_auth: "proxy"
  // (through it, like Claude) or "api-key" (straight to OpenAI, with the key in openai_secret
  // added at the egress).
  models: { anthropic_base_url: "", openai_base_url: "", tailnet_forwards: [], key_secret: "", codex_auth: "proxy", openai_secret: "sbx-openai" },
  editor: { nvim: true, nvim_version: "0.12.4", nvim_config: "~/.config/nvim" },
  // enabled = false: no T3 server in sandboxes. app = false: leave T3 Code on this machine alone
  // (no pairing), for yourself, while sandboxes keep their T3 server.
  t3: { enabled: true, app: true, auto_pair: true, auto_confirm: true },
  repo: {},
  // What differs in the sandboxes `sbx preview` makes: idle_minutes (0: the profile's), ports
  // in place of [sandbox] ports, and [preview.repo.<name>] panes in place of the repo's own.
  // wake_url: where `sbx doorman` runs, for links that wake a sleeping preview.
  preview: { idle_minutes: 0, repo: {}, wake_url: "" },
  welcome: { enabled: true, prompt: "hello world", threads: true, claude_model: "claude-opus-5-5", codex_model: "gpt-6.2-sol" },
  // per_person: each person acts on GitHub as themselves (their `gh auth token`), swapped in at
  // the edge (needs [aws]); otherwise everyone acts with the token in secret.
  github: { enabled: false, secret: "sbx-github", per_person: false },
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
    // false: leave Rex.app on this machine alone; sandboxes still run their Rex server.
    app: true,
  },
  egress: { header: [] },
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
  // When a sandbox sleeps. ignore: sources that don't count as use, by the names `sbx activity`
  // shows ("pane:dev", "tty:*"). load: awake while the 5-minute load average is at least this
  // (0: off). keep_awake: [{ name, command }], awake while the command exits 0.
  sleep: { enabled: true, idle_minutes: 0, ignore: [], load: 0, keep_awake: [], check_seconds: 60 },
}

const isTable = (v: unknown): v is Section => typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Settings that only change what happens on your own machine, never what a sandbox is: which
 * desktop apps hear of it, which AWS sign-in reads the profile's provider token, your model proxy
 * (only ever added to sandboxes you made), which browser of yours you lend and your commit author. In a shared repo profile these
 * are the only ones your own config can change; the rest is the repo's.
 */
export const MACHINE_ONLY: ReadonlyArray<string> = [
  "modal.aws_profile",
  "exe.aws_profile",
  "nitro.aws_profile", "nitro.kubeconfig", "nitro.kube_context", "nitro.ssh_key",
  "models.anthropic_base_url", "models.openai_base_url", "models.key_secret",
  "rex.app", "rex.cli", "rex.icon", "rex.app_relaunch",
  "t3.app", "t3.auto_pair", "t3.auto_confirm",
  "browse.lend", "browse.context",
  "git.name", "git.email",
]

/** One layer of a profile's settings, and who it is from (for `sbx profile settings`). */
interface Layer {
  readonly from: string
  readonly data: Section
}

/** The keys of a profile's own sections, as "section.key" ("key" for one at its top level). */
const keysOf = (data: Section): string[] =>
  Object.entries(data).flatMap(([section, value]) => (isTable(value) ? Object.keys(value).map((key) => `${section}.${key}`) : [section]))

/** Only what your own config may change in a shared repo profile; and what was left out. */
const machineOnly = (mine: Section): { kept: Section; ignored: string[] } => {
  const kept: Section = {}
  const ignored: string[] = []
  for (const [section, value] of Object.entries(mine)) {
    if (section === "extends") {
      kept.extends = value
      continue
    }
    if (!isTable(value)) {
      ignored.push(section)
      continue
    }
    for (const [key, setting] of Object.entries(value)) {
      if (MACHINE_ONLY.includes(`${section}.${key}`)) (kept[section] ??= {})[key] = setting
      else ignored.push(`${section}.${key}`)
    }
  }
  return { kept, ignored }
}

/** Each setting as the layers leave it, with the layer it comes from. */
const describe = (layers: ReadonlyArray<Layer>, changeable: (key: string) => boolean, more: Omit<ProfileSettings, "sections">): ProfileSettings => {
  const merged = layers.map((layer) => layer.data).reduce(merge, {}) as Section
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
  if (top.length) sections.push({ name: "", entries: top.map(([key, value]) => ({ key, value, from: fromOf(key), changeable: changeable(key) })) })
  for (const [name, value] of Object.entries(merged)) {
    if (!isTable(value)) continue
    sections.push({ name, entries: Object.entries(value).map(([key, v]) => ({ key, value: v, from: fromOf(name, key), changeable: changeable(`${name}.${key}`) })) })
  }
  return { sections, ...more }
}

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
  const m = c.modal!
  const x = c.exe!
  const n = c.nitro!
  const hasModal = Boolean(m.profile || m.aws_secret)
  const hasExe = Boolean(x.ssh_key || x.aws_secret)
  const hasNitro = Boolean(n.backend || n.cluster || n.host)
  const configured = [hasModal && "modal", hasExe && "exe", hasNitro && "nitro"].filter(Boolean) as string[]
  // With credentials for one of them, that is the provider; with multiple, the profile says which.
  const which: unknown = c.provider ?? (configured.length === 1 ? configured[0]! : "modal")
  if (which !== "modal" && which !== "exe" && which !== "nitro") refuse(`provider is "modal", "exe" or "nitro", not ${JSON.stringify(which)}`)
  if (c.provider === undefined && hasModal && hasExe && !hasNitro) {
    refuse(`has credentials for both Modal and exe.dev: say which runs its sandboxes, [profiles.${name}] provider = "modal" or provider = "exe"`)
  }
  if (c.provider === undefined && configured.length > 1) {
    refuse(`has config for multiple providers (${configured.join(", ")}): say which runs its sandboxes, [profiles.${name}] provider = "modal" | "exe" | "nitro"`)
  }
  if (which === "modal" && !hasModal) refuse(`needs Modal credentials: [profiles.${name}.modal] profile = "<a profile in ~/.modal.toml>", or aws_secret = "<a secret in AWS Secrets Manager>"`)
  if (which === "exe" && !hasExe) refuse(`needs exe.dev credentials: [profiles.${name}.exe] ssh_key = "<a private key registered with your exe.dev account>", or aws_secret = "<a secret in AWS Secrets Manager>"`)
  if (which === "nitro" && !hasNitro) refuse(`needs AWS Nitro Sandboxes settings: [profiles.${name}.nitro] backend = "eks" | "ecs" | "ec2"`)
  if (x.llm !== "" && typeof x.llm !== "boolean") refuse(`[exe] llm is true, false or "" (leave the account as it is), not ${JSON.stringify(x.llm)}`)
  const tailnet = c.tailscale!.enabled === true
  const sshOn = c.ssh!.enabled === true
  if (tailnet && sshOn) refuse("has two networks: turn one of [tailscale] and [ssh] off")
  if (!tailnet && !sshOn) refuse("needs a network: [tailscale] enabled = true, or [ssh] enabled = true")
  if (tailnet && !c.tailscale!.tailnet) refuse('needs a tailnet: [defaults.tailscale] tailnet = "<name>.ts.net"')
  const sandbox = c.sandbox!
  if (sandbox.docker && !["", "vm"].includes(sandbox.runtime)) refuse(`[sandbox] docker = true needs runtime = "vm", not "${sandbox.runtime}"`)
  const rest = c.sleep!
  if (!Array.isArray(rest.ignore) || !Array.isArray(rest.keep_awake)) refuse("[sleep] ignore and keep_awake are lists")
  const xt = c.extra_tailnet!
  const models = c.models!
  if (!["proxy", "api-key"].includes(models.codex_auth)) refuse(`[models] codex_auth is "proxy" or "api-key", not "${models.codex_auth}"`)
  const hasProxy = models.anthropic_base_url || models.openai_base_url || models.tailnet_forwards.length
  if (models.tailnet_forwards.length && !tailnet) refuse("[models] tailnet_forwards need [tailscale]")
  const browseOn = c.browse!.enabled === true
  if (browseOn && !sshOn) refuse("[browse] needs [ssh] enabled = true: a person's browser is lent to a sandbox over their ssh connection")
  const servers = c.mcp!.servers
  if (!isTable(servers)) refuse("[mcp] servers is a table of servers: [mcp.servers.NAME]")
  if (c.github!.per_person && !c.aws!.enabled) refuse("[github] per_person = true needs [aws]: each person's token is added by the edge sidecar")
  const panesOf = (repos: Section | undefined) => {
    const panes: Record<string, Array<{ label: string; command: string }>> = {}
    for (const [repo, settings] of Object.entries(repos ?? {})) if (settings?.panes) panes[repo] = settings.panes
    return panes
  }
  const repoPanes = panesOf(c.repo)
  const previewPanes = panesOf(c.preview!.repo)
  if (c.shared !== undefined && typeof c.shared !== "boolean") refuse(`shared is true or false, not ${JSON.stringify(c.shared)}`)

  return {
    provider:
      which === "nitro"
        ? checked("[nitro]", () =>
            nitro({
              backend: n.backend,
              ...(n.region ? { region: n.region } : {}),
              ...(n.aws_profile ? { awsProfile: n.aws_profile } : {}),
              app: n.app,
              isolation: n.isolation,
              imageBuilder: n.image_builder,
              platform: n.platform,
              ...(n.ecr_repo ? { ecrRepo: n.ecr_repo } : {}),
              diskGiB: n.disk_gib,
              ...(n.connect_gateway_url ? { connectGatewayUrl: n.connect_gateway_url } : {}),
              ...(n.backend === "eks"
                ? {
                    eks: {
                      cluster: n.cluster,
                      namespace: n.namespace,
                      ...(n.runtime_class ? { runtimeClass: n.runtime_class } : {}),
                      storageClass: n.storage_class,
                      snapshotClass: n.snapshot_class,
                      ...(n.sidecar_service_account ? { sidecarServiceAccount: n.sidecar_service_account } : {}),
                      ...(n.kubeconfig ? { kubeconfig: n.kubeconfig } : {}),
                      ...(n.kube_context ? { context: n.kube_context } : {}),
                    },
                  }
                : n.backend === "ecs"
                  ? {
                      ecs: {
                        cluster: n.cluster,
                        capacityProvider: n.capacity_provider,
                        subnets: n.subnets,
                        securityGroups: n.security_groups,
                        assignPublicIp: n.assign_public_ip,
                        executionRoleArn: n.execution_role_arn,
                        ...(n.task_role_arn ? { taskRoleArn: n.task_role_arn } : {}),
                        ...(n.snapshot_bucket ? { snapshotBucket: n.snapshot_bucket } : {}),
                        ...(n.efs_file_system_id ? { efsFileSystemId: n.efs_file_system_id } : {}),
                        ...(n.sidecar_task_role_arn ? { sidecarTaskRoleArn: n.sidecar_task_role_arn } : {}),
                        ...(n.oidc_issuer ? { oidcIssuer: n.oidc_issuer } : {}),
                        ...(n.attestation_policy ? { attestationPolicy: n.attestation_policy } : {}),
                      },
                    }
                  : n.backend === "ec2"
                    ? {
                        ec2: {
                          host: n.host,
                          ...(n.transport ? { transport: n.transport } : {}),
                          sshUser: n.ssh_user,
                          ...(n.ssh_key ? { sshKey: n.ssh_key } : {}),
                          runtime: n.ec2_runtime,
                          containerdRuntime: n.containerd_runtime,
                          kernelPath: n.kernel_path,
                          dataDir: n.data_dir,
                          gatewayPort: n.gateway_port,
                          ...(n.oidc_issuer ? { oidcIssuer: n.oidc_issuer } : {}),
                        },
                      }
                    : {}),
            }),
          )
        : which === "exe"
          ? checked("[exe]", () =>
              exe({
                ...(x.ssh_key ? { sshKey: x.ssh_key } : { awsSecret: { id: x.aws_secret, region: x.aws_region, ...(x.aws_profile ? { profile: x.aws_profile } : {}) } }),
                app: x.app,
                placement: x.placement,
                ...(x.pool ? { pool: x.pool } : {}),
                ...(x.disk ? { disk: x.disk } : {}),
                ...(typeof x.llm === "boolean" ? { llm: x.llm } : {}),
              }),
            )
          : modal({
              ...(m.profile ? { profile: m.profile } : { awsSecret: { id: m.aws_secret, region: m.aws_region, ...(m.aws_profile ? { profile: m.aws_profile } : {}) } }),
              ...(m.workspace ? { workspace: m.workspace } : {}),
              environment: m.environment,
              app: m.app,
            }),
    plugins: [
      tailnet &&
        tailscale({
          tailnet: c.tailscale!.tailnet,
          ...(c.tailscale!.tag ? { tag: c.tailscale!.tag } : {}),
          ...(c.tailscale!.hostname_prefix !== "" ? { hostnamePrefix: c.tailscale!.hostname_prefix } : {}),
          ...(c.tailscale!.oauth_file ? { oauthFile: c.tailscale!.oauth_file } : {}),
        }),
      sshOn && ssh({ relayPort: c.ssh!.relay_port }),
      tailnet && xt.name && tailscaleSsh({ name: xt.name, tag: xt.tag, oauthFile: xt.oauth_file, ssh: xt.ssh }),
      hasProxy &&
        modelProxy({
          ...(models.anthropic_base_url ? { anthropicBaseUrl: models.anthropic_base_url } : {}),
          ...(models.openai_base_url ? { openaiBaseUrl: models.openai_base_url } : {}),
          forwards: models.tailnet_forwards,
          ...(models.key_secret ? { keySecret: models.key_secret } : {}),
        }),
      c.github!.enabled && github({ secret: c.github!.secret, perPerson: c.github!.per_person === true }),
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
      Object.keys(servers).length > 0 && checked("[mcp]", () => mcp(servers)),
      browseOn &&
        checked("[browse]", () =>
          browse({ ...(c.browse!.version ? { version: String(c.browse!.version) } : {}), lend: c.browse!.lend, ...(c.browse!.context ? { context: c.browse!.context } : {}) }),
        ),
      // Agents in the order of the first-boot layout, top to bottom.
      c.agents!.codex && codex({ model: c.welcome!.codex_model, auth: models.codex_auth, secret: models.openai_secret }),
      c.agents!.claude && claude({ model: c.welcome!.claude_model }),
      c.editor!.nvim && nvim({ version: c.editor!.nvim_version, config: c.editor!.nvim_config }),
      // T3 before Rex: clients are introduced in this order, and T3's pairing is the one to see first.
      c.t3!.enabled !== false &&
        t3({ version: sandbox.t3_version, autoPair: c.t3!.auto_pair, autoConfirm: c.t3!.auto_confirm, welcomeThreads: c.welcome!.threads, app: c.t3!.app !== false }),
      (tailnet || sshOn) && c.rex!.enabled && rex({ cli: c.rex!.cli, port: c.rex!.port, icon: c.rex!.icon, channel: c.rex!.channel, appRelaunch: c.rex!.app_relaunch, app: c.rex!.app !== false }),
      rest.enabled && checked("[sleep]", () => sleep({ ignore: rest.ignore, load: rest.load, keepAwake: rest.keep_awake, checkSeconds: rest.check_seconds })),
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
    ...(sandbox.repo ? { repo: sandbox.repo } : {}),
    repos: sandbox.repos,
    repoPanes,
    ports: sandbox.ports,
    image: sandbox.image,
    preview: {
      ...(c.preview!.idle_minutes ? { idleMinutes: c.preview!.idle_minutes } : {}),
      ...(Object.keys(previewPanes).length ? { repoPanes: previewPanes } : {}),
      ...(c.preview!.ports ? { ports: c.preview!.ports } : {}),
      ...(c.preview!.wake_url ? { wakeUrl: c.preview!.wake_url } : {}),
    },
    ...(c.shared !== undefined ? { shared: c.shared as unknown as boolean } : {}),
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
 * A `config.toml` with one setting of a profile set to `literal` (a TOML value as written, e.g.
 * `false` or `"spandrel"`), or taken out when it is undefined, as text: everything else stays as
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
  const keyRe = new RegExp(`^\\s*["']?${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?\\s*=`)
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
      // An inline comment on the line stays with it.
      const comment = /(\s+#[^"'\n]*)$/.exec(lines[existing]!)?.[1] ?? ""
      if (line === undefined) lines.splice(existing, 1)
      else lines[existing] = `${line}${comment}`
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
    toml: file,
    profile: (name) => {
      if (!names.includes(name)) throw new SbxError({ message: `unknown profile "${name}" (configured: ${names.join(", ") || "none"}; see \`sbx profile ls\`)` })
      const sections = layered(file, name)
      if (sections.extends) throw new SbxError({ message: `profile ${name}: only a repo's config (.sbxctl/config.toml) can extend a profile; in ${path} give ${name} its own sections` })
      return resolveProfile(name, profileInput(name, sections), {}, { source: path })
    },
    describe: (name) =>
      describe(
        [
          { from: "default", data: DEFAULTS },
          { from: "your defaults", data: file.defaults ?? {} },
          { from: "yours", data: file.profiles?.[name] ?? {} },
        ],
        () => true,
        { source: path, shared: file.profiles?.[name]?.shared === true, ignored: [] },
      ),
  }
}

/**
 * A repo's `.sbxctl/config.toml`, on top of your own configuration (see the layering above).
 * `user` is null on a machine without one, where a repo's profile has to stand by itself.
 */
export const repoTomlRoot = (source: RepoSource, user: Root | null, bases: Readonly<Record<string, string>> = {}): Root => {
  const file = parse(readFileSync(source.file, "utf8")) as Section
  const names = Object.keys(file.profiles ?? {})
  for (const name of names) {
    if (!PROFILE_RE.test(name)) throw new SbxError({ message: `${source.file}: profile name "${name}" must be lowercase letters, digits, dashes (max 20)` })
  }
  return {
    path: source.file,
    // Only ever one of its own: naming one of yours would move your commands to other accounts.
    defaultProfile: names.includes(file.default_profile) ? file.default_profile : (names[0] ?? ""),
    names,
    repo: source,
    profile: (name) => {
      if (!names.includes(name)) throw new SbxError({ message: `unknown profile "${name}" (${source.file} has: ${names.join(", ") || "none"})` })
      const refuse = (message: string): never => {
        throw new SbxError({ message: `profile ${name} (${source.file}): ${message}` })
      }
      const own: Section = file.profiles[name]
      // Your own additions to the repo's profile, e.g. another base or a longer idle time. In a
      // shared profile only what touches your own machine: the sandboxes are everyone's, and
      // whoever wakes one makes it from their config.
      const shared = (own.shared ?? file.defaults?.shared) === true
      const yoursAll: Section = user?.toml?.profiles?.[name] ?? {}
      const { kept, ignored } = shared ? machineOnly(yoursAll) : { kept: yoursAll, ignored: [] as string[] }
      const mine: Section = kept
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
        layers.push(user!.toml!.defaults ?? {}, base!)
      }
      layers.push(file.defaults ?? {}, own, mine)
      const sections = layers.reduce(merge) as Record<string, Section>
      return resolveProfile(name, profileInput(name, sections), {}, { source: source.file, repo: source.root, ignored, ...(baseName ? { baseName } : {}) })
    },
    describe: (name) => {
      const own: Section = file.profiles?.[name] ?? {}
      const shared = (own.shared ?? file.defaults?.shared) === true
      const yoursAll: Section = user?.toml?.profiles?.[name] ?? {}
      const { kept, ignored } = shared ? machineOnly(yoursAll) : { kept: yoursAll, ignored: [] as string[] }
      const baseName: string | undefined = bases[name] ?? yoursAll.extends ?? own.extends
      const base: Section | undefined = baseName ? user?.toml?.profiles?.[baseName] : undefined
      return describe(
        [
          { from: "default", data: DEFAULTS },
          ...(base ? [{ from: "your defaults", data: (user?.toml?.defaults ?? {}) as Section }, { from: `your ${baseName}`, data: base }] : []),
          { from: "repo defaults", data: file.defaults ?? {} },
          { from: "repo", data: own },
          { from: "yours", data: kept },
        ],
        (key) => !shared || MACHINE_ONLY.includes(key),
        { source: source.file, repo: source.root, shared, ignored },
      )
    },
  }
}
