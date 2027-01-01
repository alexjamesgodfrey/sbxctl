/**
 * The plugin matrix: the providers sbx runs on, the stacks of plugins people use together, and
 * what each provider must say to each stack. Not every combination, the common ones: a stack is a
 * profile someone would write. Every built-in plugin is in at least one stack (matrix.test.ts).
 *
 * A cell is one stack on one provider. It is planned (`sbx plan`, nothing started) or refused with
 * the exact words in `refused`. A stack's plugins are mostly the same on every provider; the
 * "mismatched" stack is a different wrong pair on each, since what it shows doesn't depend on one. `quiet` names a plugin that is in the stack but changes nothing on
 * that provider, and why: anything else that changes nothing is a failure.
 */
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import * as builtins from "../../src/plugins/index.ts"
import type { SandboxPlugin } from "../../src/core/plugin.ts"
import type { ProviderDefinition } from "../../src/core/provider.ts"
import { dockerLocal } from "../../src/providers/docker/index.ts"
import { exe } from "../../src/providers/exe/index.ts"
import { modal } from "../../src/providers/modal/index.ts"
import { nitro } from "../../src/providers/nitro/index.ts"

export type ProviderId = "docker" | "modal" | "nitro" | "exe"

export interface MatrixProvider {
  readonly id: ProviderId
  /** As people know it. */
  readonly name: string
  /** Its key in src/control/marks.ts. */
  readonly mark: string
  /** A definition that plans like the real one: no credentials are read, nothing is reached. */
  readonly make: (dir: string) => ProviderDefinition
}

export const PROVIDERS: ReadonlyArray<MatrixProvider> = [
  { id: "docker", name: "local Docker", mark: "docker", make: () => dockerLocal() },
  { id: "modal", name: "Modal", mark: "modal", make: () => modal({ profile: "matrix" }) },
  { id: "nitro", name: "AWS Nitro", mark: "nitro", make: () => nitro({ region: "us-west-2" }) },
  {
    id: "exe",
    name: "exe.dev",
    mark: "exe",
    make: (dir) => {
      const key = join(dir, "exe_key")
      writeFileSync(key, "not a key\n", { mode: 0o600 })
      return exe({ sshKey: key })
    },
  },
]

/** The built-in plugin factories, by their export name. */
export type Factory = Exclude<keyof typeof builtins, "lastRun">

/** Which factory made a plugin, so that a stack's plugins can be told apart and counted. */
const madeBy = new WeakMap<SandboxPlugin, Factory>()
export const factoryOf = (plugin: SandboxPlugin): Factory => madeBy.get(plugin)!

/** The factories every stack together calls. */
export const used = new Set<Factory>()

/** The built-in plugins, each call noted, so that a stack is written as a profile would be. */
const P = new Proxy(builtins, {
  get: (target, key) => {
    const value = target[key as keyof typeof builtins]
    if (typeof value !== "function" || key === "lastRun") return value
    return (...args: unknown[]) => {
      const plugin = (value as (...a: unknown[]) => SandboxPlugin)(...args)
      madeBy.set(plugin, key as Factory)
      used.add(key as Factory)
      return plugin
    }
  },
}) as typeof builtins

/**
 * What a plugin can't be planned without, when it is planned on its own to see what it writes
 * (the "no clashes" check). A stack that has the plugin has these too.
 */
export const NEEDS: Partial<Record<Factory, ReadonlyArray<Factory>>> = {
  browse: ["ssh"],
  coauthors: ["ssh"],
  codexApp: ["ssh"],
  t3Link: ["t3"],
  s3Connect: ["t3"],
  models: ["tailscale"],
}

/**
 * What the engine itself puts together from every plugin's part (core/engine.ts), so that two
 * plugins setting it is no clash.
 */
export const MERGED_ENV: ReadonlySet<string> = new Set(["SBX_AGENTS", "SBX_LENDS", "SBX_PORTS"])

export interface Stack {
  readonly id: string
  readonly name: string
  /** One line: who uses it. */
  readonly about: string
  readonly plugins: (dir: string, provider: ProviderId) => ReadonlyArray<SandboxPlugin>
  /** The providers that refuse it, and their exact words. */
  readonly refused?: Partial<Record<ProviderId, string>>
  /** Plugins that change nothing in a plan, on any provider, and why. */
  readonly quiet?: Partial<Record<Factory, string>>
}

const TAILNET = "example.ts.net"

/**
 * The OAuth clients the tailscale plugins mint keys with. The secret stays on the person's machine
 * (src/plugins/tailscale/api.ts): the lifecycle tier looks for it in the sandbox.
 */
export const TAILSCALE_OAUTH = { client_id: "matrix", client_secret: "MATRIXSECRETtailscaleoauthclient" }
export const COMPANY_OAUTH = { client_id: "matrix-acme", client_secret: "MATRIXSECRETcompanytailnetclient" }
const MODEL_HOST = "models.example.ts.net:8318"
/** Pinned: "auto" reads the T3 app on this machine, and a plan must not depend on the machine. */
const T3_VERSION = "0.0.20"
/** With [s3] the sandboxes run S3 Code, T3 Code's fork: a release of its own feed. */
const S3_T3_VERSION = "0.1.16-s3.8"

const agents = () => [P.claude(), P.codex(), P.lazyvim(), P.sleep()]
const t3AndRex = () => [
  P.claude(),
  P.codex(),
  P.t3({ version: T3_VERSION }),
  P.rex(),
  P.tailscale({ tailnet: TAILNET }),
  P.models({ anthropicBaseUrl: `https://${MODEL_HOST}`, openaiBaseUrl: `https://${MODEL_HOST}/v1`, forwards: [MODEL_HOST] }),
  P.sleep(),
]

const NO_CONTROL_PLANE =
  "aws: profile matrix: acme needs the sandbox's identity from a control plane, and this profile has none (its sandboxes are made from this machine): use it through `sbx serve`, or set [control] sandbox_url"

const needs = (provider: string, plugin: string, capability: string) =>
  `profile matrix: the ${plugin} plugin needs "${capability}", which the ${provider} provider doesn't have`

/** A plugin that needs what its profile's network doesn't offer (a network feature, core/network.ts). */
const network = (plugin: string, what: string, feature: string, has: "tailscale" | "ssh" | "none", offers: "tailscale" | "ssh") =>
  `profile matrix: the ${plugin} plugin needs ${what} ("${feature}"). ${has === "none" ? "This profile has no network" : `The ${has} network doesn't offer that`}; the ${offers} network does`

/** One wrong pair on each provider: the provider doesn't matter, the profile is wrong. */
const MISMATCHED: Record<ProviderId, () => ReadonlyArray<SandboxPlugin>> = {
  docker: () => [P.tailscale({ tailnet: TAILNET }), P.codexApp()],
  modal: () => [P.tailscale({ tailnet: TAILNET }), P.browse()],
  nitro: () => [P.ssh(), P.s3Connect({ relayUrl: "https://relay.example.com" })],
  exe: () => [P.ssh(), P.models({ anthropicBaseUrl: `https://${MODEL_HOST}`, forwards: [MODEL_HOST] })],
}

export const STACKS: ReadonlyArray<Stack> = [
  {
    id: "bare",
    name: "bare",
    about: "nothing but the base: the repo and its setup scripts",
    plugins: () => [],
  },
  {
    id: "agents",
    name: "agents",
    about: "Claude and Codex in a terminal, with an editor, asleep when unused",
    plugins: agents,
  },
  {
    id: "more-agents",
    name: "more agents",
    about: "the other harnesses: OpenCode and Antigravity",
    plugins: () => [P.opencode(), P.antigravity(), P.sleep()],
  },
  {
    id: "t3-rex",
    name: "t3 + rex",
    about: "the everyday profile: agents, T3 Code and Rex on the tailnet, models through the proxy",
    plugins: t3AndRex,
  },
  {
    id: "work",
    name: "work",
    about: "t3 + rex with GitHub, an AWS role and Docker inside: the README's work profile",
    plugins: () => [...t3AndRex(), P.github(), P.aws({ roleArn: "arn:aws:iam::123456789012:role/sbx-matrix", region: "us-west-2" }), P.docker()],
    refused: { docker: needs("docker", "github", "egress.headerInjection") },
  },
  {
    id: "keys-at-edge",
    name: "keys at the edge",
    about: "API keys added outside the sandbox: Claude and Codex keys, a service's token, an MCP server's",
    plugins: () => [
      P.claude({ auth: "api-key" }),
      P.codex({ auth: "api-key" }),
      P.egressHeader({ domain: "api.example.com", secret: "example-api", headers: { Authorization: "Bearer $TOKEN" } }),
      P.mcp({ docs: { url: "https://mcp.example.com/mcp", headers: { Authorization: "Bearer $TOKEN" }, secret: "mcp-docs" } }),
    ],
    refused: { docker: needs("docker", "claude", "egress.headerInjection") },
  },
  {
    id: "exchange",
    name: "exchange, no AWS",
    about: "a service's token by token exchange, with the edge and no AWS access ([edge.exchanges] without [aws])",
    plugins: () => [
      P.aws({ access: false }),
      P.edgeExchanges({ acme: { domains: ["api.acme.example"], token_endpoint: "https://auth.acme.example/token", audience: "https://auth.acme.example" } }),
    ],
    // The matrix plans its profiles on this machine, with no control plane to sign the sandbox's
    // identity: an exchange is refused then, and says so; Docker can't run the edge at all.
    refused: {
      docker: "aws: profile matrix: acme needs the edge, a sidecar the docker provider can't run (it has no sidecars or secrets)",
      modal: NO_CONTROL_PLANE,
      nitro: NO_CONTROL_PLANE,
      exe: NO_CONTROL_PLANE,
    },
  },
  {
    id: "locked-down",
    name: "locked down",
    about: "GitHub, and nothing else reachable but two registries",
    plugins: () => [P.github(), P.egressAllow({ allow: ["pypi.org", "registry.npmjs.org"] })],
    refused: {
      docker: needs("docker", "github", "egress.headerInjection"),
      exe: needs("exe", "egress-allow", "egress.allowlist"),
    },
  },
  {
    id: "cache-image",
    name: "cache + image",
    about: "a cache that outlives sandboxes, and images built ahead of them",
    plugins: () => [P.cache({ volume: "sbx-matrix-cache" }), P.image()],
    refused: {
      modal: needs("modal", "cache", "volumes.subPath"),
      nitro: needs("nitro", "cache", "volumes"),
      exe: needs("exe", "cache", "volumes"),
    },
  },
  {
    id: "remote",
    name: "remote access",
    about: "people's own machines: ssh, their names on commits, the Codex app, their browser lent",
    plugins: () => [P.ssh(), P.coauthors(), P.codexApp(), P.browse()],
    refused: { docker: needs("docker", "ssh", "connectTokens") },
    quiet: { codexApp: "a client: it sets up the Codex app on people's machines when a sandbox is ready, nothing inside the sandbox" },
  },
  {
    id: "team",
    name: "team",
    about: "what a team's control plane adds: sessions, telemetry, webhooks, the board, T3 links and S3 Code",
    plugins: () => [
      P.t3({ version: S3_T3_VERSION }),
      P.sessions({ stores: () => [] }),
      P.telemetry(),
      P.webhooks(),
      P.board(),
      P.t3Link(),
      P.s3Connect({ relayUrl: "https://relay.example.com" }),
    ],
    quiet: {
      t3Link: "a client: it links people's T3 Code to the sandbox's T3 server when the sandbox is ready, nothing inside the sandbox",
      webhooks: "at the control plane: it says which services' webhooks the profile takes, nothing inside the sandbox",
    },
  },
  {
    id: "mismatched",
    name: "mismatched",
    about: "a plugin that needs what the rest of its profile lacks, a different pair on each provider: all refused",
    plugins: (_dir, provider) => MISMATCHED[provider](),
    refused: {
      docker: network("codex-app", "people reaching the sandbox over ssh, each in an account of their own", "ssh", "tailscale", "ssh"),
      modal: network("browse", "a network that carries what people's machines lend", "lends", "tailscale", "ssh"),
      nitro: "s3: needs the T3 server in sandboxes: [t3] enabled = true",
      exe: network("models", "a private network that the sandbox joins", "forwards", "ssh", "tailscale"),
    },
  },
  {
    id: "company-net",
    name: "company network",
    about: "the company tailnet for ssh to its machines, the gateway, and a start command",
    plugins: (dir) => {
      const oauthFile = join(dir, "tailscale-oauth.json")
      writeFileSync(oauthFile, `${JSON.stringify(COMPANY_OAUTH)}\n`)
      return [
        P.tailscale({ tailnet: TAILNET }),
        P.tailscaleSsh({ name: "acme", tag: "tag:sbx-sandbox", oauthFile, ssh: [{ alias: "build", host: "build-server", user: "dev" }] }),
        P.gatewayForwarder(),
        P.start({ command: "./run.sh" }),
      ]
    },
  },
]

/** Every factory a stack must use: the built-in plugins, by export name. */
export const FACTORIES: ReadonlyArray<Factory> = Object.keys(builtins).filter((k) => k !== "lastRun" && typeof builtins[k as keyof typeof builtins] === "function") as Factory[]
