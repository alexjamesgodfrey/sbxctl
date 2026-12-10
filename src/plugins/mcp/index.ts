/**
 * MCP servers for the sandbox's agents, declared as data. Each is registered once and every agent
 * plugin (Claude Code, Codex) writes it into its own configuration, for the sandbox itself and
 * for each person's account.
 *
 * Two kinds:
 * - a command the agent starts and talks to on stdio (`command`, `args`, `env`);
 * - an HTTP server (`url`). Headers it needs are either plain (`headers`, written into the
 *   agents' configuration as they are) or come from a provider secret (`secret`): then they are
 *   set on requests to the server's host as they leave the sandbox, `$NAME` in a value being a
 *   key of the secret, and the sandbox never sees them. That rule covers every HTTPS request to
 *   that host, whoever in the sandbox makes it.
 *
 * Other plugins register servers of their own the same way (`registry.mcpServers`), so this
 * plugin is only for the ones a profile names itself.
 *
 * `own`: a person's own servers in a shared profile (theirs on a control plane, or in their own
 * config over a repo's). Like a model proxy of theirs they go only into sandboxes that person
 * made: waking a teammate's sandbox never hands it their servers, whose address may itself be a
 * token. One named like one of the team's is left out: the team's stays as it is.
 */
import { MCP_NAME_RE, secretOf, type EgressRule, type Finding, type McpServer, type SandboxPlugin } from "../../core/plugin.ts"
import { account, madeByMe } from "../../core/shared.ts"

export interface McpServerOptions {
  /** A stdio server: the command, on PATH or absolute, as it is run inside the sandbox. */
  readonly command?: string
  readonly args?: ReadonlyArray<string>
  /** Settings for the command. Not for credentials: everything here is readable in the sandbox. */
  readonly env?: Readonly<Record<string, string>>
  /** An HTTP server. */
  readonly url?: string
  readonly headers?: Readonly<Record<string, string>>
  /** The provider secret the headers' `$NAME`s are keys of: the headers are then added outside the sandbox. */
  readonly secret?: string
}

const strings = (value: unknown): value is Record<string, string> =>
  typeof value === "object" && value !== null && !Array.isArray(value) && Object.values(value).every((v) => typeof v === "string")

/** The servers to register and the rules for their secret headers, each server checked. */
const parsed = (servers: Readonly<Record<string, McpServerOptions>>, whose: string, taken: ReadonlyArray<EgressRule> = []) => {
  const registered: McpServer[] = []
  const rules: EgressRule[] = []
  for (const [name, server] of Object.entries(servers)) {
    const refuse = (message: string): never => {
      throw new Error(`mcp: ${whose}server ${name} ${message}`)
    }
    if (!MCP_NAME_RE.test(name)) throw new Error(`mcp: a server's name is lowercase letters, digits, dashes and underscores, not ${JSON.stringify(name)}`)
    if (typeof server !== "object" || server === null) refuse("is a table: command = \"…\" or url = \"…\"")
    const known = ["command", "args", "env", "url", "headers", "secret"]
    const unknown = Object.keys(server).filter((key) => !known.includes(key))
    if (unknown.length) refuse(`has ${unknown.join(", ")}; its settings are ${known.join(", ")}`)
    if (!!server.command === !!server.url) refuse("needs one of command (a program the agent starts) and url (an HTTP server)")
    if (server.command !== undefined) {
      if (typeof server.command !== "string") refuse("command is a string")
      if (server.args !== undefined && !(Array.isArray(server.args) && server.args.every((a) => typeof a === "string"))) refuse("args is a list of strings")
      if (server.env !== undefined && !strings(server.env)) refuse("env is a table of strings")
      if (server.headers !== undefined || server.secret !== undefined) refuse("has headers or a secret, which are for a server with a url")
      registered.push({ name, command: server.command, ...(server.args?.length ? { args: server.args } : {}), ...(server.env && Object.keys(server.env).length ? { env: server.env } : {}) })
      continue
    }
    if (server.args !== undefined || server.env !== undefined) refuse("has args or env, which are for a server with a command")
    let url: URL
    try {
      url = new URL(server.url!)
    } catch {
      return refuse(`url is not a URL: ${JSON.stringify(server.url)}`)
    }
    if (!["http:", "https:"].includes(url.protocol)) refuse(`url is http(s), not ${url.protocol}`)
    if (server.headers !== undefined && !strings(server.headers)) refuse("headers is a table of strings")
    const headers = server.headers ?? {}
    if (server.secret !== undefined) {
      if (typeof server.secret !== "string" || !server.secret) refuse("secret names a provider secret")
      if (url.protocol !== "https:") refuse("has a secret, which can only be added to https requests")
      if (!Object.keys(headers).length) refuse("has a secret and no headers to put it in, e.g. headers = { Authorization = \"Bearer $TOKEN\" }")
      if ([...taken, ...rules].some((rule) => rule.domain === url.hostname)) refuse(`is the second with secret headers for ${url.hostname}: such headers are set for a whole host`)
      rules.push({ domain: url.hostname, headers, secret: server.secret! })
      registered.push({ name, url: server.url! })
      continue
    }
    const placeholder = Object.entries(headers).find(([, value]) => /\$[A-Za-z_]/.test(value))
    if (placeholder) refuse(`header ${placeholder[0]} names a secret's key; say which secret: secret = "<a provider secret>"`)
    registered.push({ name, url: server.url!, ...(Object.keys(headers).length ? { headers } : {}) })
  }
  return { registered, rules }
}

export const mcp = (servers: Readonly<Record<string, McpServerOptions>>, own: Readonly<Record<string, McpServerOptions>> = {}): SandboxPlugin => {
  const team = parsed(servers, "")
  const clashing = Object.keys(own).filter((name) => name in servers)
  const mine = parsed(Object.fromEntries(Object.entries(own).filter(([name]) => !clashing.includes(name))), "your ", team.rules)
  const rules = [...team.rules, ...mine.rules]
  return {
    id: "mcp",
    kind: "tool",
    ...(rules.length ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    register: (ctx) => {
      ctx.registry.mcpServers.push(...team.registered, ...mine.registered.map((server): McpServer => ({ ...server, makersOnly: true })))
    },
    // Your servers' headers only in a sandbox you made, as the servers themselves (core/shared.ts, mcpServersFor).
    sandbox: (ctx) => {
      if (!mine.registered.length && !clashing.length) return team.rules.length ? { egress: team.rules } : {}
      const ours = madeByMe(ctx.sandbox.owner)
      if (!ours && mine.registered.length) ctx.say(`your MCP servers are not added to ${ctx.sandbox.name}: it is ${ctx.sandbox.owner}'s sandbox`)
      if (ours && clashing.length) ctx.say(`your MCP server${clashing.length > 1 ? "s" : ""} ${clashing.join(", ")} ${clashing.length > 1 ? "are" : "is"} left out: the team has one of that name; call yours something else`)
      const added = ours ? rules : team.rules
      return added.length ? { egress: added } : {}
    },
    doctor: async (ctx): Promise<Finding[]> => {
      const findings: Finding[] = []
      for (const rule of rules) {
        const label = `MCP server headers for ${rule.domain}`
        findings.push((await ctx.provider.hasSecret(secretOf(rule.secret!, account()))) ? { level: "ok", label } : { level: "fix", label, fix: `create the ${ctx.provider.description} secret ${secretOf(rule.secret!, account())}` })
      }
      return findings
    },
  }
}
