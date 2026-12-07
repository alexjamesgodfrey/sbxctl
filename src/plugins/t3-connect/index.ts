/**
 * T3 Connect for a sandbox's T3 server: the sandbox joins a person's T3 Connect account, and then
 * shows up in T3 Code on every device they are signed in on, a phone among them, with nothing
 * forwarded to it and nothing paired. It is another way to reach the T3 server the `t3` plugin
 * runs, next to the profile's network; it needs that plugin, and ssh for the sign-in.
 *
 * Two things, and no more:
 *
 *   - Which Connect service the sandbox's T3 talks to. T3's own by default; a fork that runs its
 *     own relay and sign-in names them here, and the sandbox's T3 server is told in its
 *     environment (T3CODE_RELAY_URL and the rest), as that fork's own builds are at build time.
 *   - `sbx t3-connect NAME`: the person signs the sandbox in, themselves, over ssh: T3 prints an
 *     address and a code to open on any of their devices. sbx starts nothing by itself and holds
 *     nothing: the authorization is T3's own, kept in the sandbox (/root/.t3), and it is there
 *     after a sleep. `--status` says whether the sandbox is linked.
 *
 * What that sign-in is: the sandbox may then be reached by that person's account, and it holds
 * what T3 keeps of the sign-in. As with Antigravity's, do it in a sandbox that is yours alone.
 */
import { spawnSync } from "node:child_process"
import type { PluginCommand, SandboxPlugin } from "../../core/plugin.ts"

export interface T3ConnectOptions {
  /** A fork's own Connect service. Left out: T3's. */
  readonly relayUrl?: string
  readonly hostedAppUrl?: string
  readonly clerkPublishableKey?: string
  readonly clerkCliOauthClientId?: string
  readonly clerkJwtTemplate?: string
}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface T3ConnectOverrides {
  /** Run ssh with a terminal, for the person to see T3's prompt. Returns its exit status. */
  readonly ssh?: (args: ReadonlyArray<string>) => number
}

/** T3 runs as root in a sandbox, with its data here. */
const BASE = "--base-dir /root/.t3"

const url = (value: string | undefined, what: string) => {
  if (value !== undefined && value !== "" && !/^https:\/\/[^\s/]+(\/[^\s]*)?$/.test(value)) throw new Error(`t3-connect: ${what} is an https address, not ${JSON.stringify(value)}`)
  return value?.replace(/\/+$/, "") || undefined
}
const token = (value: string | undefined, what: string) => {
  if (value !== undefined && value !== "" && !/^[A-Za-z0-9_.$-]{1,200}$/.test(value)) throw new Error(`t3-connect: ${what} is one word of letters, digits, dots, dashes and underscores, not ${JSON.stringify(value)}`)
  return value || undefined
}

export const t3Connect = (options: T3ConnectOptions = {}, overrides: T3ConnectOverrides = {}): SandboxPlugin => {
  // What a T3 server reads to know its Connect service; only what the profile says.
  const env: Record<string, string> = {}
  const set = (name: string, value: string | undefined) => void (value && (env[name] = value))
  set("T3CODE_RELAY_URL", url(options.relayUrl, "relay_url"))
  set("T3CODE_HOSTED_APP_URL", url(options.hostedAppUrl, "hosted_app_url"))
  set("T3CODE_CLERK_PUBLISHABLE_KEY", token(options.clerkPublishableKey, "clerk_publishable_key"))
  set("T3CODE_CLERK_CLI_OAUTH_CLIENT_ID", token(options.clerkCliOauthClientId, "clerk_cli_oauth_client_id"))
  set("T3CODE_CLERK_JWT_TEMPLATE", token(options.clerkJwtTemplate, "clerk_jwt_template"))
  const exports = Object.entries(env).map(([name, value]) => `${name}='${value}'`).join(" ")
  const ssh = overrides.ssh ?? ((args) => spawnSync("ssh", [...args], { stdio: "inherit" }).status ?? 1)

  const commands: PluginCommand[] = [
    {
      name: "t3-connect",
      summary: "sign a sandbox in to T3 Connect, so that it shows up in T3 Code on your devices: T3 prints an address and a code for you to open (for a person at a terminal). --status: only say whether it is linked",
      positionals: "NAME",
      options: { status: { type: "boolean", description: "say whether the sandbox is linked, and change nothing" }, json: { type: "boolean", description: "with --status: T3's own answer, as JSON" } },
      run: async (ctx, { values, positionals }) => {
        const [name, ...more] = positionals
        if (!name || more.length) throw new Error("usage: sbx t3-connect NAME [--status] [--json]")
        if (values.json && !values.status) throw new Error("--json goes with --status: the sign-in itself is for a person at a terminal")
        const run = `${exports ? `env ${exports} ` : ""}t3 connect`
        if (values.status) {
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep; \`sbx up ${name}\` first`)
          const asked = await opened.instance.exec(`${run} status --json ${BASE}`, { timeoutSeconds: 60 })
          if (asked.code !== 0) throw new Error(`T3 in ${name} could not say (${(asked.stderr || asked.stdout).trim().split("\n").pop()?.slice(0, 200) ?? `exit ${asked.code}`}); is its T3 one that has Connect?`)
          if (values.json) console.log(asked.stdout.trim())
          else ctx.say(`${name}: ${asked.stdout.trim().replace(/\s+/g, " ").slice(0, 400)}`)
          return 0
        }
        const network = ctx.registry.network?.ssh
        if (!network) throw new Error("the sign-in is done over ssh, which this profile's network does not have: [ssh] enabled = true")
        // The person's own account in it, let in first: T3 itself is root's there.
        const opened = await ctx.open(name, { wake: true, admit: true })
        if (!opened) throw new Error(`${name} did not wake`)
        ctx.say(`signing ${name} in to T3 Connect: T3 prints an address and a code. Open it on a device where you are signed in to T3`)
        const signedIn = ssh(["-t", network.host(name), `sudo -H ${run} --headless ${BASE} && sudo -H ${run} link ${BASE}`])
        if (signedIn !== 0) throw new Error(`the sign-in did not finish (exit ${signedIn}); run it again when you are ready`)
        ctx.say(`${name} is linked. Its T3 server takes that up when it next starts: \`sbx sleep ${name}\`, then \`sbx up ${name}\``)
        return 0
      },
    },
  ]

  return {
    id: "t3-connect",
    kind: "client",
    register: (ctx) => {
      // After the t3 plugin in a profile's list, as toml.ts puts it: without a T3 server there is nothing to connect.
      if (!ctx.registry.clientPorts.some((port) => port.name === "t3")) throw new Error("t3-connect: needs the T3 server in sandboxes: [t3] enabled = true")
    },
    commands,
    // The sandbox's T3 server is told which Connect service is its own.
    sandbox: () => (Object.keys(env).length ? { env } : {}),
    info: (ctx) => [`T3 Connect: \`sbx t3-connect ${ctx.sandbox.name}\` signs it in, once; --status says whether it is`],
  }
}
