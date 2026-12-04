/**
 * Names for the published ports, through portless (https://github.com/vercel-labs/portless).
 *
 * Over a network that brings a sandbox's ports to each person's own machine (ssh), a port's
 * address is http://localhost:<some port>: the same for every sandbox, only one of which can have
 * the real number, and not known inside the sandbox. With this plugin each published port is
 * https://<port>.<sandbox>.localhost:<portless port> instead: one address per sandbox, the same on
 * everyone's machine and from inside the sandbox, with cookies of its own.
 *
 * - On a person's machine portless serves the names. It comes with sbxctl as a dependency, so
 *   nobody installs it. Each name leads to a forward of its own, asked of the network like T3's
 *   and Rex's (a client port), so it stays put whichever sandbox has the port's real number. The
 *   network says when a sandbox's ports are there (`portNames.serve`); the names are pointed then.
 * - Inside the sandbox portless runs too, on the same port, with a certificate authority the
 *   sandbox trusts, so a program that is told its own address can call itself at it.
 *
 * Nothing of this is in a profile without the plugin, and a sandbox takes its part away on the
 * first boot after the plugin is gone. A person can leave their own machine out (`proxy: false`).
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { connect as dial } from "node:net"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { sleep } from "../../core/host.ts"
import { publishedPorts, type CoreSettings, type Finding, type PublishedPort, type SandboxContext, type SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export interface PortlessOptions {
  /**
   * The port portless serves the names on, on every person's machine and inside the sandbox, so a
   * team picks one. 1355 when left out: portless's own port for running without sudo. With 443 the
   * addresses have no port, and portless asks for a password to start.
   */
  readonly port?: number
  /** false: leave this machine alone. sbx runs no portless here: no proxy, no certificate
   * authority. The sandboxes keep their names, and whether they lead anywhere here is yours. */
  readonly proxy?: boolean
}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface PortlessOverrides {
  /** Run portless and return its exit status; null when this machine has none. */
  readonly run?: (args: ReadonlyArray<string>) => number | null
  /** Where portless keeps its state on this machine. */
  readonly state?: string
  /** Does something answer on this loopback port? */
  readonly listening?: (port: number) => Promise<boolean>
}

/** The portless that goes into sandboxes: the one sbxctl depends on (package.json) and so runs on
 * people's machines, and that the names were tried with. */
export const PORTLESS_VERSION = "0.12.0"

/** A published port's name on everyone's machine and inside the sandbox. */
export const nameHost = (port: string, sandbox: string) => `${port.toLowerCase()}.${sandbox}.localhost`
export const nameUrl = (port: string, sandbox: string, portlessPort: number) => `https://${nameHost(port, sandbox)}${portlessPort === 443 ? "" : `:${portlessPort}`}`

/** The port inside the sandbox a published port's app listens on. */
const target = (port: PublishedPort) => port.local ?? port.port
/** The client port a name's forward is asked of the network under. */
export const forwardName = (port: PublishedPort) => `portless-${target(port)}`
/** Every port a sandbox of the profile may publish, whatever its kind. */
const everyPort = (settings: CoreSettings) => [...settings.ports, ...(settings.preview.ports ?? [])]

/** How portless is run on this machine: sbxctl's own, by the bun that runs sbx. Else one on PATH
 * (an sbx without its node_modules). Null when there is neither. */
export const portlessCommand = (): ReadonlyArray<string> | null => {
  try {
    return [process.execPath, join(dirname(Bun.resolveSync("portless", import.meta.dir)), "cli.js")]
  } catch {
    return Bun.which("portless") ? ["portless"] : null
  }
}

/** Run portless on this machine. Nothing of its output is kept: the proxy it starts would hold a
 * pipe open for as long as it runs. */
const runPortless = (args: ReadonlyArray<string>) => {
  const command = portlessCommand()
  if (!command) return null
  return spawnSync(command[0]!, [...command.slice(1), ...args], { stdio: "ignore", timeout: 60_000 }).status ?? 1
}

/** The same, as a line for a person to run. */
const portlessLine = (...args: string[]) => [...(portlessCommand() ?? ["portless"]), ...args].join(" ")

/** Does something answer on this loopback port? (Binding it would not tell: a listener on every
 * interface, as portless is, leaves 127.0.0.1 free to bind on macOS.) */
const answers = (port: number) =>
  new Promise<boolean>((resolve) => {
    const socket = dial({ host: "127.0.0.1", port })
    const done = (yes: boolean) => (socket.destroy(), resolve(yes))
    socket.setTimeout(500, () => done(false))
    socket.once("connect", () => done(true))
    socket.once("error", () => done(false))
  })

export const portless = (options: PortlessOptions = {}, overrides: PortlessOverrides = {}): SandboxPlugin => {
  const port = options.port ?? 1355
  if (!(Number.isInteger(port) && port > 0 && port < 65536)) throw new Error(`portless: port is a port number, not ${JSON.stringify(options.port)}`)
  const here = options.proxy !== false
  const run = overrides.run ?? runPortless
  const state = overrides.state ?? (process.env.PORTLESS_STATE_DIR || join(process.env.HOME || homedir(), ".portless"))
  const listening = overrides.listening ?? answers
  const trusted = () => existsSync(join(state, "ca.trusted"))
  const startLine = () => `${port < 1024 ? "sudo " : ""}${portlessLine("proxy", "start", "-p", String(port))}`

  const said = new Set<string>()
  const once = (ctx: SandboxContext, message: string) => {
    if (said.has(message)) return
    said.add(message)
    ctx.say(message)
  }

  /** Where the network forwards a published port of a sandbox for its name, on this machine. */
  const forwarded = async (ctx: SandboxContext, published: PublishedPort) => {
    const at = await ctx.registry.network?.clientUrl?.(ctx.sandbox.name, forwardName(published))
    return at ? Number(new URL(at).port) : undefined
  }

  /** On this machine: point each published port's name at its forward, and see that portless
   * serves them. */
  const serve = async (ctx: SandboxContext) => {
    if (!here) return
    const { name } = ctx.sandbox
    const published = publishedPorts(ctx.settings, ctx.sandbox.kind)
    for (const p of published) {
      const local = await forwarded(ctx, p)
      if (!local) continue
      const status = run(["alias", `${p.name}.${name}`, String(local)])
      if (status === null) return once(ctx, `${published.map((q) => nameUrl(q.name, name, port)).join(", ")} ${published.length > 1 ? "need" : "needs"} portless, which comes with sbxctl: \`bun install\` where sbxctl is, then \`sbx up ${name}\` again`)
      if (status !== 0) ctx.say(`warning: portless did not take the name ${nameHost(p.name, name)}`)
    }
    if (!published.length) return
    if (!(await listening(port))) {
      const before = trusted()
      // A port under 1024 has portless ask for a password: that is for the person to start.
      let serving = port >= 1024 && run(["proxy", "start", "-p", String(port)]) === 0
      for (let i = 0; serving && i < 60 && !(serving = await listening(port)); i++) await sleep(50)
      if (!serving) return once(ctx, `portless is not serving port ${port} on this machine: start it with \`${startLine()}\``)
      // Starting it made a certificate authority and had this machine trust it: a person is told.
      if (!before && trusted()) once(ctx, `portless serves the names on port ${port} from now on; so that browsers accept them, its certificate authority (${join(state, "ca.pem")}) is now one this machine trusts`)
    }
    if (!trusted()) once(ctx, `browsers here don't trust the names' certificates yet: \`${portlessLine("trust")}\` once`)
  }

  return {
    id: "portless",
    kind: "feature",
    register: (ctx) => {
      // A forward of its own for each name, which the port's own number changing hands leaves be.
      const asked = new Set(ctx.registry.clientPorts.map((c) => c.name))
      for (const p of everyPort(ctx.settings)) {
        if (asked.has(forwardName(p))) continue
        asked.add(forwardName(p))
        ctx.registry.clientPorts.push({ name: forwardName(p), port: target(p), late: true })
      }
      ctx.registry.portNames = { url: (sandbox, p) => nameUrl(p.name, sandbox, port), serve }
    },
    preflight: (ctx) => {
      if (ctx.registry.network && !ctx.registry.network.clientUrl) {
        throw new Error(`portless names ports that a network brings to each person's own machine: [ssh] enabled = true, not ${ctx.registry.network.kind}`)
      }
    },
    doctor: async (): Promise<Finding[]> => {
      if (!here) return [{ level: "info", label: `portless: this machine is left alone (proxy = false); the names on port ${port} are yours to serve` }]
      if (!portlessCommand()) return [{ level: "fix", label: "portless", fix: "bun install   (where sbxctl is: portless comes with it)" }]
      if (!(await listening(port))) {
        if (port < 1024) return [{ level: "fix", label: `portless on port ${port}`, fix: startLine() }]
        return [{ level: "info", label: `portless isn't serving port ${port} on this machine yet; \`sbx up\` starts it` }]
      }
      if (!trusted()) return [{ level: "fix", label: "browsers here trust portless's certificates", fix: portlessLine("trust") }]
      return [{ level: "ok", label: `portless serves the names on port ${port}` }]
    },
    // After the profile's own layer, so that adding portless rebuilds nothing else.
    image: () => [{ id: "portless", order: 96, commands: [`RUN npm install -g portless@${PORTLESS_VERSION}`] }],
    guest: (ctx) => {
      const published = publishedPorts(ctx.settings, ctx.sandbox.kind)
      return {
        env: {
          SBX_PORTLESS_PORT: String(port),
          SBX_PORTLESS_VERSION: PORTLESS_VERSION,
          // As name:port, the loopback port each name leads to inside the sandbox.
          SBX_PORTLESS_NAMES: published.map((p) => `${p.name.toLowerCase()}:${target(p)}`).join(" "),
          // Where each published port is, for everyone and from inside.
          ...Object.fromEntries(published.map((p) => [`SBX_URL_${p.name.toUpperCase().replaceAll("-", "_")}`, nameUrl(p.name, ctx.sandbox.name, port)])),
        },
        steps: [
          { kind: "boot", order: 22, name: "portless", script: boot },
          { kind: "off", name: "portless", script: off },
        ],
      }
    },
    info: async (ctx) => {
      if (here) return []
      const lines: string[] = []
      for (const p of publishedPorts(ctx.settings, ctx.sandbox.kind)) {
        const local = await forwarded(ctx, p)
        if (local) lines.push(`${p.name} without portless here (proxy = false): http://127.0.0.1:${local}`)
      }
      return lines
    },
    removed: (ctx) => {
      if (!here) return
      for (const p of publishedPorts(ctx.settings, ctx.sandbox.kind)) run(["alias", "--remove", `${p.name}.${ctx.sandbox.name}`])
    },
  }
}
