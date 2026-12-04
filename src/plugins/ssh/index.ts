/**
 * SSH as the network: people reach a sandbox with plain `ssh`, and nothing of it is public.
 *
 * Inside, sshd listens on loopback only. A relay carries SSH over WebSocket connections, which
 * reach it only through the provider's HTTPS proxy, and only with a connect token: a short-lived
 * token minted by whoever holds the provider's credentials. Everyone gets an account of their own
 * (their name, git identity, key), and may use sudo: accounts say who did what, they don't keep
 * people apart.
 *
 * On each person's machine sbx keeps:
 *   - a key (<state dir>/ssh/id_ed25519) and a `Host sbx-<sandbox>` entry, included from
 *     ~/.ssh/config, whose ProxyCommand is `sbx ssh-proxy`: it mints the token, wakes the
 *     sandbox when it is asleep, and carries the connection. Rex, editors and `ssh` use it as is.
 *   - while the sandbox is awake, a forwarder in the background (`sbx ssh-forward`) that brings
 *     its T3 server and its published ports to this machine's loopback, each on a port of its
 *     own that stays the same, so T3 Code and a browser always find it at one address. A
 *     published port is forwarded to the same number when that is free, so an app that knows
 *     its own origin (http://localhost:3010) works unchanged. One sandbox at a time can have a
 *     number: `sbx up NAME` gives NAME its own, and the sandbox that had it moves to another.
 *   - with `names`, a name for each published port, https://<port>.<sandbox>.localhost, through
 *     portless (https://github.com/vercel-labs/portless) on this machine and inside the sandbox:
 *     one address per sandbox that is the same for everyone and from inside, whatever local port
 *     the forward landed on.
 *   - when this machine lends the sandbox something (the registry's `lends`: a browser, say), a
 *     second background process (`sbx ssh-lend`) with a connection of its own. It serves what is
 *     lent on this machine's loopback and has sshd put a socket for it in the sandbox. Apart from
 *     the forwarder, so that neither can take the other down.
 */
import { spawn, spawnSync } from "node:child_process"
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { connect as dial, createServer } from "node:net"
import { homedir, hostname } from "node:os"
import { dirname, join } from "node:path"
import { gitGlobal, sleep, sq } from "../../core/host.ts"
import { lendSocket, publishedPorts, type BringUp, type CommandContext, type Instance, type PluginCommand, type PublishedPort, type SandboxContext, type SandboxPlugin } from "../../core/plugin.ts"
import { findRepo } from "../../core/repo.ts"
import { selfCommand } from "../../core/self.ts"
import { account } from "../../core/shared.ts"
import {
  carry, configPath, controlPath, forwarderPid, hostAlias, hostsPath, keyPath, lendLogPath, lendPidPath, lenderPid, logPath, masterArgs, pidPath, portsPath,
  cachedToken, readJson, secondsLeft, sshDir, tokenPath, tryCachedProxy, writeJson, type CachedToken,
} from "./fast.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import namesStep from "./guest/names.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import ports from "./guest/ports.sh" with { type: "text" }
import relay from "./guest/relay.py" with { type: "text" }

export interface SshOptions {
  /** The port the relay listens on inside the sandbox, where connect tokens lead. */
  readonly relayPort?: number
  /**
   * A name for each published port: https://<port>.<sandbox>.localhost, with `:<port>` after it
   * unless that is 443. `port` is the one portless serves on, on everyone's machine and inside the
   * sandbox, so a team picks one (portless's own default is 443, which needs sudo to start).
   */
  readonly names?: { readonly port: number }
}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface SshOverrides {
  /** Start the background forwarder for a sandbox. */
  readonly startForwarder?: (profile: string, sandbox: string, forwardArgs?: string[], proxy?: string) => void
  /** Wait until `url` answers. */
  readonly reachable?: (url: string, seconds: number) => Promise<boolean>
  /** Start the background process that carries this machine's lends to a sandbox. */
  readonly startLender?: (profile: string, sandbox: string) => void
  /** On a sandbox's running forwarder: add one forward, or take it away. False when it could not. */
  readonly mux?: (sandbox: string, op: "forward" | "cancel", local: number, target: number) => Promise<boolean>
  /** Run portless and return its exit status; null when this machine has none. */
  readonly portless?: (args: ReadonlyArray<string>) => number | null
  /** Where portless keeps its state on this machine. */
  readonly portlessState?: string
  /** Does something answer on this loopback port? */
  readonly listening?: (port: number) => Promise<boolean>
}

/** The portless that goes into sandboxes: the one sbxctl depends on (package.json) and so runs on
 * people's machines, and that the names were tried with. */
export const PORTLESS_VERSION = "0.12.0"

/** A published port's name on everyone's machine and inside the sandbox. */
export const nameHost = (port: string, sandbox: string) => `${port.toLowerCase()}.${sandbox}.localhost`
export const nameUrl = (port: string, sandbox: string, namesPort: number) => `https://${nameHost(port, sandbox)}${namesPort === 443 ? "" : `:${namesPort}`}`

/** Where this machine's forwards of clients' ports start (T3's server, Rex's). */
const CLIENT_BASE = 37730

export { hostAlias, sshDir, tryCachedProxy }

/** This machine's key for sandboxes, made on first use. Returns the public half. */
export const ensureKey = (): string => {
  if (!existsSync(keyPath())) {
    mkdirSync(sshDir(), { recursive: true, mode: 0o700 })
    const made = spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", `sbx ${account()}@${hostname()}`, "-f", keyPath()], { encoding: "utf8" })
    if (made.status !== 0) throw new Error(`could not make an ssh key: ${made.stderr || made.error?.message}`)
  }
  return readFileSync(`${keyPath()}.pub`, "utf8").trim()
}

// ---------------------------------------------------------------- local ports

interface Allocation {
  /** The registry's client ports (t3, rex), by name: the local port each is forwarded to. */
  readonly clients: Readonly<Record<string, number>>
  /** The profile's published ports, by name. */
  readonly ports: Readonly<Record<string, number>>
  /** For each published port, the port inside the sandbox its forward leads to. */
  readonly targets?: Readonly<Record<string, number>>
  /** The sandbox's profile: what starts its forwarder again from a command run for another one. */
  readonly profile?: string
  /** With names: the port portless serves them on. */
  readonly names?: number
}

/** What allocating records about the sandbox besides its ports. */
interface Told {
  readonly profile: string
  readonly names?: number
}

const free = (port: number) =>
  new Promise<boolean>((resolve) => {
    const server = createServer()
    server.once("error", () => resolve(false))
    server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)))
  })

type Named = ReadonlyArray<{ readonly name: string; readonly port: number }>

/** Every local port the sandboxes on this machine have, `except` one's. */
const held = (all: Record<string, Allocation>, except?: string) =>
  new Set(Object.entries(all).filter(([n]) => n !== except).flatMap(([, a]) => [...Object.values(a.clients ?? {}), ...Object.values(a.ports ?? {})]))

/** A local port from 40000 up that no sandbox has and nothing listens on. */
const spare = async (all: Record<string, Allocation>) => {
  const theirs = held(all)
  for (let p = 40000; p < 42000; p++) if (!theirs.has(p) && (await free(p))) return p
  throw new Error("no free local port near 40000")
}

/** The local ports a sandbox's forwards use on this machine: the same ones every time. */
const allocate = async (sandbox: string, clients: Named, wanted: ReadonlyArray<PublishedPort>, running: boolean, told: Told): Promise<Allocation> => {
  const all = readJson<Record<string, Allocation>>(portsPath(), {})
  const mine = all[sandbox]
  const others = held(all, sandbox)
  // While its forwarder runs, the ports it holds are taken by itself: keep them.
  const usable = async (port: number, held: boolean) => !others.has(port) && (held || (await free(port)))
  const taken = new Set<number>()
  const pick = async (preferred: number, from: number, held: boolean) => {
    let port = preferred
    if (taken.has(port) || !(await usable(port, held))) {
      port = 0
      for (let p = from; p < from + 2000; p++) if (!taken.has(p) && (await usable(p, false))) {
        port = p
        break
      }
      if (!port) throw new Error(`no free local port near ${from}`)
    }
    taken.add(port)
    return port
  }
  const madeClients: Record<string, number> = {}
  for (const c of clients) {
    const had = mine?.clients?.[c.name]
    madeClients[c.name] = await pick(had ?? CLIENT_BASE, CLIENT_BASE, running && had !== undefined)
  }
  const ports: Record<string, number> = {}
  for (const p of wanted) {
    const had = mine?.ports?.[p.name]
    ports[p.name] = await pick(had ?? p.port, 40000, running && had !== undefined)
  }
  const made: Allocation = {
    clients: madeClients,
    ports,
    targets: Object.fromEntries(wanted.map((p) => [p.name, p.local ?? p.port])),
    profile: told.profile,
    ...(told.names ? { names: told.names } : {}),
  }
  if (JSON.stringify(made) !== JSON.stringify(mine)) writeJson(portsPath(), { ...all, [sandbox]: made })
  return made
}
const allocated = (sandbox: string): Allocation | undefined => readJson<Record<string, Allocation>>(portsPath(), {})[sandbox]

// ---------------------------------------------------------------- ssh config

/** What ssh-proxy needs from this shell when ssh runs it from elsewhere (Rex.app, an editor). */
const carriedEnv = () => {
  const names = ["PATH", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_SDK_LOAD_CONFIG"]
  const env: Record<string, string> = {}
  for (const name of names) if (process.env[name]) env[name] = process.env[name]!
  for (const [name, value] of Object.entries(process.env)) if (name.startsWith("SBX_") && value) env[name] = value
  const repo = findRepo()
  if (repo && !env.SBX_REPO) env.SBX_REPO = repo.root
  return env
}

/** How ssh runs sbx later: through the repo's launcher when that is how it was run (it stays put
 * while the sbxctl it fetched may move), else as this process was started. */
const sbxCommand = () => (process.env.SBXCTL_LAUNCHER ? [process.env.SBXCTL_LAUNCHER] : selfCommand())

const proxyCommand = (profile: string, sandbox: string, wake: boolean) =>
  [
    "env",
    ...Object.entries(carriedEnv()).map(([k, v]) => sq(`${k}=${v}`)),
    ...sbxCommand().map(sq),
    "-p", sq(profile), "ssh-proxy", sq(sandbox), ...(wake ? [] : ["--no-wake"]),
  ].join(" ")

interface HostEntry {
  readonly user: string
  readonly proxy: string
}

/** Rewrite this machine's ssh config for sandboxes from the list of hosts. */
const writeConfig = (hosts: Record<string, HostEntry>) => {
  const blocks = Object.entries(hosts).map(([alias, h]) =>
    [
      `Host ${alias}`,
      `  HostName ${alias}`,
      `  User ${h.user}`,
      `  IdentityFile ${keyPath()}`,
      "  IdentitiesOnly yes",
      `  ProxyCommand ${h.proxy}`,
      // The server is known by the provider's TLS certificate on the way in; its own host key is
      // made inside the sandbox and changes when a sandbox of that name is made again.
      "  StrictHostKeyChecking no",
      "  UserKnownHostsFile /dev/null",
      "  LogLevel ERROR",
      "  ServerAliveInterval 30",
      "",
    ].join("\n"),
  )
  mkdirSync(sshDir(), { recursive: true, mode: 0o700 })
  writeFileSync(configPath(), `# Written by sbx; changed on every \`sbx up\`.\n\n${blocks.join("\n")}`, { mode: 0o600 })
  // Included from your own config, so that every ssh client on this machine knows the hosts.
  const home = process.env.HOME || homedir()
  const yours = join(home, ".ssh", "config")
  const line = `Include ${configPath()}`
  const current = existsSync(yours) ? readFileSync(yours, "utf8") : ""
  if (!current.split("\n").some((l) => l.trim() === line)) {
    mkdirSync(join(home, ".ssh"), { recursive: true, mode: 0o700 })
    // At the top: an Include after a Host block would belong to that block.
    writeFileSync(yours, `# sbx: sandboxes you can ssh to (sbx-<name>)\n${line}\n\n${current}`, { mode: 0o600 })
  }
}

const setHost = (sandbox: string, entry: HostEntry | null) => {
  const hosts = readJson<Record<string, HostEntry>>(hostsPath(), {})
  if (entry) hosts[hostAlias(sandbox)] = entry
  else delete hosts[hostAlias(sandbox)]
  writeJson(hostsPath(), hosts)
  writeConfig(hosts)
}

/** The forwards a sandbox gets on this machine, as ssh -L arguments. */
const forwardArgs = (ctx: SandboxContext, allocation: Allocation) => [
  ...ctx.registry.clientPorts.flatMap((c) => (allocation.clients[c.name] ? ["-L", `127.0.0.1:${allocation.clients[c.name]}:127.0.0.1:${c.port}`] : [])),
  ...publishedPorts(ctx.settings, ctx.sandbox.kind).flatMap((p) => (allocation.ports[p.name] ? ["-L", `127.0.0.1:${allocation.ports[p.name]}:127.0.0.1:${p.local ?? p.port}`] : [])),
]

const waitForHttp = async (url: string, seconds: number) => {
  const deadline = Date.now() + seconds * 1000
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(2000) })
      if (r.status < 500) return true
    } catch {
      // not yet
    }
    await sleep(25)
  }
  return false
}

/** Does something answer on this loopback port? (Not `free`: a listener on every interface, as
 * portless is, leaves 127.0.0.1 free to bind on macOS.) */
const answers = (port: number) =>
  new Promise<boolean>((resolve) => {
    const socket = dial({ host: "127.0.0.1", port })
    const done = (yes: boolean) => (socket.destroy(), resolve(yes))
    socket.setTimeout(500, () => done(false))
    socket.once("connect", () => done(true))
    socket.once("error", () => done(false))
  })

/** Tell a sandbox's running forwarder to add one forward or take it away, over its ssh's control
 * socket: the connection and its other forwards stay as they are. */
const overControlSocket = async (sandbox: string, op: "forward" | "cancel", local: number, target: number) => {
  const socket = controlPath(sandbox)
  if (!socket || !existsSync(socket)) return false
  const r = spawnSync("ssh", ["-F", configPath(), "-S", socket, "-O", op, "-L", `127.0.0.1:${local}:127.0.0.1:${target}`, hostAlias(sandbox)], { stdio: "ignore", timeout: 10_000 })
  if (r.status !== 0) return false
  // ssh says 0 to a cancel it did not carry out; what counts is whether the port is listened on.
  for (let i = 0; i < 40; i++) {
    if ((await free(local)) === (op === "cancel")) return true
    await sleep(50)
  }
  return false
}

/** How portless is run on this machine: sbxctl's own, which comes with it as a dependency, so
 * nobody installs anything for names; run by the bun that runs sbx. Else one on PATH (an sbx
 * without its node_modules). Null when there is neither. */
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

const startForwarder = (profile: string, sandbox: string, args?: string[], proxy?: string) => {
  mkdirSync(join(sshDir(), "forward"), { recursive: true, mode: 0o700 })
  const log = openSync(logPath(sandbox), "a")
  const [executable, ...prefix] = selfCommand()
  const env: Record<string, string | undefined> = { ...process.env, ...carriedEnv() }
  if (args) {
    env.SBX_FORWARD_READY = "1"
    env.SBX_FORWARD_ARGS = JSON.stringify(args)
    if (proxy) env.SBX_FORWARD_PROXY = proxy
  }
  const child = spawn(executable!, [...prefix, "-p", profile, "ssh-forward", sandbox], { detached: true, stdio: ["ignore", log, log], env })
  child.unref()
  closeSync(log)
}

const startLender = (profile: string, sandbox: string) => {
  mkdirSync(join(sshDir(), "lend"), { recursive: true, mode: 0o700 })
  const log = openSync(lendLogPath(sandbox), "a")
  const [executable, ...prefix] = selfCommand()
  const child = spawn(executable!, [...prefix, "-p", profile, "ssh-lend", sandbox], { detached: true, stdio: ["ignore", log, log], env: { ...process.env, ...carriedEnv() } })
  child.unref()
  closeSync(log)
}

/** End a background process of ours, and the ssh it runs: they are one process group. */
const end = (pid: number) => {
  if (!pid) return
  try {
    process.kill(-pid, "SIGTERM")
  } catch {
    try {
      process.kill(pid, "SIGTERM")
    } catch {
      // already gone
    }
  }
}

/**
 * How long the lender waits before it connects again, after `quick` connections in a row that
 * ended at once (a socket that can't be made, a machine that is offline): longer each time, and
 * never more than a minute.
 */
export const lendWait = (quick: number) => (quick ? Math.min(10_000 * quick, 60_000) : 2000)

export const ssh = (options: SshOptions = {}, overrides: SshOverrides = {}): SandboxPlugin => {
  const relayPort = options.relayPort ?? 2222
  const names = options.names
  if (names && !(Number.isInteger(names.port) && names.port > 0 && names.port < 65536)) throw new Error(`ssh: names_port is a port number, not ${JSON.stringify(names.port)}`)
  const user = account()
  const start = overrides.startForwarder ?? startForwarder
  const lend = overrides.startLender ?? startLender
  const reachable = overrides.reachable ?? waitForHttp
  const mux = overrides.mux ?? overControlSocket
  const portless = overrides.portless ?? runPortless
  const portlessState = overrides.portlessState ?? (process.env.PORTLESS_STATE_DIR || join(process.env.HOME || homedir(), ".portless"))
  const listening = overrides.listening ?? answers
  const bootedUsers = new Set<string>()
  const preTokens = new Map<string, Promise<{ readonly url: string; readonly token: string } | null>>()
  const createdPrep = new Map<string, Promise<Allocation>>()
  const earlyForward = new Map<string, Promise<void>>()
  const startedEarly = new Set<string>()

  const told = (profile: string): Told => ({ profile, ...(names ? { names: names.port } : {}) })

  const prepareHost = (ctx: SandboxContext, name: string) => {
    ensureKey()
    setHost(name, { user, proxy: proxyCommand(ctx.profile.name, name, true) })
    return allocate(name, ctx.registry.clientPorts, publishedPorts(ctx.settings, ctx.sandbox.kind), forwarderPid(name) > 0, told(ctx.profile.name))
  }

  /** End a sandbox's forwarder so that the next one starts with the ports as they are recorded
   * now, and wait for the port it is to give up. */
  const stopForwarder = async (sandbox: string, gives: number) => {
    end(forwarderPid(sandbox))
    rmSync(pidPath(sandbox), { force: true })
    startedEarly.delete(sandbox)
    for (let i = 0; i < 60 && !(await free(gives)); i++) await sleep(50)
  }

  /**
   * `sbx up NAME` gives NAME its published ports' own numbers on this machine (localhost:3010 for
   * a port 3010): an app that knows its own address works there, and that address always leads to
   * the sandbox last asked for. The sandbox that had a number moves to the one NAME had, or to a
   * spare one. Both keep their connection and every other forward: the forwards are moved on the
   * running forwarders, and a forwarder that can't be told is started again instead.
   * True when NAME's ports changed.
   */
  const claim = async (ctx: SandboxContext) => {
    const { name } = ctx.sandbox
    let changed = false
    for (const p of publishedPorts(ctx.settings, ctx.sandbox.kind)) {
      const all = readJson<Record<string, Allocation>>(portsPath(), {})
      const mine = all[name]
      const had = mine?.ports[p.name]
      if (had === p.port) continue
      const target = p.local ?? p.port
      const holder = Object.entries(all).find(([n, a]) => n !== name && Object.values(a.ports ?? {}).includes(p.port))
      // Nobody's: a new sandbox gets it when its ports are allocated. One that was moved off it
      // earlier takes it back, unless a client's forward or another program has it now.
      if (!holder && (had === undefined || held(all).has(p.port) || !(await free(p.port)))) continue
      const mineLive = had !== undefined && forwarderPid(name) > 0
      let mineMoved = !mineLive
      const record: Record<string, Allocation> = { ...all }
      if (mine) record[name] = { ...mine, ports: { ...mine.ports, [p.name]: p.port } }
      if (!holder) {
        if (mineLive) mineMoved = await mux(name, "cancel", had!, target)
        writeJson(portsPath(), record)
      } else {
        const [other, theirs] = holder
        const theirPort = Object.entries(theirs.ports).find(([, n]) => n === p.port)![0]
        const theirTarget = theirs.targets?.[theirPort] ?? p.port
        const next = had ?? (await spare(all))
        const theirsLive = forwarderPid(other) > 0
        // Off the numbers first, each on its own connection; then onto the new ones.
        let theirsMoved = !theirsLive || (await mux(other, "cancel", p.port, theirTarget))
        if (mineLive) mineMoved = await mux(name, "cancel", had!, target)
        record[other] = { ...theirs, ports: { ...theirs.ports, [theirPort]: next } }
        writeJson(portsPath(), record)
        if (theirsLive && !theirsMoved) await stopForwarder(other, p.port)
        if (mineLive && mineMoved) mineMoved = await mux(name, "forward", p.port, target)
        if (mineLive && !mineMoved) await stopForwarder(name, had!)
        if (theirsLive && theirsMoved && !(await mux(other, "forward", next, theirTarget))) {
          theirsMoved = false
          await stopForwarder(other, next)
        }
        if (theirsLive && !theirsMoved) {
          if (theirs.profile) start(theirs.profile, other)
          else ctx.say(`${other}'s forwards were made by an older sbx and are stopped: \`sbx up ${other}\` brings them back`)
        }
        if (theirs.names) portless(["alias", `${theirPort}.${other}`, String(next)])
        ctx.say(`${p.name}: localhost:${p.port} is ${name} now; ${other} moved to localhost:${next}`)
        changed = true
        continue
      }
      if (mineLive && mineMoved) mineMoved = await mux(name, "forward", p.port, target)
      if (mineLive && !mineMoved) await stopForwarder(name, had!)
      changed = true
    }
    return changed
  }

  const toldAbout = new Set<string>()
  const once = (ctx: SandboxContext, message: string) => {
    if (toldAbout.has(message)) return
    toldAbout.add(message)
    ctx.say(message)
  }

  /** With names: point each published port's name at where its forward is on this machine, and
   * see that portless serves them. */
  const nameRoutes = async (ctx: SandboxContext, allocation: Allocation) => {
    if (!names) return
    const { name } = ctx.sandbox
    const published = publishedPorts(ctx.settings, ctx.sandbox.kind).filter((p) => allocation.ports[p.name])
    if (!published.length) return
    for (const p of published) {
      const status = portless(["alias", `${p.name}.${name}`, String(allocation.ports[p.name])])
      if (status === null) return once(ctx, `${published.map((q) => nameUrl(q.name, name, names.port)).join(", ")} ${published.length > 1 ? "need" : "needs"} portless, which comes with sbxctl: \`bun install\` where sbxctl is, then \`sbx up ${name}\` again`)
      if (status !== 0) ctx.say(`warning: portless did not take the name ${nameHost(p.name, name)}`)
    }
    const trusted = () => existsSync(join(portlessState, "ca.trusted"))
    if (!(await listening(names.port))) {
      const before = trusted()
      // A port under 1024 has portless ask for a password: that is for the person to start.
      let serving = names.port >= 1024 && portless(["proxy", "start", "-p", String(names.port)]) === 0
      for (let i = 0; serving && i < 60 && !(serving = await listening(names.port)); i++) await sleep(50)
      if (!serving) return once(ctx, `portless is not serving port ${names.port} on this machine: start it with \`${portlessLine("proxy", "start", "-p", String(names.port))}\``)
      // Starting it made a certificate authority and had this machine trust it: a person is told.
      if (!before && trusted()) once(ctx, `portless serves the names on port ${names.port} from now on; so that browsers accept them, its certificate authority (${join(portlessState, "ca.pem")}) is now one this machine trusts`)
    }
    if (!trusted()) once(ctx, `browsers here don't trust the names' certificates yet: \`${portlessLine("trust")}\` once`)
  }

  const mintToken = (instance: Instance) =>
    instance.connectToken(relayPort, JSON.stringify({ user, from: hostname() })).catch(() => null)

  /** This person's account in the sandbox, this machine's host entry and forwarder. `asked`: the
   * sandbox was brought up here, so its names are pointed at its forwards again whatever runs. */
  const connect = async (ctx: SandboxContext, instance: Instance, asked = false) => {
    const { name } = ctx.sandbox
    const pendingEarly = earlyForward.get(name)
    if (pendingEarly) {
      earlyForward.delete(name)
      await pendingEarly
    }
    const key = ensureKey()
    if (!bootedUsers.delete(name)) {
      const made = await instance.exec(`/run/sbx/ssh/person.sh ${sq(user)}`, { stdin: `${key}\n${gitGlobal("name")}\n${gitGlobal("email")}\n`, timeoutSeconds: 120 })
      if (made.code !== 0) throw new Error(`could not set up your account (${user}) in ${name}: ${(made.stderr || made.stdout).trim().slice(-300)}`)
      for (const line of made.stdout.split("\n")) if (line.startsWith("[sbx]")) ctx.say(line.slice(6))
    }
    const pendingPrep = createdPrep.get(name)
    createdPrep.delete(name)
    const allocation = await (pendingPrep ?? prepareHost(ctx, name))
    const args = forwardArgs(ctx, allocation)
    const alreadyStarted = startedEarly.delete(name)
    if (asked || (!alreadyStarted && !forwarderPid(name))) await nameRoutes(ctx, allocation)
    const pendingToken = preTokens.get(name)
    preTokens.delete(name)
    if (!alreadyStarted && !forwarderPid(name)) {
      const made = pendingToken ? await pendingToken : await mintToken(instance)
      if (made) writeJson(tokenPath(name), cachedToken(instance.id, made))
      start(ctx.profile.name, name, args, proxyCommand(ctx.profile.name, name, false))
    }
    // What this machine lends the sandbox, in a background process of its own.
    if (!lenderPid(name)) {
      for (const offer of ctx.registry.lends) {
        if (!(await Promise.resolve(offer.offered(ctx)).catch(() => false))) continue
        lend(ctx.profile.name, name)
        break
      }
    }
    const first = Object.entries(allocation.clients)[0]
    if (first && !(await reachable(`http://127.0.0.1:${first[1]}/`, 90))) {
      ctx.say(`warning: ${name}'s ${first[0]} isn't reachable at http://127.0.0.1:${first[1]} yet (see ${logPath(name)})`)
    }
    return allocation
  }

  const commands: PluginCommand[] = [
    {
      name: "ssh",
      summary: "a shell in a sandbox, waking it if it is asleep; a command after --",
      positionals: "NAME [-- COMMAND...]",
      run: async (ctx: CommandContext, { positionals }) => {
        const [name, ...command] = positionals
        if (!name) throw new Error("usage: sbx ssh NAME [-- COMMAND...]")
        const opened = await ctx.open(name, { wake: true })
        if (!opened) throw new Error(`${name} did not wake`)
        await connect(opened.ctx, opened.instance)
        const r = spawnSync("ssh", ["-F", configPath(), ...(command.length ? [] : ["-t"]), hostAlias(name), ...command], { stdio: "inherit" })
        return r.status ?? 1
      },
    },
    {
      name: "ssh-proxy",
      summary: "carry one ssh connection to a sandbox (ssh's ProxyCommand)",
      internal: true,
      options: { "no-wake": { type: "boolean" } },
      run: async (ctx: CommandContext, { values, positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx ssh-proxy NAME [--no-wake]")
        const cached = readJson<CachedToken | null>(tokenPath(name), null)
        if (cached && secondsLeft(cached.token) > 300 && (await carry(cached.url, cached.token, cached.header)) === "done") return 0
        const opened = await ctx.open(name, { wake: values["no-wake"] !== true })
        if (!opened) {
          process.stderr.write(`sbx: ${name} is asleep\n`)
          return 255
        }
        const made = await opened.instance.connectToken(relayPort, JSON.stringify({ user, from: hostname() }))
        writeJson(tokenPath(name), cachedToken(opened.instance.id, made))
        // A new instance can take a moment before its proxy route answers.
        for (let attempt = 0; attempt < 10; attempt++) {
          if ((await carry(made.url, made.token, made.header)) === "done") return 0
          await sleep(1000)
        }
        process.stderr.write(`sbx: could not reach ${name}'s ssh\n`)
        return 255
      },
    },
    {
      name: "ssh-forward",
      summary: "keep a sandbox's T3 server and published ports forwarded to this machine while it is awake",
      internal: true,
      run: async (ctx: CommandContext, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx ssh-forward NAME")
        if (forwarderPid(name) && forwarderPid(name) !== process.pid) return 0
        writeJson(pidPath(name), { pid: process.pid })
        const stamp = () => new Date().toISOString()
        let preReadyArgs: string[] | undefined
        if (process.env.SBX_FORWARD_READY === "1" && process.env.SBX_FORWARD_ARGS) {
          try {
            preReadyArgs = JSON.parse(process.env.SBX_FORWARD_ARGS) as string[]
          } catch {
            preReadyArgs = undefined
          }
        }
        delete process.env.SBX_FORWARD_READY
        delete process.env.SBX_FORWARD_ARGS
        try {
          for (;;) {
            let forwards: string[]
            let summary: string
            if (preReadyArgs) {
              forwards = preReadyArgs
              preReadyArgs = undefined
              const allocation = allocated(name)
              summary = allocation
                ? [...Object.entries(allocation.clients), ...Object.entries(allocation.ports)].map(([p, n]) => `${p} to 127.0.0.1:${n}`).join(", ")
                : forwards.join(" ")
            } else {
              const opened = await ctx.open(name, { wake: false }).catch((e: unknown) => (console.log(`${stamp()} ${(e as Error).message}`), "unknown" as const))
              if (opened === null) {
                console.log(`${stamp()} ${name} is asleep; forwarder done`)
                return 0
              }
              if (opened === "unknown") {
                await sleep(15_000)
                continue
              }
              const allocation = allocated(name) ?? (await allocate(name, opened.ctx.registry.clientPorts, publishedPorts(opened.ctx.settings, opened.ctx.sandbox.kind), false, told(ctx.profile.name)))
              forwards = forwardArgs(opened.ctx, allocation)
              summary = [...Object.entries(allocation.clients), ...Object.entries(allocation.ports)].map(([p, n]) => `${p} to 127.0.0.1:${n}`).join(", ")
            }
            console.log(`${stamp()} forwarding ${summary}`)
            const t0 = Date.now()
            const r = spawnSync(
              "ssh",
              [
                "-F", configPath(), "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                ...masterArgs(name), "-o", `ProxyCommand=${proxyCommand(ctx.profile.name, name, false)}`, ...forwards, hostAlias(name),
              ],
              { stdio: ["ignore", "inherit", "inherit"] },
            )
            console.log(`${stamp()} ssh ended (exit ${r.status})`)
            // One that fails at once (a port taken, say) waits longer before the next try.
            await sleep(Date.now() - t0 < 10_000 ? 10_000 : 2000)
          }
        } finally {
          if (forwarderPid(name) === process.pid) rmSync(pidPath(name), { force: true })
        }
      },
    },
    {
      name: "ssh-lend",
      summary: "keep what this machine lends a sandbox reachable in it while it is awake",
      internal: true,
      run: async (ctx: CommandContext, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx ssh-lend NAME")
        if (lenderPid(name) && lenderPid(name) !== process.pid) return 0
        writeJson(lendPidPath(name), { pid: process.pid })
        const log = (message: string) => console.log(`${new Date().toISOString()} ${message}`)
        const lent: Array<{ name: string; port: number; close: () => void | Promise<void> }> = []
        let child: ReturnType<typeof spawn> | undefined
        let stopping = false
        let wake = () => {}
        const stop = () => {
          stopping = true
          child?.kill("SIGTERM")
          wake()
        }
        /** Wait, but no longer than until this is told to stop. */
        const pause = (ms: number) =>
          new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, ms)
            wake = () => (clearTimeout(timer), resolve())
          })
        process.on("SIGTERM", stop)
        process.on("SIGINT", stop)
        try {
          const opened = await ctx.open(name, { wake: false })
          if (!opened) {
            log(`${name} is asleep; nothing to lend to`)
            return 0
          }
          for (const offer of opened.ctx.registry.lends) {
            try {
              if (!(await offer.offered(opened.ctx))) continue
              const handle = await offer.open(opened.ctx, opened.instance, (message) => log(`${offer.name}: ${message}`))
              if (handle) lent.push({ name: offer.name, ...handle })
            } catch (cause) {
              log(`${offer.name}: ${(cause as Error).message}`)
            }
          }
          if (!lent.length) {
            log(`nothing to lend ${name}`)
            return 0
          }
          const forwards = lent.flatMap((l) => ["-R", `${lendSocket(l.name, user)}:127.0.0.1:${l.port}`])
          let quick = 0
          while (!stopping) {
            log(`lending ${lent.map((l) => l.name).join(", ")} to ${name}`)
            const t0 = Date.now()
            // Not spawnSync: what is lent is served by this process while ssh runs.
            const code = await new Promise<number | null>((resolve) => {
              child = spawn(
                "ssh",
                [
                  "-F", configPath(), "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                  "-o", `ProxyCommand=${proxyCommand(ctx.profile.name, name, false)}`, ...forwards, hostAlias(name),
                ],
                { stdio: ["ignore", "inherit", "inherit"] },
              )
              child.once("exit", (c) => resolve(c))
              child.once("error", () => resolve(1))
            })
            child = undefined
            if (stopping) break
            log(`ssh ended (exit ${code})`)
            // Like the forwarder, this goes on for as long as the sandbox is awake: a machine that
            // was offline for a while lends again by itself once it is back.
            quick = Date.now() - t0 < 10_000 ? quick + 1 : 0
            await pause(lendWait(quick))
            if (stopping) break
            const still = await ctx.open(name, { wake: false }).catch(() => "unknown" as const)
            if (still === null) {
              log(`${name} is asleep; done`)
              break
            }
          }
          return 0
        } finally {
          for (const l of lent) await Promise.resolve(l.close()).catch(() => {})
          if (lenderPid(name) === process.pid) rmSync(lendPidPath(name), { force: true })
        }
      },
    },
  ]

  return {
    id: "ssh",
    kind: "network",
    requires: ["connectTokens"],
    register: (ctx) => {
      const clientUrl = async (sandbox: string, name: string) => {
        const local = (allocated(sandbox) ?? (await allocate(sandbox, ctx.registry.clientPorts, publishedPorts(ctx.settings, "dev"), false, told(ctx.profile.name)))).clients[name]
        return local ? `http://127.0.0.1:${local}` : undefined
      }
      // The sandbox's address is its T3 server's, as on other networks.
      const url = async (sandbox: string) => (await clientUrl(sandbox, "t3")) ?? `ssh://${hostAlias(sandbox)}`
      ctx.registry.network = {
        kind: "ssh",
        hostname: hostAlias,
        url,
        portUrl: async (sandbox, _instance, port) => {
          const local = allocated(sandbox)?.ports[port.name]
          if (!local) return `(not forwarded here yet: sbx up ${sandbox})`
          return names ? nameUrl(port.name, sandbox, names.port) : `http://localhost:${local}`
        },
        ssh: { host: hostAlias, user },
        clientUrl,
        relend: (sandbox) => {
          end(lenderPid(sandbox))
          rmSync(lendPidPath(sandbox), { force: true })
          lend(ctx.profile.name, sandbox)
        },
        lending: () => {
          try {
            return readdirSync(join(sshDir(), "lend"))
              .filter((file) => file.endsWith(".pid"))
              .map((file) => file.slice(0, -4))
              .filter((sandbox) => lenderPid(sandbox) > 0)
              .sort()
          } catch {
            return []
          }
        },
      }
    },
    commands,
    image: () => [
      {
        id: "ssh",
        order: 31,
        commands: [
          "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo acl && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd",
          "RUN python3 -m pip install --no-cache-dir -q 'websockets>=13'",
        ],
      },
      ...(names ? [{ id: "ssh-names", order: 32, commands: [`RUN npm install -g portless@${PORTLESS_VERSION}`] }] : []),
    ],
    guest: (ctx) => {
      const published = publishedPorts(ctx.settings, ctx.sandbox.kind)
      const files: Array<{ path: string; content: string; mode?: string }> = [
        { path: "/run/sbx/ssh/relay.py", content: relay },
        { path: "/run/sbx/ssh/person.sh", content: person, mode: "700" },
      ]
      if (!ctx.planning && ctx.sandbox.firstBoot) {
        const key = ensureKey()
        const gitName = ctx.settings.git.name || gitGlobal("name")
        const gitEmail = ctx.settings.git.email || gitGlobal("email")
        files.push({ path: "/run/sbx/ssh/init-person", content: `${user}\n${key}\n${gitName}\n${gitEmail}\n`, mode: "600" })
        bootedUsers.add(ctx.sandbox.name)
      }
      return {
        env: {
          SBX_NETWORK: "ssh",
          SBX_SSH_RELAY_PORT: String(relayPort),
          // As name:port:serve:local; connections to the app's port count as use.
          SBX_PORTS: published.map((p) => `${p.name}:${p.port}:0:${p.local ?? p.port}`).join(" "),
          // What people's machines may lend this sandbox: each gets a directory for their sockets.
          SBX_LENDS: ctx.registry.lends.map((l) => l.name).join(" "),
          // With names: where each published port is, for everyone and from inside (names.sh).
          ...(names && published.length
            ? {
                SBX_NAMES_PORT: String(names.port),
                SBX_NAMES_PORTLESS: PORTLESS_VERSION,
                ...Object.fromEntries(published.map((p) => [`SBX_URL_${p.name.toUpperCase().replaceAll("-", "_")}`, nameUrl(p.name, ctx.sandbox.name, names.port)])),
              }
            : {}),
        },
        files,
        steps: [
          { kind: "boot", order: 21, name: "ssh", script: boot },
          // Always there: with names off it takes away what a boot with them on left.
          { kind: "boot", order: 22, name: "ssh-names", script: namesStep },
          ...(published.length ? [{ kind: "activity" as const, name: "ports", script: ports }] : []),
        ],
      }
    },
    bootEvent: async (ctx, instance, event, options: BringUp) => {
      const { name } = ctx.sandbox
      if (event === "created") {
        if (!forwarderPid(name) && !preTokens.has(name)) preTokens.set(name, mintToken(instance))
        // Asked for here: its ports' own numbers are made free before any are allocated.
        if (!createdPrep.has(name)) createdPrep.set(name, (options?.claim ? claim(ctx) : Promise.resolve(false)).then(() => prepareHost(ctx, name)))
        await createdPrep.get(name)
        return
      }
      const ownerMatch = !ctx.sandbox.firstBoot && Boolean(ctx.sandbox.owner) && account(ctx.sandbox.owner) === user
      if (event === "ssh:ready" && (bootedUsers.has(name) || ownerMatch) && !forwarderPid(name) && !earlyForward.has(name)) {
        const p = (async () => {
          const pendingToken = preTokens.get(name)
          preTokens.delete(name)
          const [allocation, tok] = await Promise.all([
            createdPrep.get(name) ?? prepareHost(ctx, name),
            pendingToken ? pendingToken : mintToken(instance),
          ])
          createdPrep.delete(name)
          if (tok) writeJson(tokenPath(name), cachedToken(instance.id, tok))
          if (!startedEarly.has(name) && !forwarderPid(name)) {
            startedEarly.add(name)
            try {
              start(ctx.profile.name, name, forwardArgs(ctx, allocation), proxyCommand(ctx.profile.name, name, false))
            } catch (e) {
              startedEarly.delete(name)
              throw e
            }
          }
        })()
        earlyForward.set(name, p)
        await p
      }
    },
    // On this machine, every time the sandbox is brought up from here: before T3 pairs (its
    // pairing link points at the forward).
    ready: async (ctx, instance, options: BringUp) => {
      // Asked for here: it gets its ports' own numbers (a first boot already did at "created").
      if (options?.claim && (await claim(ctx))) createdPrep.delete(ctx.sandbox.name)
      await connect(ctx, instance, true)
    },
    info: async (ctx) => {
      const allocation = allocated(ctx.sandbox.name)
      return [
        `ssh ${hostAlias(ctx.sandbox.name)}`,
        ...(allocation?.clients.t3 ? [`T3: http://127.0.0.1:${allocation.clients.t3}`] : []),
        ...publishedPorts(ctx.settings, ctx.sandbox.kind).flatMap((p) => {
          const local = allocation?.ports[p.name]
          if (!local) return []
          if (names) return [`${p.name}: ${nameUrl(p.name, ctx.sandbox.name, names.port)}`]
          const moved = local !== p.port ? ` (port ${p.port} is taken here; an app that expects ${p.port} won't work this way)` : ""
          return [`${p.name}: http://localhost:${local}${moved}`]
        }),
      ]
    },
    removed: (ctx) => {
      const { name } = ctx.sandbox
      end(forwarderPid(name))
      end(lenderPid(name))
      rmSync(lendPidPath(name), { force: true })
      rmSync(lendLogPath(name), { force: true })
      setHost(name, null)
      rmSync(tokenPath(name), { force: true })
      const all = readJson<Record<string, Allocation>>(portsPath(), {})
      if (all[name]?.names) for (const port of Object.keys(all[name]!.ports)) portless(["alias", "--remove", `${port}.${name}`])
      delete all[name]
      writeJson(portsPath(), all)
    },
  }
}

/** For tests: where things are kept. */
export const paths = { keyPath, configPath, hostsPath, portsPath, tokenPath, pidPath, lendPidPath, controlPath }
