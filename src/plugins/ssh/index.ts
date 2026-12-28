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
 *   - a second entry, `Host sbx-<sandbox>.nowake`, the same but for a connection that never
 *     wakes the sandbox: for an app that connects again by itself, which would otherwise keep
 *     it awake. SBX_SSH_NO_WAKE=1 in the environment of ssh does the same for any connection.
 *   - while the sandbox is awake, a forwarder in the background (forward.sh, which asks
 *     `sbx ssh-forward` how to connect again when its ssh ended) that brings
 *     its T3 server and its published ports to this machine's loopback, each on a port of its
 *     own that stays the same, so T3 Code and a browser always find it at one address. A
 *     published port is forwarded to the same number when that is free, so an app that knows
 *     its own origin (http://localhost:3010) works unchanged.
 *   - when this machine lends the sandbox something (the registry's `lends`: a browser, say), a
 *     second background process (`sbx ssh-lend`) with a connection of its own. It serves what is
 *     lent on this machine's loopback and has sshd put a socket for it in the sandbox. Apart from
 *     the forwarder, so that neither can take the other down.
 */
import { spawn, spawnSync, type SpawnOptions } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { homedir, hostname } from "node:os"
import { join } from "node:path"
import { gitGlobal, run, sleep, sq } from "../../core/host.ts"
import { lendSocket, publishedPorts, type CommandContext, type Instance, type PluginCommand, type SandboxContext, type SandboxPlugin } from "../../core/plugin.ts"
import { findRepo } from "../../core/repo.ts"
import { selfCommand } from "../../core/self.ts"
import { served, servedPerson } from "../../core/served.ts"
import { account } from "../../core/shared.ts"
import {
  carry, configPath, forwarderPid, hostAlias, hostsPath, keyPath, lendLogPath, lendPidPath, lenderPid, logPath, pidPath, portsPath,
  cachedToken, noteAsleep, noteAwake, readJson, secondsLeft, sshDir, tokenPath, tryCachedProxy, writeJson, type CachedToken,
} from "./fast.ts"
import { forwardCommand, nextPath, OWN_CONNECTION, sharedDir, writeNext } from "./forward.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import forward from "./forward.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import ports from "./guest/ports.sh" with { type: "text" }
import relay from "./guest/relay.py" with { type: "text" }

export interface SshOptions {
  /** The port the relay listens on inside the sandbox, where connect tokens lead. */
  readonly relayPort?: number
  /**
   * Later ssh, rsync and git commands to a sandbox go over the first one's connection, which stays
   * for a minute after the last (scp uses one that is there, and never opens it). Off: see README.md, "Networks", for what then differs.
   */
  readonly reuseConnections?: boolean
}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface SshOverrides {
  /** Start the background forwarder for a sandbox. */
  readonly startForwarder?: (profile: string, sandbox: string, forwardArgs?: string[], proxy?: string) => void
  /** Wait until `url` answers. */
  readonly reachable?: (url: string, seconds: number) => Promise<boolean>
  /** Start the background process that carries this machine's lends to a sandbox. */
  readonly startLender?: (profile: string, sandbox: string) => void
}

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
}

const free = (port: number) =>
  new Promise<boolean>((resolve) => {
    const server = createServer()
    server.once("error", () => resolve(false))
    server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)))
  })

type Named = ReadonlyArray<{ readonly name: string; readonly port: number }>

/** The local ports a sandbox's forwards use on this machine: the same ones every time. */
const allocate = async (sandbox: string, clients: Named, wanted: Named, running: boolean): Promise<Allocation> => {
  const all = readJson<Record<string, Allocation>>(portsPath(), {})
  const mine = all[sandbox]
  const others = new Set(Object.entries(all).filter(([n]) => n !== sandbox).flatMap(([, a]) => [...Object.values(a.clients ?? {}), ...Object.values(a.ports ?? {})]))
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
  const made = { clients: madeClients, ports }
  if (JSON.stringify(made) !== JSON.stringify(mine)) writeJson(portsPath(), { ...all, [sandbox]: made })
  return made
}
const allocated = (sandbox: string): Allocation | undefined => readJson<Record<string, Allocation>>(portsPath(), {})[sandbox]

// ---------------------------------------------------------------- ssh config

/** What ssh-proxy needs from this shell when ssh runs it from elsewhere (Rex.app, an editor). */
const carriedEnv = () => {
  // Where a person's sign-in at the secret provider is named by their environment. Never a
  // credential: this is written into the ssh config.
  const names = ["PATH", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_SDK_LOAD_CONFIG", "OP_ACCOUNT"]
  const env: Record<string, string> = {}
  for (const name of names) if (process.env[name]) env[name] = process.env[name]!
  for (const [name, value] of Object.entries(process.env)) if (name.startsWith("SBX_") && name !== "SBX_SSH_NO_WAKE" && value) env[name] = value
  const repo = findRepo()
  // findRepo already followed SBX_REPO when it named a repo; a sandbox's URL there is replaced.
  if (repo) env.SBX_REPO = repo.root
  return env
}

/** How ssh runs sbx later: through the repo's launcher when that is how it was run (it stays put
 * while the sbxctl it fetched may move), else as this process was started. */
const sbxCommand = () => (process.env.SBXCTL_LAUNCHER ? [process.env.SBXCTL_LAUNCHER] : selfCommand())

/** `remember`: for a host that an app keeps trying by itself (see fast.ts on what is remembered). */
const proxyCommand = (profile: string, sandbox: string, wake: boolean, remember = false) =>
  [
    "env",
    ...Object.entries(carriedEnv()).map(([k, v]) => sq(`${k}=${v}`)),
    ...sbxCommand().map(sq),
    "-p", sq(profile), "ssh-proxy", sq(sandbox), ...(wake ? [] : ["--no-wake"]), ...(remember ? ["--remember-asleep"] : []),
  ].join(" ")

interface HostEntry {
  readonly user: string
  readonly proxy: string
  /** The socket of the connection its commands share (ssh's ControlPath), when they share one. */
  readonly shared?: string
}

/** What the sockets of one sandbox's shared connections start with. The profile is in it: two may each have an "api". */
const sharedPrefix = (profile: string, sandbox: string) => createHash("sha256").update(`${profile}\0${sandbox}`).digest("hex").slice(0, 8)

/**
 * ssh's ControlPath for a sandbox; undefined where there can be none. ssh fills in the account
 * (%r), so a connection made as one account never serves a command that asks for another.
 */
export const sharedPath = (profile: string, sandbox: string, dir = sharedDir(), platform: string = process.platform): string | undefined => {
  // Windows' OpenSSH can't share a connection.
  if (platform === "win32" || !/^[\w./@+-]+$/.test(dir)) return undefined
  const path = `${dir}/${sharedPrefix(profile, sandbox)}`
  // Longer than a socket's path may be (104 bytes on macOS), every ssh command would fail. ssh adds
  // the account (up to 32) and, while it makes the socket, 17 more; one byte ends the path.
  return Buffer.byteLength(path) + 32 + 17 + 1 <= 104 ? `${path}%r` : undefined
}

/** End the connections that commands to a sandbox share, whichever accounts they are for. */
const endShared = async (profile: string, sandbox: string) => {
  let sockets: string[]
  try {
    sockets = readdirSync(sharedDir()).filter((file) => file.startsWith(sharedPrefix(profile, sandbox)))
  } catch {
    return
  }
  await Promise.all(
    sockets.map(async (file) => {
      const path = join(sharedDir(), file)
      await run("ssh", ["-F", "/dev/null", "-o", `ControlPath=${path}`, "-O", "exit", hostAlias(sandbox)], { timeoutMs: 2000 })
      // One that did not answer: without its socket, no later command finds it.
      rmSync(path, { force: true })
    }),
  )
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
      // A shared connection that died (another network, a laptop that slept) holds up the next
      // command until ssh notices: after 40 seconds, not two minutes.
      ...(h.shared
        ? ["  ServerAliveInterval 10", "  ServerAliveCountMax 3", "  ControlMaster auto", `  ControlPath ${h.shared}`, "  ControlPersist 60"]
        : ["  ServerAliveInterval 30"]),
      "",
    ].join("\n"),
  )
  mkdirSync(sshDir(), { recursive: true, mode: 0o700 })
  if (Object.values(hosts).some((h) => h.shared)) {
    // Whoever can use a socket in it is let in to the sandbox as its owner.
    mkdirSync(sharedDir(), { recursive: true, mode: 0o700 })
    chmodSync(sharedDir(), 0o700)
  }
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

/**
 * A second name for a sandbox, whose connection never wakes it (the network's `noWakeHost`). A
 * dot can't be in a sandbox's name, so it is never another sandbox's.
 */
export const noWakeAlias = (sandbox: string) => `${hostAlias(sandbox)}.nowake`

/**
 * A sandbox's hosts in this machine's ssh config, as `entry(wake)` makes them: its name, which
 * wakes it, and its no-wake name, which never does. null: the sandbox is gone, and so are both.
 */
const setHost = (sandbox: string, entry: ((wake: boolean) => HostEntry) | null) => {
  const hosts = readJson<Record<string, HostEntry>>(hostsPath(), {})
  const [name, quiet] = [hostAlias(sandbox), noWakeAlias(sandbox)]
  if (!entry) {
    delete hosts[name]
    delete hosts[quiet]
  } else {
    hosts[name] = entry(true)
    hosts[quiet] = entry(false)
  }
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
  const fetchMs = Math.min(2000, Math.max(50, Math.round(seconds * 1000)))
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(fetchMs) })
      if (r.status < 500) return true
    } catch {
      // not yet
    }
    if (Date.now() >= deadline) break
    await sleep(25)
  }
  return false
}

const summaryOf = (allocation: Allocation) =>
  [...Object.entries(allocation.clients), ...Object.entries(allocation.ports)].map(([p, n]) => `${p} to 127.0.0.1:${n}`).join(", ")

/** Keep a sandbox's ports forwarded in the background: a shell (forward.sh) that runs ssh, and sbx only between two connections. */
export const startForwarder = (profile: string, sandbox: string, args?: string[], proxy?: string) => {
  mkdirSync(join(sshDir(), "forward"), { recursive: true, mode: 0o700 })
  const allocation = allocated(sandbox)
  if (args && proxy) writeNext(nextPath(sandbox), { summary: allocation ? summaryOf(allocation) : args.join(" "), command: forwardCommand(sandbox, proxy, args) })
  else rmSync(nextPath(sandbox), { force: true })
  // Put there by a rename: one that runs goes on with the file it was started from.
  const script = join(sshDir(), "forward.sh")
  writeFileSync(`${script}.tmp-${process.pid}`, forward, { mode: 0o600 })
  renameSync(`${script}.tmp-${process.pid}`, script)
  const log = openSync(logPath(sandbox), "a")
  const itself = [...selfCommand(), "-p", profile, "ssh-forward", sandbox]
  const options: SpawnOptions = { detached: true, stdio: ["ignore", log, log], env: { ...process.env, ...carriedEnv() } }
  const child = spawn("/bin/sh", [script, pidPath(sandbox), nextPath(sandbox), ...itself], options)
  // No shell there: sbx is the forwarder itself.
  child.once("error", () => spawn(itself[0]!, itself.slice(1), { ...options, stdio: "ignore" }).unref())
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

interface SshState {
  readonly bootedUsers: Set<string>
  readonly preTokens: Map<string, Promise<{ readonly url: string; readonly token: string } | null>>
  readonly createdPrep: Map<string, Promise<Allocation>>
  readonly earlyForward: Map<string, Promise<void>>
  readonly startedEarly: Set<string>
}

export const ssh = (options: SshOptions = {}, overrides: SshOverrides = {}): SandboxPlugin => {
  const relayPort = options.relayPort ?? 2222
  // With nothing to forward (no T3, no Rex, no published port) there is no forwarder: it would be
  // a process and an ssh connection per sandbox that carry nothing.
  const start = (profile: string, sandbox: string, args: string[], proxy: string) => {
    if (args.length) (overrides.startForwarder ?? startForwarder)(profile, sandbox, args, proxy)
  }
  const lend = overrides.startLender ?? startLender
  const reachable = overrides.reachable ?? waitForHttp
  // Scoped per Engine registry so concurrent in-process users/requests and separate runtimes stay isolated.
  const byReg = new WeakMap<object, SshState>()
  const regState = (reg: object): SshState => {
    let s = byReg.get(reg)
    if (!s) {
      s = {
        bootedUsers: new Set(),
        preTokens: new Map(),
        createdPrep: new Map(),
        earlyForward: new Map(),
        startedEarly: new Set(),
      }
      byReg.set(reg, s)
    }
    return s
  }

  // The no-wake name is for apps, which try again by themselves.
  const hostEntry = (profile: string, name: string) => (wake: boolean): HostEntry => {
    // Not for the no-wake name: an app keeps one connection of its own and should hear why it failed.
    const shared = options.reuseConnections && wake ? sharedPath(profile, name) : undefined
    return { user: account(), proxy: proxyCommand(profile, name, wake, !wake), ...(shared ? { shared } : {}) }
  }

  const prepareHost = (ctx: SandboxContext, name: string) => {
    ensureKey()
    setHost(name, hostEntry(ctx.profile.name, name))
    return allocate(name, ctx.registry.clientPorts, publishedPorts(ctx.settings, ctx.sandbox.kind), forwarderPid(name) > 0)
  }

  const mintToken = (instance: Instance) =>
    instance.connectToken(relayPort, JSON.stringify({ user: account(), from: hostname() })).catch(() => null)

  /**
   * Who is let in, and with which key: the person at this machine, with its key; or, for the
   * control plane's sbx (served.ts), the person it acts for, as their own machine described them.
   * One who sent no key has no account: they use the sandbox some other way than ssh.
   */
  const entrant = (ctx: { readonly settings: SandboxContext["settings"] }): { readonly key: string; readonly gitName: string; readonly gitEmail: string } => {
    if (!served()) return { key: ensureKey(), gitName: ctx.settings.git.name || gitGlobal("name"), gitEmail: ctx.settings.git.email || gitGlobal("email") }
    const person = servedPerson()
    return { key: person.key ?? "", gitName: person.gitName ?? "", gitEmail: person.gitEmail ?? "" }
  }

  /** This person's account in the sandbox, with their key: what lets them in. */
  const letIn = async (ctx: SandboxContext, instance: Instance) => {
    const { name } = ctx.sandbox
    const user = account()
    // Made while it booted (`init-person`).
    if (regState(ctx.registry).bootedUsers.delete(`${user}\0${name}`)) return
    const { key, gitName, gitEmail } = served() ? entrant(ctx) : { key: ensureKey(), gitName: gitGlobal("name"), gitEmail: gitGlobal("email") }
    if (!key) return
    const made = await instance.exec(`/run/sbx/ssh/person.sh ${sq(user)}`, { stdin: `${key}\n${gitName}\n${gitEmail}\n`, timeoutSeconds: 120 })
    if (made.code !== 0) throw new Error(`could not set up your account (${user}) in ${name}: ${(made.stderr || made.stdout).trim().slice(-300)}`)
    for (const line of made.stdout.split("\n")) if (line.startsWith("[sbx]")) ctx.say(line.slice(6))
  }

  const stopForwarders = (name: string) => {
    end(forwarderPid(name))
    rmSync(pidPath(name), { force: true })
    rmSync(nextPath(name), { force: true })
    end(lenderPid(name))
    rmSync(lendPidPath(name), { force: true })
    rmSync(tokenPath(name), { force: true })
  }

  /** This machine's host entry and forwarder for a sandbox its person was let in to. */
  const connect = async (ctx: SandboxContext, instance: Instance, opts?: { readonly pair?: boolean; readonly open?: boolean }) => {
    const { name } = ctx.sandbox
    const s = regState(ctx.registry)
    const pendingEarly = s.earlyForward.get(name)
    if (pendingEarly) {
      s.earlyForward.delete(name)
      await pendingEarly
    }
    ensureKey()
    // It is awake, whatever a connection that doesn't wake it found a moment ago.
    noteAwake(name)
    const pendingPrep = s.createdPrep.get(name)
    s.createdPrep.delete(name)
    const allocation = await (pendingPrep ?? prepareHost(ctx, name))
    const args = forwardArgs(ctx, allocation)
    const alreadyStarted = s.startedEarly.delete(name)
    const pendingToken = s.preTokens.get(name)
    s.preTokens.delete(name)
    const first = Object.entries(allocation.clients)[0]
    let runningPid = !alreadyStarted ? forwarderPid(name) : 0
    if (!alreadyStarted && runningPid && first) {
      if (!(await reachable(`http://127.0.0.1:${first[1]}/`, 0.25))) {
        end(runningPid)
        rmSync(pidPath(name), { force: true })
        rmSync(tokenPath(name), { force: true })
        const deadline = Date.now() + 500
        while (Date.now() < deadline && !(await free(first[1]))) {
          await sleep(15)
        }
        runningPid = 0
      }
    }
    if (!alreadyStarted && !runningPid) {
      const made = ctx.provider.ephemeralConnectTokens ? null : (pendingToken ? await pendingToken : await mintToken(instance))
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
    const waitClient = ctx.registry.clientPorts.find((c) => c.wait !== false && allocation.clients[c.name] !== undefined)
    const waitPort = waitClient ? allocation.clients[waitClient.name] : undefined
    if (waitClient && waitPort && (!opts || opts.open) && !(await reachable(`http://127.0.0.1:${waitPort}/`, 90))) {
      ctx.say(`warning: ${name}'s ${waitClient.name} isn't reachable at http://127.0.0.1:${waitPort} yet (see ${logPath(name)})`)
    }
    return allocation
  }

  const commands: PluginCommand[] = [
    {
      name: "ssh",
      summary: "a shell in a sandbox, waking it if it is asleep; a command after --. --no-wake: only if it is awake (exit 255 when asleep)",
      positionals: "NAME [-- COMMAND...]",
      options: { "no-wake": { type: "boolean", description: "never wake it: when it is asleep, say so and exit 255" } },
      run: async (ctx: CommandContext, { values, positionals }) => {
        const [name, ...command] = positionals
        if (!name) throw new Error("usage: sbx ssh NAME [--no-wake] [-- COMMAND...]")
        const noWake = values["no-wake"] === true || process.env.SBX_SSH_NO_WAKE === "1"
        const opened = await ctx.open(name, { wake: !noWake, admit: true })
        if (!opened) {
          if (!noWake) throw new Error(`${name} did not wake`)
          process.stderr.write(`sbx: ${name} is asleep (--no-wake): \`sbx up ${name}\` wakes it\n`)
          return 255
        }
        await connect(opened.ctx, opened.instance)
        const host = noWake ? noWakeAlias(name) : hostAlias(name)
        const r = spawnSync("ssh", ["-F", configPath(), ...(command.length ? [] : ["-t"]), host, ...command], { stdio: "inherit" })
        return r.status ?? 1
      },
    },
    {
      name: "ssh-proxy",
      summary: "carry one ssh connection to a sandbox (ssh's ProxyCommand)",
      internal: true,
      options: { "no-wake": { type: "boolean" }, "remember-asleep": { type: "boolean" } },
      run: async (ctx: CommandContext, { values, positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx ssh-proxy NAME [--no-wake]")
        const envNoWake = process.env.SBX_SSH_NO_WAKE === "1"
        const noWake = values["no-wake"] === true || envNoWake
        const rememberAsleep = values["remember-asleep"] === true || envNoWake
        const tokenFile = tokenPath(name)
        const cached = readJson<CachedToken | null>(tokenFile, null)
        if (cached && secondsLeft(cached.token) > 300) {
          const cachedResult = await carry(cached.url, cached.token, cached.header, 3000)
          if (cachedResult === "done") return 0
          if (cachedResult === "refused") rmSync(tokenFile, { force: true })
        }
        const opened = await ctx.open(name, { wake: !noWake })
        if (!opened) {
          if (rememberAsleep) noteAsleep(name)
          process.stderr.write(`sbx: ${name} is asleep\n`)
          return 255
        }
        noteAwake(name)
        const made = await opened.instance.connectToken(relayPort, JSON.stringify({ user: account(), from: hostname() }))
        writeJson(tokenFile, cachedToken(opened.instance.id, made))
        // A new instance can take a moment before its proxy route answers.
        for (let attempt = 0; attempt < 10; attempt++) {
          if (process.stdin.readableEnded || process.stdin.destroyed || process.stdout.destroyed || process.stdout.writableEnded) {
            return 255
          }
          if ((await carry(made.url, made.token, made.header, 4000)) === "done") return 0
          if (process.stdin.readableEnded || process.stdin.destroyed || process.stdout.destroyed || process.stdout.writableEnded) {
            return 255
          }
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
        // Asked by the forwarder (forward.sh) how to connect again; without it, this is the forwarder.
        const next = process.env.SBX_FORWARD_NEXT
        delete process.env.SBX_FORWARD_NEXT
        if (!next) {
          if (forwarderPid(name) && forwarderPid(name) !== process.pid) return 0
          writeJson(pidPath(name), { pid: process.pid })
        }
        const stamp = () => new Date().toISOString()
        // The rest of the pause after a connection that ended, most of which went into loading sbx.
        if (next) await sleep(Math.max(0, 2000 - performance.now()))
        try {
          for (;;) {
            const opened = await ctx.open(name, { wake: false }).catch((e: unknown) => (console.log(`${stamp()} ${(e as Error).message}`), "unknown" as const))
            if (opened === null) {
              console.log(`${stamp()} ${name} is asleep; forwarder done`)
              if (next) writeNext(next, "asleep")
              return 0
            }
            if (opened === "unknown") {
              await sleep(15_000)
              continue
            }
            const allocation = allocated(name) ?? (await allocate(name, opened.ctx.registry.clientPorts, publishedPorts(opened.ctx.settings, opened.ctx.sandbox.kind), false))
            const forwards = forwardArgs(opened.ctx, allocation)
            const summary = summaryOf(allocation)
            const [command, ...rest] = forwardCommand(name, proxyCommand(ctx.profile.name, name, false), forwards)
            if (next) {
              writeNext(next, { summary, command: [command!, ...rest] })
              return 0
            }
            console.log(`${stamp()} forwarding ${summary}`)
            const t0 = Date.now()
            const r = spawnSync(command!, rest, { stdio: ["ignore", "inherit", "inherit"] })
            console.log(`${stamp()} ssh ended (exit ${r.status})`)
            // One that fails at once (a port taken, say) waits longer before the next try.
            await sleep(Date.now() - t0 < 10_000 ? 10_000 : 2000)
          }
        } finally {
          if (!next && forwarderPid(name) === process.pid) rmSync(pidPath(name), { force: true })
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
          const user = account()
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
                  "-F", configPath(), "-N", ...OWN_CONNECTION, "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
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
        const local = (allocated(sandbox) ?? (await allocate(sandbox, ctx.registry.clientPorts, publishedPorts(ctx.settings, "dev"), false))).clients[name]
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
          return local ? `http://localhost:${local}` : `(not forwarded here yet: sbx up ${sandbox})`
        },
        ssh: {
          host: hostAlias,
          get user() {
            return account()
          },
          // Made when asked for, so that nobody gets a second host per sandbox they didn't want.
          noWakeHost: (sandbox) => {
            ensureKey()
            setHost(sandbox, hostEntry(ctx.profile.name, sandbox))
            return noWakeAlias(sandbox)
          },
        },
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
          "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo acl && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && (getent group sbx >/dev/null || groupadd sbx)",
        ],
      },
    ],
    guest: (ctx) => {
      const published = publishedPorts(ctx.settings, ctx.sandbox.kind)
      const files: Array<{ path: string; content: string; mode?: string }> = [
        { path: "/run/sbx/ssh/relay.py", content: relay },
        { path: "/run/sbx/ssh/person.sh", content: person, mode: "700" },
      ]
      if (!ctx.planning && !ctx.sandbox.unattended) {
        const { key, gitName, gitEmail } = entrant(ctx)
        if (key) {
          const user = account()
          files.push({ path: "/run/sbx/ssh/init-person", content: `${user}\n${key}\n${gitName}\n${gitEmail}\n`, mode: "600" })
          regState(ctx.registry).bootedUsers.add(`${user}\0${ctx.sandbox.name}`)
        }
      }
      return {
        env: {
          SBX_NETWORK: "ssh",
          SBX_SSH_RELAY_PORT: String(relayPort),
          // As name:port:serve:local; connections to the app's port count as use.
          SBX_PORTS: published.map((p) => `${p.name}:${p.port}:0:${p.local ?? p.port}`).join(" "),
          // What people's machines may lend this sandbox: each gets a directory for their sockets.
          SBX_LENDS: ctx.registry.lends.map((l) => l.name).join(" "),
          // Its maker's account: a sandbox given to them (`sbx team merge`, SBX_OWNER_WAS) has the
          // account they had here before renamed to this one as it boots.
          ...(ctx.sandbox.owner ? { SBX_SSH_OWNER: account(ctx.sandbox.owner) } : {}),
        },
        files,
        steps: [
          { kind: "boot", order: 21, name: "ssh", script: boot },
          ...(published.length ? [{ kind: "activity" as const, name: "ports", script: ports }] : []),
        ],
      }
    },
    bootEvent: async (ctx, instance, event) => {
      const { name } = ctx.sandbox
      const s = regState(ctx.registry)
      if (event === "created") {
        if (!ctx.provider.ephemeralConnectTokens && !forwarderPid(name) && !s.preTokens.has(name)) s.preTokens.set(name, mintToken(instance))
        if (!s.createdPrep.has(name)) s.createdPrep.set(name, prepareHost(ctx, name))
        // What is still open leads to the instance that was there before. Not awaited before the
        // lines above: "ssh:ready" can come in the same turn, and goes by what they note.
        await Promise.all([s.createdPrep.get(name), served() ? undefined : endShared(ctx.profile.name, name)])
        return
      }
      const user = account()
      const bootKey = `${user}\0${name}`
      const ownerMatch = Boolean(ctx.sandbox.owner) && account(ctx.sandbox.owner!) === user && !ctx.sandbox.unattended
      const canEarly = s.bootedUsers.has(bootKey) || ownerMatch || s.preTokens.has(name)
      if (event === "ssh:ready" && canEarly && !forwarderPid(name) && !s.earlyForward.has(name)) {
        const p = (async () => {
          const pendingToken = s.preTokens.get(name)
          s.preTokens.delete(name)
          const [allocation, tok] = await Promise.all([
            s.createdPrep.get(name) ?? prepareHost(ctx, name),
            ctx.provider.ephemeralConnectTokens ? Promise.resolve(null) : (pendingToken ?? mintToken(instance)),
          ])
          s.createdPrep.delete(name)
          if (tok) writeJson(tokenPath(name), cachedToken(instance.id, tok))
          if (!s.startedEarly.has(name) && !forwarderPid(name)) {
            s.startedEarly.add(name)
            try {
              start(ctx.profile.name, name, forwardArgs(ctx, allocation), proxyCommand(ctx.profile.name, name, false))
            } catch (e) {
              s.startedEarly.delete(name)
              throw e
            }
          }
        })()
        s.earlyForward.set(name, p)
        await p
      }
    },
    // What a control plane is told of the person at this machine, to let them in.
    bring: (ctx) => {
      const { key, gitName, gitEmail } = entrant(ctx)
      return { key, ...(gitName ? { gitName } : {}), ...(gitEmail ? { gitEmail } : {}) }
    },
    // Where the profile's credentials are: the person's account, with their key.
    admit: letIn,
    // On this machine, every time the sandbox is brought up from here: before T3 pairs (its
    // pairing link points at the forward).
    ready: async (ctx, instance, opts) => {
      await connect(ctx, instance, opts)
    },
    beforeSleep: async (ctx) => {
      if (served()) return
      const { name } = ctx.sandbox
      const s = regState(ctx.registry)
      s.earlyForward.delete(name)
      s.startedEarly.delete(name)
      s.preTokens.delete(name)
      stopForwarders(name)
      await endShared(ctx.profile.name, name)
    },
    info: async (ctx) => {
      const allocation = allocated(ctx.sandbox.name)
      return [
        `ssh ${hostAlias(ctx.sandbox.name)}`,
        ...(allocation?.clients.t3 ? [`T3: http://127.0.0.1:${allocation.clients.t3}`] : []),
        ...publishedPorts(ctx.settings, ctx.sandbox.kind).flatMap((p) => {
          const local = allocation?.ports[p.name]
          if (!local) return []
          const moved = local !== p.port ? ` (port ${p.port} is taken here; an app that expects ${p.port} won't work this way)` : ""
          return [`${p.name}: http://localhost:${local}${moved}`]
        }),
      ]
    },
    removed: async (ctx) => {
      const { name } = ctx.sandbox
      const s = regState(ctx.registry)
      s.bootedUsers.delete(`${account()}\0${name}`)
      s.preTokens.delete(name)
      s.createdPrep.delete(name)
      s.earlyForward.delete(name)
      s.startedEarly.delete(name)
      stopForwarders(name)
      await endShared(ctx.profile.name, name)
      rmSync(lendLogPath(name), { force: true })
      setHost(name, null)
      noteAwake(name)
      const all = readJson<Record<string, Allocation>>(portsPath(), {})
      delete all[name]
      writeJson(portsPath(), all)
    },
  }
}

/** For tests: where things are kept. */
export const paths = { keyPath, configPath, hostsPath, portsPath, tokenPath, pidPath, lendPidPath }
