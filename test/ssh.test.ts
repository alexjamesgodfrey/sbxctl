/**
 * SSH as the network, GitHub as each person, and Rex over ssh. Nothing leaves the process: the
 * instance is a stand-in that records what it is asked, and the forwarder is never started.
 */
import { beforeEach, describe, expect, test } from "bun:test"
import { spawn } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { lendSocket, type GuestContribution, type Instance, type Lend, type NetworkInfo, type ProfileContext, type Registry, type SandboxContext } from "../src/core/plugin.ts"
import { account } from "../src/core/shared.ts"
import { github, personSecret } from "../src/plugins/github/index.ts"
import { rex } from "../src/plugins/rex/index.ts"
import { hostAlias, nameUrl, paths, portlessCommand, PORTLESS_VERSION, ssh, sshDir } from "../src/plugins/ssh/index.ts"

const HOME = mkdtempSync(join(tmpdir(), "sbxctl-ssh-home-"))
process.env.HOME = HOME

const registry = (): Registry => ({ agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }, { name: "rex", port: 7297 }], edge: { domains: [], hosts: [], secrets: [] } })

const context = (o: { name?: string; ports?: Array<{ name: string; port: number }>; owner?: string; secrets?: Map<string, Record<string, string>>; said?: string[]; reg?: Registry } = {}): SandboxContext => {
  const secrets = o.secrets ?? new Map()
  return {
    profile: { name: "team", base: "team", dir: join(HOME, "profile") },
    settings: {
      cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1,
      git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: o.ports ?? [], preview: {},
    },
    provider: {
      name: "fake", description: "Fake team", app: "sbx", capabilities: new Set(),
      hasSecret: async (n) => secrets.has(n), putSecret: async (n, v) => void secrets.set(n, { ...v }), readSecret: async (n) => secrets.get(n) ?? {},
      identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
    },
    registry: o.reg ?? registry(),
    say: (m) => void o.said?.push(m),
    sandbox: { name: o.name ?? "api", repo: null, branch: null, workdir: "/work/app", repos: ["app"], firstBoot: false, kind: "dev", owner: o.owner ?? "" },
    state: { get: () => ({}), set: () => {} },
    local: { get: () => ({}), set: () => {} },
    planning: false,
  }
}

interface Call {
  readonly command: string
  readonly stdin?: string
}
const instance = (calls: Call[] = [], sidecar: Call[] = []): Instance => ({
  id: "sb-1",
  exec: async (command, options) => (calls.push({ command, ...(options?.stdin !== undefined ? { stdin: options.stdin } : {}) }), { code: 0, stdout: "[sbx] made an account for alice\n", stderr: "" }),
  tunnelUrl: async () => "",
  connectToken: async () => ({ url: "https://x", token: "t" }),
  sidecarExec: async (name, command, options) => (sidecar.push({ command: `${name}: ${command}`, ...(options?.stdin !== undefined ? { stdin: options.stdin } : {}) }), { code: 0, stdout: "", stderr: "" }),
})

const busy = () =>
  new Promise<{ port: number; close: () => void }>((resolve) => {
    const server = createServer()
    server.listen(0, "127.0.0.1", () => resolve({ port: (server.address() as { port: number }).port, close: () => server.close() }))
  })

/** A port nothing on this machine listens on now. */
const freePort = async () => {
  const b = await busy()
  b.close()
  return b.port
}

beforeEach(() => {
  rmSync(sshDir(), { recursive: true, force: true })
  rmSync(join(HOME, ".ssh"), { recursive: true, force: true })
})

describe("account names", () => {
  test("a person's name in sandboxes is fit for a Linux account, and never root", () => {
    expect(account("alice")).toBe("alice")
    expect(account("Alice Smith")).toBe("alice-smith")
    expect(account("9lives")).toBe("lives")
    expect(account("root")).toBe("u-root")
    expect(account("")).toBe("u-person")
    expect(account("a".repeat(40))).toHaveLength(32)
  })
})

describe("the ssh plugin", () => {
  test("is a network that needs connect tokens, with sshd and the relay inside", async () => {
    const plugin = ssh({ relayPort: 2300 })
    expect(plugin).toMatchObject({ id: "ssh", kind: "network", requires: ["connectTokens"] })
    const guest = (await plugin.guest!(context())) as GuestContribution
    expect(guest.env).toEqual({ SBX_NETWORK: "ssh", SBX_SSH_RELAY_PORT: "2300", SBX_PORTS: "", SBX_LENDS: "" })
    expect(guest.files!.map((f) => f.path)).toEqual(["/run/sbx/ssh/relay.py", "/run/sbx/ssh/person.sh"])
    expect(guest.steps).toEqual([expect.objectContaining({ kind: "boot", order: 21, name: "ssh" }), expect.objectContaining({ kind: "boot", order: 22, name: "ssh-names" })])
    // A published port is watched for use: a browser on it keeps the sandbox awake.
    const withPorts = (await plugin.guest!(context({ ports: [{ name: "auth", port: 3010 }] }))) as GuestContribution
    expect(withPorts.env!.SBX_PORTS).toBe("auth:3010:0:3010")
    expect(withPorts.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["boot:ssh", "boot:ssh-names", "activity:ports"])
    expect(plugin.image!(context())[0]!.commands.join("\n")).toContain("openssh-server")
    const reg = registry()
    plugin.register!({ ...context(), registry: reg } as ProfileContext)
    expect(reg.network).toMatchObject({ kind: "ssh", ssh: { user: account() } })
    expect(reg.network!.hostname("api")).toBe("sbx-api")
  })

  test("connecting makes your account, an ssh host for it and its forwards, without asking twice", async () => {
    const started: string[] = []
    const plugin = ssh({}, { startForwarder: (profile, sandbox) => void started.push(`${profile}/${sandbox}`), reachable: async () => true })
    const calls: Call[] = []
    const auth = await freePort()
    const ctx = context({ ports: [{ name: "auth", port: auth }] })
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(calls), { pair: false, open: true })

    expect(calls).toHaveLength(1)
    expect(calls[0]!.command).toBe(`/run/sbx/ssh/person.sh '${account()}'`)
    const [key] = calls[0]!.stdin!.split("\n")
    expect(key).toMatch(/^ssh-ed25519 /)
    expect(existsSync(paths.keyPath())).toBe(true)
    expect(started).toEqual(["team/api"])

    const config = readFileSync(paths.configPath(), "utf8")
    expect(config).toContain(`Host ${hostAlias("api")}\n`)
    expect(config).toContain(`User ${account()}`)
    expect(config).toMatch(/ProxyCommand env .* -p 'team' ssh-proxy 'api'\n/)
    expect(readFileSync(join(HOME, ".ssh", "config"), "utf8")).toStartWith(`# sbx: sandboxes you can ssh to (sbx-<name>)\nInclude ${paths.configPath()}\n`)

    const ports = JSON.parse(readFileSync(paths.portsPath(), "utf8")).api
    expect(ports.ports.auth).toBe(auth)
    expect(ports.clients.t3).toBeGreaterThanOrEqual(37730)
    expect(ports.clients.rex).not.toBe(ports.clients.t3)
    expect(await ctx.registry.network!.url("api", instance())).toBe(`http://127.0.0.1:${ports.clients.t3}`)
    expect(await ctx.registry.network!.clientUrl!("api", "rex")).toBe(`http://127.0.0.1:${ports.clients.rex}`)
    expect(await ctx.registry.network!.portUrl!("api", instance(), { name: "auth", port: auth })).toBe(`http://localhost:${auth}`)
    expect(await plugin.info!(ctx, instance())).toEqual(["ssh sbx-api", `T3: http://127.0.0.1:${ports.clients.t3}`, `auth: http://localhost:${auth}`])

    // Your own ~/.ssh/config gets the Include once.
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    expect(readFileSync(join(HOME, ".ssh", "config"), "utf8").match(/Include /g)).toHaveLength(1)
  })

  test("firstBoot embeds init-person and skips person.sh exec in ready", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const ctx = context()
    const firstCtx = { ...ctx, sandbox: { ...ctx.sandbox, firstBoot: true } }
    plugin.register!(firstCtx)
    const guest = (await plugin.guest!(firstCtx)) as GuestContribution
    const initFile = guest.files!.find((f) => f.path === "/run/sbx/ssh/init-person")
    expect(initFile).toBeDefined()
    expect(initFile!.content.split("\n")[0]).toBe(account())

    const calls: Call[] = []
    await plugin.ready!(firstCtx, instance(calls), { pair: false, open: true })
    expect(calls).toHaveLength(0)
  })

  test("bootEvent('created') + bootEvent('ssh:ready') starts forwarder early without duplicating in ready()", async () => {
    const started: Array<{ profile: string; sandbox: string; args?: string[]; proxy?: string }> = []
    const plugin = ssh({}, { startForwarder: (profile, sandbox, args, proxy) => void started.push({ profile, sandbox, args, proxy }), reachable: async () => true })
    const ctx = context()
    const firstCtx = { ...ctx, sandbox: { ...ctx.sandbox, firstBoot: true } }
    plugin.register!(firstCtx)
    await plugin.guest!(firstCtx)

    let tokens = 0
    const calls: Call[] = []
    const inst: Instance = {
      ...instance(calls),
      connectToken: async () => (tokens++, { url: "https://x", token: "header.e30=.sig" }),
    }
    await plugin.bootEvent!(firstCtx, inst, "created", { pair: true, open: false })
    expect(tokens).toBe(1)
    await plugin.bootEvent!(firstCtx, inst, "ssh:ready", { pair: true, open: false })
    expect(started).toHaveLength(1)
    expect(started[0]!.proxy).toContain("ssh-proxy 'api' --no-wake")
    expect(existsSync(paths.tokenPath("api"))).toBe(true)

    await plugin.ready!(firstCtx, inst, { pair: true, open: false })
    expect(calls).toHaveLength(0)
    expect(tokens).toBe(1)
    expect(started).toHaveLength(1)
  })

  test("a port taken on this machine is forwarded from another one, and said so", async () => {
    const taken = await busy()
    try {
      const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
      const ctx = context({ ports: [{ name: "web", port: taken.port }] })
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), { pair: false, open: true })
      const local = JSON.parse(readFileSync(paths.portsPath(), "utf8")).api.ports.web
      expect(local).not.toBe(taken.port)
      expect(((await plugin.info!(ctx, instance())) as string[])[2]).toBe(`web: http://localhost:${local} (port ${taken.port} is taken here; an app that expects ${taken.port} won't work this way)`)
    } finally {
      taken.close()
    }
  })

  test("two sandboxes never share a local port", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const auth = await freePort()
    for (const name of ["one", "two"]) {
      const ctx = context({ name, ports: [{ name: "auth", port: auth }] })
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), { pair: false, open: true })
    }
    const all = JSON.parse(readFileSync(paths.portsPath(), "utf8"))
    expect(all.one.ports.auth).toBe(auth)
    expect(all.two.ports.auth).not.toBe(auth)
    expect(all.one.clients.t3).not.toBe(all.two.clients.t3)
  })

  test("removing a sandbox removes its host, its ports and its token", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const ctx = context()
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    mkdirSync(join(sshDir(), "tokens"), { recursive: true })
    writeFileSync(paths.tokenPath("api"), "{}")
    await plugin.removed!(ctx)
    expect(readFileSync(paths.configPath(), "utf8")).not.toContain("Host sbx-api")
    expect(JSON.parse(readFileSync(paths.portsPath(), "utf8")).api).toBeUndefined()
    expect(existsSync(paths.tokenPath("api"))).toBe(false)
  })

  test("its commands: ssh for people, the proxy and the forwarder for sbx itself", () => {
    const commands = ssh().commands!
    expect(commands.map((c) => [c.name, c.internal === true])).toEqual([["ssh", false], ["ssh-proxy", true], ["ssh-forward", true], ["ssh-lend", true]])
  })
})

describe("a published port's own number goes to the sandbox that was asked for", () => {
  const asked = { pair: false, open: true, claim: true }
  const woken = { pair: false, open: true, claim: false }
  const record = () => JSON.parse(readFileSync(paths.portsPath(), "utf8")) as Record<string, { ports: Record<string, number>; clients: Record<string, number>; targets: Record<string, number>; profile: string }>
  /** As if a sandbox's forwarder ran: a process of its own, which the test may end. */
  const running = (name: string) => {
    const child = spawn("sleep", ["30"], { detached: true, stdio: "ignore" })
    child.unref()
    mkdirSync(join(sshDir(), "forward"), { recursive: true })
    writeFileSync(paths.pidPath(name), JSON.stringify({ pid: child.pid }))
    return child.pid!
  }
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0)
      return true
    } catch {
      return false
    }
  }
  const stop = (...pids: number[]) => {
    for (const pid of pids) {
      try {
        process.kill(pid, "SIGKILL")
      } catch {
        // already ended
      }
    }
  }

  test("`sbx up` moves the forward on both running connections, and nothing else of them", async () => {
    const moves: string[] = []
    const started: string[] = []
    const said: string[] = []
    const plugin = ssh({}, { startForwarder: (profile, sandbox) => void started.push(`${profile}/${sandbox}`), reachable: async () => true, mux: async (sandbox, op, local, target) => (moves.push(`${sandbox} ${op} ${local}->${target}`), true) })
    const auth = await freePort()
    const one = context({ name: "one", ports: [{ name: "auth", port: auth }] })
    const two = context({ name: "two", ports: [{ name: "auth", port: auth }], said })
    plugin.register!(one)
    await plugin.ready!(one, instance(), asked)
    // A connection that wakes a sandbox on its way in takes nobody's number.
    await plugin.ready!(two, instance(), woken)
    const before = record()
    expect(before.one!.ports.auth).toBe(auth)
    const spare = before.two!.ports.auth!
    expect(spare).toBeGreaterThanOrEqual(40000)
    expect(before.one!.targets).toEqual({ auth })
    expect(before.one!.profile).toBe("team")
    expect(moves).toEqual([])

    const pids = [running("one"), running("two")]
    try {
      started.length = 0
      await plugin.ready!(two, instance(), asked)
      // Off the numbers first, then onto the new ones: each on its own connection.
      expect(moves).toEqual([`one cancel ${auth}->${auth}`, `two cancel ${spare}->${auth}`, `two forward ${auth}->${auth}`, `one forward ${spare}->${auth}`])
      const after = record()
      expect(after.two!.ports.auth).toBe(auth)
      expect(after.one!.ports.auth).toBe(spare)
      expect(after.one!.clients).toEqual(before.one!.clients)
      expect(after.two!.clients).toEqual(before.two!.clients)
      expect(said).toContain(`auth: localhost:${auth} is two now; one moved to localhost:${spare}`)
      // Both forwarders are the ones that ran before.
      expect(started).toEqual([])
      expect(pids.every(alive)).toBe(true)
      // Asked for again: there is nothing to move.
      moves.length = 0
      await plugin.ready!(two, instance(), asked)
      expect(moves).toEqual([])
    } finally {
      stop(...pids)
    }
  })

  test("the sandbox that had the number is asleep: only the record changes, and a new sandbox starts on it", async () => {
    const moves: string[] = []
    const starts: string[][] = []
    const plugin = ssh({}, { startForwarder: (_p, _s, args) => void starts.push(args ?? []), reachable: async () => true, mux: async (sandbox, op) => (moves.push(`${sandbox} ${op}`), true) })
    const auth = await freePort()
    const old = context({ name: "old", ports: [{ name: "auth", port: auth }] })
    plugin.register!(old)
    await plugin.ready!(old, instance(), asked)
    starts.length = 0
    // A new sandbox: its ports are allocated when it is created, before it is ready.
    const fresh = context({ name: "fresh", ports: [{ name: "auth", port: auth }] })
    await plugin.bootEvent!(fresh, instance(), "created", asked)
    await plugin.ready!(fresh, instance(), asked)
    expect(moves).toEqual([])
    expect(record().fresh!.ports.auth).toBe(auth)
    expect(record().old!.ports.auth).toBeGreaterThanOrEqual(40000)
    expect(starts).toHaveLength(1)
    expect(starts[0]).toContain(`127.0.0.1:${auth}:127.0.0.1:${auth}`)
  })

  test("a forwarder that can't be told is started again with the ports as they are now", async () => {
    const started: string[] = []
    const plugin = ssh({}, { startForwarder: (profile, sandbox) => void started.push(`${profile}/${sandbox}`), reachable: async () => true, mux: async () => false })
    const auth = await freePort()
    const one = context({ name: "one", ports: [{ name: "auth", port: auth }] })
    const two = context({ name: "two", ports: [{ name: "auth", port: auth }] })
    plugin.register!(one)
    await plugin.ready!(one, instance(), asked)
    await plugin.ready!(two, instance(), woken)
    const pids = [running("one"), running("two")]
    try {
      started.length = 0
      await plugin.ready!(two, instance(), asked)
      expect(record().two!.ports.auth).toBe(auth)
      expect(started.sort()).toEqual(["team/one", "team/two"])
      for (let i = 0; i < 40 && pids.some(alive); i++) await new Promise((r) => setTimeout(r, 50))
      expect(pids.some(alive)).toBe(false)
    } finally {
      stop(...pids)
    }
  })

  test("a number another program has stays that program's", async () => {
    const taken = await busy()
    try {
      const moves: string[] = []
      const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true, mux: async (sandbox, op) => (moves.push(`${sandbox} ${op}`), true) })
      const ctx = context({ ports: [{ name: "web", port: taken.port }] })
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), asked)
      await plugin.ready!(ctx, instance(), asked)
      expect(record().api!.ports.web).not.toBe(taken.port)
      expect(moves).toEqual([])
    } finally {
      taken.close()
    }
  })
})

describe("names for the published ports, through portless", () => {
  const asked = { pair: false, open: true, claim: true }
  const named = (o: { installed?: boolean; serving?: boolean; trusts?: boolean } = {}) => {
    const ran: string[] = []
    let serving = o.serving ?? false
    const state = mkdtempSync(join(tmpdir(), "sbxctl-portless-"))
    const plugin = ssh(
      { names: { port: 1355 } },
      {
        startForwarder: () => {},
        reachable: async () => true,
        mux: async () => true,
        portless: (args) => {
          if (o.installed === false) return null
          ran.push(args.join(" "))
          if (args[0] === "proxy") {
            serving = true
            // As portless does when it starts: a certificate authority, trusted where it can be.
            if (o.trusts !== false) writeFileSync(join(state, "ca.trusted"), "")
          }
          return 0
        },
        portlessState: state,
        listening: async () => serving,
      },
    )
    return { plugin, ran, state }
  }

  test("the address is the same for everyone and from inside: the sandbox is told it, and runs portless too", async () => {
    expect(nameUrl("auth", "pr-12", 1355)).toBe("https://auth.pr-12.localhost:1355")
    expect(nameUrl("Web-App", "pr-12", 443)).toBe("https://web-app.pr-12.localhost")
    const { plugin } = named()
    const guest = (await plugin.guest!(context({ name: "pr-12", ports: [{ name: "auth", port: 3010 }, { name: "web-app", port: 3000 }] }))) as GuestContribution
    expect(guest.env).toMatchObject({
      SBX_NAMES_PORT: "1355",
      SBX_NAMES_PORTLESS: PORTLESS_VERSION,
      SBX_URL_AUTH: "https://auth.pr-12.localhost:1355",
      SBX_URL_WEB_APP: "https://web-app.pr-12.localhost:1355",
    })
    expect(guest.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["boot:ssh", "boot:ssh-names", "activity:ports"])
    expect(plugin.image!(context()).map((s) => s.commands.join("\n")).join("\n")).toContain(`npm install -g portless@${PORTLESS_VERSION}`)
    // Without names nothing is told and nothing is installed; the step stays, to clean up.
    const plain = ssh({})
    expect(Object.keys(((await plain.guest!(context({ ports: [{ name: "auth", port: 3010 }] }))) as GuestContribution).env!).filter((k) => k.startsWith("SBX_URL") || k.startsWith("SBX_NAMES"))).toEqual([])
    expect(plain.image!(context()).map((s) => s.commands.join("\n")).join("\n")).not.toContain("portless")
    expect(() => ssh({ names: { port: 0 } })).toThrow("names_port is a port number")
  })

  test("bringing a sandbox up points its names at its forwards and starts portless when it isn't serving", async () => {
    const { plugin, ran } = named()
    const auth = await freePort()
    const ctx = context({ ports: [{ name: "auth", port: auth }] })
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), asked)
    expect(ran).toEqual([`alias auth.api ${auth}`, "proxy start -p 1355"])
    expect(await ctx.registry.network!.portUrl!("api", instance(), { name: "auth", port: auth })).toBe("https://auth.api.localhost:1355")
    expect(((await plugin.info!(ctx, instance())) as string[])[2]).toBe("auth: https://auth.api.localhost:1355")
    // Serving already: only the name is pointed again.
    ran.length = 0
    await plugin.ready!(ctx, instance(), asked)
    expect(ran).toEqual([`alias auth.api ${auth}`])
    ran.length = 0
    await plugin.removed!(ctx)
    expect(ran).toEqual(["alias --remove auth.api"])
  })

  test("a sandbox moved off a number has its name follow it", async () => {
    const { plugin, ran } = named({ serving: true })
    const auth = await freePort()
    const one = context({ name: "one", ports: [{ name: "auth", port: auth }] })
    const two = context({ name: "two", ports: [{ name: "auth", port: auth }] })
    plugin.register!(one)
    await plugin.ready!(one, instance(), asked)
    ran.length = 0
    await plugin.ready!(two, instance(), asked)
    const all = JSON.parse(readFileSync(paths.portsPath(), "utf8"))
    expect(all.two.ports.auth).toBe(auth)
    expect(ran).toEqual([`alias auth.one ${all.one.ports.auth}`, `alias auth.two ${auth}`])
  })

  test("portless comes with sbxctl, at the version that goes into sandboxes: nobody installs it", async () => {
    const manifest = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")) as { dependencies: Record<string, string> }
    expect(manifest.dependencies.portless).toBe(PORTLESS_VERSION)
    const [runtime, cli] = portlessCommand()!
    expect(runtime).toBe(process.execPath)
    expect(cli).toBe(join(import.meta.dir, "..", "node_modules", "portless", "dist", "cli.js"))
    expect(Bun.spawnSync([runtime!, cli!, "--version"]).stdout.toString().trim()).toBe(PORTLESS_VERSION)
  })

  test("a machine whose portless sbx starts is told that it now trusts portless's certificate authority, once", async () => {
    const said: string[] = []
    const { plugin, state } = named()
    const ctx = context({ ports: [{ name: "auth", port: await freePort() }], said })
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), asked)
    await plugin.ready!(ctx, instance(), asked)
    expect(said.filter((m) => m.includes("portless"))).toEqual([
      `portless serves the names on port 1355 from now on; so that browsers accept them, its certificate authority (${join(state, "ca.pem")}) is now one this machine trusts`,
    ])
    // One that was serving and trusted already hears nothing.
    const quiet: string[] = []
    const before = named({ serving: true })
    writeFileSync(join(before.state, "ca.trusted"), "")
    const again = context({ name: "two", ports: [{ name: "auth", port: await freePort() }], said: quiet })
    before.plugin.register!(again)
    await before.plugin.ready!(again, instance(), asked)
    expect(quiet.filter((m) => m.includes("portless"))).toEqual([])
  })

  test("where portless could not have the machine trust it, sbx says the command that does", async () => {
    const said: string[] = []
    const { plugin } = named({ trusts: false })
    const ctx = context({ ports: [{ name: "auth", port: await freePort() }], said })
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), asked)
    await plugin.ready!(ctx, instance(), asked)
    expect(said.filter((m) => m.includes("certificates"))).toEqual([`browsers here don't trust the names' certificates yet: \`${portlessCommand()!.join(" ")} trust\` once`])
  })

  test("an sbx without its dependencies says how to get portless, once", async () => {
    const said: string[] = []
    const { plugin } = named({ installed: false })
    const ctx = context({ ports: [{ name: "auth", port: await freePort() }], said })
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), asked)
    await plugin.ready!(ctx, instance(), asked)
    expect(said.filter((m) => m.includes("portless"))).toEqual(["https://auth.api.localhost:1355 needs portless, which comes with sbxctl: `bun install` where sbxctl is, then `sbx up api` again"])
  })
})

describe("what a person's machine lends a sandbox", () => {
  const lend = (name: string, offered: (ctx: SandboxContext) => boolean | Promise<boolean>): Lend => ({ name, offered, open: async () => null })

  test("the sandbox gets a directory per lend for people's sockets, and sshd may replace a stale one", async () => {
    const reg = registry()
    reg.lends.push(lend("browse", () => true), lend("clipboard", () => true))
    const guest = (await ssh().guest!(context({ reg }))) as GuestContribution
    expect(guest.env!.SBX_LENDS).toBe("browse clipboard")
    const boot = guest.steps!.find((s) => s.kind === "boot")!.script
    expect(boot).toContain("StreamLocalBindUnlink yes")
    expect(boot).toContain('for lend in ${SBX_LENDS:-}; do install -d -o root -g sbx -m 1770 "/run/sbx-lend/$lend"; done')
    expect(lendSocket("browse", "alice")).toBe("/run/sbx-lend/browse/alice.sock")
  })

  test("connecting starts one process to carry them, only when this machine offers something", async () => {
    const lenders: string[] = []
    const asked: string[] = []
    const overrides = { startForwarder: () => {}, reachable: async () => true, startLender: (profile: string, sandbox: string) => void lenders.push(`${profile}/${sandbox}`) }
    const connect = async (name: string, lends: Lend[]) => {
      const reg = registry()
      reg.lends.push(...lends)
      const plugin = ssh({}, overrides)
      const ctx = context({ name, reg })
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), { pair: false, open: true })
      return reg
    }
    await connect("none", [])
    await connect("refused", [lend("browse", (ctx) => (asked.push(ctx.sandbox.name), false))])
    expect(lenders).toEqual([])
    await connect("lent", [lend("browse", () => false), lend("clipboard", async () => true), lend("files", () => true)])
    // One that fails to answer is one that offers nothing.
    await connect("broken", [lend("browse", () => Promise.reject(new Error("no")))])
    expect(lenders).toEqual(["team/lent"])
    expect(asked).toEqual(["refused"])
  })

  test("while a lender runs for a sandbox, connecting again starts no second one", async () => {
    const lenders: string[] = []
    const reg = registry()
    reg.lends.push(lend("browse", () => true))
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true, startLender: (_profile, sandbox) => void lenders.push(sandbox) })
    const ctx = context({ reg })
    plugin.register!(ctx)
    // This process stands in for the one that is running.
    mkdirSync(join(sshDir(), "lend"), { recursive: true })
    writeFileSync(paths.lendPidPath("api"), JSON.stringify({ pid: process.pid }))
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    expect(lenders).toEqual([])
    rmSync(paths.lendPidPath("api"))
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    expect(lenders).toEqual(["api"])
  })

  test("after what a machine offers changed, the network carries its lends anew", () => {
    const lenders: string[] = []
    const reg = registry()
    const plugin = ssh({}, { startLender: (profile, sandbox) => void lenders.push(`${profile}/${sandbox}`) })
    plugin.register!({ ...context(), registry: reg } as ProfileContext)
    reg.network!.relend!("api")
    expect(lenders).toEqual(["team/api"])
  })
})

describe("GitHub as each person", () => {
  const plugin = (token = "ghp_alice") => github({ perPerson: true }, { token: () => token, login: async () => "alice-gh" })

  test("asks the edge for GitHub's domains and hosts", () => {
    const ctx = context()
    plugin().register!(ctx)
    expect(ctx.registry.edge.domains).toEqual(["github.com", "githubusercontent.com"])
    expect(ctx.registry.edge.hosts).toContain("api.github.com")
    expect(ctx.registry.edge.secrets).toHaveLength(1)
  })

  test("your token is stored once, and the edge starts with the maker's and yours", async () => {
    const secrets = new Map<string, Record<string, string>>([[personSecret("bob"), { SBX_GH_TOKEN_BOB: "ghp_bob" }]])
    const said: string[] = []
    const ctx = context({ owner: "bob", secrets, said })
    plugin().register!(ctx)
    const asked = await ctx.registry.edge.secrets[0]!(ctx.sandbox, false)
    expect(asked).toEqual([personSecret("bob"), personSecret(account())])
    const mine = secrets.get(personSecret(account()))!
    const key = account().toUpperCase().replace(/[^A-Z0-9]/g, "_")
    expect(mine).toEqual({ [`SBX_GH_TOKEN_${key}`]: "ghp_alice", [`SBX_GH_LOGIN_${key}`]: "alice-gh" })
    expect(said.join("\n")).toContain("alice-gh")
    expect(said.join("\n")).not.toContain("ghp_alice")
  })

  test("what the sandbox runs acts as its maker; a person's account as that person", async () => {
    const ctx = context({ owner: "Bob" })
    const p = plugin()
    expect(await p.sandbox!(ctx)).toEqual({ env: { GH_TOKEN: "sbx-gh-bob" } })
    const guest = (await p.guest!(ctx)) as GuestContribution
    expect(guest.env).toEqual({ SBX_GH_OWNER: "bob" })
    expect(guest.files![0]!.path).toBe("/run/sbx/person.d/github.sh")
    expect(guest.files![0]!.content).toContain("sbx-gh-%s")
  })

  test("connecting gives the running edge your token, on stdin only", async () => {
    const sidecar: Call[] = []
    const ctx = context()
    const p = plugin()
    p.register!(ctx)
    await p.ready!(ctx, instance([], sidecar), { pair: false, open: true })
    expect(sidecar).toHaveLength(1)
    expect(sidecar[0]!.command).toBe(`edge: mkdir -p /run/edge/people && umask 077 && cat > /run/edge/people/'${account()}'.json`)
    expect(JSON.parse(sidecar[0]!.stdin!)).toEqual({ token: "ghp_alice", login: "alice-gh" })
  })

  test("without a token on this machine, nothing is stored and the doctor says how", async () => {
    const said: string[] = []
    const ctx = context({ said })
    const p = plugin("")
    p.register!(ctx)
    expect(await ctx.registry.edge.secrets[0]!(ctx.sandbox, false)).toEqual([])
    expect(said[0]).toContain("gh auth login")
    expect(await p.doctor!(ctx)).toEqual([{ level: "fix", label: "your GitHub token", fix: "gh auth login (sandboxes act on GitHub as you, with gh's token)" }])
  })

  test("cached token hash skips login() and attached edge secret skips sidecarExec in ready()", async () => {
    let loginCalls = 0
    const secrets = new Map<string, Record<string, string>>()
    const ctx1 = context({ secrets })
    const p1 = github({ perPerson: true }, { token: () => "ghp_cached", login: async () => (loginCalls++, "alice-gh") })
    p1.register!(ctx1)
    await ctx1.registry.edge.secrets[0]!(ctx1.sandbox, false)
    expect(loginCalls).toBe(1)

    // Fresh plugin instance on the same machine sees matching hash and login on disk: no GitHub API call.
    const sidecar: Call[] = []
    const ctx2 = context({ secrets })
    const p2 = github({ perPerson: true }, { token: () => "ghp_cached", login: async () => (loginCalls++, "alice-gh") })
    p2.register!(ctx2)
    await ctx2.registry.edge.secrets[0]!(ctx2.sandbox, false)
    expect(loginCalls).toBe(1)

    // edge.secrets attached the user's secret for this sandbox, so ready() skips sidecarExec.
    await p2.ready!(ctx2, instance([], sidecar), { pair: false, open: true })
    expect(sidecar).toHaveLength(0)
  })

  test("verifiedAt cache skips hasSecret on real providers and refreshes when expired or token changes", async () => {
    let loginCalls = 0
    let hasCalls = 0
    let putCalls = 0
    let token = "ghp_ttl_v1"
    const secrets = new Map<string, Record<string, string>>()
    const mkCtx = () => {
      const c = context({ secrets })
      return {
        ...c,
        provider: {
          ...c.provider,
          name: "modal",
          hasSecret: async (n: string) => {
            hasCalls++
            return secrets.has(n)
          },
          putSecret: async (n: string, v: Record<string, string>) => {
            putCalls++
            secrets.set(n, { ...v })
          },
        },
      }
    }
    const c1 = mkCtx()
    github({ perPerson: true }, { token: () => token, login: async () => (loginCalls++, "alice-gh") }).register!(c1)
    await c1.registry.edge.secrets[0]!(c1.sandbox, false)
    expect({ loginCalls, hasCalls, putCalls }).toEqual({ loginCalls: 1, hasCalls: 0, putCalls: 1 })

    // Fresh plugin instance within TTL skips login(), hasSecret(), and putSecret().
    const c2 = mkCtx()
    github({ perPerson: true }, { token: () => token, login: async () => (loginCalls++, "alice-gh") }).register!(c2)
    await c2.registry.edge.secrets[0]!(c2.sandbox, false)
    expect({ loginCalls, hasCalls, putCalls }).toEqual({ loginCalls: 1, hasCalls: 0, putCalls: 1 })

    // Expire verifiedAt: refreshes hasSecret once without calling login() or putSecret().
    const cacheFile = join(process.env.SBX_STATE_DIR ?? join(HOME, ".local/state/sbx"), "github", "team.json")
    const cached = JSON.parse(readFileSync(cacheFile, "utf8")) as { hash: string; login: string; verifiedAt: number }
    writeFileSync(cacheFile, JSON.stringify({ ...cached, verifiedAt: Date.now() - 1000 }))
    const c3 = mkCtx()
    github({ perPerson: true }, { token: () => token, login: async () => (loginCalls++, "alice-gh") }).register!(c3)
    await c3.registry.edge.secrets[0]!(c3.sandbox, false)
    expect({ loginCalls, hasCalls, putCalls }).toEqual({ loginCalls: 1, hasCalls: 1, putCalls: 1 })

    // Token change updates secret and calls login().
    token = "ghp_ttl_v2"
    const c4 = mkCtx()
    github({ perPerson: true }, { token: () => token, login: async () => (loginCalls++, "alice-gh") }).register!(c4)
    await c4.registry.edge.secrets[0]!(c4.sandbox, false)
    expect({ loginCalls, hasCalls, putCalls }).toEqual({ loginCalls: 2, hasCalls: 1, putCalls: 2 })
  })
})

describe("Rex over ssh", () => {
  test("the host is the shared server's loopback listener, forwarded here", async () => {
    const calls: string[] = []
    const network: NetworkInfo = {
      kind: "ssh", hostname: hostAlias, url: async () => "http://127.0.0.1:37730", ssh: { host: hostAlias, user: "alice" },
      clientUrl: async (_sandbox, name) => (name === "rex" ? "http://127.0.0.1:37731" : undefined),
    }
    const plugin = rex({}, { warmTls: async () => void calls.push("warm"), hosts: { ensure: async (label, url) => void calls.push(`${label} ${url}`), remove: async () => {} } })
    const ctx = { ...context(), registry: { ...registry(), network } }
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    expect(calls).toEqual(["sbx-api http://127.0.0.1:37731"])
    expect(await plugin.info!(ctx, instance())).toEqual(["Rex host sbx-api: http://127.0.0.1:37731"])
  })
})

describe("what only touches your machine", () => {
  test("[rex] app = false: the sandbox keeps its Rex server, Rex.app here is left alone", async () => {
    const calls: string[] = []
    const network: NetworkInfo = { kind: "ssh", hostname: hostAlias, url: async () => "", ssh: { host: hostAlias, user: "alice" }, clientUrl: async () => "http://127.0.0.1:37731" }
    const plugin = rex({ app: false }, { warmTls: async () => {}, hosts: { ensure: async () => void calls.push("ensure"), remove: async () => void calls.push("remove") } })
    const said: string[] = []
    const ctx = { ...context({ said }), registry: { ...registry(), network } }
    await plugin.ready!(ctx, instance(), { pair: true, open: true })
    await plugin.removed!(ctx)
    await plugin.finish!(ctx)
    expect(calls).toEqual([])
    expect(said).toEqual(["Rex host sbx-api is at http://127.0.0.1:37731; not added to Rex.app"])
    // The server is still part of the sandbox.
    expect(((await plugin.guest!(ctx)) as GuestContribution).steps!.some((s) => s.name === "rex" && s.kind === "boot")).toBe(true)
  })

  test("your model proxy is not put into a teammate's sandbox", async () => {
    const { claude } = await import("../src/plugins/claude/index.ts")
    const reg = { ...registry(), models: { anthropicBaseUrl: "https://my-proxy.example", owner: account() } }
    const mine = (await claude().sandbox!({ ...context({ owner: account() }), registry: reg })) as { env: Record<string, string> }
    const theirs = (await claude().sandbox!({ ...context({ owner: "someone-else" }), registry: reg })) as { env: Record<string, string> }
    expect(mine.env.ANTHROPIC_BASE_URL).toBe("https://my-proxy.example")
    expect(theirs.env.ANTHROPIC_BASE_URL).toBeUndefined()
  })
})
