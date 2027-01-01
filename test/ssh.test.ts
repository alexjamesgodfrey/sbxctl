/**
 * SSH as the network, GitHub as each person, and Rex over ssh. Nothing leaves the process: the
 * instance is a stand-in that records what it is asked, and the forwarder is never started.
 */
import { afterAll, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { lendSocket, type CommandContext, type GuestContribution, type Instance, type Lend, type NetworkInfo, type ProfileContext, type Registry, type SandboxContext } from "../src/core/plugin.ts"
import { runWithServedContext } from "../src/core/served.ts"
import { account } from "../src/core/shared.ts"
import { github, personSecret } from "../src/plugins/github/index.ts"
import { rex } from "../src/plugins/rex/index.ts"
import { knownAsleep, noteAsleep, noteAwake, tryCachedProxy, writeJson } from "../src/plugins/ssh/fast.ts"
import { OWN_CONNECTION, sharedDir, writeNext } from "../src/plugins/ssh/forward.ts"
import { hostAlias, lendWait, paths, sharedPath, ssh, sshDir } from "../src/plugins/ssh/index.ts"

const HOME = mkdtempSync(join(tmpdir(), "sbxctl-ssh-home-"))
const HOME_BEFORE = process.env.HOME
process.env.HOME = HOME
afterAll(() => {
  if (HOME_BEFORE === undefined) delete process.env.HOME
  else process.env.HOME = HOME_BEFORE
})

const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }, { name: "rex", port: 7297 }], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })

const context = (o: { name?: string; ports?: Array<{ name: string; port: number }>; owner?: string; secrets?: Map<string, Record<string, string>>; said?: string[]; reg?: Registry } = {}): SandboxContext => {
  const secrets = o.secrets ?? new Map()
  return {
    profile: { name: "team", base: "team", dir: join(HOME, "profile"), providerDir: join(HOME, "profile"), flags: "-p team" },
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
    sandbox: { name: o.name ?? "api", repo: null, branch: null, workdir: "/work/app", repos: ["app"], extraRepos: [], firstBoot: false, kind: "dev", owner: o.owner ?? "" },
    state: { get: () => ({}), set: () => {} },
    local: { get: () => ({}), set: () => {} },
    planning: false,
  }
}

interface Call {
  readonly command: string
  readonly stdin?: string | Uint8Array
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
    expect(guest.files!.map((f) => f.path)).toEqual(["/run/sbx/ssh/relay.py", "/run/sbx/ssh/person.sh", "/run/sbx/ssh/init-person"])
    const unattendedGuest = (await plugin.guest!({ ...context(), sandbox: { ...context().sandbox, unattended: true } })) as GuestContribution
    expect(unattendedGuest.files!.map((f) => f.path)).toEqual(["/run/sbx/ssh/relay.py", "/run/sbx/ssh/person.sh"])
    expect(guest.steps).toEqual([expect.objectContaining({ kind: "boot", order: 21, name: "ssh" })])
    // A published port is watched for use: a browser on it keeps the sandbox awake.
    const withPorts = (await plugin.guest!(context({ ports: [{ name: "auth", port: 3010 }] }))) as GuestContribution
    expect(withPorts.env!.SBX_PORTS).toBe("auth:3010:0:3010")
    expect(withPorts.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["boot:ssh", "activity:ports"])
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
    // Letting the person in (their account), then this machine's half, as the engine does.
    await plugin.admit!(ctx, instance(calls))
    await plugin.ready!(ctx, instance(calls), { pair: false, open: true })

    expect(calls).toHaveLength(1)
    expect(calls[0]!.command).toBe(`/run/sbx/ssh/person.sh '${account()}'`)
    const [key] = String(calls[0]!.stdin!).split("\n")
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

  test("a connection made later reads the secret provider as this person: which sign-in, never a credential", async () => {
    const before = { account: process.env.OP_ACCOUNT, token: process.env.OP_SERVICE_ACCOUNT_TOKEN, aws: process.env.AWS_PROFILE }
    Object.assign(process.env, { OP_ACCOUNT: "acme.1password.com", OP_SERVICE_ACCOUNT_TOKEN: "ops_not_for_a_file", AWS_PROFILE: "team" })
    try {
      const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
      const ctx = context()
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), { pair: false, open: false })
      const config = readFileSync(paths.configPath(), "utf8")
      // ssh runs sbx from this file, for an editor or an app, long after this command.
      expect(config).toContain("'OP_ACCOUNT=acme.1password.com'")
      expect(config).toContain("'AWS_PROFILE=team'")
      expect(config).not.toContain("ops_not_for_a_file")
    } finally {
      for (const [name, value] of [["OP_ACCOUNT", before.account], ["OP_SERVICE_ACCOUNT_TOKEN", before.token], ["AWS_PROFILE", before.aws]] as const) {
        if (value === undefined) delete process.env[name]
        else process.env[name] = value
      }
    }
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

  test("interactive wake embeds init-person and skips person.sh exec in ready(), whereas unattended wake omits it", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const wakeCtx = context()
    plugin.register!(wakeCtx)
    const wakeGuest = (await plugin.guest!(wakeCtx)) as GuestContribution
    expect(wakeGuest.files!.some((f) => f.path === "/run/sbx/ssh/init-person")).toBe(true)

    const calls: Call[] = []
    await plugin.ready!(wakeCtx, instance(calls), { pair: false, open: true })
    expect(calls).toHaveLength(0)

    const unattendedPlugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const unattendedCtx = { ...context({ name: "bg" }), sandbox: { ...context({ name: "bg" }).sandbox, unattended: true } }
    unattendedPlugin.register!(unattendedCtx)
    const unattendedGuest = (await unattendedPlugin.guest!(unattendedCtx)) as GuestContribution
    expect(unattendedGuest.files!.some((f) => f.path === "/run/sbx/ssh/init-person")).toBe(false)
  })

  test("person.sh configures git without sudo, skips unchanged wake updates, and supports --account-only", async () => {
    const { spawnSync } = await import("node:child_process")
    const dir = mkdtempSync(join(tmpdir(), "sbx-person-sh-"))
    try {
      const bin = join(dir, "bin")
      const aliceHome = join(dir, "alice")
      const etcDir = join(dir, "etc")
      mkdirSync(bin, { recursive: true })
      mkdirSync(aliceHome, { recursive: true })
      mkdirSync(join(etcDir, "sudoers.d"), { recursive: true })
      const log = join(dir, "calls.log")
      const personScript = readFileSync(join(import.meta.dir, "../src/plugins/ssh/guest/person.sh"), "utf8")
        .replaceAll("/etc/sudoers.d", join(etcDir, "sudoers.d"))
        .replaceAll("/run/sbx/ssh/people", join(dir, "people"))
        .replaceAll("/run/sbx/ssh/environment", join(dir, "ssh-env"))
        .replaceAll("/run/sbx/person.d", join(dir, "person.d"))
      const scriptPath = join(dir, "person.sh")
      writeFileSync(scriptPath, personScript, { mode: 0o755 })
      writeFileSync(join(dir, "ssh-env"), "FOO=bar\n")
      mkdirSync(join(dir, "person.d"), { recursive: true })
      writeFileSync(join(dir, "person.d/01-test.sh"), `mkdir -p ${join(dir, "people")}; echo 'FROM_STEP=1' >> ${join(dir, "people")}/"$person".env\n`)

      const stub = (name: string, body: string) => writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
      stub("sudo", `echo "sudo $*" >> ${log}; exit 99`)
      stub("getent", `if [ "$1" = passwd ]; then echo "alice:x:1000:1000::${aliceHome}:/bin/bash"; elif [ "$1" = group ] && [ "$2" = sbx ]; then echo "sbx:x:1001:alice"; else exit 2; fi`)
      stub("id", `echo "alice sbx"`)
      stub("usermod", `echo "usermod $*" >> ${log}`)
      stub("chown", `echo "chown $*" >> ${log}`)
      stub("install", 'mkdir -p "${@: -1}"')

      const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
      const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForPersonShOnly alice@host"

      // --account-only creates authorized_keys and .gitconfig without running person.d or writing .ssh/environment.
      const r1 = spawnSync("bash", [scriptPath, "alice", "--account-only"], { input: `${pub}\nAlice Example\nalice@example.com\n`, env, encoding: "utf8" })
      expect({ status: r1.status, stderr: r1.stderr }).toEqual({ status: 0, stderr: "" })
      expect(readFileSync(join(aliceHome, ".ssh/authorized_keys"), "utf8").trim()).toBe(pub)
      expect(readFileSync(join(aliceHome, ".gitconfig"), "utf8")).toContain("Alice Example")
      expect(readFileSync(join(aliceHome, ".gitconfig"), "utf8")).toContain("directory = *")
      expect(existsSync(join(aliceHome, ".ssh/environment"))).toBe(false)
      expect(readFileSync(log, "utf8")).not.toContain("sudo")
      expect(readFileSync(log, "utf8")).not.toContain("usermod")

      // Full run on wake is idempotent and runs person.d + writes .ssh/environment.
      const r2 = spawnSync("bash", [scriptPath, "alice"], { input: `${pub}\nAlice Example\nalice@example.com\n`, env, encoding: "utf8" })
      expect({ status: r2.status, stderr: r2.stderr }).toEqual({ status: 0, stderr: "" })
      const sshEnv = readFileSync(join(aliceHome, ".ssh/environment"), "utf8")
      expect(sshEnv).toContain("FOO=bar")
      expect(sshEnv).toContain("FROM_STEP=1")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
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

  test("with nothing to forward, no forwarder is started; the account and the connect token are still made", async () => {
    const started: string[] = []
    const plugin = ssh({}, { startForwarder: (profile, sandbox) => void started.push(`${profile}/${sandbox}`), reachable: async () => true })
    const nothing = (): Registry => ({ ...registry(), clientPorts: [] })
    const calls: Call[] = []
    const inst: Instance = { ...instance(calls), connectToken: async () => ({ url: "https://x", token: "header.e30=.sig" }) }

    // A wake: letting the person in, and `ready`.
    const ctx = context({ name: "bare", reg: nothing() })
    plugin.register!(ctx)
    await plugin.admit!(ctx, inst)
    await plugin.ready!(ctx, inst, { pair: false, open: false })
    expect(started).toEqual([])
    expect(calls.map((c) => c.command)).toEqual([`/run/sbx/ssh/person.sh '${account()}'`])
    expect(existsSync(paths.tokenPath("bare"))).toBe(true)
    expect(readFileSync(paths.configPath(), "utf8")).toContain(`Host ${hostAlias("bare")}\n`)

    // A first boot: the early start, at `ssh:ready`, starts none either.
    const first = context({ name: "bare2", reg: nothing() })
    const firstCtx = { ...first, sandbox: { ...first.sandbox, firstBoot: true } }
    plugin.register!(firstCtx)
    await plugin.guest!(firstCtx)
    await plugin.bootEvent!(firstCtx, inst, "created", { pair: true, open: false })
    await plugin.bootEvent!(firstCtx, inst, "ssh:ready", { pair: true, open: false })
    await plugin.ready!(firstCtx, inst, { pair: true, open: false })
    expect(started).toEqual([])

    // One published port is something to forward.
    const withPort = context({ name: "bare3", reg: nothing(), ports: [{ name: "web", port: await freePort() }] })
    plugin.register!(withPort)
    await plugin.ready!(withPort, inst, { pair: false, open: false })
    expect(started).toEqual(["team/bare3"])
  })

  test("the boot step leaves a umask that keeps /work open to people's accounts, before sshd and everything after it start", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const ctx = context()
    plugin.register!(ctx)
    const guest: GuestContribution = await plugin.guest!(ctx) as GuestContribution
    const step = guest.steps!.find((s) => s.kind === "boot" && s.name === "ssh")!
    // Sourced by the runner, not run beside the others: only then do later steps get its umask.
    expect(step.script.startsWith("# sbx-parallel")).toBe(false)
    expect(step.order).toBeLessThan(25)
    const umask = step.script.indexOf("\numask 002\n")
    const websockets = step.script.indexOf("websockets")
    const relay = step.script.indexOf("python3 /run/sbx/ssh/relay.py")
    const sshd = step.script.indexOf("/usr/sbin/sshd")
    expect(umask).toBeGreaterThan(-1)
    expect(websockets).toBeGreaterThan(umask)
    expect(relay).toBeGreaterThan(websockets)
    expect(sshd).toBeGreaterThan(relay)
    // People's sessions get theirs from PAM, and /work is shared again whenever a boot finds it is not.
    expect(step.script).toContain("pam_umask.so umask=002")
    expect(step.script).toContain("if [ ! -g /work ]; then")
    expect(step.script).not.toContain("ssh-work-shared")
  })

  test("sshd takes many commands that start at once, and still asks each for a key", async () => {
    const guest = (await ssh().guest!(context())) as GuestContribution
    const boot = guest.steps!.find((s) => s.name === "ssh")!.script
    expect(boot).toContain("MaxStartups 200\nMaxSessions 100\n")
    expect(boot).toContain("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowGroups sbx\n")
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

  test("a name that never wakes the sandbox: there for every sandbox, kept up to date, removed with it", async () => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const ctx = context()
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    const block = (alias: string) => readFileSync(paths.configPath(), "utf8").split(/^(?=Host )/m).filter((b) => b.startsWith(`Host ${alias}\n`)).map((b) => `${b.trimEnd()}\n`)
    // Without anyone asking: every sandbox has both names.
    expect(block("sbx-api.nowake")).toHaveLength(1)

    const { noWakeHost } = ctx.registry.network!.ssh!
    expect(noWakeHost!("api")).toBe("sbx-api.nowake")
    const [usual] = block("sbx-api")
    // The same user, key and options: only the name differs, and that its proxy never wakes.
    expect(usual).toMatch(/ProxyCommand env .* -p 'team' ssh-proxy 'api'\n/)
    expect(block("sbx-api.nowake")).toEqual([
      usual!.replace("Host sbx-api\n", "Host sbx-api.nowake\n").replace("HostName sbx-api\n", "HostName sbx-api.nowake\n").replace("ssh-proxy 'api'\n", "ssh-proxy 'api' --no-wake --remember-asleep\n"),
    ])
    // Asked again: the same one.
    expect(noWakeHost!("api")).toBe("sbx-api.nowake")
    expect(block("sbx-api.nowake")).toHaveLength(1)
    expect(block("sbx-api")).toEqual([usual!])

    // `sbx up` writes the sandbox's host anew, and with it the no-wake one that is there.
    const hosts = JSON.parse(readFileSync(paths.hostsPath(), "utf8"))
    for (const alias of ["sbx-api", "sbx-api.nowake"]) hosts[alias] = { user: "someone-else", proxy: "old" }
    writeFileSync(paths.hostsPath(), JSON.stringify(hosts))
    await plugin.ready!(ctx, instance(), { pair: false, open: true })
    expect(block("sbx-api")).toEqual([usual!])
    expect(block("sbx-api.nowake")[0]).toMatch(/User .*\n[^]*ssh-proxy 'api' --no-wake --remember-asleep\n/)
    expect(block("sbx-api.nowake")[0]).not.toContain("someone-else")

    // Another sandbox's stays as it is, and goes only with that sandbox.
    expect(noWakeHost!("web")).toBe("sbx-web.nowake")
    await plugin.removed!(ctx)
    expect(Object.keys(JSON.parse(readFileSync(paths.hostsPath(), "utf8")))).toEqual(["sbx-web", "sbx-web.nowake"])
    expect(block("sbx-api")).toEqual([])
    expect(block("sbx-api.nowake")).toEqual([])
    expect(block("sbx-web.nowake")).toHaveLength(1)
    // All of it under this test's home: the Include is in its ~/.ssh/config, once.
    expect(readFileSync(join(HOME, ".ssh", "config"), "utf8").match(/Include /g)).toHaveLength(1)
  })

  test("a sandbox found asleep is remembered for an app's next tries, until it is woken from here or a few minutes pass", async () => {
    expect(knownAsleep("api")).toBe(false)
    noteAsleep("api")
    expect(knownAsleep("api")).toBe(true)
    expect(knownAsleep("other")).toBe(false)
    // A few minutes later it is asked about again: someone else may have woken it.
    const marker = join(sshDir(), "asleep", "api")
    utimesSync(marker, new Date(Date.now() - 6 * 60_000), new Date(Date.now() - 6 * 60_000))
    expect(knownAsleep("api")).toBe(false)
    // Connecting from this machine (`sbx up`) forgets it at once, and so does removing the sandbox.
    noteAsleep("api")
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const ctx = context()
    plugin.register!(ctx)
    await plugin.ready!(ctx, instance(), { pair: false, open: false })
    expect(knownAsleep("api")).toBe(false)
    noteAsleep("api")
    await plugin.removed!(ctx)
    expect(knownAsleep("api")).toBe(false)
    noteAwake("never-seen")
  })

  test("its commands: ssh for people, the proxy and the forwarder for sbx itself", () => {
    const commands = ssh().commands!
    expect(commands.map((c) => [c.name, c.internal === true])).toEqual([["ssh", false], ["ssh-proxy", true], ["ssh-forward", true], ["ssh-lend", true]])
  })

  test("ssh-proxy honors SBX_SSH_NO_WAKE=1 without waking and remembers asleep state", async () => {
    const plugin = ssh()
    const proxyCmd = plugin.commands!.find((c) => c.name === "ssh-proxy")!
    const openCalls: Array<{ name: string; wake?: boolean }> = []
    const prevEnv = process.env.SBX_SSH_NO_WAKE
    process.env.SBX_SSH_NO_WAKE = "1"
    const stderrChunks: string[] = []
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((chunk: string | Uint8Array) => {
      stderrChunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"))
      return true
    }) as typeof process.stderr.write
    try {
      const code = await proxyCmd.run(
        {
          ...context(),
          open: async (name: string, opts?: { readonly wake?: boolean }) => {
            openCalls.push({ name, wake: opts?.wake })
            return null
          },
        } as unknown as CommandContext,
        { values: {}, positionals: ["sleepy"] },
      )
      expect(code).toBe(255)
      expect(openCalls).toEqual([{ name: "sleepy", wake: false }])
      expect(knownAsleep("sleepy")).toBe(true)
      expect(stderrChunks.join("")).toContain("sbx: sleepy is asleep")
    } finally {
      process.stderr.write = origWrite
      if (prevEnv === undefined) delete process.env.SBX_SSH_NO_WAKE
      else process.env.SBX_SSH_NO_WAKE = prevEnv
    }
  })

  test("tryCachedProxy deletes refused cached token file so retries do not stall on dead instances", async () => {
    const unused = await freePort()
    const payload = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600 })).toString("base64url")
    writeJson(paths.tokenPath("stale"), {
      instance: "sb-dead",
      url: `http://127.0.0.1:${unused}`,
      token: `h.${payload}.s`,
    })
    expect(existsSync(paths.tokenPath("stale"))).toBe(true)
    const ok = await tryCachedProxy("stale")
    expect(ok).toBe(false)
    expect(existsSync(paths.tokenPath("stale"))).toBe(false)
  })
})

describe("connections that commands share ([ssh] reuse_connections)", () => {
  const quiet = { startForwarder: () => {}, reachable: async () => true }
  const block = (alias: string) => readFileSync(paths.configPath(), "utf8").split(/^(?=Host )/m).find((b) => b.startsWith(`Host ${alias}\n`)) ?? ""

  test("off unless asked for: no command shares one, and a person's own ControlMaster is left to them", async () => {
    await ssh({}, quiet).ready!(context({ name: "plain" }), instance(), { pair: false, open: false })
    expect(block("sbx-plain")).toContain("  ServerAliveInterval 30\n")
    expect(block("sbx-plain")).not.toContain("Control")
  })

  test("on: for the usual name only, by account, in a directory only its owner can use; off again with the setting", async () => {
    await ssh({ reuseConnections: true }, quiet).ready!(context({ name: "far" }), instance(), { pair: false, open: false })
    expect(block("sbx-far")).toContain(`  ServerAliveInterval 10\n  ServerAliveCountMax 3\n  ControlMaster auto\n  ControlPath ${sharedPath("team", "far")}\n  ControlPersist 60\n`)
    expect(sharedPath("team", "far")).toEndWith("%r")
    expect(block("sbx-far.nowake")).not.toContain("Control")
    expect(statSync(sharedDir()).mode & 0o777).toBe(0o700)
    await ssh({}, quiet).ready!(context({ name: "far" }), instance(), { pair: false, open: false })
    expect(block("sbx-far")).not.toContain("Control")
  })

  test("a path of its own for each profile and sandbox, whatever their names' length; none where ssh would refuse it", () => {
    const at = (profile: string, sandbox: string, dir = "/Users/alice/.local/state/sbx/cm", platform = "darwin") => sharedPath(profile, sandbox, dir, platform)
    expect(new Set([at("a", "api"), at("b", "api"), at("a", "web")]).size).toBe(3)
    // The account and what ssh adds while it makes the socket still fit in macOS's 104 bytes.
    expect(at("p".repeat(200), "s".repeat(200))!.length - 2 + 32 + 17 + 1).toBeLessThanOrEqual(104)
    expect(at("a", "api", `/Users/${"x".repeat(60)}/cm`)).toBeUndefined()
    expect(at("a", "api", "/Users/alice/My State/cm")).toBeUndefined()
    expect(at("a", "api", "/tmp/%h/cm")).toBeUndefined()
    expect(at("a", "api", "C:/sbx/cm", "win32")).toBeUndefined()
  })

  test("sbx ends them at sleep, at removal and when a new instance is made, and only that sandbox's", async () => {
    const bin = mkdtempSync(join(tmpdir(), "sbx-fake-ssh-"))
    const log = join(bin, "log")
    writeFileSync(join(bin, "ssh"), `#!/bin/sh\necho "$*" >> '${log}'\n`, { mode: 0o755 })
    const before = process.env.PATH
    process.env.PATH = `${bin}:${before}`
    try {
      const plugin = ssh({ reuseConnections: true }, quiet)
      const ctx = context({ name: "shared" })
      plugin.register!(ctx)
      const socket = (sandbox: string, user: string) => join(sharedDir(), sharedPath("team", sandbox)!.split("/").at(-1)!.replace("%r", user))
      const ended = async (what: () => unknown) => {
        mkdirSync(sharedDir(), { recursive: true })
        const [mine, other, web] = [socket("shared", "alice"), socket("shared", "bob"), socket("web", "alice")]
        for (const path of [mine, other, web]) writeFileSync(path, "")
        writeFileSync(log, "")
        await what()
        expect([mine, other, web].map((path) => existsSync(path))).toEqual([false, false, true])
        const asked = readFileSync(log, "utf8")
        for (const path of [mine, other]) expect(asked).toContain(`ControlPath=${path} -O exit sbx-shared\n`)
        expect(asked).not.toContain(web)
      }
      await ended(() => plugin.beforeSleep!(ctx, instance()))
      await ended(() => plugin.bootEvent!(ctx, instance(), "created", { pair: false, open: false }))
      await ended(() => plugin.removed!(ctx))
    } finally {
      process.env.PATH = before
    }
  })

  test("off: a boot whose events come in one turn is prepared once, and forwarded as soon as ssh is there", async () => {
    const started: string[] = []
    let minted = 0
    const plugin = ssh({}, { ...quiet, startForwarder: (_profile, sandbox) => void started.push(sandbox) })
    const ctx = context({ name: "one-turn", owner: "someone-else" })
    plugin.register!(ctx)
    const made: Instance = { ...instance(), connectToken: async () => (minted++, { url: "https://x", token: "t" }) }
    // As the engine does it with what a control plane streamed before the sandbox was found: neither is waited for.
    await Promise.all(["created", "ssh:ready"].map((event) => plugin.bootEvent!(ctx, made, event, { pair: false, open: false })))
    expect([started, minted]).toEqual([["one-turn"], 1])
  })

  test("what sbx keeps running has a connection of its own", () => {
    expect(OWN_CONNECTION).toEqual(["-o", "ControlMaster=no", "-o", "ControlPath=none"])
    for (const file of ["index.ts", "forward.ts"]) {
      const source = readFileSync(join(import.meta.dir, "../src/plugins/ssh", file), "utf8")
      expect(source.match(/configPath\(\), "-N",.*/g)!.every((line) => line.startsWith(`configPath(), "-N", ...OWN_CONNECTION,`))).toBe(true)
    }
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

  test("a lender whose connection keeps ending at once waits longer each time, and goes on", () => {
    expect([0, 1, 2, 5, 6, 7, 500].map(lendWait)).toEqual([2000, 10_000, 20_000, 50_000, 60_000, 60_000, 60_000])
  })

  test("the network says which sandboxes this machine lends to right now", () => {
    const reg = registry()
    ssh({}, { startLender: () => {} }).register!({ ...context(), registry: reg } as ProfileContext)
    rmSync(join(sshDir(), "lend"), { recursive: true, force: true })
    expect(reg.network!.lending!()).toEqual([])
    mkdirSync(join(sshDir(), "lend"), { recursive: true })
    // This process stands in for two lenders that run; the third one's process is gone.
    writeFileSync(paths.lendPidPath("web"), JSON.stringify({ pid: process.pid }))
    writeFileSync(paths.lendPidPath("api"), JSON.stringify({ pid: process.pid }))
    writeFileSync(paths.lendPidPath("gone"), JSON.stringify({ pid: 0 }))
    writeFileSync(join(sshDir(), "lend", "api.log"), "")
    expect(reg.network!.lending!()).toEqual(["api", "web"])
    rmSync(join(sshDir(), "lend"), { recursive: true, force: true })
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

  test("the edge has the maker's token only: in someone else's sandbox, yours is neither attached nor needed", async () => {
    const secrets = new Map<string, Record<string, string>>([[personSecret("bob"), { SBX_GH_TOKEN_BOB: "ghp_bob" }]])
    const ctx = context({ owner: "bob", secrets })
    plugin().register!(ctx)
    expect(await ctx.registry.edge.secrets[0]!(ctx.sandbox, false)).toEqual([personSecret("bob")])
    expect(secrets.has(personSecret(account()))).toBe(false)
  })

  test("a sandbox made for a delegator gets no one's token, whatever its owner is called", async () => {
    const secrets = new Map<string, Record<string, string>>([[personSecret("bob"), { SBX_GH_TOKEN_BOB: "ghp_bob" }]])
    const ctx = context({ owner: "bob", secrets })
    plugin().register!(ctx)
    expect(await ctx.registry.edge.secrets[0]!({ ...ctx.sandbox, delegated: "acme-pages" }, false)).toEqual([])
  })

  test("your token is stored once, for your own sandboxes", async () => {
    const secrets = new Map<string, Record<string, string>>()
    const said: string[] = []
    const ctx = context({ secrets, said })
    plugin().register!(ctx)
    const asked = await ctx.registry.edge.secrets[0]!(ctx.sandbox, false)
    expect(asked).toEqual([personSecret(account())])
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

  test("without a token on this machine, nothing is stored and the doctor says how", async () => {
    const said: string[] = []
    const ctx = context({ said })
    const p = plugin("")
    p.register!(ctx)
    expect(await ctx.registry.edge.secrets[0]!(ctx.sandbox, false)).toEqual([])
    expect(said[0]).toContain("gh auth login")
    expect(await p.doctor!(ctx)).toEqual([{ level: "fix", label: "your GitHub token", fix: "gh auth login (sandboxes act on GitHub as you, with gh's token)" }])
  })

  test("cached token hash skips login()", async () => {
    let loginCalls = 0
    const secrets = new Map<string, Record<string, string>>()
    const ctx1 = context({ secrets })
    const p1 = github({ perPerson: true }, { token: () => "ghp_cached", login: async () => (loginCalls++, "alice-gh") })
    p1.register!(ctx1)
    await ctx1.registry.edge.secrets[0]!(ctx1.sandbox, false)
    expect(loginCalls).toBe(1)

    // Fresh plugin instance on the same machine sees matching hash and login on disk: no GitHub API call.
    const ctx2 = context({ secrets })
    const p2 = github({ perPerson: true }, { token: () => "ghp_cached", login: async () => (loginCalls++, "alice-gh") })
    p2.register!(ctx2)
    await ctx2.registry.edge.secrets[0]!(ctx2.sandbox, false)
    expect(loginCalls).toBe(1)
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

describe("sbx ssh --no-wake", () => {
  const run = async (values: Record<string, unknown>, awake: boolean, env: string | undefined = undefined) => {
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const asked: Array<{ wake?: boolean; admit?: boolean }> = []
    const ctx = { ...context(), open: async (_name: string, options: { wake?: boolean } = {}) => (asked.push(options), awake ? null : null) }
    const before = process.env.SBX_SSH_NO_WAKE
    if (env === undefined) delete process.env.SBX_SSH_NO_WAKE
    else process.env.SBX_SSH_NO_WAKE = env
    const err = spyOn(process.stderr, "write").mockImplementation(() => true)
    try {
      const code = await Promise.resolve()
        .then(() => plugin.commands!.find((c) => c.name === "ssh")!.run(ctx as never, { values, positionals: ["api"] }))
        .catch((e: Error) => e.message)
      return { code, asked, said: err.mock.calls.map((call: unknown[]) => String(call[0])).join("") }
    } finally {
      err.mockRestore()
      if (before === undefined) delete process.env.SBX_SSH_NO_WAKE
      else process.env.SBX_SSH_NO_WAKE = before
    }
  }

  test("does not wake a sandbox that sleeps: exit 255, and says how to wake it", async () => {
    const r = await run({ "no-wake": true }, false)
    expect(r.asked).toEqual([{ wake: false, admit: true }])
    expect(r.code).toBe(255)
    expect(r.said).toContain("api is asleep (--no-wake): `sbx up api` wakes it")
  })

  test("SBX_SSH_NO_WAKE=1 is the same; without either it wakes", async () => {
    expect((await run({}, false, "1")).asked).toEqual([{ wake: false, admit: true }])
    const woken = await run({}, false)
    expect(woken.asked).toEqual([{ wake: true, admit: true }])
    expect(woken.code).toBe("api did not wake")
  })
})

describe("ephemeralConnectTokens providers (such as Nitro)", () => {
  test("skip pre-minting connectToken during bootEvent and ready while still writing ssh config and starting forwarder", async () => {
    const prevRepo = process.env.SBX_REPO
    process.env.SBX_REPO = "off"
    try {
      const started: Array<{ profile: string; sandbox: string; args?: string[]; proxy?: string }> = []
      const plugin = ssh({}, { startForwarder: (profile, sandbox, args, proxy) => void started.push({ profile, sandbox, args, proxy }), reachable: async () => true })
      const baseCtx = context()
      const ephCtx: SandboxContext = {
        ...baseCtx,
        provider: { ...baseCtx.provider, ephemeralConnectTokens: true },
        sandbox: { ...baseCtx.sandbox, firstBoot: true },
      }
      plugin.register!(ephCtx)
      await plugin.guest!(ephCtx)

      let tokens = 0
      const inst: Instance = {
        ...instance(),
        connectToken: async () => (tokens++, { url: "http://127.0.0.1:40001", token: "port-forward" }),
      }
      await plugin.bootEvent!(ephCtx, inst, "created", { pair: true, open: false })
      await plugin.bootEvent!(ephCtx, inst, "ssh:ready", { pair: true, open: false })
      await plugin.ready!(ephCtx, inst, { pair: true, open: false })

      expect(tokens).toBe(0)
      expect(started).toHaveLength(1)
      expect(existsSync(paths.tokenPath("api"))).toBe(false)
      expect(readFileSync(paths.configPath(), "utf8")).toContain(`Host ${hostAlias("api")}\n`)
    } finally {
      if (prevRepo === undefined) delete process.env.SBX_REPO
      else process.env.SBX_REPO = prevRepo
    }
  })

  test("C1: shared ssh and github plugin instances stay isolated across concurrent ALS users", async () => {
    const sshPlugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
    const reg = registry()
    const base = context({ reg })
    sshPlugin.register!(base)

    const ran = await Promise.all(
      [
        { user: "alice", key: "ssh-ed25519 AAAA alice@m", gitName: "Alice", delay: 15, admit: true },
        { user: "bob", key: "ssh-ed25519 BBBB bob@m", gitName: "Bob", delay: 5, admit: false },
      ].map(({ user, key, gitName, delay, admit }) =>
        runWithServedContext({ served: true, user, person: { key, gitName } }, async () => {
          const userBefore = reg.network!.ssh!.user
          await Bun.sleep(delay)
          const contrib = admit ? (sshPlugin.guest!({ ...base, sandbox: { ...base.sandbox, name: "box-c1" } }) as GuestContribution) : undefined
          const calls: Call[] = []
          await sshPlugin.admit!({ ...base, sandbox: { ...base.sandbox, name: "box-c1" } }, instance(calls))
          return { userBefore, userAfter: reg.network!.ssh!.user, initFile: contrib?.files!.find((f) => f.path === "/run/sbx/ssh/init-person")!.content, calls }
        }),
      ),
    )
    expect([ran[0]!.userBefore, ran[0]!.userAfter, ran[0]!.initFile!.startsWith("alice\nssh-ed25519 AAAA alice@m"), ran[0]!.calls]).toEqual(["alice", "alice", true, []])
    expect([ran[1]!.userBefore, ran[1]!.userAfter, ran[1]!.calls]).toEqual([
      "bob",
      "bob",
      [expect.objectContaining({ command: expect.stringContaining("person.sh 'bob'"), stdin: expect.stringContaining("ssh-ed25519 BBBB bob@m") })],
    ])

    const secrets = new Map<string, Record<string, string>>([
      [personSecret("alice"), { SBX_GH_TOKEN_ALICE: "tok-a", SBX_GH_LOGIN_ALICE: "alice-gh" }],
      [personSecret("bob"), { SBX_GH_TOKEN_BOB: "tok-b", SBX_GH_LOGIN_BOB: "bob-gh" }],
    ])
    const ghReg = registry()
    const ghBase = context({ reg: ghReg, secrets, owner: "alice" })
    github({ perPerson: true }, { token: () => "", login: async () => "" }).register!(ghBase)
    // Whoever brings it up, the edge gets the maker's token and no one else's: a sandbox acts as its maker.
    const [secAlice, secBob] = await Promise.all([
      runWithServedContext({ served: true, user: "alice" }, () => ghReg.edge.secrets[0]!(ghBase.sandbox, false)),
      runWithServedContext({ served: true, user: "bob" }, () => ghReg.edge.secrets[0]!(ghBase.sandbox, false)),
    ])
    expect([secAlice, secBob]).toEqual([[personSecret("alice")], [personSecret("alice")]])
  })

  test("github gives the edge no one's token on admit: a sandbox acts as its maker only", () => {
    expect(github({ perPerson: true }, { token: () => "gho_test_token_123", login: async () => "octocat" }).admit).toBeUndefined()
  })

  test("beforeSleep stops forwarder/lender/token files when local, skips under served(), and connect() restarts unreachable forwarders", async () => {
    const prevRepo = process.env.SBX_REPO
    process.env.SBX_REPO = "off"
    const sleepers: ReturnType<typeof spawn>[] = []
    const spawnSleeper = () => { const c = spawn("sleep", ["30"]); sleepers.push(c); return c }
    try {
      const [fwdChild, lendChild, sleeperAlive, sleeperDead] = [spawnSleeper(), spawnSleeper(), spawnSleeper(), spawnSleeper()]
      for (const dir of ["forward", "lend", "tokens"]) mkdirSync(join(sshDir(), dir), { recursive: true, mode: 0o700 })
      writeJson(paths.pidPath("sleepy"), { pid: fwdChild.pid })
      writeJson(paths.lendPidPath("sleepy"), { pid: lendChild.pid })
      writeJson(paths.tokenPath("sleepy"), { url: "https://x", token: "t", header: "h" })

      const plugin = ssh({}, { startForwarder: () => {}, reachable: async () => true })
      const ctx = context({ name: "sleepy" })
      await runWithServedContext({ served: true, user: "alice" }, () => plugin.beforeSleep!(ctx, instance()))
      expect(existsSync(paths.pidPath("sleepy")) && existsSync(paths.tokenPath("sleepy"))).toBe(true)

      await plugin.beforeSleep!(ctx, instance())
      expect([existsSync(paths.pidPath("sleepy")), existsSync(paths.lendPidPath("sleepy")), existsSync(paths.tokenPath("sleepy"))]).toEqual([false, false, false])
      await Promise.all([fwdChild, lendChild].map((c) => new Promise((r) => c.once("exit", r))))

      const started: string[] = []
      const ctx2 = context({ name: "conn-test" })
      writeJson(paths.pidPath("conn-test"), { pid: sleeperAlive.pid })
      await plugin.ready!(ctx2, instance(), { pair: false, open: false })
      expect(started).toEqual([])
      expect(existsSync(paths.pidPath("conn-test"))).toBe(true)

      writeJson(paths.pidPath("conn-test"), { pid: sleeperDead.pid })
      const exitP = new Promise<void>((r) => sleeperDead.once("exit", () => r()))
      let calls = 0
      await ssh({}, { startForwarder: (_p, s) => void started.push(s), reachable: async () => ++calls > 1 }).ready!(ctx2, instance(), { pair: false, open: false })
      await exitP
      expect(started).toEqual(["conn-test"])
    } finally {
      for (const c of sleepers) try { c.kill("SIGKILL") } catch {}
      if (prevRepo === undefined) delete process.env.SBX_REPO
      else process.env.SBX_REPO = prevRepo
    }
  })

  test("connect() skips HTTP reachability check on pair-only (--no-open) or wait:false clients, and checks on open:true with default wait", async () => {
    const probed: string[] = []
    const plugin = ssh({}, { startForwarder: () => {}, reachable: async (url) => (probed.push(url), true) })

    // { pair: true, open: false } does not wait for client HTTP reachability.
    const pairNoOpen = context({ name: "pair-no-open" })
    plugin.register!(pairNoOpen)
    await plugin.ready!(pairNoOpen, instance(), { pair: true, open: false })
    expect(probed).toEqual([])

    // wait: false clientPorts entry is skipped even when { pair: false, open: true }.
    const noWait = context({ name: "no-wait", reg: { ...registry(), clientPorts: [{ name: "t3", port: 3773, wait: false }] } })
    plugin.register!(noWait)
    await plugin.ready!(noWait, instance(), { pair: false, open: true })
    expect(probed).toEqual([])

    // Default wait (undefined) still checks reachability when { pair: false, open: true }.
    const withOpen = context({ name: "with-open" })
    plugin.register!(withOpen)
    await plugin.ready!(withOpen, instance(), { pair: false, open: true })
    expect(probed).toHaveLength(1)
  })
})

describe("the forwarder, a shell that runs ssh and asks sbx only between two connections", () => {
  /** A machine with its own state, a stand-in `ssh` and a stand-in `sbx`, in a directory whose name needs quoting. */
  const machine = (sbx: string) => {
    const dir = mkdtempSync(join(tmpdir(), "sbx it's $HOME-"))
    const [pid, next, calls] = [join(dir, "api.pid"), join(dir, "api.next"), join(dir, "calls")]
    writeFileSync(calls, "")
    const command = ["sh", "-c", `echo "$*" >> "$CALLS"; ${sbx}`, "sbx"]
    const start = () => {
      const child = spawn("/bin/sh", [join(import.meta.dir, "../src/plugins/ssh/forward.sh"), pid, next, ...command, "ssh-forward", "api"], { detached: true, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CALLS: calls } })
      let said = ""
      child.stdout!.on("data", (d) => (said += d))
      child.stderr!.on("data", (d) => (said += d))
      const ended = new Promise<number | null>((r) => child.once("exit", (code) => r(code)))
      return { child, ended, said: () => said }
    }
    return { dir, pid, next, calls: () => readFileSync(calls, "utf8").split("\n").filter(Boolean), start }
  }
  const until = async (what: () => boolean, ms = 8000) => {
    for (const end = Date.now() + ms; !what() && Date.now() < end; ) await Bun.sleep(20)
    expect(what()).toBe(true)
  }
  const running = (pid: number) => {
    try {
      // One that ended and was not collected yet is over too.
      process.kill(pid, 0)
      return !spawnSync("ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8" }).stdout.trim().startsWith("Z")
    } catch {
      return false
    }
  }

  test("connects as sbx up said, with every argument as it was, holds the pid file, and starts no sbx", async () => {
    const m = machine("exit 1")
    const seen = join(m.dir, "seen")
    const odd = ["-o", "ProxyCommand=env 'A=it'\\''s $HOME `x`' sbx", "a\nb", ""]
    writeNext(m.next, { summary: "web to 127.0.0.1:3010, it's", command: ["sh", "-c", `printf '%s\\0' "$@" > "$0.part"; mv "$0.part" "$0"; exec sleep 30`, seen, ...odd] })
    const f = m.start()
    await until(() => existsSync(seen))
    expect(readFileSync(seen, "utf8").split("\0").slice(0, -1)).toEqual(odd)
    expect(JSON.parse(readFileSync(m.pid, "utf8"))).toEqual({ pid: f.child.pid! })
    expect(f.said()).toMatch(/^\d{4}-\d\d-\d\dT[\d:]{8}Z forwarding web to 127\.0\.0\.1:3010, it's\n$/)
    expect([existsSync(m.next), m.calls()]).toEqual([false, []])
    process.kill(-f.child.pid!, "SIGTERM")
    expect(await f.ended).toBe(0)
    expect(existsSync(m.pid)).toBe(false)
  })

  test("a second one leaves the first alone; ended by its pid alone, it takes its ssh with it", async () => {
    const m = machine("exit 1")
    const ssh = join(m.dir, "ssh")
    writeNext(m.next, { summary: "x", command: ["sh", "-c", `echo $$ > '${ssh.replaceAll("'", `'\\''`)}'; exec sleep 30`] })
    const first = m.start()
    await until(() => existsSync(ssh) && readFileSync(ssh, "utf8").endsWith("\n"))
    expect(await m.start().ended).toBe(0)
    expect(JSON.parse(readFileSync(m.pid, "utf8")).pid).toBe(first.child.pid)
    first.child.kill("SIGTERM")
    await first.ended
    await until(() => !running(Number(readFileSync(ssh, "utf8"))))
    expect(existsSync(m.pid)).toBe(false)
  })

  test("of many started at once, one stays; the pid file of one that is over holds nobody up", async () => {
    const over = spawn("true")
    await new Promise((r) => over.once("exit", r))
    for (const left of [undefined, over.pid]) {
      const m = machine("exit 1")
      if (left) writeJson(m.pid, { pid: left })
      const word = { summary: "x", command: ["sleep", "30"] }
      writeNext(m.next, word)
      const first = m.start()
      // After a stale file they start one after the other: it is given back in two steps.
      if (left) await until(() => first.said().includes("forwarding"))
      const all = [first, ...Array.from({ length: 11 }, () => m.start())]
      await until(() => all.filter((f) => f.child.exitCode === null).length === 1)
      const [stays] = all.filter((f) => f.child.exitCode === null)
      await Bun.sleep(100)
      expect(JSON.parse(readFileSync(m.pid, "utf8"))).toEqual({ pid: stays!.child.pid! })
      expect(readdirSync(m.dir).filter((f) => f.includes("tmp-"))).toEqual([])
      process.kill(-stays!.child.pid!, "SIGTERM")
      await stays!.ended
    }
  }, 20_000)

  test("another forwarder's pid file is not taken away", async () => {
    const m = machine("exit 1")
    writeNext(m.next, { summary: "x", command: ["sleep", "30"] })
    const f = m.start()
    await until(() => f.said().includes("forwarding"))
    writeJson(m.pid, { pid: process.pid })
    process.kill(-f.child.pid!, "SIGTERM")
    await f.ended
    expect(JSON.parse(readFileSync(m.pid, "utf8"))).toEqual({ pid: process.pid })
  })

  test("without a word from sbx up it asks sbx, connects, and is over when the sandbox sleeps", async () => {
    // The first answer is a connection that lasts, the next one "asleep".
    const m = machine(`if [ -e "$CALLS.2" ]; then echo asleep=1 > "$SBX_FORWARD_NEXT"; else : > "$CALLS.2"; echo 'summary=web; connection() { exec sleep 0.2; }' > "$SBX_FORWARD_NEXT"; fi; echo "a configuration that prints; exit 7"`)
    const f = m.start()
    await until(() => f.said().includes("ssh ended (exit 0)"))
    expect(m.calls()).toEqual(["ssh-forward api"])
    expect(await f.ended).toBe(0)
    expect(m.calls()).toEqual(["ssh-forward api", "ssh-forward api"])
    expect([existsSync(m.pid), existsSync(m.next)]).toEqual([false, false])
  }, 20_000)

  test("a forwarder of an earlier sbx can load this one: nothing is asked of fast.ts that it did not have", () => {
    // What fast.ts exported in v0.5.113, whose forwarders have it loaded when a checkout is updated under them.
    const had = ["sshDir", "keyPath", "configPath", "hostsPath", "portsPath", "tokenPath", "pidPath", "logPath", "lendPidPath", "lendLogPath", "hostAlias", "knownAsleep", "noteAsleep", "noteAwake", "readJson", "writeJson", "alive", "forwarderPid", "lenderPid", "cachedToken", "secondsLeft", "carry", "tryCachedProxy"]
    for (const file of ["index.ts", "forward.ts"]) {
      const source = readFileSync(join(import.meta.dir, "../src/plugins/ssh", file), "utf8")
      const names = source.match(/import \{([^}]*)\} from "\.\/fast\.ts"/)![1]!.split(",").map((name) => name.trim()).filter((name) => name && !name.startsWith("type "))
      expect(names.filter((name) => !had.includes(name))).toEqual([])
    }
  })

  test("an older sbx, which leaves no word, becomes the forwarder itself under the same pid", async () => {
    const m = machine(`[ -n "$SBX_FORWARD_NEXT" ] || { echo "itself $$"; exec sleep 30; }`)
    const f = m.start()
    await until(() => f.said().includes("itself"))
    expect(f.said()).toBe(`itself ${f.child.pid}\n`)
    process.kill(-f.child.pid!, "SIGTERM")
    await f.ended
  })

  test("sbx leaves word how to connect, or that the sandbox sleeps, and is gone; the pid file stays the shell's", async () => {
    const forward = ssh().commands!.find((c) => c.name === "ssh-forward")!
    const word = join(mkdtempSync(join(tmpdir(), "sbx-next-")), "api.next")
    writeJson(paths.pidPath("word"), { pid: process.pid })
    writeJson(paths.portsPath(), { word: { clients: { t3: 37731 }, ports: { web: 3011 } } })
    const ctx = context({ name: "word", ports: [{ name: "web", port: 3010 }] })
    const ask = async (opened: unknown) => {
      process.env.SBX_FORWARD_NEXT = word
      const code = await forward.run({ profile: ctx.profile, open: async () => opened } as unknown as CommandContext, { values: {}, positionals: ["word"] })
      expect([code, process.env.SBX_FORWARD_NEXT]).toEqual([0, undefined])
      return readFileSync(word, "utf8")
    }
    const text = await ask({ ctx, instance: instance() })
    expect(text).toStartWith("summary='t3 to 127.0.0.1:37731, web to 127.0.0.1:3011'\nconnection() { exec 'ssh' '-F' ")
    expect(text).toContain("'-L' '127.0.0.1:37731:127.0.0.1:3773' '-L' '127.0.0.1:3011:127.0.0.1:3010' 'sbx-word'; }\n")
    expect(text).not.toContain("SBX_FORWARD_NEXT")
    expect(spawnSync("sh", ["-n"], { input: text }).status).toBe(0)
    expect(await ask(null)).toBe("asleep=1\n")
    expect(JSON.parse(readFileSync(paths.pidPath("word"), "utf8"))).toEqual({ pid: process.pid })
    rmSync(paths.pidPath("word"))
  })

  test("sbx up starts it for real: ssh is run by a shell, not by an sbx that waits, and sleep ends both", async () => {
    const bin = mkdtempSync(join(tmpdir(), "sbx-fake-ssh-"))
    writeFileSync(join(bin, "ssh"), `#!/bin/sh\necho "$$ $PPID $*" > '${bin}/ran.part'; mv '${bin}/ran.part' '${bin}/ran'; exec sleep 30\n`, { mode: 0o755 })
    const before = process.env.PATH
    process.env.PATH = `${bin}:${before}`
    try {
      const plugin = ssh({}, { reachable: async () => true })
      const ctx = context({ name: "real", ports: [{ name: "web", port: 3010 }] })
      plugin.register!(ctx)
      await plugin.ready!(ctx, instance(), { pair: false, open: false })
      await until(() => existsSync(join(bin, "ran")))
      const [pid, parent, ...args] = readFileSync(join(bin, "ran"), "utf8").trim().split(" ")
      expect(JSON.parse(readFileSync(paths.pidPath("real"), "utf8"))).toEqual({ pid: Number(parent) })
      expect(spawnSync("ps", ["-o", "args=", "-p", parent!], { encoding: "utf8" }).stdout).toContain("forward.sh")
      expect(args.join(" ")).toContain("ssh-proxy 'real' --no-wake")
      await plugin.beforeSleep!(ctx, instance())
      await until(() => !running(Number(pid)) && !running(Number(parent)))
      expect(existsSync(paths.pidPath("real"))).toBe(false)
    } finally {
      process.env.PATH = before
    }
  })
})
