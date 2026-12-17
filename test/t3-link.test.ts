/**
 * The t3-link plugin. No T3 is run: the T3 server that keeps links is a fake with the CLI's
 * answers (`t3 environment list|link|unlink`), the sandbox answers the ticket script with a fake
 * environment, and which addresses answer is a set the test changes.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { CommandContext, Instance, NetworkInfo, Registry, SandboxContext } from "../src/core/plugin.ts"
import { t3Link } from "../src/plugins/t3-link/index.ts"
import { link, type Link, type Linker, sandboxLinker, TICKET_SCRIPT } from "../src/plugins/t3-link/link.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-t3-link-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const S3 = "https://prod-abc.example.com"
const FORWARD = "http://127.0.0.1:37768"
const DAY = 24 * 3600 * 1000

/** A T3 server keeping links, as its CLI answers. */
const fakeT3 = (answering: Set<string>, idOf: () => string) => {
  const links = new Map<string, Link>()
  const calls: string[][] = []
  let now = Date.parse("2026-12-14T00:00:00Z")
  const linker: Linker & { present: () => boolean } = {
    name: "T3 Code on this machine",
    present: () => true,
    t3: async (args) => {
      calls.push([...args])
      const [, verb] = args
      if (verb === "list") return { code: 0, stdout: JSON.stringify([...links.values()].map((l) => ({ ...l, status: l.urls.some((u) => answering.has(u)) ? "reachable" : "unreachable" }))), stderr: "" }
      if (verb === "unlink") return links.delete(args[2]!) ? { code: 0, stdout: "", stderr: "" } : { code: 1, stdout: "", stderr: "ERROR\n  This environment is not linked to that." }
      if (verb === "link") {
        const primary = args[2]!
        const rest = args.flatMap((a, i) => (args[i - 1] === "--url" ? [a] : []))
        const access = args[args.indexOf("--access") + 1]!
        if (!answering.has(primary)) return { code: 1, stdout: "", stderr: `\nERROR\n  ${primary} did not answer (ENOTFOUND).` }
        const id = idOf()
        const current = links.get(id)
        if (current && !current.urls.includes(primary)) return { code: 1, stdout: "", stderr: `\nERROR\n  ${primary} answers as sbx-api, which is already linked at another address. If sbx-api moved, forget that link first.` }
        links.set(id, { environmentId: id, label: "sbx-api", urls: [primary, ...rest], access, expiresAt: new Date(now + 30 * DAY).toISOString(), status: "reachable" })
        return { code: 0, stdout: `Linked sbx-api (${id}) with ${access} access.\n`, stderr: "" }
      }
      return { code: 2, stdout: "", stderr: "unknown" }
    },
  }
  return { linker, links, calls, tick: (ms: number) => (now += ms) }
}

/** A sandbox whose T3 server is environment `id`, counting the tickets minted in it. */
const sandbox = (id: () => string) => {
  const minted: string[] = []
  const instance = {
    id: "i-1",
    exec: async (command: string) => {
      if (!command.includes("t3 auth pairing create")) return { code: 1, stdout: "", stderr: "unexpected" }
      minted.push(command)
      return { code: 0, stdout: `${JSON.stringify({ environmentId: id(), label: "sbx-api", pairingCode: `CODE${minted.length}`, expiresAt: "2026-12-14T00:05:00Z" })}\n`, stderr: "" }
    },
  } as unknown as Instance
  return { instance, minted }
}

const sshNetwork: NetworkInfo = { kind: "ssh", hostname: (s) => `sbx-${s}`, url: async () => FORWARD, clientUrl: async () => FORWARD }

let machines = 0
const machine = (o: { s3?: () => string | undefined; network?: NetworkInfo; id?: () => string; answering?: string[]; open?: boolean } = {}) => {
  const answering = new Set(o.answering ?? [S3, FORWARD])
  let envId = "env-1"
  const id = o.id ?? (() => envId)
  const t3 = fakeT3(answering, id)
  const box = sandbox(id)
  const said: string[] = []
  const recordPath = join(TMP, `machine-${++machines}`, "links.json")
  const registry: Registry = {
    agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }],
    clientAddresses: o.s3 === undefined ? [{ name: "t3", url: async () => S3 }] : [{ name: "t3", url: async () => o.s3!() }],
    edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, network: o.network ?? sshNetwork,
  }
  const plugin = t3Link({}, { linker: { ...t3.linker, ownUrls: async () => [FORWARD] }, recordPath, answersAs: async (url, wanted) => answering.has(url) && id() === wanted })
  const ctx = (name = "api"): SandboxContext =>
    ({
      profile: { name: "team", base: "team", dir: TMP, providerDir: TMP, flags: "-p team" },
      settings: {},
      provider: {},
      registry,
      say: (m: string) => void said.push(m),
      sandbox: { name, repo: null, branch: null, workdir: "/work", repos: [], extraRepos: [], firstBoot: false, kind: "dev", owner: "" },
      state: { get: () => ({}), set: () => {} },
      local: { get: () => ({}), set: () => {} },
      planning: false,
    }) as unknown as SandboxContext
  const ready = (name = "api") => plugin.ready!(ctx(name), box.instance, { pair: false, open: o.open ?? true })
  const record = () => (existsSync(recordPath) ? JSON.parse(readFileSync(recordPath, "utf8")) : {})
  return { plugin, ctx, ready, said, record, t3, box, answering, setId: (v: string) => (envId = v), registry }
}

describe("on this machine, at sbx up", () => {
  test("links with S3 Connect's address first and this machine's forward after, at full access, and notes it", async () => {
    const m = machine()
    await m.ready()
    const made = m.t3.links.get("env-1")!
    expect(made.urls).toEqual([S3, FORWARD])
    expect(made.access).toBe("full-access")
    expect(m.record()["team/api"]).toMatchObject({ environmentId: "env-1", sandbox: "api", global: true })
    expect(m.said.join("\n")).toContain("linked T3 Code here to api (full-access)")
  })

  test("a link that answers at its S3 address is left alone: no ticket is minted", async () => {
    const m = machine()
    await m.ready()
    await m.ready()
    expect(m.box.minted.length).toBe(1)
  })

  test("the forward answering does not hide an S3 address that stopped: it is linked again, the old link forgotten first", async () => {
    const m = machine()
    await m.ready()
    m.answering.delete(S3)
    const moved = "https://prod-new.example.com"
    m.answering.add(moved)
    m.registry.clientAddresses = [{ name: "t3", url: async () => moved }]
    await m.ready()
    expect(m.box.minted.length).toBe(2)
    expect(m.t3.links.get("env-1")!.urls).toEqual([moved, FORWARD])
    expect(m.t3.calls.some((c) => c[1] === "unlink")).toBe(true)
  })

  test("the first address not answering yet (a new tunnel): the pairing goes through the next, and both are kept", async () => {
    const m = machine({ answering: [FORWARD] })
    await m.ready()
    expect(m.t3.links.get("env-1")!.urls).toEqual([FORWARD, S3])
  })

  test("a sandbox with a new T3 server (a fresh one each wake): the old server's link goes", async () => {
    const m = machine()
    await m.ready()
    m.setId("env-2")
    await m.ready()
    expect([...m.t3.links.keys()]).toEqual(["env-2"])
    expect(m.record()["team/api"].environmentId).toBe("env-2")
  })

  test("a link at another access than t3_link.access is made again at that one", async () => {
    const m = machine()
    await m.ready()
    const link = m.t3.links.get("env-1")!
    m.t3.links.set("env-1", { ...link, access: "read-only" })
    await m.ready()
    expect(m.box.minted.length).toBe(2)
    expect(m.t3.links.get("env-1")!.access).toBe("full-access")
  })

  test("--no-open leaves T3 Code alone", async () => {
    const m = machine({ open: false })
    await m.ready()
    expect(m.box.minted.length).toBe(0)
    expect(m.t3.links.size).toBe(0)
  })

  test("without S3 Connect and with ssh only, the forward is the address", async () => {
    const m = machine()
    m.registry.clientAddresses = []
    await m.ready()
    expect(m.t3.links.get("env-1")!.urls).toEqual([FORWARD])
    expect(m.record()["team/api"].global).toBe(false)
  })

  test("a failure is said, never thrown: sbx up goes on", async () => {
    const m = machine({ answering: [] })
    await m.ready()
    expect(m.said.join("\n")).toContain("T3 Code here is not linked to api")
    expect(m.said.join("\n")).toContain("sbx t3-link add api")
  })

  test("removing a sandbox unlinks it here, all at once in finish", async () => {
    const m = machine()
    await m.ready("api")
    await m.ready("web")
    await m.plugin.removed!(m.ctx("api"))
    await m.plugin.removed!(m.ctx("web"))
    await m.plugin.finish!(m.ctx("api") as never)
    expect(m.t3.links.size).toBe(0)
    expect(m.record()).toEqual({})
  })
})

describe("the ticket", () => {
  const command = (m: ReturnType<typeof machine>, name: string) => m.plugin.commands!.find((c) => c.name === name)!
  const commandCtx = (m: ReturnType<typeof machine>, awake = true) =>
    ({ ...m.ctx(), open: async () => (awake ? { ctx: m.ctx(), instance: m.box.instance } : null) }) as unknown as CommandContext

  test("is an operation of the control plane, with its output described", () => {
    const ticket = command(machine(), "t3-link ticket")
    expect(ticket.remote).toBe(true)
    expect(ticket.sandbox).toBeUndefined()
    expect((ticket.output as { required: string[] }).required).toContain("pairingCode")
  })

  test("has the addresses any machine reaches, S3 Connect's first, and never this machine's forward", async () => {
    const m = machine()
    const out: string[] = []
    const log = console.log
    console.log = (s: string) => void out.push(s)
    try {
      await command(m, "t3-link ticket").run(commandCtx(m), { values: { json: true }, positionals: ["api"] })
    } finally {
      console.log = log
    }
    const ticket = JSON.parse(out.join(""))
    expect(ticket).toMatchObject({ sandbox: "api", profile: "team", environmentId: "env-1", urls: [S3], pairingCode: "CODE1", access: "full-access" })
  })

  test("a tailnet that publishes the sandbox adds its address after S3 Connect's", async () => {
    const tailnet: NetworkInfo = { kind: "tailscale", hostname: (s) => s, url: async (s) => `https://${s}.example.ts.net` }
    const m = machine({ network: tailnet })
    const out: string[] = []
    const log = console.log
    console.log = (s: string) => void out.push(s)
    try {
      await command(m, "t3-link ticket").run(commandCtx(m), { values: { json: true }, positionals: ["api"] })
    } finally {
      console.log = log
    }
    expect(JSON.parse(out.join("")).urls).toEqual([S3, "https://api.example.ts.net"])
  })

  test("a sleeping sandbox is refused, saying how to wake it without opening apps", async () => {
    const m = machine()
    await expect(command(m, "t3-link ticket").run(commandCtx(m, false), { values: {}, positionals: ["api"] }) as Promise<unknown>).rejects.toThrow("--no-open")
  })

  test("asks the sandbox's T3 to accept links, and mints a code with only the scopes a link needs", () => {
    expect(TICKET_SCRIPT).toContain(".linkedEnvironmentsEnabled = true")
    expect(TICKET_SCRIPT).toContain("--ttl 5m")
    for (const scope of ["orchestration:read", "orchestration:operate", "settings:write", "source-control:write"]) expect(TICKET_SCRIPT).toContain(`--scope ${scope}`)
    expect(TICKET_SCRIPT).not.toContain("terminal:")
  })
})

describe("another sandbox as the linker", () => {
  test("runs the same t3 commands there, on its own data", async () => {
    const commands: string[] = []
    const other = { exec: async (c: string) => (commands.push(c), c.includes("'list'") ? { code: 0, stdout: `[{"environmentId":"env-9","urls":["${S3}"],"access":"auto","expiresAt":"x","status":"reachable","label":"sbx-api"}]`, stderr: "" } : { code: 0, stdout: "Linked sbx-api (env-9)", stderr: "" }) } as unknown as Instance
    const made = await link(sandboxLinker("worker", other), { sandbox: "api", profile: "team", environmentId: "env-9", label: "sbx-api", urls: [S3], pairingCode: "C0DE", expiresAt: "", access: "full-access" }, "auto")
    expect(made.environmentId).toBe("env-9")
    expect(commands[0]).toContain(".linkedEnvironmentsEnabled = true")
    expect(commands[0]).toEndWith(`t3 'environment' 'link' '${S3}' '--pairing-code' 'C0DE' '--access' 'auto' --base-dir /root/.t3`)
  })
})

describe("links between two sandboxes", () => {
  /** A profile of sandboxes, each with its own T3 server: `api` is linked to, `boss` links. */
  const profile = (o: { sandboxes?: boolean; s3?: boolean; awake?: string[]; access?: "read-only" } = {}) => {
    const answering = new Set([S3])
    const target = sandbox(() => "env-api")
    const boss = fakeT3(answering, () => "env-api")
    const execs: string[] = []
    const bossInstance = {
      id: "i-boss",
      exec: async (command: string) => {
        execs.push(command)
        return boss.linker.t3([...command.slice(command.lastIndexOf("t3 '")).matchAll(/'([^']*)'/g)].map((m) => m[1]!))
      },
    } as unknown as Instance
    const states = new Map<string, Record<string, unknown>>([["boss", {}], ["api", {}]])
    const awake = new Set(o.awake ?? ["boss", "api"])
    const said: string[] = []
    const registry: Registry = {
      agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }],
      clientAddresses: o.s3 === false ? [] : [{ name: "t3", url: async () => S3 }],
      edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, network: sshNetwork,
    }
    const sctx = (name: string) =>
      ({
        profile: { name: "team", base: "team", dir: TMP, providerDir: TMP, flags: "-p team" },
        registry,
        say: (m: string) => void said.push(m),
        sandbox: { name },
        state: { get: () => states.get(name) ?? {}, set: (patch: Record<string, unknown>) => void states.set(name, { ...states.get(name), ...patch }) },
        local: { get: () => ({}), set: () => {} },
      }) as unknown as SandboxContext
    const ctx = {
      ...sctx("boss"),
      open: async (name: string) => (awake.has(name) && states.has(name) ? { ctx: sctx(name), instance: name === "boss" ? bossInstance : target.instance } : null),
      sandboxState: async (name: string) => (states.has(name) ? { sandbox: { name, status: awake.has(name) ? "awake" : "asleep" }, state: states.get(name)! } : null),
      updateState: async (name: string, _what: string, fn: (s: unknown, state: { get: () => Record<string, unknown>; set: (p: Record<string, unknown>) => void }) => unknown) =>
        fn({}, { get: () => states.get(name) ?? {}, set: (patch) => void states.set(name, { ...states.get(name), ...patch }) }),
    } as unknown as CommandContext
    const plugin = t3Link({ sandboxes: o.sandboxes ?? true, desktop: false, ...(o.access ? { access: o.access } : {}) }, { linker: fakeT3(new Set(), () => "x").linker, recordPath: join(TMP, "unused.json") })
    const run = async (name: string, positionals: string[], values: Record<string, unknown> = {}) => {
      const out: string[] = []
      const log = console.log
      console.log = (s: string) => void out.push(s)
      try {
        await plugin.commands!.find((c) => c.name === `t3-link sandbox ${name}`)!.run(ctx, { values: { json: true, ...values }, positionals })
      } finally {
        console.log = log
      }
      return JSON.parse(out.join(""))
    }
    return { plugin, run, boss, execs, states, target, said, awake }
  }

  test("off unless t3_link.sandboxes: no commands for it, and without t3_link.enabled none about this machine", () => {
    const names = (p: ReturnType<typeof t3Link>) => p.commands!.map((c) => c.name)
    expect(names(t3Link({}))).not.toContain("t3-link sandbox add")
    expect(names(profile().plugin)).toEqual(["t3-link sandbox add", "t3-link sandbox rm", "t3-link sandbox ls", "t3-link ticket"])
    for (const c of profile().plugin.commands!) expect(c.remote).toBe(true)
    // A list over MCP comes in pages, by the sandbox each link is to.
    expect(profile().plugin.commands!.find((c) => c.name === "t3-link sandbox ls")!.list).toMatchObject({ items: "links", key: ["sandbox"] })
  })

  test("doctor says when sandboxes have no address another one reaches", async () => {
    const ctx = (clientAddresses: Registry["clientAddresses"]) => ({ registry: { clientAddresses, network: sshNetwork } }) as never
    const doctor = t3Link({ sandboxes: true, desktop: false }).doctor!
    expect(((await doctor(ctx([]))) as unknown as Array<{ level: string }>)[0]!.level).toBe("fix")
    expect(((await doctor(ctx([{ name: "t3", url: async () => S3 }]))) as unknown as Array<{ level: string }>)[0]!.level).toBe("ok")
  })

  test("links FROM's T3 server to NAME's over S3 Connect, at full access, and notes it with FROM", async () => {
    const p = profile()
    const made = await p.run("add", ["boss", "api"])
    expect(made).toMatchObject({ from: "boss", sandbox: "api", environmentId: "env-api", access: "full-access", urls: [S3] })
    expect(p.boss.links.get("env-api")!.urls).toEqual([S3])
    expect(p.states.get("boss")!.to).toMatchObject({ api: { environmentId: "env-api", access: "full-access" } })
    // FROM's T3 server is told to take part in links before it links.
    expect(p.execs.find((c) => c.includes("'link'"))).toContain(".linkedEnvironmentsEnabled = true")
    expect(p.target.minted.length).toBe(1)
  })

  test("--access chooses what FROM's agents may do there", async () => {
    const p = profile()
    expect((await p.run("add", ["boss", "api"], { access: "read-only" })).access).toBe("read-only")
    await expect(p.run("add", ["boss", "api"], { access: "root" })).rejects.toThrow("--access")
  })

  test("both have to be awake, nothing is woken, and a sandbox is not linked to itself", async () => {
    await expect(profile({ awake: ["boss"] }).run("add", ["boss", "api"])).rejects.toThrow("api is asleep")
    await expect(profile({ awake: ["api"] }).run("add", ["boss", "api"])).rejects.toThrow("boss is asleep")
    await expect(profile().run("add", ["api", "api"])).rejects.toThrow("itself")
  })

  test("without an address another sandbox reaches (S3 Connect, a tailnet) it says so and links nothing", async () => {
    const p = profile({ s3: false })
    await expect(p.run("add", ["boss", "api"])).rejects.toThrow("[s3]")
    expect(p.boss.links.size).toBe(0)
  })

  test("ls shows each link and whether it answers; rm takes it away there and from the note", async () => {
    const p = profile()
    await p.run("add", ["boss", "api"])
    expect((await p.run("ls", ["boss"])).links).toEqual([expect.objectContaining({ sandbox: "api", status: "reachable", access: "full-access" })])
    expect(await p.run("rm", ["boss", "api"])).toEqual({ from: "boss", sandbox: "api", environmentId: "env-api", unlinked: true })
    expect(p.boss.links.size).toBe(0)
    expect(p.states.get("boss")!.to).toEqual({})
  })

  test("a NAME removed since shows as gone, and rm still takes its link away", async () => {
    const p = profile()
    await p.run("add", ["boss", "api"])
    p.states.delete("api")
    expect((await p.run("ls", ["boss"])).links[0].status).toBe("gone")
    expect((await p.run("rm", ["boss", "api"])).unlinked).toBe(true)
    expect(p.boss.links.size).toBe(0)
  })

  test("ls of a FROM that sleeps says what sbx noted, without waking it", async () => {
    const p = profile()
    await p.run("add", ["boss", "api"])
    p.awake.delete("boss")
    expect((await p.run("ls", ["boss"])).links[0]).toMatchObject({ sandbox: "api", status: "unknown (boss is asleep)", access: "full-access" })
  })
})
