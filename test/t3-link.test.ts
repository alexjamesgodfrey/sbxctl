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
    edge: { domains: [], hosts: [], secrets: [] }, network: o.network ?? sshNetwork,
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
    expect(commands[0]).toBe(`t3 'environment' 'link' '${S3}' '--pairing-code' 'C0DE' '--access' 'auto' --base-dir /root/.t3`)
  })
})
