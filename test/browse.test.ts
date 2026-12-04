/**
 * browse: what the plugin registers, which sandboxes a machine lends its browser to, the proxy in
 * front of a relay, and the command sandboxes get in place of browse. The relay is a local HTTP
 * server; the command runs under this machine's python3 against a socket in a temp directory.
 */
import { afterAll, beforeEach, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir, userInfo } from "node:os"
import { join } from "node:path"
import type { CommandContext, GuestContribution, Instance, ProfileContext, Registry, SandboxContext } from "../src/core/plugin.ts"
import { account } from "../src/core/shared.ts"
import { browse } from "../src/plugins/browse/index.ts"
import { addContext, browseDir, contexts, lendChoice, lends, relayOf, removeContext, setLendChoice, type Relay } from "../src/plugins/browse/local.ts"
import { startProxy } from "../src/plugins/browse/proxy.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-browse-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
// The machine's own relay keeps its files here, for these tests.
const OWN = join(TMP, "own")
process.env.OPENCODE_BROWSER_HOME = OWN
// Where the machine's own relay is looked for unless a test runs one: a port nothing listens on,
// so that a relay this machine really has is never asked.
const NO_RELAY = "9"
process.env.OPENCODE_BROWSER_PORT = NO_RELAY

const registry = (): Registry => ({ agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } })
const context = (o: { name?: string; owner?: string; reg?: Registry; ports?: Array<{ name: string; port: number }> } = {}): SandboxContext =>
  ({
    profile: { name: "team", base: "team", dir: TMP },
    settings: { ports: o.ports ?? [], preview: {} },
    registry: o.reg ?? registry(),
    say: () => {},
    sandbox: { name: o.name ?? "api", kind: "dev", owner: o.owner ?? userInfo().username },
  }) as unknown as SandboxContext

beforeEach(() => {
  rmSync(browseDir(), { recursive: true, force: true })
  rmSync(OWN, { recursive: true, force: true })
})
/** As after `browse install` on this machine: the relay has run, so it has a token. */
const setUp = (token = "relay-secret") => {
  mkdirSync(OWN, { recursive: true })
  writeFileSync(join(OWN, "relay-token"), `${token}\n`)
}

// ---------------------------------------------------------------- a relay

interface Seen {
  readonly method: string
  readonly path: string
  readonly host: string | null
  readonly authorization: string | null
  readonly body: string
}
const PAIRED = [{ id: "c1", name: "Chrome for agents", default: true, connected: true }]
/** What a relay with no browser advises, as browse words it: for the machine it runs on. */
const NOT_PAIRED = 'browse is installed but not paired. Run `browse install` again, or "browse pair".'
const fakeRelay = (token: () => string, port = 0, paired: () => unknown[] = () => PAIRED) => {
  const seen: Seen[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port,
    fetch: async (request) => {
      const url = new URL(request.url)
      const body = request.method === "POST" ? await request.text() : ""
      seen.push({ method: request.method, path: url.pathname, host: request.headers.get("host"), authorization: request.headers.get("authorization"), body })
      if (url.pathname === "/version") return Response.json({ version: "0.1.5" })
      if (request.headers.get("authorization") !== `Bearer ${token()}`) return Response.json({ error: "Missing or invalid browse relay token" }, { status: 401 })
      if (url.pathname === "/instructions") return Response.json({ instructions: "browse drives the user's browser." })
      const connected = paired().length > 0
      const status = { connected, browsers: paired(), nextStep: connected ? null : NOT_PAIRED }
      if (url.pathname === "/extension/status") return Response.json(status)
      if (url.pathname === "/tools/call") {
        const { name } = JSON.parse(body) as { name: string }
        if (name === "status") return Response.json({ content: [{ type: "text", text: JSON.stringify(status) }] })
        if (name === "execute" && !connected) return Response.json({ content: [{ type: "text", text: `Error: ${NOT_PAIRED}\n    at <anonymous> (execute.js:1:241)` }], isError: true })
        if (name === "navigate" && !connected) return Response.json({ content: [{ type: "text", text: NOT_PAIRED }], isError: true })
        if (name === "click") return Response.json({ content: [{ type: "text", text: "no element e9" }], isError: true })
        return Response.json({ content: [{ type: "text", text: `called ${name}` }] })
      }
      return Response.json([{ name: "tabs" }])
    },
  })
  return { port: server.port!, seen, stop: () => server.stop(true) }
}

describe("the plugin", () => {
  test("gives every agent browse's MCP server, and the network a browser to carry", () => {
    const reg = registry()
    const plugin = browse()
    expect(plugin).toMatchObject({ id: "browse", kind: "feature" })
    plugin.register!({ registry: reg } as unknown as ProfileContext)
    expect(reg.mcpServers).toEqual([{ name: "browse", command: "/usr/local/bin/browse", args: ["mcp"] }])
    expect(reg.lends.map((l) => l.name)).toEqual(["browse"])
  })

  test("the sandbox gets the command, and is told whose browser its own agents use", async () => {
    const guest = (await browse({ version: "0.1.5" }).guest!(context({ owner: "Alice Smith" }))) as GuestContribution
    expect(guest.env).toEqual({ SBX_BROWSE_VERSION: "0.1.5", SBX_BROWSE_OWNER: "alice-smith" })
    expect(guest.files!.map((f) => `${f.path} ${f.mode}`)).toEqual(["/run/sbx/browse/browse.py 755"])
    expect(guest.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["boot:browse", "off:browse"])
    // The image has the binary, in a layer after the profile's own; a boot installs it where it is missing.
    const [layer] = browse({ version: "0.1.5" }).image!({} as never)
    expect(layer).toMatchObject({ id: "browse", order: 95 })
    expect(layer!.commands[0]).toContain("OPENCODE_BROWSER_HOME=/opt/browse bash -s -- --no-setup --version 0.1.5")
    expect(browse().image!({} as never)[0]!.commands[0]).not.toContain("--version")
    expect(guest.steps![0]!.script).toContain("install -m 755 /run/sbx/browse/browse.py /usr/local/bin/browse")
  })

  test("refuses settings it can't use, and a network that can't carry a browser", () => {
    expect(() => browse({ lend: "everyone" as never })).toThrow('browse: lend is "own", "all" or "off", not "everyone"')
    expect(() => browse({ context: "My Agents" })).toThrow("browse: context is a name of lowercase letters, digits and dashes")
    expect(() => browse({ version: "1; rm -rf /" })).toThrow("browse: version is a version number")
    const tailnet = { registry: { ...registry(), network: { kind: "tailscale" } } } as unknown as ProfileContext
    expect(() => browse().preflight!(tailnet)).toThrow("browse needs a network that carries what machines lend: [ssh] enabled = true, not tailscale")
    expect(() => browse().preflight!({ registry: { ...registry(), network: { kind: "ssh", relend: () => {} } } } as unknown as ProfileContext)).not.toThrow()
  })
})

describe("which sandboxes a machine lends its browser to", () => {
  const offered = (options: Parameters<typeof browse>[0], ctx: SandboxContext, installed = true) => {
    const reg = registry()
    browse(options, { command: () => (installed ? "/somewhere/browse" : undefined) }).register!({ registry: reg } as unknown as ProfileContext)
    return reg.lends[0]!.offered(ctx)
  }

  test("by default the ones you made, and only once browse is set up here", () => {
    const mine = context({ owner: userInfo().username })
    const theirs = context({ name: "theirs", owner: "someone-else" })
    // Nothing is lent from a machine that was never set up: no browse, or a relay that never ran.
    expect(offered({}, mine)).toBe(false)
    setUp()
    expect(offered({}, mine, false)).toBe(false)
    expect(offered({}, mine)).toBe(true)
    expect(offered({}, theirs)).toBe(false)
    expect(offered({ lend: "all" }, theirs)).toBe(true)
    expect(offered({ lend: "off" }, mine)).toBe(false)
  })

  test("what you said about one sandbox comes before the rule, except that off is off", () => {
    expect(lends("own", "team", "theirs", false)).toBe(false)
    setLendChoice("team", "theirs", true)
    setLendChoice("team", "api", false)
    expect(lendChoice("team", "theirs")).toBe(true)
    expect(lends("own", "team", "theirs", false)).toBe(true)
    expect(lends("own", "team", "api", true)).toBe(false)
    expect(lends("all", "team", "api", false)).toBe(false)
    expect(lends("off", "team", "theirs", false)).toBe(false)
    // The same name in another profile is another sandbox.
    expect(lends("own", "other", "theirs", false)).toBe(false)
    setLendChoice("team", "theirs", undefined)
    expect(lends("own", "team", "theirs", false)).toBe(false)
  })

  test("`sbx up` says where things stand, and removing a sandbox forgets what was said about it", async () => {
    const mine = context()
    const theirs = context({ name: "theirs", owner: "someone-else" })
    const info = (options: Parameters<typeof browse>[0], ctx: SandboxContext) => browse(options, { command: () => "/somewhere/browse" }).info!(ctx, {} as Instance)
    expect(await info({}, mine)).toEqual(["browse: agents in api can use your browser once this machine has it set up (sbx browse setup)"])
    setUp()
    expect(await info({}, mine)).toEqual(["browse: your browser is lent to api (this machine's relay)"])
    expect(await info({}, theirs)).toEqual(["browse: your browser isn't lent to theirs, which is someone-else's (sbx browse attach theirs)"])
    expect(await info({ lend: "off" }, mine)).toEqual([])
    setLendChoice("team", "api", false)
    expect(await info({}, mine)).toEqual(["browse: your browser isn't lent to api, as you said (sbx browse attach api)"])
    await browse().removed!(mine)
    expect(lendChoice("team", "api")).toBeUndefined()
  })

  test("a relay with no browser connected: `sbx up`, attach, status and doctor say what to do about it", async () => {
    setUp()
    let paired: unknown[] = []
    const relay = fakeRelay(() => "relay-secret", 0, () => paired)
    process.env.OPENCODE_BROWSER_PORT = String(relay.port)
    const reg = registry()
    const relent: string[] = []
    reg.network = { kind: "ssh", hostname: (s) => s, url: async () => "", relend: (sandbox) => void relent.push(sandbox) }
    const plugin = browse({}, { command: () => "/somewhere/browse" })
    const said: string[] = []
    const attach = () =>
      plugin.commands!.find((c) => c.name === "browse attach")!.run(
        { profile: { name: "team" }, registry: reg, say: (m: string) => void said.push(m), open: async () => ({}) } as unknown as CommandContext,
        { values: {}, positionals: ["api"] },
      )
    const status = async () => {
      const printed: string[] = []
      const log = console.log
      console.log = (line: string) => void printed.push(line)
      try {
        await plugin.commands!.find((c) => c.name === "browse status")!.run({ registry: reg } as unknown as CommandContext, { values: {}, positionals: [] })
      } finally {
        console.log = log
      }
      return printed.join("\n")
    }
    try {
      // It never had one.
      expect(await plugin.info!(context(), {} as Instance)).toEqual(["browse: this machine's relay is lent to api, but no browser is connected to it right now (pair one: sbx browse pair)"])
      await attach()
      expect(said).toEqual(["your browser is lent to api", "no browser is connected to this machine's relay right now (pair one: sbx browse pair)"])
      expect(await status()).toContain("browsers: none connected (pair one: sbx browse pair)")
      // It has two, and neither is open: browse keeps their names with the relay.
      writeFileSync(join(OWN, "browsers.json"), JSON.stringify({ a: { id: "work", name: "Chrome for agents" }, b: { id: "home", name: "Arc" }, c: {} }))
      const open = "open the one you paired, Chrome for agents or Arc, or pair another: sbx browse pair"
      expect(await plugin.info!(context(), {} as Instance)).toEqual([`browse: this machine's relay is lent to api, but no browser is connected to it right now (${open})`])
      expect(await status()).toContain(`browsers: none connected (${open})`)
      // A closed browser is said, and is nothing that makes the profile unusable.
      expect(await plugin.doctor!({} as ProfileContext)).toEqual([{ level: "info", label: `browse (this machine's relay): no browser connected right now, so sandboxes get none (${open})` }])
      paired = PAIRED
      said.length = 0
      expect(await plugin.info!(context(), {} as Instance)).toEqual(["browse: your browser is lent to api (this machine's relay)"])
      await attach()
      expect(said).toEqual(["your browser is lent to api"])
      expect(relent).toEqual(["api", "api"])
    } finally {
      relay.stop()
      process.env.OPENCODE_BROWSER_PORT = NO_RELAY
    }
  })

  test("status says which sandboxes the browser is lent to right now", async () => {
    setUp()
    const reg = registry()
    let now: string[] = ["api", "web"]
    reg.network = { kind: "ssh", hostname: (s) => s, url: async () => "", lending: () => now }
    const status = browse({}, { command: () => "/somewhere/browse" }).commands!.find((c) => c.name === "browse status")!
    const printed: string[] = []
    const log = console.log
    console.log = (line: string) => void printed.push(line)
    try {
      await status.run({ registry: reg } as unknown as CommandContext, { values: {}, positionals: [] })
      now = []
      await status.run({ registry: reg } as unknown as CommandContext, { values: {}, positionals: [] })
      await status.run({ registry: registry() } as unknown as CommandContext, { values: {}, positionals: [] })
    } finally {
      console.log = log
    }
    expect(printed[0]).toContain("lent to: the sandboxes you made\nlent right now to: api, web")
    expect(printed[1]).toContain("lent right now to: no sandbox")
    expect(printed[2]).not.toContain("lent right now")
  })

  test("a profile that names a context lends that one, once it exists", async () => {
    setUp()
    const mine = context()
    expect(offered({ context: "agents" }, mine)).toBe(false)
    const made = await addContext("agents")
    expect(made).toMatchObject({ context: "agents", home: join(browseDir(), "contexts", "agents") })
    expect(made.env).toMatchObject({ OPENCODE_BROWSER_HOME: made.home, OPENCODE_BROWSER_PORT: String(made.port), OPENCODE_BROWSER_FILE_ROOTS: join(made.home, "files") })
    expect(relayOf("agents").port).toBe(made.port)
    // Its relay has not run yet: nothing to lend.
    expect(offered({ context: "agents" }, mine)).toBe(false)
    writeFileSync(join(made.home, "relay-token"), "context-secret")
    expect(offered({ context: "agents" }, mine)).toBe(true)
    // A second context gets a port of its own; removing one leaves the other.
    const second = await addContext("research")
    expect(second.port).not.toBe(made.port)
    await removeContext("agents")
    expect(Object.keys(contexts())).toEqual(["research"])
    expect(() => relayOf("agents")).toThrow('there is no browse context called "agents"')
  })
})

describe("the proxy a sandbox reaches", () => {
  const start = (relay: Relay, more: Partial<Parameters<typeof startProxy>[0]> = {}) => {
    const logged: string[] = []
    const proxy = startProxy({ relay, sandbox: "api", note: "You are in a sandbox.", log: (m) => void logged.push(m), ensure: async () => false, ...more })
    const ask = (path: string, init?: RequestInit) => fetch(`http://127.0.0.1:${proxy.port}${path}`, { ...init, headers: { Authorization: "Bearer made-up-in-the-sandbox", ...(init?.headers as Record<string, string>) } })
    return { proxy, logged, ask }
  }
  const call = (name: string, args: Record<string, unknown> = {}) => ({ method: "POST", body: JSON.stringify({ name, arguments: args }) })

  test("adds the relay's token and address, which the sandbox has neither of", async () => {
    setUp("relay-secret")
    const relay = fakeRelay(() => "relay-secret")
    const { proxy, ask, logged } = start({ ...relayOf(""), port: relay.port })
    try {
      expect(await (await ask("/tools")).json()).toEqual([{ name: "tabs" }])
      expect(await (await ask("/tools/call", call("snapshot", { tab: 3 }))).json()).toEqual({ content: [{ type: "text", text: "called snapshot" }] })
      expect(relay.seen.map((s) => `${s.method} ${s.path} ${s.host} ${s.authorization}`)).toEqual([
        `GET /tools 127.0.0.1:${relay.port} Bearer relay-secret`,
        `POST /tools/call 127.0.0.1:${relay.port} Bearer relay-secret`,
      ])
      // Tool calls are logged by name, never with what they were given.
      expect(logged).toHaveLength(1)
      expect(logged[0]).toMatch(/^snapshot 200 \d+ ms$/)
    } finally {
      proxy.close()
      relay.stop()
    }
  })

  test("passes on what browse's clients ask, and nothing else", async () => {
    setUp()
    const relay = fakeRelay(() => "relay-secret")
    const { proxy, ask } = start({ ...relayOf(""), port: relay.port })
    try {
      for (const path of ["/version", "/extension/status", "/tools", "/instructions"]) expect((await ask(path)).status).toBe(200)
      for (const [path, init] of [["/extension", {}], ["/pair", { method: "POST", body: "{}" }], ["/tools/call", {}], ["/shutdown", { method: "POST" }]] as const) {
        const refused = await ask(path, init)
        expect(refused.status).toBe(404)
        expect(((await refused.json()) as { error: string }).error).toContain("is not available from a sandbox")
      }
      expect(relay.seen.map((s) => s.path)).toEqual(["/version", "/extension/status", "/tools", "/instructions"])
    } finally {
      proxy.close()
      relay.stop()
    }
  })

  test("tabs an agent opens are labeled with the sandbox, and the agent is told where the browser is", async () => {
    setUp()
    const relay = fakeRelay(() => "relay-secret")
    const { proxy, ask } = start({ ...relayOf(""), port: relay.port })
    try {
      await ask("/tools/call", call("navigate", { url: "https://example.com" }))
      await ask("/tools/call", call("tabs", { action: "new" }))
      await ask("/tools/call", call("navigate", { url: "https://example.com", group: "research" }))
      await ask("/tools/call", call("navigate", { url: "https://example.com/next", tab: 7 }))
      await ask("/tools/call", call("tabs", { action: "list" }))
      expect(relay.seen.map((s) => JSON.parse(s.body).arguments)).toEqual([
        { url: "https://example.com", group: "sbx-api" },
        { action: "new", group: "sbx-api" },
        { url: "https://example.com", group: "research" },
        { url: "https://example.com/next", tab: 7 },
        { action: "list" },
      ])
      expect(await (await ask("/instructions")).json()).toEqual({ instructions: "browse drives the user's browser.\n\nYou are in a sandbox." })
    } finally {
      proxy.close()
      relay.stop()
    }
  })

  test("a relay with no browser: the agent is told whose computer to fix it on, not to run browse's setup here", async () => {
    setUp()
    let paired: unknown[] = []
    const relay = fakeRelay(() => "relay-secret", 0, () => paired)
    const ours = (theirs: string) => `Ask dana to open their browser. (browse there says: ${theirs})`
    const { proxy, ask } = start({ ...relayOf(""), port: relay.port }, { noBrowser: ours })
    const text = async (answer: Response) => ((await answer.json()) as { content: Array<{ text: string }>; isError?: boolean }).content[0]!.text
    try {
      expect(await text(await ask("/tools/call", call("navigate", { url: "https://example.com" })))).toBe(ours(NOT_PAIRED))
      expect(await text(await ask("/tools/call", call("execute", { code: "await page.goto('https://example.com')" })))).toBe(`Error: ${ours(NOT_PAIRED)}\n    at <anonymous> (execute.js:1:241)`)
      // The status tool's result is JSON in a string: the advice in it is replaced all the same.
      expect(JSON.parse(await text(await ask("/tools/call", call("status"))))).toEqual({ connected: false, browsers: [], nextStep: ours(NOT_PAIRED) })
      expect(await (await ask("/extension/status")).json()).toEqual({ connected: false, browsers: [], nextStep: ours(NOT_PAIRED) })
      // Another error, and a call that works without a browser, are the relay's own.
      expect(await text(await ask("/tools/call", call("click", { ref: "e9" })))).toBe("no element e9")
      expect(await text(await ask("/tools/call", call("tabs")))).toBe("called tabs")
      paired = PAIRED
      expect(await (await ask("/extension/status")).json()).toEqual({ connected: true, browsers: PAIRED, nextStep: null })
      expect(await text(await ask("/tools/call", call("navigate", { url: "https://example.com" })))).toBe("called navigate")
      expect(await text(await ask("/tools/call", call("click", { ref: "e9" })))).toBe("no element e9")
    } finally {
      proxy.close()
      relay.stop()
    }
  })

  test("a relay that was set up again has a new token: it is read again", async () => {
    setUp("old-secret")
    let token = "old-secret"
    const relay = fakeRelay(() => token)
    const { proxy, ask } = start({ ...relayOf(""), port: relay.port })
    try {
      expect((await ask("/tools")).status).toBe(200)
      token = "new-secret"
      setUp("new-secret")
      expect((await ask("/tools")).status).toBe(200)
      expect(relay.seen.map((s) => s.authorization)).toEqual(["Bearer old-secret", "Bearer old-secret", "Bearer new-secret"])
    } finally {
      proxy.close()
      relay.stop()
    }
  })

  test("a relay that isn't running is started, and when it won't start the agent is told so", async () => {
    setUp()
    const relay = fakeRelay(() => "relay-secret")
    const port = relay.port
    relay.stop()
    let asked = 0
    let back: ReturnType<typeof fakeRelay> | undefined
    const down = start({ ...relayOf(""), port }, { ensure: async () => (asked++, false) })
    try {
      const refused = await down.ask("/tools")
      expect(refused.status).toBe(503)
      expect(((await refused.json()) as { error: string }).error).toContain("browse's relay isn't running on the machine that lends this sandbox its browser")
      expect(asked).toBe(1)
    } finally {
      down.proxy.close()
    }
    const up = start({ ...relayOf(""), port }, { ensure: async () => ((back = fakeRelay(() => "relay-secret", port)), true) })
    try {
      expect(await (await up.ask("/tools")).json()).toEqual([{ name: "tabs" }])
      expect(back!.seen.map((s) => s.path)).toEqual(["/tools"])
    } finally {
      up.proxy.close()
      back?.stop()
    }
  })

  test("lending starts the proxy for the relay the profile names", async () => {
    setUp()
    const relay = fakeRelay(() => "relay-secret")
    process.env.OPENCODE_BROWSER_PORT = String(relay.port)
    const reg = registry()
    reg.network = { kind: "ssh", hostname: (s) => s, url: async () => "", portUrl: async (_s, _i, port) => `http://localhost:${port.port}` }
    browse({}, { command: () => "/somewhere/browse", ensureRelay: async () => true }).register!({ registry: reg } as unknown as ProfileContext)
    const logged: string[] = []
    const lent = await reg.lends[0]!.open(context({ reg, ports: [{ name: "web", port: 3000 }] }), {} as Instance, (m) => void logged.push(m))
    try {
      expect(logged).toEqual([`this machine's relay at 127.0.0.1:${relay.port}; browsers: Chrome for agents`])
      const told = (await (await fetch(`http://127.0.0.1:${lent!.port}/instructions`)).json()) as { instructions: string }
      expect(told.instructions).toContain(`You are working inside the sandbox "api", and this browser is not in it: it is ${account()}'s browser`)
      expect(told.instructions).toContain("web (port 3000 here) at http://localhost:3000")
      expect(told.instructions).toContain("label a tab they open sbx-api unless you give a group of your own")
      expect(told.instructions).toContain("To upload a file of this sandbox, give `upload` its bytes")
      expect(told.instructions).toContain(`If a tool says that no browser is connected or paired, that is for ${account()} to fix on their own computer: open the browser they paired with browse, or pair one with \`sbx browse pair\``)
      expect(told.instructions).toContain('`browse.navigate({ url, group: "sbx-api" })`')
    } finally {
      await lent!.close()
      relay.stop()
      process.env.OPENCODE_BROWSER_PORT = NO_RELAY
    }
  })
})

// ---------------------------------------------------------------- inside the sandbox

const hasPython = spawnSync("python3", ["--version"]).status === 0
const hasCurl = spawnSync("curl", ["--version"]).status === 0

describe.skipIf(!hasPython || !hasCurl)("browse inside a sandbox", async () => {
  const guest = (await browse().guest!(context())) as GuestContribution
  const wrapper = join(TMP, "browse.py")
  writeFileSync(wrapper, guest.files![0]!.content)
  // Stands in for the real browse: it asks its relay, at the port it was given, and prints the answer.
  const real = join(TMP, "real-browse")
  writeFileSync(
    real,
    [
      "#!/bin/bash",
      'case "$1" in',
      "  version) echo 9.9.9 ;;",
      '  settings) echo "$OPENCODE_BROWSER_AUTOSTART $OPENCODE_BROWSER_AUTO_UPDATE" ;;',
      '  get) curl -s --max-time 5 -w "\\n%{http_code}" "http://127.0.0.1:$OPENCODE_BROWSER_PORT$2" ;;',
      '  call) curl -s --max-time 5 -w "\\n%{http_code}" -X POST -d "$2" "http://127.0.0.1:$OPENCODE_BROWSER_PORT/tools/call" ;;',
      "  fail) exit 7 ;;",
      "esac",
      "",
    ].join("\n"),
  )
  chmodSync(real, 0o755)
  const about = join(TMP, "about.json")
  writeFileSync(about, JSON.stringify({ sandbox: "api", owner: "the-owner" }))
  const me = userInfo().username

  let n = 0
  /** Run the sandbox's browse with `lent` as the directory people's sockets are in. */
  const run = async (args: string[], lent: string) => {
    const child = Bun.spawn(["python3", wrapper, ...args], {
      env: { PATH: process.env.PATH ?? "", SBX_BROWSE_REAL: real, SBX_BROWSE_LENT: lent, SBX_BROWSE_ABOUT: about },
      stdout: "pipe",
      stderr: "pipe",
    })
    const [out, err, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
    return { out: out.trim(), err: err.trim(), code }
  }
  const lentDir = () => {
    // Short: a socket's path has a length limit.
    const dir = mkdtempSync(join(tmpdir(), `sbxl${++n}-`))
    return dir
  }

  test("what browse asks its relay goes to the socket of whoever runs it", async () => {
    const dir = lentDir()
    const seen: string[] = []
    const relay = Bun.serve({
      unix: join(dir, `${me}.sock`),
      fetch: async (request) => {
        const url = new URL(request.url)
        seen.push(`${request.method} ${url.pathname} ${request.method === "POST" ? await request.text() : ""}`.trim())
        return Response.json({ from: "the lent browser", path: url.pathname })
      },
    })
    try {
      expect(await run(["get", "/tools"], dir)).toEqual({ out: '{"from":"the lent browser","path":"/tools"}\n200', err: "", code: 0 })
      expect((await run(["call", '{"name":"tabs"}'], dir)).out).toBe('{"from":"the lent browser","path":"/tools/call"}\n200')
      expect(seen).toEqual(["GET /tools", 'POST /tools/call {"name":"tabs"}'])
      // browse is told there is no relay for it to start or to update here.
      expect((await run(["settings"], dir)).out).toBe("0 off")
      expect((await run(["fail"], dir)).code).toBe(7)
    } finally {
      relay.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("with no machine connected, browse is told why instead of that there is no relay", async () => {
    const dir = lentDir()
    try {
      // browse asks for the version first and gives up on the relay when that fails: it gets one.
      const version = await run(["get", "/version"], dir)
      expect(version.out.endsWith("\n200")).toBe(true)
      expect(JSON.parse(version.out.split("\n")[0]!)).toMatchObject({ version: "9.9.9", instanceId: "sbx-no-browser", extensionProtocol: { min: 3, version: 3 } })
      const refused = await run(["call", '{"name":"tabs"}'], dir)
      expect(refused.out.endsWith("\n503")).toBe(true)
      expect((JSON.parse(refused.out.split("\n")[0]!) as { error: string }).error).toBe(
        `No browser is lent to api for ${me}. On ${me}'s own machine: \`sbx browse setup\` once, then \`sbx up api\`; \`sbx browse attach api\` when the sandbox is someone else's, or was detached.`,
      )
      // A socket left by a connection that is gone counts as not connected.
      writeFileSync(join(dir, `${me}.sock`), "")
      expect((await run(["get", "/tools"], dir)).out.endsWith("\n503")).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a socket called after someone else isn't taken for theirs", async () => {
    const dir = lentDir()
    // An account that exists here and isn't the one running this.
    const other = me === "root" ? "daemon" : "root"
    const sockets = [me, other].map((name) => Bun.serve({ unix: join(dir, `${name}.sock`), fetch: () => new Response("ok") }))
    try {
      const asked = spawnSync(
        "python3",
        [
          "-c",
          [
            "import importlib.util, sys",
            "spec = importlib.util.spec_from_file_location('wrapper', sys.argv[1])",
            "wrapper = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(wrapper)",
            "print(*[wrapper.connect(name) is not None for name in sys.argv[2:]])",
          ].join("\n"),
          wrapper,
          me,
          other,
          "nobody-by-this-name",
        ],
        { env: { PATH: process.env.PATH ?? "", SBX_BROWSE_LENT: dir }, encoding: "utf8" },
      )
      expect(asked.stderr).toBe("")
      expect(asked.stdout.trim()).toBe("True False False")
    } finally {
      for (const socket of sockets) socket.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("setting browse up is for a machine with a browser", async () => {
    const dir = lentDir()
    try {
      for (const command of ["install", "serve", "pair", "uninstall"]) {
        const refused = await run([command], dir)
        expect(refused.code).toBe(2)
        expect(refused.err).toContain(`browse: \`${command}\` is for a machine with a browser`)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
