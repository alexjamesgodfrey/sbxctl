/**
 * The Rex plugin. Rex.app itself is never touched: the host list lives in a throwaway preferences
 * domain, and the app (running, quit, launch) and the rex CLI are fakes.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { randomBytes } from "node:crypto"
import { rmSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { run } from "../src/core/host.ts"
import type { GuestContribution, Instance, NetworkInfo, SandboxContext } from "../src/core/plugin.ts"
import {
  appHosts, defaultsStore, dropHosts, plistText, REX_KEY, upsertHost,
  type AppControl, type AppHostsOptions, type HostList, type HostRecord, type ListStore, type RexCli,
} from "../src/plugins/rex/apphosts.ts"
import { rex } from "../src/plugins/rex/index.ts"

const onMac = process.platform === "darwin"

// ---------------------------------------------------------------- throwaway preferences

const domains: string[] = []
const hex = (list: unknown) => Buffer.from(JSON.stringify(list)).toString("hex")

/** A preferences domain of our own. With `list`, it holds that host list; `null` leaves the key out. */
const domain = async (list: HostList | null | "missing" = null) => {
  const name = `dev.sbxctl.test.${randomBytes(6).toString("hex")}`
  domains.push(name)
  if (list === "missing") return name
  expect((await run("defaults", ["write", name, "sbx.test", "-bool", "true"])).code).toBe(0)
  if (list) expect((await run("defaults", ["write", name, REX_KEY, "-data", hex(list)])).code).toBe(0)
  return name
}

afterAll(async () => {
  for (const name of domains) {
    if (!/^dev\.sbxctl\.test\.[0-9a-f]+$/.test(name)) throw new Error(`not a test domain: ${name}`)
    await run("defaults", ["delete", name])
    // `defaults delete` leaves an empty file behind.
    rmSync(join(homedir(), "Library/Preferences", `${name}.plist`), { force: true })
  }
})

const record = (name: string, url: string, more: Record<string, unknown> = {}): HostRecord => ({
  acceptsAnonymousClients: false,
  icon: "macmini",
  id: `${name.toUpperCase().padEnd(8, "0").slice(0, 8)}-0000-4000-8000-000000000000`,
  lastHostID: `host-of-${name}`,
  lastInstanceID: `instance-of-${name}`,
  locators: [url],
  name,
  preferredURL: url,
  ...more,
})

const OTHERS = () => [
  record("studio", "https://rex-studio.example.ts.net", { locators: ["ssh://me@studio", "https://rex-studio.example.ts.net"], somethingNew: { kept: true } }),
  record("mini", "https://rex-mini.example.ts.net:443"),
]

// ---------------------------------------------------------------- fakes

interface Fakes {
  /** What happened, in order: "quit", "launch", "read", "write". */
  readonly events: string[]
  readonly said: string[]
  readonly forgotten: string[]
  readonly say: (message: string) => void
  readonly read: () => Promise<HostList>
}

/** `appHosts` on a test domain, with a fake app and a fake CLI. */
const fake = (
  name: string,
  o: { running?: boolean; quits?: boolean; connected?: boolean[]; cli?: boolean; failWrite?: boolean } & Pick<AppHostsOptions, "relaunch" | "waitSeconds" | "platform" | "icon"> = {},
) => {
  if (!name.startsWith("dev.sbxctl.test.")) throw new Error(`not a test domain: ${name}`)
  const events: string[] = []
  const said: string[] = []
  const forgotten: string[] = []
  const real = defaultsStore(name)
  const store: ListStore = {
    read: () => (events.push("read"), real.read()),
    write: (list) => (events.push("write"), o.failWrite ? Promise.reject(new Error("disk full")) : real.write(list)),
  }
  let running = o.running ?? false
  const app: AppControl = {
    running: async () => running,
    quit: async () => {
      events.push("quit")
      if (o.quits ?? true) running = false
      return !running
    },
    launch: async () => {
      events.push("launch")
      running = true
    },
  }
  // Answers to "is the app connected?", in order; the last one repeats.
  const answers = [...(o.connected ?? [false])]
  const cli: RexCli = {
    appConnected: async () => (answers.length > 1 ? answers.shift()! : answers[0]!),
    serverIds: async (endpoint) => ({ hostId: `host@${endpoint}`, instanceId: `instance@${endpoint}` }),
    forgetHost: async (host) => void forgotten.push(host),
  }
  const hosts = appHosts({
    store, app, cli: (o.cli ?? true) ? cli : null, pause: () => new Promise((r) => setTimeout(r, 5)), waitSeconds: o.waitSeconds ?? 5,
    ...(o.relaunch === undefined ? {} : { relaunch: o.relaunch }),
    ...(o.platform ? { platform: o.platform } : {}),
    ...(o.icon ? { icon: o.icon } : {}),
  })
  const fakes: Fakes = { events, said, forgotten, say: (m) => void said.push(m), read: real.read }
  return { hosts, ...fakes }
}

const changes = (events: string[]) => events.filter((e) => e !== "read")

// ---------------------------------------------------------------- the list, in memory

describe("editing a host list", () => {
  test("a new host gets the record Rex.app writes itself", () => {
    const list: HostList = { formatVersion: 1, records: [] }
    expect(upsertHost(list, { name: "work-api", endpoint: "https://work-api.example.ts.net:8443", hostId: "h", instanceId: "i" })).toBe(true)
    const [added] = list.records
    expect(added!.id).toMatch(/^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/)
    expect(added).toEqual({
      acceptsAnonymousClients: false,
      icon: "globe",
      id: added!.id,
      lastHostID: "h",
      lastInstanceID: "i",
      locators: ["https://work-api.example.ts.net:8443"],
      name: "work-api",
      preferredURL: "https://work-api.example.ts.net:8443",
    })
  })

  test("the server's ids are left out when they aren't known", () => {
    const list: HostList = { formatVersion: 1, records: [] }
    upsertHost(list, { name: "work-api", endpoint: "https://a:8443", icon: "bolt" })
    expect(Object.keys(list.records[0]!).sort()).toEqual(["acceptsAnonymousClients", "icon", "id", "locators", "name", "preferredURL"])
    expect(list.records[0]!.icon).toBe("bolt")
  })

  test("a host that is listed with the same endpoint is not changed", () => {
    const list: HostList = { formatVersion: 1, records: [record("work-api", "https://a:8443")] }
    const before = structuredClone(list)
    expect(upsertHost(list, { name: "Work-API", endpoint: "https://a:8443", hostId: "other" })).toBe(false)
    expect(list).toEqual(before)
  })

  test("a changed endpoint becomes the preferred one, ahead of the old locators", () => {
    const list: HostList = { formatVersion: 1, records: [record("work-api", "https://a:8443", { locators: ["ssh://x", "https://a:8443"] })] }
    const before = structuredClone(list.records[0]!)
    expect(upsertHost(list, { name: "work-api", endpoint: "https://b:8443" })).toBe(true)
    expect(list.records).toEqual([{ ...before, preferredURL: "https://b:8443", locators: ["https://b:8443", "ssh://x", "https://a:8443"] }])
  })

  test("hosts are removed by name, whatever the case", () => {
    const list: HostList = { formatVersion: 1, records: [record("a", "https://a"), record("B", "https://b"), record("c", "https://c")] }
    expect(dropHosts(list, ["b", "C", "nobody"])).toBe(true)
    expect(list.records.map((r) => r.name)).toEqual(["a"])
    expect(dropHosts(list, ["b"])).toBe(false)
  })

  test("plistText reads data and strings of the root dictionary only", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>empty</key>
	<dict/>
	<key>nested</key>
	<dict>
		<key>wanted</key>
		<string>the wrong one</string>
		<key>list</key>
		<array><dict><key>wanted</key><string>also wrong</string></dict></array>
	</dict>
	<key>flag</key>
	<true/>
	<key>a &amp; b</key>
	<string>x &lt;y&gt; &amp; &#34;z&#x22;</string>
	<key>wanted</key>
	<data>
	eyJmb3JtYXRWZXJz
	aW9uIjoxfQ==
	</data>
</dict>
</plist>`
    expect(plistText(xml, "wanted")).toBe('{"formatVersion":1}')
    expect(plistText(xml, "a & b")).toBe('x <y> & "z"')
    expect(plistText(xml, "list")).toBeUndefined()
    expect(plistText(xml, "missing")).toBeUndefined()
    expect(() => plistText(xml, "flag")).toThrow("not data or a string")
  })
})

// ---------------------------------------------------------------- the list, in preferences

describe.skipIf(!onMac)("Rex.app's host list", () => {
  const api = "https://work-api.example.ts.net:8443"

  test("a host is added to an empty list", async () => {
    const name = await domain()
    const { hosts, events, said, say, read } = fake(name, { connected: [false, true] })
    await hosts.ensure("work-api", api, say)

    const list = await read()
    expect(list.formatVersion).toBe(1)
    expect(list.records).toEqual([
      {
        acceptsAnonymousClients: false, icon: "globe", id: list.records[0]!.id, lastHostID: `host@${api}`, lastInstanceID: `instance@${api}`,
        locators: [api], name: "work-api", preferredURL: api,
      },
    ])
    // Stored the way the app stores it (data holding JSON), checked without our own reader.
    expect((await run("defaults", ["read-type", name, REX_KEY])).stdout.trim()).toBe("Type is data")
    const exported = await run("sh", ["-c", `defaults export "$0" - | plutil -extract 'RexSync\\.servers' raw -o - -`, name])
    expect(JSON.parse(Buffer.from(exported.stdout.trim(), "base64").toString())).toEqual(list)
    // The app wasn't running: nothing to quit, launch or wait for.
    expect(changes(events)).toEqual(["write"])
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`])
  })

  test("a host is added next to the hosts that are there, with the app relaunched around the change", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say, read } = fake(name, { running: true, connected: [false, false, true], icon: "bolt" })
    await hosts.ensure("work-api", api, say)

    const { records } = await read()
    expect(records.slice(0, 2)).toEqual(OTHERS())
    expect(records).toHaveLength(3)
    expect(records[2]).toMatchObject({ name: "work-api", preferredURL: api, locators: [api], icon: "bolt" })
    // The list is read again after the quit, because the app saves its own copy then.
    expect(events).toEqual(["read", "quit", "read", "write", "launch"])
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`, "Rex.app is connected to work-api"])
  })

  test("adding a host that is listed with the same endpoint changes nothing", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const first = fake(name)
    await first.hosts.ensure("work-api", api, first.say)
    const before = await first.read()

    const again = fake(name)
    await again.hosts.ensure("work-api", api, again.say)
    expect(await again.read()).toEqual(before)
    expect(changes(again.events)).toEqual([])
    expect(again.said).toEqual([])
  })

  test("a listed host gets its new endpoint, and keeps its identity", async () => {
    const mine = record("work-api", "https://work-api-1.example.ts.net:8443")
    const name = await domain({ formatVersion: 1, records: [OTHERS()[0]!, mine, OTHERS()[1]!] })
    const { hosts, said, say, read } = fake(name)
    await hosts.ensure("work-api", api, say)

    expect((await read()).records).toEqual([OTHERS()[0]!, { ...mine, preferredURL: api, locators: [api, "https://work-api-1.example.ts.net:8443"] }, OTHERS()[1]!])
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`])
  })

  test("a host the app is connected to is left alone", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say } = fake(name, { running: true, connected: [true] })
    await hosts.ensure("work-api", api, say)
    expect(events).toEqual([])
    expect(said).toEqual([])
  })

  test("without the rex CLI the host is still added, with no ids and no waiting", async () => {
    const name = await domain()
    const { hosts, events, said, say, read } = fake(name, { running: true, cli: false })
    await hosts.ensure("work-api", api, say)
    expect(Object.keys((await read()).records[0]!).sort()).toEqual(["acceptsAnonymousClients", "icon", "id", "locators", "name", "preferredURL"])
    expect(changes(events)).toEqual(["quit", "write", "launch"])
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`])
  })

  test("it says so when the app doesn't connect in time", async () => {
    const name = await domain()
    const { hosts, said, say } = fake(name, { running: true, connected: [false], waitSeconds: 1 })
    await hosts.ensure("work-api", api, say)
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`, "Rex.app hasn't connected to work-api within 1s"])
  })

  test("with relaunching off, a running app is not quit: the list is written and it says what to do", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say, read } = fake(name, { running: true, relaunch: false })
    await hosts.ensure("work-api", api, say)
    expect((await read()).records.map((r) => r.name)).toEqual(["studio", "mini", "work-api"])
    expect(changes(events)).toEqual(["write"])
    expect(said).toEqual(["Rex.app is running; relaunch it to see the host change ([rex] app_relaunch is off)"])

    const removal = fake(name, { running: true, relaunch: false })
    await removal.hosts.remove(["work-api"], removal.say)
    expect(changes(removal.events)).toEqual(["write"])
    expect(removal.said).toEqual(["Rex.app is running; relaunch it to see the host change ([rex] app_relaunch is off)"])
  })

  test("with relaunching off, an app that isn't running needs no relaunch", async () => {
    const name = await domain()
    const { hosts, events, said, say } = fake(name, { relaunch: false })
    await hosts.ensure("work-api", api, say)
    expect(changes(events)).toEqual(["write"])
    expect(said).toEqual([`Rex host work-api added to Rex.app (${api})`])
  })

  test("an app that won't quit keeps its list", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say, read } = fake(name, { running: true, quits: false, waitSeconds: 1 })
    await hosts.ensure("work-api", api, say)
    expect((await read()).records).toEqual(OTHERS())
    expect(changes(events)).toEqual(["quit"])
    expect(said).toEqual(["Rex.app didn't quit; host list unchanged", "Rex.app hasn't connected to work-api within 1s"])
  })

  test("a list in a format sbx doesn't know is not touched, and the app is not quit for it", async () => {
    const strange = { formatVersion: 2, hosts: { "work-api": api } }
    const name = await domain(strange as unknown as HostList)
    const { hosts, events, said, say } = fake(name, { running: true })
    await hosts.ensure("work-api", api, say)
    await hosts.remove(["work-api"], say)
    expect(changes(events)).toEqual([])
    expect(said).toEqual([
      `can't update Rex.app's hosts (unrecognised RexSync.servers format (Rex.app changed it); not touching it); add ${api} with Rex → Add Remote Host…`,
      "can't update Rex.app's hosts (unrecognised RexSync.servers format (Rex.app changed it); not touching it); remove work-api in Rex yourself",
    ])
    expect(plistText((await run("defaults", ["export", name, "-"])).stdout, REX_KEY)).toBe(JSON.stringify(strange))
  })

  test("the app is launched again when the change fails after it quit", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say, read } = fake(name, { running: true, failWrite: true })
    await hosts.ensure("work-api", api, say)
    expect(changes(events)).toEqual(["quit", "write", "launch"])
    expect(said).toEqual([`can't update Rex.app's hosts (disk full); add ${api} with Rex → Add Remote Host…`])
    expect((await read()).records).toEqual(OTHERS())
  })

  test("preferences that don't exist are not created", async () => {
    const name = await domain("missing")
    const { hosts, events, said, say } = fake(name)
    await hosts.ensure("work-api", api, say)
    await hosts.remove(["work-api"], say)
    expect(changes(events)).toEqual([])
    expect(said).toEqual([
      `can't update Rex.app's hosts (Rex.app preferences not found (is Rex.app installed and opened once?)); add ${api} with Rex → Add Remote Host…`,
      "can't update Rex.app's hosts (Rex.app preferences not found (is Rex.app installed and opened once?)); remove work-api in Rex yourself",
    ])
    expect((await run("defaults", ["export", name, "-"])).stdout).not.toContain("<key>")
  })

  test("several hosts are removed at once, with one relaunch", async () => {
    const mine = ["work-api", "work-web", "work-db"].map((n) => record(n, `https://${n}.example.ts.net:8443`))
    const name = await domain({ formatVersion: 1, records: [OTHERS()[0]!, mine[0]!, mine[1]!, OTHERS()[1]!, mine[2]!] })
    const { hosts, events, said, forgotten, say, read } = fake(name, { running: true })
    await hosts.remove(["work-web", "Work-API", "work-never-added", "work-web"], say)

    expect((await read()).records).toEqual([OTHERS()[0]!, OTHERS()[1]!, mine[2]!])
    expect(changes(events)).toEqual(["quit", "write", "launch"])
    expect(said).toEqual(["Rex hosts removed from Rex.app: work-api, work-never-added, work-web"])
    // The copies the app mirrored into the Rex home go too.
    expect(forgotten).toEqual(["work-api", "work-never-added", "work-web"])
  })

  test("removing hosts that aren't listed writes and says nothing", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, say, read } = fake(name)
    await hosts.remove(["work-api"], say)
    await hosts.remove([], say)
    expect(changes(events)).toEqual([])
    expect(said).toEqual([])
    expect((await read()).records).toEqual(OTHERS())
  })

  test("on another platform it only says what to do by hand", async () => {
    const name = await domain({ formatVersion: 1, records: OTHERS() })
    const { hosts, events, said, forgotten, say } = fake(name, { running: true, platform: "linux" })
    await hosts.ensure("work-api", api, say)
    await hosts.remove(["work-api", "work-web"], say)
    expect(events).toEqual([])
    expect(forgotten).toEqual([])
    expect(said).toEqual([
      `can't update Rex.app's hosts (Rex.app runs on macOS only); add ${api} with Rex → Add Remote Host…`,
      "can't update Rex.app's hosts (Rex.app runs on macOS only); remove work-api, work-web in Rex yourself",
    ])
  })
})

// ---------------------------------------------------------------- the plugin

const tailnet: NetworkInfo = {
  kind: "tailscale",
  hostname: (sandbox) => `work-${sandbox}`,
  url: async (sandbox) => `https://work-${sandbox}.example.ts.net`,
}

const instance: Instance = { id: "sb-1", exec: async () => ({ code: 0, stdout: "", stderr: "" }), tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }) }

const context = (
  sandbox: string,
  o: { repos?: string[]; repoPanes?: SandboxContext["settings"]["repoPanes"]; previewPanes?: SandboxContext["settings"]["repoPanes"]; kind?: "dev" | "preview"; network?: NetworkInfo | null; said?: string[] } = {},
): SandboxContext => ({
  profile: { name: "work", base: "work", dir: "/nowhere", providerDir: "/nowhere", flags: "-p work" },
  settings: {
    cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1,
    git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: o.repoPanes ?? {}, image: [], ports: [],
    preview: o.previewPanes ? { repoPanes: o.previewPanes } : {},
  },
  provider: {
    name: "fake", description: "fake", app: "fake", capabilities: new Set(),
    hasSecret: async () => false, putSecret: async () => {}, readSecret: async () => ({}),
    identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
  },
  registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, ...(o.network === null ? {} : { network: o.network ?? tailnet }) },
  say: (message) => void o.said?.push(message),
  sandbox: { name: sandbox, repo: null, branch: null, workdir: `/work/${o.repos?.[0] ?? "work"}`, repos: o.repos ?? [], extraRepos: [], firstBoot: false, kind: o.kind ?? "dev", owner: "" },
  state: { get: () => ({}), set: () => {} },
  local: { get: () => ({}), set: () => {} },
  planning: false,
})

/** The plugin's pane files (excluding drop-in helpers for ssh accounts and welcome). */
const panesOnly = (guest: GuestContribution) => (guest.files ?? []).filter((f) => !f.path.startsWith("/run/sbx/person.d/") && !f.path.startsWith("/run/sbx/welcome.d/"))

describe("the rex plugin", () => {
  test("is a client plugin that installs the Rex server in the image", () => {
    const plugin = rex()
    expect(plugin.id).toBe("rex")
    expect(plugin.kind).toBe("client")
    expect(plugin.image!(context("api"))).toEqual([
      { id: "rex", order: 52, commands: ["RUN curl -fsSL https://pkgs.superlogical.com/rex/install.sh | sh -s -- --tarball --channel preview"] },
    ])
    expect(rex({ channel: "stable" }).image!(context("api"))[0]!.commands[0]).toEndWith("--tarball --channel stable")
  })

  test("a sandbox without configured panes gets the steps and no pane files", async () => {
    const guest = (await rex().guest!(context("api", { repos: ["api"], repoPanes: { deployment: [{ label: "dev", command: "make dev" }] } }))) as GuestContribution
    expect(guest.env).toEqual({ SBX_REX: "1", SBX_REX_PORT: "8443", SBX_REX_CHANNEL: "preview", SBX_REX_LOOPBACK_PORT: "7297" })
    expect(panesOnly(guest)).toEqual([])
    expect(guest.secretEnv).toBeUndefined()
    expect(guest.files!.some((f) => f.path === "/run/sbx/welcome.d/10-rex.sh" && f.content.includes("sbx_pane_new"))).toBe(true)
    expect(guest.steps!.map((s) => `${s.kind}.d/${s.order === undefined ? "" : `${s.order}-`}${s.name}`).sort()).toEqual([
      "activity.d/rex", "boot.d/70-rex", "post.d/30-rex-panes", "stop.d/20-rex-panes", "stop.d/30-rex",
    ])
    const script = (kind: string, name: string) => guest.steps!.find((s) => s.kind === kind && s.name === name)!.script
    expect(script("boot", "rex")).toContain("rex server run")
    expect(script("stop", "rex")).toContain("pkill -TERM -f 'rex server run'")
    expect(script("stop", "rex-panes")).toContain("/run/sbx/panes.sh stop")
    expect(script("post", "rex-panes")).toContain("[ -x /run/sbx/panes.sh ] && /run/sbx/panes.sh")
    // Each pane is reported under its label, with its terminal, so the sleep rule can name it.
    expect(script("activity", "rex")).toContain('echo "pane:${label:-${tty##*/}} $(( typed > printed ? typed : printed )) $tty"')
    // The editor's pane counts when it is typed into, not when it redraws by itself.
    expect(script("activity", "rex")).toContain('if [ -n "$label" ] && [ "$label" = "${SBX_EDITOR_LABEL:-}" ]; then printed=$typed; fi')
  })

  test("the panes of the sandbox's repos are listed for it, each in its repo", async () => {
    const ctx = context("api", {
      repos: ["deployment", "docs", "tools"],
      repoPanes: {
        tools: [{ label: "watch", command: "bun run watch" }],
        deployment: [{ label: "dev", command: "make dev" }, { label: "logs", command: "tail -f log/dev.log" }],
        elsewhere: [{ label: "nope", command: "false" }],
      },
    })
    const guest = (await rex({ port: 9443 }).guest!(ctx)) as GuestContribution
    expect(guest.env).toEqual({ SBX_REX: "1", SBX_REX_PORT: "9443", SBX_REX_CHANNEL: "preview", SBX_REX_LOOPBACK_PORT: "7297" })
    expect(panesOnly(guest).map((f) => [f.path, f.mode])).toEqual([["/run/sbx/panes.json", undefined], ["/run/sbx/panes.sh", "700"]])
    expect(JSON.parse(guest.files![0]!.content)).toEqual([
      { label: "dev", command: "make dev", cwd: "/work/deployment" },
      { label: "logs", command: "tail -f log/dev.log", cwd: "/work/deployment" },
      { label: "watch", command: "bun run watch", cwd: "/work/tools" },
    ])
    expect(guest.files![1]!.content).toStartWith("#!/usr/bin/env bash")
    expect(guest.files![1]!.content).toContain("/run/sbx/panes.json")
    expect(guest.steps).toHaveLength(5)
  })

  test("a repo named like a built-in property has no panes", async () => {
    const guest = (await rex().guest!(context("api", { repos: ["constructor", "toString"] }))) as GuestContribution
    expect(panesOnly(guest)).toEqual([])
  })

  test("ready waits for the certificate, then has Rex.app list the sandbox", async () => {
    const calls: string[] = []
    const said: string[] = []
    const plugin = rex(
      { port: 9443 },
      {
        warmTls: async (url) => void calls.push(`warm ${url}`),
        hosts: {
          ensure: async (name, endpoint, say) => {
            calls.push(`ensure ${name} ${endpoint}`)
            say(`Rex host ${name} added to Rex.app (${endpoint})`)
          },
          remove: async () => void calls.push("remove"),
        },
      },
    )
    // On every boot, whether or not the sandbox is being paired.
    await plugin.ready!(context("api", { said }), instance, { pair: false, open: true })
    expect(calls).toEqual(["warm https://work-api.example.ts.net:9443", "ensure work-api https://work-api.example.ts.net:9443"])
    expect(said).toEqual(["Rex host work-api added to Rex.app (https://work-api.example.ts.net:9443)"])

    // Asked to leave this machine's apps alone: where it is, and nothing touched.
    calls.length = 0
    said.length = 0
    await plugin.ready!(context("api", { said }), instance, { pair: true, open: false })
    expect(calls).toEqual([])
    expect(said).toEqual(["Rex host work-api is at https://work-api.example.ts.net:9443; not added to Rex.app"])
  })

  test("info names the host and where it is", async () => {
    expect(await rex().info!(context("api"), instance)).toEqual(["Rex host work-api: https://work-api.example.ts.net:8443"])
  })

  test.skipIf(!onMac)("removed and finish take several sandboxes out of Rex.app with one relaunch", async () => {
    const mine = ["a", "b", "c"].map((n) => record(`work-${n}`, `https://work-${n}.example.ts.net:8443`))
    const name = await domain({ formatVersion: 1, records: [mine[0]!, OTHERS()[0]!, mine[1]!, mine[2]!, OTHERS()[1]!] })
    const { hosts, events, read } = fake(name, { running: true })
    const said: string[] = []
    const plugin = rex({}, { hosts, warmTls: async () => {} })

    for (const sandbox of ["c", "a", "b"]) await plugin.removed!(context(sandbox, { said }))
    // Nothing happens to the app while sandboxes are still being removed.
    expect(events).toEqual([])
    expect(said).toEqual([])

    await plugin.finish!(context("-", { said }))
    expect(events.filter((e) => e === "quit")).toHaveLength(1)
    expect(events.filter((e) => e === "launch")).toHaveLength(1)
    expect(changes(events)).toEqual(["quit", "write", "launch"])
    expect((await read()).records).toEqual(OTHERS())
    expect(said).toEqual(["Rex hosts removed from Rex.app: work-a, work-b, work-c"])

    // The queue was flushed: a later finish has nothing to do.
    await plugin.finish!(context("-", { said }))
    expect(changes(events)).toEqual(["quit", "write", "launch"])
    expect(said).toHaveLength(1)
  })

  test("finish does nothing when no sandbox was removed", async () => {
    const calls: string[] = []
    const said: string[] = []
    const plugin = rex({}, { hosts: { ensure: async () => void calls.push("ensure"), remove: async () => void calls.push("remove") } })
    await plugin.finish!(context("-", { said }))
    expect(calls).toEqual([])
    expect(said).toEqual([])
  })

  test("without a tailnet there is no Rex host to add, show or remove", async () => {
    const calls: string[] = []
    const overrides = {
      warmTls: async () => void calls.push("warm"),
      hosts: { ensure: async () => void calls.push("ensure"), remove: async () => void calls.push("remove") },
    }
    for (const network of [null, { ...tailnet, kind: "other" }]) {
      const plugin = rex({}, overrides)
      const ctx = context("api", { network })
      await plugin.ready!(ctx, instance, { pair: true, open: true })
      expect(await plugin.info!(ctx, instance)).toEqual([])
      await plugin.removed!(ctx)
      await plugin.finish!(ctx)
    }
    expect(calls).toEqual([])
  })
})
