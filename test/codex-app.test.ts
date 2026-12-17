/**
 * The codex-app plugin. The Codex app itself is never touched: its setup file and sbx's record of
 * what it put there live in a temp directory, and the app (is it running, open this URL), ssh and
 * the network are fakes.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { dirname, join } from "node:path"
import type { AgentInfo, Instance, NetworkInfo, SandboxContext } from "../src/core/plugin.ts"
import { APPLY_URL, configPath, readConfig } from "../src/plugins/codex-app/appconfig.ts"
import { codexApp, type CodexAppOverrides } from "../src/plugins/codex-app/index.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-codex-app-test-")))
// Whatever a test forgets to stand in for, the real ~/.codex is not where it ends up.
const previousHome = process.env.CODEX_HOME
process.env.CODEX_HOME = join(TMP, "codex-home")
afterAll(() => {
  if (previousHome === undefined) delete process.env.CODEX_HOME
  else process.env.CODEX_HOME = previousHome
  rmSync(TMP, { recursive: true, force: true })
})

const CODEX: AgentInfo = { id: "codex", name: "Codex", command: "codex -m gpt-x", model: "gpt-x" }
const CLAUDE: AgentInfo = { id: "claude", name: "Claude", command: "claude" }
const instance = {} as Instance
const OPEN = { pair: false, open: true }
/** A connection the person put in the file themselves, with more in it than sbx knows of. */
const STUDIO = { sshAlias: "studio", projects: [{ remotePath: "/Users/me/code" }], somethingNew: true }
const entry = (sandbox: string, ...repos: string[]) => ({ sshAlias: `sbx-${sandbox}.nowake`, projects: repos.map((repo) => ({ remotePath: `/work/${repo}`, label: `${repo} (${sandbox})` })) })

let machines = 0
/** One person's machine: the app's file, sbx's record, and what was asked of the app, ssh and the network. */
const machine = (o: { running?: boolean; platform?: string; opens?: boolean; unknown?: string[]; agents?: AgentInfo[]; noWake?: boolean; configPath?: string | null } = {}) => {
  const dir = join(TMP, `machine-${++machines}`)
  const path = o.configPath ?? join(dir, "codex", "codex-app", "config.json")
  const recordPath = join(dir, "state", "aliases.json")
  const opened: string[] = []
  /** What the file held each time the app was told to read it. */
  const seen: unknown[] = []
  const asked: string[] = []
  const said: string[] = []
  /** The sandboxes the network was asked a no-wake name for (which makes it one). */
  const made: string[] = []
  let ranAsked = 0
  const locals = new Map<string, Record<string, unknown>>()
  const overrides: CodexAppOverrides = {
    ...(o.configPath === null ? {} : { configPath: path }),
    recordPath,
    platform: o.platform ?? "darwin",
    running: async () => (ranAsked++, o.running ?? true),
    openUrl: async (url) => (opened.push(url), seen.push(JSON.parse(readFileSync(o.configPath === null ? configPath() : path, "utf8"))), o.opens ?? true),
    resolves: async (alias) => (asked.push(alias), !(o.unknown ?? []).includes(alias)),
  }
  const network: NetworkInfo = {
    kind: "ssh", hostname: (s) => `sbx-${s}`, url: async () => "",
    ssh: { host: (s) => `sbx-${s}`, user: "alice", ...((o.noWake ?? true) ? { noWakeHost: (s: string) => (made.push(s), `sbx-${s}.nowake`) } : {}) },
  }
  const reg: SandboxContext["registry"] = { agents: o.agents ?? [CODEX, CLAUDE], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, network }
  const ctx = (name = "api", repos: string[] = ["app"]): SandboxContext => ({
    profile: { name: "team", base: "team", dir: join(dir, "profile"), providerDir: join(dir, "profile"), flags: "-p team" },
    settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} },
    provider: {
      name: "fake", description: "Fake team", app: "sbx", capabilities: new Set(),
      hasSecret: async () => false, putSecret: async () => {}, readSecret: async () => ({}), identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
    },
    registry: reg,
    say: (message) => void said.push(message),
    sandbox: { name, repo: null, branch: null, workdir: "/work/scratch", repos, extraRepos: [], firstBoot: false, kind: "dev", owner: "" },
    state: { get: () => ({}), set: () => {} },
    local: { get: () => locals.get(name) ?? {}, set: (patch) => void locals.set(name, { ...locals.get(name), ...patch }) },
    planning: false,
  })
  const write = (content: unknown) => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content))
  }
  return {
    plugin: codexApp({}, overrides), ctx, path, recordPath, opened, seen, asked, said, made, locals, write,
    file: () => JSON.parse(readFileSync(path, "utf8")),
    record: () => (existsSync(recordPath) ? JSON.parse(readFileSync(recordPath, "utf8")) : null),
    ranAsked: () => ranAsked,
  }
}

describe("the codex-app plugin", () => {
  test("is a client on the ssh network, with nothing of it in the sandbox", () => {
    const plugin = codexApp()
    expect(plugin).toMatchObject({ id: "codex-app", kind: "client", needs: ["ssh"] })
    for (const hook of ["register", "preflight", "image", "sandbox", "guest", "afterBoot", "bootEvent", "beforeSleep", "beforeRemove", "commands", "requires"] as const) expect(plugin[hook]).toBeUndefined()
  })

  test("the app's file is where CODEX_HOME says, asked each time", async () => {
    const [first, second] = [join(TMP, "home-one"), join(TMP, "home-two")]
    const before = process.env.CODEX_HOME
    try {
      process.env.CODEX_HOME = first
      const m = machine({ configPath: null })
      expect(configPath()).toBe(join(first, "codex-app", "config.json"))
      // Set after the plugin was made: it is the file of the moment that counts.
      process.env.CODEX_HOME = second
      await m.plugin.ready!(m.ctx(), instance, OPEN)
      expect(existsSync(first)).toBe(false)
      expect(JSON.parse(readFileSync(join(second, "codex-app", "config.json"), "utf8"))).toEqual({ version: 1, remoteConnections: [entry("api", "app")] })
      delete process.env.CODEX_HOME
      expect(configPath()).toBe(join(homedir(), ".codex", "codex-app", "config.json"))
    } finally {
      process.env.CODEX_HOME = before
    }
  })
})

describe("a sandbox in the app's file", () => {
  test("a file that isn't there is made, with the sandbox's repos as project folders", async () => {
    const m = machine()
    await m.plugin.ready!(m.ctx("api", ["app", "docs"]), instance, OPEN)
    expect(m.file()).toEqual({ version: 1, remoteConnections: [{ sshAlias: "sbx-api.nowake", projects: [{ remotePath: "/work/app", label: "app (api)" }, { remotePath: "/work/docs", label: "docs (api)" }] }] })
    expect(readFileSync(m.path, "utf8")).toEndWith("}\n")
    // Written in one step: nothing else is left next to it.
    expect(readdirSync(dirname(m.path))).toEqual(["config.json"])
    expect(m.said).toEqual([`sbx-api.nowake added to the Codex app (${m.path}); it asks once before it uses a new project folder`])
  })

  test("an empty file is a new one", async () => {
    for (const content of ["", "  \n", { version: 1 }, { version: 1, remoteConnections: [] }]) {
      const m = machine()
      m.write(content)
      await m.plugin.ready!(m.ctx(), instance, OPEN)
      expect(m.file()).toEqual({ version: 1, remoteConnections: [entry("api", "app")] })
    }
  })

  test("a sandbox without a repo gets the folder it works in", async () => {
    const m = machine()
    await m.plugin.ready!(m.ctx("empty", []), instance, OPEN)
    expect(m.file().remoteConnections).toEqual([{ sshAlias: "sbx-empty.nowake", projects: [{ remotePath: "/work/scratch", label: "scratch (empty)" }] }])
  })

  test("the person's own connections and keys stay as they are, in their order", async () => {
    const m = machine()
    const theirs = { version: 1, sshConnectTimeoutSeconds: 20, addedByALaterApp: { kept: true }, remoteConnections: [STUDIO], remoteConnectionMaxRetryAttempts: 3 }
    m.write(theirs)
    await m.plugin.ready!(m.ctx("api"), instance, OPEN)
    await m.plugin.ready!(m.ctx("web", ["site"]), instance, OPEN)
    expect(m.file()).toEqual({ ...theirs, remoteConnections: [STUDIO, entry("api", "app"), entry("web", "site")] })
    expect(Object.keys(m.file())).toEqual(Object.keys(theirs))

    // The sandbox got another repo: its own entry changes where it is, and nothing else does.
    const before = m.said.length
    await m.plugin.ready!(m.ctx("api", ["app", "docs"]), instance, OPEN)
    expect(m.file()).toEqual({ ...theirs, remoteConnections: [STUDIO, entry("api", "app", "docs"), entry("web", "site")] })
    expect(m.said.slice(before)).toEqual([])
  })

  test("a file that is a link stays one", async () => {
    const m = machine()
    const real = join(TMP, "dotfiles", "codex-app.json")
    mkdirSync(dirname(real), { recursive: true })
    writeFileSync(real, JSON.stringify({ version: 1, remoteConnections: [STUDIO] }))
    mkdirSync(dirname(m.path), { recursive: true })
    symlinkSync(real, m.path)
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(lstatSync(m.path).isSymbolicLink()).toBe(true)
    expect(JSON.parse(readFileSync(real, "utf8")).remoteConnections).toEqual([STUDIO, entry("api", "app")])
  })

  test("a connection of that name that sbx didn't put there is the person's, and left alone", async () => {
    const m = machine()
    const own = { sshAlias: "sbx-api.nowake", projects: [{ remotePath: "/work/elsewhere" }] }
    m.write({ version: 1, remoteConnections: [own] })
    const text = readFileSync(m.path, "utf8")
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(readFileSync(m.path, "utf8")).toBe(text)
    expect(m.record()).toBeNull()
    expect(m.locals.get("api")).toBeUndefined()
    expect(m.said).toEqual([`Codex app: sbx-api.nowake is in ${m.path} already, and sbx didn't put it there; left as it is`])
    // Removing the sandbox doesn't take it out either.
    await m.plugin.removed!(m.ctx())
    await m.plugin.finish!(m.ctx())
    expect(readFileSync(m.path, "utf8")).toBe(text)
  })

  test("a file sbx doesn't understand is left untouched, and the person is told why", async () => {
    const cases: Array<[unknown, string]> = [
      ["{ not json", "is not valid JSON"],
      [[], "is not a JSON object"],
      [{ version: 2, remoteConnections: [] }, "has version 2, and sbx knows version 1"],
      [{ remoteConnections: [] }, "has version undefined, and sbx knows version 1"],
      [{ version: 1, remoteConnections: { studio: {} } }, "has remoteConnections that sbx doesn't recognise"],
      [{ version: 1, remoteConnections: [STUDIO, { host: "old" }] }, "has remoteConnections that sbx doesn't recognise"],
    ]
    for (const [content, why] of cases) {
      const m = machine()
      m.write(content)
      const text = readFileSync(m.path, "utf8")
      await m.plugin.ready!(m.ctx(), instance, OPEN)
      expect(readFileSync(m.path, "utf8")).toBe(text)
      expect(readdirSync(dirname(m.path))).toEqual(["config.json"])
      expect(m.said).toEqual([`Codex app: ${m.path} ${why}; left untouched, so api is not added`])
      // Nor is anything else made for it: no name in ssh, no question to it.
      expect(m.made).toEqual([])
      expect(m.asked).toEqual([])
      expect(m.record()).toBeNull()
      expect(m.locals.get("api")).toBeUndefined()
      // The app isn't told to read a file that may be what it complains about.
      expect(m.opened).toEqual([])
      expect(await m.plugin.info!(m.ctx(), instance)).toEqual([])
    }
    expect(readConfig(TMP)).toMatchObject({ problem: expect.stringContaining("can't be read") })
  })
})

describe("when a sandbox is up", () => {
  test("its entry is written and recorded, and a running app is told in the background", async () => {
    const m = machine({ running: true })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(m.made).toEqual(["api"])
    expect(m.file().remoteConnections).toEqual([entry("api", "app")])
    expect(m.record()).toEqual(["sbx-api.nowake"])
    expect(m.locals.get("api")).toEqual({ alias: "sbx-api.nowake" })
    expect(m.opened).toEqual([APPLY_URL])
    expect(APPLY_URL).toBe("codex://codex-app/apply-config")
    // The entry was in the file by the time the app read it.
    expect(m.seen).toEqual([{ version: 1, remoteConnections: [entry("api", "app")] }])

    // On every `sbx up`: the app, which never wakes a sandbox, connects to one just woken.
    await m.plugin.ready!(m.ctx(), instance, { pair: false, open: true })
    expect(m.opened).toEqual([APPLY_URL, APPLY_URL])
    expect(m.said).toHaveLength(1)
    expect(m.record()).toEqual(["sbx-api.nowake"])
  })

  test("an app that isn't running is not started: the file is enough", async () => {
    const m = machine({ running: false })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(m.file().remoteConnections).toEqual([entry("api", "app")])
    expect(m.record()).toEqual(["sbx-api.nowake"])
    expect(m.opened).toEqual([])
    expect(m.said).toEqual([`sbx-api.nowake added to the Codex app (${m.path}); it connects when it next starts`])
  })

  test("off macOS the file is written and no app is asked for", async () => {
    const m = machine({ running: true, platform: "linux" })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(m.file().remoteConnections).toEqual([entry("api", "app")])
    expect(m.ranAsked()).toBe(0)
    expect(m.opened).toEqual([])
  })

  test("an app that couldn't be told is said so", async () => {
    const m = machine({ opens: false })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(m.said).toEqual([
      `Codex app: couldn't tell the running app to read ${m.path} again; it does when it next starts`,
      `sbx-api.nowake added to the Codex app (${m.path}); it connects when it next starts`,
    ])
  })

  test("a network without a no-wake name gives the sandbox's usual one", async () => {
    const m = machine({ noWake: false })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(m.file().remoteConnections).toEqual([{ sshAlias: "sbx-api", projects: [{ remotePath: "/work/app", label: "app (api)" }] }])
    expect(m.record()).toEqual(["sbx-api"])
  })

  test("--no-open touches nothing, and says where the sandbox would be", async () => {
    const m = machine()
    await m.plugin.ready!(m.ctx(), instance, { pair: true, open: false })
    expect(existsSync(m.path)).toBe(false)
    expect(m.record()).toBeNull()
    expect(m.locals.size).toBe(0)
    // Not even a no-wake name is made for it.
    expect(m.made).toEqual([])
    expect(m.asked).toEqual([])
    expect(m.ranAsked()).toBe(0)
    expect(m.opened).toEqual([])
    expect(m.said).toEqual([`Codex app: ${m.path} left as it is (\`sbx pair api\` adds api to the app)`])
  })

  test("a profile without Codex touches nothing, and says so once", async () => {
    const m = machine({ agents: [CLAUDE] })
    await m.plugin.ready!(m.ctx("api"), instance, OPEN)
    await m.plugin.ready!(m.ctx("web"), instance, OPEN)
    await m.plugin.ready!(m.ctx("web"), instance, { pair: false, open: false })
    expect(existsSync(m.path)).toBe(false)
    expect(m.record()).toBeNull()
    expect(m.locals.size).toBe(0)
    expect(m.made).toEqual([])
    expect(m.opened).toEqual([])
    expect(m.said).toEqual(["Codex app: the profile's sandboxes have no Codex for it to run ([codex] enabled = true); nothing is added to it"])
  })

  test("what sbx put in the file and ssh no longer knows is taken out before the app is told", async () => {
    const m = machine({ unknown: ["sbx-old.nowake", "laptop"] })
    // `old` was removed while the plugin was off; `laptop` is the person's, known to ssh or not.
    const laptop = { sshAlias: "laptop", projects: [] }
    m.write({ version: 1, remoteConnections: [entry("old", "app"), STUDIO, laptop, entry("web", "site")] })
    mkdirSync(dirname(m.recordPath), { recursive: true })
    writeFileSync(m.recordPath, JSON.stringify(["sbx-old.nowake", "sbx-web.nowake"]))
    await m.plugin.ready!(m.ctx(), instance, OPEN)

    expect(m.asked.sort()).toEqual(["sbx-api.nowake", "sbx-old.nowake", "sbx-web.nowake"])
    const after = { version: 1, remoteConnections: [STUDIO, laptop, entry("web", "site"), entry("api", "app")] }
    expect(m.seen).toEqual([after])
    expect(m.file()).toEqual(after)
    expect(m.record()).toEqual(["sbx-api.nowake", "sbx-web.nowake"])
    expect(m.said).toEqual([
      `Codex app: sbx-old.nowake taken out of ${m.path}: ssh here no longer knows it. The app keeps a saved connection until you remove it in Settings → Connections`,
      `sbx-api.nowake added to the Codex app (${m.path}); it asks once before it uses a new project folder`,
    ])
  })

  test("a sandbox whose own name ssh doesn't know is not added", async () => {
    const m = machine({ unknown: ["sbx-api.nowake"] })
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(existsSync(m.path)).toBe(false)
    expect(m.record()).toBeNull()
    expect(m.locals.size).toBe(0)
    // Nor is the app told to read a file that has nothing for it.
    expect(m.opened).toEqual([])
    expect(m.said).toEqual(["Codex app: ssh on this machine doesn't know sbx-api.nowake, so it is not added (is the Include of sbx's hosts still in ~/.ssh/config?)"])
  })

  test("info names the connection once this machine has it", async () => {
    const m = machine()
    expect(await m.plugin.info!(m.ctx(), instance)).toEqual([])
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    expect(await m.plugin.info!(m.ctx(), instance)).toEqual(["Codex app: sbx-api.nowake (a connection that never wakes it; `sbx up api` does)"])
    expect(await m.plugin.info!(m.ctx("web"), instance)).toEqual([])
    // Asking doesn't make anything.
    expect(m.made).toEqual(["api"])
  })
})

describe("when sandboxes are removed", () => {
  test("only what sbx added goes, in one change, and the app is left alone", async () => {
    const m = machine()
    m.write({ version: 1, sshConnectTimeoutSeconds: 20, remoteConnections: [STUDIO] })
    for (const name of ["api", "web", "docs"]) await m.plugin.ready!(m.ctx(name), instance, OPEN)
    const [opened, said, made] = [m.opened.length, m.said.length, m.made.length]

    await m.plugin.removed!(m.ctx("api"))
    await m.plugin.removed!(m.ctx("docs"))
    // Nothing yet: the file changes once, when the command is done.
    expect(m.file().remoteConnections).toHaveLength(4)
    await m.plugin.finish!(m.ctx())
    expect(m.file()).toEqual({ version: 1, sshConnectTimeoutSeconds: 20, remoteConnections: [STUDIO, entry("web", "app")] })
    expect(m.record()).toEqual(["sbx-web.nowake"])
    expect(m.said.slice(said)).toEqual([`Codex app: sbx-api.nowake, sbx-docs.nowake taken out of ${m.path}. The app keeps a saved connection until you remove it in Settings → Connections`])
    // Never on removal: not opened, not asked whether it runs, and no name made for a sandbox that is gone.
    expect(m.opened).toHaveLength(opened)
    expect(m.made).toHaveLength(made)

    // Done once: a second finish has nothing left to do.
    await m.plugin.finish!(m.ctx())
    expect(m.said).toHaveLength(said + 1)
  })

  test("a sandbox this machine never added changes nothing and says nothing", async () => {
    const m = machine()
    m.write({ version: 1, remoteConnections: [STUDIO, entry("api", "app")] })
    const text = readFileSync(m.path, "utf8")
    await m.plugin.removed!(m.ctx("api"))
    await m.plugin.finish!(m.ctx())
    expect(readFileSync(m.path, "utf8")).toBe(text)
    expect(m.said).toEqual([])
    expect(m.record()).toBeNull()
  })

  test("a file that can't be read by then is left, and the record kept for later", async () => {
    const m = machine()
    await m.plugin.ready!(m.ctx(), instance, OPEN)
    m.write("{ not json")
    await m.plugin.removed!(m.ctx())
    await m.plugin.finish!(m.ctx())
    expect(readFileSync(m.path, "utf8")).toBe("{ not json")
    expect(m.record()).toEqual(["sbx-api.nowake"])
    expect(m.said.at(-1)).toBe(`Codex app: ${m.path} is not valid JSON; left untouched, so it may still name sbx-api.nowake`)
  })
})

describe("sbx doctor", () => {
  test("says where sandboxes are added, and what is in the way", async () => {
    const ok = machine()
    expect(await ok.plugin.doctor!(ok.ctx())).toEqual([{ level: "ok", label: `Codex app: sandboxes are added to ${ok.path}, and a running app is told` }])
    // Checking changes nothing.
    expect(existsSync(ok.path)).toBe(false)

    const elsewhere = machine({ platform: "linux" })
    expect(await elsewhere.plugin.doctor!(elsewhere.ctx())).toEqual([
      { level: "info", label: `Codex app: sandboxes are added to ${elsewhere.path}; only on macOS is a running app told, elsewhere it reads the file when it starts` },
    ])

    const noCodex = machine({ agents: [CLAUDE] })
    expect(await noCodex.plugin.doctor!(noCodex.ctx())).toEqual([
      { level: "fix", label: "Codex app: the profile's sandboxes have no Codex for it to run", fix: "[codex] enabled = true, or [codex_app] enabled = false" },
    ])

    const broken = machine()
    broken.write({ version: 3 })
    expect(await broken.plugin.doctor!(broken.ctx())).toEqual([
      { level: "fix", label: `Codex app: ${broken.path} has version 3, and sbx knows version 1`, fix: "correct the file or remove it; until then sbx leaves it untouched and adds no sandbox to the app" },
    ])
  })

  test("C1: shared codexApp plugin instance isolates saidNoCodex and removed state per registry", async () => {
    const dir = join(TMP, `shared-reg-${++machines}`)
    const path = join(dir, "codex", "config.json")
    const recordPath = join(dir, "aliases.json")
    const shared = codexApp({}, { configPath: path, recordPath, platform: "linux", resolves: async () => true })
    const saidA: string[] = []
    const saidB: string[] = []
    const net: NetworkInfo = { kind: "ssh", hostname: (s) => `sbx-${s}`, url: async () => "", ssh: { host: (s) => `sbx-${s}`, user: "alice" } }
    const mkCtx = (agents: AgentInfo[], said: string[], alias?: string): SandboxContext => ({
      profile: { name: "team", base: "team", dir, providerDir: dir, flags: "-p team" },
      settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} },
      provider: { name: "fake", description: "Fake", app: "sbx", capabilities: new Set(), hasSecret: async () => false, putSecret: async () => {}, readSecret: async () => ({}), identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }) },
      registry: { agents, sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, network: net },
      say: (m) => void said.push(m),
      sandbox: { name: alias ?? "api", repo: null, branch: null, workdir: "/work/app", repos: ["app"], extraRepos: [], firstBoot: false, kind: "dev", owner: "" },
      state: { get: () => ({}), set: () => {} },
      local: { get: () => (alias ? { alias: `sbx-${alias}` } : {}), set: () => {} },
      planning: false,
    })

    const ctxA = mkCtx([CLAUDE], saidA, "api")
    const ctxB = mkCtx([CLAUDE], saidB, "web")
    await shared.ready!(ctxA, instance, OPEN)
    await shared.ready!(ctxA, instance, OPEN)
    await shared.ready!(ctxB, instance, OPEN)
    expect(saidA).toHaveLength(1)
    expect(saidB).toHaveLength(1)

    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, JSON.stringify({ version: 1, remoteConnections: [{ sshAlias: "sbx-api", projects: [] }, { sshAlias: "sbx-web", projects: [] }] }))
    await shared.removed!(ctxA)
    await shared.finish!(ctxB) // ctxB has no removals of its own -> leaves ctxA's removal untouched
    expect(JSON.parse(readFileSync(path, "utf8")).remoteConnections.map((c: { sshAlias: string }) => c.sshAlias)).toEqual(["sbx-api", "sbx-web"])
    await shared.finish!(ctxA)
    expect(JSON.parse(readFileSync(path, "utf8")).remoteConnections.map((c: { sshAlias: string }) => c.sshAlias)).toEqual(["sbx-web"])
  })
})
