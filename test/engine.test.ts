/**
 * The lifecycle engine (src/core/engine.ts): up, sleep, wake, rm, check, plan and doctor, on the
 * in-memory provider (test/fake-provider.ts), an in-memory store and small plugins written for
 * each test. No real plugin is involved except the built-in `base` one the engine always
 * adds, and nothing leaves the process.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { spawnSync } from "node:child_process"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit, Fiber, Layer } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, EgressRule, Finding, SandboxInfo, SandboxPlugin, SidecarSpec } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest, type ProviderInstance, type SandboxProviderShape } from "../src/core/provider.ts"
import type { Store } from "../src/core/state.ts"
import { fakeProvider, type FakeProvider } from "./fake-provider.ts"

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-engine-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const { me } = await import("../src/core/shared.ts")
const state = await import("../src/core/state.ts")

/** A profile directory without setup scripts. */
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// ---------------------------------------------------------------- what the engine says

/** Progress lines (`sbx: ...` on stderr), without the prefix. */
let said: string[] = []
/** Results (console.log). */
let printed: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>

beforeEach(() => {
  said = []
  printed = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation((...args: unknown[]) => void printed.push(args.join(" ")))
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

// ---------------------------------------------------------------- running it

/** The engine's waits (a second between boot checks, three between create attempts), a thousand times shorter. */
const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = {
  currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(),
  currentTimeMillis: real.currentTimeMillis,
  currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(),
  currentTimeNanos: real.currentTimeNanos,
  monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(),
  monotonicTimeNanos: real.monotonicTimeNanos,
  sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)),
}

const run = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))

/** The message a command is refused with. */
const refused = async (effect: Effect.Effect<unknown, SbxError>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect.pipe(Effect.provideService(Clock.Clock, quick)))
  if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused, but it went through")
  const error = Cause.squash(exit.cause)
  if (!(error instanceof SbxError)) throw error
  return error.message
}

const SETTINGS: CoreSettings = {
  cpu: 2,
  memoryMiB: 4096,
  timeoutHours: 24,
  idleMinutes: 30,
  keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" },
  welcome: { enabled: true, prompt: "hello world" },
  repos: [],
  repoPanes: {},
  image: [],
  ports: [],
  preview: {},
}

interface Setup {
  readonly settings?: Partial<CoreSettings>
  readonly provider?: FakeProvider
  readonly store?: Store
  readonly profile?: string
  readonly dir?: string
  readonly shared?: boolean
}

const making = (plugins: ReadonlyArray<SandboxPlugin>, options: Setup, provider: FakeProvider, store: Store) =>
  makeEngine(
    { name: options.profile ?? "test", base: options.profile ?? "test", dir: options.dir ?? EMPTY_DIR, provider: provider.definition, plugins, settings: { ...SETTINGS, ...options.settings }, shared: options.shared ?? false, source: "" },
    store,
  ).pipe(Effect.provide(provider.layer))

/** An engine for a profile with these plugins, and the provider and store behind it. */
const overrideProvider = (base: FakeProvider, wrap: (svc: SandboxProviderShape) => Partial<SandboxProviderShape>): FakeProvider => ({
  ...base,
  layer: Layer.effect(SandboxProvider, Effect.gen(function* () { const svc = yield* SandboxProvider; return { ...svc, ...wrap(svc) } }).pipe(Effect.provide(base.layer))),
})

const setup = async (plugins: ReadonlyArray<SandboxPlugin> = [], options: Setup = {}): Promise<{ engine: Engine; provider: FakeProvider; store: Store }> => {
  const provider = options.provider ?? fakeProvider()
  const store = options.store ?? new state.Store(":memory:")
  return { engine: await Effect.runPromise(making(plugins, options, provider, store)), provider, store }
}

/** The provider's timeline from `from` on, with the engine's own commands by what they are for. */
const story = (provider: FakeProvider, from = 0) =>
  provider.timeline.slice(from).map((line) =>
    line
      .replace(/^exec (\S+): bash -s$/, "upload to $1")
      .replace(/^exec (\S+): .*cat \/run\/sbx\/state.*$/, "boot state of $1?")
      .replace(/^exec (\S+): \[ -x \/run\/sbx\/stop\.sh \] && \/run\/sbx\/stop\.sh; rm -rf \/run\/sbx\/\*$/, "stop steps in $1"),
  )

const envFile = (provider: FakeProvider, sandbox = 0) => provider.instances[sandbox]!.files.get("/run/sbx/env")!.content.split("\n")

// ---------------------------------------------------------------- making an engine

describe("the store", () => {
  test("waits for another sbx that is writing, instead of failing with a locked database", () => {
    // Two `sbx up` in two terminals write to the same file at the same moment.
    expect(new state.Store(":memory:").db.query("PRAGMA busy_timeout").get()).toEqual({ timeout: 10000 })
  })
})

describe("making an engine", () => {
  test("a plugin that needs a capability the provider lacks is refused, by name", async () => {
    const provider = fakeProvider({ capabilities: ["snapshots", "secrets"] })
    const registered: string[] = []
    const fine: SandboxPlugin = { id: "fine", kind: "tool", requires: ["snapshots"], register: () => void registered.push("fine") }
    const needy: SandboxPlugin = { id: "needy", kind: "credential", requires: ["secrets", "egress.headerInjection"], register: () => void registered.push("needy") }

    const message = await refused(making([fine, needy], {}, provider, new state.Store(":memory:")))
    expect(message).toBe('profile test: the needy plugin needs "egress.headerInjection", which the fake provider doesn\'t have')
    // Refused before any plugin had a say.
    expect(registered).toEqual([])

    provider.capabilities.add("egress.headerInjection")
    const { engine } = await setup([fine, needy], { provider })
    expect(engine.plugins.map((p) => p.id)).toEqual(["base", "guest", "welcome", "fine", "needy"])
    expect(registered).toEqual(["fine", "needy"])
  })

  test("a plugin that needs something of the network is refused when the profile's network doesn't offer it, or there is none", async () => {
    const making2 = (plugins: ReadonlyArray<SandboxPlugin>) => making(plugins, {}, fakeProvider(), new state.Store(":memory:"))
    const network = (kind: string, more: Record<string, unknown>): SandboxPlugin => ({
      id: kind,
      kind: "network",
      register: (ctx) => void (ctx.registry.network = { kind, hostname: (s) => s, url: async () => "https://x", ...more }),
    })
    const overSsh = network("ssh", { ssh: { host: (s: string) => `sbx-${s}`, user: "me" }, relend: () => {} })
    const tailnet = network("tailscale", { forwards: true })
    const person: SandboxPlugin = { id: "person", kind: "tool", needs: ["ssh"] }
    const lender: SandboxPlugin = { id: "lender", kind: "tool", needs: ["lends"] }
    const proxy: SandboxPlugin = { id: "proxy", kind: "credential", needs: ["forwards"] }

    // Whatever the order: a network announces itself in `register`, which runs for every plugin first.
    expect((await setup([person, lender, overSsh])).engine.plugins.map((p) => p.id)).toEqual(["base", "guest", "welcome", "person", "lender", "ssh"])
    expect((await setup([tailnet, proxy])).engine.plugins.map((p) => p.id)).toEqual(["base", "guest", "welcome", "tailscale", "proxy"])
    expect(await refused(making2([tailnet, person]))).toBe(
      'profile test: the person plugin needs people reaching the sandbox over ssh, each in an account of their own ("ssh"). The tailscale network doesn\'t offer that; the ssh network does',
    )
    expect(await refused(making2([tailnet, lender]))).toBe(
      'profile test: the lender plugin needs a network that carries what people\'s machines lend ("lends"). The tailscale network doesn\'t offer that; the ssh network does',
    )
    expect(await refused(making2([overSsh, proxy]))).toBe(
      'profile test: the proxy plugin needs a private network that the sandbox joins ("forwards"). The ssh network doesn\'t offer that; the tailscale network does',
    )
    expect(await refused(making2([lender]))).toBe(
      'profile test: the lender plugin needs a network that carries what people\'s machines lend ("lends"). This profile has no network; the ssh network does',
    )
  })

  test("two plugins with one id are refused", async () => {
    const twin = (): SandboxPlugin => ({ id: "twin", kind: "tool" })
    expect(await refused(making([twin(), { id: "other", kind: "tool" }, twin()], {}, fakeProvider(), new state.Store(":memory:")))).toBe('profile test: two plugins are called "twin"')
    // The built-in base plugin counts.
    expect(await refused(making([{ id: "base", kind: "tool" }], {}, fakeProvider(), new state.Store(":memory:")))).toBe('profile test: two plugins are called "base"')
  })

  test("every plugin registers before any other hook runs, so they find each other whatever their order", async () => {
    const reader: SandboxPlugin = {
      id: "reader",
      kind: "client",
      sandbox: (ctx) => ({ env: { AGENTS_SEEN: ctx.registry.agents.map((a) => a.id).join(","), EDITOR_SEEN: ctx.registry.editor?.label ?? "none" } }),
    }
    const agent: SandboxPlugin = {
      id: "agent",
      kind: "harness",
      register: (ctx) => {
        ctx.registry.agents.push({ id: "robo", name: "Robo", command: "robo --go" })
        ctx.registry.editor = { label: "ed", command: "ed ." }
      },
    }
    const { engine, provider } = await setup([reader, agent])
    await run(engine.up("api"))
    expect(provider.instances[0]!.request.spec.env).toMatchObject({ AGENTS_SEEN: "robo", EDITOR_SEEN: "ed" })
    // Core passes the agents on to the steps inside the sandbox.
    expect(envFile(provider)).toContain("SBX_AGENTS='robo'")
    expect(JSON.parse(provider.instances[0]!.files.get("/run/sbx/agents.json")!.content)).toEqual([{ id: "robo", name: "Robo", command: "robo --go" }])
  })

  test("plugins reach the provider through their context", async () => {
    const provider = fakeProvider({ name: "fake", description: "Fake cloud", app: "sbx-app", secrets: { "sbx-there": { TOKEN: "t0" } } })
    const { engine } = await setup([], { provider, profile: "work", dir: join(TMP, "somewhere") })
    const ctx = engine.context
    expect(ctx.profile).toEqual({ name: "work", base: "work", dir: join(TMP, "somewhere"), providerDir: join(TMP, "somewhere"), flags: "-p work" })
    expect(ctx.settings).toEqual(SETTINGS)
    expect(ctx.provider).toMatchObject({ name: "fake", description: "Fake cloud", app: "sbx-app" })
    expect(ctx.provider.capabilities.has("snapshots")).toBe(true)

    expect(await ctx.provider.hasSecret("sbx-there")).toBe(true)
    expect(await ctx.provider.hasSecret("sbx-new")).toBe(false)
    await ctx.provider.putSecret("sbx-new", { TOKEN: "t1" })
    expect(provider.secrets.get("sbx-new")).toEqual({ TOKEN: "t1" })
    expect(await ctx.provider.readSecret("sbx-there")).toEqual({ TOKEN: "t0" })
    // A provider failure reaches a plugin as a plain Error with the message.
    const missing = await ctx.provider.readSecret("sbx-nope").then(() => null, (error: unknown) => error)
    expect(missing).toBeInstanceOf(Error)
    expect((missing as Error).message).toBe("fake secrets: no secret named sbx-nope")
    expect(await ctx.provider.identity("edge")).toMatchObject({ issuer: "https://oidc.fake.test", subjects: ["fake:sbx-app:edge"] })
  })
})

// ---------------------------------------------------------------- up

describe("up", () => {
  test("creates the sandbox and an instance for it, and marks it awake", async () => {
    const { engine, provider, store } = await setup([], { settings: { cpu: 6, memoryMiB: 12288, timeoutHours: 2.5, region: "us-east" } })
    const before = Date.now() / 1000
    await run(engine.up("api"))

    expect(provider.instances).toHaveLength(1)
    const instance = provider.instances[0]!
    expect(instance.running).toBe(true)
    expect(instance.request).toMatchObject({ name: "sbx-api", cpu: 6, memoryMiB: 12288, timeoutSeconds: 9000, region: "us-east" })

    const sandbox = store.get("api")!
    expect(sandbox).toMatchObject({ name: "api", profile: "test", repo: null, branch: null, workdir: "/work/work", status: "awake", instanceId: instance.id, snapshotId: null, snapshotHistory: [], sleptAt: null })
    expect(sandbox.wokeAt!).toBeGreaterThanOrEqual(before - 0.01)
    expect(sandbox.wokeAt!).toBeLessThanOrEqual(Date.now() / 1000 + 0.01)
    expect(said).toContain("created sandbox api in profile test")
    expect(said).toContain("creating api")
    expect(said.some((line) => /^api ready in \d+s$/.test(line))).toBe(true)
    // Without a region in the settings the provider is not given one.
    const plain = await setup()
    await run(plain.engine.up("api"))
    expect("region" in plain.provider.instances[0]!.request).toBe(false)
  })

  test("the first boot builds the image from the plugins' layers", async () => {
    const tool: SandboxPlugin = { id: "tool", kind: "tool", image: () => [{ id: "tool", order: 70, commands: ["RUN install-tool"] }, { id: "tool-early", order: 1, commands: ["RUN first"] }] }
    const other: SandboxPlugin = { id: "other", kind: "tool", image: () => [{ id: "another", order: 70, commands: ["RUN install-another"] }] }
    const { engine, provider } = await setup([tool, other])
    const plan = await run(engine.plan("api"))
    await run(engine.up("api"))

    const image = provider.instances[0]!.request.image
    if (!("spec" in image)) throw new Error("the first boot must build an image, not restore a snapshot")
    expect(image.spec.base).toBe(plan.image.base)
    expect(image.spec.steps).toContainEqual({ id: "tool", order: 70, commands: ["RUN install-tool"] })
    expect(image.spec.steps).toContainEqual({ id: "another", order: 70, commands: ["RUN install-another"] })
    // The order layers are applied in: by `order`, then by id, with the base plugin's own between.
    const ids = plan.image.steps.map((s) => s.id)
    expect(ids[0]).toBe("tool-early")
    expect(ids.slice(-2)).toEqual(["another", "tool"])
    expect(ids).toContain("base")
    expect(plan.image.steps.at(-1)).toEqual({ id: "tool", commands: ["RUN install-tool"] })
  })

  test("folds what the plugins contribute into one sandbox spec", async () => {
    const one: EgressRule = { domain: "one.example", headers: { Authorization: "Bearer $TOKEN" }, secret: "sbx-one" }
    const two: EgressRule = { domain: "two.example", headers: { "X-Key": "fixed" } }
    const edge: SidecarSpec = { name: "edge", image: { base: "alpine", steps: [] }, command: ["edge"], secrets: ["sbx-edge"], identityToken: true, memoryMiB: 256 }
    const first: SandboxPlugin = { id: "first", kind: "credential", sandbox: () => ({ env: { A: "from first", SHARED: "from first" }, egress: [one], sidecars: [edge], ports: [3773] }) }
    const silent: SandboxPlugin = { id: "silent", kind: "tool", sandbox: () => ({}) }
    const second: SandboxPlugin = {
      id: "second",
      kind: "tool",
      sandbox: () => ({ env: { B: "from second", SHARED: "from second" }, egress: [two, one], ports: [8080], inboundCidrs: ["203.0.113.7/32"] }),
    }
    const hookless: SandboxPlugin = { id: "hookless", kind: "tool" }
    const { engine, provider } = await setup([first, silent, hookless, second])
    await run(engine.up("api"))

    const spec = provider.instances[0]!.request.spec
    // Environments are merged, a later plugin winning; core's own settings are underneath.
    expect(spec.env).toMatchObject({ A: "from first", B: "from second", SHARED: "from second", GIT_TERMINAL_PROMPT: "0" })
    // Lists are concatenated in plugin order; a header rule another plugin already set for its host is kept once.
    expect(spec.egress).toEqual([one, two])
    expect(spec.sidecars).toEqual([edge])
    expect(spec.ports).toEqual([3773, 8080])
    expect(spec.inboundCidrs).toEqual(["203.0.113.7/32"])
    expect(spec.runtime).toBeUndefined()
  })

  test("refuses two different header rules for one host, from two plugins or from one", async () => {
    const models: SandboxPlugin = { id: "models", kind: "credential", sandbox: () => ({ egress: [{ domain: "wink.example", headers: { Authorization: "Bearer $KEY" }, secret: "p.{person}.models" }] }) }
    const mcp: SandboxPlugin = { id: "mcp", kind: "tool", sandbox: () => ({ egress: [{ domain: "WINK.example", headers: { Authorization: "Bearer $TOKEN" }, secret: "p.{person}.executor" }] }) }
    const both = await setup([models, mcp])
    const message = await refused(both.engine.up("api"))
    expect(message).toContain("the models plugin and the mcp plugin both set headers for wink.example")
    expect(message).toContain("give one of them a host of its own")
    expect(both.provider.instances).toHaveLength(0)

    const twice: SandboxPlugin = { id: "mcp", kind: "tool", sandbox: () => ({ egress: [{ domain: "a.example", headers: { A: "1" } }, { domain: "a.example", headers: { A: "2" } }] }) }
    const one = await setup([twice])
    expect(await refused(one.engine.up("api"))).toContain("the mcp plugin sets two headers for a.example")
  })

  test("a plugin may replace one of core's environment settings", async () => {
    const { engine, provider } = await setup([{ id: "prompting", kind: "tool", sandbox: () => ({ env: { GIT_TERMINAL_PROMPT: "1" } }) }])
    await run(engine.up("api"))
    expect(provider.instances[0]!.request.spec.env.GIT_TERMINAL_PROMPT).toBe("1")
  })

  type Runtime = "gvisor" | "vm" | undefined
  test.each<[string, Runtime, Runtime[], Runtime]>([
    ["nobody asks for one: the provider's default", undefined, [], undefined],
    ["a plugin with nothing to say about it", undefined, [undefined], undefined],
    ["the profile's setting", "gvisor", [], "gvisor"],
    ["the profile's setting, plugins silent", "vm", [undefined], "vm"],
    ["a plugin's", undefined, ["gvisor"], "gvisor"],
    ["vm then gvisor from plugins", undefined, ["vm", "gvisor"], "vm"],
    ["gvisor then vm from plugins", undefined, ["gvisor", "vm"], "vm"],
    ["vm then a silent plugin", undefined, ["vm", undefined], "vm"],
    ["vm in the settings, gvisor from a plugin", "vm", ["gvisor"], "vm"],
    ["gvisor in the settings, vm from a plugin", "gvisor", ["vm"], "vm"],
    ["gvisor in the settings, vm from one plugin of several", "gvisor", [undefined, "vm", "gvisor"], "vm"],
  ])('runtime, where "vm" wins over anything else: %s', async (_case, setting, plugins, want) => {
    const { engine, provider } = await setup(
      plugins.map((runtime, i): SandboxPlugin => ({ id: `p${i}`, kind: "tool", sandbox: () => (runtime ? { runtime } : {}) })),
      { settings: setting ? { runtime: setting } : {} },
    )
    await run(engine.up("api"))
    expect(provider.instances[0]!.request.spec.runtime).toBe(want)
  })

  test("uploads the guest bundle, then raises the flag the instance's main command waits for", async () => {
    const net: SandboxPlugin = {
      id: "net",
      kind: "network",
      guest: () => ({
        env: { SBX_NETWORK: "test-net", EDITOR: "vi" },
        secretEnv: { JOIN_KEY: "one-shot-secret" },
        files: [{ path: "/run/sbx/net.json", content: '{"mtu":1280}', mode: "644" }],
        steps: [
          { kind: "boot", order: 20, name: "net", script: "echo joining\n" },
          { kind: "stop", order: 50, name: "net", script: "echo leaving\n" },
        ],
      }),
    }
    const { engine, provider } = await setup([net])
    await run(engine.up("api"))
    const instance = provider.instances[0]!

    // One upload, before anything asks how the boot is going.
    expect(story(provider)).toEqual(["create sbx-api", "upload to sb-1", "boot state of sb-1?"])
    for (const path of ["/run/sbx/boot.sh", "/run/sbx/stop.sh", "/run/sbx/env", "/run/sbx/agents.json", "/run/sbx/net.json", "/run/sbx/boot.d/20-net.sh", "/run/sbx/stop.d/50-net.sh"]) {
      expect([...instance.files.keys()]).toContain(path)
    }
    expect(instance.files.get("/run/sbx/boot.d/20-net.sh")).toEqual({ content: "echo joining\n", mode: "700" })
    expect(instance.files.get("/run/sbx/net.json")).toEqual({ content: '{"mtu":1280}', mode: "644" })

    // The environment file has core's settings, the plugin's, and its one-shot value.
    expect(instance.files.get("/run/sbx/env")!.mode).toBe("600")
    for (const line of ["SBX_NAME='api'", "SBX_FIRST_BOOT='1'", "SBX_REPO=''", "SBX_WORKDIR='/work/work'", "SBX_WELCOME='1'", "SBX_WELCOME_PROMPT='hello world'", "SBX_NETWORK='test-net'", "EDITOR='vi'", "JOIN_KEY='one-shot-secret'"]) {
      expect(envFile(provider)).toContain(line)
    }
    // ...which is the only place that value goes: not the instance's own environment or anything else it is created with.
    expect(JSON.stringify(instance.request)).not.toContain("one-shot-secret")
    expect(instance.request.spec.env).not.toHaveProperty("JOIN_KEY")
    expect(instance.request.spec.env).not.toHaveProperty("EDITOR")

    // The main command waits for exactly the flag this upload raised.
    const flag = /\/run\/sbx\/go-[0-9a-f]+/.exec(instance.request.command.join(" "))?.[0]
    expect(flag).toBeDefined()
    expect(instance.request.command.join(" ")).toContain("exec bash /run/sbx/boot.sh")
    expect(instance.files.has(flag!)).toBe(true)
    expect(String(instance.execs[0]!.stdin!).trimEnd().split("\n").at(-1)).toBe(`touch '${flag}'`)
  })

  test("tells the plugins: afterBoot, then ready (introducing it on the first boot), then info", async () => {
    const provider = fakeProvider()
    const seen: Record<string, unknown> = {}
    const client: SandboxPlugin = {
      id: "client",
      kind: "client",
      afterBoot: async (ctx, instance) => {
        provider.timeline.push("afterBoot")
        seen.afterBoot = { sandbox: ctx.sandbox, planning: ctx.planning, instance: instance.id, answer: (await instance.exec("echo hi")).code }
      },
      ready: (ctx, instance, options) => {
        provider.timeline.push("ready")
        seen.ready = { firstBoot: ctx.sandbox.firstBoot, instance: instance.id, options }
      },
      info: (_ctx, instance) => {
        provider.timeline.push("info")
        return [`https://${instance.id}.example`, "thread: none yet"]
      },
    }
    const { engine } = await setup([client], { provider })
    await run(engine.up("api"))

    expect(story(provider)).toEqual(["create sbx-api", "upload to sb-1", "boot state of sb-1?", "afterBoot", "exec sb-1: echo hi", "ready", "info"])
    const sandbox: SandboxInfo = { name: "api", repo: null, branch: null, workdir: "/work/work", repos: [], extraRepos: [], firstBoot: true, kind: "dev", owner: me() }
    expect(seen.afterBoot).toEqual({ sandbox, planning: false, instance: "sb-1", answer: 0 })
    expect(seen.ready).toEqual({ firstBoot: true, instance: "sb-1", options: { pair: true, open: true } })
    // Where the sandbox is comes from the network plugin; here there is none, so its instance is named.
    expect(printed).toEqual(["\napi: sb-1  (empty → /work/work)", "  https://sb-1.example", "  thread: none yet"])
  })

  test("a second up on an awake sandbox creates nothing", async () => {
    const provider = fakeProvider()
    const introductions: unknown[] = []
    const client: SandboxPlugin = { id: "client", kind: "client", ready: (_ctx, instance, options) => void introductions.push({ instance: instance.id, ...options }) }
    const { engine, store } = await setup([client], { provider })
    await run(engine.up("api"))
    const first = store.get("api")!
    const events = provider.timeline.length

    await run(engine.up("api"))
    expect(provider.requests).toHaveLength(1)
    expect(provider.instances).toHaveLength(1)
    expect(provider.timeline).toHaveLength(events) // not a single call to the provider
    expect(store.get("api")).toEqual(first)
    expect(said).toContain("api is already awake")
    // It is introduced to this machine again (someone else may have woken it), without pairing...
    expect(introductions).toEqual([{ instance: "sb-1", pair: true, open: true }, { instance: "sb-1", pair: false, open: true }])
    // ...unless asked.
    await run(engine.up("api", { pair: true, open: false }))
    expect(introductions.at(-1)).toEqual({ instance: "sb-1", pair: true, open: false })
    expect(provider.requests).toHaveLength(1)
    expect(printed.filter((line) => line.startsWith("\napi: "))).toHaveLength(3)
  })

  test("the repo: given, or the profile's, or none", async () => {
    const seen: SandboxInfo[] = []
    const watcher: SandboxPlugin = { id: "watcher", kind: "tool", sandbox: (ctx) => (seen.push(ctx.sandbox), {}) }
    const { engine, provider, store } = await setup([watcher], { settings: { repo: "acme/main", repos: ["acme/web", "https://git.example/tools.git", "acme/api"] } })

    await run(engine.up("one", { repo: "acme/api", branch: "feature/x" }))
    expect(store.get("one")).toMatchObject({ repo: "https://github.com/acme/api", branch: "feature/x", workdir: "/work/api" })
    // Its own repo first, then the profile's others, each once.
    expect(seen.at(-1)).toEqual({ name: "one", repo: "https://github.com/acme/api", branch: "feature/x", workdir: "/work/api", repos: ["api", "web", "tools"], extraRepos: ["https://github.com/acme/web", "https://git.example/tools.git"], firstBoot: true, kind: "dev", owner: me() })
    for (const line of ["SBX_REPO='https://github.com/acme/api'", "SBX_BRANCH='feature/x'", "SBX_WORKDIR='/work/api'"]) expect(envFile(provider, 0)).toContain(line)

    await run(engine.up("two"))
    expect(store.get("two")).toMatchObject({ repo: "https://github.com/acme/main", branch: null, workdir: "/work/main" })
    expect(seen.at(-1)!.repos).toEqual(["main", "web", "tools", "api"])

    await run(engine.up("three", { repo: "git@git.example:team/thing.git" }))
    expect(store.get("three")).toMatchObject({ repo: "git@git.example:team/thing.git", workdir: "/work/thing" })

    const none = await setup()
    await run(none.engine.up("empty"))
    expect(none.store.get("empty")).toMatchObject({ repo: null, workdir: "/work/work" })
  })

  test("more repos for one sandbox: cloned next to its main one, kept for every wake, the profile's after", async () => {
    const seen: SandboxInfo[] = []
    const watcher: SandboxPlugin = { id: "watcher", kind: "tool", sandbox: (ctx) => (seen.push(ctx.sandbox), {}) }
    const { engine, provider, store } = await setup([watcher], { settings: { repos: ["acme/docs", "acme/web"] } })

    await run(engine.up("multi", { repo: "acme/api", repos: ["acme/web", "git@git.example:team/tools.git", "acme/web"] }))
    expect(store.get("multi")!.plugins.core?.repos).toEqual(["https://github.com/acme/web", "git@git.example:team/tools.git"])
    // Its own first, then the profile's; acme/web once.
    expect(seen.at(-1)!.repos).toEqual(["api", "web", "tools", "docs"])
    expect(seen.at(-1)!.extraRepos).toEqual(["https://github.com/acme/web", "git@git.example:team/tools.git", "https://github.com/acme/docs"])
    expect(envFile(provider, 0)).toContain("SBX_EXTRA_REPOS='https://github.com/acme/web git@git.example:team/tools.git https://github.com/acme/docs'")

    // A later wake has them without being told again, and one more is added to the ones it has.
    await run(engine.sleep("multi"))
    await run(engine.up("multi", { repo: "acme/api", repos: ["acme/infra"] }))
    expect(store.get("multi")!.plugins.core?.repos).toEqual(["https://github.com/acme/web", "git@git.example:team/tools.git", "https://github.com/acme/infra"])
    expect(seen.at(-1)!.repos).toEqual(["api", "web", "tools", "infra", "docs"])

    // More repos need a main one, and each is a repo.
    expect(await refused(engine.up("nomain", { repos: ["acme/web"] }))).toBe("the first --repo is the sandbox's main repo, and the others are cloned next to it: give its main repo first")
    expect(await refused(engine.up("bad", { repo: "acme/api", repos: ["--upload-pack=x"] }))).toBe('a repo is "owner/name" or a git URL, with #BRANCH for a branch of its own, not "--upload-pack=x"')
    expect(store.get("nomain")).toBeNull()

    // plan says the same, creating nothing.
    const plan = await run(engine.plan("later", { repo: "acme/api", repos: ["acme/web"] }))
    expect(plan.repo).toBe("https://github.com/acme/api")
    expect(plan.repos).toEqual(["https://github.com/acme/web", "https://github.com/acme/docs"])
    expect(store.get("later")).toBeNull()
  })

  test("a repo after the main one may have a branch of its own; the main one's is --branch, and two repos never share a directory", async () => {
    const { engine, provider, store } = await setup([], { settings: { repos: ["acme/docs#dev"] } })
    await run(engine.up("br", { repo: "acme/web", branch: "main", repos: ["acme/api#fix/login"] }))
    expect(store.get("br")!.plugins.core?.repos).toEqual(["https://github.com/acme/api#fix/login"])
    expect(envFile(provider, 0)).toContain("SBX_EXTRA_REPOS='https://github.com/acme/api#fix/login https://github.com/acme/docs#dev'")
    expect(envFile(provider, 0)).toContain("SBX_REPO_DIRS='/work/web /work/api /work/docs'")

    expect(await refused(engine.up("hashed", { repo: "https://github.com/acme/web#fix" }))).toBe("the main repo's branch is given with --branch: `--repo https://github.com/acme/web --branch fix`. #BRANCH is for the repos after it")
    expect(await refused(engine.up("dash", { repo: "acme/web", repos: ["acme/api#-x"] }))).toBe('a repo is "owner/name" or a git URL, with #BRANCH for a branch of its own, not "acme/api#-x"')
    expect(await refused(engine.up("two", { repo: "acme/web", repos: ["acme/api", "other/api"] }))).toBe("https://github.com/other/api would be in /work/api, where https://github.com/acme/api is: each repo of a sandbox has a directory of its own")
    expect(await refused(engine.up("br", { repo: "acme/web", repos: ["acme/api#other"] }))).toBe("https://github.com/acme/api#other would be in /work/api, where https://github.com/acme/api#fix/login is: each repo of a sandbox has a directory of its own (`sbx repos br --rm REPO` takes one away)")
    expect(store.get("two")).toBeNull()
  })

  test("sbx repos: added and taken away without waking anything; the main repo and the profile's are not a sandbox's to drop", async () => {
    const { engine, provider, store } = await setup([], { settings: { repos: ["acme/docs"] } })
    await run(engine.up("rp", { repo: "acme/web", repos: ["acme/api"] }))
    await run(engine.sleep("rp"))
    const execs = provider.execs.length

    const added = await run(engine.repos("rp", ["acme/tools#dev", "acme/infra"], []))
    expect(added).toEqual({ repos: ["https://github.com/acme/api", "https://github.com/acme/tools#dev", "https://github.com/acme/infra"], added: ["https://github.com/acme/tools#dev", "https://github.com/acme/infra"], removed: [], cloned: null })
    expect(said).toContain("rp is asleep: they are cloned when it wakes (`sbx up rp`)")
    expect(provider.execs.length).toBe(execs)
    expect(store.get("rp")!.status).toBe("asleep")

    // By the repo without its branch, by its directory, as given.
    const removed = await run(engine.repos("rp", [], ["acme/tools", "infra"]))
    expect(removed.removed).toEqual(["https://github.com/acme/tools#dev", "https://github.com/acme/infra"])
    expect(removed.repos).toEqual(["https://github.com/acme/api"])
    expect(said).toContain("rp no longer has https://github.com/acme/tools#dev, https://github.com/acme/infra; their checkouts stay in /work, as they were")

    expect(await refused(engine.repos("rp", [], ["acme/web"]))).toBe("acme/web is rp's main repo, which it keeps for good: a sandbox for another one is a new sandbox")
    expect(await refused(engine.repos("rp", [], ["docs"]))).toBe("docs is among the profile's repos (sandbox.repos), which every sandbox of test has: not one rp can drop by itself")
    expect(await refused(engine.repos("rp", [], ["acme/nope"]))).toBe("rp has no repo acme/nope of its own; its own are https://github.com/acme/api")
    expect(await refused(engine.repos("rp", ["other/api"], []))).toBe("https://github.com/other/api would be in /work/api, where https://github.com/acme/api is: each repo of a sandbox has a directory of its own (`--rm` the one there first)")
    expect(await refused(engine.repos("nobody", ["acme/x"], []))).toContain("nobody")
    // Taken away and given another, in one go.
    expect((await run(engine.repos("rp", ["other/api"], ["api"]))).repos).toEqual(["https://github.com/other/api"])
  })

  test("a repo added to an awake sandbox is cloned at once, on its branch, made when the repo lacks it", async () => {
    // A real remote, and the clone script run for real with /work moved under a temp directory.
    const root = realpathSync(mkdtempSync(join(TMP, "clone-now-")))
    const g = (cwd: string, ...args: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@e", "-c", "init.defaultBranch=main", ...args], { cwd, encoding: "utf8" })
    mkdirSync(join(root, "seed"))
    g(join(root, "seed"), "init", "-q")
    writeFileSync(join(root, "seed", "a.txt"), "a\n")
    g(join(root, "seed"), "add", ".")
    g(join(root, "seed"), "commit", "-q", "-m", "one")
    g(join(root, "seed"), "branch", "dev")
    g(root, "clone", "-q", "--bare", join(root, "seed"), join(root, "lib.git"))
    g(root, "clone", "-q", "--bare", join(root, "seed"), join(root, "tools.git"))
    const provider = fakeProvider({
      exec: (command, call) => {
        if (!command.startsWith("bash -s -- ")) return undefined
        const done = spawnSync("bash", ["-c", `set -- ${command.slice("bash -s -- ".length)}\n${String(call.stdin!).replaceAll("/work/", `${root}/work/`)}`], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: root, GIT_CONFIG_NOSYSTEM: "1" } })
        return { code: done.status ?? 1, stdout: done.stdout.replaceAll(`${root}/work/`, "/work/"), stderr: done.stderr }
      },
    })
    mkdirSync(join(root, "work"))
    const { engine } = await setup([], { provider })
    await run(engine.up("hot", { repo: "acme/web" }))
    const done = await run(engine.repos("hot", [`file://${root}/lib.git#dev`, `file://${root}/tools.git#brand-new`, "file:///nowhere/gone.git"], []))
    expect(done.cloned).toEqual(["/work/lib", "/work/tools"])
    expect(g(join(root, "work", "lib"), "rev-parse", "--abbrev-ref", "HEAD").stdout.trim()).toBe("dev")
    expect(g(join(root, "work", "tools"), "rev-parse", "--abbrev-ref", "HEAD").stdout.trim()).toBe("brand-new")
    expect(existsSync(join(root, "work", "gone"))).toBe(false)
    expect(said).toContain("cloned into /work/lib")
    expect(said).toContain("warning: could not clone file:///nowhere/gone.git (`sbx logs` or `sbx run` in it says more); it is tried again on every boot")
    expect(said).toContain("T3 and the panes have them from the sandbox's next boot on")
    // `sbx up` on it, awake, with one more: cloned at once too.
    await run(engine.up("hot", { repo: "acme/web", repos: [`file://${root}/tools.git#brand-new`, `file://${root}/lib.git#dev`] }))
    expect(said.filter((line) => line.startsWith("cloned into"))).toEqual(["cloned into /work/lib", "cloned into /work/tools"])
  })

  test("a new sandbox that could not boot is kept as new, with its repos, and says how to finish it", async () => {
    const broken: SandboxPlugin = { id: "broken", kind: "tool", sandbox: () => { throw new Error("no way") } }
    const { engine, store } = await setup([broken])
    await refused(engine.up("half", { repo: "acme/api", repos: ["acme/web"] }))
    expect(store.get("half")).toMatchObject({ status: "new", repo: "https://github.com/acme/api" })
    expect(store.get("half")!.plugins.core?.repos).toEqual(["https://github.com/acme/web"])
    expect(said).toContain("half is kept as new, with its repos: once that is fixed, `sbx up half` boots it")
  })

  test("an existing sandbox keeps its repo; asking for another one is refused", async () => {
    const { engine, provider } = await setup()
    await run(engine.up("api", { repo: "acme/api" }))
    expect(await refused(engine.up("api", { repo: "acme/other" }))).toBe("api already exists for https://github.com/acme/api, and keeps it as its main repo. To add acme/other next to it: `sbx up api --repo https://github.com/acme/api --repo acme/other`. For a sandbox of its own, pick another name")
    // The same repo, however it is written, is not "another one".
    await run(engine.up("api", { repo: "https://github.com/acme/api" }))
    expect(provider.requests).toHaveLength(1)
  })

  test("sandbox names are lowercase letters, digits and dashes", async () => {
    const { engine, provider, store } = await setup()
    for (const name of ["Api", "a_b", "-lead", "a.b", "a b", "", "a".repeat(32)]) {
      expect(await refused(engine.up(name))).toBe("sandbox names are lowercase letters, digits and dashes (max 31)")
    }
    expect(store.all()).toEqual([])
    expect(provider.requests).toEqual([])
    await run(engine.up("a".repeat(31)))
    await run(engine.up("0-ok"))
    expect(store.all().map((sandbox) => sandbox.name)).toEqual(["0-ok", "a".repeat(31)])
  })

  test("a sandbox of another profile is not this profile's to wake", async () => {
    const store = new state.Store(":memory:")
    const work = await setup([], { store, profile: "work" })
    const personal = await setup([], { store, profile: "personal" })
    await run(work.engine.up("api"))
    expect(await refused(personal.engine.up("api"))).toBe("api belongs to profile work, not personal")
    expect(personal.provider.requests).toEqual([])
    for (const command of [personal.engine.sleep("api"), personal.engine.rm("api", { force: true }), personal.engine.pair("api"), personal.engine.run("api", "true"), personal.engine.logs("api", 10), personal.engine.setup("api")]) {
      expect(await refused(command)).toBe("api belongs to profile work, not personal")
    }
    expect(store.get("api")).toMatchObject({ profile: "work", status: "awake" })
    expect(work.provider.running()).toHaveLength(1)
  })

  test("a plugin that cannot do its part stops it before anything is created", async () => {
    const calls: string[] = []
    const net: SandboxPlugin = {
      id: "net",
      kind: "network",
      preflight: () => {
        calls.push("preflight")
        throw new Error("the OAuth client file is missing")
      },
      guest: () => {
        calls.push("guest")
        return {}
      },
    }
    const { engine, provider, store } = await setup([net])
    expect(await refused(engine.up("api"))).toBe("net: the OAuth client file is missing")
    expect(calls).toEqual(["preflight"])
    expect(store.all()).toEqual([])
    expect(provider.requests).toEqual([])
  })

  test("a failure after the sandbox was created leaves it to be tried again", async () => {
    let broken = true
    const flaky: SandboxPlugin = {
      id: "flaky",
      kind: "credential",
      sandbox: () => {
        if (broken) throw new Error("secret store unreachable")
        return {}
      },
    }
    const { engine, provider, store } = await setup([flaky])
    expect(await refused(engine.up("api"))).toBe("flaky: secret store unreachable")
    expect(store.get("api")).toMatchObject({ status: "new", instanceId: null })
    expect(provider.requests).toEqual([])

    broken = false
    await run(engine.up("api"))
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-1" })
    // Still its first boot.
    expect("spec" in provider.instances[0]!.request.image).toBe(true)
  })

  test("two plugins putting a file in the same place is said so", async () => {
    const file = { path: "/run/sbx/shared.json", content: "{}" }
    const { engine, provider } = await setup([{ id: "a", kind: "tool", guest: () => ({ files: [file] }) }, { id: "b", kind: "tool", guest: () => ({ files: [file] }) }])
    expect(await refused(engine.up("api"))).toBe("guest bundle: b: /run/sbx/shared.json is already provided by another plugin")
    expect(provider.requests).toEqual([])
  })

  test("waits for the boot, reporting each state on the way", async () => {
    const provider = fakeProvider()
    const states = ["", "booting", "booting", "starting-t3", "ready"]
    provider.exec = (command) => (command.includes("cat /run/sbx/state") ? { stdout: `${states.shift() ?? "ready"}\n` } : {})
    const { engine } = await setup([], { provider })
    await run(engine.up("api"))
    expect(said.filter((line) => line.startsWith("  "))).toEqual(["  booting", "  starting-t3", "  ready"])
    expect(story(provider).filter((line) => line === "boot state of sb-1?")).toHaveLength(5)
  })

  test("a boot that fails is reported with its log; the instance stays for a look, and afterBoot still runs", async () => {
    const provider = fakeProvider()
    provider.exec = (command) => {
      if (command.includes("cat /run/sbx/state")) return { stdout: "failed: tailscale up\n" }
      if (command.startsWith("tail -40 /var/log/sbx-boot.log")) return { stdout: "[sbx] joining the tailnet\ntimeout\n" }
    }
    const hooks: string[] = []
    const client: SandboxPlugin = { id: "client", kind: "client", afterBoot: () => void hooks.push("afterBoot"), ready: () => void hooks.push("ready"), info: () => (hooks.push("info"), []) }
    const { engine, store } = await setup([client], { provider })

    expect(await refused(engine.up("api"))).toBe("boot failed: tailscale up\n[sbx] joining the tailnet\ntimeout\n")
    expect(hooks).toEqual(["afterBoot"])
    expect(provider.instances[0]!.running).toBe(true)
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-1" })
    expect(said).toContain("boot failed; instance sb-1 left running for inspection (`sbx logs api`, `sbx rm api`)")
    expect(said.some((line) => line.includes("ready in"))).toBe(false)
  })

  test("an instance that exits during the boot is noticed", async () => {
    const provider = fakeProvider()
    provider.exec = (command, call) => {
      if (!command.includes("cat /run/sbx/state")) return
      provider.kill(call.instance) // it dies right after answering "nothing yet"
      return { stdout: "" }
    }
    const { engine } = await setup([], { provider })
    expect(await refused(engine.up("api"))).toBe("the instance exited during boot")
  })

  test("an upload that fails stops the boot", async () => {
    const provider = fakeProvider()
    provider.exec = (command) => (command === "bash -s" ? { code: 1, stderr: "base64: write error: No space left on device\n" } : undefined)
    const { engine } = await setup([], { provider })
    expect(await refused(engine.up("api"))).toBe("uploading the boot files failed: base64: write error: No space left on device\n")
    expect(story(provider)).toEqual(["create sbx-api", "upload to sb-1"])
  })

  test("a name the provider still holds is tried again until it is free", async () => {
    const provider = fakeProvider()
    provider.nameInUse = 2
    const { engine, store } = await setup([], { provider })
    await run(engine.up("api"))

    expect(provider.requests).toHaveLength(3)
    expect(provider.requests.map((request) => request.name)).toEqual(["sbx-api", "sbx-api", "sbx-api"])
    expect(provider.instances).toHaveLength(1)
    expect(story(provider).slice(0, 3)).toEqual(["create sbx-api: name in use", "create sbx-api: name in use", "create sbx-api"])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-1" })
    // Said once, not on every attempt.
    expect(said.filter((line) => line === "its previous instance is still shutting down; waiting for it")).toHaveLength(1)
  })

  test("...but not for ever: after two minutes it gives up", async () => {
    const provider = fakeProvider()
    provider.nameInUse = Number.POSITIVE_INFINITY
    const { engine, store } = await setup([], { provider })
    // The engine measures the two minutes on the wall clock: every refusal here takes "a minute".
    const now = Date.now.bind(Date)
    const clock = spyOn(Date, "now").mockImplementation(() => now() + provider.requests.length * 61_000)
    try {
      expect(await refused(engine.up("api"))).toBe("api: its previous instance is still shutting down; try again shortly")
    } finally {
      clock.mockRestore()
    }
    expect(provider.requests).toHaveLength(2)
    expect(provider.instances).toEqual([])
    expect(store.get("api")).toMatchObject({ status: "new", instanceId: null })
  })
})

// ---------------------------------------------------------------- what a hook may return

describe("hooks", () => {
  test("a hook may return a plain value, a Promise or an Effect", async () => {
    const provider = fakeProvider()
    const called: string[] = []
    const plain: SandboxPlugin = {
      id: "plain",
      kind: "tool",
      sandbox: () => ({ env: { FROM_PLAIN: "1" } }),
      guest: () => ({ env: { GUEST_PLAIN: "1" } }),
      afterBoot: () => void called.push("plain.afterBoot"),
      ready: () => void called.push("plain.ready"),
      info: () => ["plain line"],
      beforeSleep: () => void called.push("plain.beforeSleep"),
      beforeRemove: () => null,
      removed: () => void called.push("plain.removed"),
      doctor: () => [{ level: "ok", label: "plain is fine" }],
      finish: () => void called.push("plain.finish"),
    }
    const promised: SandboxPlugin = {
      id: "promised",
      kind: "tool",
      sandbox: async () => ({ env: { FROM_PROMISE: "1" } }),
      guest: () => new Promise((resolve) => setTimeout(() => resolve({ env: { GUEST_PROMISE: "1" } }), 5)),
      afterBoot: async () => void called.push("promised.afterBoot"),
      ready: async () => void called.push("promised.ready"),
      info: async () => ["promised line"],
      beforeSleep: async () => void called.push("promised.beforeSleep"),
      beforeRemove: async () => null,
      removed: async () => void called.push("promised.removed"),
      doctor: async () => [{ level: "ok", label: "promised is fine" }],
      finish: async () => void called.push("promised.finish"),
    }
    const effectful: SandboxPlugin = {
      id: "effectful",
      kind: "tool",
      sandbox: () => Effect.succeed({ env: { FROM_EFFECT: "1" } }),
      guest: () =>
        Effect.gen(function* () {
          yield* Effect.sleep("2 millis")
          return { env: { GUEST_EFFECT: "1" } }
        }),
      afterBoot: () => Effect.sync(() => void called.push("effectful.afterBoot")),
      ready: () => Effect.sync(() => void called.push("effectful.ready")),
      info: () => Effect.succeed(["effectful line"]),
      beforeSleep: () => Effect.sync(() => void called.push("effectful.beforeSleep")),
      beforeRemove: () => Effect.succeed(null),
      removed: () => Effect.sync(() => void called.push("effectful.removed")),
      doctor: () => Effect.succeed([{ level: "ok", label: "effectful is fine" } satisfies Finding]),
      finish: () => Effect.sync(() => void called.push("effectful.finish")),
    }
    const { engine, store } = await setup([plain, promised, effectful], { provider })

    await run(engine.up("api"))
    expect(provider.instances[0]!.request.spec.env).toMatchObject({ FROM_PLAIN: "1", FROM_PROMISE: "1", FROM_EFFECT: "1" })
    for (const line of ["GUEST_PLAIN='1'", "GUEST_PROMISE='1'", "GUEST_EFFECT='1'"]) expect(envFile(provider)).toContain(line)
    expect(printed).toEqual(["\napi: sb-1  (empty → /work/work)", "  plain line", "  promised line", "  effectful line"])

    const findings = await run(engine.doctor)
    for (const id of ["plain", "promised", "effectful"]) expect(findings).toContainEqual({ level: "ok", label: `${id} is fine` })
    await run(engine.sleep("api"))
    await run(engine.rm("api"))
    await run(engine.finish)
    expect(store.get("api")).toBeNull()

    // Each kind of hook ran for each plugin, in the plugins' order.
    expect(called).toEqual(
      ["afterBoot", "ready", "beforeSleep", "removed", "finish"].flatMap((hook) => ["plain", "promised", "effectful"].map((id) => `${id}.${hook}`)),
    )
    expect(said.filter((line) => line.startsWith("warning"))).toEqual([])
  })

  test.each<[string, () => never | Promise<never> | Effect.Effect<never, unknown>, string]>([
    ["throws", () => { throw new Error("no such secret") }, "broken: no such secret"],
    ["throws something that is not an Error", () => { throw "just a string" }, "broken: just a string"], // eslint-disable-line no-throw-literal
    ["returns a Promise that rejects", () => Promise.reject(new Error("no such secret\nwith a stack of details")), "broken: no such secret"],
    ["returns an Effect that fails with an Error", () => Effect.fail(new Error("no such secret")), "broken: no such secret"],
    ["returns an Effect that fails with a value", () => Effect.fail({ code: 7 }), 'broken: {"code":7}'],
    // A message already meant for the person at the terminal is passed on as it is.
    ["returns an Effect that fails with an SbxError", () => Effect.fail(new SbxError({ message: "run `sbx secret github` first" })), "run `sbx secret github` first"],
  ])("a hook that %s stops the command, with the plugin named", async (_how, hook, message) => {
    const { engine, provider } = await setup([{ id: "broken", kind: "credential", sandbox: hook }])
    expect(await refused(engine.plan("api"))).toBe(message)
    expect(await refused(engine.up("api"))).toBe(message)
    expect(provider.requests).toEqual([])
  })

  test("hooks that only react (afterBoot, ready, info) cannot fail the command: a warning, and on it goes", async () => {
    const reached: string[] = []
    const broken: SandboxPlugin = {
      id: "broken",
      kind: "client",
      afterBoot: () => { throw new Error("could not record") },
      ready: () => Promise.reject(new Error("the app is not installed")),
      info: () => Effect.fail(new Error("no address")),
    }
    const after: SandboxPlugin = { id: "after", kind: "network", afterBoot: () => void reached.push("afterBoot"), ready: () => void reached.push("ready"), info: () => ["https://api.example", "still here"] }
    const { engine, store } = await setup([broken, after])
    await run(engine.up("api"))
    expect(store.get("api")!.status).toBe("awake")
    expect(reached).toEqual(["afterBoot", "ready"])
    expect(said).toContain("warning: recording the boot: broken: could not record")
    expect(said).toContain("warning: introducing the sandbox: broken: the app is not installed")
    // A plugin without an address just has no line.
    expect(printed).toEqual(["\napi: https://api.example  (empty → /work/work)", "  still here"])
  })

  test("a plugin's state is its own, per sandbox, and lasts from one command to the next", async () => {
    const seen: Array<Record<string, unknown>> = []
    const counter = (id: string): SandboxPlugin => ({
      id,
      kind: "tool",
      guest: (ctx) => {
        seen.push({ id, sandbox: ctx.sandbox.name, planning: ctx.planning, ...ctx.state.get() })
        // Written while only planning a new sandbox: must go nowhere.
        if (ctx.planning) ctx.state.set({ planned: true })
        return {}
      },
      afterBoot: (ctx) => void ctx.state.set({ boots: ((ctx.state.get().boots as number | undefined) ?? 0) + 1, [`${id}Was`]: "here" }),
    })
    const { engine, store } = await setup([counter("one"), counter("two")])
    await run(engine.up("api"))
    await run(engine.up("web"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))

    expect(store.get("api")!.plugins).toMatchObject({ one: { boots: 2, oneWas: "here" }, two: { boots: 2, twoWas: "here" } })
    // Next to the plugins' own: the engine's note of the provider the sandbox was made with.
    expect(store.get("web")!.plugins).toEqual({
      core: { provider: "fake", resources: { cpu: 2, memory_mb: 4096 } },
      one: { boots: 1, oneWas: "here" },
      two: { boots: 1, twoWas: "here" },
    })
    // On api's second boot each plugin found what it had left, and nothing of the other's.
    expect(seen.filter((s) => s.sandbox === "api" && !s.planning)).toEqual([
      { id: "one", sandbox: "api", planning: false },
      { id: "two", sandbox: "api", planning: false },
      { id: "one", sandbox: "api", planning: false, boots: 1, oneWas: "here" },
      { id: "two", sandbox: "api", planning: false, boots: 1, twoWas: "here" },
    ])
  })
})

// ---------------------------------------------------------------- sleep and wake

describe("sleep", () => {
  test("runs the beforeSleep hooks, the stop steps, snapshots and terminates, in that order", async () => {
    const provider = fakeProvider()
    const tidy: SandboxPlugin = {
      id: "tidy",
      kind: "client",
      beforeSleep: async (ctx, instance) => {
        provider.timeline.push(`tidy.beforeSleep ${ctx.sandbox.name} firstBoot=${ctx.sandbox.firstBoot}`)
        await instance.exec("save-open-files")
      },
    }
    const last: SandboxPlugin = { id: "last", kind: "client", beforeSleep: () => void provider.timeline.push("last.beforeSleep") }
    const { engine, store } = await setup([tidy, last], { provider })
    await run(engine.up("api"))
    const from = provider.timeline.length
    const before = Date.now() / 1000
    await run(engine.sleep("api"))

    expect(story(provider, from)).toEqual([
      "tidy.beforeSleep api firstBoot=false",
      "exec sb-1: save-open-files",
      "last.beforeSleep",
      "stop steps in sb-1",
      "snapshot sb-1 -> im-1",
      "terminate sb-1",
      // The provider snapshots it on the way out too; that one is discarded at the next wake.
      "exit sb-1 -> im-2",
    ])
    expect(provider.running()).toEqual([])
    const sandbox = store.get("api")!
    expect(sandbox).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1", snapshotHistory: [] })
    expect(sandbox.sleptAt!).toBeGreaterThanOrEqual(before - 0.01)
    expect(said).toContain("sleeping api")
    expect(said.some((line) => /^api asleep \(snapshot im-1, \d+s\)$/.test(line))).toBe(true)
    // The stop steps may take their time.
    expect(provider.execs.at(-1)!.timeoutSeconds).toBeGreaterThanOrEqual(60)
  })

  test("a sleep cut off after its stop step is finished by the next up, which then wakes it", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    provider.failing.snapshot = "cut off"
    await expect(run(engine.sleep("api"))).rejects.toThrow("cut off")
    delete provider.failing.snapshot
    expect(provider.running().map((s) => s.id)).toEqual(["sb-1"])

    await run(engine.up("api"))
    expect(said).toContain("sleeping api (an earlier sleep stopped it and did not finish)")
    expect(provider.running().map((s) => s.id)).toEqual(["sb-2"])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-2", snapshotId: "im-1" })
    expect(store.get("api")!.plugins.core!.stopping).toBeUndefined()
  })

  // Each sleep takes one snapshot (im-1, im-3, ...); the instance's own exit snapshot (im-2, ...)
  // is discarded at the next wake.
  test.each<{ keep: number; history: string[][]; deleted: string[] }>([
    { keep: 1, history: [[], [], [], []], deleted: ["im-1", "im-3", "im-5"] },
    { keep: 2, history: [[], ["im-1"], ["im-3"], ["im-5"]], deleted: ["im-1", "im-3"] },
    { keep: 3, history: [[], ["im-1"], ["im-3", "im-1"], ["im-5", "im-3"]], deleted: ["im-1"] },
    // The snapshot just taken is always kept.
    { keep: 0, history: [[], [], [], []], deleted: ["im-1", "im-3", "im-5"] },
  ])("keeps the newest $keep snapshots and deletes the older ones", async ({ keep, history, deleted }) => {
    const { engine, provider, store } = await setup([], { settings: { keepSnapshots: keep } })
    for (let round = 1; round <= 4; round++) {
      await run(engine.up("api"))
      await run(engine.sleep("api"))
      const sandbox = store.get("api")!
      expect(sandbox.snapshotId).toBe(`im-${2 * round - 1}`)
      expect(sandbox.snapshotHistory).toEqual(history[round - 1]!)
      // What the store remembers is exactly what the provider still has, but for the exit snapshot.
      expect([...provider.snapshots].sort()).toEqual([sandbox.snapshotId!, ...sandbox.snapshotHistory, `im-${2 * round}`].sort())
    }
    expect(provider.deletedSnapshots.filter((id) => Number(id.slice(3)) % 2 === 1)).toEqual(deleted)
  })

  test("a beforeSleep hook that fails is a warning, not a reason to stay awake", async () => {
    const reached: string[] = []
    const { engine, store } = await setup([
      { id: "broken", kind: "client", beforeSleep: () => { throw new Error("the app did not answer") } },
      { id: "after", kind: "client", beforeSleep: () => void reached.push("after") },
    ])
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    expect(reached).toEqual(["after"])
    expect(said).toContain("warning: before sleep: broken: the app did not answer")
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: "im-1" })
  })

  test("an old snapshot that cannot be deleted is a warning; the sleep still counts", async () => {
    const { engine, provider, store } = await setup([], { settings: { keepSnapshots: 1 } })
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    provider.failing.deleteSnapshot = "permission denied"
    await run(engine.sleep("api"))
    expect(said).toContain("could not delete old snapshot im-1: fake delete snapshot: permission denied")
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: "im-3", snapshotHistory: [] })
    expect(provider.running()).toEqual([])
  })

  test("a sandbox whose instance is gone is only marked: asleep with a snapshot, crashed without", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("fresh"))
    provider.kill(store.get("fresh")!.instanceId!)
    await run(engine.sleep("fresh"))
    expect(store.get("fresh")).toMatchObject({ status: "crashed", instanceId: null, snapshotId: null })
    expect(said).toContain("fresh: its instance stopped without leaving a snapshot (it left none); there is none to wake from")

    await run(engine.up("seasoned"))
    await run(engine.sleep("seasoned"))
    await run(engine.up("seasoned"))
    provider.kill(store.get("seasoned")!.instanceId!)
    await run(engine.sleep("seasoned"))
    expect(store.get("seasoned")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1" })
    expect(provider.snapshots.size).toBe(1) // nothing new could be taken

    // Asleep already: nothing to do, nothing changed.
    const asleep = store.get("seasoned")
    await run(engine.sleep("seasoned"))
    expect(store.get("seasoned")).toEqual(asleep)
  })

  test("a sandbox nobody knows is refused", async () => {
    const { engine } = await setup()
    expect(await refused(engine.sleep("ghost"))).toBe("no sandbox named ghost")
  })

  test("a snapshot that fails leaves the sandbox awake and running", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    provider.failing.snapshot = "quota exceeded"
    expect(await refused(engine.sleep("api"))).toBe("fake snapshot: quota exceeded")
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-1", snapshotId: null })
    expect(provider.running()).toHaveLength(1)
  })

  // BUG (src/core/engine.ts:332-340): the new snapshot is written to the store only after
  // `terminate` and the pruning of old snapshots. If terminate fails (a network error, say), the
  // command fails with the store still pointing at the previous snapshot: the one just taken is
  // forgotten (and never deleted), and since the instance may well be gone, the next `up`
  // restores the older snapshot, or builds from the image if this was the first sleep, losing
  // the work. Suggested fix: `store.update(name, { snapshotId: snapshot, snapshotHistory: ... })`
  // straight after `instance.snapshot`, then terminate, then mark it asleep.
  test("a snapshot that was taken is remembered even if stopping the instance then fails", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    provider.failing.terminate = "connection reset"
    expect(await refused(engine.sleep("api"))).toBe("fake terminate: connection reset")
    expect(provider.snapshots.has("im-1")).toBe(true)
    expect(store.get("api")!.snapshotId).toBe("im-1")
  })

  test("emits phase markers during sleep (with and without beforeSleep or stopAndSnapshot)", async () => {
    const { engine } = await setup()
    await run(engine.up("api"))
    said.length = 0
    await run(engine.sleep("api"))
    expect(said).toContain("sleeping api")
    expect(said).not.toContain("  saving state")
    expect(said.slice(said.indexOf("sleeping api"))).toEqual([
      "sleeping api",
      "  stopping services",
      "  snapshotting filesystem",
      "  stopping instance",
      expect.stringMatching(/^api asleep \(snapshot im-1, \d+s\)$/),
    ])

    const hookPlugin: SandboxPlugin = { id: "tidy", kind: "client", beforeSleep: () => {} }
    const withHook = await setup([hookPlugin])
    await run(withHook.engine.up("api"))
    said.length = 0
    await run(withHook.engine.sleep("api"))
    expect(said.indexOf("  saving state")).toBeGreaterThan(said.indexOf("sleeping api"))
    expect(said.indexOf("  stopping services")).toBeGreaterThan(said.indexOf("  saving state"))

    const provider = fakeProvider()
    const wrapCombined = (inst: ProviderInstance): ProviderInstance => ({
      ...inst,
      stopAndSnapshot: inst.exec("[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*").pipe(Effect.andThen(inst.snapshot)),
    })
    const { engine: combinedEngine } = await setup([], {
      provider: overrideProvider(provider, (svc) => ({
        create: (req, opts) => svc.create(req, opts).pipe(Effect.map(wrapCombined)),
        find: (id) => svc.find(id).pipe(Effect.map((inst) => (inst ? wrapCombined(inst) : null))),
      })),
    })
    await run(combinedEngine.up("api"))
    said.length = 0
    await run(combinedEngine.sleep("api"))
    expect(said).toEqual([
      "sleeping api",
      "  stopping services and snapshotting filesystem",
      "  stopping instance",
      expect.stringMatching(/^api asleep \(snapshot im-1, \d+s\)$/),
    ])
  })

  test("emits periodic heartbeats for slow stop steps, beforeSleep hooks, and snapshots, and stops ticking afterward", async () => {
    const waitForSaid = async (line: string, timeoutMs = 2000) => {
      const deadline = Date.now() + timeoutMs
      while (!said.includes(line)) {
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${JSON.stringify(line)} in ${JSON.stringify(said)}`)
        await new Promise((r) => setTimeout(r, 2))
      }
    }

    const provider = fakeProvider()
    let slowMode: "sleep" | "snapshot" = "sleep"
    const wrapInst = (inst: ProviderInstance): ProviderInstance => ({
      ...inst,
      exec: (command, execOpts) => {
        if (slowMode === "sleep" && command.includes("/run/sbx/stop.sh")) {
          return Effect.promise(async () => {
            execOpts?.onStdout?.("S:docker\n")
            await waitForSaid("  still stopping services (docker, 15s)")
            execOpts?.onStdout?.("stopped\n")
            return { code: 0, stdout: "S:docker\nstopped\n", stderr: "" }
          })
        }
        return inst.exec(command, execOpts)
      },
      snapshot: Effect.promise(() =>
        waitForSaid(slowMode === "sleep" ? "  still snapshotting filesystem (30s)" : "  still snapshotting filesystem (15s)"),
      ).pipe(Effect.andThen(inst.snapshot)),
    })
    const slowPlugin: SandboxPlugin = {
      id: "slow",
      kind: "client",
      beforeSleep: async () => {
        await waitForSaid("  still saving state (slow, 15s)")
      },
    }
    const { engine } = await setup([slowPlugin], {
      provider: overrideProvider(provider, (svc) => ({
        create: (req, opts) => svc.create(req, opts).pipe(Effect.map(wrapInst)),
        find: (id) => svc.find(id).pipe(Effect.map((inst) => (inst ? wrapInst(inst) : null))),
      })),
    })

    await run(engine.up("api"))
    said.length = 0
    await run(engine.sleep("api"))

    expect(said).toContain("  still saving state (slow, 15s)")
    expect(said).toContain("  still stopping services (docker, 15s)")
    const hb15 = said.indexOf("  still snapshotting filesystem (15s)")
    const hb30 = said.indexOf("  still snapshotting filesystem (30s)")
    expect(hb15).toBeGreaterThan(-1)
    expect(hb30).toBeGreaterThan(hb15)

    const countBefore = said.filter((l) => l.startsWith("  still ")).length
    await new Promise((r) => setTimeout(r, 25))
    expect(said.filter((l) => l.startsWith("  still ")).length).toBe(countBefore)

    // Live `sbx snapshot` also announces and emits heartbeats without duplicating the phase line.
    await run(engine.up("api"))
    slowMode = "snapshot"
    said.length = 0
    const live = await run(engine.snapshot("api"))
    expect(said).toContain("snapshotting api")
    expect(said).not.toContain("  snapshotting filesystem")
    expect(said).toContain("  still snapshotting filesystem (15s)")
    expect(said.some((l) => new RegExp(`^snapshotted api \\(${live.snapshotId}, \\d+s\\)$`).test(l))).toBe(true)
  })
})

describe("waking", () => {
  test("restores the newest snapshot instead of building the image", async () => {
    const provider = fakeProvider()
    const seen: Array<{ hook: string; firstBoot: boolean; pair?: boolean }> = []
    const client: SandboxPlugin = {
      id: "client",
      kind: "client",
      image: () => {
        throw new Error("the image is not needed for a wake")
      },
      sandbox: (ctx) => (seen.push({ hook: "sandbox", firstBoot: ctx.sandbox.firstBoot }), { env: { WAKES: "yes" } }),
      guest: (ctx) => (ctx.planning || seen.push({ hook: "guest", firstBoot: ctx.sandbox.firstBoot }), {}),
      afterBoot: (ctx) => void seen.push({ hook: "afterBoot", firstBoot: ctx.sandbox.firstBoot }),
      ready: (ctx, _instance, options) => void seen.push({ hook: "ready", firstBoot: ctx.sandbox.firstBoot, pair: options.pair }),
    }
    const { engine, store } = await setup([client], { provider, settings: { keepSnapshots: 3 } })
    // Asleep twice already, so there is a history to pick the newest from.
    store.create("api", "test", null, null, "/work/work")
    provider.snapshots.add("im-old").add("im-new")
    store.update("api", { status: "asleep", snapshotId: "im-new", snapshotHistory: ["im-old"] })

    await run(engine.up("api"))
    const instance = provider.instances[0]!
    expect(instance.request.image).toEqual({ snapshot: "im-new" })
    expect(instance.request.name).toBe("sbx-api")
    expect(instance.request.spec.env).toMatchObject({ WAKES: "yes" })
    expect(said).toContain("waking api")
    expect(said).not.toContain("creating api")
    expect(envFile(provider)).toContain("SBX_FIRST_BOOT='0'")
    // A fresh bundle goes up on every wake; plugins are told it is not the first boot, and it is not introduced again.
    expect(instance.files.has("/run/sbx/boot.sh")).toBe(true)
    expect(seen).toEqual([
      { hook: "sandbox", firstBoot: false },
      { hook: "guest", firstBoot: false },
      { hook: "afterBoot", firstBoot: false },
      { hook: "ready", firstBoot: false, pair: false },
    ])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: instance.id, snapshotId: "im-new", snapshotHistory: ["im-old"] })
  })

  test("a sleep and a wake: each boot waits for a flag of its own", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api", { pair: true }))

    expect(provider.instances.map((s) => [s.id, s.running, "snapshot" in s.request.image ? s.request.image.snapshot : "image"])).toEqual([
      ["sb-1", false, "image"],
      ["sb-2", true, "im-1"],
    ])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-2", snapshotId: "im-1" })
    const flags = provider.instances.map((s) => /\/run\/sbx\/go-[0-9a-f]+/.exec(s.request.command.join(" "))![0])
    expect(flags[0]).not.toBe(flags[1])
    expect(provider.instances[1]!.files.has(flags[1]!)).toBe(true)
    expect(provider.instances[1]!.files.has(flags[0]!)).toBe(false)
  })

  test("a wake right after a sleep waits for the provider to release the name", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    provider.nameInUse = 1
    await run(engine.up("api"))
    expect(provider.requests.map((r) => ("snapshot" in r.image ? r.image.snapshot : "image"))).toEqual(["image", "im-1", "im-1"])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-2" })
  })

  test("a sandbox whose instance stopped without a sleep is restored from its last snapshot", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    provider.kill("sb-2") // the provider's lifetime limit, or a crash
    expect(store.get("api")!.status).toBe("awake")

    await run(engine.up("api"))
    expect(said).toContain("api: its instance stopped without leaving a snapshot (it left none); the last one is what it wakes from")
    expect(provider.instances[2]!.request.image).toEqual({ snapshot: "im-1" })
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-3" })
  })

  test("with no snapshot at all it starts over from the image, as a first boot", async () => {
    const pairs: boolean[] = []
    const { engine, provider, store } = await setup([{ id: "client", kind: "client", ready: (_ctx, _instance, options) => void pairs.push(options.pair) }])
    await run(engine.up("api"))
    provider.kill("sb-1")
    await run(engine.up("api"))
    expect("spec" in provider.instances[1]!.request.image).toBe(true)
    expect(pairs).toEqual([true, true])
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: "sb-2", snapshotId: null })
  })
})

// ---------------------------------------------------------------- rm

describe("rm", () => {
  test("is refused while a plugin has a reason, and nothing is touched", async () => {
    const provider = fakeProvider()
    const asked: Array<string | null> = []
    const cleanups: string[] = []
    const careful: SandboxPlugin = {
      id: "careful",
      kind: "client",
      beforeRemove: async (ctx, instance) => {
        asked.push(instance ? instance.id : null)
        return instance && (await instance.exec("git status --porcelain")).stdout ? `${ctx.sandbox.name} has uncommitted changes (--force to remove it anyway)` : null
      },
      beforeSleep: () => void cleanups.push("beforeSleep"),
      removed: () => void cleanups.push("removed"),
    }
    provider.exec = (command) => (command === "git status --porcelain" ? { stdout: " M src/app.ts\n" } : undefined)
    const { engine, store } = await setup([careful], { provider })
    await run(engine.up("api"))
    const before = store.get("api")
    const events = provider.timeline.length

    expect(await refused(engine.rm("api"))).toBe("api has uncommitted changes (--force to remove it anyway)")
    expect(asked).toEqual(["sb-1"])
    expect(cleanups).toEqual([])
    expect(store.get("api")).toEqual(before)
    expect(provider.running()).toHaveLength(1)
    expect(story(provider, events)).toEqual(["exec sb-1: git status --porcelain"])
  })

  test("--force goes ahead without asking, and tells the plugins it is gone", async () => {
    const provider = fakeProvider()
    const asked: string[] = []
    const careful: SandboxPlugin = {
      id: "careful",
      kind: "client",
      beforeRemove: () => (asked.push("beforeRemove"), "never without force"),
      beforeSleep: () => void provider.timeline.push("careful.beforeSleep"),
      removed: (ctx) => void provider.timeline.push(`careful.removed ${ctx.sandbox.name} ${JSON.stringify(ctx.state.get())}`),
      afterBoot: (ctx) => void ctx.state.set({ device: "node-1" }),
    }
    const { engine, store } = await setup([careful], { provider, settings: { keepSnapshots: 3 } })
    for (let i = 0; i < 2; i++) {
      await run(engine.up("api"))
      await run(engine.sleep("api"))
    }
    await run(engine.up("api"))
    expect(await refused(engine.rm("api"))).toBe("never without force")
    const events = provider.timeline.length
    asked.length = 0

    await run(engine.rm("api", { force: true }))
    expect(asked).toEqual([])
    // The plugins get to save what they need while it still runs; `removed` can still read its state.
    expect(story(provider, events)).toEqual(["careful.beforeSleep", "terminate sb-3", "exit sb-3 -> im-5", "discard exit sb-3", "delete im-3", "delete im-1", 'careful.removed api {"device":"node-1"}'])
    expect(provider.running()).toEqual([])
    expect(provider.snapshots.size).toBe(0)
    expect(store.get("api")).toBeNull()
    expect(said).toContain("removed api")
    // The name is free again.
    await run(engine.up("api"))
    expect(store.get("api")).toMatchObject({ status: "awake", snapshotId: null, plugins: { careful: { device: "node-1" } } })
  })

  test("asleep, plugins are asked without an instance; no reason means go", async () => {
    const provider = fakeProvider()
    const asked: Array<string | null> = []
    const removed: string[] = []
    const plugins: SandboxPlugin[] = [
      { id: "one", kind: "client", beforeRemove: (_ctx, instance) => (asked.push(instance ? instance.id : null), null), removed: () => void removed.push("one") },
      { id: "two", kind: "client", beforeRemove: () => "", removed: () => void removed.push("two") },
    ]
    const { engine, store } = await setup(plugins, { provider })
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    const events = provider.timeline.length

    await run(engine.rm("api"))
    expect(asked).toEqual([null])
    expect(removed).toEqual(["one", "two"])
    // Also the exit snapshot its last instance left as `sbx sleep` stopped it.
    expect(story(provider, events)).toEqual(["delete im-1", "discard exit sb-1"])
    expect(store.get("api")).toBeNull()
  })

  test("the first plugin with a reason is the one quoted", async () => {
    const { engine, store } = await setup([
      { id: "quiet", kind: "client", beforeRemove: () => null },
      { id: "first", kind: "client", beforeRemove: () => "a thread is still running" },
      { id: "second", kind: "client", beforeRemove: () => "unpushed commits" },
    ])
    await run(engine.up("api"))
    expect(await refused(engine.rm("api"))).toBe("a thread is still running")
    expect(store.get("api")).not.toBeNull()
  })

  test("a beforeRemove hook that fails refuses the removal too (it could not be asked)", async () => {
    const { engine, store } = await setup([{ id: "asker", kind: "client", beforeRemove: () => { throw new Error("the sandbox did not answer") } }])
    await run(engine.up("api"))
    expect(await refused(engine.rm("api"))).toBe("asker: the sandbox did not answer")
    expect(store.get("api")).not.toBeNull()
    await run(engine.rm("api", { force: true }))
    expect(store.get("api")).toBeNull()
  })

  test("keepSnapshot leaves the snapshots with the provider", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.rm("api", { keepSnapshot: true }))
    expect(store.get("api")).toBeNull()
    // The snapshots it woke from are kept; only exit snapshots nothing uses are gone.
    expect([...provider.snapshots].sort()).toEqual(["im-1", "im-3"])
    expect(provider.deletedSnapshots).toEqual(["im-2", "im-4"])
  })

  test("cleanup that fails is a warning; the sandbox is removed all the same", async () => {
    const provider = fakeProvider()
    const reached: string[] = []
    const { engine, store } = await setup(
      [
        { id: "device", kind: "network", removed: () => { throw new Error("remove work-api from the tailnet by hand (HTTP 403)") } },
        { id: "after", kind: "client", removed: () => void reached.push("after") },
      ],
      { provider },
    )
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    provider.failing.deleteSnapshot = "permission denied"
    await run(engine.rm("api"))
    expect(said).toContain("could not delete snapshot im-1: fake delete snapshot: permission denied")
    expect(said).toContain("warning: cleaning up: device: remove work-api from the tailnet by hand (HTTP 403)")
    expect(reached).toEqual(["after"])
    expect(store.get("api")).toBeNull()
  })

  test("a sandbox nobody knows is refused", async () => {
    const { engine } = await setup()
    expect(await refused(engine.rm("ghost"))).toBe("no sandbox named ghost")
    expect(await refused(engine.rm("ghost", { force: true }))).toBe("no sandbox named ghost")
  })
})

// ---------------------------------------------------------------- check

describe("check", () => {
  const statuses = (store: Store) => Object.fromEntries(store.all().map((sandbox) => [sandbox.name, sandbox.status]))

  test("a sandbox whose instance is gone is marked: asleep with a snapshot, crashed without", async () => {
    const world = await setup()
    await run(world.engine.up("fresh"))
    await run(world.engine.up("seasoned"))
    await run(world.engine.sleep("seasoned"))
    await run(world.engine.up("seasoned"))
    for (const name of ["fresh", "seasoned"]) world.provider.kill(world.store.get(name)!.instanceId!)

    await run(world.engine.check)
    expect(world.store.get("fresh")).toMatchObject({ status: "crashed", instanceId: null, snapshotId: null })
    expect(world.store.get("seasoned")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1" })
    expect(said).toContain("fresh: its instance stopped without leaving a snapshot (it left none); there is none to wake from")
    expect(said).toContain("seasoned: its instance stopped without leaving a snapshot (it left none); the last one is what it wakes from")
  })

  test("a sandbox that still runs is left alone, however long it has been idle: it sleeps itself", async () => {
    const world = await setup()
    await run(world.engine.up("api"))
    world.store.update("api", { wokeAt: Date.now() / 1000 - 23.9 * 3600 })
    await run(world.engine.check)
    expect(statuses(world.store)).toEqual({ api: "awake" })
    expect(world.provider.timeline.filter((line) => /^(snapshot|terminate)/.test(line))).toEqual([])
  })

  test("only this profile's awake sandboxes are looked at, and nothing is woken to look", async () => {
    const store = new state.Store(":memory:")
    const work = await setup([], { store, profile: "work" })
    const personal = await setup([], { store, profile: "personal" })
    await run(work.engine.up("work-gone"))
    await run(personal.engine.up("personal-gone"))
    await run(work.engine.up("work-asleep"))
    await run(work.engine.sleep("work-asleep"))
    work.provider.exit(store.get("work-gone")!.instanceId!)
    personal.provider.exit(store.get("personal-gone")!.instanceId!)
    const created = work.provider.requests.length

    await run(work.engine.check)
    expect(statuses(store)).toEqual({ "personal-gone": "awake", "work-asleep": "asleep", "work-gone": "asleep" })
    expect(work.provider.requests).toHaveLength(created)
  })
})

// The connection can drop while the stop script runs (this machine went to sleep, say), after
// the script already stopped things. Giving up there would leave an instance running with its
// services down; the snapshot is taken regardless.
test("a stop that can't be confirmed still ends in a snapshot and a stopped instance", async () => {
  const world = await setup()
  await run(world.engine.up("api"))
  world.provider.exec = (command) => {
    if (command.includes("/run/sbx/stop.sh")) throw new Error("the sandbox did not answer")
  }
  await run(world.engine.sleep("api"))
  expect(world.store.get("api")).toMatchObject({ status: "asleep", instanceId: null })
  expect(world.store.get("api")!.snapshotId).toBeTruthy()
  expect(said).toContain("warning: couldn't confirm a clean stop (fake exec: the sandbox did not answer); snapshotting anyway")
  expect(world.provider.running()).toHaveLength(0)
})

// ---------------------------------------------------------------- plan

describe("plan", () => {
  /** A plugin that mints a key for every real boot, as the tailnet one does. */
  const minting = (minted: string[], seen: boolean[] = []): SandboxPlugin => ({
    id: "net",
    kind: "network",
    image: () => [{ id: "net", order: 30, commands: ["RUN install-net"] }],
    sandbox: (ctx) => (seen.push(ctx.planning), { env: { NET_TOKEN: "sbx-placeholder" }, egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer $T" }, secret: "sbx-net" }], runtime: "vm" as const }),
    guest: (ctx) => {
      seen.push(ctx.planning)
      const key = ctx.planning ? undefined : `key-${minted.push(ctx.sandbox.name)}`
      return {
        env: { SBX_NETWORK: "test-net" },
        ...(key ? { secretEnv: { JOIN_KEY: key } } : {}),
        steps: [{ kind: "boot", order: 20, name: "net", script: "true" }, { kind: "post", order: 10, name: "net", script: "true" }],
      }
    },
  })

  test("shows what `up` would create", async () => {
    const { engine } = await setup([minting([])], { profile: "work", settings: { cpu: 6, memoryMiB: 12288, timeoutHours: 12, region: "us-east", repo: "acme/api" }, provider: fakeProvider({ description: "Fake cloud" }) })
    const plan = await run(engine.plan("api"))
    expect(plan).toMatchObject({
      sandbox: "api",
      profile: "work",
      provider: "Fake cloud",
      resources: { cpu: 6, memoryMiB: 12288, timeoutHours: 12, region: "us-east" },
      spec: { env: { NET_TOKEN: "sbx-placeholder" }, egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer $T" }, secret: "sbx-net" }], sidecars: [], runtime: "vm" },
      guest: { env: { SBX_NAME: "api", SBX_REPO: "https://github.com/acme/api", SBX_WORKDIR: "/work/api", SBX_NETWORK: "test-net" } },
    })
    expect(plan.image.steps).toContainEqual({ id: "net", commands: ["RUN install-net"] })
    for (const path of ["/run/sbx/boot.sh", "/run/sbx/stop.sh", "/run/sbx/env", "/run/sbx/boot.d/20-net.sh", "/run/sbx/post.d/10-net.sh"]) expect(plan.guest.files).toContain(path)
    expect(plan.guest.files).toEqual([...plan.guest.files].sort())
    // A repo given on the command line replaces the profile's.
    expect((await run(engine.plan("api", { repo: "acme/web" }))).guest.env).toMatchObject({ SBX_REPO: "https://github.com/acme/web", SBX_WORKDIR: "/work/web" })
    // It is something to print as JSON.
    expect(JSON.parse(JSON.stringify(plan))).toEqual(plan)
  })

  test("mints nothing and creates nothing: plugins are told they are only planning", async () => {
    const minted: string[] = []
    const seen: boolean[] = []
    const { engine, provider, store } = await setup([minting(minted, seen)])
    const plan = await run(engine.plan("api"))

    expect(seen).toEqual([true, true])
    expect(minted).toEqual([])
    expect(plan.guest.oneShot).toEqual([])
    expect(JSON.stringify(plan)).not.toContain("key-")
    expect(provider.requests).toEqual([])
    expect(provider.timeline).toEqual([])
    expect(store.all()).toEqual([])
    expect(said).toEqual([])
  })

  test("a real boot mints once, and its plan would have shown everything but the minted value", async () => {
    const minted: string[] = []
    const { engine, provider } = await setup([minting(minted)])
    const plan = await run(engine.plan("api"))
    await run(engine.up("api"))

    // The check before the sandbox is created is a plan too: one key, not two.
    expect(minted).toEqual(["api"])
    expect(envFile(provider)).toContain("JOIN_KEY='key-1'")
    const instance = provider.instances[0]!
    expect(instance.request.spec).toEqual(plan.spec)
    const uploaded = [...instance.files.keys()].filter((path) => !path.startsWith("/run/sbx/go-")).sort()
    expect(uploaded).toEqual([...plan.guest.files])
  })

  test("for a sandbox that exists, it plans the next boot of that one", async () => {
    const minted: string[] = []
    const firstBoots: boolean[] = []
    const watcher: SandboxPlugin = { id: "watcher", kind: "tool", sandbox: (ctx) => (ctx.planning && firstBoots.push(ctx.sandbox.firstBoot), {}) }
    const { engine, provider, store } = await setup([minting(minted), watcher], { settings: { repo: "acme/main" } })
    await run(engine.up("api", { repo: "acme/api" }))
    await run(engine.sleep("api"))
    const before = store.get("api")
    const requests = provider.requests.length

    const plan = await run(engine.plan("api"))
    expect(plan.guest.env).toMatchObject({ SBX_REPO: "https://github.com/acme/api", SBX_WORKDIR: "/work/api" })
    expect(firstBoots).toEqual([false])
    expect(minted).toEqual(["api"]) // the one real boot
    expect(store.get("api")).toEqual(before)
    expect(provider.requests).toHaveLength(requests)
  })
})

// ---------------------------------------------------------------- the commands around them

describe("doctor", () => {
  test("the provider's credentials, each plugin's findings, and the sandbox's size", async () => {
    const provider = fakeProvider({ description: "Fake cloud", secrets: { "sbx-token": { TOKEN: "t" } } })
    const plugins: SandboxPlugin[] = [
      {
        id: "token",
        kind: "credential",
        doctor: async (ctx): Promise<Finding[]> => [
          (await ctx.provider.hasSecret("sbx-token")) ? { level: "ok", label: "token stored" } : { level: "fix", label: "token", fix: "sbx secret token" },
          (await ctx.provider.hasSecret("sbx-other")) ? { level: "ok", label: "other stored" } : { level: "fix", label: "other", fix: "sbx secret other" },
        ],
      },
      { id: "broken", kind: "client", doctor: () => { throw new Error("cannot look") } },
      { id: "silent", kind: "tool" },
    ]
    const { engine } = await setup(plugins, { provider, settings: { cpu: 6, memoryMiB: 12288, idleMinutes: 20 } })

    const findings = await run(engine.doctor)
    expect(findings[0]).toEqual({ level: "ok", label: "Fake cloud: credentials work" })
    expect(findings).toContainEqual({ level: "ok", label: "token stored" })
    expect(findings).toContainEqual({ level: "fix", label: "other", fix: "sbx secret other" })
    // A check that fails is itself something to fix, and the others still run.
    expect(findings).toContainEqual({ level: "fix", label: "broken: check failed", fix: "broken: cannot look" })
    expect(findings.at(-1)).toEqual({ level: "info", label: "sandbox: 6 CPU, 12288 MiB; plugins: base, guest, welcome, token, broken, silent" })
    // Without the sleep plugin nothing sleeps for being idle, which is worth knowing.
    expect(findings.at(-2)).toMatchObject({ level: "info", label: expect.stringContaining("idle sleep: off") })
    const watched = await setup([...plugins, { id: "sleep", kind: "tool" }], { provider })
    expect((await run(watched.engine.doctor)).some((f) => f.label.startsWith("idle sleep"))).toBe(false)

    provider.checkError = "the token has expired"
    expect((await run(engine.doctor))[0]).toEqual({ level: "fix", label: "Fake cloud: credentials", fix: "the token has expired" })
    expect(provider.requests).toEqual([])
  })
})

describe("pair, run, logs and finish", () => {
  test("pair introduces an awake sandbox again; an asleep one has to be woken first", async () => {
    const introductions: unknown[] = []
    const { engine } = await setup([{ id: "client", kind: "client", ready: (ctx, instance, options) => void introductions.push({ instance: instance.id, firstBoot: ctx.sandbox.firstBoot, ...options }) }])
    await run(engine.up("api"))
    introductions.length = 0

    await run(engine.pair("api"))
    await run(engine.pair("api", { open: false }))
    expect(introductions).toEqual([
      { instance: "sb-1", firstBoot: false, pair: true, open: true },
      { instance: "sb-1", firstBoot: false, pair: true, open: false },
    ])

    await run(engine.sleep("api"))
    expect(await refused(engine.pair("api"))).toBe("api is asleep; `sbx up api` first (with --no-open it opens nothing here), and `sbx sleep api` when done")
    expect(await refused(engine.run("api", "true"))).toBe("api is asleep; `sbx up api` first (with --no-open it opens nothing here), and `sbx sleep api` when done")
    expect(await refused(engine.logs("api", 10))).toBe("api is asleep; `sbx up api` first (with --no-open it opens nothing here), and `sbx sleep api` when done")
    expect(await refused(engine.pair("ghost"))).toBe("no sandbox named ghost")
  })

  test("inspect reads what runs in an awake sandbox with one command, and changes nothing", async () => {
    const b64 = (text: string) => Buffer.from(text).toString("base64")
    const provider = fakeProvider()
    provider.exec = (command) =>
      command.includes("cat /var/lib/sbx/setup-status")
        ? { stdout: `{"state":"${b64("ready\n")}","setup":"${b64("0 2026-12-02T17:00:00Z\n")}","threads":"${b64('[{"threadId":"t1","title":"Fix login","status":"idle","updatedAt":null,"archivedAt":null}]')}","docker":false,"containers":""}\n` }
        : undefined
    const { engine } = await setup([], { provider })
    await run(engine.up("api"))
    const before = provider.timeline.length
    expect(await run(engine.inspect("api"))).toEqual({
      boot: "ready",
      setup: { exitCode: 0, at: "2026-12-02T17:00:00Z" },
      threads: [{ title: "Fix login", status: "idle", updatedAt: null, archived: false }],
      containers: null,
    })
    expect(provider.timeline.slice(before).every((line) => line.startsWith("exec "))).toBe(true)

    provider.exec = () => ({ stdout: "" })
    expect(await refused(engine.inspect("api"))).toBe("api: the sandbox did not answer the read")
    await run(engine.sleep("api"))
    expect(await refused(engine.inspect("api"))).toBe("api is asleep; `sbx up api` first (with --no-open it opens nothing here), and `sbx sleep api` when done")
  })

  test("run passes the command's output and exit code through", async () => {
    const provider = fakeProvider()
    provider.exec = (command) => (command === "make test" ? { code: 3, stdout: "2 passed, 1 failed\n", stderr: "FAILED test_x\n" } : undefined)
    const { engine } = await setup([], { provider })
    await run(engine.up("api"))
    said.length = 0
    const out: string[] = []
    const stdout = spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => (out.push(String(chunk)), true)) as typeof process.stdout.write)
    try {
      expect(await run(engine.run("api", "make test"))).toBe(3)
      expect(await run(engine.run("api", "true"))).toBe(0)
    } finally {
      stdout.mockRestore()
    }
    expect(out.join("")).toBe("2 passed, 1 failed\n")
    // stderr is where `said` listens.
    expect(said.join("")).toBe("FAILED test_x")
    expect(provider.execs.at(-2)).toMatchObject({ instance: "sb-1", command: "make test" })
  })

  test("run supports cwd, timeoutSeconds, stdin, and streams onStdout without duplicating output", async () => {
    const provider = fakeProvider()
    const baseSvc = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(provider.layer)))
    const chunks: string[] = []
    const asked: unknown[] = []
    const wrapInst = (inst: ProviderInstance): ProviderInstance => ({
      ...inst,
      exec: (command, execOpts) =>
        Effect.map(inst.exec(command, execOpts), (res) => {
          if (command.includes("stream-me")) {
            execOpts?.onStdout?.("")
            execOpts?.onStdout?.("first ")
            execOpts?.onStdout?.("second\n")
            asked.push(execOpts?.onlyStream)
            return { code: 0, stdout: "first second\n", stderr: "" }
          }
          return res
        }),
    })
    const streamingLayer = Layer.succeed(SandboxProvider, {
      ...baseSvc,
      create: (req, opts) => Effect.map(baseSvc.create(req, opts), wrapInst),
      find: (id) => Effect.map(baseSvc.find(id), (inst) => (inst ? wrapInst(inst) : null)),
    })
    const store = new state.Store(":memory:")
    const engine = await Effect.runPromise(
      makeEngine({ name: "test", base: "test", dir: EMPTY_DIR, provider: { ...provider.definition, layer: streamingLayer }, plugins: [], settings: SETTINGS, shared: false, source: "" }, store).pipe(
        Effect.provide(streamingLayer),
      ),
    )
    await run(engine.up("api"))

    const stdout = spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => (chunks.push(String(chunk)), true)) as typeof process.stdout.write)
    try {
      expect(await run(engine.run("api", "stream-me; true", { cwd: "/work/my app", timeoutSeconds: 45, stdin: "payload" }))).toBe(0)
    } finally {
      stdout.mockRestore()
    }
    expect(chunks).toEqual(["first ", "second\n"])
    expect(asked).toEqual([true])
    expect(provider.execs.at(-1)).toEqual({
      instance: "sb-1",
      command: "cd '/work/my app' || exit $?\nstream-me; true",
      stdin: "payload",
      timeoutSeconds: 45,
    })
  })

  test("up with waitSetup waits for completion, surfaces setup failures, and tolerates older sandboxes", async () => {
    // 1. Succeeds on exit 0 (including polling past empty output before ready) and on "none"
    let setupPolls = 0
    const okProvider = fakeProvider()
    okProvider.exec = (command) => {
      if (command.includes("/run/sbx/setup-done")) {
        setupPolls++
        return { stdout: setupPolls === 1 ? "" : "done\n0\n" }
      }
    }
    const okWorld = await setup([], { provider: okProvider })
    await run(okWorld.engine.up("api", { waitSetup: true }))
    expect(setupPolls).toBe(2)
    expect(said).toContain("waiting for setup scripts on api")
    expect(said).toContain("  setup scripts succeeded")

    // Already-awake sandbox also waits when waitSetup is requested
    okProvider.exec = (command) => (command.includes("/run/sbx/setup-done") ? { stdout: "done\nnone\n" } : undefined)
    said.length = 0
    await run(okWorld.engine.up("api", { waitSetup: true }))
    expect(said).toContain("api is already awake")
    expect(said).toContain("  no setup script applies")

    // 2. Older sandbox without setup-done marker skips wait instead of hanging
    const legacyProvider = fakeProvider()
    legacyProvider.exec = (command) => (command.includes("/run/sbx/setup-done") ? { stdout: "legacy\n" } : undefined)
    const legacyWorld = await setup([], { provider: legacyProvider })
    await run(legacyWorld.engine.up("old", { waitSetup: true }))
    expect(said).toContain("  setup completion marker is absent (sandbox booted with an older sbxctl); skipping wait")

    // 3. Setup failure fails up with tail of /var/log/sbx-setup.log while leaving sandbox awake
    const badProvider = fakeProvider()
    badProvider.exec = (command) => {
      if (command.includes("/run/sbx/setup-done")) return { stdout: "done\n2\n" }
      if (command.includes("/var/log/sbx-setup.log")) return { stdout: "npm ERR! missing lockfile\n" }
    }
    const badWorld = await setup([], { provider: badProvider })
    expect(await refused(badWorld.engine.up("broken", { waitSetup: true }))).toBe("setup scripts failed (exit 2)\nnpm ERR! missing lockfile")
    expect(badWorld.store.get("broken")?.status).toBe("awake")
    expect(badProvider.running()).toHaveLength(1)

    // 4. Instance exiting while setup runs is reported
    const dyingProvider = fakeProvider()
    dyingProvider.exec = (command, call) => {
      if (command.includes("/run/sbx/setup-done")) {
        dyingProvider.kill(call.instance)
        return { stdout: "" }
      }
    }
    const dyingWorld = await setup([], { provider: dyingProvider })
    expect(await refused(dyingWorld.engine.up("dying", { waitSetup: true }))).toBe("the instance exited while setup scripts ran")
  })

  test("logs prints the last lines asked for", async () => {
    const provider = fakeProvider()
    provider.exec = (command) => (command.startsWith("tail -n 25 /var/log/sbx-boot.log") ? { stdout: "[sbx] ready\n--- t3\n" } : undefined)
    const { engine } = await setup([], { provider })
    await run(engine.up("api"))
    printed.length = 0
    await run(engine.logs("api", 25))
    expect(printed).toEqual(["[sbx] ready\n--- t3\n"])
  })

  test("finish gives every plugin a last word; one failing does not silence the others", async () => {
    const finished: string[] = []
    const { engine } = await setup([
      { id: "broken", kind: "client", finish: () => { throw new Error("could not restart the app") } },
      { id: "after", kind: "client", finish: (ctx) => void finished.push(`after in ${ctx.profile.name}`) },
    ])
    await run(engine.finish)
    expect(finished).toEqual(["after in test"])
    expect(said).toEqual(["warning: finishing: broken: could not restart the app"])
  })
})

// ---------------------------------------------------------------- setup scripts (the built-in base plugin)

describe("setup scripts in the profile's directory", () => {
  const withScripts = () => {
    const dir = mkdtempSync(join(TMP, "profile-with-setup-"))
    writeFileSync(join(dir, "setup.sh"), "echo for every sandbox\n")
    mkdirSync(join(dir, "repos/api"), { recursive: true })
    writeFileSync(join(dir, "repos/api/setup.sh"), "bun install\n")
    mkdirSync(join(dir, "repos/unrelated"), { recursive: true })
    writeFileSync(join(dir, "repos/unrelated/setup.sh"), "echo not for this sandbox\n")
    return dir
  }

  test("go up with every boot: the profile's, and the one of each repo the sandbox has", async () => {
    const { engine, provider } = await setup([], { dir: withScripts() })
    await run(engine.up("api", { repo: "acme/api" }))
    const uploaded = provider.instances[0]!.files
    expect(uploaded.get("/run/sbx/setup/profile.sh")).toEqual({ content: "echo for every sandbox\n", mode: "700" })
    expect(uploaded.get("/run/sbx/setup/repo/api.sh")).toEqual({ content: "bun install\n", mode: "700" })
    expect([...uploaded.keys()].filter((path) => path.includes("unrelated"))).toEqual([])
    expect(uploaded.has("/run/sbx/run-setup.sh")).toBe(true)
    expect(uploaded.has("/run/sbx/post.d/10-setup.sh")).toBe(true)

    // Without any script of yours the runner still goes up: a repo may bring its own
    // (.sbxctl/setup.sh in its checkout), which only the sandbox can see.
    const bare = await setup()
    await run(bare.engine.up("api", { repo: "acme/api" }))
    expect([...bare.provider.instances[0]!.files.keys()].filter((path) => path.includes("setup")).sort()).toEqual(["/run/sbx/post.d/10-setup.sh", "/run/sbx/run-setup.sh"])
  })

  test("`setup` uploads them again, runs them now, and reports how that went", async () => {
    const provider = fakeProvider()
    let exit = 0
    provider.exec = (command) => {
      if (command === "/run/sbx/run-setup.sh") return { code: exit }
      if (command.startsWith("awk ")) return { stdout: "===== sbx setup\n+ bun install\n" }
    }
    const { engine } = await setup([], { provider, dir: withScripts() })
    await run(engine.up("api", { repo: "acme/api" }))
    const from = provider.timeline.length
    printed.length = 0

    expect(await run(engine.setup("api"))).toBe(0)
    expect(story(provider, from).map((line) => line.replace(/^exec sb-1: (\S+).*$/s, "$1"))).toEqual(["rm", "upload to sb-1", "/run/sbx/run-setup.sh", "awk"])
    // Only the setup files go up, and what is already in /run/sbx stays.
    const [, upload] = provider.execs.filter((call) => call.command === "bash -s").map((call) => call.stdin!)
    expect(upload).toContain("/run/sbx/setup/repo/api.sh")
    expect(upload).not.toContain("rm -rf")
    expect(upload).not.toContain("touch ")
    expect(provider.instances[0]!.files.has("/run/sbx/boot.sh")).toBe(true)
    expect(printed).toEqual(["===== sbx setup\n+ bun install"])
    expect(said).toContain("setup on api succeeded; full log: /var/log/sbx-setup.log")

    // Whatever a script exits with is a failure of that script, 3 included.
    exit = 3
    expect(await run(engine.setup("api"))).toBe(3)
    expect(said).toContain("setup on api failed (exit 3); full log: /var/log/sbx-setup.log")
  })

  test("`setup` without any script says where to put one", async () => {
    const provider = fakeProvider()
    // The runner says so on its last line, and that is no failure.
    provider.exec = (command) => (command === "/run/sbx/run-setup.sh" ? { code: 0, stdout: "sbx-setup: nothing to run\n" } : undefined)
    const { engine } = await setup([], { provider })
    await run(engine.up("api", { repo: "acme/api" }))
    expect(await refused(engine.setup("api"))).toBe(`no setup script applies to api: create your own ${EMPTY_DIR}/setup.sh (every sandbox) or ${EMPTY_DIR}/repos/api/setup.sh (that repo)`)
    // A profile of your own lets no repo run a script by itself.
    expect(envFile(provider)).toContain("SBX_OWN_SETUP=''")
  })
})

describe("snapshot, restore, fork, exec and readLogs", () => {
  test("snapshot takes a live snapshot without stopping, snapshots lists it, and restore wakes from an older one", async () => {
    const provider = fakeProvider()
    const { engine, store } = await setup([], { provider, settings: { keepSnapshots: 3 } })
    await run(engine.up("api"))
    const snap1 = await run(engine.snapshot("api"))
    expect(snap1.snapshotId).toBe("im-1")
    expect(store.get("api")!.status).toBe("awake")
    expect(provider.instance(store.get("api")!.instanceId)!.running).toBe(true)

    const snap2 = await run(engine.snapshot("api"))
    expect(snap2.snapshotId).toBe("im-2")
    expect(snap2.history).toEqual(["im-1"])
    expect(await run(engine.snapshots("api"))).toEqual({ sandbox: "api", current: "im-2", history: ["im-1"] })

    // Restore back to im-1 while awake: terminates sb-1 and wakes sb-2 on im-1
    const restored = await run(engine.restore("api", { snapshotId: "im-1" }))
    expect(restored).toEqual({ sandbox: "api", snapshotId: "im-1", status: "awake" })
    expect(provider.instance("sb-1")!.running).toBe(false)
    expect(provider.requests[1]!.image).toEqual({ snapshot: "im-1" })
    expect(store.get("api")!.snapshotId).toBe("im-1")
    expect(store.get("api")!.snapshotHistory).toEqual(["im-2"])

    // Restore with wake: false leaves it asleep at the chosen snapshot
    const paused = await run(engine.restore("api", { snapshotId: "im-2", wake: false }))
    expect(paused).toEqual({ sandbox: "api", snapshotId: "im-2", status: "asleep" })
    expect(store.get("api")!.snapshotId).toBe("im-2")
    expect(store.get("api")!.snapshotHistory).toEqual(["im-1"])
  })

  test("up --snapshot forks a new sandbox and protects shared snapshots from deletion until last user is removed", async () => {
    const provider = fakeProvider()
    const { engine, store } = await setup([], { provider, settings: { keepSnapshots: 1 } })
    await run(engine.up("base"))
    const snap = await run(engine.snapshot("base"))
    expect(snap.snapshotId).toBe("im-1")

    await run(engine.up("forked", { snapshot: snap.snapshotId }))
    expect(provider.requests[1]!.image).toEqual({ snapshot: "im-1" })
    expect(store.get("forked")!.snapshotId).toBe("im-1")

    // Putting base to sleep creates a new snapshot im-3 (`prune` with keepSnapshots=1 wants to delete im-1),
    // OR removing base should keep im-1 alive because forked still uses im-1.
    await run(engine.sleep("base"))
    expect(provider.deletedSnapshots).not.toContain("im-1")

    await run(engine.rm("base", { force: true }))
    expect(provider.deletedSnapshots).not.toContain("im-1")

    // Removing the last user deletes im-1
    await run(engine.rm("forked", { force: true }))
    expect(provider.deletedSnapshots).toContain("im-1")
  })

  test("restore and up --snapshot refuse exe, legacy Nitro PVC disks, and missing S3 manifests without killing running sandboxes", async () => {
    // exe stays unconditionally refused
    const exeProvider = fakeProvider({ name: "exe" })
    const { engine: exeEngine } = await setup([], { provider: exeProvider })
    await run(exeEngine.up("box"))
    const exeSnap = await run(exeEngine.snapshot("box"))
    expect(await refused(exeEngine.restore("box", { snapshotId: exeSnap.snapshotId }))).toContain("exe keeps one disk per sandbox")
    expect(await refused(exeEngine.up("other", { snapshot: exeSnap.snapshotId }))).toContain("exe keeps one disk per sandbox")
    expect(exeProvider.instance("sb-1")!.running).toBe(true)

    // Nitro validateRestoreSnapshot rejects legacy nitro:disk:<pvc> and missing S3 manifests BEFORE stopping the running pod
    const validS3Snaps = new Set(["nitro:s3:snap-ok"])
    const base = fakeProvider({ name: "nitro" })
    for (const s of validS3Snaps) base.snapshots.add(s)
    const { engine: nitroEngine, store: nitroStore } = await setup([], {
      provider: overrideProvider(base, () => ({
        noExitSnapshotOnTerminate: true,
        validateRestoreSnapshot: (id) =>
          id.startsWith("nitro:disk:")
            ? Effect.fail(new SbxError({ message: `${id} is a legacy EBS PVC disk snapshot and cannot be rolled back; only S3-backed snapshots (nitro:s3:...) support restore` }))
            : validS3Snaps.has(id)
              ? Effect.void
              : Effect.fail(new SbxError({ message: `snapshot ${id} not found in s3://test-bucket` })),
      })),
    })
    await run(nitroEngine.up("nb"))
    const runningId = nitroStore.get("nb")!.instanceId!
    expect(await refused(nitroEngine.restore("nb", { snapshotId: "nitro:disk:sbx-nb-disk" }))).toContain("legacy EBS PVC disk")
    expect(await refused(nitroEngine.restore("nb", { snapshotId: "nitro:s3:missing" }))).toContain("not found in s3://")
    expect(await refused(nitroEngine.up("fork-pvc", { snapshot: "nitro:disk:sbx-nb-disk" }))).toContain("legacy EBS PVC disk")
    expect(await refused(nitroEngine.up("fork-missing", { snapshot: "nitro:s3:missing" }))).toContain("not found in s3://")
    expect([base.instance(runningId)!.running, nitroStore.get("nb")!.status, nitroStore.get("fork-pvc"), nitroStore.get("fork-missing")]).toEqual([true, "awake", null, null])

    // Running instance with `destroy` (e.g. legacy single-disk PVC pod) is also refused without terminating it
    const pvcBase = fakeProvider({ name: "nitro" })
    const attachDestroy = (inst: ProviderInstance): ProviderInstance => ({ ...inst, destroy: inst.terminate })
    const { engine: pvcEngine } = await setup([], {
      provider: overrideProvider(pvcBase, (svc) => ({
        create: (req, opts) => svc.create(req, opts).pipe(Effect.map(attachDestroy)),
        find: (id) => svc.find(id).pipe(Effect.map((inst) => (inst ? attachDestroy(inst) : null))),
      })),
    })
    await run(pvcEngine.up("legacy"))
    expect(await refused(pvcEngine.restore("legacy", { snapshotId: "nitro:s3:snap-ok" }))).toContain("nitro keeps one disk per sandbox")
    expect(pvcBase.instance("sb-1")!.running).toBe(true)
  })

  test("Nitro S3 restore: sleeping (--no-wake and wake), up --snapshot, fast in-pod rollback with live events, and fallback on null or error", async () => {
    const validSnaps = new Set(["nitro:s3:snap-1", "nitro:s3:snap-2", "nitro:s3:snap-3"])
    let rollbackMode: "ok" | "null" | "error" = "ok"
    const rollbackCalls: Array<{ snapshotId: string; hasBundle: boolean }> = []
    const [hookLog, seenBootEvents]: [string[], string[]] = [[], []]

    const base = fakeProvider({ name: "nitro" })
    for (const s of validSnaps) base.snapshots.add(s)
    const wrapInstance = (inst: ProviderInstance): ProviderInstance => ({
      ...inst,
      rollbackInPlace: (req) =>
        Effect.tryPromise({
          try: async () => {
            if (rollbackMode === "null") { rollbackCalls.push({ snapshotId: req.snapshotId, hasBundle: false }); return null }
            const bundle = await req.getCompactBundle()
            rollbackCalls.push({ snapshotId: req.snapshotId, hasBundle: bundle.length > 0 })
            if (rollbackMode === "error") throw new SbxError({ message: "simulated post-teardown rollback error" })
            req.onEvent?.("S:restoring"); req.onEvent?.("E:ts:ip=100.64.0.7"); req.onEvent?.("P:https://pair.example/rollback"); req.onEvent?.("S:ready")
            return { restored: true }
          },
          catch: (e) => (e instanceof SbxError ? e : new SbxError({ message: String(e) })),
        }),
    })

    const observerPlugin: SandboxPlugin = {
      id: "observer", kind: "tool",
      beforeSleep: () => void hookLog.push("beforeSleep"), afterBoot: () => void hookLog.push("afterBoot"),
      bootEvent: (_c, _i, ev) => void seenBootEvents.push(ev), ready: () => void hookLog.push("ready"),
    }
    const { engine, store } = await setup([observerPlugin], {
      provider: overrideProvider(base, (svc) => ({
        noExitSnapshotOnTerminate: true,
        validateRestoreSnapshot: (id) => (validSnaps.has(id) ? Effect.void : Effect.fail(new SbxError({ message: `snapshot ${id} not found` }))),
        create: (req, opts) => svc.create(req, opts).pipe(Effect.map(wrapInstance)),
        find: (id) => svc.find(id).pipe(Effect.map((inst) => (inst ? wrapInstance(inst) : null))),
      })),
      settings: { keepSnapshots: 5 },
    })

    // 1. Sleeping Nitro restore (--no-wake and wake)
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    store.update("api", { snapshotId: "nitro:s3:snap-2", snapshotHistory: ["nitro:s3:snap-1"] })
    const createsBeforeSleepRestore = base.requests.length

    const sleepNoWake = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-1", wake: false }))
    expect(sleepNoWake).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-1", status: "asleep" })
    expect(store.get("api")!.snapshotId).toBe("nitro:s3:snap-1")
    expect(store.get("api")!.snapshotHistory).toEqual(["nitro:s3:snap-2"])
    expect(base.requests.length).toBe(createsBeforeSleepRestore) // 0 pods created!

    const sleepWake = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-2", wake: true }))
    expect(sleepWake).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-2", status: "awake" })
    expect(base.requests.length).toBe(createsBeforeSleepRestore + 1)
    expect(base.requests.at(-1)!.image).toEqual({ snapshot: "nitro:s3:snap-2" })

    // 2. Running Nitro fast in-pod rollback (0 pod recreation, live events, beforeSleep/afterBoot/ready hooks, clears s3.relayUrl)
    const activeId = store.get("api")!.instanceId!
    const createsBeforeInPod = base.requests.length
    store.plugin("api", "s3").set({ environmentId: "env-rb", relayUrl: "https://relay.example.com" })
    hookLog.length = 0
    seenBootEvents.length = 0
    rollbackMode = "ok"

    const fastRestored = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-1" }))
    expect(fastRestored).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-1", status: "awake" })
    expect(base.requests.length).toBe(createsBeforeInPod) // 0 pods created!
    expect(store.get("api")!.instanceId).toBe(activeId) // Same pod kept!
    expect(base.instance(activeId)!.running).toBe(true)
    expect(store.get("api")!.snapshotId).toBe("nitro:s3:snap-1")
    expect(store.get("api")!.snapshotHistory).toEqual(["nitro:s3:snap-2"])
    expect(store.get("api")!.plugins.s3?.relayUrl).toBeNull()
    expect(rollbackCalls.at(-1)).toEqual({ snapshotId: "nitro:s3:snap-1", hasBundle: true })
    expect(seenBootEvents).toEqual(["ts:ip=100.64.0.7", "t3:pair-url:https://pair.example/rollback"])
    expect(hookLog).toEqual(["beforeSleep", "afterBoot", "ready"])

    // 3. Running Nitro fallback when rollbackInPlace returns null (e.g. image mismatch / agent unreachable)
    rollbackMode = "null"
    const createsBeforeNullFallback = base.requests.length
    store.plugin("api", "s3").set({ environmentId: "env-rb", relayUrl: "https://relay2.example.com" })
    const fallbackNull = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-3" }))
    expect(fallbackNull).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-3", status: "awake" })
    expect(base.instance(activeId)!.running).toBe(false) // Old pod terminated
    expect(base.requests.length).toBe(createsBeforeNullFallback + 1) // Fresh pod created
    expect(base.requests.at(-1)!.image).toEqual({ snapshot: "nitro:s3:snap-3" })
    expect(store.get("api")!.plugins.s3?.relayUrl).toBeNull()
    // noExitSnapshotOnTerminate: leftovers is NOT populated on terminate
    expect(store.get("api")!.plugins.core?.leftovers).toBeUndefined()

    // 4. Running Nitro fallback when rollbackInPlace throws after teardown
    const secondId = store.get("api")!.instanceId!
    rollbackMode = "error"
    const createsBeforeErrFallback = base.requests.length
    const fallbackErr = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-1" }))
    expect(fallbackErr).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-1", status: "awake" })
    expect(base.instance(secondId)!.running).toBe(false)
    expect(base.requests.length).toBe(createsBeforeErrFallback + 1)
    expect(base.requests.at(-1)!.image).toEqual({ snapshot: "nitro:s3:snap-1" })

    // 5. Running Nitro restore with wake: false terminates without rollbackInPlace and leaves asleep
    const thirdId = store.get("api")!.instanceId!
    const rollbackCountBeforeNoWake = rollbackCalls.length
    const stopped = await run(engine.restore("api", { snapshotId: "nitro:s3:snap-2", wake: false }))
    expect(stopped).toEqual({ sandbox: "api", snapshotId: "nitro:s3:snap-2", status: "asleep" })
    expect(rollbackCalls.length).toBe(rollbackCountBeforeNoWake)
    expect(base.instance(thirdId)!.running).toBe(false)

    // 6. Nitro up --snapshot forks cleanly from a validated S3 snapshot
    await run(engine.up("forked-nitro", { snapshot: "nitro:s3:snap-1" }))
    expect(store.get("forked-nitro")!.snapshotId).toBe("nitro:s3:snap-1")
    expect(base.requests.at(-1)!.image).toEqual({ snapshot: "nitro:s3:snap-1" })
  })

  test("exec, readLogs, and runSetup return structured results without printing directly", async () => {
    const provider = fakeProvider()
    provider.exec = (command) => {
      if (command.startsWith("cd '/work/app'")) return { code: 0, stdout: "hi\n", stderr: "err\n" }
      if (command.startsWith("tail -n 10")) return { code: 0, stdout: "boot-ok\n" }
      if (command === "/run/sbx/run-setup.sh") return { code: 0, stdout: "done\n" }
      if (command.startsWith("awk ")) return { code: 0, stdout: "setup-log\n" }
    }
    const { engine } = await setup([], { provider })
    await run(engine.up("api"))
    printed.length = 0
    const res = await run(engine.exec("api", "pwd", { cwd: "/work/app" }))
    expect(res).toEqual({ code: 0, stdout: "hi\n", stderr: "err\n" })
    expect(printed).toEqual([])
    expect(await run(engine.readLogs("api", 10))).toBe("boot-ok\n")
    expect(await run(engine.runSetup("api"))).toEqual({ code: 0, log: "setup-log" })
  })
})

describe("engine pipelining, concurrency, and streaming seams", () => {
  test("pipelines guestBundle concurrently with provider.create and skips upload when bundleDelivered is true; streamBoot takes priority", async () => {
    let [guestStarted, createStarted, guestResolved, streamBootCalls] = [0, 0, 0, 0]
    let deliveredPayload: string | undefined
    const seenStreamEvents: string[] = []
    const base = fakeProvider()
    const wrappedProvider = overrideProvider(base, (svc) => ({
      create: (req, opts) =>
        Effect.gen(function* () {
          createStarted = Date.now()
          expect(typeof req.getCompactBundle).toBe("function")
          deliveredPayload = yield* Effect.promise(() => req.getCompactBundle!())
          const inst = yield* svc.create(req, opts)
          return { ...inst, bundleDelivered: true }
        }),
    }))
    const slowGuest: SandboxPlugin = {
      id: "slow-guest", kind: "tool",
      guest: async () => { guestStarted = Date.now(); await new Promise((r) => setTimeout(r, 80)); guestResolved = Date.now(); return { env: { SLOW_GUEST: "1" } } },
    }
    const { engine } = await setup([slowGuest], { provider: wrappedProvider })
    await run(engine.up("api"))
    expect(guestStarted).toBeGreaterThan(0)
    expect(createStarted).toBeGreaterThan(0)
    expect(createStarted).toBeLessThan(guestResolved)
    expect(deliveredPayload).toBeTruthy()
    expect(base.execs.some((e) => e.command === "bash -s" || e.command.includes("boot_from_stdin") || e.command.includes("gzip"))).toBe(false)

    // streamBoot runs before bundleDelivered and bypasses upload/exec polling
    const sbBase = fakeProvider()
    let execCalls = 0
    const { engine: sbEngine } = await setup([], {
      provider: overrideProvider(sbBase, (svc) => ({
        create: (req, opts) => svc.create(req, opts).pipe(Effect.map((inst): ProviderInstance => ({
          ...inst,
          bundleDelivered: true,
          exec: () => Effect.sync(() => (execCalls++, { code: 0, stdout: "", stderr: "" })),
          streamBoot: (_p, onLine) => Effect.sync(() => { streamBootCalls++; onLine("S:booting"); onLine("E:git:ready"); onLine("P:https://pair.example/xyz"); onLine("S:ready"); return { ok: true } }),
        }))),
      })),
    })
    await run(sbEngine.up("demo", { unattended: true, onBootEvent: (ev) => seenStreamEvents.push(ev) }))
    expect([streamBootCalls, execCalls, seenStreamEvents]).toEqual([1, 0, ["created", "git:ready", "t3:pair-url:https://pair.example/xyz"]])
  })

  test("onBootEvent fires even when SBX_SERVED=1 (acting mode)", async () => {
    const provider = fakeProvider()
    const events: string[] = []
    const prevServed = process.env.SBX_SERVED
    process.env.SBX_SERVED = "1"
    try {
      const { engine } = await setup([], { provider })
      await run(engine.up("api", { onBootEvent: (ev) => void events.push(ev) }))
      expect(events).toContain("created")
    } finally {
      if (prevServed === undefined) delete process.env.SBX_SERVED
      else process.env.SBX_SERVED = prevServed
    }
  })

  test("runs independent plugin hooks in parallel while preserving plugin order, and runs network ready before client ready", async () => {
    const order: string[] = []
    let netDone = false
    const parallelPlugins: SandboxPlugin[] = [
      {
        id: "net",
        kind: "network",
        guest: async () => {
          await new Promise((r) => setTimeout(r, 50))
          return { env: { A: "1" } }
        },
        ready: async () => {
          await new Promise((r) => setTimeout(r, 40))
          netDone = true
          order.push("net.ready")
        },
      },
      {
        id: "c1",
        kind: "client",
        guest: async () => {
          await new Promise((r) => setTimeout(r, 50))
          return { env: { B: "2" } }
        },
        ready: async () => {
          expect(netDone).toBe(true)
          await new Promise((r) => setTimeout(r, 40))
          order.push("c1.ready")
        },
        info: async () => {
          await new Promise((r) => setTimeout(r, 30))
          return ["info-1"]
        },
      },
      {
        id: "c2",
        kind: "client",
        ready: async () => {
          expect(netDone).toBe(true)
          await new Promise((r) => setTimeout(r, 40))
          order.push("c2.ready")
        },
        info: async () => ["info-2"],
      },
    ]
    const t0 = Date.now()
    const { engine } = await setup(parallelPlugins)
    await run(engine.up("api"))
    const elapsed = Date.now() - t0
    expect(order[0]).toBe("net.ready")
    expect(order.slice(1).sort()).toEqual(["c1.ready", "c2.ready"])
    // Parallel execution keeps total well under serial sum.
    expect(elapsed).toBeLessThan(2000)
  })

  test("Regression Bug 5 & M2: interrupting OR failing pipelined guestBundle cleans up created instance + new store row, awaits async bootEvent, and clears s3.relayUrl on local restore (M3)", async () => {
    // Case A: create() resolves first, then fiber is interrupted while guestBundle() is still pending -> orphan instance is destroyed/terminated.
    const [baseA, baseB, baseC] = [fakeProvider(), fakeProvider(), fakeProvider()]
    let [createdCount, terminatedCount, terminatedC] = [0, 0, 0]
    let createResolved!: () => void
    const createResolvedP = new Promise<void>((r) => (createResolved = r))
    const trackTerm = (onCreate: () => void, onTerm: () => void) => (svc: SandboxProviderShape): Partial<SandboxProviderShape> => ({
      create: (req, opts) => svc.create(req, opts).pipe(Effect.map((inst): ProviderInstance => (onCreate(), {
        ...inst, destroy: undefined, terminate: inst.terminate.pipe(Effect.tap(() => Effect.sync(onTerm))),
      }))),
    })
    const hangingGuest: SandboxPlugin = { id: "hang-guest", kind: "tool", guest: () => Effect.never as any }
    const { engine: engineA, store: storeA } = await setup([hangingGuest], { provider: overrideProvider(baseA, trackTerm(() => { createdCount++; createResolved() }, () => { terminatedCount++ })) })
    const fiberA = Effect.runFork(engineA.up("orphan-check"))
    await createResolvedP
    await Effect.runPromise(Fiber.interrupt(fiberA))
    expect([createdCount, terminatedCount, storeA.get("orphan-check")]).toEqual([1, 1, null])

    let bundlePromise: Promise<string> | undefined
    let awaitingBundle!: () => void
    const awaitingBundleP = new Promise<void>((r) => (awaitingBundle = r))
    const { engine: engineB } = await setup([hangingGuest], {
      provider: overrideProvider(baseB, () => ({
        create: (req: CreateRequest) => Effect.tryPromise({
          try: async () => { bundlePromise = req.getCompactBundle?.(); awaitingBundle(); await bundlePromise; throw new Error("should not succeed") },
          catch: (cause) => new SbxError({ message: String(cause), cause }),
        }),
      })),
    })
    const fiberB = Effect.runFork(engineB.up("deferred-check"))
    await awaitingBundleP
    await Effect.runPromise(Fiber.interrupt(fiberB))
    expect(bundlePromise).toBeDefined()
    await expect(bundlePromise!).rejects.toThrow(/cancelled/)

    const failingGuest: SandboxPlugin = { id: "fail-guest", kind: "tool", guest: async () => { await new Promise((r) => setTimeout(r, 30)); throw new Error("guest assembly boom") } }
    const { engine: engineC, store: storeC } = await setup([failingGuest], { provider: overrideProvider(baseC, trackTerm(() => {}, () => { terminatedC++ })) })
    expect(await refused(engineC.up("fail-row"))).toContain("guest assembly boom")
    expect([terminatedC, storeC.get("fail-row")]).toEqual([1, null])

    // Case D (M2): Async bootEvent handler is awaited before afterBoot / ready.
    const orderD: string[] = []
    const asyncEvPlugin: SandboxPlugin = {
      id: "async-ev",
      kind: "network",
      bootEvent: async () => {
        await new Promise((r) => setTimeout(r, 30))
        orderD.push("bootEvent:done")
      },
      afterBoot: () => {
        orderD.push("afterBoot")
      },
      ready: () => {
        orderD.push("ready")
      },
    }
    const { engine: engineD } = await setup([asyncEvPlugin])
    await run(engineD.up("ev-order"))
    expect(orderD).toEqual(["bootEvent:done", "afterBoot", "ready"])

    // Case E (M3): Local engine.restore() clears s3.relayUrl so next admit() re-verifies the restored server's S3 Connect state.
    const { engine: engineE, store: storeE } = await setup([])
    await run(engineE.up("s3box"))
    const snap = await run(engineE.snapshot("s3box"))
    storeE.plugin("s3box", "s3").set({ environmentId: "env-1", email: "me@example.com", relayUrl: "https://relay.example.com" })
    await run(engineE.restore("s3box", { snapshotId: snap.snapshotId, wake: false }))
    expect(storeE.get("s3box")!.plugins.s3).toMatchObject({ environmentId: "env-1", email: "me@example.com", relayUrl: null })
  })
})
