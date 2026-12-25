/**
 * Previews (`sbx preview`): a sandbox per branch, to look at the running app. The engine's
 * part on the in-memory provider, the names, the published ports of the tailnet plugin, and the
 * guest scripts that are run for real: the port publishing and the setup runner.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, GuestContribution, Instance, PublishedPort, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { commentBody, previewName, upsertComment } from "../src/core/preview.ts"
import { SbxError } from "../src/core/provider.ts"
import type { Store } from "../src/core/state.ts"
import { fakeProvider, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-preview-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const { tailscale } = await import("../src/plugins/tailscale/index.ts")
const { base } = await import("../src/plugins/base/index.ts")
const { rex } = await import("../src/plugins/rex/index.ts")
const { sleep } = await import("../src/plugins/sleep/index.ts")
const { t3 } = await import("../src/plugins/t3/index.ts")
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let said: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
beforeEach(() => {
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation(() => {})
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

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
const refused = async (effect: Effect.Effect<unknown, SbxError>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect.pipe(Effect.provideService(Clock.Clock, quick)))
  if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused, but it went through")
  const error = Cause.squash(exit.cause)
  if (!(error instanceof SbxError)) throw error
  return error.message
}

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, repo: "acme/app",
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: true, prompt: "hello world" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}
const setup = async (plugins: ReadonlyArray<SandboxPlugin> = [], settings: Partial<CoreSettings> = {}) => {
  const provider: FakeProvider = fakeProvider()
  const store: Store = new state.Store(":memory:")
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: "app", base: "mine", dir: EMPTY_DIR, provider: provider.definition, plugins, settings: { ...SETTINGS, ...settings }, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer)),
  )
  return { engine, provider, store }
}
const envOf = (provider: FakeProvider, sandbox: number) => provider.instances[sandbox]!.files.get("/run/sbx/env")!.content

// ---------------------------------------------------------------- names

describe("what a preview is called", () => {
  test("after its pull request when it has one", () => {
    expect(previewName("feat/anything", 812)).toBe("pr-812")
  })

  test("else after its branch, as a sandbox name allows", () => {
    expect(previewName("fix/cli-lock")).toBe("br-fix-cli-lock")
    expect(previewName("Feature/New_UI")).toBe("br-feature-new-ui")
    expect(previewName("///")).toBe("br-branch")
  })

  test("a long branch name is cut, with some of its hash to keep two apart", () => {
    const one = previewName("feat/agent-sessions-hybrid-search")
    const two = previewName("feat/agent-sessions-hybrid-search-v2")
    for (const name of [one, two]) expect(name).toMatch(/^br-[a-z0-9-]{1,23}-[0-9a-f]{4}$/)
    expect(one.length).toBeLessThanOrEqual(31)
    expect(one).not.toBe(two)
    expect(previewName("feat/agent-sessions-hybrid-search")).toBe(one)
  })
})

// ---------------------------------------------------------------- the comment on the pull request

describe("the comment that says where a preview is", () => {
  /** A `gh` that records what it is asked and answers the comment list with `existing`. */
  const withGh = async <A>(existing: string, body: (asked: () => string[]) => Promise<A>): Promise<A> => {
    const dir = mkdtempSync(join(TMP, "gh-"))
    writeFileSync(join(dir, "gh"), `#!/bin/bash\nprintf '%s\\n' "$*" >> '${join(dir, "asked")}'\ncase "$*" in *--paginate*) printf '%s' '${existing}';; esac\n`)
    chmodSync(join(dir, "gh"), 0o755)
    const path = process.env.PATH
    process.env.PATH = `${dir}:${path}`
    try {
      return await body(() => (existsSync(join(dir, "asked")) ? readFileSync(join(dir, "asked"), "utf8").trim().split("\n") : []))
    } finally {
      process.env.PATH = path
    }
  }
  const text = commentBody({ name: "pr-7", branch: "feat/x", head: "0123456789abcdef", urls: [{ name: "sandbox", url: "https://w.example" }, { name: "web", url: "https://w.example:3000" }], idleMinutes: 20 })

  test("names the branch and commit, each address, and how to wake and join it", () => {
    expect(text).toStartWith("<!-- sbxctl-preview -->\n**Preview** of `feat/x` at 0123456, in the sandbox `pr-7`:")
    expect(text).toContain("- web: https://w.example:3000")
    expect(text).toContain("It sleeps after 20 minutes without use")
    expect(text).toContain("`sbx up pr-7 --pair`")
  })

  test("is written once per pull request and edited after that", async () => {
    await withGh("", async (asked) => {
      expect(await upsertComment("acme/app", 7, text)).toBeNull()
      expect(asked()[0]).toStartWith("api repos/acme/app/issues/7/comments --paginate")
      expect(asked()[1]).toStartWith("api -X POST repos/acme/app/issues/7/comments -f body=<!-- sbxctl-preview -->")
    })
    await withGh("4242\n", async (asked) => {
      expect(await upsertComment("acme/app", 7, text)).toBeNull()
      expect(asked()[1]).toStartWith("api -X PATCH repos/acme/app/issues/comments/4242 -f body=<!-- sbxctl-preview -->")
    })
  })
})

// ---------------------------------------------------------------- the engine's part

describe("sbx preview", () => {
  const client = (seen: string[]): SandboxPlugin => ({ id: "client", kind: "client", ready: (ctx, _instance, options) => void seen.push(`${ctx.sandbox.name} pair=${options.pair}`) })

  test("makes a sandbox for the branch, as a preview: not added to your apps, no agents saying hello", async () => {
    const introduced: string[] = []
    const { engine, provider, store } = await setup([client(introduced)])
    await run(engine.preview("pr-7", { branch: "feat/x", pr: 7 }))
    expect(store.get("pr-7")).toMatchObject({ kind: "preview", status: "awake", branch: "feat/x", repo: "https://github.com/acme/app", workdir: "/work/app" })
    expect(store.plugin("pr-7", "core").get()).toMatchObject({ preview: { branch: "feat/x", pr: 7 } })
    for (const line of ["SBX_KIND='preview'", "SBX_BRANCH='feat/x'", "SBX_WELCOME='0'", "SBX_SYNC='0'"]) expect(envOf(provider, 0)).toContain(line)
    expect(introduced).toEqual([])

    // A sandbox people work in is introduced on its first boot, and says hello.
    await run(engine.up("mine"))
    expect(introduced).toEqual(["mine pair=true"])
    expect(envOf(provider, 1)).toContain("SBX_WELCOME='1'")
    expect(envOf(provider, 1)).toContain("SBX_KIND='dev'")
  })

  test("with --pair it is added to your apps like any sandbox", async () => {
    const introduced: string[] = []
    const { engine } = await setup([client(introduced)])
    await run(engine.preview("pr-7", { branch: "feat/x", pair: true }))
    expect(introduced).toEqual(["pr-7 pair=true"])
  })

  test("again on an awake preview: a sleep and a wake that brings it to the branch's head", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.preview("br-x", { branch: "x" }))
    await run(engine.preview("br-x", { branch: "x" }))
    expect(said).toContain("sleeping br-x (updating to x)")
    expect(provider.instances).toHaveLength(2)
    expect(provider.requests[1]!.image).toEqual({ snapshot: "im-1" })
    // Only that boot is told to move the checkout.
    expect(envOf(provider, 1)).toContain("SBX_SYNC='1'")
    expect(store.plugin("br-x", "core").get().sync).toBe(false)
    await run(engine.sleep("br-x"))
    await run(engine.up("br-x"))
    expect(envOf(provider, 2)).toContain("SBX_SYNC='0'")
  })

  test("again on a sleeping preview: one wake, on the new head, and on another branch if asked", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.preview("pr-7", { branch: "feat/x" }))
    await run(engine.sleep("pr-7"))
    await run(engine.preview("pr-7", { branch: "feat/renamed" }))
    expect(provider.instances).toHaveLength(2)
    expect(store.get("pr-7")!.branch).toBe("feat/renamed")
    for (const line of ["SBX_SYNC='1'", "SBX_BRANCH='feat/renamed'"]) expect(envOf(provider, 1)).toContain(line)
  })

  test("it is only done when the checkout is at the head that was asked for", async () => {
    const { engine, provider, store } = await setup()
    let at = "1111111aaaa"
    provider.exec = (command) => (command.includes("rev-parse HEAD") ? { stdout: `${at}\n` } : undefined)
    await run(engine.preview("pr-7", { branch: "feat/x", head: "1111111aaaa" }))
    // The branch moved on, and moving the checkout failed inside the sandbox.
    expect(await refused(engine.preview("pr-7", { branch: "feat/x", head: "2222222bbbb" }))).toBe(
      "pr-7 is up, but its checkout is at 1111111 and not at the head of feat/x (2222222): `sbx logs pr-7` says why (look for feat/x)",
    )
    // The next boot tries again, and then it is where it should be.
    expect(store.plugin("pr-7", "core").get().sync).toBe(true)
    at = "2222222bbbb"
    await run(engine.preview("pr-7", { branch: "feat/x", head: "2222222bbbb" }))
    expect(envOf(provider, provider.instances.length - 1)).toContain("SBX_SYNC='1'")
    expect(store.plugin("pr-7", "core").get().sync).toBe(false)
  })

  test("never takes over a sandbox people work in", async () => {
    const { engine, provider } = await setup()
    await run(engine.up("api"))
    expect(await refused(engine.preview("api", { branch: "x" }))).toBe("api is a sandbox people work in, not a preview: give the preview another name (--name)")
    expect(provider.running()).toHaveLength(1)
    expect(await refused(engine.preview("Not A Name", { branch: "x" }))).toBe("sandbox names are lowercase letters, digits and dashes (max 31)")
    // What would read as an option to git inside the sandbox is no branch.
    expect(await refused(engine.preview("br-x", { branch: "--upload-pack=touch /tmp/x" }))).toBe('"--upload-pack=touch /tmp/x" is not a branch name')
    expect(await refused(engine.up("other", { branch: "-x" }))).toBe('"-x" is not a branch name')
  })

  test("its panes and its idle time are the preview's, where the profile has some", async () => {
    const ctx = (kind: "dev" | "preview") =>
      ({
        profile: { name: "app", base: "mine", dir: EMPTY_DIR, providerDir: EMPTY_DIR, flags: "-p mine" },
        settings: { ...SETTINGS, repoPanes: { app: [{ label: "dev", command: "./dev.sh" }], docs: [{ label: "docs", command: "make serve" }] }, preview: { idleMinutes: 10, repoPanes: { app: [{ label: "dev", command: "./dev.sh --public" }] } } },
        provider: { name: "fake", capabilities: new Set() },
        registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } },
        sandbox: { name: "w", repos: ["app", "docs"], kind },
      }) as unknown as SandboxContext
    const panes = (kind: "dev" | "preview") => JSON.parse(((rex().guest!(ctx(kind)) as GuestContribution).files ?? []).find((f) => f.path === "/run/sbx/panes.json")!.content) as Array<{ label: string; command: string }>
    expect(panes("dev").map((p) => p.command)).toEqual(["./dev.sh", "make serve"])
    // The repo it has its own panes for; the other repo as always.
    expect(panes("preview").map((p) => p.command)).toEqual(["./dev.sh --public", "make serve"])
    const idle = (kind: "dev" | "preview") => (sleep().guest!(ctx(kind)) as GuestContribution).env!.SBX_SLEEP_IDLE_SECONDS
    expect([idle("dev"), idle("preview")]).toEqual(["1800", "600"])
  })
})

// ---------------------------------------------------------------- where a sandbox is reached

describe("published ports", () => {
  const PORTS: PublishedPort[] = [{ name: "web", port: 3000 }, { name: "auth", port: 4446, serve: false, local: 3010 }]
  const oauth = join(TMP, "oauth.json")
  writeFileSync(oauth, JSON.stringify({ client_id: "c", client_secret: "s" }))
  const net = () => tailscale({ tailnet: "example.ts.net", oauthFile: oauth })
  const dns = (command: string) => (command.includes("ts-dns-name") ? { stdout: "mine-api.example.ts.net\n" } : undefined)

  test("on a tailnet each is the sandbox's address with its port, and `sbx url` lists them", async () => {
    const { engine, provider } = await setup([net()], { ports: PORTS })
    provider.exec = dns
    // The plan mints nothing; a real boot would ask Tailscale for a key.
    const plan = await run(engine.plan("api"))
    expect(plan.guest.env).toMatchObject({ SBX_PORTS: "web:3000:1:3000 auth:4446:0:3010", SBX_TS_HOSTNAME: "mine-api", SBX_TS_TAG: "tag:mine-sandbox" })
    expect(plan.guest.files).toContain("/run/sbx/boot.d/22-tailscale-ports.sh")
    expect(plan.guest.files).toContain("/run/sbx/activity.d/ports.sh")
  })

  test("the tag and the names follow the profile whose accounts are used, not the repo's profile", async () => {
    const { engine } = await setup([net()])
    // The profile is "app", built on "mine".
    expect((await run(engine.plan("api"))).guest.env).toMatchObject({ SBX_TS_HOSTNAME: "mine-api", SBX_TS_TAG: "tag:mine-sandbox" })
  })

  test("without ports there is nothing to watch, and the step publishes nothing", async () => {
    const { engine } = await setup([net()])
    const plan = await run(engine.plan("api"))
    expect(plan.guest.env.SBX_PORTS).toBe("")
    expect(plan.guest.files).not.toContain("/run/sbx/activity.d/ports.sh")
  })

  test("the tailnet plugin says where each is", async () => {
    const ctx = { profile: { name: "app", base: "mine", dir: EMPTY_DIR, providerDir: EMPTY_DIR, flags: "-p mine" }, settings: { ...SETTINGS, ports: PORTS }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }, sandbox: { name: "api" } } as unknown as SandboxContext
    const plugin = net()
    plugin.register!(ctx)
    const instance = { id: "sb", exec: async (command: string) => ({ code: 0, stdout: dns(command)?.stdout ?? "", stderr: "" }), tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }) } as Instance
    expect(await plugin.info!(ctx, instance)).toEqual(["https://mine-api.example.ts.net", "web: https://mine-api.example.ts.net:3000", "auth: https://mine-api.example.ts.net:4446"])
    expect(await ctx.registry.network!.portUrl!("api", instance, PORTS[1]!)).toBe("https://mine-api.example.ts.net:4446")
  })

  /** The boot step, run for real with a `tailscale` that records what it is asked. */
  const publish = (ports: string, served = "") => {
    const root = mkdtempSync(join(TMP, "ports-"))
    for (const dir of ["var", "etc", "bin"]) mkdirSync(join(root, dir))
    writeFileSync(join(root, "etc/hosts"), "127.0.0.1 localhost\n")
    writeFileSync(join(root, "bin/socat"), `#!/bin/bash\necho "socat $*" >> '${join(root, "forwards")}'\n`)
    chmodSync(join(root, "bin/socat"), 0o755)
    writeFileSync(join(root, "var/ts-dns-name"), "mine-api.example.ts.net\n")
    writeFileSync(join(root, "var/sbx.env"), "SBX_NAME=api\nSBX_URL=https://old\nSBX_URL_GONE=https://old:1\n")
    if (served) writeFileSync(join(root, "var/served-ports"), served)
    writeFileSync(join(root, "bin/tailscale"), `#!/bin/bash\necho "$*" >> '${join(root, "asked")}'\n`)
    chmodSync(join(root, "bin/tailscale"), 0o755)
    const script = readFileSync(join(import.meta.dir, "../src/plugins/tailscale/guest/ports.sh"), "utf8")
      .replaceAll("/var/lib/sbx", join(root, "var"))
      .replaceAll("/etc/profile.d", join(root, "etc"))
      .replaceAll("/etc/hosts", join(root, "etc/hosts"))
    const done = spawnSync("bash", ["-c", `${script}\nwait\n`], { env: { PATH: `${join(root, "bin")}:${process.env.PATH}`, SBX_PORTS: ports }, encoding: "utf8" })
    return {
      hosts: readFileSync(join(root, "etc/hosts"), "utf8").trim().split("\n"),
      forwards: existsSync(join(root, "forwards")) ? readFileSync(join(root, "forwards"), "utf8").trim().split("\n").sort() : [],
      asked: existsSync(join(root, "asked")) ? readFileSync(join(root, "asked"), "utf8").trim().split("\n") : [],
      urls: readFileSync(join(root, "etc/sbx-urls.sh"), "utf8").trim().split("\n"),
      kept: readFileSync(join(root, "var/sbx.env"), "utf8").trim().split("\n"),
      served: readFileSync(join(root, "var/served-ports"), "utf8").trim(),
      out: done.stdout,
    }
  }

  test("the boot step publishes the ports that are sbxctl's to publish, and tells programs where they are", () => {
    const r = publish("web:3000:1:3000 auth:4446:0:3010")
    // The app publishes 4446 itself.
    expect(r.asked).toEqual(["serve --bg --https=3000 http://127.0.0.1:3000"])
    expect(r.urls).toEqual([
      "export SBX_URL=https://mine-api.example.ts.net",
      "export SBX_URL_WEB=https://mine-api.example.ts.net:3000",
      "export SBX_URL_AUTH=https://mine-api.example.ts.net:4446",
    ])
    // Also where later commands without a login shell find them, in place of the old ones.
    expect(r.kept).toEqual(["SBX_NAME=api", "SBX_URL=https://mine-api.example.ts.net", "SBX_URL_WEB=https://mine-api.example.ts.net:3000", "SBX_URL_AUTH=https://mine-api.example.ts.net:4446"])
    expect(r.served).toBe("3000")
    expect(r.out).toContain("[sbx] web on https://mine-api.example.ts.net:3000")
  })

  test("inside the sandbox its own address works too, for programs that call themselves there", () => {
    const r = publish("web:3000:1:3000 auth:4446:0:3010")
    expect(r.hosts).toEqual(["127.0.0.1 localhost", "127.0.0.1 mine-api.example.ts.net"])
    // Out to the tailnet and back in through Serve, for the ports whose number is free on
    // loopback. Port 3000 is where the app itself listens.
    expect(r.forwards).toEqual([
      "socat TCP-LISTEN:443,bind=127.0.0.1,fork,reuseaddr EXEC:tailscale nc mine-api.example.ts.net 443",
      "socat TCP-LISTEN:4446,bind=127.0.0.1,fork,reuseaddr EXEC:tailscale nc mine-api.example.ts.net 4446",
    ])
  })

  test("a port can be published under another number than the app listens on", () => {
    const r = publish("web:3000:1:5173")
    expect(r.asked).toEqual(["serve --bg --https=3000 http://127.0.0.1:5173"])
    // Port 3000 is then free on loopback, and the sandbox's own address works there too.
    expect(r.forwards).toContain("socat TCP-LISTEN:3000,bind=127.0.0.1,fork,reuseaddr EXEC:tailscale nc mine-api.example.ts.net 3000")
  })

  test("a profile that publishes nothing gets no listener and no name on loopback", () => {
    const r = publish("")
    expect(r.asked).toEqual([])
    expect(r.forwards).toEqual([])
    expect(r.hosts).toEqual(["127.0.0.1 localhost"])
    expect(r.urls).toEqual(["export SBX_URL=https://mine-api.example.ts.net"])
  })

  test("the device's own record of its name is believed only as this sandbox's name on this tailnet", async () => {
    const ctx = { profile: { name: "app", base: "mine", dir: EMPTY_DIR, providerDir: EMPTY_DIR, flags: "-p mine" }, settings: SETTINGS, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }, sandbox: { name: "api" } } as unknown as SandboxContext
    net().register!(ctx)
    const at = (recorded: string) => ctx.registry.network!.url("api", { id: "sb", exec: async () => ({ code: 0, stdout: `${recorded}\n`, stderr: "" }), tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }) } as Instance)
    expect(await at("mine-api.example.ts.net")).toBe("https://mine-api.example.ts.net")
    // Tailscale's suffix for a name that was taken.
    expect(await at("mine-api-1.example.ts.net")).toBe("https://mine-api-1.example.ts.net")
    // Whatever else code in the sandbox wrote there: people follow links made from this.
    for (const forged of ["evil.example.com", "evil.example.com/.example.ts.net", "mine-other.example.ts.net", "mine-api.evil.com#.example.ts.net", ""]) {
      expect(await at(forged)).toBe("https://mine-api.example.ts.net")
    }
  })

  test("a port that is no longer published is taken down on the next boot", () => {
    const r = publish("web:3000:1:3000", "3000\n8080\n")
    expect(r.asked).toEqual(["serve --https=8080 off", "serve --bg --https=3000 http://127.0.0.1:3000"])
    expect(r.served).toBe("3000")
  })
})

// ---------------------------------------------------------------- bringing a checkout to its branch's head

describe("the boot step that moves a preview's checkout", () => {
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf8" })
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`)
    return r.stdout.trim()
  }
  /** A remote with branch `feat`, and the boot step as the runner would source it. */
  const world = () => {
    const root = mkdtempSync(join(TMP, "sync-"))
    const origin = join(root, "origin.git")
    const author = join(root, "author")
    spawnSync("git", ["init", "-q", "--bare", "-b", "main", origin])
    spawnSync("git", ["clone", "-q", origin, author])
    writeFileSync(join(author, "app.txt"), "one\n")
    git(author, "add", "-A")
    git(author, "commit", "-qm", "one")
    git(author, "push", "-q", "origin", "HEAD:feat")
    // The sandbox's own directories are moved under the world: a machine that is a sandbox has real ones.
    const step = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/boot.sh"), "utf8")
      .replaceAll("/run/sbx/", `${root}/run/`)
      .replaceAll("/var/lib/sbx", join(root, "lib"))
    const boot = (sync: "0" | "1") => {
      const env = { PATH: process.env.PATH ?? "", HOME: root, GIT_CONFIG_GLOBAL: join(root, "gitconfig"), SBX_REPO: origin, SBX_BRANCH: "feat", SBX_WORKDIR: join(root, "work/app"), SBX_SYNC: sync }
      return spawnSync("bash", ["-c", `state() { :; }; fail() { echo "FAILED $1"; exit 1; }\n${step}`], { env, encoding: "utf8" })
    }
    const push = (file: string, content: string) => {
      writeFileSync(join(author, file), content)
      git(author, "add", "-A")
      git(author, "commit", "-qm", `change ${file}`)
      git(author, "push", "-q", "origin", "HEAD:feat")
      return git(author, "rev-parse", "HEAD")
    }
    return { work: join(root, "work/app"), boot, push }
  }

  test("an ordinary boot leaves the checkout alone; asked to, it goes to the branch's head", () => {
    const { work, boot, push } = world()
    boot("0")
    const first = git(work, "rev-parse", "HEAD")
    const head = push("app.txt", "two\n")
    boot("0")
    expect(git(work, "rev-parse", "HEAD")).toBe(first)
    const out = boot("1").stdout
    expect(git(work, "rev-parse", "HEAD")).toBe(head)
    expect(git(work, "branch", "--show-current")).toBe("feat")
    expect(out).toContain(`[sbx] feat is at ${head.slice(0, 7)}`)
  })

  test("what was changed by hand is put aside, also a new file the branch now has itself", () => {
    const { work, boot, push } = world()
    boot("0")
    // Setup generated a lock file and someone edited a tracked file; the branch then adds the
    // same lock file, which would stop a plain checkout.
    writeFileSync(join(work, "app.txt"), "edited here\n")
    writeFileSync(join(work, "gen.lock"), "generated here\n")
    const head = push("gen.lock", "committed\n")
    boot("1")
    expect(git(work, "rev-parse", "HEAD")).toBe(head)
    expect(readFileSync(join(work, "gen.lock"), "utf8")).toBe("committed\n")
    expect(git(work, "status", "--porcelain")).toBe("")
    expect(git(work, "stash", "list")).toContain("sbx preview, put aside")
  })
})

// ---------------------------------------------------------------- setup scripts, as the sandbox runs them

describe("the setup runner", () => {
  /** Run it against a temp /run/sbx, /var and /work, with these scripts in place. `own` names the
   * repos whose own script may run: the one whose sandbox config was trusted. */
  const runner = (files: Record<string, string>, repoDirs: string[], own = "app") => {
    const root = mkdtempSync(join(TMP, "setup-"))
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(join(root, path, ".."), { recursive: true })
      writeFileSync(join(root, path), content)
    }
    for (const dir of ["var/lib", "var/log", ...repoDirs.map((d) => `work/${d}`)]) mkdirSync(join(root, dir), { recursive: true })
    const script = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/run-setup.sh"), "utf8")
      .replaceAll("/run/sbx", join(root, "run"))
      .replaceAll("/var/lib/sbx", join(root, "var/lib"))
      .replaceAll("/var/log", join(root, "var/log"))
      .replaceAll("/root", root)
    const env = { PATH: process.env.PATH ?? "", SBX_REPO_DIRS: repoDirs.map((d) => join(root, "work", d)).join(" "), SBX_OWN_SETUP: own, OUT: join(root, "ran") }
    const done = spawnSync("bash", ["-c", script], { env, encoding: "utf8" })
    return {
      code: done.status,
      out: done.stdout,
      ran: existsSync(join(root, "ran")) ? readFileSync(join(root, "ran"), "utf8").trim().split("\n").map((line) => line.replace(root, "")) : [],
      log: readFileSync(join(root, "var/log/sbx-setup.log"), "utf8"),
      status: existsSync(join(root, "var/lib/setup-status")) ? readFileSync(join(root, "var/lib/setup-status"), "utf8").split(" ")[0] : null,
    }
  }
  const says = (what: string) => `echo "${what} in $PWD" >> "$OUT"\n`

  test("yours for the profile, then for each repo its own script from its checkout and yours for it", () => {
    const r = runner(
      {
        "run/setup/profile.sh": says("profile"),
        "work/app/.sbxctl/setup.sh": says("the repo's own"),
        "run/setup/repo/app.sh": says("mine for app"),
        "run/setup/repo/tools.sh": says("mine for tools"),
        "run/setup/repo/absent.sh": says("for a repo this sandbox doesn't have"),
      },
      ["app", "tools"],
    )
    expect(r.ran).toEqual(["profile in ", "the repo's own in /work/app", "mine for app in /work/app", "mine for tools in /work/tools"])
    expect([r.code, r.status]).toEqual([0, "0"])
    expect(r.log).toContain("----- repo app (its own .sbxctl/setup.sh): exit 0")
  })

  test("a repo's own script is enough: nothing of yours is needed", () => {
    const r = runner({ "work/app/.sbxctl/setup.sh": says("the repo's own") }, ["app"])
    expect(r.ran).toEqual(["the repo's own in /work/app"])
    expect(r.code).toBe(0)
  })

  test("a failing script doesn't stop the ones after it, and the failure is what is reported", () => {
    const r = runner({ "work/app/.sbxctl/setup.sh": "exit 7\n", "run/setup/repo/app.sh": says("mine for app") }, ["app"])
    expect(r.ran).toEqual(["mine for app in /work/app"])
    expect([r.code, r.status]).toEqual([7, "7"])
  })

  test("a repo that is merely cloned into a sandbox runs nothing by itself", () => {
    const files = { "work/app/.sbxctl/setup.sh": says("app's own"), "work/vendored/.sbxctl/setup.sh": says("someone else's"), "run/setup/repo/vendored.sh": says("mine for vendored") }
    // Only the repo whose config the profile comes from; yours for the other still runs.
    expect(runner(files, ["app", "vendored"]).ran).toEqual(["app's own in /work/app", "mine for vendored in /work/vendored"])
    // In a profile of your own, none.
    expect(runner(files, ["app", "vendored"], "").ran).toEqual(["mine for vendored in /work/vendored"])
  })

  test("nothing to run is said, and is no failure: no status is recorded", () => {
    const r = runner({}, ["app"])
    expect([r.code, r.status]).toEqual([0, null])
    expect(r.out).toBe("sbx-setup: nothing to run\n")
    expect(r.log).toContain("no setup script applies")
    // A script that itself exits 3 is a failure like any other.
    const failed = runner({ "work/app/.sbxctl/setup.sh": "exit 3\n" }, ["app"])
    expect([failed.code, failed.status, failed.out]).toEqual([3, "3", ""])
  })

  test("the profile's own image layer comes after everything the plugins add", () => {
    const ctx = { settings: { ...SETTINGS, image: ["RUN apt-get install -y musl-tools", "ENV CARGO_HOME=/opt/cargo"] } } as never
    const steps = base().image!(ctx)
    const own = steps.find((s) => s.id === "profile")!
    expect(own.commands).toEqual(["RUN apt-get install -y musl-tools", "ENV CARGO_HOME=/opt/cargo"])
    expect(own.order).toBe(Math.max(...steps.map((s) => s.order)))
    expect(base().image!({ settings: SETTINGS } as never).map((s) => s.id)).not.toContain("profile")
  })
})

// ---------------------------------------------------------------- machines without the desktop app

describe("the T3 server's version on a machine without the desktop app", () => {
  test("`auto` has nothing to go by there: the sandbox keeps the version it has", () => {
    const plugin = t3({}, { desktopVersion: () => "" })
    expect(plugin.image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && rm -rf /root/.npm && t3 --version"])
    const guest = plugin.guest!({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }, sandbox: { name: "api" } } as never) as GuestContribution
    expect(guest.env!.SBX_T3_VERSION).toBe("")
    // The boot step only checks/reinstalls a pinned version when one was given.
    expect(guest.steps!.find((s) => s.kind === "boot")!.script).toContain('if [ -n "${SBX_T3_VERSION:-}" ]; then')
    // With the app there, or a version given, that is the one.
    const autoCmd = t3({}, { desktopVersion: () => "0.1.20" }).image!({} as never)[0]!.commands[0]!
    expect(autoCmd).toContain('"/opt/t3/runtime/versions/0.1.20"')
    const pinnedCmd = t3({ version: "0.1.14" }, { desktopVersion: () => "0.1.20" }).image!({} as never)[0]!.commands[0]!
    expect(pinnedCmd).toContain('"/opt/t3/runtime/versions/0.1.14"')
  })
})
