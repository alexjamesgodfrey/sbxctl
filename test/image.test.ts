/**
 * The image plugin (src/plugins/image): a base image of the profile's own, `sbx image build`,
 * `sbx image bake`, and starting new sandboxes from what those made. On the in-memory provider;
 * nothing leaves the process.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { lacking, prebuiltId, readPrebuilt } from "../src/plugins/image/id.ts"
import { fakeProvider, type ExecScript, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-image-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const { image, parseGitInfoRefs, resolveGithubHeads } = await import("../src/plugins/image/index.ts")
const { layered, profileInput } = await import("../src/core/toml.ts")
const DIR = join(TMP, "profile")
mkdirSync(DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let said: string[] = []
let printed: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
beforeEach(() => {
  said = []
  printed = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => (said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, "")), true)) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation((...args: unknown[]) => void printed.push(args.join(" ")))
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = { ...real, sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)) } as Clock.Clock
const run = <A>(effect: Effect.Effect<A, unknown>): Promise<A> => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)) as Effect.Effect<A>)
const refused = async (effect: Effect.Effect<unknown, unknown>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect.pipe(Effect.provideService(Clock.Clock, quick)) as Effect.Effect<unknown, unknown>)
  if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused, but it went through")
  return (Cause.squash(exit.cause) as Error).message
}

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: true, prompt: "hello" },
  repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}

/** What the plugins of a profile were told, by plugin: which hooks ran. */
let told: string[] = []
beforeEach(() => void (told = []))
/** A plugin of a kind, with a layer, a boot step and every lifecycle hook, each of which says it ran. */
const noisy = (id: string, kind: SandboxPlugin["kind"]): SandboxPlugin => ({
  id,
  kind,
  preflight: () => void told.push(`${id} preflight`),
  image: () => [{ id: `${id}-layer`, order: 30, commands: [`RUN install-${id}`] }],
  guest: () => ({ steps: [{ kind: "boot", order: 30, name: id, script: `start ${id}\n` }] }),
  afterBoot: () => void told.push(`${id} afterBoot`),
  bootEvent: () => void told.push(`${id} bootEvent`),
  ready: () => void told.push(`${id} ready`),
  beforeSleep: () => void told.push(`${id} beforeSleep`),
  removed: () => void told.push(`${id} removed`),
})

/** A bake's sandbox: its setup scripts are done and succeeded, and the cleaning works. */
const baking =
  (setup = "0 2026-12-06T00:00:00Z", cleaned = "baked\n"): ExecScript =>
  (command) =>
    command.includes("setup-done") ? { stdout: `done\n${setup}\n` } : command.includes("clean.sh") ? { stdout: cleaned, code: cleaned.endsWith("baked\n") ? 0 : 1 } : undefined

const setup = async (plugins: ReadonlyArray<SandboxPlugin>, provider: FakeProvider = fakeProvider({ name: "fake", exec: baking() }), source = "") => {
  const store = new state.Store(":memory:")
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: "test", base: "test", dir: DIR, provider: provider.definition, plugins, settings: SETTINGS, shared: false, source }, store).pipe(Effect.provide(provider.layer)),
  )
  /** Run one of the image plugin's commands as the CLI does; what it printed on stdout. */
  const command = async (name: "image build" | "image bake", values: Record<string, unknown> = {}) => {
    const plugin = engine.plugins.find((p) => p.id === "image")!
    printed = []
    await plugin.commands!.find((c) => c.name === name)!.run(engine.commandContext(plugin), { values, positionals: [] })
    return printed.join("\n")
  }
  return { engine, provider, store, command }
}
const stepsOf = (provider: FakeProvider, instance: number) => [...provider.instances[instance]!.files.keys()].filter((path) => /\/(boot|post|stop)\.d\//.test(path)).sort()

describe("an image's id", () => {
  const spec = { base: "python:3.12-slim-trixie", steps: [{ id: "b", order: 20, commands: ["RUN b"] }, { id: "a", order: 10, commands: ["RUN a"] }] }

  test("says who holds the image and what is in it, and is read back", () => {
    const id = prebuiltId("modal", "im-01/with:odd", spec)
    expect(id).toMatch(/^modal\/[0-9a-f]{6}\.[0-9a-f]{6}\.[0-9a-f]{6}\/im-01\/with:odd$/)
    const read = readPrebuilt(id)
    expect(read).toMatchObject({ text: id, provider: "modal", id: "im-01/with:odd" })
    expect(lacking(read, spec)).toEqual({ otherBase: false, missing: [] })
  })

  test("names the layers a profile has gained or changed since, in the order they are applied", () => {
    const read = readPrebuilt(prebuiltId("modal", "im-1", spec))
    const now = { base: spec.base, steps: [{ id: "b", order: 20, commands: ["RUN b --new"] }, { id: "c", order: 5, commands: ["RUN c"] }, spec.steps[1]!] }
    expect(lacking(read, now).missing.map((step) => step.id)).toEqual(["c", "b"])
    expect(lacking(read, { ...spec, base: "ubuntu:24.04" }).otherBase).toBe(true)
  })

  test("is nothing but what sbx printed: a provider's own id is refused with what to give", () => {
    expect(() => readPrebuilt("im-01JXYZ")).toThrow("it takes the id that `sbx image build` or `sbx image bake` printed, whole")
    expect(() => image({ prebuilt: "im-01JXYZ" })).toThrow("is not an image id of sbx's")
    expect(() => image({ base: "ubuntu:24.04\nRUN curl evil" })).toThrow("base is a registry reference")
  })
})

describe("a profile without the plugin", () => {
  test("has no image command and no plugin called image; turning it on adds both", () => {
    const of = (extra: Record<string, unknown>) => profileInput("p", layered({ profiles: { p: { modal: { profile: "m" }, ssh: { enabled: true }, ...extra } } }, "p")).plugins!.filter((p): p is SandboxPlugin => Boolean(p))
    expect(of({}).some((p) => p.id === "image" || (p.commands ?? []).some((c) => c.name.startsWith("image")))).toBe(false)
    const on = of({ image: { enabled: true, base: "ubuntu:24.04" } }).find((p) => p.id === "image")!
    expect(on.commands!.map((c) => c.name)).toEqual(["image build", "image bake", "image rm"])
    for (const cmd of on.commands!.filter((c) => c.name !== "image rm")) {
      expect(cmd.remote).toBe(true)
      expect(cmd.long).toBe(true)
      expect(cmd.takesProvider).toBe(true)
      expect(cmd.output).toMatchObject({ type: "object", required: ["image", "provider", "base", "layers", "seconds"] })
    }
    expect(() => of({ image: { enabled: true, prebuilt: "im-1" } })).toThrow("[image]")
  })

  test("is built and booted exactly as before: sbxctl's base, every plugin, no step of the image plugin", async () => {
    const { engine, provider } = await setup([noisy("agent", "harness")])
    await run(engine.up("web", { open: false }))
    const request = provider.requests[0]!.image as unknown as { spec: { base: string; prebuilt?: string } }
    expect(request.spec.base).toBe("python:3.12-slim-trixie")
    expect(request.spec.prebuilt).toBeUndefined()
    expect(stepsOf(provider, 0).some((path) => path.includes("image"))).toBe(false)
  })
})

describe("a base image of the profile's own", () => {
  test("is what new sandboxes are built on, with a layer that brings Python before every other", async () => {
    const { engine, provider } = await setup([image({ base: "ubuntu:24.04" }), noisy("agent", "harness")])
    await run(engine.up("web", { open: false }))
    const { spec } = provider.requests[0]!.image as unknown as { spec: { base: string; steps: Array<{ id: string; order: number }> } }
    expect(spec.base).toBe("ubuntu:24.04")
    expect([...spec.steps].sort((a, b) => a.order - b.order)[0]!.id).toBe("image-base")
    expect((await run(engine.plan("other"))).image.base).toBe("ubuntu:24.04")
  })
})

describe("sbx image build", () => {
  test("builds the profile's whole image, starts nothing, and prints an id that new sandboxes can start from", async () => {
    const { engine, provider, command } = await setup([image(), noisy("agent", "harness")])
    const id = await command("image build")
    expect(provider.builds).toHaveLength(1)
    expect(provider.builds[0]!.steps.map((s) => s.id)).toContain("agent-layer")
    expect(provider.instances).toHaveLength(0)
    expect(readPrebuilt(id)).toMatchObject({ provider: "fake", id: "built-1" })
    expect(said.some((line) => line.includes(`sbx profile set test image.prebuilt '${id}'`))).toBe(true)

    const made = JSON.parse(await command("image build", { json: true }))
    expect(Object.keys(made)).toEqual(["image", "provider", "base", "layers", "seconds"])
    expect(engine.plugins.some((p) => p.id === "image")).toBe(true)
  })

  test("says where the id goes: `profile set`, or for a profile defined in code, that file", async () => {
    const inCode = await setup([image()], undefined, "/home/sam/.config/sbx/sbxctl.config.ts")
    const id = await inCode.command("image build")
    expect(said.some((line) => line.includes(`in /home/sam/.config/sbx/sbxctl.config.ts: image({ prebuilt: "${id}" })`))).toBe(true)
    expect(said.some((line) => line.includes("profile set"))).toBe(false)
  })

  test("is refused, by name, on a provider that builds no image ahead of a sandbox", async () => {
    const { command, provider } = await setup([image()], fakeProvider({ name: "nitro", capabilities: ["snapshots"] }))
    await expect(command("image build")).rejects.toThrow("the nitro provider has no images built ahead of a sandbox")
    await expect(command("image bake")).rejects.toThrow("the nitro provider has no images built ahead of a sandbox")
    expect(provider.instances).toHaveLength(0)
  })
})

describe("sbx image bake", () => {
  test("with several repos: the first is the main one, the others are cloned next to it, and up is told all of them", async () => {
    const { provider, command } = await setup([image()])
    const made = JSON.parse(await command("image bake", { repo: ["acme/web", "acme/api#dev"], json: true }))
    expect(made).toMatchObject({ repo: "https://github.com/acme/web", repos: ["https://github.com/acme/api#dev"] })
    expect(provider.instances[0]!.files.get("/run/sbx/env")!.content).toContain("SBX_EXTRA_REPOS='https://github.com/acme/api#dev'")
    expect(said.join("\n")).toContain("`sbx up NAME --repo acme/web --repo acme/api#dev")
  })

  test("uses a sandbox in which only the repos, the setup scripts and the credential plugins run, and removes it", async () => {
    const { engine, provider, store, command } = await setup([image(), noisy("net", "network"), noisy("agent", "harness"), noisy("app", "client"), noisy("editor", "tool"), noisy("token", "credential")])
    const made = JSON.parse(await command("image bake", { repo: "octocat/Hello-World", branch: "main", json: true }))

    // One sandbox, made from the whole image, with every plugin's layers.
    expect(provider.instances).toHaveLength(1)
    const request = provider.requests[0]!
    expect((request.image as unknown as { spec: { steps: Array<{ id: string }> } }).spec.steps.map((s) => s.id).sort()).toEqual(expect.arrayContaining(["agent-layer", "app-layer", "editor-layer", "net-layer", "token-layer"]))
    // Inside it: base's steps, the credential plugin's, and the image plugin's own. No one else's.
    expect(stepsOf(provider, 0)).toEqual(["/run/sbx/boot.d/01-git.sh", "/run/sbx/boot.d/30-token.sh", "/run/sbx/boot.d/60-repos.sh", "/run/sbx/post.d/05-unshallow.sh", "/run/sbx/post.d/10-setup.sh", "/run/sbx/post.d/99-image.sh"])
    expect(provider.instances[0]!.files.has("/run/sbx/image/clean.sh")).toBe(true)
    // And no hook of a plugin that took no part: nothing was introduced, recorded or cleaned up for them.
    expect(told.filter((line) => !line.startsWith("token "))).toEqual([])
    expect(told).toEqual(expect.arrayContaining(["token preflight", "token afterBoot", "token removed"]))
    expect(told).not.toContain("token ready")

    // The setup scripts were waited for, then the stop steps and the cleaning, then the snapshot.
    const commands = provider.instances[0]!.execs.map((call) => call.command)
    const cleaned = commands.findIndex((c) => c.includes("/run/sbx/stop.sh") && c.includes("/run/sbx/image/clean.sh && rm -rf /run/sbx/*"))
    expect(commands.findIndex((c) => c.includes("setup-done"))).toBeLessThan(cleaned)
    expect(provider.timeline.indexOf("snapshot sb-1 -> im-1")).toBeGreaterThan(provider.timeline.findIndex((line) => line.includes("clean.sh")))

    // The sandbox is gone; its snapshot, the image, is not.
    expect(store.all()).toEqual([])
    expect(provider.running()).toEqual([])
    expect(provider.snapshots.has("im-1")).toBe(true)
    expect(made).toMatchObject({ provider: "fake", repo: "https://github.com/octocat/Hello-World", branch: "main" })
    expect(readPrebuilt(made.image).id).toBe("im-1")
    expect(engine.plugins.length).toBeGreaterThan(5)
  })

  test("makes no image when a setup script failed, says the end of its log, and still removes the sandbox", async () => {
    const provider = fakeProvider({ exec: (command, call) => (command.startsWith("tail -n 40 /var/log/sbx-setup.log") ? { stdout: "----- profile\nnpm ERR! boom\n" } : baking("3 2026-12-06T00:00:00Z")(command, call)) })
    const { command, store } = await setup([image()], provider)
    await expect(command("image bake")).rejects.toThrow("no image was made: a setup script failed (exit 3)")
    expect(said.some((line) => line.includes("npm ERR! boom"))).toBe(true)
    expect(provider.instances[0]!.snapshots).toEqual([])
    expect(store.all()).toEqual([])
    expect(provider.running()).toEqual([])
  })

  test("makes no image when the sandbox could not be cleaned", async () => {
    const provider = fakeProvider({ exec: baking("0 x", "userdel: busy\n") })
    const { command, store } = await setup([image()], provider)
    await expect(command("image bake")).rejects.toThrow("no image was made: the sandbox could not be cleaned for it (userdel: busy)")
    expect(provider.instances[0]!.snapshots).toEqual([])
    expect(store.all()).toEqual([])
  })

  test("a sandbox it left behind is not woken as if it were someone's: it is removed", async () => {
    // The command was killed after the sandbox was made: nothing removed it.
    const { engine, provider, store } = await setup([image()])
    const plugin = engine.plugins.find((p) => p.id === "image")!
    let name = ""
    await engine.commandContext(plugin).scratch({ image: { base: "x", steps: [] } }, async (ctx) => {
      name = ctx.sandbox.name
      expect(ctx.sandbox.scratch).toBe(true)
      expect(await refused(engine.up(name, { open: false }))).toContain("is a throwaway sandbox the image plugin made")
    })
    expect(name).toMatch(/^image-[0-9a-f]{8}$/)
    expect(store.get(name)).toBeNull()
    expect(provider.running()).toEqual([])
  })
})

describe("a prebuilt image", () => {
  const baked = async (plugins: (prebuilt?: string) => ReadonlyArray<SandboxPlugin>) => {
    const first = await setup(plugins())
    const id = await first.command("image bake")
    return { id, ...(await setup(plugins(id), first.provider)), first }
  }

  test("is what a new sandbox starts from, with nothing added, and gets the step that brings its repos up to date", async () => {
    const { id, engine, provider } = await baked((prebuilt) => [image(prebuilt ? { prebuilt } : {}), noisy("agent", "harness")])
    await run(engine.up("web", { open: false }))
    const request = provider.requests.at(-1)!.image as unknown as { spec: { prebuilt?: string; steps: unknown[] } }
    expect(request.spec).toMatchObject({ prebuilt: readPrebuilt(id).id, steps: [] })
    // It boots as any new sandbox does: every plugin, and the image plugin's one step.
    expect(stepsOf(provider, provider.instances.length - 1)).toEqual(expect.arrayContaining(["/run/sbx/boot.d/30-agent.sh", "/run/sbx/boot.d/61-image.sh"]))
    expect(told).toContain("agent ready")
    expect(said.some((line) => line.includes(`from the prebuilt image ${readPrebuilt(id).id}`))).toBe(true)
    expect((await run(engine.plan("other"))).image).toMatchObject({ prebuilt: readPrebuilt(id).id, steps: [] })
  })

  test("that lacks a layer the profile has gained gets it added on top, and says which", async () => {
    const first = await setup([image()])
    const id = await first.command("image bake")
    const { engine, provider } = await setup([image({ prebuilt: id }), noisy("late", "tool")], first.provider)
    await run(engine.up("web", { open: false }))
    const { spec } = provider.requests.at(-1)!.image as unknown as { spec: { prebuilt?: string; steps: Array<{ id: string }> } }
    expect(spec.steps.map((s) => s.id)).toEqual(["late-layer"])
    expect(said.some((line) => line.includes("with the layer late-layer it lacks added on top"))).toBe(true)
  })

  test("built on another base is refused before anything is made, with what to run", async () => {
    const first = await setup([image()])
    const id = await first.command("image bake")
    const { engine, provider, store } = await setup([image({ prebuilt: id, base: "ubuntu:24.04" })], first.provider)
    const before = provider.requests.length
    const message = await refused(engine.up("web", { open: false }))
    expect(message).toContain("was built on another base image than this profile's (ubuntu:24.04)")
    expect(message).toContain("sbx image bake -p test")
    expect(provider.requests).toHaveLength(before)
    expect(store.get("web")).toBeNull()
  })

  test("of another provider is not used: a sandbox here is built from the base", async () => {
    const id = prebuiltId("modal", "im-9", { base: "python:3.12-slim-trixie", steps: [] })
    const { engine, provider } = await setup([image({ prebuilt: id })])
    await run(engine.up("web", { open: false }))
    expect((provider.requests[0]!.image as unknown as { spec: { prebuilt?: string } }).spec.prebuilt).toBeUndefined()
  })

  test("is for new sandboxes: one that exists wakes from its own snapshot", async () => {
    const first = await setup([image()])
    const id = await first.command("image bake")
    const { engine, provider } = await setup([image({ prebuilt: id })], first.provider)
    await run(engine.up("web", { open: false }))
    await run(engine.sleep("web"))
    await run(engine.up("web", { open: false }))
    expect("snapshot" in provider.requests.at(-1)!.image).toBe(true)
  })
})

describe("SBX_REPO_HEADS pre-check and update-repos.sh", () => {
  test("parseGitInfoRefs extracts symref default branch, explicit branches, and handles flush/malformed packets", () => {
    const shaMain = "a".repeat(40)
    const shaDev = "b".repeat(40)
    const pkt = (s: string) => `${(s.length + 4).toString(16).padStart(4, "0")}${s}`
    const body =
      pkt("# service=git-upload-pack\n") +
      "0000" +
      pkt(`${shaMain} HEAD\0multi_ack symref=HEAD:refs/heads/main agent=git/test\n`) +
      pkt(`${shaMain} refs/heads/main\n`) +
      pkt(`${shaDev} refs/heads/feature/sub-3s\n`) +
      "0000"
    const parsed = parseGitInfoRefs(body)
    expect(parsed.headSha).toBe(shaMain)
    expect(parsed.defaultBranch).toBe("main")
    expect(parsed.branches.get("main")).toBe(shaMain)
    expect(parsed.branches.get("feature/sub-3s")).toBe(shaDev)

    const malformed = parseGitInfoRefs("zzzzbad-packet")
    expect(malformed.branches.size).toBe(0)
    expect(malformed.headSha).toBeUndefined()
  })

  test("resolveGithubHeads queries github.com with auth only on github.com and degrades gracefully", async () => {
    const shaMain = "1".repeat(40)
    const shaFeat = "2".repeat(40)
    const pkt = (s: string) => `${(s.length + 4).toString(16).padStart(4, "0")}${s}`
    const refsBody =
      pkt("# service=git-upload-pack\n") +
      "0000" +
      pkt(`${shaMain} HEAD\0symref=HEAD:refs/heads/main\n`) +
      pkt(`${shaMain} refs/heads/main\n`) +
      pkt(`${shaFeat} refs/heads/feat\n`) +
      "0000"
    const calls: Array<{ url: string; auth?: string }> = []
    const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input)
      const hdrs = (init?.headers ?? {}) as Record<string, string>
      calls.push({ url, auth: hdrs.Authorization })
      if (url.includes("/fail")) return new Response("unauthorized", { status: 401 })
      if (url.includes("/boom")) throw new Error("network down")
      return new Response(refsBody, { status: 200 })
    }) as typeof fetch

    const heads = await resolveGithubHeads(
      [
        { dir: "sbxctl", url: "https://github.com/alexjamesgodfrey/sbxctl.git" },
        { dir: "sbx-infra", url: "https://github.com/acme/sbx-infra", branch: "feat" },
        { dir: "gitlab-repo", url: "https://gitlab.com/org/repo" },
        { dir: "broken", url: "https://github.com/org/fail" },
        { dir: "errored", url: "https://github.com/org/boom" },
      ],
      "ghp_secret123",
      fakeFetch,
    )
    expect(heads).toBe(`sbxctl:main=${shaMain} sbx-infra:feat=${shaFeat}`)
    expect(calls.every((c) => c.url.startsWith("https://github.com/"))).toBe(true)
    const expectedAuth = `Basic ${Buffer.from("x-access-token:ghp_secret123").toString("base64")}`
    expect(calls[0]!.auth).toBe(expectedAuth)
  })

  test("update-repos.sh fast-paths matching SBX_REPO_HEADS before edge wait and fetches stale commits after edge wait", async () => {
    const dir = realpathSync(mkdtempSync(join(TMP, "update-repos-")))
    const originDir = join(dir, "origin.git")
    const seedDir = join(dir, "seed")
    const workRepo = join(dir, "repo")
    const waitFlag = join(dir, "aws-edge-wait")
    const varLib = join(dir, "var-lib-sbx")
    const runEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: "Test",
      GIT_AUTHOR_EMAIL: "test@example.com",
      GIT_COMMITTER_NAME: "Test",
      GIT_COMMITTER_EMAIL: "test@example.com",
    }
    const git = (cwd: string, ...args: string[]) => {
      const r = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8", env: runEnv })
      if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr}`)
      return r.stdout.trim()
    }
    mkdirSync(originDir)
    git(originDir, "init", "--bare", "--initial-branch=main")
    spawnSync("git", ["clone", originDir, seedDir], { encoding: "utf8", env: runEnv })
    git(seedDir, "checkout", "-B", "main")
    writeFileSync(join(seedDir, "README.md"), "v1\n")
    git(seedDir, "add", "README.md")
    git(seedDir, "commit", "-m", "initial")
    git(seedDir, "push", "-u", "origin", "main")
    const sha1 = git(seedDir, "rev-parse", "HEAD")

    spawnSync("git", ["clone", originDir, workRepo], { encoding: "utf8", env: runEnv })

    const relocated = readFileSync(join(import.meta.dir, "../src/plugins/image/guest/update-repos.sh"), "utf8")
      .replaceAll("/run/sbx/aws-edge-wait", waitFlag)
      .replaceAll("/var/lib/sbx", varLib)
    const scriptBody = `state() { echo "STATE:$1"; }\n${relocated}`

    // 1. Matching SBX_REPO_HEADS finishes immediately even while aws-edge-wait exists
    writeFileSync(waitFlag, "")
    const t0 = Date.now()
    const fast = spawnSync("bash", ["-euo", "pipefail", "-c", scriptBody], {
      encoding: "utf8",
      env: { ...runEnv, SBX_WORKDIR: workRepo, SBX_REPO_DIRS: workRepo, SBX_REPO_HEADS: `repo:main=${sha1}` },
      timeout: 3000,
    })
    expect({ status: fast.status, stderr: fast.stderr }).toEqual({ status: 0, stderr: "" })
    expect(Date.now() - t0).toBeLessThan(1500)
    expect(fast.stdout).toContain(`repo is at ${sha1.slice(0, 7)}`)
    expect(fast.stdout).not.toContain("STATE:updating repo")

    // 2. New upstream commit + matching new SHA in SBX_REPO_HEADS waits for edge flag then fetches and checks out
    writeFileSync(join(seedDir, "README.md"), "v2\n")
    git(seedDir, "add", "README.md")
    git(seedDir, "commit", "-m", "second")
    git(seedDir, "push", "origin", "main")
    const sha2 = git(seedDir, "rev-parse", "HEAD")

    const rmChild = spawn("bash", ["-c", `sleep 0.12 && rm -f '${waitFlag}'`], { stdio: "ignore" })
    try {
      const slow = spawnSync("bash", ["-euo", "pipefail", "-c", scriptBody], {
        encoding: "utf8",
        env: { ...runEnv, SBX_WORKDIR: workRepo, SBX_REPO_DIRS: workRepo, SBX_REPO_HEADS: `repo:main=${sha2}` },
        timeout: 5000,
      })
      expect({ status: slow.status, stderr: slow.stderr }).toEqual({ status: 0, stderr: "" })
      expect(slow.stdout).toContain("STATE:updating repo")
      expect(git(workRepo, "rev-parse", "HEAD")).toBe(sha2)
    } finally {
      rmChild.kill()
    }
  })
})
