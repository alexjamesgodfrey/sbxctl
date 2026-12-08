/**
 * The image plugin (src/plugins/image): a base image of the profile's own, `sbx image build`,
 * `sbx image bake`, and starting new sandboxes from what those made. On the in-memory provider;
 * nothing leaves the process.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { lacking, overlayId, prebuiltId, readOverlay, readPrebuilt } from "../src/plugins/image/id.ts"
import { ALL_CAPABILITIES, fakeProvider, type ExecScript, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-image-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const { image } = await import("../src/plugins/image/index.ts")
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
  const spec = { base: "python:3.12-slim-bookworm", steps: [{ id: "b", order: 20, commands: ["RUN b"] }, { id: "a", order: 10, commands: ["RUN a"] }] }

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
    expect(on.commands!.map((c) => c.name)).toEqual(["image build", "image bake"])
    expect(() => of({ image: { enabled: true, prebuilt: "im-1" } })).toThrow("[image]")
  })

  test("is built and booted exactly as before: sbxctl's base, every plugin, no step of the image plugin", async () => {
    const { engine, provider } = await setup([noisy("agent", "harness")])
    await run(engine.up("web", { open: false }))
    const request = provider.requests[0]!.image as unknown as { spec: { base: string; prebuilt?: string } }
    expect(request.spec.base).toBe("python:3.12-slim-bookworm")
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
  test("uses a sandbox in which only the repos, the setup scripts and the credential plugins run, and removes it", async () => {
    const { engine, provider, store, command } = await setup([image(), noisy("net", "network"), noisy("agent", "harness"), noisy("app", "client"), noisy("editor", "tool"), noisy("token", "credential")])
    const made = JSON.parse(await command("image bake", { repo: "octocat/Hello-World", branch: "main", json: true }))

    // One sandbox, made from the whole image, with every plugin's layers.
    expect(provider.instances).toHaveLength(1)
    const request = provider.requests[0]!
    expect((request.image as unknown as { spec: { steps: Array<{ id: string }> } }).spec.steps.map((s) => s.id).sort()).toEqual(expect.arrayContaining(["agent-layer", "app-layer", "editor-layer", "net-layer", "token-layer"]))
    // Inside it: base's steps, the credential plugin's, and the image plugin's own. No one else's.
    expect(stepsOf(provider, 0)).toEqual(["/run/sbx/boot.d/30-token.sh", "/run/sbx/boot.d/60-repos.sh", "/run/sbx/post.d/05-unshallow.sh", "/run/sbx/post.d/10-setup.sh", "/run/sbx/post.d/99-image.sh"])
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
    const id = prebuiltId("modal", "im-9", { base: "python:3.12-slim-bookworm", steps: [] })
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

describe("async overlays and --early boot", () => {
  test("overlayId formats and readOverlay validates provider/overlay/id", () => {
    const formatted = overlayId("nitro", "nitro:overlay:ov-123")
    expect(formatted).toBe("nitro/overlay/nitro:overlay:ov-123")
    expect(readOverlay(formatted)).toEqual({
      text: formatted,
      provider: "nitro",
      id: "nitro:overlay:ov-123",
    })
    expect(() => readOverlay("nitro:overlay:ov-123")).toThrow("is not an overlay id of sbx's")
    expect(() => image({ overlay: "nitro:overlay:bad" })).toThrow("is not an overlay id of sbx's")
    expect(() => image({ overlays: { "acme/app": "bad" } })).toThrow("is not an overlay id of sbx's")
  })

  test("sbx image bake --overlay captures overlay snapshots with optional --path filters and validates flags", async () => {
    const noOverlayProv = fakeProvider({ name: "fake", exec: baking() })
    const noCap = await setup([image()], noOverlayProv)
    await expect(noCap.command("image bake", { overlay: true })).rejects.toThrow('does not support async overlays ("overlays")')

    const prov = fakeProvider({ name: "fake", capabilities: [...ALL_CAPABILITIES, "overlays"], exec: baking() })
    const { command, store } = await setup([image(), noisy("agent", "harness")], prov)

    await expect(command("image bake", { path: ["/work"] })).rejects.toThrow("--path can only be used with --overlay")
    await expect(command("image bake", { overlay: true, path: ["work/rel"] })).rejects.toThrow('--path takes an absolute path in the sandbox (such as "/work")')

    const printedId = await command("image bake", { overlay: true, repo: "octocat/Hello-World", branch: "main" })
    expect(readOverlay(printedId)).toMatchObject({ provider: "fake", id: "ov-1" })
    expect(prov.overlayCalls).toEqual([{ instance: "sb-1" }])
    expect(store.all()).toEqual([])
    expect(prov.running()).toEqual([])

    const pathJson = JSON.parse(await command("image bake", { overlay: true, repo: "octocat/Hello-World", branch: "main", path: ["/work", "/var/lib/sbx/baked"], json: true }))
    expect(pathJson).toMatchObject({
      provider: "fake",
      repo: "https://github.com/octocat/Hello-World",
      branch: "main",
      paths: ["/work", "/var/lib/sbx/baked"],
    })
    expect(readOverlay(pathJson.overlay)).toMatchObject({ provider: "fake", id: expect.stringMatching(/^ov-\d+$/) })
    expect(prov.overlayCalls[1]).toEqual({ instance: "sb-2", paths: ["/work", "/var/lib/sbx/baked"] })
  })

  test("resolves overlay with precedence --overlay > [image.overlays] repo match > [image] overlay", async () => {
    const prov = fakeProvider({ name: "fake", capabilities: [...ALL_CAPABILITIES, "overlays"], exec: baking() })
    const defOv = overlayId("fake", "nitro:overlay:default")
    const repoOv = overlayId("fake", "nitro:overlay:repo")
    const cliOv = overlayId("fake", "nitro:overlay:cli")
    const otherProvOv = overlayId("nitro", "nitro:overlay:other-provider")

    const { engine } = await setup(
      [
        image({
          overlay: defOv,
          overlays: {
            "octocat/Hello-World": repoOv,
          },
        }),
      ],
      prov,
    )

    // Default overlay applies when repo has no entry.
    expect((await run(engine.plan("a", { repo: "acme/other" }))).image.overlay).toBe("nitro:overlay:default")
    await run(engine.up("a", { repo: "acme/other", open: false }))
    expect(prov.requests.at(-1)!.overlay).toBe("nitro:overlay:default")

    // Per-repo overlay overrides default overlay.
    expect((await run(engine.plan("b", { repo: "https://github.com/octocat/Hello-World.git" }))).image.overlay).toBe("nitro:overlay:repo")
    await run(engine.up("b", { repo: "octocat/Hello-World", open: false }))
    expect(prov.requests.at(-1)!.overlay).toBe("nitro:overlay:repo")

    // Explicit --overlay overrides both repo map and default.
    expect((await run(engine.plan("c", { repo: "octocat/Hello-World", overlay: cliOv }))).image.overlay).toBe("nitro:overlay:cli")
    await run(engine.up("c", { repo: "octocat/Hello-World", overlay: cliOv, open: false }))
    expect(prov.requests.at(-1)!.overlay).toBe("nitro:overlay:cli")

    // Mismatched provider on CLI --overlay is refused; configured overlay of another provider is skipped.
    const mismatchMsg = await refused(engine.up("d", { overlay: otherProvOv, open: false }))
    expect(mismatchMsg).toContain("is the nitro provider's, not fake")

    const foreign = await setup([image({ overlay: otherProvOv })], prov)
    await run(foreign.engine.up("e", { open: false }))
    expect(foreign.provider.requests.at(-1)!.overlay).toBeUndefined()
  })

  test("sbx up --early returns on t3:ready + ssh:ready before ready and refuses --wait-setup", async () => {
    let waitedCount = 0
    const seenEvents: string[] = []
    const prov = fakeProvider({
      name: "fake",
      capabilities: [...ALL_CAPABILITIES, "overlays"],
      exec: (command) => {
        if (command.includes("cat /run/sbx/state")) {
          waitedCount++
          return { stdout: "S:starting\nE:t3:ready\nE:ssh:ready\n" }
        }
        return {}
      },
    })
    const fakeT3: SandboxPlugin = { ...noisy("t3", "harness"), bootEvent: (_c, _i, ev) => void seenEvents.push(`t3:${ev}`) }
    const fakeSsh: SandboxPlugin = { ...noisy("ssh", "network"), bootEvent: (_c, _i, ev) => void seenEvents.push(`ssh:${ev}`) }
    const { engine } = await setup([fakeSsh, fakeT3], prov)

    const conflictMsg = await refused(engine.up("web", { early: true, waitSetup: true, open: false }))
    expect(conflictMsg).toContain("--early cannot be used with --wait-setup")

    await run(engine.up("web", { early: true, open: false, pair: false }))
    expect(waitedCount).toBe(1)
    expect(seenEvents).toEqual(expect.arrayContaining(["t3:t3:ready", "ssh:ssh:ready"]))
    expect(told).toEqual(expect.arrayContaining(["t3 ready", "ssh ready"]))
  })
})
