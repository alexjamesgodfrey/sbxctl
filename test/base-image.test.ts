import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-base-image-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

const { makeEngine } = await import("../src/core/engine.ts")
const { resolveProfile } = await import("../src/core/config.ts")
const { Store } = await import("../src/core/state.ts")
const { tomlRoot, repoTomlRoot } = await import("../src/core/toml.ts")
const { BASE_IMAGE, base } = await import("../src/plugins/base/index.ts")
const { ssh } = await import("../src/plugins/ssh/index.ts")
const { pinnedBecause } = await import("../src/core/repo.ts")
const { fakeProvider } = await import("./fake-provider.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

describe("per-project base image, overrides, buildImage, and bakeImage", () => {
  test("preserves default BASE_IMAGE layer commands byte-for-byte when unset", () => {
    const provider = fakeProvider()
    const profileDefault = resolveProfile("dev", { provider: provider.definition, plugins: [ssh()] })
    const profileExplicitDefault = resolveProfile("dev", {
      provider: provider.definition,
      plugins: [ssh()],
      baseImage: BASE_IMAGE,
    })

    const basePlugin = base()
    const defaultSteps = basePlugin.image!({
      profile: { name: "dev", base: "dev", dir: join(TMP, "p1") },
      settings: profileDefault.settings,
      provider: {} as never,
      registry: { agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
      say: () => {},
    })
    const explicitDefaultSteps = basePlugin.image!({
      profile: { name: "dev", base: "dev", dir: join(TMP, "p2") },
      settings: profileExplicitDefault.settings,
      provider: {} as never,
      registry: { agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
      say: () => {},
    })

    expect(explicitDefaultSteps).toEqual(defaultSteps)
  })

  test("parses [sandbox] base_image and prebuilt_image from config.toml and keeps .sbxctl/config.toml single-trust", () => {
    const userPath = join(TMP, "user-config.toml")
    writeFileSync(
      userPath,
      `
[profiles.base.modal]
profile = "dev"
[profiles.base.ssh]
enabled = true
[profiles.base.t3]
enabled = false
[profiles.base.rex]
enabled = false
`,
    )
    const user = tomlRoot(userPath)

    const repoDir = join(TMP, "repo-with-image")
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    const repoTomlPath = join(repoDir, ".sbxctl", "config.toml")
    writeFileSync(
      repoTomlPath,
      `
[profiles.app]
extends = "base"
[profiles.app.sandbox]
base_image = "node:24-bookworm"
image = ["RUN apt-get update && apt-get install -y jq"]
`,
    )
    const source = { root: repoDir, file: repoTomlPath, kind: "toml" as const }
    expect(pinnedBecause(source)).toBeNull()

    const resolved = repoTomlRoot(source, user).profile("app")
    expect(resolved.settings.baseImage).toBe("node:24-bookworm")
    expect(resolved.settings.image).toEqual(["RUN apt-get update && apt-get install -y jq"])

    const prebuiltTomlPath = join(TMP, "prebuilt.toml")
    writeFileSync(
      prebuiltTomlPath,
      `
[profiles.fast.modal]
profile = "dev"
[profiles.fast.ssh]
enabled = true
[profiles.fast.sandbox]
base_image = "im-baked-123"
prebuilt_image = true
`,
    )
    const fast = tomlRoot(prebuiltTomlPath).profile("fast")
    expect(fast.settings.baseImage).toBe("im-baked-123")
    expect(fast.settings.baseImagePrebuilt).toBe(true)
  })

  test("plan and up honor baseImage, prebuiltImage, and imageCommands overrides", async () => {
    const provider = fakeProvider()
    provider.snapshots.add("im-prebuilt-999")
    const profile = resolveProfile("dev", {
      provider: provider.definition,
      plugins: [ssh()],
      baseImage: "ubuntu:24.04",
    })
    const store = new Store(":memory:")
    const engine = await Effect.runPromise(
      makeEngine(profile, store).pipe(Effect.provide(provider.layer)),
    )

    const customPlan = await Effect.runPromise(
      engine.plan("box1", {
        baseImage: "debian:bookworm",
        imageCommands: ["RUN echo extra"],
      }),
    )
    expect(customPlan.image.base).toBe("debian:bookworm")
    expect(customPlan.image.prebuilt).toBeUndefined()
    expect(customPlan.image.steps.find((s) => s.id === "profile")?.commands).toContain(
      "RUN echo extra",
    )
    expect(customPlan.image.steps.find((s) => s.id === "base")?.commands[0]).toContain("python3")

    const prebuiltPlan = await Effect.runPromise(
      engine.plan("box2", { prebuiltImage: "im-prebuilt-999" }),
    )
    expect(prebuiltPlan.image).toEqual({
      base: "im-prebuilt-999",
      prebuilt: true,
      steps: [],
    })

    await Effect.runPromise(
      engine.up("box-up", {
        prebuiltImage: "im-prebuilt-999",
        open: false,
      }),
    )
    expect(provider.requests).toHaveLength(1)
    expect(provider.requests[0]!.image).toEqual({
      spec: { base: "im-prebuilt-999", steps: [], prebuilt: true },
    })
  })

  test("buildImage and bakeImage produce immutable snapshot IDs and always clean up builder instances", async () => {
    const provider = fakeProvider({
      exec: (cmd) => {
        if (cmd.includes("cat /run/sbx/state")) return { stdout: "ready\n" }
        if (cmd.includes("/var/lib/sbx/baked-base")) {
          if (cmd.includes("false-fail")) return { code: 1, stdout: "", stderr: "boom" }
          return { code: 0, stdout: "", stderr: "" }
        }
        return {}
      },
    })
    const profile = resolveProfile("dev", {
      provider: provider.definition,
      plugins: [ssh()],
      repo: "owner/repo",
    })
    const store = new Store(":memory:")
    const engine = await Effect.runPromise(
      makeEngine(profile, store).pipe(Effect.provide(provider.layer)),
    )

    const built = await Effect.runPromise(
      engine.buildImage({
        baseImage: "node:24-bookworm",
        imageCommands: ["RUN echo baked"],
      }),
    )
    expect(built.imageId).toMatch(/^im-/)
    expect(built.base).toBe("node:24-bookworm")
    expect(built.prebuilt).toBe(true)
    expect(provider.builtImages).toHaveLength(1)
    expect(provider.builtImages[0]!.base).toBe("node:24-bookworm")

    const baked = await Effect.runPromise(
      engine.bakeImage({
        baseImage: "node:24-bookworm",
        repo: "https://github.com/acme/app.git",
        branch: "main",
        setupCommand: "pnpm install",
      }),
    )
    expect(baked.imageId).toMatch(/^im-/)
    expect(baked.prebuilt).toBe(true)
    expect(provider.running()).toHaveLength(0)
    const execCmd = provider.execs.find((e) => e.command.includes("/var/lib/sbx/baked-base"))?.command ?? ""
    expect(execCmd).toContain("https://github.com/acme/app.git")
    expect(execCmd).toContain("pnpm install")
    expect(execCmd).toContain("/opt/t3/runtime/versions/$_ver")

    // Verify builder cleanup even when bake setup fails.
    await expect(
      Effect.runPromise(
        engine.bakeImage({
          setupCommand: "false-fail",
        }),
      ),
    ).rejects.toThrow(/bake failed/)
    expect(provider.running()).toHaveLength(0)
  })
})
