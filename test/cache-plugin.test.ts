import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-cache-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

const { makeEngine } = await import("../src/core/engine.ts")
const { resolveProfile } = await import("../src/core/config.ts")
const { Store } = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { cache } = await import("../src/plugins/cache/index.ts")
const { bootFromStdin, waitThenBoot } = await import("../src/core/guest.ts")
const { fakeProvider } = await import("./fake-provider.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const BASE_TOML = `
[profiles.a.modal]
profile = "dev"
[profiles.a.ssh]
enabled = true
`

const loadToml = (name: string, text: string) => {
  const path = join(TMP, name)
  writeFileSync(path, text)
  return tomlRoot(path)
}

describe("cache plugin and hybrid volume speedup", () => {
  test("is off by default in config.toml and enabled when [cache] enabled = true", () => {
    const offProfile = loadToml("off.toml", BASE_TOML).profile("a")
    expect(offProfile.plugins.map((p) => p.id)).not.toContain("cache")

    const onProfile = loadToml("on.toml", `${BASE_TOML}\n[profiles.a.cache]\nenabled = true\n`).profile("a")
    expect(onProfile.plugins.map((p) => p.id)).toContain("cache")
  })

  test("emits late zstd image layer, valid bash scripts, mounts cache volume, and avoids clobbering CARGO_HOME", async () => {
    const plugin = cache({ volume: "team-cache", mountPath: "/mnt/sbx-cache" })
    const provider = fakeProvider()
    const profile = resolveProfile("a", {
      provider: provider.definition,
      plugins: [plugin],
    })
    const store = new Store(":memory:")
    const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

    const plan = await Effect.runPromise(engine.plan("box", { repo: "owner/repo" }))
    expect(plan.spec.volumes).toEqual([{ name: "team-cache", mountPath: "/mnt/sbx-cache", version: 2 }])
    expect(plan.spec.env.SBX_CACHE_DIR).toBe("/mnt/sbx-cache")
    expect(plan.spec.env.SBX_CACHE_GIT_MIRRORS).toBe("1")
    expect(plan.spec.env.UV_CACHE_DIR).toBe("/mnt/sbx-cache/pkg/uv")
    expect(plan.spec.env.PNPM_STORE_DIR).toBe("/mnt/sbx-cache/pkg/pnpm")
    expect(plan.spec.env.BUN_INSTALL_CACHE_DIR).toBe("/mnt/sbx-cache/pkg/bun")
    expect(plan.spec.env.CARGO_HOME).toBeUndefined()

    const zstdStep = plan.image.steps.find((s) => s.id === "cache-zstd")
    expect(zstdStep).toBeDefined()
    expect(plan.image.steps.map((s) => s.id).indexOf("cache-zstd")).toBeGreaterThan(
      plan.image.steps.map((s) => s.id).indexOf("cli-tools"),
    )

    const bootScript = join(import.meta.dir, "../src/plugins/cache/guest/boot.sh")
    const mirrorScript = join(import.meta.dir, "../src/plugins/cache/guest/post-mirror.sh")
    const baseBootScript = join(import.meta.dir, "../src/plugins/base/guest/boot.sh")
    for (const script of [bootScript, mirrorScript, baseBootScript]) {
      expect(spawnSync("bash", ["-n", script], { encoding: "utf8" }).status).toBe(0)
    }

    const findings = await Effect.runPromise(engine.doctor)
    expect(findings.some((f) => f.level === "ok" && f.label.includes("cache volume team-cache"))).toBe(true)
  })

  test("bootFromStdin and waitThenBoot prioritize local baked /opt/t3 then /root/.t3 then SBX_CACHE_DIR archives", () => {
    const [, , waitScript] = waitThenBoot("abc")
    const [, , stdinPy] = bootFromStdin()
    expect(waitScript!).toContain("/opt/t3/runtime/versions/*/t3")
    expect(waitScript!).toContain("/mnt/sbx-cache/.t3-runtime/*/versions/*/runtime.tar.zst")
    expect(waitScript!).toContain("/mnt/sbx-cache/.t3-runtime/*/versions/*/t3.zst")
    expect(stdinPy!.indexOf("/opt/t3/runtime/versions/*/t3")).toBeLessThan(
      stdinPy!.indexOf("/mnt/sbx-cache/.t3-runtime/*/versions/*/runtime.tar.zst"),
    )
    expect(stdinPy!.indexOf("/mnt/sbx-cache/.t3-runtime/*/versions/*/runtime.tar.zst")).toBeLessThan(
      stdinPy!.indexOf("/mnt/sbx-cache/.t3-runtime/*/versions/*/t3.zst"),
    )
    expect(stdinPy!.indexOf("/mnt/sbx-cache/.t3-runtime/*/versions/*/t3.zst")).toBeLessThan(
      stdinPy!.indexOf("/mnt/t3-sessions/.t3-runtime/*/versions/*/runtime.tar.zst"),
    )
  })
})
