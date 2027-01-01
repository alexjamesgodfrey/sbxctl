/**
 * Tests for GPU allocation parsing, config defaults, provider checks, resize, and clearing with "none".
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import type { CoreSettings } from "../src/core/plugin.ts"
import { sandboxReport } from "../src/core/report.ts"
import { formatGpu, parseGpu } from "../src/core/resources.ts"
import { Store } from "../src/core/state.ts"
import { tomlRoot } from "../src/core/toml.ts"
import { ALL_CAPABILITIES, fakeProvider } from "./fake-provider.ts"

const run = <A, E>(eff: Effect.Effect<A, E>) => Effect.runPromise(eff)

const SETTINGS: CoreSettings = {
  cpu: 2,
  memoryMiB: 4096,
  timeoutHours: 24,
  idleMinutes: 30,
  keepSnapshots: 2,
  git: { name: "Test User", email: "test@example.com" },
  welcome: { enabled: true, prompt: "hi" },
  repos: [],
  repoPanes: {},
  image: [],
  ports: [],
  preview: {},
}

const mkProfile = (
  name: string,
  provider: ReturnType<typeof fakeProvider>,
  dir: string,
  settings: CoreSettings = SETTINGS,
): ProfileConfig => ({
  name,
  base: name,
  source: "test",
  shared: false,
  dir,
  provider: provider.definition,
  plugins: [],
  settings,
})

describe("GPU allocation", () => {
  test("parseGpu canonicalizes known types and counts and rejects invalid inputs", () => {
    expect(parseGpu("")).toBeNull()
    expect(parseGpu("none")).toBeNull()
    expect(parseGpu("NONE")).toBeNull()
    expect(parseGpu("t4")).toEqual({ gpu: "T4", gpuCount: 1 })
    expect(parseGpu("a100-80gb:4")).toEqual({ gpu: "A100-80GB", gpuCount: 4 })
    expect(parseGpu("h200:2")).toEqual({ gpu: "H200", gpuCount: 2 })
    expect(parseGpu("any")).toEqual({ gpu: "any", gpuCount: 1 })
    expect(formatGpu(parseGpu("a100:2"))).toBe("A100:2")
    expect(formatGpu(parseGpu("t4:1"))).toBe("T4")
    expect(() => parseGpu("rtx4090")).toThrow(/unknown GPU type/)
    expect(() => parseGpu("T4:0")).toThrow(/between 1 and 8/)
    expect(() => parseGpu("T4:9")).toThrow(/between 1 and 8/)
    expect(() => parseGpu("T4:two")).toThrow(/--gpu/)
  })

  test("toml validates sandbox.gpu and propagates canonical value to CoreSettings", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-gpu-toml-"))
    try {
      const okFile = join(dir, "ok.toml")
      writeFileSync(okFile, '[profiles.gpuprof.modal]\nprofile = "m"\n[profiles.gpuprof.ssh]\nenabled = true\n[profiles.gpuprof.sandbox]\ngpu = "a10g:2"\n')
      expect(tomlRoot(okFile).profile("gpuprof").settings.gpu).toBe("A10G:2")

      const badFile = join(dir, "bad.toml")
      writeFileSync(badFile, '[profiles.badgpu.modal]\nprofile = "m"\n[profiles.badgpu.ssh]\nenabled = true\n[profiles.badgpu.sandbox]\ngpu = "voodoo3"\n')
      expect(() => tomlRoot(badFile).profile("badgpu")).toThrow(/unknown GPU type/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("passes GPU to provider on up/plan/resize, clears profile default with none, and refuses unsupported providers", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-gpu-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("gpu", provider, dir, { ...SETTINGS, gpu: "T4" })
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      // Inherits profile default T4
      await run(engine.up("g1", { open: false }))
      expect(provider.requests[0]!.gpu).toBe("T4")
      expect(sandboxReport(store.get("g1")!, profile).resources).toEqual({
        cpu: 2,
        memoryMiB: 4096,
        gpu: "T4",
        gpuCount: 1,
      })

      // Override to A100:2
      await run(engine.up("g2", { gpu: "a100:2", open: false }))
      expect(provider.requests[1]!.gpu).toBe("A100:2")
      expect(sandboxReport(store.get("g2")!, profile).resources).toEqual({
        cpu: 2,
        memoryMiB: 4096,
        gpu: "A100",
        gpuCount: 2,
      })

      // Clear profile default with "none"
      await run(engine.up("g3", { gpu: "none", open: false }))
      expect(provider.requests[2]!.gpu).toBeUndefined()
      expect(sandboxReport(store.get("g3")!, profile).resources).toEqual({
        cpu: 2,
        memoryMiB: 4096,
      })

      // Resize GPU on awake sandbox and reset back to profile default T4
      const r1 = await run(engine.resize("g1", { gpu: "L40S:2", open: false }))
      expect(r1.changed).toBe(true)
      expect(r1.before.gpu).toBe("T4")
      expect(r1.resources).toEqual({ cpu: 2, memoryMiB: 4096, gpu: "L40S", gpuCount: 2 })
      expect(provider.requests.at(-1)!.gpu).toBe("L40S:2")

      const r2 = await run(engine.resize("g1", { reset: true, open: false }))
      expect(r2.changed).toBe(true)
      expect(r2.resources).toEqual({ cpu: 2, memoryMiB: 4096, gpu: "T4", gpuCount: 1 })

      // Unsupported provider fails clearly
      const noGpuProvider = fakeProvider({ capabilities: ALL_CAPABILITIES.filter((c) => c !== "gpu") })
      const noGpuProfile = mkProfile("nogpu", noGpuProvider, dir)
      const noGpuStore = new Store(":memory:")
      const eNoGpu = await run(makeEngine(noGpuProfile, noGpuStore).pipe(Effect.provide(noGpuProvider.layer)))
      await expect(run(eNoGpu.up("g4", { gpu: "T4", open: false }))).rejects.toThrow(/does not support GPUs/)
      await expect(run(eNoGpu.plan("g4", { gpu: "T4" }))).rejects.toThrow(/does not support GPUs/)

      // Locked sandbox.gpu blocks overrides on both up and resize
      const lockedProfile: ProfileConfig = { ...profile, name: "gpulock", locked: ["sandbox.gpu"] }
      const lockedStore = new Store(":memory:")
      const eLocked = await run(makeEngine(lockedProfile, lockedStore).pipe(Effect.provide(provider.layer)))
      await expect(run(eLocked.up("gl1", { gpu: "H100:8", open: false }))).rejects.toThrow(/locks sandbox\.gpu/)
      await run(eLocked.up("gl2", { open: false }))
      await expect(run(eLocked.resize("gl2", { gpu: "H100:8", open: false }))).rejects.toThrow(/locks sandbox\.gpu/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
