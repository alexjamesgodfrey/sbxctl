/**
 * Tests for ephemeral, no-snapshot, and TTL-expiring sandboxes.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { parseDurationSeconds } from "../src/core/host.ts"
import type { CoreSettings } from "../src/core/plugin.ts"
import { sandboxReport } from "../src/core/report.ts"
import { Store } from "../src/core/state.ts"
import { sleep } from "../src/plugins/sleep/index.ts"
import { fakeProvider } from "./fake-provider.ts"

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

const mkProfile = (name: string, provider: ReturnType<typeof fakeProvider>, dir: string, opts: Partial<ProfileConfig> = {}): ProfileConfig => ({
  name,
  base: name,
  source: "test",
  shared: Boolean(opts.state),
  dir,
  provider: provider.definition,
  plugins: opts.plugins ?? [],
  settings: SETTINGS,
  ...opts,
})

describe("ephemeral / no-snapshot / TTL sandboxes", () => {
  test("parseDurationSeconds parses s/m/h/d and plain seconds and rejects invalid inputs", () => {
    expect(parseDurationSeconds("90s")).toBe(90)
    expect(parseDurationSeconds("30m")).toBe(1800)
    expect(parseDurationSeconds("2h")).toBe(7200)
    expect(parseDurationSeconds("1d")).toBe(86_400)
    expect(parseDurationSeconds("120")).toBe(120)
    expect(parseDurationSeconds(45)).toBe(45)
    expect(() => parseDurationSeconds("0s")).toThrow()
    expect(() => parseDurationSeconds("-5m")).toThrow()
    expect(() => parseDurationSeconds("bogus")).toThrow()
  })

  test("ephemeral defaults noSnapshot=true, sets SBX_EPHEMERAL=1, skips local KV publish, refuses sleep, and auto-reaps on settle", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-eph-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("team", provider, dir, { state: provider.state, plugins: [sleep()] })
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      await run(engine.up("eph-1", { ephemeral: true, ttlSeconds: 600, open: false }))
      const rec = store.get("eph-1")!
      expect(rec.plugins.core?.ephemeral).toBe(true)
      expect(rec.plugins.core?.no_snapshot).toBe(true)
      expect(typeof rec.plugins.core?.expires_at).toBe("number")
      expect(provider.requests[0]!.ephemeral).toBe(true)
      expect(provider.requests[0]!.noSnapshot).toBe(true)
      expect(provider.requests[0]!.timeoutSeconds).toBeLessThanOrEqual(600)

      // Report exposes ephemeral and expiresAt
      const rep = sandboxReport(rec)
      expect(rep.ephemeral).toBe(true)
      expect(typeof rep.expiresAt).toBe("string")

      // Guest env receives SBX_EPHEMERAL=1
      const allFiles = [...provider.instances[0]!.files.values()].map((f) => f.content).join("\n")
      expect(allFiles).toContain("SBX_EPHEMERAL='1'")

      // Local ephemeral sandbox is NOT published to shared KV registry
      expect([...provider.registry.keys()].filter((k) => k.includes("eph-1"))).toEqual([])

      // Sleep is refused on no-snapshot/ephemeral sandboxes
      await expect(run(engine.sleep("eph-1"))).rejects.toThrow(/cannot be slept/)

      // When the instance stops without a snapshot, check()/settle() deletes the ephemeral row instead of leaving crashed
      provider.instances[0]!.running = false
      await run(engine.check)
      expect(store.get("eph-1")).toBeNull()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("TTL expiry auto-reaps awake and asleep sandboxes during check() and wakeDue()", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-eph-ttl-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("dev", provider, dir)
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      await run(engine.up("ttl-box", { ephemeral: true, ttlSeconds: 300, open: false }))
      expect(store.get("ttl-box")).toBeDefined()

      // Force expires_at into the past
      store.plugin("ttl-box", "core").set({ expires_at: Math.floor(Date.now() / 1000) - 10 })

      await run(engine.check)
      expect(store.get("ttl-box")).toBeNull()
      expect(provider.instances[0]!.running).toBe(false)

      // Also test wakeDue reaping
      await run(engine.up("ttl-wake", { ephemeral: true, ttlSeconds: 300, open: false }))
      store.plugin("ttl-wake", "core").set({ expires_at: Math.floor(Date.now() / 1000) - 10 })
      await run(engine.wakeDue())
      expect(store.get("ttl-wake")).toBeNull()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
